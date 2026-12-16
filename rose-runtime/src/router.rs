use crate::{Error, Result};
use rose_core::{
    with_optional_timeout, BoxFuture, DefaultDialer, Dialer, Endpoint, SessionContext,
};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(10);

/// Domain resolution strategy used by [`RouterDialer`] when IP-based rules
/// (such as [`CidrRule`]) are configured.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DomainStrategy {
    /// Evaluate rules strictly against the literal host/IP (no DNS lookup).
    AsIs,
    /// Match non-IP rules first; if none match and IP-based rules exist, resolve
    /// the domain once, reject fail-closed if ANY resolved IP matches a
    /// [`RouteAction::Reject`] rule, and dial the validated resolved IP directly
    /// (preventing DNS rebinding).
    #[default]
    IpIfNonMatch,
    /// Resolve the domain on demand as soon as an IP-based rule is encountered
    /// in rule order, preserving exact rule precedence while still preventing
    /// DNS rebinding by dialing the validated resolved IP directly.
    IpOnDemand,
}

impl DomainStrategy {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "as_is" | "asis" => Ok(Self::AsIs),
            "ip_if_non_match" | "ipifnonmatch" | "" => Ok(Self::IpIfNonMatch),
            "ip_on_demand" | "ipondemand" => Ok(Self::IpOnDemand),
            other => Err(Error::InvalidConfig(format!(
                "unsupported routing domain_strategy '{other}' (expected as_is, ip_if_non_match, or ip_on_demand)"
            ))),
        }
    }
}

/// Predicate evaluated by [`RouterDialer`] against each outbound request.
pub trait RouteRule: Send + Sync + 'static {
    fn matches(&self, ctx: &SessionContext, dst: &Endpoint) -> bool;

    /// Returns `true` if this rule inspects destination IP addresses and should
    /// participate in post-DNS evaluation for domain destinations.
    fn needs_ip(&self) -> bool {
        false
    }

    /// Evaluates this rule against a resolved destination IP address.
    fn matches_ip(&self, _ctx: &SessionContext, _ip: IpAddr, _port: u16) -> bool {
        false
    }

    /// Evaluates this rule after DNS resolution of a domain destination `dst` to
    /// `ip`. IP-based rules inspect `ip`; all other rules fall back to
    /// [`RouteRule::matches`] on the original destination. Composite rules such as
    /// [`AllOfRule`] override this to combine both kinds of matchers.
    fn matches_resolved(&self, ctx: &SessionContext, dst: &Endpoint, ip: IpAddr) -> bool {
        if self.needs_ip() {
            self.matches_ip(ctx, ip, dst.port)
        } else {
            self.matches(ctx, dst)
        }
    }
}

/// Composite rule matching only when **every** inner matcher matches (logical AND),
/// e.g. `cidr = 10.0.0.0/8` *and* `port = 22`.
pub struct AllOfRule {
    rules: Vec<Box<dyn RouteRule>>,
}

impl AllOfRule {
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    pub fn with<R: RouteRule>(mut self, rule: R) -> Self {
        self.rules.push(Box::new(rule));
        self
    }

    pub fn push<R: RouteRule>(&mut self, rule: R) {
        self.rules.push(Box::new(rule));
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

impl Default for AllOfRule {
    fn default() -> Self {
        Self::new()
    }
}

impl RouteRule for AllOfRule {
    fn matches(&self, ctx: &SessionContext, dst: &Endpoint) -> bool {
        !self.rules.is_empty() && self.rules.iter().all(|r| r.matches(ctx, dst))
    }

    fn needs_ip(&self) -> bool {
        self.rules.iter().any(|r| r.needs_ip())
    }

    fn matches_ip(&self, ctx: &SessionContext, ip: IpAddr, port: u16) -> bool {
        // Without the original destination only pure IP/port composites can match.
        let dst = Endpoint::new(ip.to_string(), port);
        self.matches_resolved(ctx, &dst, ip)
    }

    fn matches_resolved(&self, ctx: &SessionContext, dst: &Endpoint, ip: IpAddr) -> bool {
        !self.rules.is_empty() && self.rules.iter().all(|r| r.matches_resolved(ctx, dst, ip))
    }
}

/// Matches destination hostnames equal to or ending with `.suffix` (case-insensitive).
#[derive(Clone, Debug)]
pub struct DomainSuffixRule {
    suffix: String,
}

impl DomainSuffixRule {
    pub fn new(suffix: impl Into<String>) -> Self {
        let s = suffix
            .into()
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        Self { suffix: s }
    }
}

impl RouteRule for DomainSuffixRule {
    fn matches(&self, _ctx: &SessionContext, dst: &Endpoint) -> bool {
        if self.suffix.is_empty() {
            return false;
        }
        let host = dst.host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host == self.suffix {
            return true;
        }
        host.len() > self.suffix.len()
            && host.ends_with(&self.suffix)
            && host.as_bytes()[host.len() - self.suffix.len() - 1] == b'.'
    }
}

/// Rewrites a host the system resolver would read as a numeric address (`127.1`,
/// `0x7f000001`, `::1%lo`, ...) to its canonical IP, so IP rules see the address
/// that is actually dialed.
fn canonical_numeric_host(dst: &Endpoint) -> Option<Endpoint> {
    let ip = rose_core::address::numeric_host_ip(&dst.host)?;
    let canonical = ip.to_string();
    (canonical != dst.host).then(|| Endpoint::new(canonical, dst.port))
}

fn strip_ipv6_brackets(host: &str) -> &str {
    let trimmed = host.trim();
    trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed)
}

fn normalize_host(host: &str) -> String {
    let stripped = strip_ipv6_brackets(host);
    if let Ok(ip) = stripped.parse::<IpAddr>() {
        let canonical = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        return canonical.to_string();
    }
    stripped.trim_end_matches('.').to_ascii_lowercase()
}

/// Matches an exact destination host (IP or domain, case-insensitive).
///
/// Trailing DNS root dots, IPv6 brackets (`[::1]`), and IPv4-mapped IPv6
/// literals (`::ffff:127.0.0.1`) are normalized before comparison.
#[derive(Clone, Debug)]
pub struct ExactHostRule {
    host: String,
}

impl ExactHostRule {
    pub fn new(host: impl Into<String>) -> Self {
        Self {
            host: normalize_host(&host.into()),
        }
    }
}

impl RouteRule for ExactHostRule {
    fn matches(&self, _ctx: &SessionContext, dst: &Endpoint) -> bool {
        normalize_host(&dst.host) == self.host
    }

    fn needs_ip(&self) -> bool {
        self.host.parse::<IpAddr>().is_ok()
    }

    fn matches_ip(&self, _ctx: &SessionContext, ip: IpAddr, _port: u16) -> bool {
        let canonical = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        canonical.to_string() == self.host
    }
}

/// Matches a destination port or inclusive port range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortRule {
    start: u16,
    end: u16,
}

impl PortRule {
    pub fn exact(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    pub fn range(start: u16, end: u16) -> Self {
        Self {
            start: start.min(end),
            end: start.max(end),
        }
    }
}

impl RouteRule for PortRule {
    fn matches(&self, _ctx: &SessionContext, dst: &Endpoint) -> bool {
        (self.start..=self.end).contains(&dst.port)
    }
}

/// Matches requests authenticated as a specific username in [`SessionContext::user`].
#[derive(Clone, Debug)]
pub struct UserRule {
    user: String,
}

impl UserRule {
    pub fn new(user: impl Into<String>) -> Self {
        Self { user: user.into() }
    }
}

impl RouteRule for UserRule {
    fn matches(&self, ctx: &SessionContext, _dst: &Endpoint) -> bool {
        ctx.user.as_deref() == Some(self.user.as_str())
    }
}

/// Matches literal IP destinations belonging to an IPv4 or IPv6 CIDR prefix.
///
/// Bracketed IPv6 literals (`[::1]`) and IPv4-mapped IPv6 addresses
/// (`::ffff:127.0.0.1`) are normalized so IPv4 reject rules cannot be bypassed
/// via IPv4-mapped IPv6 encodings.
///
/// Note: `CidrRule` inspects only the literal IP in [`Endpoint::host`] and does
/// not inspect post-DNS resolved IPs for domain destinations. To prevent SSRF
/// via DNS rebinding or domain-to-private-IP resolution, pair it with a custom
/// [`Dialer`] that resolves DNS and checks the resulting socket addresses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CidrRule {
    network: IpAddr,
    prefix_len: u8,
}

impl CidrRule {
    pub fn new(network: IpAddr, prefix_len: u8) -> Result<Self> {
        let max = match network {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix_len > max {
            return Err(Error::InvalidConfig(format!(
                "CIDR prefix length {prefix_len} exceeds {max}"
            )));
        }
        Ok(Self {
            network: mask_ip(network, prefix_len),
            prefix_len,
        })
    }

    /// Parses a CIDR string such as `"127.0.0.0/8"` or `"fc00::/7"`.
    pub fn parse(cidr: &str) -> Result<Self> {
        let (ip_str, len_str) = cidr
            .split_once('/')
            .ok_or_else(|| Error::InvalidConfig(format!("invalid CIDR: {cidr}")))?;
        let ip: IpAddr = strip_ipv6_brackets(ip_str)
            .parse()
            .map_err(|_| Error::InvalidConfig(format!("invalid CIDR IP: {ip_str}")))?;
        let prefix_len: u8 = len_str
            .parse()
            .map_err(|_| Error::InvalidConfig(format!("invalid CIDR prefix: {len_str}")))?;
        Self::new(ip, prefix_len)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(target)) => mask_v4(target, self.prefix_len) == net,
            (IpAddr::V4(net), IpAddr::V6(target)) => {
                // IPv4-mapped (::ffff:a.b.c.d) and RFC 6052 well-known NAT64
                // (64:ff9b::a.b.c.d) encodings must not bypass IPv4 rules.
                embedded_ipv4(target).is_some_and(|v4| mask_v4(v4, self.prefix_len) == net)
            }
            (IpAddr::V6(net), IpAddr::V6(target)) => mask_v6(target, self.prefix_len) == net,
            (IpAddr::V6(net), IpAddr::V4(target)) => {
                self.prefix_len >= 96 && mask_v6(target.to_ipv6_mapped(), self.prefix_len) == net
            }
        }
    }
}

impl RouteRule for CidrRule {
    fn matches(&self, _ctx: &SessionContext, dst: &Endpoint) -> bool {
        strip_ipv6_brackets(&dst.host)
            .parse::<IpAddr>()
            .map(|ip| self.contains(ip))
            .unwrap_or(false)
    }

    fn needs_ip(&self) -> bool {
        true
    }

    fn matches_ip(&self, _ctx: &SessionContext, ip: IpAddr, _port: u16) -> bool {
        self.contains(ip)
    }
}

fn embedded_ipv4(v6: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let seg = v6.segments();
    if seg[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        let o = v6.octets();
        return Some(std::net::Ipv4Addr::new(o[12], o[13], o[14], o[15]));
    }
    None
}

fn mask_ip(ip: IpAddr, prefix_len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(mask_v4(v4, prefix_len)),
        IpAddr::V6(v6) => IpAddr::V6(mask_v6(v6, prefix_len)),
    }
}

fn mask_v4(ip: std::net::Ipv4Addr, prefix_len: u8) -> std::net::Ipv4Addr {
    let mask = if prefix_len == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix_len)
    };
    std::net::Ipv4Addr::from(u32::from(ip) & mask)
}

fn mask_v6(ip: std::net::Ipv6Addr, prefix_len: u8) -> std::net::Ipv6Addr {
    let mask = if prefix_len == 0 {
        0u128
    } else {
        !0u128 << (128 - prefix_len)
    };
    std::net::Ipv6Addr::from(u128::from(ip) & mask)
}

/// Matches every destination (useful as an explicit catch-all rule).
#[derive(Clone, Copy, Debug, Default)]
pub struct AnyRule;

impl RouteRule for AnyRule {
    fn matches(&self, _ctx: &SessionContext, _dst: &Endpoint) -> bool {
        true
    }
}

/// Action taken when a [`RouteRule`] matches inside [`RouterDialer`].
#[derive(Clone)]
pub enum RouteAction {
    /// Forward the request through a pluggable outbound [`Dialer`].
    Dial(Arc<dyn Dialer>),
    /// Reject the request with [`rose_core::Error::PolicyDenied`].
    Reject,
}

/// Pluggable routing and ACL [`Dialer`] that can be shared across all Rose inbounds.
///
/// Rules are evaluated in insertion order; the first matching rule decides whether
/// to dispatch to a target [`Dialer`] or reject the destination. Unmatched requests
/// fall back to `default_dialer`.
pub struct RouterDialer {
    rules: Vec<(Box<dyn RouteRule>, RouteAction)>,
    default_dialer: Arc<dyn Dialer>,
    domain_strategy: DomainStrategy,
    dns_timeout: Duration,
    dial_timeout: Option<Duration>,
    dns_cache: rose_core::DnsCache,
}

impl Default for RouterDialer {
    fn default() -> Self {
        Self::new(Arc::new(DefaultDialer::new(None)))
    }
}

enum ResolvedRoute {
    Reject,
    Dial {
        dialer: Arc<dyn Dialer>,
        resolved_addrs: Option<Vec<SocketAddr>>,
    },
}

impl RouterDialer {
    pub fn new(default_dialer: Arc<dyn Dialer>) -> Self {
        Self {
            rules: Vec::new(),
            default_dialer,
            domain_strategy: DomainStrategy::IpIfNonMatch,
            dns_timeout: DEFAULT_DNS_TIMEOUT,
            dial_timeout: None,
            dns_cache: rose_core::DnsCache::default(),
        }
    }

    pub fn with_dns_timeout(mut self, timeout: Duration) -> Self {
        self.dns_timeout = timeout.max(Duration::from_millis(100));
        self
    }

    pub fn with_dial_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.dial_timeout = timeout;
        self
    }

    pub fn with_domain_strategy(mut self, strategy: DomainStrategy) -> Self {
        self.domain_strategy = strategy;
        self
    }

    pub fn set_domain_strategy(&mut self, strategy: DomainStrategy) {
        self.domain_strategy = strategy;
    }

    pub fn with_rule<R: RouteRule>(mut self, rule: R, action: RouteAction) -> Self {
        self.rules.push((Box::new(rule), action));
        self
    }

    pub fn add_rule<R: RouteRule>(&mut self, rule: R, action: RouteAction) {
        self.rules.push((Box::new(rule), action));
    }

    pub fn reject<R: RouteRule>(self, rule: R) -> Self {
        self.with_rule(rule, RouteAction::Reject)
    }

    pub fn route<R: RouteRule>(self, rule: R, dialer: Arc<dyn Dialer>) -> Self {
        self.with_rule(rule, RouteAction::Dial(dialer))
    }

    fn has_ip_rules(&self) -> bool {
        self.rules.iter().any(|(r, _)| r.needs_ip())
    }

    fn resolve_literal_action(&self, ctx: &SessionContext, dst: &Endpoint) -> Option<&RouteAction> {
        let literal_ip = strip_ipv6_brackets(&dst.host).parse::<IpAddr>().ok();
        for (rule, action) in &self.rules {
            if rule.matches(ctx, dst) {
                // As for domains, a domain/port/user Dial rule must never reach an IP
                // that an IP-based Reject rule forbids (SSRF guard).
                if let (RouteAction::Dial(_), Some(ip)) = (action, literal_ip)
                    && !rule.needs_ip()
                    && self.is_ip_rejected_by_any_rule(ctx, dst, ip)
                {
                    return Some(&RouteAction::Reject);
                }
                return Some(action);
            }
        }
        None
    }

    async fn lookup_with_timeout(&self, dst: &Endpoint) -> rose_core::Result<Vec<SocketAddr>> {
        let lookup_timeout = match self.dial_timeout {
            Some(dt) => self.dns_timeout.min(dt),
            None => self.dns_timeout,
        };
        // Cached + single-flight: routing ACL checks for UDP run per datagram.
        self.dns_cache
            .lookup(&dst.host, dst.port, Some(lookup_timeout))
            .await
    }

    fn is_ip_rejected_by_any_rule(&self, ctx: &SessionContext, dst: &Endpoint, ip: IpAddr) -> bool {
        self.rules.iter().any(|(rule, action)| {
            rule.needs_ip()
                && matches!(action, RouteAction::Reject)
                && rule.matches_resolved(ctx, dst, ip)
        })
    }

    /// Resolves `dst` and keeps only addresses not hit by any IP-based Reject rule,
    /// so a non-IP Dial rule can never be used to reach a rejected IP.
    async fn resolve_safe_addrs(
        &self,
        ctx: &SessionContext,
        dst: &Endpoint,
        cached: Option<Vec<SocketAddr>>,
    ) -> rose_core::Result<Option<Vec<SocketAddr>>> {
        let list = match cached {
            Some(list) => list,
            None => self.lookup_with_timeout(dst).await?,
        };
        let safe: Vec<SocketAddr> = list
            .into_iter()
            .filter(|a| !self.is_ip_rejected_by_any_rule(ctx, dst, a.ip()))
            .collect();
        Ok(if safe.is_empty() { None } else { Some(safe) })
    }

    fn has_ip_reject_rules(&self) -> bool {
        self.rules
            .iter()
            .any(|(r, a)| r.needs_ip() && matches!(a, RouteAction::Reject))
    }

    async fn resolve_route(
        &self,
        ctx: &SessionContext,
        dst: &Endpoint,
    ) -> rose_core::Result<ResolvedRoute> {
        let is_literal_ip = strip_ipv6_brackets(&dst.host).parse::<IpAddr>().is_ok();

        // Fast path: literal IP, AsIs strategy, or no IP-based rules configured.
        if is_literal_ip
            || self.domain_strategy == DomainStrategy::AsIs
            || !self.has_ip_rules()
        {
            return Ok(match self.resolve_literal_action(ctx, dst) {
                Some(RouteAction::Reject) => ResolvedRoute::Reject,
                Some(RouteAction::Dial(d)) => ResolvedRoute::Dial {
                    dialer: Arc::clone(d),
                    resolved_addrs: None,
                },
                None => ResolvedRoute::Dial {
                    dialer: Arc::clone(&self.default_dialer),
                    resolved_addrs: None,
                },
            });
        }

        match self.domain_strategy {
            DomainStrategy::AsIs => unreachable!(),
            DomainStrategy::IpIfNonMatch => {
                // Phase 1: evaluate non-IP rules first (domain/port/user rules).
                for (rule, action) in &self.rules {
                    if !rule.needs_ip() && rule.matches(ctx, dst) {
                        return Ok(match action {
                            RouteAction::Reject => ResolvedRoute::Reject,
                            RouteAction::Dial(d) => {
                                // A domain/port/user Dial rule must still never reach an
                                // IP that an IP-based Reject rule forbids (SSRF guard).
                                if !self.has_ip_reject_rules() {
                                    return Ok(ResolvedRoute::Dial {
                                        dialer: Arc::clone(d),
                                        resolved_addrs: None,
                                    });
                                }
                                match self.resolve_safe_addrs(ctx, dst, None).await? {
                                    Some(addrs) => ResolvedRoute::Dial {
                                        dialer: Arc::clone(d),
                                        resolved_addrs: Some(addrs),
                                    },
                                    None => ResolvedRoute::Reject,
                                }
                            }
                        });
                    }
                }
                // Phase 2: resolve DNS once under bounded timeout and evaluate IP rules fail-closed.
                let addrs = self.lookup_with_timeout(dst).await?;
                // Fail-closed: if ANY resolved IP hits a Reject IP rule, deny the connection.
                for (rule, action) in &self.rules {
                    if rule.needs_ip()
                        && matches!(action, RouteAction::Reject)
                        && addrs.iter().any(|a| rule.matches_resolved(ctx, dst, a.ip()))
                    {
                        return Ok(ResolvedRoute::Reject);
                    }
                }
                // Otherwise pick the first matching Dial IP rule (or default dialer) and pin
                // the validated resolved SocketAddrs to prevent DNS rebinding.
                for (rule, action) in &self.rules {
                    if rule.needs_ip()
                        && addrs.iter().any(|a| rule.matches_resolved(ctx, dst, a.ip()))
                    {
                        return Ok(match action {
                            RouteAction::Reject => ResolvedRoute::Reject,
                            RouteAction::Dial(d) => ResolvedRoute::Dial {
                                dialer: Arc::clone(d),
                                resolved_addrs: Some(addrs),
                            },
                        });
                    }
                }
                Ok(ResolvedRoute::Dial {
                    dialer: Arc::clone(&self.default_dialer),
                    resolved_addrs: Some(addrs),
                })
            }
            DomainStrategy::IpOnDemand => {
                let mut resolved_cache: Option<Vec<SocketAddr>> = None;
                for (rule, action) in &self.rules {
                    if !rule.needs_ip() {
                        if rule.matches(ctx, dst) {
                            return Ok(match action {
                                RouteAction::Reject => ResolvedRoute::Reject,
                                RouteAction::Dial(d) => {
                                    // If DNS already happened, never let failover hit any
                                    // IP matched by a Reject rule.
                                    if resolved_cache.is_none() && !self.has_ip_reject_rules() {
                                        return Ok(ResolvedRoute::Dial {
                                            dialer: Arc::clone(d),
                                            resolved_addrs: None,
                                        });
                                    }
                                    match self.resolve_safe_addrs(ctx, dst, resolved_cache).await? {
                                        Some(addrs) => ResolvedRoute::Dial {
                                            dialer: Arc::clone(d),
                                            resolved_addrs: Some(addrs),
                                        },
                                        None => ResolvedRoute::Reject,
                                    }
                                }
                            });
                        }
                        continue;
                    }
                    let addrs = match &resolved_cache {
                        Some(cached) => cached,
                        None => {
                            let list = self.lookup_with_timeout(dst).await?;
                            resolved_cache.insert(list)
                        }
                    };
                    if addrs.iter().any(|a| rule.matches_resolved(ctx, dst, a.ip())) {
                        return Ok(match action {
                            RouteAction::Reject => ResolvedRoute::Reject,
                            RouteAction::Dial(d) => {
                                // Only allow dialing IPs that actually matched this Dial
                                // rule so multi-IP failover can never bypass later Reject rules.
                                let matched_addrs: Vec<SocketAddr> = addrs
                                    .iter()
                                    .copied()
                                    .filter(|a| rule.matches_resolved(ctx, dst, a.ip()))
                                    .collect();
                                if matched_addrs.is_empty() {
                                    return Ok(ResolvedRoute::Reject);
                                }
                                ResolvedRoute::Dial {
                                    dialer: Arc::clone(d),
                                    resolved_addrs: Some(matched_addrs),
                                }
                            }
                        });
                    }
                }
                Ok(ResolvedRoute::Dial {
                    dialer: Arc::clone(&self.default_dialer),
                    resolved_addrs: resolved_cache,
                })
            }
        }
    }
}

impl Dialer for RouterDialer {
    fn connect_tcp<'a>(
        &'a self,
        context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, rose_core::Result<TcpStream>> {
        Box::pin(async move {
            let canonical = canonical_numeric_host(destination);
            let destination = canonical.as_ref().unwrap_or(destination);
            let started = Instant::now();
            match self.resolve_route(context, destination).await? {
                ResolvedRoute::Reject => {
                    Err(rose_core::Error::PolicyDenied(destination.to_string()))
                }
                ResolvedRoute::Dial {
                    dialer,
                    resolved_addrs: None,
                } => dialer.connect_tcp(context, destination).await,
                ResolvedRoute::Dial {
                    dialer,
                    resolved_addrs: Some(addrs),
                } => {
                    let mut last_err = None;
                    for addr in addrs {
                        let remaining = self.dial_timeout.map(|t| t.saturating_sub(started.elapsed()));
                        if matches!(remaining, Some(d) if d.is_zero()) {
                            return Err(rose_core::Error::Io(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "connect timeout exceeded across resolved addresses",
                            )));
                        }
                        let pinned = Endpoint::from(addr);
                        match with_optional_timeout(
                            remaining,
                            dialer.connect_tcp(context, &pinned),
                        )
                        .await
                        {
                            Ok(stream) => return Ok(stream),
                            Err(err) => last_err = Some(err),
                        }
                    }
                    Err(last_err.unwrap_or_else(|| {
                        rose_core::Error::PolicyDenied(destination.to_string())
                    }))
                }
            }
        })
    }

    fn open_session(
        &self,
        context: &SessionContext,
    ) -> rose_core::Result<Option<Arc<dyn rose_core::TrafficHook>>> {
        self.default_dialer.open_session(context)
    }

    fn connect_tcp_metered<'a>(
        &'a self,
        context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, rose_core::Result<rose_core::MeteredTcpStream>> {
        Box::pin(async move {
            let canonical = canonical_numeric_host(destination);
            let destination = canonical.as_ref().unwrap_or(destination);
            let started = Instant::now();
            match self.resolve_route(context, destination).await? {
                ResolvedRoute::Reject => {
                    Err(rose_core::Error::PolicyDenied(destination.to_string()))
                }
                ResolvedRoute::Dial {
                    dialer,
                    resolved_addrs: None,
                } => dialer.connect_tcp_metered(context, destination).await,
                ResolvedRoute::Dial {
                    dialer,
                    resolved_addrs: Some(addrs),
                } => {
                    let mut last_err = None;
                    for addr in addrs {
                        let remaining = self.dial_timeout.map(|t| t.saturating_sub(started.elapsed()));
                        if matches!(remaining, Some(d) if d.is_zero()) {
                            return Err(rose_core::Error::Io(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "connect timeout exceeded across resolved addresses",
                            )));
                        }
                        let pinned = Endpoint::from(addr);
                        match with_optional_timeout(
                            remaining,
                            dialer.connect_tcp_metered(context, &pinned),
                        )
                        .await
                        {
                            Ok(stream) => return Ok(stream),
                            Err(err) => last_err = Some(err),
                        }
                    }
                    Err(last_err.unwrap_or_else(|| {
                        rose_core::Error::PolicyDenied(destination.to_string())
                    }))
                }
            }
        })
    }

    fn record_udp(&self, context: &SessionContext, up_bytes: u64, down_bytes: u64) -> Duration {
        self.default_dialer.record_udp(context, up_bytes, down_bytes)
    }

    fn resolve_udp<'a>(
        &'a self,
        context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, rose_core::Result<Vec<SocketAddr>>> {
        Box::pin(async move {
            let canonical = canonical_numeric_host(destination);
            let destination = canonical.as_ref().unwrap_or(destination);
            match self.resolve_route(context, destination).await? {
                ResolvedRoute::Reject => {
                    Err(rose_core::Error::PolicyDenied(destination.to_string()))
                }
                ResolvedRoute::Dial {
                    dialer,
                    resolved_addrs: None,
                } => dialer.resolve_udp(context, destination).await,
                ResolvedRoute::Dial {
                    dialer,
                    resolved_addrs: Some(addrs),
                } => {
                    // Delegate each pinned literal IP through the inner dialer so
                    // custom policies / HookedDialer audit hooks still run (no extra DNS).
                    let mut out = Vec::with_capacity(addrs.len());
                    let mut last_err = None;
                    for addr in addrs {
                        let pinned = Endpoint::from(addr);
                        match dialer.resolve_udp(context, &pinned).await {
                            Ok(resolved) => out.extend(resolved),
                            Err(err) => last_err = Some(err),
                        }
                    }
                    if out.is_empty() {
                        Err(last_err.unwrap_or_else(|| {
                            rose_core::Error::PolicyDenied(destination.to_string())
                        }))
                    } else {
                        Ok(out)
                    }
                }
            }
        })
    }
}

/// Callback invoked by [`HookedDialer`] before every TCP or UDP dial attempt.
pub type DialHook = Arc<dyn Fn(&SessionContext, &Endpoint, &'static str) + Send + Sync>;

/// Dialer middleware that invokes an observability/audit hook before delegating.
#[derive(Clone)]
pub struct HookedDialer {
    inner: Arc<dyn Dialer>,
    hook: DialHook,
}

impl HookedDialer {
    pub fn new<F>(inner: Arc<dyn Dialer>, hook: F) -> Self
    where
        F: Fn(&SessionContext, &Endpoint, &'static str) + Send + Sync + 'static,
    {
        Self {
            inner,
            hook: Arc::new(hook),
        }
    }
}

impl Dialer for HookedDialer {
    fn connect_tcp<'a>(
        &'a self,
        context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, rose_core::Result<TcpStream>> {
        (self.hook)(context, destination, "tcp");
        self.inner.connect_tcp(context, destination)
    }

    fn open_session(
        &self,
        context: &SessionContext,
    ) -> rose_core::Result<Option<Arc<dyn rose_core::TrafficHook>>> {
        self.inner.open_session(context)
    }

    fn connect_tcp_metered<'a>(
        &'a self,
        context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, rose_core::Result<rose_core::MeteredTcpStream>> {
        (self.hook)(context, destination, "tcp");
        self.inner.connect_tcp_metered(context, destination)
    }

    fn record_udp(&self, context: &SessionContext, up_bytes: u64, down_bytes: u64) -> Duration {
        self.inner.record_udp(context, up_bytes, down_bytes)
    }

    fn resolve_udp<'a>(
        &'a self,
        context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, rose_core::Result<Vec<SocketAddr>>> {
        (self.hook)(context, destination, "udp");
        self.inner.resolve_udp(context, destination)
    }
}
