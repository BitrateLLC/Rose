use crate::{Error, Result};
use rose_core::{BoxFuture, DefaultDialer, Dialer, Endpoint, SessionContext};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::net::TcpStream;

/// Predicate evaluated by [`RouterDialer`] against each outbound request.
pub trait RouteRule: Send + Sync + 'static {
    fn matches(&self, ctx: &SessionContext, dst: &Endpoint) -> bool;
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
            (IpAddr::V4(net), IpAddr::V6(target)) => target
                .to_ipv4_mapped()
                .is_some_and(|v4| mask_v4(v4, self.prefix_len) == net),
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
}

impl Default for RouterDialer {
    fn default() -> Self {
        Self::new(Arc::new(DefaultDialer::new(None)))
    }
}

impl RouterDialer {
    pub fn new(default_dialer: Arc<dyn Dialer>) -> Self {
        Self {
            rules: Vec::new(),
            default_dialer,
        }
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

    fn resolve_action(&self, ctx: &SessionContext, dst: &Endpoint) -> Option<&RouteAction> {
        for (rule, action) in &self.rules {
            if rule.matches(ctx, dst) {
                return Some(action);
            }
        }
        None
    }
}

impl Dialer for RouterDialer {
    fn connect_tcp<'a>(
        &'a self,
        context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, rose_core::Result<TcpStream>> {
        match self.resolve_action(context, destination) {
            Some(RouteAction::Reject) => Box::pin(async move {
                Err(rose_core::Error::PolicyDenied(destination.to_string()))
            }),
            Some(RouteAction::Dial(dialer)) => {
                let dialer = Arc::clone(dialer);
                Box::pin(async move { dialer.connect_tcp(context, destination).await })
            }
            None => self.default_dialer.connect_tcp(context, destination),
        }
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
        match self.resolve_action(context, destination) {
            Some(RouteAction::Reject) => Box::pin(async move {
                Err(rose_core::Error::PolicyDenied(destination.to_string()))
            }),
            Some(RouteAction::Dial(dialer)) => {
                let dialer = Arc::clone(dialer);
                Box::pin(async move { dialer.connect_tcp_metered(context, destination).await })
            }
            None => self.default_dialer.connect_tcp_metered(context, destination),
        }
    }

    fn record_udp(&self, context: &SessionContext, up_bytes: u64, down_bytes: u64) {
        self.default_dialer.record_udp(context, up_bytes, down_bytes);
    }

    fn resolve_udp<'a>(
        &'a self,
        context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, rose_core::Result<Vec<SocketAddr>>> {
        match self.resolve_action(context, destination) {
            Some(RouteAction::Reject) => Box::pin(async move {
                Err(rose_core::Error::PolicyDenied(destination.to_string()))
            }),
            Some(RouteAction::Dial(dialer)) => {
                let dialer = Arc::clone(dialer);
                Box::pin(async move { dialer.resolve_udp(context, destination).await })
            }
            None => self.default_dialer.resolve_udp(context, destination),
        }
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

    fn record_udp(&self, context: &SessionContext, up_bytes: u64, down_bytes: u64) {
        self.inner.record_udp(context, up_bytes, down_bytes);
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
