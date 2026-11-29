//! Per-node and per-user traffic accounting, online IP tracking, device limits,
//! token-bucket bandwidth limiting, and Linux host system telemetry.

use rose_core::{BoxFuture, Dialer, Endpoint, Error as CoreError, SessionContext, TrafficHook};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

/// Per-user runtime policy enforced by [`NodeAccountingDialer`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UserPolicy {
    /// Maximum bandwidth in bytes per second (`0` = unlimited).
    pub speed_limit_bps: u64,
    /// Maximum concurrent distinct client IPs (`0` = unlimited).
    pub device_limit: usize,
}

struct TokenBucket {
    bytes_per_sec: f64,
    burst: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(bytes_per_sec: u64) -> Self {
        let bps = bytes_per_sec as f64;
        let burst = (bps * 0.25).max(16_384.0);
        Self {
            bytes_per_sec: bps,
            burst,
            tokens: burst,
            last_refill: Instant::now(),
        }
    }

    fn reserve(&mut self, bytes: usize) -> Duration {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.bytes_per_sec).min(self.burst);
        self.tokens -= bytes as f64;
        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            let wait_secs = (-self.tokens / self.bytes_per_sec).min(1.0);
            Duration::from_secs_f64(wait_secs)
        }
    }
}

const UDP_IP_ACTIVE_TTL: Duration = Duration::from_secs(60);

struct UserMetrics {
    up: AtomicU64,
    down: AtomicU64,
    active_conns: AtomicUsize,
    online_ips: Mutex<HashMap<IpAddr, usize>>,
    recent_udp_ips: Mutex<HashMap<IpAddr, Instant>>,
    policy: Mutex<UserPolicy>,
    uplink_bucket: Mutex<Option<TokenBucket>>,
    downlink_bucket: Mutex<Option<TokenBucket>>,
}

impl UserMetrics {
    fn new(policy: UserPolicy) -> Self {
        let up_bucket = (policy.speed_limit_bps > 0).then(|| TokenBucket::new(policy.speed_limit_bps));
        let down_bucket = (policy.speed_limit_bps > 0).then(|| TokenBucket::new(policy.speed_limit_bps));
        Self {
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            active_conns: AtomicUsize::new(0),
            online_ips: Mutex::new(HashMap::new()),
            recent_udp_ips: Mutex::new(HashMap::new()),
            policy: Mutex::new(policy),
            uplink_bucket: Mutex::new(up_bucket),
            downlink_bucket: Mutex::new(down_bucket),
        }
    }

    fn set_policy(&self, policy: UserPolicy) {
        let mut guard = self.policy.lock().unwrap_or_else(|e| e.into_inner());
        if *guard == policy {
            return;
        }
        *guard = policy;
        drop(guard);
        *self.uplink_bucket.lock().unwrap_or_else(|e| e.into_inner()) =
            (policy.speed_limit_bps > 0).then(|| TokenBucket::new(policy.speed_limit_bps));
        *self.downlink_bucket.lock().unwrap_or_else(|e| e.into_inner()) =
            (policy.speed_limit_bps > 0).then(|| TokenBucket::new(policy.speed_limit_bps));
    }

    fn prune_udp_ips(udp_ips: &mut HashMap<IpAddr, Instant>, now: Instant) {
        udp_ips.retain(|_, seen| now.saturating_duration_since(*seen) < UDP_IP_ACTIVE_TTL);
    }

    fn try_acquire_ip(&self, ip: Option<IpAddr>) -> rose_core::Result<()> {
        let device_limit = self.policy.lock().unwrap_or_else(|e| e.into_inner()).device_limit;
        if let Some(ip) = ip {
            let mut ips = self.online_ips.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(count) = ips.get_mut(&ip) {
                *count += 1;
                return Ok(());
            }
            if device_limit > 0 {
                let mut udp_ips = self.recent_udp_ips.lock().unwrap_or_else(|e| e.into_inner());
                Self::prune_udp_ips(&mut udp_ips, Instant::now());
                let mut distinct: BTreeSet<IpAddr> = ips.keys().copied().collect();
                distinct.extend(udp_ips.keys().copied());
                if !distinct.contains(&ip) && distinct.len() >= device_limit {
                    return Err(CoreError::PolicyDenied(format!(
                        "device limit ({device_limit}) exceeded"
                    )));
                }
            }
            ips.insert(ip, 1);
        }
        Ok(())
    }

    fn try_touch_udp_ip(&self, ip: Option<IpAddr>) -> rose_core::Result<()> {
        let Some(ip) = ip else { return Ok(()) };
        let device_limit = self.policy.lock().unwrap_or_else(|e| e.into_inner()).device_limit;
        let now = Instant::now();
        let tcp_ips = self.online_ips.lock().unwrap_or_else(|e| e.into_inner());
        let mut udp_ips = self.recent_udp_ips.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_udp_ips(&mut udp_ips, now);
        if device_limit > 0 && !tcp_ips.contains_key(&ip) && !udp_ips.contains_key(&ip) {
            let mut distinct: BTreeSet<IpAddr> = tcp_ips.keys().copied().collect();
            distinct.extend(udp_ips.keys().copied());
            if distinct.len() >= device_limit {
                return Err(CoreError::PolicyDenied(format!(
                    "device limit ({device_limit}) exceeded"
                )));
            }
        }
        udp_ips.insert(ip, now);
        Ok(())
    }

    fn release_ip(&self, ip: Option<IpAddr>) {
        if let Some(ip) = ip {
            let mut ips = self.online_ips.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(count) = ips.get_mut(&ip) {
                if *count <= 1 {
                    ips.remove(&ip);
                } else {
                    *count -= 1;
                }
            }
        }
    }

    fn snapshot_online_ips(&self) -> Vec<String> {
        let tcp_ips = self.online_ips.lock().unwrap_or_else(|e| e.into_inner());
        let mut udp_ips = self.recent_udp_ips.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_udp_ips(&mut udp_ips, Instant::now());
        let mut sorted: BTreeSet<String> = tcp_ips.keys().map(ToString::to_string).collect();
        sorted.extend(udp_ips.keys().map(ToString::to_string));
        sorted.into_iter().collect()
    }
}

/// Snapshot of a single user's traffic delta and online IPs since the last report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UserTrafficDelta {
    pub user: String,
    pub up: u64,
    pub down: u64,
    pub active_conns: usize,
    pub online_ips: Vec<String>,
}

/// Snapshot of a single node's traffic delta, status, and active users since the last report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeMetricsDelta {
    pub node_id: u64,
    pub tag: String,
    pub status: String,
    pub error: Option<String>,
    pub total_up: u64,
    pub total_down: u64,
    pub active_conns: usize,
    pub total_conns: u64,
    pub users: Vec<UserTrafficDelta>,
}

/// Lock-free atomic metrics collector for a single managed node.
pub struct NodeMetrics {
    pub node_id: u64,
    pub tag: String,
    total_up: AtomicU64,
    total_down: AtomicU64,
    active_conns: AtomicUsize,
    total_conns: AtomicU64,
    users: RwLock<HashMap<String, Arc<UserMetrics>>>,
    policies: RwLock<HashMap<String, UserPolicy>>,
}

impl NodeMetrics {
    pub fn new(node_id: u64, tag: impl Into<String>) -> Self {
        Self {
            node_id,
            tag: tag.into(),
            total_up: AtomicU64::new(0),
            total_down: AtomicU64::new(0),
            active_conns: AtomicUsize::new(0),
            total_conns: AtomicU64::new(0),
            users: RwLock::new(HashMap::new()),
            policies: RwLock::new(HashMap::new()),
        }
    }

    /// Replaces the per-user policy map (speed limits & device limits) atomically.
    pub fn update_policies(&self, new_policies: HashMap<String, UserPolicy>) {
        {
            let mut guard = self.policies.write().unwrap_or_else(|e| e.into_inner());
            *guard = new_policies.clone();
        }
        let users = self.users.read().unwrap_or_else(|e| e.into_inner());
        for (name, metrics) in users.iter() {
            let pol = new_policies.get(name).copied().unwrap_or_default();
            metrics.set_policy(pol);
        }
    }

    fn get_or_create_user(&self, user: &str) -> Arc<UserMetrics> {
        if let Some(existing) = self
            .users
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(user)
            .cloned()
        {
            return existing;
        }
        let policy = self
            .policies
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(user)
            .copied()
            .unwrap_or_default();
        let mut map = self.users.write().unwrap_or_else(|e| e.into_inner());
        map.entry(user.to_owned())
            .or_insert_with(|| Arc::new(UserMetrics::new(policy)))
            .clone()
    }

    pub fn open_session(
        self: &Arc<Self>,
        ctx: &SessionContext,
    ) -> rose_core::Result<Arc<dyn TrafficHook>> {
        let peer_ip = ctx.peer.map(|s| canonical_ip(s.ip()));
        let user_metrics = match ctx.user.as_deref() {
            Some(name) if !name.is_empty() => {
                let um = self.get_or_create_user(name);
                um.try_acquire_ip(peer_ip)?;
                um.active_conns.fetch_add(1, Ordering::Relaxed);
                Some(um)
            }
            _ => None,
        };
        self.active_conns.fetch_add(1, Ordering::Relaxed);
        self.total_conns.fetch_add(1, Ordering::Relaxed);
        Ok(Arc::new(SessionTrafficHook {
            node: Arc::clone(self),
            user: user_metrics,
            peer_ip,
        }))
    }

    pub fn check_udp_device(&self, ctx: &SessionContext) -> rose_core::Result<()> {
        if let Some(name) = ctx.user.as_deref()
            && !name.is_empty()
        {
            let peer_ip = ctx.peer.map(|s| canonical_ip(s.ip()));
            let um = self.get_or_create_user(name);
            um.try_touch_udp_ip(peer_ip)?;
        }
        Ok(())
    }

    pub fn record_udp(&self, ctx: &SessionContext, up_bytes: u64, down_bytes: u64) {
        if up_bytes > 0 {
            self.total_up.fetch_add(up_bytes, Ordering::Relaxed);
        }
        if down_bytes > 0 {
            self.total_down.fetch_add(down_bytes, Ordering::Relaxed);
        }
        if let Some(name) = ctx.user.as_deref()
            && !name.is_empty()
        {
            let um = self.get_or_create_user(name);
            if up_bytes > 0 {
                um.up.fetch_add(up_bytes, Ordering::Relaxed);
            }
            if down_bytes > 0 {
                um.down.fetch_add(down_bytes, Ordering::Relaxed);
            }
            if let Some(peer) = ctx.peer {
                let _ = um.try_touch_udp_ip(Some(canonical_ip(peer.ip())));
            }
        }
    }

    /// Atomically swaps out traffic deltas since the last call and snapshots online IPs.
    pub fn take_delta(&self, status: impl Into<String>, error: Option<String>) -> NodeMetricsDelta {
        let total_up = self.total_up.swap(0, Ordering::AcqRel);
        let total_down = self.total_down.swap(0, Ordering::AcqRel);
        let active_conns = self.active_conns.load(Ordering::Relaxed);
        let total_conns = self.total_conns.load(Ordering::Relaxed);

        let mut user_deltas = Vec::new();
        let mut stale_users = Vec::new();
        {
            let users = self.users.read().unwrap_or_else(|e| e.into_inner());
            for (name, um) in users.iter() {
                let up = um.up.swap(0, Ordering::AcqRel);
                let down = um.down.swap(0, Ordering::AcqRel);
                let active = um.active_conns.load(Ordering::Relaxed);
                let online_ips = um.snapshot_online_ips();
                if up > 0 || down > 0 || active > 0 || !online_ips.is_empty() {
                    user_deltas.push(UserTrafficDelta {
                        user: name.clone(),
                        up,
                        down,
                        active_conns: active,
                        online_ips,
                    });
                } else {
                    stale_users.push(name.clone());
                }
            }
        }
        if !stale_users.is_empty() {
            let mut users = self.users.write().unwrap_or_else(|e| e.into_inner());
            for name in stale_users {
                if let Some(um) = users.get(&name)
                    && um.up.load(Ordering::Relaxed) == 0
                    && um.down.load(Ordering::Relaxed) == 0
                    && um.active_conns.load(Ordering::Relaxed) == 0
                {
                    users.remove(&name);
                }
            }
        }
        user_deltas.sort_by(|a, b| a.user.cmp(&b.user));

        NodeMetricsDelta {
            node_id: self.node_id,
            tag: self.tag.clone(),
            status: status.into(),
            error,
            total_up,
            total_down,
            active_conns,
            total_conns,
            users: user_deltas,
        }
    }

    /// Re-credits an unacknowledged traffic delta back into the live counters so
    /// no traffic bytes are lost when a report fails or times out.
    pub fn rollback_delta(&self, delta: &NodeMetricsDelta) {
        if delta.total_up > 0 {
            self.total_up.fetch_add(delta.total_up, Ordering::Relaxed);
        }
        if delta.total_down > 0 {
            self.total_down.fetch_add(delta.total_down, Ordering::Relaxed);
        }
        for ud in &delta.users {
            if ud.up > 0 || ud.down > 0 {
                let um = self.get_or_create_user(&ud.user);
                if ud.up > 0 {
                    um.up.fetch_add(ud.up, Ordering::Relaxed);
                }
                if ud.down > 0 {
                    um.down.fetch_add(ud.down, Ordering::Relaxed);
                }
            }
        }
    }
}

struct SessionTrafficHook {
    node: Arc<NodeMetrics>,
    user: Option<Arc<UserMetrics>>,
    peer_ip: Option<IpAddr>,
}

impl TrafficHook for SessionTrafficHook {
    fn on_uplink(&self, bytes: u64) {
        self.node.total_up.fetch_add(bytes, Ordering::Relaxed);
        if let Some(user) = &self.user {
            user.up.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    fn on_downlink(&self, bytes: u64) {
        self.node.total_down.fetch_add(bytes, Ordering::Relaxed);
        if let Some(user) = &self.user {
            user.down.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    fn reserve_uplink(&self, bytes: usize) -> Duration {
        if let Some(user) = &self.user
            && let Some(bucket) = user
                .uplink_bucket
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_mut()
        {
            return bucket.reserve(bytes);
        }
        Duration::ZERO
    }

    fn reserve_downlink(&self, bytes: usize) -> Duration {
        if let Some(user) = &self.user
            && let Some(bucket) = user
                .downlink_bucket
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_mut()
        {
            return bucket.reserve(bytes);
        }
        Duration::ZERO
    }

    fn on_close(&self) {
        self.node.active_conns.fetch_sub(1, Ordering::Relaxed);
        if let Some(user) = &self.user {
            user.active_conns.fetch_sub(1, Ordering::Relaxed);
            user.release_ip(self.peer_ip);
        }
    }
}

/// [`Dialer`] wrapper attached per node by `rose-agent` to enforce user policies
/// (device limit, speed limit) and record TCP/UDP traffic into [`NodeMetrics`].
pub struct NodeAccountingDialer {
    inner: Arc<dyn Dialer>,
    metrics: Arc<NodeMetrics>,
}

impl NodeAccountingDialer {
    pub fn new(inner: Arc<dyn Dialer>, metrics: Arc<NodeMetrics>) -> Self {
        Self { inner, metrics }
    }

    pub fn metrics(&self) -> &Arc<NodeMetrics> {
        &self.metrics
    }
}

impl Dialer for NodeAccountingDialer {
    fn connect_tcp<'a>(
        &'a self,
        context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, rose_core::Result<TcpStream>> {
        self.inner.connect_tcp(context, destination)
    }

    fn open_session(&self, context: &SessionContext) -> rose_core::Result<Option<Arc<dyn TrafficHook>>> {
        let hook = self.metrics.open_session(context)?;
        Ok(Some(hook))
    }

    fn record_udp(&self, context: &SessionContext, up_bytes: u64, down_bytes: u64) {
        self.metrics.record_udp(context, up_bytes, down_bytes);
        self.inner.record_udp(context, up_bytes, down_bytes);
    }

    fn resolve_udp<'a>(
        &'a self,
        context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, rose_core::Result<Vec<SocketAddr>>> {
        if let Err(err) = self.metrics.check_udp_device(context) {
            return Box::pin(async move { Err(err) });
        }
        self.inner.resolve_udp(context, destination)
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Lightweight host system telemetry collected without external crates.
#[derive(Clone, Debug, Default)]
pub struct SystemStats {
    pub uptime_secs: u64,
    pub os: &'static str,
    pub arch: &'static str,
    pub load_1m: Option<f64>,
    pub mem_total_kb: Option<u64>,
    pub mem_avail_kb: Option<u64>,
}

impl SystemStats {
    pub fn collect(started_at: Instant) -> Self {
        #[allow(unused_mut)]
        let mut stats = Self {
            uptime_secs: started_at.elapsed().as_secs(),
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            load_1m: None,
            mem_total_kb: None,
            mem_avail_kb: None,
        };
        #[cfg(target_os = "linux")]
        {
            if let Ok(loadavg) = std::fs::read_to_string("/proc/loadavg")
                && let Some(first) = loadavg.split_whitespace().next()
            {
                stats.load_1m = first.parse::<f64>().ok();
            }
            if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
                for line in meminfo.lines() {
                    if let Some(rest) = line.strip_prefix("MemTotal:") {
                        stats.mem_total_kb = rest
                            .split_whitespace()
                            .next()
                            .and_then(|v| v.parse::<u64>().ok());
                    } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                        stats.mem_avail_kb = rest
                            .split_whitespace()
                            .next()
                            .and_then(|v| v.parse::<u64>().ok());
                    }
                }
            }
        }
        stats
    }
}
