//! Per-node and per-user traffic accounting, online IP tracking, device limits,
//! token-bucket bandwidth limiting, and Linux host system telemetry.

use rose_core::{BoxFuture, Dialer, Endpoint, Error as CoreError, SessionContext, TrafficHook};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::task::Waker;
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
        let burst = (bps * 0.25).clamp(1024.0, 65_536.0).min(bps.max(1024.0));
        Self {
            bytes_per_sec: bps,
            burst,
            tokens: burst,
            last_refill: Instant::now(),
        }
    }

    fn reserve(&mut self, bytes: usize) -> Duration {
        const MAX_WAIT_SECS: f64 = 30.0;
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.bytes_per_sec).min(self.burst);
        self.tokens -= bytes as f64;
        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            let max_debt = self.bytes_per_sec * MAX_WAIT_SECS;
            if -self.tokens > max_debt {
                self.tokens = -max_debt;
            }
            let wait_secs = (-self.tokens / self.bytes_per_sec).min(MAX_WAIT_SECS);
            Duration::from_secs_f64(wait_secs)
        }
    }
}

const UDP_IP_ACTIVE_TTL: Duration = Duration::from_secs(60);
/// Upper bound on remembered revoked user names (cleared wholesale beyond this).
const MAX_REVOKED_NAMES: usize = 65_536;

/// Wakers of one session's metered stream halves, woken when its user is revoked.
#[derive(Default)]
struct SessionWakers {
    read: Mutex<Option<Waker>>,
    write: Mutex<Option<Waker>>,
}

impl SessionWakers {
    fn register(&self, read: bool, waker: &Waker) {
        let slot = if read { &self.read } else { &self.write };
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.as_ref().is_some_and(|w| w.will_wake(waker)) {
            *guard = Some(waker.clone());
        }
    }

    fn wake(&self) {
        for slot in [&self.read, &self.write] {
            if let Some(waker) = slot.lock().unwrap_or_else(|e| e.into_inner()).take() {
                waker.wake();
            }
        }
    }
}

struct UserMetrics {
    up: AtomicU64,
    down: AtomicU64,
    active_conns: AtomicUsize,
    online_ips: Mutex<HashMap<IpAddr, usize>>,
    recent_udp_ips: Mutex<HashMap<IpAddr, Instant>>,
    policy: Mutex<UserPolicy>,
    uplink_bucket: Mutex<Option<TokenBucket>>,
    downlink_bucket: Mutex<Option<TokenBucket>>,
    /// Set when the panel removes this user: established sessions are torn down on
    /// their next read/write and new sessions / UDP datagrams are denied.
    revoked: AtomicBool,
    /// Live sessions of this user, woken on revocation (dead entries pruned lazily).
    sessions: Mutex<Vec<Weak<SessionWakers>>>,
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
            revoked: AtomicBool::new(false),
            sessions: Mutex::new(Vec::new()),
        }
    }

    fn track_session(&self, wakers: &Arc<SessionWakers>) {
        let mut list = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if list.len() == list.capacity() {
            list.retain(|w| w.strong_count() > 0);
        }
        list.push(Arc::downgrade(wakers));
    }

    /// Marks the user revoked and immediately wakes every parked session so its
    /// relays observe the revocation and tear down (like V2bX `LinkManager::CloseAll`).
    fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
        let live: Vec<Arc<SessionWakers>> = {
            let mut list = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            list.retain(|w| w.strong_count() > 0);
            list.iter().filter_map(Weak::upgrade).collect()
        };
        for session in live {
            session.wake();
        }
    }

    fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    fn ensure_not_revoked(&self) -> rose_core::Result<()> {
        if self.is_revoked() {
            return Err(CoreError::PolicyDenied("user has been removed".into()));
        }
        Ok(())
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
    /// User names the panel currently lists for this node (see [`NodeMetrics::sync_users`]).
    known_users: RwLock<Option<HashSet<String>>>,
    /// Names removed by the panel and not re-added; applied to metrics entries created later.
    revoked_names: RwLock<HashSet<String>>,
    /// Set when the node itself is deleted: every session (named or anonymous) is torn
    /// down and no new session or datagram is admitted, even for users created later.
    revoked: AtomicBool,
    /// Live sessions without a user name, woken when the node is revoked.
    anon_sessions: Mutex<Vec<Weak<SessionWakers>>>,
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
            known_users: RwLock::new(None),
            revoked_names: RwLock::new(HashSet::new()),
            revoked: AtomicBool::new(false),
            anon_sessions: Mutex::new(Vec::new()),
        }
    }

    fn ensure_node_not_revoked(&self) -> rose_core::Result<()> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(CoreError::PolicyDenied("node has been removed".into()));
        }
        Ok(())
    }

    /// Synchronizes the set of user names the panel currently lists for this node.
    ///
    /// Users present in the previous set but absent now are revoked: their already
    /// established TCP sessions fail on the next read/write, and new sessions or UDP
    /// datagrams are denied. Only names previously listed can be revoked, so users the
    /// protocol names implicitly (e.g. an unnamed default user) are never affected.
    /// Re-adding a name lifts its revocation.
    pub fn sync_users(&self, names: HashSet<String>) {
        let removed: Vec<String> = {
            let mut known = self.known_users.write().unwrap_or_else(|e| e.into_inner());
            let removed = known
                .as_ref()
                .map(|prev| prev.difference(&names).cloned().collect())
                .unwrap_or_default();
            *known = Some(names.clone());
            removed
        };
        {
            let mut revoked = self.revoked_names.write().unwrap_or_else(|e| e.into_inner());
            revoked.retain(|n| !names.contains(n));
            if revoked.len().saturating_add(removed.len()) > MAX_REVOKED_NAMES {
                revoked.clear();
            }
            revoked.extend(removed.iter().cloned());
        }
        let users = self.users.read().unwrap_or_else(|e| e.into_inner());
        for name in &names {
            if let Some(um) = users.get(name) {
                um.revoked.store(false, Ordering::Release);
            }
        }
        for name in &removed {
            if let Some(um) = users.get(name) {
                um.revoke();
            }
        }
    }

    /// Revokes every user session of this node (used when the node is deleted outright,
    /// as opposed to recreated): established sessions fail on their next read/write
    /// instead of running on indefinitely after the panel removed the node.
    ///
    /// The revocation is node-wide and permanent: anonymous sessions are torn down too,
    /// and sessions opened later (e.g. new streams on a still-open H2/gRPC connection)
    /// are refused even if their user entry was pruned and would be recreated.
    pub fn revoke_all(&self) {
        self.revoked.store(true, Ordering::Release);
        {
            let users = self.users.read().unwrap_or_else(|e| e.into_inner());
            for um in users.values() {
                um.revoke();
            }
        }
        let anon: Vec<Arc<SessionWakers>> = {
            let mut list = self.anon_sessions.lock().unwrap_or_else(|e| e.into_inner());
            let live = list.iter().filter_map(Weak::upgrade).collect();
            list.clear();
            live
        };
        for session in anon {
            session.wake();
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
        // Read policy / revocation while holding the users write lock: `sync_users` and
        // `update_policies` publish their new state first and then walk `users`, so
        // either they see this entry or we see their state; reading before taking the
        // lock could create an un-revoked (or stale-policy) entry after a revocation.
        // (Neither of them holds `policies` / `revoked_names` while locking `users`, so
        // this order cannot deadlock.)
        let mut map = self.users.write().unwrap_or_else(|e| e.into_inner());
        map.entry(user.to_owned())
            .or_insert_with(|| {
                let policy = self
                    .policies
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(user)
                    .copied()
                    .unwrap_or_default();
                let revoked = self
                    .revoked_names
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains(user);
                let um = UserMetrics::new(policy);
                um.revoked.store(revoked, Ordering::Release);
                Arc::new(um)
            })
            .clone()
    }

    pub fn open_session(
        self: &Arc<Self>,
        ctx: &SessionContext,
    ) -> rose_core::Result<Arc<dyn TrafficHook>> {
        self.ensure_node_not_revoked()?;
        let peer_ip = ctx.peer.map(|s| canonical_ip(s.ip()));
        let user_metrics = match ctx.user.as_deref() {
            Some(name) if !name.is_empty() => {
                let um = self.get_or_create_user(name);
                um.ensure_not_revoked()?;
                um.try_acquire_ip(peer_ip)?;
                um.active_conns.fetch_add(1, Ordering::Relaxed);
                Some(um)
            }
            _ => None,
        };
        self.active_conns.fetch_add(1, Ordering::Relaxed);
        self.total_conns.fetch_add(1, Ordering::Relaxed);
        let wakers = Arc::new(SessionWakers::default());
        if let Some(um) = &user_metrics {
            um.track_session(&wakers);
        } else {
            let mut list = self.anon_sessions.lock().unwrap_or_else(|e| e.into_inner());
            if list.len() == list.capacity() {
                list.retain(|w| w.strong_count() > 0);
            }
            list.push(Arc::downgrade(&wakers));
        }
        // Close the race with a concurrent `revoke_all` that ran before we registered.
        if self.revoked.load(Ordering::Acquire) {
            wakers.wake();
        }
        Ok(Arc::new(SessionTrafficHook {
            node: Arc::clone(self),
            user: user_metrics,
            peer_ip,
            wakers,
        }))
    }

    pub fn check_udp_device(&self, ctx: &SessionContext) -> rose_core::Result<()> {
        self.ensure_node_not_revoked()?;
        if let Some(name) = ctx.user.as_deref()
            && !name.is_empty()
        {
            let peer_ip = ctx.peer.map(|s| canonical_ip(s.ip()));
            let um = self.get_or_create_user(name);
            um.ensure_not_revoked()?;
            um.try_touch_udp_ip(peer_ip)?;
        }
        Ok(())
    }

    /// Records UDP traffic and returns the per-user rate-limit delay the relay should
    /// wait before forwarding more datagrams (the same token buckets as TCP, so a
    /// user's speed limit covers TCP and UDP together).
    pub fn record_udp(&self, ctx: &SessionContext, up_bytes: u64, down_bytes: u64) -> Duration {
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
            let mut delay = Duration::ZERO;
            if up_bytes > 0
                && let Some(bucket) = um
                    .uplink_bucket
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_mut()
            {
                delay = delay.max(bucket.reserve(usize::try_from(up_bytes).unwrap_or(usize::MAX)));
            }
            if down_bytes > 0
                && let Some(bucket) = um
                    .downlink_bucket
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_mut()
            {
                delay =
                    delay.max(bucket.reserve(usize::try_from(down_bytes).unwrap_or(usize::MAX)));
            }
            return delay;
        }
        Duration::ZERO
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
                // `strong_count == 1` (only the map holds it) closes the race where a
                // concurrent `open_session`/`record_udp` already cloned this entry via
                // `get_or_create_user` but has not yet bumped its counters: removing
                // it then would orphan that session's traffic (never reported) and
                // split its online IPs across two entries (device-limit bypass).
                // New clones require the map lock we hold, so the check is race-free.
                if let Some(um) = users.get(&name)
                    && Arc::strong_count(um) == 1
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
    wakers: Arc<SessionWakers>,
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

    fn is_revoked(&self) -> bool {
        self.node.revoked.load(Ordering::Acquire) || self.user.as_ref().is_some_and(|u| u.is_revoked())
    }

    fn register_revoke_waker(&self, read: bool, waker: &Waker) {
        self.wakers.register(read, waker);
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

    fn record_udp(&self, context: &SessionContext, up_bytes: u64, down_bytes: u64) -> Duration {
        let own = self.metrics.record_udp(context, up_bytes, down_bytes);
        own.max(self.inner.record_udp(context, up_bytes, down_bytes))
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

pub use crate::host::{HostCollector, HostInfo, SystemStats};

#[cfg(test)]
mod race_tests {
    use super::*;

    #[test]
    fn take_delta_keeps_user_entry_that_is_concurrently_referenced() {
        let node = Arc::new(NodeMetrics::new(1, "n"));
        // Seed an idle entry for "alice" (as if a previous session had ended).
        let _ = node.get_or_create_user("alice");

        // Simulate `open_session` having cloned the entry but not yet bumped counters.
        let in_flight = node.get_or_create_user("alice");
        let _ = node.take_delta("ok", None);
        assert!(
            Arc::ptr_eq(&in_flight, &node.get_or_create_user("alice")),
            "referenced user entry must not be evicted by take_delta"
        );

        // Once the in-flight reference is gone, the idle entry is evicted as before.
        drop(in_flight);
        let before = node.get_or_create_user("alice");
        drop(before);
        let _ = node.take_delta("ok", None);
        assert!(node.users.read().unwrap().get("alice").is_none());
    }

    #[test]
    fn traffic_recorded_through_racing_session_is_reported() {
        let node = Arc::new(NodeMetrics::new(1, "n"));
        let _ = node.get_or_create_user("bob");
        let ctx = SessionContext {
            peer: Some("203.0.113.7:4000".parse().unwrap()),
            user: Some("bob".into()),
        };
        let um = node.get_or_create_user("bob");
        let _ = node.take_delta("ok", None); // reporter runs mid-open_session
        drop(um);
        let hook = node.open_session(&ctx).unwrap();
        hook.on_uplink(1234);
        let delta = node.take_delta("ok", None);
        let bob = delta.users.iter().find(|u| u.user == "bob").unwrap();
        assert_eq!(bob.up, 1234);
        hook.on_close();
    }
}

#[cfg(test)]
mod revoke_tests {
    use super::*;
    use rose_core::MeteredTcpStream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn ctx(user: &str) -> SessionContext {
        SessionContext {
            peer: Some("198.51.100.7:4000".parse().unwrap()),
            user: Some(user.to_owned()),
        }
    }

    fn names(list: &[&str]) -> HashSet<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn deleting_node_revokes_every_session() {
        let metrics = Arc::new(NodeMetrics::new(1, "n"));
        metrics.sync_users(names(&["alice", "bob"]));
        let alice = metrics.open_session(&ctx("alice")).unwrap();
        let bob = metrics.open_session(&ctx("bob")).unwrap();
        let anon = metrics.open_session(&SessionContext::default()).unwrap();
        metrics.revoke_all();
        assert!(alice.is_revoked() && bob.is_revoked());
        assert!(anon.is_revoked(), "anonymous sessions must be revoked with the node");

        // Pruned/unknown users and anonymous sessions cannot open new sessions afterwards.
        drop(metrics.take_delta("stopped", None));
        assert!(metrics.open_session(&ctx("alice")).is_err());
        assert!(metrics.open_session(&ctx("carol")).is_err());
        assert!(metrics.open_session(&SessionContext::default()).is_err());
        assert!(metrics.check_udp_device(&ctx("carol")).is_err());
    }

    #[tokio::test]
    async fn removed_user_sessions_are_torn_down() {
        let metrics = Arc::new(NodeMetrics::new(1, "n"));
        metrics.sync_users(names(&["alice", "bob"]));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.write_all(b"before").await.unwrap();
            let mut buf = [0u8; 16];
            let _ = sock.read(&mut buf).await;
        });

        let alice_hook = metrics.open_session(&ctx("alice")).unwrap();
        let bob_hook = metrics.open_session(&ctx("bob")).unwrap();
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut stream = MeteredTcpStream::new(tcp, Some(Arc::clone(&alice_hook)));
        let mut buf = [0u8; 6];
        stream.read_exact(&mut buf).await.unwrap();

        // Panel removes alice: her live stream fails on the next I/O.
        metrics.sync_users(names(&["bob"]));
        assert!(alice_hook.is_revoked());
        assert!(!bob_hook.is_revoked());
        let err = stream.write_all(b"after").await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionAborted);
        let err = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionAborted);

        // New TCP sessions and UDP datagrams are denied while revoked.
        assert!(metrics.open_session(&ctx("alice")).is_err());
        assert!(metrics.check_udp_device(&ctx("alice")).is_err());
        assert!(metrics.open_session(&ctx("bob")).is_ok());

        // Re-adding lifts the revocation.
        metrics.sync_users(names(&["alice", "bob"]));
        assert!(!alice_hook.is_revoked());
        assert!(metrics.open_session(&ctx("alice")).is_ok());

        drop(stream);
        server.abort();
    }

    /// A completely idle relay (parked on read, no traffic) must be torn down as soon
    /// as its user is removed, not on some later I/O.
    #[tokio::test]
    async fn idle_session_is_kicked_immediately() {
        let metrics = Arc::new(NodeMetrics::new(1, "n"));
        metrics.sync_users(names(&["alice"]));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });

        let hook = metrics.open_session(&ctx("alice")).unwrap();
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut read_half, _write_half) = MeteredTcpStream::new(tcp, Some(hook)).into_split();
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 16];
            read_half.read(&mut buf).await
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!reader.is_finished(), "read should be parked while idle");

        metrics.sync_users(names(&[]));
        let res = tokio::time::timeout(Duration::from_secs(1), reader)
            .await
            .expect("idle session was not kicked promptly")
            .unwrap();
        assert_eq!(res.unwrap_err().kind(), std::io::ErrorKind::ConnectionAborted);
        server.abort();
    }

    /// UDP shares the user's token buckets: exceeding the limit yields a delay the
    /// relay must wait out, while unlimited users are never delayed.
    #[test]
    fn udp_traffic_is_rate_limited_per_user() {
        let metrics = Arc::new(NodeMetrics::new(1, "n"));
        let mut policies = HashMap::new();
        policies.insert(
            "alice".to_owned(),
            UserPolicy {
                speed_limit_bps: 10_000,
                device_limit: 0,
            },
        );
        metrics.update_policies(policies);

        // Burst is 2_500 B at 10_000 B/s: 50_000 B uplink => ~4.75 s of debt.
        let delay = metrics.record_udp(&ctx("alice"), 50_000, 0);
        assert!(
            delay > Duration::from_secs(4) && delay < Duration::from_secs(5),
            "unexpected uplink delay {delay:?}"
        );
        let delay = metrics.record_udp(&ctx("alice"), 0, 50_000);
        assert!(delay > Duration::from_secs(4), "downlink not limited: {delay:?}");
        assert_eq!(metrics.record_udp(&ctx("bob"), 50_000, 50_000), Duration::ZERO);
    }

    #[test]
    fn never_listed_and_late_created_users() {
        let metrics = Arc::new(NodeMetrics::new(1, "n"));
        metrics.sync_users(names(&["alice"]));
        // "default" was never listed by name, so it can never be revoked.
        metrics.sync_users(names(&[]));
        assert!(metrics.open_session(&ctx("default")).is_ok());
        // alice was removed before her metrics entry existed: still denied.
        assert!(metrics.open_session(&ctx("alice")).is_err());
    }
}
