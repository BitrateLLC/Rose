use crate::protocol::{decode_udp_message, encode_udp_message, UdpMessage};
use crate::{Dialer, Endpoint, SessionContext};
use bytes::Bytes;
use rose_core::quic::quinn::Connection;
use rose_core::{
    configure_std_udp_socket, with_optional_timeout, DEFAULT_UDP_SOCKET_BUFFER_SIZE,
};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;

const MAX_FRAGMENTS: usize = 256;
const MAX_TOTAL_FRAGMENT_BYTES: usize = 2 * 1024 * 1024;
const MAX_REASSEMBLED_PACKET_BYTES: usize = 65_535;
const FRAGMENT_TTL: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_DISPATCH: usize = 64;
const MAX_UDP_SESSIONS: usize = 1024;
const DNS_CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_DNS_CACHE_ENTRIES: usize = 1024;
const DNS_RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
const UDP_SEND_TIMEOUT: Duration = Duration::from_millis(50);
const MAX_INFLIGHT_PER_DOMAIN: usize = 128;
const MAX_INFLIGHT_TOTAL_BYTES: usize = 1024 * 1024;

/// Snapshot of server-wide Hysteria v1 UDP datagram drop counters.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UdpDropStats {
    /// Uncached domain packets dropped because the async DNS dispatch queue was full.
    pub dispatch_dropped: u64,
    /// Fragmented UDP datagrams dropped due to invalid headers or fragment cache limits.
    pub reassemble_dropped: u64,
    /// Downlink QUIC datagrams dropped by `Connection::send_datagram`.
    pub send_datagram_dropped: u64,
}

#[derive(Default)]
pub(crate) struct UdpDropCounters {
    pub(crate) dispatch_dropped: AtomicU64,
    pub(crate) reassemble_dropped: AtomicU64,
    pub(crate) send_datagram_dropped: AtomicU64,
}

impl UdpDropCounters {
    pub(crate) fn snapshot(&self) -> UdpDropStats {
        UdpDropStats {
            dispatch_dropped: self.dispatch_dropped.load(Ordering::Relaxed),
            reassemble_dropped: self.reassemble_dropped.load(Ordering::Relaxed),
            send_datagram_dropped: self.send_datagram_dropped.load(Ordering::Relaxed),
        }
    }
}

struct CachedRoute {
    addrs: Arc<[SocketAddr]>,
    expires_at: Instant,
}

struct PendingUdp {
    session_id: u32,
    payload: Vec<u8>,
}

struct InflightDns {
    entries: HashMap<(String, u16), Vec<PendingUdp>>,
    total_bytes: usize,
}

impl InflightDns {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            total_bytes: 0,
        }
    }

    fn try_enqueue(
        &mut self,
        key: &(String, u16),
        session_id: u32,
        payload: Vec<u8>,
    ) -> Result<bool, Vec<u8>> {
        let Some(waiters) = self.entries.get_mut(key) else {
            return Err(payload);
        };
        let len = payload.len();
        if waiters.len() < MAX_INFLIGHT_PER_DOMAIN
            && self.total_bytes.saturating_add(len) <= MAX_INFLIGHT_TOTAL_BYTES
        {
            self.total_bytes += len;
            waiters.push(PendingUdp {
                session_id,
                payload,
            });
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn take(&mut self, key: &(String, u16)) -> Vec<PendingUdp> {
        let Some(list) = self.entries.remove(key) else {
            return Vec::new();
        };
        let bytes: usize = list.iter().map(|p| p.payload.len()).sum();
        self.total_bytes = self.total_bytes.saturating_sub(bytes);
        list
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
    }
}

pub(crate) struct UdpManager {
    created_at: Instant,
    closed: AtomicBool,
    conn: Connection,
    dialer: Arc<dyn Dialer>,
    peer: SocketAddr,
    user: Option<String>,
    connect_timeout: Option<Duration>,
    idle_timeout: Duration,
    next_session_id: AtomicU32,
    next_socket_gen: AtomicU64,
    next_msg_id: AtomicU16,
    sessions: RwLock<HashMap<u32, UdpSessionEntry>>,
    dns_cache: RwLock<HashMap<(String, u16), CachedRoute>>,
    inflight_dns: Mutex<InflightDns>,
    fragments: Mutex<FragmentCache>,
    dispatch_sem: Arc<Semaphore>,
    drops: Arc<UdpDropCounters>,
}

struct SocketSlot {
    socket_gen: u64,
    sock: Arc<UdpSocket>,
    task: tokio::task::JoinHandle<()>,
}

struct UdpSessionEntry {
    v4: Option<SocketSlot>,
    v6: Option<SocketSlot>,
    last_active_ms: Arc<AtomicU64>,
}

impl UdpSessionEntry {
    fn abort_tasks(&mut self) {
        if let Some(s) = self.v4.take() {
            s.task.abort();
        }
        if let Some(s) = self.v6.take() {
            s.task.abort();
        }
    }
}

struct FragEntry {
    frag_count: u8,
    received: usize,
    total_bytes: usize,
    parts: Vec<Option<Vec<u8>>>,
    host: String,
    port: u16,
    created: Instant,
}

struct FragmentCache {
    entries: HashMap<(u32, u16), FragEntry>,
    total_bytes: usize,
}

enum FragmentPush {
    Complete(u32, String, u16, Vec<u8>),
    Pending,
    Dropped,
}

impl FragmentCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            total_bytes: 0,
        }
    }

    fn reap_expired_in_place(&mut self, now: Instant) {
        let mut freed = 0usize;
        self.entries.retain(|_, e| {
            let keep = now.saturating_duration_since(e.created) < FRAGMENT_TTL;
            if !keep {
                freed = freed.saturating_add(e.total_bytes);
            }
            keep
        });
        self.total_bytes = self.total_bytes.saturating_sub(freed);
    }

    fn push(&mut self, msg: UdpMessage) -> FragmentPush {
        if msg.frag_count == 0 || msg.frag_id >= msg.frag_count {
            return FragmentPush::Dropped;
        }
        if msg.frag_count == 1 {
            return FragmentPush::Complete(msg.session_id, msg.host, msg.port, msg.data);
        }

        let now = Instant::now();
        let key = (msg.session_id, msg.msg_id);
        let is_new = !self.entries.contains_key(&key);
        if (is_new && self.entries.len() >= MAX_FRAGMENTS)
            || self.total_bytes.saturating_add(msg.data.len()) > MAX_TOTAL_FRAGMENT_BYTES
        {
            self.reap_expired_in_place(now);
        }

        if let Some(existing) = self.entries.get(&key)
            && (existing.frag_count != msg.frag_count
                || now.saturating_duration_since(existing.created) >= FRAGMENT_TTL)
            && let Some(old) = self.entries.remove(&key)
        {
            self.total_bytes = self.total_bytes.saturating_sub(old.total_bytes);
        }
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_FRAGMENTS {
            return FragmentPush::Dropped;
        }
        if self.total_bytes.saturating_add(msg.data.len()) > MAX_TOTAL_FRAGMENT_BYTES {
            return FragmentPush::Dropped;
        }

        let entry = self.entries.entry(key).or_insert_with(|| FragEntry {
            frag_count: msg.frag_count,
            received: 0,
            total_bytes: 0,
            parts: vec![None; msg.frag_count as usize],
            host: msg.host.clone(),
            port: msg.port,
            created: now,
        });

        let idx = msg.frag_id as usize;
        if entry.parts[idx].is_some() {
            return FragmentPush::Pending;
        }
        // Backfill target host/port only for non-duplicate fragments if an out-of-order
        // later fragment arrived first with empty host or port 0.
        if (entry.host.is_empty() || entry.port == 0 || msg.frag_id == 0)
            && !msg.host.is_empty()
            && msg.port != 0
        {
            entry.host = msg.host.clone();
            entry.port = msg.port;
        }
        if entry.total_bytes.saturating_add(msg.data.len()) > MAX_REASSEMBLED_PACKET_BYTES {
            if let Some(old) = self.entries.remove(&key) {
                self.total_bytes = self.total_bytes.saturating_sub(old.total_bytes);
            }
            return FragmentPush::Dropped;
        }

        let added = msg.data.len();
        entry.parts[idx] = Some(msg.data);
        entry.received += 1;
        entry.total_bytes += added;
        self.total_bytes += added;

        if entry.received == entry.frag_count as usize {
            let Some(done) = self.entries.remove(&key) else {
                return FragmentPush::Dropped;
            };
            self.total_bytes = self.total_bytes.saturating_sub(done.total_bytes);
            let mut combined = Vec::with_capacity(done.total_bytes);
            for part in done.parts {
                let Some(part) = part else {
                    return FragmentPush::Dropped;
                };
                combined.extend_from_slice(&part);
            }
            return FragmentPush::Complete(msg.session_id, done.host, done.port, combined);
        }
        FragmentPush::Pending
    }
}

impl UdpManager {
    pub(crate) fn new(
        conn: Connection,
        dialer: Arc<dyn Dialer>,
        peer: SocketAddr,
        user: Option<String>,
        connect_timeout: Option<Duration>,
        idle_timeout: Duration,
        drops: Arc<UdpDropCounters>,
    ) -> Arc<Self> {
        Arc::new(Self {
            created_at: Instant::now(),
            closed: AtomicBool::new(false),
            conn,
            dialer,
            peer,
            user,
            connect_timeout,
            idle_timeout,
            next_session_id: AtomicU32::new(1),
            next_socket_gen: AtomicU64::new(1),
            next_msg_id: AtomicU16::new(1),
            sessions: RwLock::new(HashMap::new()),
            dns_cache: RwLock::new(HashMap::new()),
            inflight_dns: Mutex::new(InflightDns::new()),
            fragments: Mutex::new(FragmentCache::new()),
            dispatch_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DISPATCH)),
            drops,
        })
    }

    #[inline]
    fn elapsed_ms(&self) -> u64 {
        self.created_at.elapsed().as_millis() as u64
    }

    pub(crate) fn create_session(&self) -> Option<u32> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        let mut map = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_UDP_SESSIONS {
            return None;
        }
        let mut id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        while id == 0 || map.contains_key(&id) {
            id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        }
        map.insert(
            id,
            UdpSessionEntry {
                v4: None,
                v6: None,
                last_active_ms: Arc::new(AtomicU64::new(self.elapsed_ms())),
            },
        );
        Some(id)
    }

    pub(crate) fn close_session(&self, session_id: u32) {
        let mut map = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if let Some(mut entry) = map.remove(&session_id) {
            entry.abort_tasks();
        }
    }

    pub(crate) fn close_all(&self) {
        self.closed.store(true, Ordering::Release);
        {
            let mut inflight = self.inflight_dns.lock().unwrap_or_else(|e| e.into_inner());
            inflight.clear();
        }
        let mut map = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        for (_, mut entry) in map.drain() {
            entry.abort_tasks();
        }
    }

    pub(crate) async fn handle_datagram(self: &Arc<Self>, raw: &[u8]) {
        let Some(msg) = decode_udp_message(raw) else {
            return;
        };
        // Validate session existence BEFORE touching FragmentCache so nonexistent session_ids cannot starve it.
        {
            let map = self.sessions.read().unwrap_or_else(|e| e.into_inner());
            if !map.contains_key(&msg.session_id) {
                return;
            }
        }
        let pushed = {
            let mut cache = self.fragments.lock().unwrap_or_else(|e| e.into_inner());
            cache.push(msg)
        };
        let (session_id, host, port, payload) = match pushed {
            FragmentPush::Complete(sid, h, p, d) => (sid, h, p, d),
            FragmentPush::Pending => return,
            FragmentPush::Dropped => {
                self.drops.reassemble_dropped.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        if port == 0 || host.is_empty() {
            return;
        }

        // Fast path 1: TTL-cached policy-validated route hit (zero spawn, zero DNS).
        let cache_key = (host, port);
        if let Some(addrs) = self.lookup_cached_route(&cache_key) {
            let ctx = self.session_context();
            self.send_to_resolved(session_id, &ctx, &addrs, &payload)
                .await;
            return;
        }

        // Fast path 2: literal IP destination — policy/ACL evaluation is local (no DNS syscall).
        let trimmed = cache_key
            .0
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if trimmed.parse::<IpAddr>().is_ok() {
            let ctx = self.session_context();
            let endpoint = Endpoint::new(cache_key.0.clone(), cache_key.1);
            let timeout = self.connect_timeout.or(Some(DNS_RESOLVE_TIMEOUT));
            let Ok(addrs) = with_optional_timeout(timeout, async {
                self.dialer
                    .resolve_udp(&ctx, &endpoint)
                    .await
                    .map_err(io::Error::other)
            })
            .await
            else {
                return;
            };
            let normalized: Arc<[SocketAddr]> = addrs
                .into_iter()
                .map(|a| SocketAddr::new(a.ip().to_canonical(), a.port()))
                .collect();
            if normalized.is_empty() {
                return;
            }
            self.insert_cached_route(cache_key, Arc::clone(&normalized));
            self.send_to_resolved(session_id, &ctx, &normalized, &payload)
                .await;
            return;
        }

        // Slow path: uncached domain — single-flight coalesce concurrent packets
        // targeting the same domain during cold start, behind a bounded async DNS semaphore.
        enum DispatchAction {
            Done,
            SendCached(Arc<[SocketAddr]>, Vec<u8>),
            SpawnLeader(tokio::sync::OwnedSemaphorePermit, Vec<u8>),
        }

        let action = {
            let mut inflight = self.inflight_dns.lock().unwrap_or_else(|e| e.into_inner());
            match inflight.try_enqueue(&cache_key, session_id, payload) {
                Ok(true) => DispatchAction::Done,
                Ok(false) => {
                    self.drops.dispatch_dropped.fetch_add(1, Ordering::Relaxed);
                    DispatchAction::Done
                }
                Err(payload) => {
                    if let Some(addrs) = self.lookup_cached_route(&cache_key) {
                        DispatchAction::SendCached(addrs, payload)
                    } else if let Ok(permit) = self.dispatch_sem.clone().try_acquire_owned() {
                        inflight.entries.insert(cache_key.clone(), Vec::new());
                        DispatchAction::SpawnLeader(permit, payload)
                    } else {
                        self.drops.dispatch_dropped.fetch_add(1, Ordering::Relaxed);
                        DispatchAction::Done
                    }
                }
            }
        };

        let (permit, payload) = match action {
            DispatchAction::Done => return,
            DispatchAction::SendCached(addrs, payload) => {
                let ctx = self.session_context();
                self.send_to_resolved(session_id, &ctx, &addrs, &payload)
                    .await;
                return;
            }
            DispatchAction::SpawnLeader(permit, payload) => (permit, payload),
        };
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = mgr
                .dispatch_domain(session_id, cache_key, payload)
                .await;
        });
    }

    fn session_context(&self) -> SessionContext {
        SessionContext {
            peer: Some(self.peer),
            user: self.user.clone(),
        }
    }

    fn lookup_cached_route(&self, key: &(String, u16)) -> Option<Arc<[SocketAddr]>> {
        let now = Instant::now();
        let cache = self.dns_cache.read().unwrap_or_else(|e| e.into_inner());
        let entry = cache.get(key)?;
        if now < entry.expires_at {
            Some(Arc::clone(&entry.addrs))
        } else {
            None
        }
    }

    fn insert_cached_route(&self, key: (String, u16), addrs: Arc<[SocketAddr]>) {
        let now = Instant::now();
        let mut cache = self.dns_cache.write().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= MAX_DNS_CACHE_ENTRIES && !cache.contains_key(&key) {
            cache.retain(|_, v| now < v.expires_at);
            if cache.len() >= MAX_DNS_CACHE_ENTRIES
                && let Some(evict_key) = cache.keys().next().cloned()
            {
                cache.remove(&evict_key);
            }
        }
        cache.insert(
            key,
            CachedRoute {
                addrs,
                expires_at: now + DNS_CACHE_TTL,
            },
        );
    }

    async fn dispatch_domain(
        self: Arc<Self>,
        session_id: u32,
        cache_key: (String, u16),
        payload: Vec<u8>,
    ) -> io::Result<()> {
        let ctx = self.session_context();
        let endpoint = Endpoint::new(cache_key.0.clone(), cache_key.1);
        let timeout = self.connect_timeout.or(Some(DNS_RESOLVE_TIMEOUT));
        let resolved = with_optional_timeout(timeout, async {
            self.dialer
                .resolve_udp(&ctx, &endpoint)
                .await
                .map_err(io::Error::other)
        })
        .await
        .ok()
        .map(|addrs| {
            addrs
                .into_iter()
                .map(|a| SocketAddr::new(a.ip().to_canonical(), a.port()))
                .collect::<Arc<[SocketAddr]>>()
        })
        .filter(|addrs| !addrs.is_empty());

        if let Some(addrs) = &resolved {
            self.insert_cached_route(cache_key.clone(), Arc::clone(addrs));
        }
        let followers = {
            let mut inflight = self.inflight_dns.lock().unwrap_or_else(|e| e.into_inner());
            inflight.take(&cache_key)
        };

        let Some(normalized) = resolved else {
            return Ok(());
        };
        self.send_to_resolved(session_id, &ctx, &normalized, &payload)
            .await;
        for pending in followers {
            self.send_to_resolved(pending.session_id, &ctx, &normalized, &pending.payload)
                .await;
        }
        Ok(())
    }

    async fn send_to_resolved(
        self: &Arc<Self>,
        session_id: u32,
        ctx: &SessionContext,
        addrs: &[SocketAddr],
        payload: &[u8],
    ) {
        for &target in addrs {
            let sock = match self.get_or_bind_socket(session_id, target.is_ipv6()) {
                Ok(Some(s)) => s,
                Ok(None) => return,
                Err(_) => continue,
            };
            match sock.try_send_to(payload, target) {
                Ok(sent) => {
                    rose_core::wait_udp_rate_limit(self.dialer.record_udp(ctx, sent as u64, 0)).await;
                    return;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if let Ok(Ok(sent)) =
                        tokio::time::timeout(UDP_SEND_TIMEOUT, sock.send_to(payload, target)).await
                    {
                        rose_core::wait_udp_rate_limit(self.dialer.record_udp(ctx, sent as u64, 0)).await;
                        return;
                    }
                }
                Err(_) => {}
            }
        }
    }

    fn get_or_bind_socket(
        self: &Arc<Self>,
        session_id: u32,
        is_v6: bool,
    ) -> io::Result<Option<Arc<UdpSocket>>> {
        if self.closed.load(Ordering::Acquire) {
            return Ok(None);
        }
        let now_ms = self.elapsed_ms();

        // Hot path: shared read lock + lock-free atomic activity update.
        {
            let map = self.sessions.read().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = map.get(&session_id) else {
                return Ok(None);
            };
            let existing = if is_v6 {
                entry.v6.as_ref().map(|s| Arc::clone(&s.sock))
            } else {
                entry.v4.as_ref().map(|s| Arc::clone(&s.sock))
            };
            if let Some(sock) = existing {
                entry.last_active_ms.store(now_ms, Ordering::Relaxed);
                return Ok(Some(sock));
            }
        }

        // Cold path: bind and tune UDP socket OUTSIDE any lock.
        let bind_addr = if is_v6 {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let std_sock = std::net::UdpSocket::bind(bind_addr)?;
        configure_std_udp_socket(&std_sock, DEFAULT_UDP_SOCKET_BUFFER_SIZE);
        std_sock.set_nonblocking(true)?;
        let new_sock = Arc::new(UdpSocket::from_std(std_sock)?);

        let mut map = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if self.closed.load(Ordering::Acquire) {
            return Ok(None);
        }
        let Some(entry) = map.get_mut(&session_id) else {
            return Ok(None);
        };
        entry.last_active_ms.store(now_ms, Ordering::Relaxed);
        let last_active_ms = Arc::clone(&entry.last_active_ms);
        let slot = if is_v6 { &mut entry.v6 } else { &mut entry.v4 };
        if let Some(already) = slot {
            return Ok(Some(Arc::clone(&already.sock)));
        }
        let socket_gen = self.next_socket_gen.fetch_add(1, Ordering::Relaxed);
        let recv_sock = Arc::clone(&new_sock);
        let mgr = Arc::clone(self);
        let task = tokio::spawn(async move {
            mgr.recv_loop(session_id, socket_gen, is_v6, recv_sock, last_active_ms)
                .await;
        });
        *slot = Some(SocketSlot {
            socket_gen,
            sock: Arc::clone(&new_sock),
            task,
        });
        Ok(Some(new_sock))
    }

    async fn recv_loop(
        self: Arc<Self>,
        session_id: u32,
        socket_gen: u64,
        is_v6: bool,
        sock: Arc<UdpSocket>,
        last_active_ms: Arc<AtomicU64>,
    ) {
        let mut buf = vec![0u8; 65_535];
        let poll_step = self
            .idle_timeout
            .min(Duration::from_secs(5))
            .max(Duration::from_millis(50));
        let idle_ms = self.idle_timeout.as_millis() as u64;
        let ctx = self.session_context();
        loop {
            match tokio::time::timeout(poll_step, sock.recv_from(&mut buf)).await {
                Ok(Ok((n, src))) => {
                    if self.closed.load(Ordering::Acquire) {
                        break;
                    }
                    let canonical = SocketAddr::new(src.ip().to_canonical(), src.port());
                    last_active_ms.store(self.elapsed_ms(), Ordering::Relaxed);
                    rose_core::wait_udp_rate_limit(self.dialer.record_udp(&ctx, 0, n as u64)).await;
                    let host = canonical.ip().to_string();
                    self.send_datagram_back(session_id, &host, canonical.port(), &buf[..n]);
                }
                Ok(Err(err)) if is_transient_udp_error(&err) => continue,
                Ok(Err(_)) => break,
                Err(_) => {
                    if self.closed.load(Ordering::Acquire) {
                        break;
                    }
                    // Check bidirectional session activity without taking a write lock.
                    let last_ms = last_active_ms.load(Ordering::Relaxed);
                    if self.elapsed_ms().saturating_sub(last_ms) < idle_ms {
                        let map = self.sessions.read().unwrap_or_else(|e| e.into_inner());
                        if map.contains_key(&session_id) {
                            continue;
                        }
                    }
                    break;
                }
            }
        }
        let mut map = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = map.get_mut(&session_id) {
            let slot = if is_v6 { &mut entry.v6 } else { &mut entry.v4 };
            if slot.as_ref().is_some_and(|s| s.socket_gen == socket_gen) {
                *slot = None;
            }
        }
    }

    fn alloc_msg_id(&self) -> u16 {
        loop {
            let id = self.next_msg_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    fn send_quinn_datagram(&self, raw: Bytes) -> bool {
        let evicted = self.conn.datagram_send_buffer_space() < raw.len();
        match self.conn.send_datagram(raw) {
            Ok(()) => {
                if evicted {
                    self.drops
                        .send_datagram_dropped
                        .fetch_add(1, Ordering::Relaxed);
                }
                true
            }
            Err(_) => {
                self.drops
                    .send_datagram_dropped
                    .fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    fn send_datagram_back(&self, session_id: u32, host: &str, port: u16, payload: &[u8]) {
        let Some(max_dg) = self.conn.max_datagram_size() else {
            self.drops
                .send_datagram_dropped
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        let header_overhead = 14 + host.len();
        if max_dg <= header_overhead {
            self.drops
                .send_datagram_dropped
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        let chunk_max = max_dg - header_overhead;
        if payload.len() <= chunk_max {
            let msg = UdpMessage {
                session_id,
                host: host.to_string(),
                port,
                msg_id: 0,
                frag_id: 0,
                frag_count: 1,
                data: payload.to_vec(),
            };
            if let Some(raw) = encode_udp_message(&msg) {
                let _ = self.send_quinn_datagram(Bytes::from(raw));
            }
            return;
        }
        let total_frags = payload.len().div_ceil(chunk_max);
        if total_frags > u8::MAX as usize {
            self.drops
                .send_datagram_dropped
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        let msg_id = self.alloc_msg_id();
        for (i, chunk) in payload.chunks(chunk_max).enumerate() {
            let msg = UdpMessage {
                session_id,
                host: host.to_string(),
                port,
                msg_id,
                frag_id: i as u8,
                frag_count: total_frags as u8,
                data: chunk.to_vec(),
            };
            if let Some(raw) = encode_udp_message(&msg)
                && !self.send_quinn_datagram(Bytes::from(raw))
            {
                break;
            }
        }
    }
}

fn is_transient_udp_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
    ) || matches!(err.raw_os_error(), Some(10054) | Some(10040))
}
