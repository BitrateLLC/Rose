use crate::protocol::{encode_udp_message, parse_host_port, UdpMessage};
use bytes::Bytes;
use rose_core::quic::quinn::Connection;
use rose_core::{
    configure_std_udp_socket, with_optional_timeout, Address, Dialer, Endpoint, SessionContext,
    DEFAULT_UDP_SOCKET_BUFFER_SIZE,
};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{watch, Semaphore};

const MAX_UDP_SESSIONS: usize = 256;
const MAX_FRAGMENTS: usize = 256;
const MAX_TOTAL_FRAGMENT_BYTES: usize = 2 * 1024 * 1024;
const MAX_REASSEMBLED_PACKET_BYTES: usize = 65_535;
const FRAGMENT_TTL: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_DNS_DISPATCH: usize = 64;
const DNS_CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_DNS_CACHE_ENTRIES: usize = 1024;
const DNS_RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
const UDP_SEND_TIMEOUT: Duration = Duration::from_millis(50);
const MAX_INFLIGHT_PER_DOMAIN: usize = 128;
const MAX_INFLIGHT_TOTAL_BYTES: usize = 1024 * 1024;

/// Snapshot of server-wide Hysteria 2 UDP datagram drop counters.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UdpDropStats {
    /// Uncached domain packets dropped because the async DNS dispatch queue was full.
    pub dispatch_dropped: u64,
    /// Fragmented UDP datagrams dropped due to invalid headers or fragment cache limits.
    pub reassemble_dropped: u64,
    /// Downlink QUIC datagrams dropped by `Connection::send_datagram`.
    pub send_datagram_dropped: u64,
    /// Packets dropped because the connection reached `MAX_UDP_SESSIONS`.
    pub session_limit_dropped: u64,
}

#[derive(Default)]
pub(crate) struct UdpDropCounters {
    pub(crate) dispatch_dropped: AtomicU64,
    pub(crate) reassemble_dropped: AtomicU64,
    pub(crate) send_datagram_dropped: AtomicU64,
    pub(crate) session_limit_dropped: AtomicU64,
}

impl UdpDropCounters {
    pub(crate) fn snapshot(&self) -> UdpDropStats {
        UdpDropStats {
            dispatch_dropped: self.dispatch_dropped.load(Ordering::Relaxed),
            reassemble_dropped: self.reassemble_dropped.load(Ordering::Relaxed),
            send_datagram_dropped: self.send_datagram_dropped.load(Ordering::Relaxed),
            session_limit_dropped: self.session_limit_dropped.load(Ordering::Relaxed),
        }
    }
}

struct CachedRoute {
    addrs: Arc<[SocketAddr]>,
    expires_at: Instant,
}

struct PendingUdp {
    session_id: u32,
    payload: Bytes,
}

struct InflightDns {
    entries: HashMap<String, Vec<PendingUdp>>,
    total_bytes: usize,
}

impl InflightDns {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            total_bytes: 0,
        }
    }

    fn try_enqueue(&mut self, key: &str, session_id: u32, payload: Bytes) -> Option<bool> {
        let waiters = self.entries.get_mut(key)?;
        let len = payload.len();
        if waiters.len() < MAX_INFLIGHT_PER_DOMAIN
            && self.total_bytes.saturating_add(len) <= MAX_INFLIGHT_TOTAL_BYTES
        {
            self.total_bytes += len;
            waiters.push(PendingUdp {
                session_id,
                payload,
            });
            Some(true)
        } else {
            Some(false)
        }
    }

    fn take(&mut self, key: &str) -> Vec<PendingUdp> {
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

struct FragmentEntry {
    created_at: Instant,
    frag_count: u8,
    addr: String,
    parts: Vec<Option<Bytes>>,
    received: u8,
    total_bytes: usize,
}

struct FragmentCache {
    entries: HashMap<(u32, u16), FragmentEntry>,
    total_bytes: usize,
}

impl FragmentCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            total_bytes: 0,
        }
    }

    fn remove_entry(&mut self, key: &(u32, u16)) -> Option<FragmentEntry> {
        let entry = self.entries.remove(key)?;
        self.total_bytes = self.total_bytes.saturating_sub(entry.total_bytes);
        Some(entry)
    }

    fn reap_expired(&mut self, now: Instant) {
        let mut removed_bytes = 0usize;
        self.entries.retain(|_, v| {
            if now.duration_since(v.created_at) >= FRAGMENT_TTL {
                removed_bytes += v.total_bytes;
                false
            } else {
                true
            }
        });
        self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
    }
}

struct UdpSession {
    generation: u64,
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
    last_active_ms: Arc<AtomicU64>,
    shutdown: watch::Sender<bool>,
}

pub(crate) struct UdpState {
    created_at: Instant,
    closed: AtomicBool,
    sessions: RwLock<HashMap<u32, UdpSession>>,
    dns_cache: RwLock<HashMap<String, CachedRoute>>,
    inflight_dns: Mutex<InflightDns>,
    next_generation: AtomicU64,
    fragments: Mutex<FragmentCache>,
    next_pkt_id: AtomicU16,
    dispatch_sem: Arc<Semaphore>,
    drops: Arc<UdpDropCounters>,
}

impl UdpState {
    pub(crate) fn new(drops: Arc<UdpDropCounters>) -> Self {
        Self {
            created_at: Instant::now(),
            closed: AtomicBool::new(false),
            sessions: RwLock::new(HashMap::new()),
            dns_cache: RwLock::new(HashMap::new()),
            inflight_dns: Mutex::new(InflightDns::new()),
            next_generation: AtomicU64::new(1),
            fragments: Mutex::new(FragmentCache::new()),
            next_pkt_id: AtomicU16::new(1),
            dispatch_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_DISPATCH)),
            drops,
        }
    }

    #[inline]
    fn elapsed_ms(&self) -> u64 {
        self.created_at.elapsed().as_millis() as u64
    }

    /// Processes an inbound Hysteria 2 UDP datagram message.
    ///
    /// Fast path: cached destinations and literal IP destinations are sent inline
    /// (zero `tokio::spawn`, zero `dispatch_sem` contention, lock-free activity update).
    /// Slow path: uncached domain destinations are resolved asynchronously behind a
    /// bounded semaphore so slow DNS queries never stall the datagram reader loop.
    pub(crate) async fn handle_message<D: Dialer + 'static>(
        self: &Arc<Self>,
        conn: &Connection,
        dialer: &Arc<D>,
        peer_addr: SocketAddr,
        user_name: Option<String>,
        msg: UdpMessage,
    ) {
        let Some((session_id, addr_str, payload)) = self.reassemble(msg) else {
            return;
        };

        let ctx = SessionContext {
            peer: Some(peer_addr),
            user: user_name,
        };

        // Fast path 1: TTL-cached policy-validated route hit (zero heap allocation, zero spawn).
        if let Some(addrs) = self.lookup_cached_route(&addr_str) {
            self.send_to_resolved(session_id, conn, dialer, &ctx, &addrs, &payload)
                .await;
            return;
        }

        let Some(dest) = parse_host_port(&addr_str) else {
            return;
        };

        // Fast path 2: literal IP destination — policy/ACL evaluation is local (no DNS syscall).
        if matches!(dest.address, Address::Ipv4(_) | Address::Ipv6(_)) {
            let endpoint = Endpoint::new(dest.address.to_string(), dest.port);
            let Ok(addrs) =
                with_optional_timeout(Some(DNS_RESOLVE_TIMEOUT), dialer.resolve_udp(&ctx, &endpoint))
                    .await
            else {
                return;
            };
            let normalized: Arc<[SocketAddr]> = addrs.into_iter().map(normalize_addr).collect();
            if normalized.is_empty() {
                return;
            }
            self.insert_cached_route(addr_str, Arc::clone(&normalized));
            self.send_to_resolved(session_id, conn, dialer, &ctx, &normalized, &payload)
                .await;
            return;
        }

        // Slow path: uncached domain name — single-flight coalesce concurrent packets
        // targeting the same domain during cold start, behind a bounded async DNS semaphore.
        enum DispatchAction {
            Done,
            SendCached(Arc<[SocketAddr]>),
            SpawnLeader(tokio::sync::OwnedSemaphorePermit),
        }

        let action = {
            let mut inflight = self.inflight_dns.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(enqueued) = inflight.try_enqueue(&addr_str, session_id, payload.clone()) {
                if !enqueued {
                    self.drops.dispatch_dropped.fetch_add(1, Ordering::Relaxed);
                }
                DispatchAction::Done
            } else if let Some(addrs) = self.lookup_cached_route(&addr_str) {
                // Re-check dns_cache after confirming no inflight entry in case a leader
                // finished between our fast-path lookup and acquiring `inflight_dns`.
                DispatchAction::SendCached(addrs)
            } else if let Ok(permit) = Arc::clone(&self.dispatch_sem).try_acquire_owned() {
                inflight.entries.insert(addr_str.clone(), Vec::new());
                DispatchAction::SpawnLeader(permit)
            } else {
                self.drops.dispatch_dropped.fetch_add(1, Ordering::Relaxed);
                DispatchAction::Done
            }
        };

        let permit = match action {
            DispatchAction::Done => return,
            DispatchAction::SendCached(addrs) => {
                self.send_to_resolved(session_id, conn, dialer, &ctx, &addrs, &payload)
                    .await;
                return;
            }
            DispatchAction::SpawnLeader(permit) => permit,
        };

        let state = Arc::clone(self);
        let conn = conn.clone();
        let dialer = Arc::clone(dialer);
        let endpoint = Endpoint::new(dest.address.to_string(), dest.port);
        tokio::spawn(async move {
            let _permit = permit;
            let resolved =
                with_optional_timeout(Some(DNS_RESOLVE_TIMEOUT), dialer.resolve_udp(&ctx, &endpoint))
                    .await
                    .ok()
                    .map(|addrs| {
                        addrs
                            .into_iter()
                            .map(normalize_addr)
                            .collect::<Arc<[SocketAddr]>>()
                    })
                    .filter(|addrs| !addrs.is_empty());

            // Populate dns_cache BEFORE removing the inflight entry so concurrent
            // callers see either the inflight slot or the fresh cache entry.
            if let Some(addrs) = &resolved {
                state.insert_cached_route(addr_str.clone(), Arc::clone(addrs));
            }
            let followers = {
                let mut inflight = state.inflight_dns.lock().unwrap_or_else(|e| e.into_inner());
                inflight.take(&addr_str)
            };

            let Some(normalized) = resolved else {
                return;
            };
            state
                .send_to_resolved(session_id, &conn, &dialer, &ctx, &normalized, &payload)
                .await;
            for pending in followers {
                state
                    .send_to_resolved(
                        pending.session_id,
                        &conn,
                        &dialer,
                        &ctx,
                        &normalized,
                        &pending.payload,
                    )
                    .await;
            }
        });
    }

    fn lookup_cached_route(&self, addr_key: &str) -> Option<Arc<[SocketAddr]>> {
        let now = Instant::now();
        let cache = self.dns_cache.read().unwrap_or_else(|e| e.into_inner());
        let entry = cache.get(addr_key)?;
        if now < entry.expires_at {
            Some(Arc::clone(&entry.addrs))
        } else {
            None
        }
    }

    fn insert_cached_route(&self, addr_key: String, addrs: Arc<[SocketAddr]>) {
        let now = Instant::now();
        let mut cache = self.dns_cache.write().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= MAX_DNS_CACHE_ENTRIES && !cache.contains_key(&addr_key) {
            cache.retain(|_, v| now < v.expires_at);
            if cache.len() >= MAX_DNS_CACHE_ENTRIES {
                // Evict one arbitrary entry to stay strictly bounded.
                if let Some(evict_key) = cache.keys().next().cloned() {
                    cache.remove(&evict_key);
                }
            }
        }
        cache.insert(
            addr_key,
            CachedRoute {
                addrs,
                expires_at: now + DNS_CACHE_TTL,
            },
        );
    }

    async fn send_to_resolved<D: Dialer + 'static>(
        self: &Arc<Self>,
        session_id: u32,
        conn: &Connection,
        dialer: &Arc<D>,
        ctx: &SessionContext,
        addrs: &[SocketAddr],
        payload: &[u8],
    ) {
        for &target_addr in addrs {
            let Some(socket) = self.get_or_create_socket(
                session_id,
                conn,
                target_addr.is_ipv6(),
                Arc::clone(dialer),
                ctx.clone(),
            ) else {
                continue;
            };
            match socket.try_send_to(payload, target_addr) {
                Ok(sent) => {
                    rose_core::wait_udp_rate_limit(dialer.record_udp(ctx, sent as u64, 0)).await;
                    break;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if let Ok(Ok(sent)) = tokio::time::timeout(
                        UDP_SEND_TIMEOUT,
                        socket.send_to(payload, target_addr),
                    )
                    .await
                    {
                        rose_core::wait_udp_rate_limit(dialer.record_udp(ctx, sent as u64, 0)).await;
                        break;
                    }
                }
                Err(_) => {}
            }
        }
    }

    fn reassemble(&self, msg: UdpMessage) -> Option<(u32, String, Bytes)> {
        if msg.payload.len() > MAX_REASSEMBLED_PACKET_BYTES
            || msg.frag_count == 0
            || msg.frag_id >= msg.frag_count
        {
            self.drops.reassemble_dropped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if msg.frag_count == 1 {
            return Some((msg.session_id, msg.addr, msg.payload));
        }

        let mut cache = self.fragments.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let key = (msg.session_id, msg.packet_id);

        // Expire stale, count-mismatched, or destination-conflicting entries first.
        // Identical duplicate fragments are ignored idempotently so already-collected
        // sibling fragments are preserved; conflicting payload or address indicates packet_id reuse.
        if let Some(existing) = cache.entries.get(&key) {
            let addr_conflict = !msg.addr.is_empty()
                && !existing.addr.is_empty()
                && existing.addr != msg.addr;
            let stale_or_mismatch = now.duration_since(existing.created_at) >= FRAGMENT_TTL
                || existing.frag_count != msg.frag_count
                || addr_conflict;
            if stale_or_mismatch {
                cache.remove_entry(&key);
            } else if let Some(Some(prev)) = existing.parts.get(msg.frag_id as usize) {
                if prev.as_ref() == msg.payload.as_ref() {
                    return None;
                }
                cache.remove_entry(&key);
            }
        }

        let is_new_key = !cache.entries.contains_key(&key);
        if (is_new_key && cache.entries.len() >= MAX_FRAGMENTS)
            || cache.total_bytes.saturating_add(msg.payload.len()) > MAX_TOTAL_FRAGMENT_BYTES
        {
            cache.reap_expired(now);
            let is_new_key = !cache.entries.contains_key(&key);
            if (is_new_key && cache.entries.len() >= MAX_FRAGMENTS)
                || cache.total_bytes.saturating_add(msg.payload.len()) > MAX_TOTAL_FRAGMENT_BYTES
            {
                self.drops.reassemble_dropped.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        }

        let part_len = msg.payload.len();
        let entry = cache.entries.entry(key).or_insert_with(|| FragmentEntry {
            created_at: now,
            frag_count: msg.frag_count,
            addr: msg.addr.clone(),
            parts: vec![None; msg.frag_count as usize],
            received: 0,
            total_bytes: 0,
        });

        if (msg.frag_id as usize) >= entry.parts.len() {
            self.drops.reassemble_dropped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if entry.total_bytes.saturating_add(part_len) > MAX_REASSEMBLED_PACKET_BYTES {
            cache.remove_entry(&key);
            self.drops.reassemble_dropped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if entry.addr.is_empty() && !msg.addr.is_empty() {
            entry.addr = msg.addr;
        }
        entry.parts[msg.frag_id as usize] = Some(msg.payload);
        entry.received += 1;
        entry.total_bytes += part_len;
        let complete = entry.received == entry.frag_count;
        cache.total_bytes += part_len;

        if !complete {
            return None;
        }

        let entry = cache.remove_entry(&key)?;
        let mut combined = Vec::with_capacity(entry.total_bytes);
        for part in entry.parts.into_iter().flatten() {
            combined.extend_from_slice(&part);
        }
        Some((msg.session_id, entry.addr, Bytes::from(combined)))
    }

    fn get_or_create_socket<D: Dialer + 'static>(
        self: &Arc<Self>,
        session_id: u32,
        conn: &Connection,
        is_ipv6: bool,
        dialer: Arc<D>,
        ctx: SessionContext,
    ) -> Option<Arc<UdpSocket>> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        let now_ms = self.elapsed_ms();

        // Hot path: shared read lock + lock-free atomic activity touch.
        {
            let map = self.sessions.read().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = map.get(&session_id) {
                let sock = if is_ipv6 {
                    existing.v6.as_ref()
                } else {
                    existing.v4.as_ref()
                };
                if let Some(sock) = sock {
                    existing.last_active_ms.store(now_ms, Ordering::Relaxed);
                    return Some(Arc::clone(sock));
                }
            }
        }

        // Cold path: bind and tune UDP socket OUTSIDE any lock.
        let bind_addr = if is_ipv6 {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let std_sock = std::net::UdpSocket::bind(bind_addr).ok()?;
        configure_std_udp_socket(&std_sock, DEFAULT_UDP_SOCKET_BUFFER_SIZE);
        std_sock.set_nonblocking(true).ok()?;
        let new_socket = Arc::new(UdpSocket::from_std(std_sock).ok()?);

        // Re-check closed state and insert under write lock; if a racing task beat us,
        // drop the newly bound socket and reuse the existing one.
        let (generation, last_active_ms, mut shutdown_rx) = {
            let mut map = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            if self.closed.load(Ordering::Acquire) {
                return None;
            }
            if let Some(existing) = map.get_mut(&session_id) {
                existing.last_active_ms.store(now_ms, Ordering::Relaxed);
                let slot = if is_ipv6 {
                    &mut existing.v6
                } else {
                    &mut existing.v4
                };
                if let Some(already) = slot.as_ref() {
                    return Some(Arc::clone(already));
                }
                *slot = Some(Arc::clone(&new_socket));
                (
                    existing.generation,
                    Arc::clone(&existing.last_active_ms),
                    existing.shutdown.subscribe(),
                )
            } else {
                if map.len() >= MAX_UDP_SESSIONS {
                    self.drops
                        .session_limit_dropped
                        .fetch_add(1, Ordering::Relaxed);
                    return None;
                }
                let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
                let last_active_ms = Arc::new(AtomicU64::new(now_ms));
                let (shutdown_tx, shutdown_rx) = watch::channel(false);
                let (v4, v6) = if is_ipv6 {
                    (None, Some(Arc::clone(&new_socket)))
                } else {
                    (Some(Arc::clone(&new_socket)), None)
                };
                map.insert(
                    session_id,
                    UdpSession {
                        generation,
                        v4,
                        v6,
                        last_active_ms: Arc::clone(&last_active_ms),
                        shutdown: shutdown_tx,
                    },
                );
                (generation, last_active_ms, shutdown_rx)
            }
        };

        let recv_sock = Arc::clone(&new_socket);
        let conn = conn.clone();
        let state = Arc::clone(self);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                let recv_res = tokio::select! {
                    res = recv_sock.recv_from(&mut buf) => res,
                    _ = shutdown_rx.changed() => break,
                    _ = conn.closed() => break,
                };
                let (n, src_addr) = match recv_res {
                    Ok(v) => v,
                    Err(err) if is_transient_udp_error(&err) => continue,
                    Err(_) => break,
                };
                last_active_ms.store(state.elapsed_ms(), Ordering::Relaxed);
                rose_core::wait_udp_rate_limit(dialer.record_udp(&ctx, 0, n as u64)).await;
                let addr_str = normalize_addr(src_addr).to_string();
                // Official clients treat packet id 0 as "no packet yet"; skip it on wrap.
                let mut packet_id = state.next_pkt_id.fetch_add(1, Ordering::Relaxed);
                if packet_id == 0 {
                    packet_id = state.next_pkt_id.fetch_add(1, Ordering::Relaxed);
                }
                state.send_fragmented_reply(&conn, session_id, packet_id, &addr_str, &buf[..n]);
            }
            state.remove_session_if_gen(session_id, generation);
        });

        Some(new_socket)
    }

    fn send_quinn_datagram(&self, conn: &Connection, raw: Bytes) -> bool {
        let evicted = conn.datagram_send_buffer_space() < raw.len();
        match conn.send_datagram(raw) {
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

    fn send_fragmented_reply(
        &self,
        conn: &Connection,
        session_id: u32,
        packet_id: u16,
        addr: &str,
        payload: &[u8],
    ) {
        let Some(max_dgram) = conn.max_datagram_size() else {
            self.drops
                .send_datagram_dropped
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        let overhead = 8 + varint_len(addr.len()) + addr.len();
        let Some(max_chunk) = max_dgram.checked_sub(overhead) else {
            self.drops
                .send_datagram_dropped
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        if max_chunk == 0 {
            self.drops
                .send_datagram_dropped
                .fetch_add(1, Ordering::Relaxed);
            return;
        }

        if payload.len() <= max_chunk {
            let raw = encode_udp_message(&UdpMessage {
                session_id,
                packet_id,
                frag_id: 0,
                frag_count: 1,
                addr: addr.to_string(),
                payload: Bytes::copy_from_slice(payload),
            });
            let _ = self.send_quinn_datagram(conn, raw);
            return;
        }

        let chunks: Vec<&[u8]> = payload.chunks(max_chunk).collect();
        let Ok(frag_count) = u8::try_from(chunks.len()) else {
            self.drops
                .send_datagram_dropped
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let raw = encode_udp_message(&UdpMessage {
                session_id,
                packet_id,
                frag_id: idx as u8,
                frag_count,
                addr: addr.to_string(),
                payload: Bytes::copy_from_slice(chunk),
            });
            if !self.send_quinn_datagram(conn, raw) {
                break;
            }
        }
    }

    fn remove_session_if_gen(&self, session_id: u32, generation: u64) {
        let mut map = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if map
            .get(&session_id)
            .is_some_and(|s| s.generation == generation)
            && let Some(session) = map.remove(&session_id)
        {
            let _ = session.shutdown.send(true);
        }
    }

    pub(crate) fn reap_idle(&self, idle_timeout: Duration) {
        let now = Instant::now();
        let now_ms = self.elapsed_ms();
        let idle_ms = idle_timeout.as_millis() as u64;
        {
            let mut map = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            map.retain(|_, session| {
                let last_ms = session.last_active_ms.load(Ordering::Relaxed);
                if now_ms.saturating_sub(last_ms) > idle_ms {
                    let _ = session.shutdown.send(true);
                    false
                } else {
                    true
                }
            });
        }
        {
            let mut cache = self.fragments.lock().unwrap_or_else(|e| e.into_inner());
            cache.reap_expired(now);
        }
        {
            let mut dns = self.dns_cache.write().unwrap_or_else(|e| e.into_inner());
            dns.retain(|_, v| now < v.expires_at);
        }
    }

    pub(crate) fn shutdown_all(&self) {
        self.closed.store(true, Ordering::Release);
        {
            let mut inflight = self.inflight_dns.lock().unwrap_or_else(|e| e.into_inner());
            inflight.clear();
        }
        let mut map = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        for (_, session) in map.drain() {
            let _ = session.shutdown.send(true);
        }
    }
}

#[inline]
fn varint_len(len: usize) -> usize {
    if len < (1 << 6) {
        1
    } else if len < (1 << 14) {
        2
    } else if len < (1 << 30) {
        4
    } else {
        8
    }
}

fn is_transient_udp_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    ) || matches!(err.raw_os_error(), Some(10040 | 10052 | 10054))
}

fn normalize_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::new(IpAddr::V4(v4), v6.port())
            } else {
                SocketAddr::V6(v6)
            }
        }
        SocketAddr::V4(v4) => SocketAddr::V4(v4),
    }
}
