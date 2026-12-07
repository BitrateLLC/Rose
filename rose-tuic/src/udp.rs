use crate::protocol::{encode_packet_frame, PacketFragment};
use bytes::Bytes;
use rose_core::quic::quinn::Connection;
use rose_core::{with_optional_timeout, Address, Destination, Dialer, Endpoint, SessionContext};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{watch, Semaphore};

const MAX_UDP_SESSIONS: usize = 256;
const MAX_FRAGMENTS: usize = 256;
const MAX_TOTAL_FRAGMENT_BYTES: usize = 2 * 1024 * 1024;
const MAX_REASSEMBLED_PACKET_BYTES: usize = 65_535;
const FRAGMENT_TTL: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_DNS_DISPATCH: usize = 32;
const MAX_CONCURRENT_UNI_REPLIES: usize = 64;
const DNS_RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
const UDP_SEND_TIMEOUT: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum UdpRelayMode {
    NativeDatagram,
    UniStream,
}

struct FragmentEntry {
    created_at: Instant,
    frag_total: u8,
    destination: Option<Destination>,
    parts: Vec<Option<Bytes>>,
    received: u8,
    total_bytes: usize,
}

struct FragmentCache {
    entries: HashMap<(u16, u16), FragmentEntry>,
    total_bytes: usize,
}

impl FragmentCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            total_bytes: 0,
        }
    }

    fn remove_entry(&mut self, key: &(u16, u16)) -> Option<FragmentEntry> {
        let entry = self.entries.remove(key)?;
        self.total_bytes = self.total_bytes.saturating_sub(entry.total_bytes);
        Some(entry)
    }

    fn reap_expired(&mut self, now: Instant) {
        let mut removed = 0usize;
        self.entries.retain(|_, v| {
            if now.duration_since(v.created_at) >= FRAGMENT_TTL {
                removed += v.total_bytes;
                false
            } else {
                true
            }
        });
        self.total_bytes = self.total_bytes.saturating_sub(removed);
    }
}

struct UdpSession {
    generation: u64,
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
    last_active: Arc<Mutex<Instant>>,
    shutdown: watch::Sender<bool>,
}

pub(crate) struct UdpState {
    sessions: Mutex<HashMap<u16, UdpSession>>,
    next_generation: AtomicU64,
    fragments: Mutex<FragmentCache>,
    next_pkt_id: AtomicU16,
    dispatch_sem: Arc<Semaphore>,
    uni_reply_sem: Arc<Semaphore>,
}

impl UdpState {
    pub(crate) fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            next_generation: AtomicU64::new(1),
            fragments: Mutex::new(FragmentCache::new()),
            next_pkt_id: AtomicU16::new(1),
            dispatch_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_DISPATCH)),
            uni_reply_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_UNI_REPLIES)),
        }
    }

    /// Relays one reassembled client datagram.
    ///
    /// Literal IP destinations are sent inline (in order, never dropped for lack of a
    /// dispatch slot); only domain destinations are resolved in bounded background tasks
    /// so slow DNS never stalls the caller's read loop.
    pub(crate) async fn handle_fragment<D: Dialer + 'static>(
        self: &Arc<Self>,
        conn: &Connection,
        dialer: &Arc<D>,
        peer_addr: SocketAddr,
        user_name: Option<String>,
        mode: UdpRelayMode,
        frag: PacketFragment,
    ) {
        let Some(((assoc_id, target_dest), payload)) = self.reassemble(frag) else {
            return;
        };
        let ctx = SessionContext {
            peer: Some(peer_addr),
            user: user_name,
        };
        let endpoint = Endpoint::new(target_dest.address.to_string(), target_dest.port);

        if matches!(target_dest.address, Address::Ipv4(_) | Address::Ipv6(_)) {
            if let Ok(addrs) =
                with_optional_timeout(Some(DNS_RESOLVE_TIMEOUT), dialer.resolve_udp(&ctx, &endpoint))
                    .await
            {
                self.send_resolved(assoc_id, conn, mode, dialer, &ctx, addrs, &payload)
                    .await;
            }
            return;
        }

        // Fast path: a cached (or failed-cached) answer resolves on the first poll, so
        // bursts to an already-resolved domain are sent inline, in order, without taking
        // one of the bounded background slots.
        let cached = {
            let fut = std::pin::pin!(dialer.resolve_udp(&ctx, &endpoint));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            match fut.poll(&mut cx) {
                std::task::Poll::Ready(res) => Some(res),
                std::task::Poll::Pending => None,
            }
        };
        if let Some(res) = cached {
            if let Ok(addrs) = res {
                self.send_resolved(assoc_id, conn, mode, dialer, &ctx, addrs, &payload)
                    .await;
            }
            return;
        }

        // Acquire permit BEFORE spawning to guarantee bounded dispatch tasks under load.
        let Ok(permit) = Arc::clone(&self.dispatch_sem).try_acquire_owned() else {
            return;
        };

        let state = Arc::clone(self);
        let conn = conn.clone();
        let dialer = Arc::clone(dialer);
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(addrs) =
                with_optional_timeout(Some(DNS_RESOLVE_TIMEOUT), dialer.resolve_udp(&ctx, &endpoint))
                    .await
            else {
                return;
            };
            state
                .send_resolved(assoc_id, &conn, mode, &dialer, &ctx, addrs, &payload)
                .await;
        });
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_resolved<D: Dialer + 'static>(
        self: &Arc<Self>,
        assoc_id: u16,
        conn: &Connection,
        mode: UdpRelayMode,
        dialer: &Arc<D>,
        ctx: &SessionContext,
        addrs: Vec<SocketAddr>,
        payload: &[u8],
    ) {
        for target_addr in addrs.into_iter().map(normalize_addr) {
            let Some(socket) = self.get_or_create_socket(
                assoc_id,
                conn,
                mode,
                target_addr.is_ipv6(),
                Arc::clone(dialer),
                ctx.clone(),
            ) else {
                continue;
            };
            let sent = match socket.try_send_to(payload, target_addr) {
                Ok(sent) => Some(sent),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    tokio::time::timeout(UDP_SEND_TIMEOUT, socket.send_to(payload, target_addr))
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                }
                Err(_) => None,
            };
            if let Some(sent) = sent {
                rose_core::wait_udp_rate_limit(dialer.record_udp(ctx, sent as u64, 0)).await;
                break;
            }
        }
    }

    fn reassemble(&self, frag: PacketFragment) -> Option<((u16, Destination), Bytes)> {
        if frag.payload.len() > MAX_REASSEMBLED_PACKET_BYTES {
            return None;
        }
        if frag.frag_total == 0 || frag.frag_id >= frag.frag_total {
            return None;
        }
        if frag.frag_total == 1 {
            let dest = frag.destination?;
            return Some(((frag.assoc_id, dest), frag.payload));
        }

        let mut cache = self.fragments.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let key = (frag.assoc_id, frag.pkt_id);

        // Expire stale, count-mismatched, or destination-conflicting entries first.
        // Identical duplicate fragments are ignored idempotently so sibling fragments
        // (and fragment 0's destination) survive; conflicting payload/destination indicates pkt_id reuse.
        if let Some(existing) = cache.entries.get(&key) {
            let dest_conflict = match (&existing.destination, &frag.destination) {
                (Some(a), Some(b)) => a != b,
                _ => false,
            };
            let stale_or_mismatch = now.duration_since(existing.created_at) >= FRAGMENT_TTL
                || existing.frag_total != frag.frag_total
                || dest_conflict;
            if stale_or_mismatch {
                cache.remove_entry(&key);
            } else if let Some(Some(prev)) = existing.parts.get(frag.frag_id as usize) {
                if prev.as_ref() == frag.payload.as_ref() {
                    return None;
                }
                cache.remove_entry(&key);
            }
        }

        let is_new_key = !cache.entries.contains_key(&key);
        if (is_new_key && cache.entries.len() >= MAX_FRAGMENTS)
            || cache.total_bytes.saturating_add(frag.payload.len()) > MAX_TOTAL_FRAGMENT_BYTES
        {
            cache.reap_expired(now);
            let is_new_key = !cache.entries.contains_key(&key);
            if (is_new_key && cache.entries.len() >= MAX_FRAGMENTS)
                || cache.total_bytes.saturating_add(frag.payload.len()) > MAX_TOTAL_FRAGMENT_BYTES
            {
                return None;
            }
        }

        let part_len = frag.payload.len();
        let entry = cache.entries.entry(key).or_insert_with(|| FragmentEntry {
            created_at: now,
            frag_total: frag.frag_total,
            destination: None,
            parts: vec![None; frag.frag_total as usize],
            received: 0,
            total_bytes: 0,
        });

        if (frag.frag_id as usize) >= entry.parts.len() {
            return None;
        }
        if entry.total_bytes.saturating_add(part_len) > MAX_REASSEMBLED_PACKET_BYTES {
            cache.remove_entry(&key);
            return None;
        }
        if frag.destination.is_some() {
            entry.destination = frag.destination;
        }
        entry.parts[frag.frag_id as usize] = Some(frag.payload);
        entry.received += 1;
        entry.total_bytes += part_len;
        let complete = entry.received == entry.frag_total;
        cache.total_bytes += part_len;

        if !complete {
            return None;
        }

        let entry = cache.remove_entry(&key)?;
        let dest = entry.destination?;
        let mut combined = Vec::with_capacity(entry.total_bytes);
        for part in entry.parts.into_iter().flatten() {
            combined.extend_from_slice(&part);
        }
        Some(((frag.assoc_id, dest), Bytes::from(combined)))
    }

    fn get_or_create_socket<D: Dialer + 'static>(
        self: &Arc<Self>,
        assoc_id: u16,
        conn: &Connection,
        mode: UdpRelayMode,
        is_ipv6: bool,
        dialer: Arc<D>,
        ctx: SessionContext,
    ) -> Option<Arc<UdpSocket>> {
        // Bind first (outside the lock) so a bind failure never leaves an empty session
        // occupying one of the MAX_UDP_SESSIONS slots.
        let bind_addr = if is_ipv6 {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        // Fast path: reuse an existing socket under a single lock.
        {
            let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = map.get(&assoc_id) {
                let have = if is_ipv6 { existing.v6.as_ref() } else { existing.v4.as_ref() };
                if let Some(sock) = have {
                    *existing.last_active.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
                    return Some(Arc::clone(sock));
                }
            }
        }
        let std_sock = std::net::UdpSocket::bind(bind_addr).ok()?;
        std_sock.set_nonblocking(true).ok()?;
        let socket = Arc::new(UdpSocket::from_std(std_sock).ok()?);

        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let (generation, last_active, shutdown_rx) = if let Some(existing) = map.get_mut(&assoc_id)
        {
            *existing.last_active.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
            if is_ipv6 {
                if let Some(sock) = &existing.v6 {
                    return Some(Arc::clone(sock));
                }
            } else if let Some(sock) = &existing.v4 {
                return Some(Arc::clone(sock));
            }
            (
                existing.generation,
                Arc::clone(&existing.last_active),
                existing.shutdown.subscribe(),
            )
        } else {
            if map.len() >= MAX_UDP_SESSIONS {
                return None;
            }
            let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
            let last_active = Arc::new(Mutex::new(Instant::now()));
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            map.insert(
                assoc_id,
                UdpSession {
                    generation,
                    v4: None,
                    v6: None,
                    last_active: Arc::clone(&last_active),
                    shutdown: shutdown_tx,
                },
            );
            (generation, last_active, shutdown_rx)
        };

        if let Some(session) = map.get_mut(&assoc_id) {
            if session.generation != generation {
                return None;
            }
            if is_ipv6 {
                session.v6 = Some(Arc::clone(&socket));
            } else {
                session.v4 = Some(Arc::clone(&socket));
            }
        }
        drop(map);

        let recv_sock = Arc::clone(&socket);
        let conn = conn.clone();
        let state = Arc::clone(self);
        let mut shutdown_rx = shutdown_rx;
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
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
                *last_active.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
                rose_core::wait_udp_rate_limit(dialer.record_udp(&ctx, 0, n as u64)).await;
                let src_dest = Destination::from(normalize_addr(src_addr));
                let pkt_id = state.next_pkt_id.fetch_add(1, Ordering::Relaxed);
                let payload = &buf[..n];

                match mode {
                    UdpRelayMode::NativeDatagram => {
                        send_datagram_reply(&conn, assoc_id, pkt_id, &src_dest, payload);
                    }
                    UdpRelayMode::UniStream => {
                        // Bounded UniStream reply semaphore prevents unbounded task OOM on slow clients.
                        let Ok(reply_permit) = Arc::clone(&state.uni_reply_sem).try_acquire_owned()
                        else {
                            continue;
                        };
                        if let Ok(frame) =
                            encode_packet_frame(assoc_id, pkt_id, 1, 0, Some(&src_dest), payload)
                        {
                            let c = conn.clone();
                            tokio::spawn(async move {
                                let _permit = reply_permit;
                                if let Ok(mut send) = c.open_uni().await {
                                    let _ = send.write_all(&frame).await;
                                    let _ = send.finish();
                                }
                            });
                        }
                    }
                }
            }
            state.remove_session_if_gen(assoc_id, generation);
        });

        Some(socket)
    }

    pub(crate) fn dissociate(&self, assoc_id: u16) {
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(session) = map.remove(&assoc_id) {
            let _ = session.shutdown.send(true);
        }
    }

    fn remove_session_if_gen(&self, assoc_id: u16, generation: u64) {
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if map.get(&assoc_id).is_some_and(|s| s.generation == generation)
            && let Some(session) = map.remove(&assoc_id)
        {
            let _ = session.shutdown.send(true);
        }
    }

    pub(crate) fn reap_idle(&self, idle_timeout: Duration) {
        let now = Instant::now();
        {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.retain(|_, session| {
                let last = *session.last_active.lock().unwrap_or_else(|e| e.into_inner());
                if now.duration_since(last) > idle_timeout {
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
    }

    pub(crate) fn shutdown_all(&self) {
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        for (_, session) in map.drain() {
            let _ = session.shutdown.send(true);
        }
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

fn send_datagram_reply(
    conn: &Connection,
    assoc_id: u16,
    pkt_id: u16,
    src_dest: &Destination,
    payload: &[u8],
) {
    let max_dgram = conn.max_datagram_size().unwrap_or(1200);
    // Overhead: 10 bytes fixed + up to 19 bytes IPv6 addr = 29 bytes
    let first_overhead = 10 + 19;
    let Some(max_chunk) = max_dgram.checked_sub(first_overhead) else {
        return;
    };
    if max_chunk == 0 {
        return;
    }

    if payload.len() <= max_chunk {
        if let Ok(frame) = encode_packet_frame(assoc_id, pkt_id, 1, 0, Some(src_dest), payload) {
            let _ = conn.send_datagram(frame);
        }
        return;
    }

    let chunks: Vec<&[u8]> = payload.chunks(max_chunk).collect();
    let Ok(frag_total) = u8::try_from(chunks.len()) else {
        return;
    };
    for (idx, chunk) in chunks.into_iter().enumerate() {
        let dest = if idx == 0 { Some(src_dest) } else { None };
        if let Ok(frame) = encode_packet_frame(assoc_id, pkt_id, frag_total, idx as u8, dest, chunk)
            && conn.send_datagram(frame).is_err()
        {
            break;
        }
    }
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
