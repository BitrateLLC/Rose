use crate::protocol::{decode_udp_message, encode_udp_message, UdpMessage};
use crate::{Dialer, Endpoint, SessionContext};
use bytes::Bytes;
use rose_core::quic::quinn::Connection;
use rose_core::with_optional_timeout;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;

const MAX_FRAGMENTS: usize = 256;
const MAX_TOTAL_FRAGMENT_BYTES: usize = 2 * 1024 * 1024;
const MAX_REASSEMBLED_PACKET_BYTES: usize = 65_535;
const FRAGMENT_TTL: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_DISPATCH: usize = 64;
const MAX_UDP_SESSIONS: usize = 1024;

pub(crate) struct UdpManager {
    conn: Connection,
    dialer: Arc<dyn Dialer>,
    peer: SocketAddr,
    user: Option<String>,
    connect_timeout: Option<Duration>,
    idle_timeout: Duration,
    next_session_id: AtomicU32,
    next_socket_gen: AtomicU64,
    next_msg_id: AtomicU16,
    sessions: Arc<Mutex<HashMap<u32, UdpSessionEntry>>>,
    fragments: Mutex<FragmentCache>,
    dispatch_sem: Arc<Semaphore>,
}

struct SocketSlot {
    socket_gen: u64,
    sock: Arc<UdpSocket>,
    task: tokio::task::JoinHandle<()>,
}

struct UdpSessionEntry {
    v4: Option<SocketSlot>,
    v6: Option<SocketSlot>,
    last_active: Instant,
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

    fn push(&mut self, msg: UdpMessage) -> Option<(u32, String, u16, Vec<u8>)> {
        if msg.frag_count == 0 || msg.frag_id >= msg.frag_count {
            return None;
        }
        if msg.frag_count == 1 {
            return Some((msg.session_id, msg.host, msg.port, msg.data));
        }

        let now = Instant::now();
        let key = (msg.session_id, msg.msg_id);
        let is_new = !self.entries.contains_key(&key);
        if (is_new && self.entries.len() >= MAX_FRAGMENTS)
            || self.total_bytes.saturating_add(msg.data.len()) > MAX_TOTAL_FRAGMENT_BYTES
        {
            self.reap_expired_in_place(now);
        }

        if let Some(existing) = self.entries.get(&key) {
            if existing.frag_count != msg.frag_count
                || now.saturating_duration_since(existing.created) >= FRAGMENT_TTL
            {
                if let Some(old) = self.entries.remove(&key) {
                    self.total_bytes = self.total_bytes.saturating_sub(old.total_bytes);
                }
            }
        }
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_FRAGMENTS {
            return None;
        }
        if self.total_bytes.saturating_add(msg.data.len()) > MAX_TOTAL_FRAGMENT_BYTES {
            return None;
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
            return None;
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
            return None;
        }

        let added = msg.data.len();
        entry.parts[idx] = Some(msg.data);
        entry.received += 1;
        entry.total_bytes += added;
        self.total_bytes += added;

        if entry.received == entry.frag_count as usize {
            let done = self.entries.remove(&key)?;
            self.total_bytes = self.total_bytes.saturating_sub(done.total_bytes);
            let mut combined = Vec::with_capacity(done.total_bytes);
            for part in done.parts {
                combined.extend_from_slice(&part?);
            }
            return Some((msg.session_id, done.host, done.port, combined));
        }
        None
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
    ) -> Arc<Self> {
        Arc::new(Self {
            conn,
            dialer,
            peer,
            user,
            connect_timeout,
            idle_timeout,
            next_session_id: AtomicU32::new(1),
            next_socket_gen: AtomicU64::new(1),
            next_msg_id: AtomicU16::new(1),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            fragments: Mutex::new(FragmentCache::new()),
            dispatch_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DISPATCH)),
        })
    }

    pub(crate) fn create_session(&self) -> Option<u32> {
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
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
                last_active: Instant::now(),
            },
        );
        Some(id)
    }

    pub(crate) fn close_session(&self, session_id: u32) {
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut entry) = map.remove(&session_id) {
            entry.abort_tasks();
        }
    }

    pub(crate) fn close_all(&self) {
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        for (_, mut entry) in map.drain() {
            entry.abort_tasks();
        }
    }

    pub(crate) fn handle_datagram(self: &Arc<Self>, raw: &[u8]) {
        let Some(msg) = decode_udp_message(raw) else {
            return;
        };
        // Validate session existence BEFORE touching FragmentCache so nonexistent session_ids cannot starve it.
        {
            let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if !map.contains_key(&msg.session_id) {
                return;
            }
        }
        let reassembled = {
            let mut cache = self.fragments.lock().unwrap_or_else(|e| e.into_inner());
            cache.push(msg)
        };
        let Some((session_id, host, port, payload)) = reassembled else {
            return;
        };
        if port == 0 || host.is_empty() {
            return;
        }
        let Ok(permit) = self.dispatch_sem.clone().try_acquire_owned() else {
            return;
        };
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = mgr.dispatch(session_id, host, port, payload).await;
        });
    }

    async fn dispatch(
        self: Arc<Self>,
        session_id: u32,
        host: String,
        port: u16,
        payload: Vec<u8>,
    ) -> io::Result<()> {
        let ctx = SessionContext {
            peer: Some(self.peer),
            user: self.user.clone(),
        };
        let endpoint = Endpoint::new(host, port);
        let addrs = with_optional_timeout(self.connect_timeout, async {
            self.dialer
                .resolve_udp(&ctx, &endpoint)
                .await
                .map_err(io::Error::other)
        })
        .await?;
        if addrs.is_empty() {
            return Ok(());
        }

        // Try each resolved target address (canonicalizing IPv4-mapped IPv6) for multi-address fallback.
        for raw_target in addrs {
            let target = SocketAddr::new(raw_target.ip().to_canonical(), raw_target.port());
            let is_v6 = target.is_ipv6();
            let sock = match self.get_or_bind_socket(session_id, is_v6).await {
                Ok(Some(s)) => s,
                Ok(None) => return Ok(()),
                Err(_) => continue,
            };
            if let Ok(sent) = sock.send_to(&payload, target).await {
                self.dialer.record_udp(&ctx, sent as u64, 0);
                return Ok(());
            }
        }
        Ok(())
    }

    async fn get_or_bind_socket(
        self: &Arc<Self>,
        session_id: u32,
        is_v6: bool,
    ) -> io::Result<Option<Arc<UdpSocket>>> {
        let existing = {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = map.get_mut(&session_id) else {
                return Ok(None);
            };
            entry.last_active = Instant::now();
            if is_v6 {
                entry.v6.as_ref().map(|s| Arc::clone(&s.sock))
            } else {
                entry.v4.as_ref().map(|s| Arc::clone(&s.sock))
            }
        };
        if let Some(s) = existing {
            return Ok(Some(s));
        }

        let bind_addr = if is_v6 {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let new_sock = Arc::new(UdpSocket::bind(bind_addr).await?);

        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = map.get_mut(&session_id) else {
            return Ok(None);
        };
        entry.last_active = Instant::now();
        let slot = if is_v6 { &mut entry.v6 } else { &mut entry.v4 };
        if let Some(already) = slot {
            return Ok(Some(Arc::clone(&already.sock)));
        }
        let socket_gen = self.next_socket_gen.fetch_add(1, Ordering::Relaxed);
        let recv_sock = Arc::clone(&new_sock);
        let mgr = Arc::clone(self);
        let task = tokio::spawn(async move {
            mgr.recv_loop(session_id, socket_gen, is_v6, recv_sock).await;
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
    ) {
        let mut buf = vec![0u8; 65_535];
        let poll_step = self
            .idle_timeout
            .min(Duration::from_secs(5))
            .max(Duration::from_millis(50));
        loop {
            match tokio::time::timeout(poll_step, sock.recv_from(&mut buf)).await {
                Ok(Ok((n, src))) => {
                    let canonical = SocketAddr::new(src.ip().to_canonical(), src.port());
                    {
                        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(entry) = map.get_mut(&session_id) {
                            entry.last_active = Instant::now();
                        } else {
                            break;
                        }
                    }
                    let ctx = SessionContext {
                        peer: Some(self.peer),
                        user: self.user.clone(),
                    };
                    self.dialer.record_udp(&ctx, 0, n as u64);
                    let host = canonical.ip().to_string();
                    self.send_datagram_back(session_id, &host, canonical.port(), &buf[..n]);
                }
                Ok(Err(err)) if is_transient_udp_error(&err) => continue,
                Ok(Err(_)) => break,
                Err(_) => {
                    // Check bidirectional session activity before closing socket
                    let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                    match map.get(&session_id) {
                        Some(entry) if entry.last_active.elapsed() < self.idle_timeout => continue,
                        _ => break,
                    }
                }
            }
        }
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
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

    fn send_datagram_back(&self, session_id: u32, host: &str, port: u16, payload: &[u8]) {
        let Some(max_dg) = self.conn.max_datagram_size() else {
            return;
        };
        let header_overhead = 14 + host.len();
        if max_dg <= header_overhead {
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
                let _ = self.conn.send_datagram(Bytes::from(raw));
            }
            return;
        }
        let total_frags = payload.len().div_ceil(chunk_max);
        if total_frags > u8::MAX as usize {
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
            if let Some(raw) = encode_udp_message(&msg) {
                let _ = self.conn.send_datagram(Bytes::from(raw));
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
