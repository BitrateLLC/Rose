use crate::protocol::{decode_udp_message, encode_udp_message, UdpMessage};
use crate::{Dialer, Endpoint, SessionContext};
use bytes::Bytes;
use rose_core::quic::quinn::Connection;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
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
    idle_timeout: Duration,
    next_session_id: AtomicU32,
    next_msg_id: AtomicU16,
    sessions: Arc<Mutex<HashMap<u32, UdpSessionEntry>>>,
    fragments: Mutex<FragmentCache>,
    dispatch_sem: Arc<Semaphore>,
}

struct UdpSessionEntry {
    generation: u64,
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
    v4_task: Option<tokio::task::JoinHandle<()>>,
    v6_task: Option<tokio::task::JoinHandle<()>>,
    last_active: Instant,
}

impl UdpSessionEntry {
    fn abort_tasks(&mut self) {
        if let Some(h) = self.v4_task.take() {
            h.abort();
        }
        if let Some(h) = self.v6_task.take() {
            h.abort();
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

    fn reap_expired(&mut self, now: Instant) {
        let expired: Vec<(u32, u16)> = self
            .entries
            .iter()
            .filter(|(_, e)| now.saturating_duration_since(e.created) >= FRAGMENT_TTL)
            .map(|(&k, _)| k)
            .collect();
        for k in expired {
            if let Some(e) = self.entries.remove(&k) {
                self.total_bytes = self.total_bytes.saturating_sub(e.total_bytes);
            }
        }
    }

    fn push(&mut self, msg: UdpMessage) -> Option<(u32, String, u16, Vec<u8>)> {
        if msg.frag_count == 0 || msg.frag_id >= msg.frag_count {
            return None;
        }
        if msg.frag_count == 1 {
            return Some((msg.session_id, msg.host, msg.port, msg.data));
        }

        let now = Instant::now();
        self.reap_expired(now);

        let key = (msg.session_id, msg.msg_id);
        if let Some(existing) = self.entries.get(&key) {
            if existing.frag_count != msg.frag_count {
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
        idle_timeout: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            conn,
            dialer,
            peer,
            user,
            idle_timeout,
            next_session_id: AtomicU32::new(1),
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
        let id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let id = if id == 0 {
            self.next_session_id.fetch_add(1, Ordering::Relaxed)
        } else {
            id
        };
        map.insert(
            id,
            UdpSessionEntry {
                generation: id as u64,
                v4: None,
                v6: None,
                v4_task: None,
                v6_task: None,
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
        {
            let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if !map.contains_key(&session_id) {
                return;
            }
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
        let addrs = self
            .dialer
            .resolve_udp(&ctx, &endpoint)
            .await
            .map_err(io::Error::other)?;
        let Some(&target) = addrs.first() else {
            return Ok(());
        };
        let is_v6 = target.is_ipv6();

        let existing = {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = map.get_mut(&session_id) else {
                return Ok(());
            };
            entry.last_active = Instant::now();
            if is_v6 {
                entry.v6.clone()
            } else {
                entry.v4.clone()
            }
        };

        let sock = if let Some(s) = existing {
            s
        } else {
            let bind_addr = if is_v6 {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            };
            let new_sock = Arc::new(UdpSocket::bind(bind_addr).await?);

            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = map.get_mut(&session_id) else {
                return Ok(());
            };
            let generation = entry.generation;
            let slot = if is_v6 { &mut entry.v6 } else { &mut entry.v4 };
            if let Some(already) = slot {
                Arc::clone(already)
            } else {
                *slot = Some(Arc::clone(&new_sock));
                let recv_sock = Arc::clone(&new_sock);
                let mgr = Arc::clone(&self);
                let handle = tokio::spawn(async move {
                    mgr.recv_loop(session_id, generation, is_v6, recv_sock).await;
                });
                if is_v6 {
                    entry.v6_task = Some(handle);
                } else {
                    entry.v4_task = Some(handle);
                }
                new_sock
            }
        };

        let _ = sock.send_to(&payload, target).await;
        Ok(())
    }

    async fn recv_loop(
        self: Arc<Self>,
        session_id: u32,
        generation: u64,
        is_v6: bool,
        sock: Arc<UdpSocket>,
    ) {
        let mut buf = vec![0u8; 65_535];
        loop {
            let res = tokio::time::timeout(self.idle_timeout, sock.recv_from(&mut buf)).await;
            match res {
                Ok(Ok((n, src))) => {
                    let host = src.ip().to_string();
                    let port = src.port();
                    self.send_datagram_back(session_id, &host, port, &buf[..n]);
                }
                Ok(Err(err)) if is_transient_udp_error(&err) => continue,
                _ => break,
            }
        }
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = map.get_mut(&session_id) {
            if entry.generation == generation {
                if is_v6 {
                    entry.v6 = None;
                    entry.v6_task = None;
                } else {
                    entry.v4 = None;
                    entry.v4_task = None;
                }
            }
        }
    }

    fn send_datagram_back(&self, session_id: u32, host: &str, port: u16, payload: &[u8]) {
        let max_dg = self.conn.max_datagram_size().unwrap_or(1200);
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
        let msg_id = self.next_msg_id.fetch_add(1, Ordering::Relaxed);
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
