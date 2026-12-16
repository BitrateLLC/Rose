//! XUDP / Mux.Cool (`CommandMux = 0x03`) frame codec and full TCP + UDP
//! multiplexed session relay with cross-connection Full-Cone NAT via `GlobalID`.

use crate::address::{decode_v2ray_destination, encode_v2ray_destination, Address, Destination};
use crate::policy::{Dialer, MeteredTcpStream, SessionContext};
use crate::udp::{canonical_address, is_ignorable_udp_error};
use crate::{Error, Result};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;
use tokio::time::Instant;

#[cfg(test)]
#[path = "../tests/unit/xudp.rs"]
mod tests;

pub const STATUS_NEW: u8 = 0x01;
pub const STATUS_KEEP: u8 = 0x02;
pub const STATUS_END: u8 = 0x03;
pub const STATUS_KEEP_ALIVE: u8 = 0x04;

pub const OPTION_DATA: u8 = 0x01;
pub const OPTION_ERROR: u8 = 0x02;

pub const NETWORK_TCP: u8 = 0x01;
pub const NETWORK_UDP: u8 = 0x02;

pub const GLOBAL_ID_LEN: usize = 8;

const MAX_META_LEN: usize = 512;
const MAX_UDP_SOCKETS: usize = 128;
const MAX_GLOBAL_UDP_SOCKETS: usize = 4096;
const MAX_ACTIVE_GLOBAL_IDS: usize = 1024;
const GLOBAL_UDP_IDLE_TTL: Duration = Duration::from_secs(60);
/// How often idle UDP sockets are looked for.
const UDP_SWEEP_INTERVAL: Duration = Duration::from_secs(30);
/// Cap on waiting for DNS answers still outstanding when the client half-closes.
const CLIENT_EOF_RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
const OUTBOUND_FRAME_CAPACITY: usize = 256;
const TCP_SUBSTREAM_CAPACITY: usize = 64;
const TCP_SUBSTREAM_CHUNK_SIZE: usize = 8192;
const MAX_TCP_SUBSTREAMS: usize = 256;
const TCP_SUBSTREAM_SEND_TIMEOUT: Duration = Duration::from_secs(2);
const TCP_SUBSTREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const TCP_SUBSTREAM_HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const INBOUND_FRAME_CAPACITY: usize = 16;
const MAX_PENDING_END_TASKS: usize = 1024;
const PENDING_END_TIMEOUT: Duration = Duration::from_secs(30);
/// Per-mux share of the overflow End tasks, so one connection that stops reading cannot
/// exhaust the process-wide pool for every other mux.
const MAX_PENDING_END_TASKS_PER_CONN: usize = 64;
const MAX_PENDING_UDP_RESOLVES: usize = 64;

/// XUDP / Mux.Cool frame session status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionStatus {
    New,
    Keep,
    End,
    KeepAlive,
}

impl SessionStatus {
    pub fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            STATUS_NEW => Ok(Self::New),
            STATUS_KEEP => Ok(Self::Keep),
            STATUS_END => Ok(Self::End),
            STATUS_KEEP_ALIVE => Ok(Self::KeepAlive),
            other => Err(Error::UnsupportedXudpStatus(other)),
        }
    }

    pub const fn as_byte(self) -> u8 {
        match self {
            Self::New => STATUS_NEW,
            Self::Keep => STATUS_KEEP,
            Self::End => STATUS_END,
            Self::KeepAlive => STATUS_KEEP_ALIVE,
        }
    }
}

/// Target transport network in an XUDP / Mux.Cool frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Network {
    Tcp,
    Udp,
}

impl Network {
    pub fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            NETWORK_TCP => Ok(Self::Tcp),
            NETWORK_UDP => Ok(Self::Udp),
            other => Err(Error::UnsupportedXudpNetwork(other)),
        }
    }

    pub const fn as_byte(self) -> u8 {
        match self {
            Self::Tcp => NETWORK_TCP,
            Self::Udp => NETWORK_UDP,
        }
    }
}

/// One decoded XUDP / Mux.Cool frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Frame {
    pub session_id: u16,
    pub status: SessionStatus,
    pub option: u8,
    pub network: Option<Network>,
    pub destination: Option<Destination>,
    pub global_id: Option<[u8; GLOBAL_ID_LEN]>,
    pub payload: Vec<u8>,
}

fn non_zero_global_id(raw: &[u8]) -> Option<[u8; GLOBAL_ID_LEN]> {
    if raw.len() < GLOBAL_ID_LEN {
        return None;
    }
    let mut gid = [0u8; GLOBAL_ID_LEN];
    gid.copy_from_slice(&raw[..GLOBAL_ID_LEN]);
    if gid == [0u8; GLOBAL_ID_LEN] {
        None
    } else {
        Some(gid)
    }
}

/// Asynchronously reads one XUDP / Mux.Cool frame from `reader`. Returns
/// `Ok(None)` on clean EOF at a frame boundary.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Frame>> {
    let mut len_buf = [0u8; 2];
    let first = reader.read(&mut len_buf[..1]).await?;
    if first == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut len_buf[1..]).await?;
    let meta_len = u16::from_be_bytes(len_buf) as usize;
    if !(4..=MAX_META_LEN).contains(&meta_len) {
        return Err(Error::InvalidXudpFrame);
    }
    let mut meta = vec![0u8; meta_len];
    reader.read_exact(&mut meta).await?;

    let session_id = u16::from_be_bytes([meta[0], meta[1]]);
    let status = SessionStatus::from_byte(meta[2])?;
    let option = meta[3];
    let rest = &meta[4..];

    let mut network = None;
    let mut destination = None;
    let mut global_id = None;

    match status {
        SessionStatus::New => {
            let (&net_byte, addr_bytes) = rest.split_first().ok_or(Error::InvalidXudpFrame)?;
            let net = Network::from_byte(net_byte)?;
            let (dest, tail) = decode_v2ray_destination(addr_bytes)?;
            network = Some(net);
            destination = Some(dest);
            // Xray (frame.go) reads the 8-byte GlobalID only on `New` UDP frames that carry
            // data; [0; 8] means absent and any other trailing metadata is padding.
            if net == Network::Udp && option & OPTION_DATA != 0 && tail.len() >= GLOBAL_ID_LEN {
                global_id = non_zero_global_id(tail);
            }
        }
        SessionStatus::Keep => {
            // Per Xray Mux.Cool frame.go: only parse destination when rest[0] == UDP.
            if let Some((&net_byte, addr_bytes)) = rest.split_first()
                && net_byte == NETWORK_UDP
            {
                // Bytes after the address on a Keep frame are padding, never a GlobalID.
                let (dest, _padding) = decode_v2ray_destination(addr_bytes)?;
                network = Some(Network::Udp);
                destination = Some(dest);
            }
        }
        SessionStatus::End | SessionStatus::KeepAlive => {
            // Trailing metadata / padding bytes are ignored per Xray Mux.Cool spec.
        }
    }

    let payload = if option & OPTION_DATA != 0 {
        let mut payload_len_buf = [0u8; 2];
        reader.read_exact(&mut payload_len_buf).await?;
        let payload_len = u16::from_be_bytes(payload_len_buf) as usize;
        let mut buf = vec![0u8; payload_len];
        reader.read_exact(&mut buf).await?;
        buf
    } else {
        Vec::new()
    };

    Ok(Some(Frame {
        session_id,
        status,
        option,
        network,
        destination,
        global_id,
        payload,
    }))
}

/// Encodes one XUDP / Mux.Cool frame into a byte vector.
pub fn encode_frame(frame: &Frame) -> Result<Vec<u8>> {
    let mut meta = Vec::with_capacity(32);
    meta.extend_from_slice(&frame.session_id.to_be_bytes());
    meta.push(frame.status.as_byte());
    meta.push(frame.option);

    if let (Some(net), Some(dest)) = (frame.network, &frame.destination) {
        meta.push(net.as_byte());
        encode_v2ray_destination(dest, &mut meta)?;
        if let Some(gid) = frame.global_id {
            meta.extend_from_slice(&gid);
        }
    }

    let meta_len = u16::try_from(meta.len()).map_err(|_| Error::PayloadTooLarge(meta.len()))?;
    let mut packet = Vec::with_capacity(2 + meta.len() + 2 + frame.payload.len());
    packet.extend_from_slice(&meta_len.to_be_bytes());
    packet.extend_from_slice(&meta);

    if frame.option & OPTION_DATA != 0 {
        let payload_len = u16::try_from(frame.payload.len())
            .map_err(|_| Error::PayloadTooLarge(frame.payload.len()))?;
        packet.extend_from_slice(&payload_len.to_be_bytes());
        packet.extend_from_slice(&frame.payload);
    }
    Ok(packet)
}

/// Asynchronously writes one XUDP / Mux.Cool frame into `writer`.
pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, frame: &Frame) -> Result<()> {
    let packet = encode_frame(frame)?;
    writer.write_all(&packet).await?;
    Ok(())
}

/// Cross-connection XUDP Full-Cone NAT socket registry keyed by
/// `(user_name, global_id, is_ipv6)`.
///
/// Retains unbound UDP NAT mappings for 60 seconds after a session/connection
/// closes so subsequent XUDP connections with the same non-zero `GlobalID`
/// preserve the exact outbound UDP port mapping (matching Xray's `XUDPManager`).
/// `(user_name, global_id, is_ipv6)` key of a shared Full-Cone NAT flow.
type FlowKey = (Option<String>, [u8; GLOBAL_ID_LEN], bool);

#[derive(Default)]
pub struct XudpRegistry {
    next_conn_id: AtomicU64,
    flows: Arc<Mutex<HashMap<FlowKey, SharedUdpFlow>>>,
    /// Periodically frees expired and idle flows; started with the first flow.
    sweeper: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for XudpRegistry {
    fn drop(&mut self) {
        if let Some(task) = self.sweeper.get_mut().unwrap_or_else(|e| e.into_inner()) {
            task.abort();
        }
    }
}

/// Time of the last datagram on a socket, in either direction.
#[derive(Clone)]
struct LastActive(Arc<Mutex<Instant>>);

impl LastActive {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Instant::now())))
    }

    fn touch(&self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    fn at(&self) -> Instant {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn is_idle(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.at()) >= crate::udp::UDP_SESSION_IDLE_TIMEOUT
    }
}

struct ActiveBinding {
    conn_id: u64,
    session_id: u16,
    out_tx: mpsc::Sender<OutboundEvent>,
}

struct SharedUdpFlow {
    socket: Arc<UdpSocket>,
    binding: Arc<Mutex<Option<ActiveBinding>>>,
    last_active: LastActive,
    expire_at: Option<Instant>,
    task: JoinHandle<()>,
}

impl Drop for SharedUdpFlow {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl XudpRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    fn alloc_conn_id(&self) -> u64 {
        self.next_conn_id.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn reap_expired(map: &mut HashMap<FlowKey, SharedUdpFlow>, now: Instant) {
        map.retain(|_, flow| {
            flow.expire_at.is_none_or(|exp| now < exp) && !flow.last_active.is_idle(now)
        });
    }

    /// Starts the sweep task, so flows are freed even when no new XUDP traffic ever
    /// arrives.
    fn ensure_sweeper(&self) {
        let mut sweeper = self.sweeper.lock().unwrap_or_else(|e| e.into_inner());
        if sweeper.as_ref().is_some_and(|task| !task.is_finished()) {
            return;
        }
        let flows = Arc::clone(&self.flows);
        *sweeper = Some(tokio::spawn(async move {
            loop {
                tokio::time::sleep(UDP_SWEEP_INTERVAL).await;
                Self::reap_expired(
                    &mut flows.lock().unwrap_or_else(|e| e.into_inner()),
                    Instant::now(),
                );
            }
        }));
    }

    /// Points an existing flow at `(conn_id, session_id)`. Returns its socket.
    fn try_attach(
        map: &mut HashMap<FlowKey, SharedUdpFlow>,
        key: &FlowKey,
        binding: ActiveBinding,
    ) -> Option<Arc<UdpSocket>> {
        let flow = map.get_mut(key)?;
        flow.last_active.touch();
        flow.expire_at = None;
        *flow.binding.lock().unwrap_or_else(|e| e.into_inner()) = Some(binding);
        Some(Arc::clone(&flow.socket))
    }

    async fn get_or_bind(
        &self,
        user: Option<String>,
        global_id: [u8; GLOBAL_ID_LEN],
        is_v6: bool,
        conn_id: u64,
        session_id: u16,
        out_tx: &mpsc::Sender<OutboundEvent>,
    ) -> Option<Arc<UdpSocket>> {
        let key = (user, global_id, is_v6);
        let make_binding = || ActiveBinding {
            conn_id,
            session_id,
            out_tx: out_tx.clone(),
        };

        {
            let mut map = self.flows.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            Self::reap_expired(&mut map, now);
            if let Some(socket) = Self::try_attach(&mut map, &key, make_binding()) {
                return Some(socket);
            }
        }

        let bind = if is_v6 { "[::]:0" } else { "0.0.0.0:0" };
        let raw_socket = UdpSocket::bind(bind).await.ok()?;

        let mut map = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        Self::reap_expired(&mut map, now);
        // Another connection may have bound this GlobalID while we were binding: join its
        // flow (dropping our socket) instead of replacing it, which would orphan the
        // socket the other connection already sends from.
        if let Some(socket) = Self::try_attach(&mut map, &key, make_binding()) {
            return Some(socket);
        }

        let socket = Arc::new(raw_socket);
        let binding = Arc::new(Mutex::new(Some(make_binding())));
        let rx_socket = Arc::clone(&socket);
        let rx_binding = Arc::clone(&binding);
        let last_active = LastActive::new();
        let rx_active = last_active.clone();
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 1 << 16];
            loop {
                match rx_socket.recv_from(&mut buf).await {
                    Ok((len, source)) => {
                        if len <= u16::MAX as usize {
                            let target = {
                                let guard = rx_binding.lock().unwrap_or_else(|e| e.into_inner());
                                guard
                                    .as_ref()
                                    .map(|b| (b.session_id, b.out_tx.clone()))
                            };
                            if let Some((sid, tx)) = target {
                                rx_active.touch();
                                let ev = OutboundEvent::UdpReply {
                                    session_id: sid,
                                    source: canonical_address(source),
                                    payload: buf[..len].to_vec(),
                                };
                                let _ = tx.try_send(ev);
                            }
                        }
                    }
                    Err(err) if is_ignorable_udp_error(&err) => continue,
                    Err(_) => break,
                }
            }
        });

        if map.len() >= MAX_GLOBAL_UDP_SOCKETS
            && let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, f)| (f.expire_at.is_none(), f.last_active.at()))
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_key);
        }
        map.insert(
            key,
            SharedUdpFlow {
                socket: Arc::clone(&socket),
                binding,
                last_active,
                expire_at: None,
                task,
            },
        );
        drop(map);
        self.ensure_sweeper();
        Some(socket)
    }

    fn release_binding(
        &self,
        user: &Option<String>,
        global_id: [u8; GLOBAL_ID_LEN],
        conn_id: u64,
        session_id: Option<u16>,
    ) {
        let now = Instant::now();
        let mut map = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        for is_v6 in [false, true] {
            let key = (user.clone(), global_id, is_v6);
            if let Some(flow) = map.get_mut(&key) {
                let mut b = flow.binding.lock().unwrap_or_else(|e| e.into_inner());
                let matches = b.as_ref().is_some_and(|cur| {
                    cur.conn_id == conn_id && session_id.is_none_or(|sid| cur.session_id == sid)
                });
                if matches {
                    *b = None;
                    flow.expire_at = Some(now + GLOBAL_UDP_IDLE_TTL);
                }
            }
        }
        Self::reap_expired(&mut map, now);
    }

    /// Hands a flow bound to `(conn_id, from_sid)` over to `to_sid` (another live
    /// session on the same mux that shares the GlobalID).
    fn rebind_session(
        &self,
        user: &Option<String>,
        global_id: [u8; GLOBAL_ID_LEN],
        conn_id: u64,
        from_sid: u16,
        to_sid: u16,
    ) {
        let map = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        for is_v6 in [false, true] {
            if let Some(flow) = map.get(&(user.clone(), global_id, is_v6)) {
                let mut b = flow.binding.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(cur) = b.as_mut()
                    && cur.conn_id == conn_id
                    && cur.session_id == from_sid
                {
                    cur.session_id = to_sid;
                }
            }
        }
    }
}

/// Options controlling [`relay_mux`] behavior.
#[derive(Clone)]
pub struct MuxOptions {
    /// Whether `Network::Tcp` sub-sessions are allowed (false for VLESS Vision).
    pub allow_tcp: bool,
    /// Optional server-wide [`XudpRegistry`] for cross-connection Full-Cone NAT.
    pub registry: Option<Arc<XudpRegistry>>,
}

impl Default for MuxOptions {
    fn default() -> Self {
        Self {
            allow_tcp: true,
            registry: None,
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum LocalSocketKey {
    GlobalId([u8; GLOBAL_ID_LEN]),
    SessionId(u16),
}

enum MuxSession {
    Udp {
        default_destination: Option<Destination>,
        global_id: Option<[u8; GLOBAL_ID_LEN]>,
        /// Unique per sub-session, so late resolutions of a reused id are discarded.
        generation: u64,
    },
    Tcp {
        tx: Option<mpsc::Sender<Vec<u8>>>,
        /// `None` while the outbound dial is still in flight.
        task: Option<JoinHandle<()>>,
        /// Unique per-connection id matching an in-flight dial to this session.
        generation: u64,
    },
}

impl Drop for MuxSession {
    fn drop(&mut self) {
        if let Self::Tcp { task, .. } = self
            && let Some(handle) = task.take()
        {
            handle.abort();
        }
    }
}

struct BoundLocalSocket {
    socket: Arc<UdpSocket>,
    active_session_id: Arc<std::sync::atomic::AtomicU16>,
    last_active: LastActive,
    task: JoinHandle<()>,
}

impl Drop for BoundLocalSocket {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct AbortOnDropHandle(JoinHandle<()>);

impl Drop for AbortOnDropHandle {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct GlobalIdReleaseGuard {
    registry: Option<Arc<XudpRegistry>>,
    user: Option<String>,
    conn_id: u64,
    ids: HashSet<[u8; GLOBAL_ID_LEN]>,
}

impl GlobalIdReleaseGuard {
    fn new(registry: Option<Arc<XudpRegistry>>, user: Option<String>, conn_id: u64) -> Self {
        Self {
            registry,
            user,
            conn_id,
            ids: HashSet::new(),
        }
    }

    /// Registers `gid` for cleanup on drop. Returns `true` if tracked (within cap),
    /// `false` if this connection has already tracked `MAX_ACTIVE_GLOBAL_IDS` distinct IDs.
    fn track(&mut self, gid: [u8; GLOBAL_ID_LEN]) -> bool {
        if self.ids.contains(&gid) {
            return true;
        }
        if self.ids.len() >= MAX_ACTIVE_GLOBAL_IDS {
            return false;
        }
        self.ids.insert(gid);
        true
    }

    fn untrack(&mut self, gid: &[u8; GLOBAL_ID_LEN]) {
        self.ids.remove(gid);
    }
}

impl Drop for GlobalIdReleaseGuard {
    fn drop(&mut self) {
        if let Some(reg) = &self.registry {
            for &gid in &self.ids {
                reg.release_binding(&self.user, gid, self.conn_id, None);
            }
        }
    }
}

enum OutboundEvent {
    UdpReply {
        session_id: u16,
        source: SocketAddr,
        payload: Vec<u8>,
    },
    Frame(Frame),
}

fn end_frame(session_id: u16, option: u8) -> Frame {
    Frame {
        session_id,
        status: SessionStatus::End,
        option,
        network: None,
        destination: None,
        global_id: None,
        payload: Vec::new(),
    }
}

/// Queues an End frame without blocking the caller. If the outbound queue is full the
/// frame is handed to a short-lived task instead of being dropped, so the client never
/// waits forever on a sub-stream the server already rejected or tore down.
///
/// The overflow tasks are capped per mux and process-wide and time out, so a client that
/// floods frames while never reading cannot pile up unbounded tasks or starve other muxes.
fn send_end(out: &MuxOut, session_id: u16, option: u8) {
    static OVERFLOW_SLOTS: tokio::sync::Semaphore =
        tokio::sync::Semaphore::const_new(MAX_PENDING_END_TASKS);
    if let Err(mpsc::error::TrySendError::Full(event)) =
        out.tx.try_send(OutboundEvent::Frame(end_frame(session_id, option)))
    {
        let Ok(conn_slot) = Arc::clone(&out.end_slots).try_acquire_owned() else {
            return;
        };
        let Ok(slot) = OVERFLOW_SLOTS.try_acquire() else {
            return;
        };
        let out_tx = out.tx.clone();
        tokio::spawn(async move {
            let _slots = (slot, conn_slot);
            let _ = tokio::time::timeout(PENDING_END_TIMEOUT, out_tx.send(event)).await;
        });
    }
}

/// Outbound frame queue of one mux plus its share of overflow End tasks.
struct MuxOut {
    tx: mpsc::Sender<OutboundEvent>,
    end_slots: Arc<tokio::sync::Semaphore>,
}

/// Releases what a UDP sub-session held: its GlobalID binding (once no other live
/// session on this mux uses the same GlobalID) and, when `release_session_sockets`
/// is set, the local sockets keyed by its session id.
#[allow(clippy::too_many_arguments)]
fn release_udp_resources(
    session_id: u16,
    global_id: Option<[u8; GLOBAL_ID_LEN]>,
    release_session_sockets: bool,
    sessions: &HashMap<u16, MuxSession>,
    gid_guard: &mut GlobalIdReleaseGuard,
    registry: Option<&XudpRegistry>,
    user: &Option<String>,
    conn_id: u64,
    local_sockets: &mut HashMap<(LocalSocketKey, bool), BoundLocalSocket>,
) {
    if let Some(gid) = global_id {
        let survivor = sessions.iter().find_map(|(sid, s)| {
            matches!(s, MuxSession::Udp { global_id: Some(g), .. } if *g == gid).then_some(*sid)
        });
        match survivor {
            // Another session on this mux shares the GlobalID: route its replies there
            // instead of to the session id that just went away.
            Some(other_sid) => {
                if let Some(reg) = registry {
                    reg.rebind_session(user, gid, conn_id, session_id, other_sid);
                }
                for is_v6 in [false, true] {
                    if let Some(bound) = local_sockets.get(&(LocalSocketKey::GlobalId(gid), is_v6)) {
                        let _ = bound.active_session_id.compare_exchange(
                            session_id,
                            other_sid,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        );
                    }
                }
            }
            None => {
                gid_guard.untrack(&gid);
                if let Some(reg) = registry {
                    reg.release_binding(user, gid, conn_id, Some(session_id));
                }
                local_sockets.remove(&(LocalSocketKey::GlobalId(gid), false));
                local_sockets.remove(&(LocalSocketKey::GlobalId(gid), true));
            }
        }
    } else if release_session_sockets {
        local_sockets.remove(&(LocalSocketKey::SessionId(session_id), false));
        local_sockets.remove(&(LocalSocketKey::SessionId(session_id), true));
    }
}

/// Result of an in-flight TCP sub-stream dial.
struct ConnectDone {
    sid: u16,
    generation: u64,
    sub_rx: mpsc::Receiver<Vec<u8>>,
    result: Result<MeteredTcpStream>,
}

/// Result of an in-flight UDP destination resolution.
struct ResolveDone {
    session_id: u16,
    generation: u64,
    global_id: Option<[u8; GLOBAL_ID_LEN]>,
    use_registry: bool,
    target: Option<SocketAddr>,
    payload: Vec<u8>,
}

type PendingConnect<'a> = Pin<Box<dyn Future<Output = ConnectDone> + Send + 'a>>;
type PendingResolve<'a> = Pin<Box<dyn Future<Output = ResolveDone> + Send + 'a>>;

/// `(session id, generation)` of a TCP sub-stream whose relay task finished.
type SubstreamDone = (u16, u64);

/// Resolves with the first finished future among `pending` (removing it from the set).
/// Pending only if `pending` is empty or nothing has finished yet.
fn next_ready<'s, 'a, T>(
    pending: &'s mut Vec<Pin<Box<dyn Future<Output = T> + Send + 'a>>>,
) -> impl Future<Output = T> + 's {
    std::future::poll_fn(move |cx| {
        for idx in 0..pending.len() {
            if let Poll::Ready(done) = pending[idx].as_mut().poll(cx) {
                drop(pending.swap_remove(idx));
                return Poll::Ready(done);
            }
        }
        Poll::Pending
    })
}

/// TCP sub-stream relays the client already ended (draining the target's response),
/// tagged with their session id so a reused id can abort them.
type DrainingTcp = Vec<(u16, AbortOnDropHandle)>;

/// Aborts draining relays / dials still attached to `sid` before the id is reused, so
/// their late frames cannot be attributed to the new sub-session.
fn purge_draining(sid: u16, draining_tcp: &mut DrainingTcp, draining_connects: &mut HashMap<u64, u16>) {
    draining_tcp.retain(|(id, h)| *id != sid && !h.0.is_finished());
    draining_connects.retain(|_, id| *id != sid);
}

/// Applies a finished dial: spawns the relay task if the sub-stream is still live (or was
/// gracefully ended by the client while dialing), otherwise drops the connection.
fn finish_tcp_connect(
    done: ConnectDone,
    sessions: &mut HashMap<u16, MuxSession>,
    draining_tcp: &mut DrainingTcp,
    draining_connects: &mut HashMap<u64, u16>,
    out: &MuxOut,
    done_tx: &mpsc::UnboundedSender<SubstreamDone>,
) {
    let ConnectDone {
        sid,
        generation,
        sub_rx,
        result,
    } = done;
    let live = matches!(
        sessions.get(&sid),
        Some(MuxSession::Tcp { generation: g, task: None, .. }) if *g == generation
    );
    let draining = !live && draining_connects.remove(&generation).is_some();
    match result {
        Ok(remote) => {
            if live || draining {
                let handle = spawn_tcp_substream(
                    sid,
                    generation,
                    remote,
                    sub_rx,
                    out.tx.clone(),
                    done_tx.clone(),
                );
                if live {
                    if let Some(MuxSession::Tcp { task, .. }) = sessions.get_mut(&sid) {
                        *task = Some(handle);
                    }
                } else {
                    draining_tcp.retain(|(_, h)| !h.0.is_finished());
                    draining_tcp.push((sid, AbortOnDropHandle(handle)));
                }
            }
            // Otherwise the sub-stream was aborted or its id reused: drop `remote`.
        }
        Err(_) => {
            if live {
                sessions.remove(&sid);
            }
            // A client that ended the sub-stream while dialing still waits for our End.
            if live || draining {
                send_end(out, sid, OPTION_ERROR);
            }
        }
    }
}

/// Spawns the bidirectional relay between a connected target and one Mux TCP sub-stream.
///
/// When the target closes first the End frame is sent and the uplink is torn down too:
/// Xray clients abort the sub-stream on End without answering, so waiting for the
/// client's End would pin the session (and its slot) forever. `done_tx` tells the mux
/// loop to drop the session once the task is over.
fn spawn_tcp_substream(
    sid: u16,
    generation: u64,
    remote: MeteredTcpStream,
    mut sub_rx: mpsc::Receiver<Vec<u8>>,
    sub_out_tx: mpsc::Sender<OutboundEvent>,
    done_tx: mpsc::UnboundedSender<SubstreamDone>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let (mut r_read, mut r_write) = remote.into_split();
        let uplink_done = Arc::new(AtomicBool::new(false));
        let uplink_notify = Arc::new(Notify::new());
        let up_done_flag = Arc::clone(&uplink_done);
        let up_done_notify = Arc::clone(&uplink_notify);
        let up = async move {
            while let Some(chunk) = sub_rx.recv().await {
                if !chunk.is_empty() && r_write.write_all(&chunk).await.is_err() {
                    up_done_flag.store(true, Ordering::Release);
                    up_done_notify.notify_one();
                    return false;
                }
            }
            let _ = r_write.shutdown().await;
            up_done_flag.store(true, Ordering::Release);
            up_done_notify.notify_one();
            true
        };
        let down = async move {
            let mut buf = vec![0u8; TCP_SUBSTREAM_CHUNK_SIZE];
            let mut had_err = false;
            loop {
                let half_closed = uplink_done.load(Ordering::Acquire);
                let idle = if half_closed {
                    TCP_SUBSTREAM_HALF_CLOSE_IDLE_TIMEOUT
                } else {
                    TCP_SUBSTREAM_IDLE_TIMEOUT
                };
                let read_res = if half_closed {
                    tokio::time::timeout(idle, r_read.read(&mut buf))
                        .await
                        .map_err(|_| ())
                } else {
                    let timer = tokio::time::sleep(idle);
                    tokio::pin!(timer);
                    tokio::select! {
                        r = r_read.read(&mut buf) => Ok(r),
                        _ = uplink_notify.notified() => {
                            // Uplink closed while idle: re-enter with shortened half-close timeout.
                            continue;
                        }
                        _ = &mut timer => Err(()),
                    }
                    .map_err(|_| ())
                };
                match read_res {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        let f = Frame {
                            session_id: sid,
                            status: SessionStatus::Keep,
                            option: OPTION_DATA,
                            network: None,
                            destination: None,
                            global_id: None,
                            payload: buf[..n].to_vec(),
                        };
                        if sub_out_tx.send(OutboundEvent::Frame(f)).await.is_err() {
                            return;
                        }
                    }
                    Ok(Err(_)) | Err(_) => {
                        had_err = true;
                        break;
                    }
                }
            }
            let _ = sub_out_tx
                .send(OutboundEvent::Frame(end_frame(
                    sid,
                    if had_err { OPTION_ERROR } else { 0 },
                )))
                .await;
        };
        tokio::pin!(up);
        tokio::pin!(down);
        tokio::select! {
            // Target finished (End sent): stop the uplink as well.
            () = &mut down => {}
            _ = &mut up => down.await,
        }
        let _ = done_tx.send((sid, generation));
    })
}

/// Backwards-compatible entry point relaying Mux.Cool / XUDP frames with TCP+UDP support.
pub async fn relay<R, W>(
    context: &SessionContext,
    dialer: &dyn Dialer,
    reader: R,
    writer: W,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    relay_mux(context, dialer, reader, writer, MuxOptions::default()).await
}

/// Asynchronously relays a Mux.Cool / XUDP (`CommandMux = 0x03`) stream supporting
/// both TCP sub-streams (when `options.allow_tcp` is true) and Full-Cone NAT UDP
/// sub-streams (with cross-connection `GlobalID` persistence when `options.registry`
/// is supplied).
pub async fn relay_mux<R, W>(
    context: &SessionContext,
    dialer: &dyn Dialer,
    mut reader: R,
    mut writer: W,
    options: MuxOptions,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let (out_tx, mut out_rx) = mpsc::channel::<OutboundEvent>(OUTBOUND_FRAME_CAPACITY);
    let conn_id = options
        .registry
        .as_ref()
        .map_or(1, |reg| reg.alloc_conn_id());

    let upload_fut = async {
        // Drop guard guarantees every GlobalID binding is released back to XudpRegistry
        // even if `download_fut` errors first and `tokio::select!` drops `upload_fut`.
        let mut gid_guard =
            GlobalIdReleaseGuard::new(options.registry.clone(), context.user.clone(), conn_id);

        // Frame decoding runs as its own future so that TCP sub-stream dials, which are
        // driven concurrently below, never stall parsing for sibling sub-streams.
        let (frame_tx, mut frame_rx) = mpsc::channel::<Frame>(INBOUND_FRAME_CAPACITY);
        let read_fut = async move {
            while let Some(frame) = read_frame(&mut reader).await? {
                if frame_tx.send(frame).await.is_err() {
                    break;
                }
            }
            Ok::<(), Error>(())
        };

        let process_fut = async {
            let mut sessions: HashMap<u16, MuxSession> = HashMap::new();
            let mut draining_tcp: DrainingTcp = Vec::new();
            let mut local_sockets: HashMap<(LocalSocketKey, bool), BoundLocalSocket> =
                HashMap::new();
            // In-flight dials, plus (generation -> sid) of sub-streams the client ended
            // gracefully while still dialing (still relayed and drained once connected).
            let mut pending_connects: Vec<PendingConnect<'_>> = Vec::new();
            let mut draining_connects: HashMap<u64, u16> = HashMap::new();
            // Domain resolutions run concurrently so a slow DNS answer for one UDP
            // destination never stalls frames of every other sub-session.
            let mut pending_resolves: Vec<PendingResolve<'_>> = Vec::new();
            let (done_tx, mut done_rx) = mpsc::unbounded_channel::<SubstreamDone>();
            let mut next_generation: u64 = 0;
            // Sockets of idle sub-sessions are closed; a later datagram binds a new one.
            let mut sweep = tokio::time::interval(UDP_SWEEP_INTERVAL);
            sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mux_out = MuxOut {
                tx: out_tx.clone(),
                end_slots: Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_END_TASKS_PER_CONN)),
            };

            loop {
                let frame = tokio::select! {
                    maybe = frame_rx.recv() => match maybe {
                        Some(frame) => frame,
                        None => {
                            // A clean EOF is a half-close: the client sent everything
                            // but may still read the replies.
                            drain_after_client_eof(
                                &mut sessions,
                                &mut draining_tcp,
                                &mut draining_connects,
                                &mut pending_connects,
                                &mut done_rx,
                                UdpDrain {
                                    context,
                                    dialer,
                                    registry: options.registry.as_deref(),
                                    conn_id,
                                    local_sockets: &mut local_sockets,
                                    pending_resolves: &mut pending_resolves,
                                },
                                &mux_out,
                                &done_tx,
                            )
                            .await;
                            break;
                        }
                    },
                    done = next_ready(&mut pending_connects), if !pending_connects.is_empty() => {
                        finish_tcp_connect(
                            done,
                            &mut sessions,
                            &mut draining_tcp,
                            &mut draining_connects,
                            &mux_out,
                            &done_tx,
                        );
                        continue;
                    }
                    _ = sweep.tick() => {
                        let now = Instant::now();
                        local_sockets.retain(|_, bound| !bound.last_active.is_idle(now));
                        continue;
                    }
                    Some((sid, generation)) = done_rx.recv() => {
                        if matches!(
                            sessions.get(&sid),
                            Some(MuxSession::Tcp { generation: g, .. }) if *g == generation
                        ) {
                            sessions.remove(&sid);
                        }
                        draining_tcp.retain(|(_, h)| !h.0.is_finished());
                        continue;
                    }
                    done = next_ready(&mut pending_resolves), if !pending_resolves.is_empty() => {
                        // Drop the datagram if its session ended (or its id was reused) while
                        // resolving, so a released GlobalID is not re-bound.
                        let still_live = matches!(
                            sessions.get(&done.session_id),
                            Some(MuxSession::Udp { generation, .. }) if *generation == done.generation
                        );
                        if still_live && let Some(target) = done.target {
                            send_xudp_to(
                                context,
                                dialer,
                                if done.use_registry { options.registry.as_deref() } else { None },
                                conn_id,
                                &mut local_sockets,
                                &out_tx,
                                done.global_id,
                                done.session_id,
                                target,
                                &done.payload,
                            )
                            .await;
                        }
                        continue;
                    }
                };
                match frame.status {
                    SessionStatus::New => match frame.network {
                        Some(Network::Udp) => {
                            purge_draining(frame.session_id, &mut draining_tcp, &mut draining_connects);
                            let gid = frame.global_id.filter(|g| *g != [0u8; GLOBAL_ID_LEN]);
                            let use_registry = gid.is_some_and(|g| gid_guard.track(g));
                            let destination = frame.destination.clone();
                            next_generation += 1;
                            let udp_generation = next_generation;
                            let previous = sessions.insert(
                                frame.session_id,
                                MuxSession::Udp {
                                    default_destination: destination.clone(),
                                    global_id: gid,
                                    generation: udp_generation,
                                },
                            );
                            // A reused session id must not leak the old GlobalID binding.
                            if let Some(MuxSession::Udp {
                                global_id: old_gid, ..
                            }) = previous
                                && old_gid.is_some()
                                && old_gid != gid
                            {
                                release_udp_resources(
                                    frame.session_id,
                                    old_gid,
                                    false,
                                    &sessions,
                                    &mut gid_guard,
                                    options.registry.as_deref(),
                                    &context.user,
                                    conn_id,
                                    &mut local_sockets,
                                );
                            }
                            if frame.option & OPTION_DATA != 0
                                && let Some(dest) = destination
                            {
                                dispatch_udp(
                                    context,
                                    dialer,
                                    options.registry.as_deref(),
                                    use_registry,
                                    conn_id,
                                    &mut local_sockets,
                                    &mut pending_resolves,
                                    &out_tx,
                                    gid,
                                    (frame.session_id, udp_generation),
                                    dest,
                                    frame.payload,
                                )
                                .await;
                            }
                        }
                        Some(Network::Tcp) => {
                            if !options.allow_tcp {
                                return Err(Error::UnsupportedXudpNetwork(NETWORK_TCP));
                            }
                            let Some(dest) = frame.destination else {
                                return Err(Error::InvalidXudpFrame);
                            };
                            // Abort any previous session sharing this session_id (releasing a UDP
                            // session's GlobalID / sockets) and any draining relay still using it.
                            purge_draining(frame.session_id, &mut draining_tcp, &mut draining_connects);
                            if let Some(MuxSession::Udp { global_id, .. }) =
                                sessions.remove(&frame.session_id)
                            {
                                release_udp_resources(
                                    frame.session_id,
                                    global_id,
                                    true,
                                    &sessions,
                                    &mut gid_guard,
                                    options.registry.as_deref(),
                                    &context.user,
                                    conn_id,
                                    &mut local_sockets,
                                );
                            }
                            let tcp_count = sessions
                                .values()
                                .filter(|s| matches!(s, MuxSession::Tcp { .. }))
                                .count()
                                + draining_tcp.len()
                                + draining_connects.len();
                            if tcp_count >= MAX_TCP_SUBSTREAMS {
                                send_end(&mux_out, frame.session_id, OPTION_ERROR);
                                continue;
                            }

                            let (sub_tx, sub_rx) = mpsc::channel::<Vec<u8>>(TCP_SUBSTREAM_CAPACITY);
                            if frame.option & OPTION_DATA != 0 && !frame.payload.is_empty() {
                                let _ = sub_tx.try_send(frame.payload);
                            }

                            // Dial concurrently: a slow or black-holed destination must not
                            // stall frame processing for every other sub-stream on this mux.
                            let sid = frame.session_id;
                            next_generation += 1;
                            let generation = next_generation;
                            let endpoint = dest.to_endpoint();
                            pending_connects.push(Box::pin(async move {
                                let result = dialer.connect_tcp_metered(context, &endpoint).await;
                                ConnectDone {
                                    sid,
                                    generation,
                                    sub_rx,
                                    result,
                                }
                            }));
                            sessions.insert(
                                sid,
                                MuxSession::Tcp {
                                    tx: Some(sub_tx),
                                    task: None,
                                    generation,
                                },
                            );
                        }
                        None => return Err(Error::InvalidXudpFrame),
                    },
                    SessionStatus::Keep => {
                        if let Some(net) = frame.network
                            && net != Network::Udp
                        {
                            return Err(Error::UnsupportedXudpNetwork(net.as_byte()));
                        }

                        if let Some(MuxSession::Tcp {
                            tx: Some(tx),
                            generation,
                            ..
                        }) = sessions.get(&frame.session_id)
                        {
                            if frame.option & OPTION_DATA != 0 && !frame.payload.is_empty() {
                                let tx = tx.clone();
                                let generation = *generation;
                                // A closed channel means the relay task already finished (or is
                                // finishing) and sends End itself; answering with another
                                // End(ERROR) could kill a quickly reused session id.
                                let timed_out = match tx.try_send(frame.payload) {
                                    Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => false,
                                    Err(mpsc::error::TrySendError::Full(payload)) => {
                                        // Bound backpressure wait so one stalled TCP substream
                                        // cannot HOL-block all healthy sibling substreams. Keep
                                        // driving in-flight dials meanwhile: this sub-stream may
                                        // itself be waiting for its dial to drain its buffer.
                                        let deadline = Instant::now() + TCP_SUBSTREAM_SEND_TIMEOUT;
                                        loop {
                                            tokio::select! {
                                                permit = tx.reserve() => match permit {
                                                    Ok(permit) => {
                                                        permit.send(payload);
                                                        break false;
                                                    }
                                                    Err(_) => break false,
                                                },
                                                done = next_ready(&mut pending_connects), if !pending_connects.is_empty() => {
                                                    finish_tcp_connect(
                                                        done,
                                                        &mut sessions,
                                                        &mut draining_tcp,
                                                        &mut draining_connects,
                                                        &mux_out,
                                                        &done_tx,
                                                    );
                                                }
                                                _ = tokio::time::sleep_until(deadline) => break true,
                                            }
                                        }
                                    }
                                };
                                // A dial failure handled while waiting may already have removed
                                // the session and sent End(ERROR); never send a second one.
                                if timed_out
                                    && matches!(
                                        sessions.get(&frame.session_id),
                                        Some(MuxSession::Tcp { generation: g, .. }) if *g == generation
                                    )
                                {
                                    sessions.remove(&frame.session_id);
                                    send_end(&mux_out, frame.session_id, OPTION_ERROR);
                                }
                            }
                            continue;
                        }

                        // UDP Keep (or implicit UDP session creation for XUDP clients). Per
                        // Xray, a Keep frame never carries (or changes) the GlobalID.
                        if !sessions.contains_key(&frame.session_id) && frame.destination.is_none()
                        {
                            // Unknown session Keep without destination -> signal End per Xray carrier.go.
                            send_end(&mux_out, frame.session_id, 0);
                            continue;
                        }

                        if !sessions.contains_key(&frame.session_id) {
                            // Implicit creation reuses the id like New does: drop draining
                            // TCP relays / dials still attached to it.
                            purge_draining(frame.session_id, &mut draining_tcp, &mut draining_connects);
                        }
                        let entry = sessions.entry(frame.session_id).or_insert_with(|| {
                            next_generation += 1;
                            MuxSession::Udp {
                                default_destination: frame.destination.clone(),
                                global_id: None,
                                generation: next_generation,
                            }
                        });
                        if let MuxSession::Udp {
                            default_destination,
                            global_id,
                            generation: udp_generation,
                        } = entry
                        {
                            let target_dest = frame
                                .destination
                                .clone()
                                .or_else(|| default_destination.clone());
                            let gid = *global_id;
                            let use_registry = gid.is_some_and(|g| gid_guard.track(g));
                            if frame.option & OPTION_DATA != 0
                                && let Some(dest) = target_dest
                            {
                                dispatch_udp(
                                    context,
                                    dialer,
                                    options.registry.as_deref(),
                                    use_registry,
                                    conn_id,
                                    &mut local_sockets,
                                    &mut pending_resolves,
                                    &out_tx,
                                    gid,
                                    (frame.session_id, *udp_generation),
                                    dest,
                                    frame.payload,
                                )
                                .await;
                            }
                        }
                    }
                    SessionStatus::End => {
                        if let Some(mut removed) = sessions.remove(&frame.session_id) {
                            match &mut removed {
                                MuxSession::Tcp {
                                    tx,
                                    task,
                                    generation,
                                } => {
                                    // Drop tx to close target write half gracefully; if not Error,
                                    // keep the task supervised in `draining_tcp` (bounded by
                                    // MAX_TCP_SUBSTREAMS and aborted if parent mux closes).
                                    tx.take();
                                    if frame.option & OPTION_ERROR == 0 {
                                        if let Some(handle) = task.take() {
                                            draining_tcp.retain(|(_, h)| !h.0.is_finished());
                                            draining_tcp
                                                .push((frame.session_id, AbortOnDropHandle(handle)));
                                        } else {
                                            // Still dialing: relay buffered data once connected.
                                            draining_connects.insert(*generation, frame.session_id);
                                        }
                                    }
                                }
                                MuxSession::Udp { global_id, .. } => {
                                    release_udp_resources(
                                        frame.session_id,
                                        *global_id,
                                        true,
                                        &sessions,
                                        &mut gid_guard,
                                        options.registry.as_deref(),
                                        &context.user,
                                        conn_id,
                                        &mut local_sockets,
                                    );
                                }
                            }
                        }
                    }
                    SessionStatus::KeepAlive => {}
                }
            }
            Ok::<(), Error>(())
        };

        let res = tokio::try_join!(read_fut, process_fut).map(|_| ());
        drop(gid_guard);
        drop(out_tx);
        res
    };

    let uplink_done = Notify::new();
    let download_fut = async {
        let mut closing = false;
        loop {
            let ev = tokio::select! {
                biased;
                ev = out_rx.recv() => match ev {
                    Some(ev) => ev,
                    None => break,
                },
                // The uplink is over: flush what is already queued, then stop.
                () = uplink_done.notified(), if !closing => {
                    closing = true;
                    out_rx.close();
                    continue;
                }
            };
            let frame = match ev {
                OutboundEvent::UdpReply {
                    session_id,
                    source,
                    payload,
                } => {
                    crate::wait_udp_rate_limit(dialer.record_udp(context, 0, payload.len() as u64)).await;
                    Frame {
                        session_id,
                        status: SessionStatus::Keep,
                        option: OPTION_DATA,
                        network: Some(Network::Udp),
                        destination: Some(Destination::from(source)),
                        global_id: None,
                        payload,
                    }
                }
                OutboundEvent::Frame(frame) => frame,
            };
            write_frame(&mut writer, &frame).await?;
            writer.flush().await?;
        }
        Ok::<(), Error>(())
    };

    tokio::pin!(upload_fut);
    tokio::pin!(download_fut);
    tokio::select! {
        res = &mut upload_fut => {
            res?;
            // The client finished sending; once it stops reading too, a failed write
            // is just its close.
            uplink_done.notify_one();
            let _ = download_fut.await;
            Ok(())
        }
        res = &mut download_fut => res,
    }
}

/// The UDP side of a mux whose client half-closed.
struct UdpDrain<'d, 'a> {
    context: &'a SessionContext,
    dialer: &'a dyn Dialer,
    registry: Option<&'d XudpRegistry>,
    conn_id: u64,
    local_sockets: &'d mut HashMap<(LocalSocketKey, bool), BoundLocalSocket>,
    pending_resolves: &'d mut Vec<PendingResolve<'a>>,
}

/// Ends every sub-stream after the client half-closed the Mux connection, the way an
/// End frame would, and keeps the loop alive until the TCP targets have answered and
/// closed: each one is cut after [`TCP_SUBSTREAM_HALF_CLOSE_IDLE_TIMEOUT`] of silence.
/// Datagrams whose domain is still resolving are sent once it has, and UDP replies get
/// [`crate::udp::UDP_DOWNLINK_GRACE`] to arrive after the last one.
#[allow(clippy::too_many_arguments)]
async fn drain_after_client_eof(
    sessions: &mut HashMap<u16, MuxSession>,
    draining_tcp: &mut DrainingTcp,
    draining_connects: &mut HashMap<u64, u16>,
    pending_connects: &mut Vec<PendingConnect<'_>>,
    done_rx: &mut mpsc::UnboundedReceiver<SubstreamDone>,
    udp: UdpDrain<'_, '_>,
    out: &MuxOut,
    done_tx: &mpsc::UnboundedSender<SubstreamDone>,
) {
    for (sid, session) in sessions.iter_mut() {
        if let MuxSession::Tcp {
            tx,
            task,
            generation,
        } = session
        {
            tx.take();
            match task.take() {
                Some(handle) => draining_tcp.push((*sid, AbortOnDropHandle(handle))),
                None => {
                    draining_connects.insert(*generation, *sid);
                }
            }
        }
    }
    sessions.retain(|_, session| !matches!(session, MuxSession::Tcp { .. }));

    let has_udp = !udp.local_sockets.is_empty()
        || sessions.values().any(|s| matches!(s, MuxSession::Udp { .. }));
    let grace = tokio::time::sleep(crate::udp::UDP_DOWNLINK_GRACE);
    let resolve_limit = tokio::time::sleep(CLIENT_EOF_RESOLVE_TIMEOUT);
    tokio::pin!(grace, resolve_limit);
    let mut grace_over = !has_udp;
    loop {
        draining_tcp.retain(|(_, h)| !h.0.is_finished());
        if grace_over
            && draining_tcp.is_empty()
            && pending_connects.is_empty()
            && udp.pending_resolves.is_empty()
        {
            return;
        }
        tokio::select! {
            done = next_ready(udp.pending_resolves), if !udp.pending_resolves.is_empty() => {
                // Sessions no longer change after EOF, so the datagram's is still live
                // unless it had already ended or been replaced before.
                let still_live = matches!(
                    sessions.get(&done.session_id),
                    Some(MuxSession::Udp { generation, .. }) if *generation == done.generation
                );
                if still_live && let Some(target) = done.target {
                    send_xudp_to(
                        udp.context,
                        udp.dialer,
                        if done.use_registry { udp.registry } else { None },
                        udp.conn_id,
                        udp.local_sockets,
                        &out.tx,
                        done.global_id,
                        done.session_id,
                        target,
                        &done.payload,
                    )
                    .await;
                    grace.as_mut().reset(Instant::now() + crate::udp::UDP_DOWNLINK_GRACE);
                    grace_over = false;
                }
            }
            () = &mut resolve_limit, if !udp.pending_resolves.is_empty() => {
                udp.pending_resolves.clear();
            }
            done = next_ready(pending_connects), if !pending_connects.is_empty() => {
                finish_tcp_connect(done, sessions, draining_tcp, draining_connects, out, done_tx);
            }
            Some(_) = done_rx.recv() => {}
            () = &mut grace, if !grace_over => grace_over = true,
        }
    }
}

/// Sends one UDP sub-session datagram. Literal IP destinations are sent inline; domain
/// destinations are resolved concurrently (bounded) and sent from the mux loop.
#[allow(clippy::too_many_arguments)]
async fn dispatch_udp<'a>(
    context: &'a SessionContext,
    dialer: &'a dyn Dialer,
    registry: Option<&XudpRegistry>,
    use_registry: bool,
    conn_id: u64,
    local_sockets: &mut HashMap<(LocalSocketKey, bool), BoundLocalSocket>,
    pending_resolves: &mut Vec<PendingResolve<'a>>,
    out_tx: &mpsc::Sender<OutboundEvent>,
    global_id: Option<[u8; GLOBAL_ID_LEN]>,
    (session_id, generation): (u16, u64),
    destination: Destination,
    payload: Vec<u8>,
) {
    let endpoint = destination.to_endpoint();
    if matches!(destination.address, Address::Domain(_)) {
        if pending_resolves.len() >= MAX_PENDING_UDP_RESOLVES {
            return; // Drop the datagram rather than queue unbounded work.
        }
        pending_resolves.push(Box::pin(async move {
            let target = match dialer.resolve_udp(context, &endpoint).await {
                Ok(addresses) => crate::udp::pick_routable(addresses),
                Err(_) => None,
            };
            ResolveDone {
                session_id,
                generation,
                global_id,
                use_registry,
                target,
                payload,
            }
        }));
        return;
    }
    let Ok(addresses) = dialer.resolve_udp(context, &endpoint).await else {
        return;
    };
    let Some(target) = crate::udp::pick_routable(addresses) else {
        return;
    };
    send_xudp_to(
        context,
        dialer,
        if use_registry { registry } else { None },
        conn_id,
        local_sockets,
        out_tx,
        global_id,
        session_id,
        target,
        &payload,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn send_xudp_to(
    context: &SessionContext,
    dialer: &dyn Dialer,
    registry: Option<&XudpRegistry>,
    conn_id: u64,
    local_sockets: &mut HashMap<(LocalSocketKey, bool), BoundLocalSocket>,
    out_tx: &mpsc::Sender<OutboundEvent>,
    global_id: Option<[u8; GLOBAL_ID_LEN]>,
    session_id: u16,
    target: SocketAddr,
    payload: &[u8],
) {
    let is_v6 = target.is_ipv6();

    // Cross-connection Full-Cone NAT via server-wide XudpRegistry for non-zero GlobalID.
    if let (Some(reg), Some(gid)) = (registry, global_id) {
        if let Some(socket) = reg
            .get_or_bind(context.user.clone(), gid, is_v6, conn_id, session_id, out_tx)
            .await
            && let Ok(sent) = socket.send_to(payload, target).await
        {
            crate::wait_udp_rate_limit(dialer.record_udp(context, sent as u64, 0)).await;
        }
        return;
    }

    let socket_key = match global_id {
        Some(gid) => LocalSocketKey::GlobalId(gid),
        None => LocalSocketKey::SessionId(session_id),
    };
    let map_key = (socket_key, is_v6);

    if let Some(bound) = local_sockets.get_mut(&map_key) {
        bound.last_active.touch();
        bound.active_session_id.store(session_id, Ordering::Release);
        if let Ok(sent) = bound.socket.send_to(payload, target).await {
            crate::wait_udp_rate_limit(dialer.record_udp(context, sent as u64, 0)).await;
        }
        return;
    }

    let bind = if is_v6 { "[::]:0" } else { "0.0.0.0:0" };
    let Ok(raw_socket) = UdpSocket::bind(bind).await else {
        return;
    };
    if local_sockets.len() >= MAX_UDP_SOCKETS
        && let Some(oldest_key) = local_sockets
            .iter()
            .min_by_key(|(_, entry)| entry.last_active.at())
            .map(|(k, _)| k.clone())
        {
            local_sockets.remove(&oldest_key);
        }

    let socket = Arc::new(raw_socket);
    let active_session_id = Arc::new(std::sync::atomic::AtomicU16::new(session_id));
    let rx_socket = Arc::clone(&socket);
    let rx_session_id = Arc::clone(&active_session_id);
    let last_active = LastActive::new();
    let rx_active = last_active.clone();
    let tx = out_tx.clone();
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 1 << 16];
        loop {
            match rx_socket.recv_from(&mut buf).await {
                Ok((len, source)) => {
                    rx_active.touch();
                    if len <= u16::MAX as usize {
                        let ev = OutboundEvent::UdpReply {
                            session_id: rx_session_id.load(Ordering::Acquire),
                            source: canonical_address(source),
                            payload: buf[..len].to_vec(),
                        };
                        if tx.send(ev).await.is_err() {
                            break;
                        }
                    }
                }
                Err(err) if is_ignorable_udp_error(&err) => continue,
                Err(_) => break,
            }
        }
    });

    if let Ok(sent) = socket.send_to(payload, target).await {
        crate::wait_udp_rate_limit(dialer.record_udp(context, sent as u64, 0)).await;
    }
    local_sockets.insert(
        map_key,
        BoundLocalSocket {
            socket,
            active_session_id,
            last_active,
            task,
        },
    );
}
