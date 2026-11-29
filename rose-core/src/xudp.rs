use crate::address::{decode_v2ray_destination, encode_v2ray_destination, Destination};
use crate::policy::{Dialer, SessionContext};
use crate::udp::{canonical_address, is_ignorable_udp_error};
use crate::{Error, Result};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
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

const MAX_UDP_SOCKETS: usize = 128;
const REPLY_CHANNEL_CAPACITY: usize = 256;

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

/// Target transport network in an XUDP frame.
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

/// Asynchronously reads one XUDP frame from `reader`. Returns `Ok(None)` on
/// clean EOF at a frame boundary.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Frame>> {
    let mut len_buf = [0u8; 2];
    let first = reader.read(&mut len_buf[..1]).await?;
    if first == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut len_buf[1..]).await?;
    let meta_len = u16::from_be_bytes(len_buf) as usize;
    if meta_len < 4 {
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
            if net == Network::Udp && tail.len() == GLOBAL_ID_LEN {
                let mut gid = [0u8; GLOBAL_ID_LEN];
                gid.copy_from_slice(tail);
                global_id = Some(gid);
            } else if !tail.is_empty() {
                return Err(Error::InvalidXudpFrame);
            }
        }
        SessionStatus::Keep => {
            if !rest.is_empty() {
                let (&net_byte, addr_bytes) = rest.split_first().ok_or(Error::InvalidXudpFrame)?;
                let net = Network::from_byte(net_byte)?;
                let (dest, tail) = decode_v2ray_destination(addr_bytes)?;
                network = Some(net);
                destination = Some(dest);
                if net == Network::Udp && tail.len() == GLOBAL_ID_LEN {
                    let mut gid = [0u8; GLOBAL_ID_LEN];
                    gid.copy_from_slice(tail);
                    global_id = Some(gid);
                } else if !tail.is_empty() {
                    return Err(Error::InvalidXudpFrame);
                }
            }
        }
        SessionStatus::End | SessionStatus::KeepAlive => {
            if !rest.is_empty() {
                return Err(Error::InvalidXudpFrame);
            }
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

/// Encodes one XUDP frame into a byte vector.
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

/// Asynchronously writes one XUDP frame into `writer`.
pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, frame: &Frame) -> Result<()> {
    let packet = encode_frame(frame)?;
    writer.write_all(&packet).await?;
    Ok(())
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum SocketKey {
    GlobalId([u8; GLOBAL_ID_LEN]),
    SessionId(u16),
}

struct SessionState {
    default_destination: Option<Destination>,
    socket_key: SocketKey,
}

struct BoundSocket {
    socket: Arc<UdpSocket>,
    active_session_id: Arc<AtomicU16>,
    last_active: Instant,
    task: JoinHandle<()>,
}

impl Drop for BoundSocket {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct ReplyPacket {
    session_id: u16,
    source: SocketAddr,
    payload: Vec<u8>,
}

/// Asynchronously relays an XUDP (`CommandMux = 0x03`) UDP stream using
/// event-driven Tokio `UdpSocket` tasks, preserving Full-Cone NAT via `GlobalID`.
pub async fn relay<R, W>(
    context: &SessionContext,
    dialer: &dyn Dialer,
    mut reader: R,
    mut writer: W,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let (reply_tx, mut reply_rx) = mpsc::channel::<ReplyPacket>(REPLY_CHANNEL_CAPACITY);
    let mut sessions: HashMap<u16, SessionState> = HashMap::new();
    let mut sockets: HashMap<(SocketKey, bool), BoundSocket> = HashMap::new();

    loop {
        tokio::select! {
            frame_res = read_frame(&mut reader) => {
                let Some(frame) = frame_res? else {
                    break;
                };
                match frame.status {
                    SessionStatus::New => {
                        if frame.network != Some(Network::Udp) {
                            return Err(Error::UnsupportedXudpNetwork(
                                frame.network.map_or(0, Network::as_byte),
                            ));
                        }
                        let socket_key = match frame.global_id {
                            Some(gid) => SocketKey::GlobalId(gid),
                            None => SocketKey::SessionId(frame.session_id),
                        };
                        let destination = frame.destination.clone();
                        sessions.insert(
                            frame.session_id,
                            SessionState {
                                default_destination: destination.clone(),
                                socket_key: socket_key.clone(),
                            },
                        );
                        if frame.option & OPTION_DATA != 0 {
                            if let Some(dest) = destination {
                                send_xudp_datagram(
                                    context,
                                    dialer,
                                    &mut sockets,
                                    &reply_tx,
                                    socket_key,
                                    frame.session_id,
                                    &dest,
                                    &frame.payload,
                                )
                                .await;
                            }
                        }
                    }
                    SessionStatus::Keep => {
                        if let Some(net) = frame.network {
                            if net != Network::Udp {
                                return Err(Error::UnsupportedXudpNetwork(net.as_byte()));
                            }
                        }
                        let entry = sessions.entry(frame.session_id).or_insert_with(|| {
                            let socket_key = match frame.global_id {
                                Some(gid) => SocketKey::GlobalId(gid),
                                None => SocketKey::SessionId(frame.session_id),
                            };
                            SessionState {
                                default_destination: frame.destination.clone(),
                                socket_key,
                            }
                        });
                        if let Some(gid) = frame.global_id {
                            entry.socket_key = SocketKey::GlobalId(gid);
                        }
                        let target_dest = frame
                            .destination
                            .clone()
                            .or_else(|| entry.default_destination.clone());
                        let socket_key = entry.socket_key.clone();
                        if frame.option & OPTION_DATA != 0 {
                            if let Some(dest) = target_dest {
                                send_xudp_datagram(
                                    context,
                                    dialer,
                                    &mut sockets,
                                    &reply_tx,
                                    socket_key,
                                    frame.session_id,
                                    &dest,
                                    &frame.payload,
                                )
                                .await;
                            }
                        }
                    }
                    SessionStatus::End => {
                        if let Some(removed) = sessions.remove(&frame.session_id) {
                            let still_used = sessions
                                .values()
                                .any(|s| s.socket_key == removed.socket_key);
                            if !still_used {
                                sockets.remove(&(removed.socket_key.clone(), false));
                                sockets.remove(&(removed.socket_key, true));
                            }
                        }
                    }
                    SessionStatus::KeepAlive => {}
                }
            }
            Some(reply) = reply_rx.recv() => {
                dialer.record_udp(context, 0, reply.payload.len() as u64);
                let frame = Frame {
                    session_id: reply.session_id,
                    status: SessionStatus::Keep,
                    option: OPTION_DATA,
                    network: Some(Network::Udp),
                    destination: Some(Destination::from(reply.source)),
                    global_id: None,
                    payload: reply.payload,
                };
                write_frame(&mut writer, &frame).await?;
                writer.flush().await?;
            }
        }
    }

    // Dropping `sockets` aborts all per-socket receive tasks automatically.
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn send_xudp_datagram(
    context: &SessionContext,
    dialer: &dyn Dialer,
    sockets: &mut HashMap<(SocketKey, bool), BoundSocket>,
    reply_tx: &mpsc::Sender<ReplyPacket>,
    socket_key: SocketKey,
    session_id: u16,
    destination: &Destination,
    payload: &[u8],
) {
    let endpoint = destination.to_endpoint();
    let Ok(addresses) = dialer.resolve_udp(context, &endpoint).await else {
        return;
    };
    let Some(target) = addresses.into_iter().next().map(canonical_address) else {
        return;
    };
    let is_v6 = target.is_ipv6();
    let map_key = (socket_key, is_v6);

    if let Some(bound) = sockets.get_mut(&map_key) {
        bound.last_active = Instant::now();
        bound.active_session_id.store(session_id, Ordering::Release);
        if let Ok(sent) = bound.socket.send_to(payload, target).await {
            dialer.record_udp(context, sent as u64, 0);
        }
        return;
    }

    let bind = if is_v6 { "[::]:0" } else { "0.0.0.0:0" };
    let Ok(raw_socket) = UdpSocket::bind(bind).await else {
        return;
    };
    if sockets.len() >= MAX_UDP_SOCKETS {
        if let Some(oldest_key) = sockets
            .iter()
            .min_by_key(|(_, entry)| entry.last_active)
            .map(|(k, _)| k.clone())
        {
            sockets.remove(&oldest_key);
        }
    }

    let socket = Arc::new(raw_socket);
    let active_session_id = Arc::new(AtomicU16::new(session_id));
    let rx_socket = Arc::clone(&socket);
    let rx_session_id = Arc::clone(&active_session_id);
    let tx = reply_tx.clone();
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 1 << 16];
        loop {
            match rx_socket.recv_from(&mut buf).await {
                Ok((len, source)) => {
                    if len <= u16::MAX as usize {
                        let pkt = ReplyPacket {
                            session_id: rx_session_id.load(Ordering::Acquire),
                            source: canonical_address(source),
                            payload: buf[..len].to_vec(),
                        };
                        if tx.send(pkt).await.is_err() {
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
        dialer.record_udp(context, sent as u64, 0);
    }
    sockets.insert(
        map_key,
        BoundSocket {
            socket,
            active_session_id,
            last_active: Instant::now(),
            task,
        },
    );
}
