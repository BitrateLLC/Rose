use crate::conn::{spawn_kcp_session, ConnParams};
use crate::crypto::PacketCipher;
use crate::header::HeaderCodec;
use crate::segment::{parse_segments, Segment};
use crate::{Endpoint, Error, MkcpHeader, MkcpSecurity, MkcpStream, Result};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

const DEFAULT_MTU: usize = 1350;
const DEFAULT_TTI_MS: u64 = 20;
/// Segments per direction, about 2.7 MB. A peer acknowledges only once per TTI (50 ms in
/// Xray-core), so a connection moves at most one window every 50 ms plus the round trip.
const DEFAULT_RCV_WND: u32 = 2048;
const DEFAULT_SND_WND: u32 = 2048;
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Every proxied connection is a session of its own, and an Xray-core client keeps one open
/// for about five seconds after its application has closed it. The limits have to leave room
/// for those, or a busy browser cannot connect at all. Behind a relay every user shares one
/// address, so a single address may take half of the sessions.
const DEFAULT_MAX_SESSIONS: usize = 8192;
const DEFAULT_MAX_SESSIONS_PER_IP: usize = 4096;
const MAX_TTI: Duration = Duration::from_secs(5);
/// Linger period for closed `(peer, conv)` entries so late in-flight packets
/// cannot respawn ghost duplicate sessions (matching Xray-core's 8s linger).
const CLOSED_SESSION_LINGER: Duration = Duration::from_secs(8);

/// Configuration for [`MkcpServer`].
#[derive(Clone)]
pub struct MkcpConfig {
    pub listen: Endpoint,
    pub mtu: usize,
    pub tti: Duration,
    pub rcv_wnd: u32,
    pub snd_wnd: u32,
    pub security: MkcpSecurity,
    pub header: MkcpHeader,
    pub idle_timeout: Duration,
    pub max_sessions: usize,
    pub max_sessions_per_ip: usize,
}

impl MkcpConfig {
    pub fn new(listen: Endpoint) -> Self {
        Self {
            listen,
            mtu: DEFAULT_MTU,
            tti: Duration::from_millis(DEFAULT_TTI_MS),
            rcv_wnd: DEFAULT_RCV_WND,
            snd_wnd: DEFAULT_SND_WND,
            security: MkcpSecurity::Original,
            header: MkcpHeader::None,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            max_sessions: DEFAULT_MAX_SESSIONS,
            max_sessions_per_ip: DEFAULT_MAX_SESSIONS_PER_IP,
        }
    }

    pub fn with_security(mut self, security: MkcpSecurity) -> Self {
        self.security = security;
        self
    }

    pub fn with_header(mut self, header: MkcpHeader) -> Self {
        self.header = header;
        self
    }
}

struct ServerState {
    listen: Endpoint,
    mtu: usize,
    tti: Duration,
    rcv_wnd: u32,
    snd_wnd: u32,
    cipher: Arc<PacketCipher>,
    header: Arc<HeaderCodec>,
    idle_timeout: Duration,
    max_sessions: usize,
    max_sessions_per_ip: usize,
}

struct ActiveSession {
    gen_id: u64,
    tx: mpsc::Sender<Vec<Segment>>,
}

struct SessionTable {
    active: HashMap<(SocketAddr, u16), ActiveSession>,
    per_ip: HashMap<IpAddr, usize>,
    linger: HashMap<(SocketAddr, u16), Instant>,
    linger_order: VecDeque<((SocketAddr, u16), Instant)>,
    max_linger: usize,
}

impl SessionTable {
    fn new(max_sessions: usize) -> Self {
        Self {
            active: HashMap::new(),
            per_ip: HashMap::new(),
            linger: HashMap::new(),
            linger_order: VecDeque::new(),
            max_linger: max_sessions.saturating_mul(2).max(64),
        }
    }

    fn is_lingering(&mut self, key: &(SocketAddr, u16), now: Instant) -> bool {
        if let Some(&expires_at) = self.linger.get(key) {
            if now < expires_at {
                return true;
            }
            self.linger.remove(key);
        }
        false
    }

    fn evict_expired_linger(&mut self, now: Instant) {
        while let Some(&(k, exp)) = self.linger_order.front() {
            if now >= exp {
                self.linger_order.pop_front();
                if self.linger.get(&k) == Some(&exp) {
                    self.linger.remove(&k);
                }
            } else {
                break;
            }
        }
    }

    fn insert_linger(&mut self, key: (SocketAddr, u16), now: Instant) {
        self.evict_expired_linger(now);
        while self.linger.len() >= self.max_linger {
            if let Some((old_k, old_exp)) = self.linger_order.pop_front() {
                if self.linger.get(&old_k) == Some(&old_exp) {
                    self.linger.remove(&old_k);
                }
            } else {
                self.linger.clear();
                break;
            }
        }
        let exp = now + CLOSED_SESSION_LINGER;
        self.linger.insert(key, exp);
        self.linger_order.push_back((key, exp));
    }

    fn insert_active(&mut self, key: (SocketAddr, u16), gen_id: u64, tx: mpsc::Sender<Vec<Segment>>) {
        self.linger.remove(&key);
        if self.active.insert(key, ActiveSession { gen_id, tx }).is_none() {
            *self.per_ip.entry(key.0.ip()).or_insert(0) += 1;
        }
    }

    fn close_active_to_linger(&mut self, key: (SocketAddr, u16), gen_id: u64, now: Instant) {
        if matches!(self.active.get(&key), Some(s) if s.gen_id == gen_id) {
            self.active.remove(&key);
            let ip = key.0.ip();
            if let Some(cnt) = self.per_ip.get_mut(&ip) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    self.per_ip.remove(&ip);
                }
            }
            self.insert_linger(key, now);
        }
    }

    fn clear(&mut self) {
        self.active.clear();
        self.per_ip.clear();
        self.linger.clear();
        self.linger_order.clear();
    }
}

struct SessionsCleanupGuard(Arc<Mutex<SessionTable>>);

impl Drop for SessionsCleanupGuard {
    fn drop(&mut self) {
        // Dropping all active session senders causes every spawned KCP task to exit cleanly.
        let mut table = self.0.lock().unwrap_or_else(|e| e.into_inner());
        table.clear();
    }
}

/// 100% pure-Rust Xray-core compatible mKCP UDP stream transport server.
#[derive(Clone)]
pub struct MkcpServer {
    state: Arc<ServerState>,
}

impl MkcpServer {
    pub fn new(config: MkcpConfig) -> Result<Self> {
        if config.idle_timeout.is_zero() {
            return Err(Error::InvalidConfig(
                "idle_timeout must be greater than zero".into(),
            ));
        }
        if config.tti.is_zero() || config.tti > MAX_TTI {
            return Err(Error::InvalidConfig(format!(
                "tti {:?} out of valid range (0, {:?}]",
                config.tti, MAX_TTI
            )));
        }
        if config.max_sessions == 0 {
            return Err(Error::InvalidConfig(
                "max_sessions must be greater than zero".into(),
            ));
        }
        if config.max_sessions_per_ip == 0 {
            return Err(Error::InvalidConfig(
                "max_sessions_per_ip must be greater than zero".into(),
            ));
        }
        let header = Arc::new(HeaderCodec::from_config(&config.header)?);
        let cipher = Arc::new(PacketCipher::from_security(&config.security));
        let min_mtu = 128 + header.size() + cipher.overhead();
        if config.mtu < min_mtu || config.mtu > 65_000 {
            return Err(Error::InvalidConfig(format!(
                "mtu {} out of valid range [{min_mtu}, 65000]",
                config.mtu
            )));
        }
        Ok(Self {
            state: Arc::new(ServerState {
                listen: config.listen,
                mtu: config.mtu - header.size() - cipher.overhead(),
                tti: config.tti.max(Duration::from_millis(10)),
                rcv_wnd: config.rcv_wnd.max(8),
                snd_wnd: config.snd_wnd.max(8),
                cipher,
                header,
                idle_timeout: config.idle_timeout,
                max_sessions: config.max_sessions,
                max_sessions_per_ip: config.max_sessions_per_ip,
            }),
        })
    }

    pub async fn run<F, Fut>(&self, handler: F) -> Result<()>
    where
        F: Fn(MkcpStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let sock =
            UdpSocket::bind((self.state.listen.host.as_str(), self.state.listen.port)).await?;
        self.serve_socket(Arc::new(sock), handler).await
    }

    pub async fn serve_socket<F, Fut>(&self, socket: Arc<UdpSocket>, handler: F) -> Result<()>
    where
        F: Fn(MkcpStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        rose_core::configure_udp_socket(&socket, rose_core::DEFAULT_UDP_SOCKET_BUFFER_SIZE);
        let handler = Arc::new(handler);
        let sessions: Arc<Mutex<SessionTable>> =
            Arc::new(Mutex::new(SessionTable::new(self.state.max_sessions)));
        // RAII guard ensures all KCP sessions terminate cleanly if `serve_socket` is cancelled.
        let _cleanup = SessionsCleanupGuard(Arc::clone(&sessions));
        let mut next_gen: u64 = 1;
        // Peers size their segments from their own MTU: Xray-core sends up to
        // `mtu - 18` bytes of data without counting the header and cipher on top,
        // so a segment can be longer than ours. Accept any length the datagram holds.
        let max_data_len = usize::from(u16::MAX);

        let mut buf = vec![0u8; 65_535];
        loop {
            let (n, peer) = match socket.recv_from(&mut buf).await {
                Ok(pair) => pair,
                Err(err) if is_transient_udp_error(&err) => continue,
                Err(err) => return Err(Error::Io(err)),
            };
            let Some(stripped) = self.state.header.strip(&buf[..n]) else {
                continue;
            };
            let Some(plain) = self.state.cipher.open(stripped) else {
                continue;
            };
            let segs = parse_segments(&plain, max_data_len);
            if segs.is_empty() {
                continue;
            }
            let conv = segs[0].conv();
            let key = (peer, conv);
            let now = Instant::now();

            let tx = {
                let mut table = sessions.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(active) = table.active.get(&key) {
                    Some(active.tx.clone())
                } else if table.is_lingering(&key, now) {
                    // Ignore late packets during bounded linger window
                    None
                } else if !segs.iter().any(Segment::is_data) {
                    // Require an actual Data segment to open a new session (blocks 16B Ping-only floods)
                    None
                } else {
                    let ip_count = table.per_ip.get(&peer.ip()).copied().unwrap_or(0);
                    if table.active.len() >= self.state.max_sessions
                        || ip_count >= self.state.max_sessions_per_ip
                    {
                        None
                    } else {
                        let gen_id = next_gen;
                        next_gen = next_gen.wrapping_add(1).max(1);
                        let send_sock = Arc::clone(&socket);
                        let cipher_out = Arc::clone(&self.state.cipher);
                        let header_out = Arc::clone(&self.state.header);
                        // Use Weak reference to break any sessions <-> on_close reference cycle
                        let weak_sessions = Arc::downgrade(&sessions);
                        let (stream, seg_tx) = spawn_kcp_session(
                            ConnParams {
                                conv,
                                peer,
                                mtu: self.state.mtu,
                                tti: self.state.tti,
                                rcv_wnd: self.state.rcv_wnd,
                                snd_wnd: self.state.snd_wnd,
                                idle_timeout: self.state.idle_timeout,
                            },
                            move |dst, raw_segs| {
                                let s = Arc::clone(&send_sock);
                                let c = Arc::clone(&cipher_out);
                                let h = Arc::clone(&header_out);
                                async move {
                                    if let Some(sealed) = c.seal(&raw_segs) {
                                        let wire = h.prepend(&sealed);
                                        let _ = s.send_to(&wire, dst).await;
                                    }
                                }
                            },
                            move || {
                                if let Some(strong) = weak_sessions.upgrade() {
                                    let mut t = strong.lock().unwrap_or_else(|e| e.into_inner());
                                    t.close_active_to_linger(key, gen_id, Instant::now());
                                }
                            },
                        );
                        table.insert_active(key, gen_id, seg_tx.clone());
                        let h = Arc::clone(&handler);
                        tokio::spawn(async move {
                            h(stream).await;
                        });
                        Some(seg_tx)
                    }
                }
            };

            if let Some(tx) = tx {
                let _ = tx.try_send(segs);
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
