use crate::crypto::{
    derive_ss2022_user_psk_hash, evp_bytes_to_key, parse_ss2022_key, AesBlockCipher, Method,
    AES_BLOCK_LEN,
};
use crate::replay::SaltReplayFilter;
use crate::ss2022::Ss2022UdpSessionState;
use crate::{aead, ss2022, Destination, Dialer, Endpoint, Error, Result, SessionContext};
use rose_core::{with_optional_timeout, DefaultDialer};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_UDP_SESSION_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_INFLIGHT_UDP_DISPATCH: usize = 1024;

/// A configured Shadowsocks 2022 EIH multi-user entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShadowsocksUser {
    pub name: Option<String>,
    /// Base64 or exact-length raw user PSK (`uPSK`).
    pub password: String,
}

impl ShadowsocksUser {
    pub fn new(password: impl Into<String>) -> Self {
        Self {
            name: None,
            password: password.into(),
        }
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }
}

/// Configuration for [`ShadowsocksServer`].
#[derive(Clone)]
pub struct ServerConfig {
    pub listen: Endpoint,
    pub method: Method,
    /// Master password (classic AEAD) or Base64/raw server PSK (SS-2022).
    pub password: String,
    /// Optional SS-2022 AES multi-user EIH entries (`2022-blake3-aes-128-gcm`
    /// and `2022-blake3-aes-256-gcm` only).
    pub users: Vec<ShadowsocksUser>,
    /// Optional custom async dialer / destination policy hook.
    pub dialer: Option<Arc<dyn Dialer>>,
    /// Optional timeout applied while reading the initial TCP handshake (default: 10s).
    pub handshake_timeout: Option<Duration>,
    /// Optional TCP connect timeout for the default dialer.
    pub connect_timeout: Option<Duration>,
    /// Idle timeout for Full-Cone UDP NAT sessions (default: 60s).
    pub udp_session_timeout: Duration,
    /// Optional concurrent TCP connection cap for `run` / `run_tcp_listener`.
    pub max_connections: Option<usize>,
}

impl ServerConfig {
    pub fn new(listen: Endpoint, method: Method, password: impl Into<String>) -> Self {
        Self {
            listen,
            method,
            password: password.into(),
            users: Vec::new(),
            dialer: None,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            connect_timeout: None,
            udp_session_timeout: DEFAULT_UDP_SESSION_TIMEOUT,
            max_connections: None,
        }
    }

    pub fn with_users(mut self, users: Vec<ShadowsocksUser>) -> Self {
        self.users = users;
        self
    }
}

pub(crate) struct Ss2022UserStore {
    method: Method,
    inner: RwLock<HashMap<[u8; AES_BLOCK_LEN], (Option<String>, Vec<u8>)>>,
}

impl Ss2022UserStore {
    fn new(method: Method, users: Vec<ShadowsocksUser>) -> Result<Self> {
        let map = build_ss2022_user_map(method, users)?;
        Ok(Self {
            method,
            inner: RwLock::new(map),
        })
    }

    fn update(&self, users: Vec<ShadowsocksUser>) -> Result<()> {
        let map = build_ss2022_user_map(self.method, users)?;
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = map;
        Ok(())
    }

    pub(crate) fn lookup(&self, hash: &[u8; AES_BLOCK_LEN]) -> Option<(Option<String>, Vec<u8>)> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.get(hash).cloned()
    }
}

fn build_ss2022_user_map(
    method: Method,
    users: Vec<ShadowsocksUser>,
) -> Result<HashMap<[u8; AES_BLOCK_LEN], (Option<String>, Vec<u8>)>> {
    let mut map = HashMap::with_capacity(users.len());
    for user in users {
        let psk = parse_ss2022_key(&user.password, method.key_len())?;
        let hash = derive_ss2022_user_psk_hash(&psk);
        if map.insert(hash, (user.name, psk)).is_some() {
            return Err(Error::DuplicateUser);
        }
    }
    Ok(map)
}

struct ServerState {
    listen: Endpoint,
    method: Method,
    master_key: Vec<u8>,
    master_block: Option<AesBlockCipher>,
    users: Option<Ss2022UserStore>,
    salt_filter: SaltReplayFilter,
    dialer: Arc<dyn Dialer>,
    handshake_timeout: Option<Duration>,
    udp_session_timeout: Duration,
    limiter: Option<Arc<Semaphore>>,
    udp_dispatch_limiter: Arc<Semaphore>,
}

/// Async Tokio Shadowsocks inbound server supporting both SIP022 (SS-2022) and
/// SIP004 (classic AEAD) over TCP and native Full-Cone UDP.
#[derive(Clone)]
pub struct ShadowsocksServer {
    state: Arc<ServerState>,
}

impl ShadowsocksServer {
    pub fn new(config: ServerConfig) -> Result<Self> {
        let method = config.method;
        if !config.users.is_empty() && !method.supports_multi_user() {
            return Err(Error::MultiUserNotSupported);
        }
        let master_key = if method.is_2022() {
            parse_ss2022_key(&config.password, method.key_len())?
        } else {
            if config.password.is_empty() {
                return Err(Error::InvalidKey("password must not be empty".to_owned()));
            }
            evp_bytes_to_key(config.password.as_bytes(), method.key_len())
        };
        let master_block = if method.is_2022() && !method.is_chacha() {
            Some(AesBlockCipher::new(&master_key)?)
        } else {
            None
        };
        let users = if !config.users.is_empty() {
            Some(Ss2022UserStore::new(method, config.users)?)
        } else {
            None
        };
        let dialer: Arc<dyn Dialer> = config
            .dialer
            .clone()
            .unwrap_or_else(|| Arc::new(DefaultDialer::new(config.connect_timeout)));
        let limiter = config
            .max_connections
            .map(|limit| Arc::new(Semaphore::new(limit)));

        Ok(Self {
            state: Arc::new(ServerState {
                listen: config.listen,
                method,
                master_key,
                master_block,
                users,
                salt_filter: SaltReplayFilter::new(),
                dialer,
                handshake_timeout: config.handshake_timeout,
                udp_session_timeout: config.udp_session_timeout,
                limiter,
                udp_dispatch_limiter: Arc::new(Semaphore::new(MAX_INFLIGHT_UDP_DISPATCH)),
            }),
        })
    }

    /// Atomically replaces the active SS-2022 EIH user list at runtime.
    pub fn update_users(&self, users: Vec<ShadowsocksUser>) -> Result<()> {
        let Some(store) = &self.state.users else {
            return Err(Error::MultiUserNotSupported);
        };
        store.update(users)
    }

    /// Binds both TCP and UDP on `config.listen` and serves them concurrently.
    pub async fn run(&self) -> Result<()> {
        let addr = (self.state.listen.host.as_str(), self.state.listen.port);
        let tcp_listener = TcpListener::bind(addr).await?;
        let udp_socket = UdpSocket::bind(addr).await?;
        let tcp_srv = self.clone();
        let udp_srv = self.clone();
        tokio::try_join!(
            tcp_srv.run_tcp_listener(tcp_listener),
            udp_srv.serve_udp_socket(udp_socket),
        )?;
        Ok(())
    }

    pub async fn run_tcp(&self) -> Result<()> {
        let listener =
            TcpListener::bind((self.state.listen.host.as_str(), self.state.listen.port)).await?;
        self.run_tcp_listener(listener).await
    }

    pub async fn run_tcp_listener(&self, listener: TcpListener) -> Result<()> {
        loop {
            let permit = match &self.state.limiter {
                Some(semaphore) => Some(
                    semaphore
                        .clone()
                        .acquire_owned()
                        .await
                        .map_err(|_| io::Error::other("connection limiter closed"))?,
                ),
                None => None,
            };
            let (stream, _) = listener.accept().await?;
            let server = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(error) = server.serve_tcp_connection(stream).await {
                    eprintln!("shadowsocks tcp connection failed: {error}");
                }
            });
        }
    }

    /// Serves one accepted Shadowsocks TCP connection.
    pub async fn serve_tcp_connection(&self, client: TcpStream) -> Result<()> {
        let peer = client.peer_addr().ok();
        let (reader, writer) = client.into_split();
        self.serve_tcp_stream(peer, reader, writer).await
    }

    /// Serves one Shadowsocks TCP session over an arbitrary split async stream.
    pub async fn serve_tcp_stream<R, W>(
        &self,
        peer: Option<SocketAddr>,
        reader: R,
        writer: W,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        if self.state.method.is_2022() {
            let (accepted, ss_reader) = with_optional_timeout(
                self.state.handshake_timeout,
                ss2022::accept_tcp(
                    reader,
                    self.state.method,
                    &self.state.master_key,
                    self.state.users.as_ref(),
                    &self.state.salt_filter,
                ),
            )
            .await?;
            let ss_writer = ss2022::Ss2022StreamWriter::new(
                writer,
                self.state.method,
                accepted.session_psk,
                accepted.client_salt,
            );
            let context = SessionContext {
                peer,
                user: accepted.user_name,
            };
            let target = self
                .state
                .dialer
                .connect_tcp_metered(&context, &accepted.destination.to_endpoint())
                .await?;
            relay_tcp(ss_reader, ss_writer, target).await
        } else {
            let (destination, aead_reader) = with_optional_timeout(
                self.state.handshake_timeout,
                aead::accept_tcp(
                    reader,
                    self.state.method,
                    &self.state.master_key,
                    &self.state.salt_filter,
                ),
            )
            .await?;
            let aead_writer = aead::AeadStreamWriter::new(
                writer,
                self.state.method,
                self.state.master_key.clone(),
            );
            let context = SessionContext { peer, user: None };
            let target = self
                .state
                .dialer
                .connect_tcp_metered(&context, &destination.to_endpoint())
                .await?;
            relay_tcp(aead_reader, aead_writer, target).await
        }
    }

    pub async fn run_udp(&self) -> Result<()> {
        let socket =
            UdpSocket::bind((self.state.listen.host.as_str(), self.state.listen.port)).await?;
        self.serve_udp_socket(socket).await
    }

    /// Serves native Shadowsocks UDP datagrams on `socket` with Full-Cone NAT
    /// semantics, non-blocking per-packet DNS/forwarding, and periodic idle
    /// session reclamation.
    pub async fn serve_udp_socket(&self, socket: UdpSocket) -> Result<()> {
        let sessions: Arc<Mutex<HashMap<UdpSessionKey, Arc<UdpNatSession>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        self.serve_udp_socket_with_sessions(socket, sessions).await
    }

    pub(crate) async fn serve_udp_socket_with_sessions(
        &self,
        socket: UdpSocket,
        sessions: Arc<Mutex<HashMap<UdpSessionKey, Arc<UdpNatSession>>>>,
    ) -> Result<()> {
        let inbound = Arc::new(socket);
        let mut buf = vec![0u8; 65_535];
        let reap_period = self
            .state
            .udp_session_timeout
            .min(Duration::from_secs(15))
            .max(Duration::from_millis(50));
        let mut reap_timer = tokio::time::interval(reap_period);
        reap_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = reap_timer.tick() => {
                    reap_idle_udp_sessions(&sessions, self.state.udp_session_timeout, Instant::now());
                }
                recv = inbound.recv_from(&mut buf) => {
                    let (len, client_addr) = match recv {
                        Ok(pair) => pair,
                        Err(err)
                            if matches!(
                                err.kind(),
                                io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted
                            ) =>
                        {
                            continue;
                        }
                        Err(err) => return Err(err.into()),
                    };

                    let packet = &buf[..len];
                    if self.state.method.is_2022() {
                        self.dispatch_ss2022_udp_packet(&inbound, &sessions, client_addr, packet);
                    } else {
                        self.dispatch_aead_udp_packet(&inbound, &sessions, client_addr, packet);
                    }
                }
            }
        }
    }

    fn dispatch_aead_udp_packet(
        &self,
        inbound: &Arc<UdpSocket>,
        sessions: &Arc<Mutex<HashMap<UdpSessionKey, Arc<UdpNatSession>>>>,
        client_addr: SocketAddr,
        packet: &[u8],
    ) {
        let Ok((dest, payload)) =
            aead::decode_udp_packet(self.state.method, &self.state.master_key, packet)
        else {
            return;
        };
        let Ok(permit) = self.state.udp_dispatch_limiter.clone().try_acquire_owned() else {
            return;
        };

        let key = UdpSessionKey::Classic(client_addr);
        let session = {
            let mut map = sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            Arc::clone(
                map.entry(key)
                    .or_insert_with(|| Arc::new(UdpNatSession::new(client_addr, None))),
            )
        };
        session.touch();

        let dialer = Arc::clone(&self.state.dialer);
        let inbound = Arc::clone(inbound);
        let method = self.state.method;
        let master_key = self.state.master_key.clone();
        let endpoint = dest.to_endpoint();
        tokio::spawn(async move {
            let _permit = permit;
            let context = SessionContext {
                peer: Some(client_addr),
                user: None,
            };
            let Ok(addresses) = dialer.resolve_udp(&context, &endpoint).await else {
                return;
            };
            send_via_udp_nat(
                &session,
                addresses,
                &payload,
                inbound,
                dialer,
                context,
                move |source_addr, reply_payload| {
                    aead::encode_udp_packet(
                        method,
                        &master_key,
                        &Destination::from(source_addr),
                        reply_payload,
                    )
                },
            )
            .await;
        });
    }

    fn dispatch_ss2022_udp_packet(
        &self,
        inbound: &Arc<UdpSocket>,
        sessions: &Arc<Mutex<HashMap<UdpSessionKey, Arc<UdpNatSession>>>>,
        client_addr: SocketAddr,
        packet: &[u8],
    ) {
        // Phase 1: authenticate & decrypt with strictly READ-ONLY replay check
        // (never allocates or inserts a session for unauthenticated garbage).
        let decoded = ss2022::decode_client_udp_packet(
            self.state.method,
            &self.state.master_key,
            self.state.master_block.as_ref(),
            self.state.users.as_ref(),
            packet,
            |session_id, packet_id| {
                let key = UdpSessionKey::Ss2022(session_id);
                let map = sessions
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let Some(existing) = map.get(&key) else {
                    return true;
                };
                let st = existing
                    .ss2022
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                st.as_ref()
                    .is_some_and(|ss_state| ss_state.window.check(packet_id))
            },
        );
        let Ok(decoded) = decoded else {
            return;
        };

        // Phase 2: AEAD + timestamp passed — commit session, lock user_psk, and
        // atomically mark packet_id in the sliding window.
        let key = UdpSessionKey::Ss2022(decoded.session_id);
        let session = {
            let mut map = sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(existing) = map.get(&key) {
                let mut st = existing
                    .ss2022
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let Some(ss_state) = st.as_mut() else {
                    return;
                };
                if ss_state.locked_user_psk != decoded.user_psk
                    || !ss_state.window.check(decoded.packet_id)
                {
                    return;
                }
                ss_state.window.add(decoded.packet_id);
                Arc::clone(existing)
            } else {
                let Ok(mut ss_state) =
                    Ss2022UdpSessionState::new(self.state.method, decoded.user_psk.clone())
                else {
                    return;
                };
                ss_state.window.add(decoded.packet_id);
                let created = Arc::new(UdpNatSession::new(client_addr, Some(ss_state)));
                map.insert(key, Arc::clone(&created));
                created
            }
        };

        session.update_client_addr(client_addr);
        session.touch();

        let Ok(permit) = self.state.udp_dispatch_limiter.clone().try_acquire_owned() else {
            return;
        };
        let dialer = Arc::clone(&self.state.dialer);
        let inbound = Arc::clone(inbound);
        let method = self.state.method;
        let client_session_id = decoded.session_id;
        let endpoint = decoded.destination.to_endpoint();
        let payload = decoded.payload;
        let user_name = decoded.user_name;
        tokio::spawn(async move {
            let _permit = permit;
            let context = SessionContext {
                peer: Some(client_addr),
                user: user_name,
            };
            let Ok(addresses) = dialer.resolve_udp(&context, &endpoint).await else {
                return;
            };
            let session_for_enc = Arc::clone(&session);
            send_via_udp_nat(
                &session,
                addresses,
                &payload,
                inbound,
                dialer,
                context,
                move |source_addr, reply_payload| {
                    let mut guard = session_for_enc
                        .ss2022
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let state = guard.as_mut().ok_or(Error::Crypto)?;
                    state.encode_server_packet(
                        method,
                        client_session_id,
                        &Destination::from(source_addr),
                        reply_payload,
                    )
                },
            )
            .await;
        });
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum UdpSessionKey {
    Classic(SocketAddr),
    Ss2022(u64),
}

pub(crate) struct UdpNatSession {
    client_addr: Mutex<SocketAddr>,
    last_active: Mutex<Instant>,
    v4: Mutex<Option<(Arc<UdpSocket>, tokio::task::JoinHandle<()>)>>,
    v6: Mutex<Option<(Arc<UdpSocket>, tokio::task::JoinHandle<()>)>>,
    ss2022: Mutex<Option<Ss2022UdpSessionState>>,
}

impl UdpNatSession {
    fn new(client_addr: SocketAddr, ss2022: Option<Ss2022UdpSessionState>) -> Self {
        Self {
            client_addr: Mutex::new(client_addr),
            last_active: Mutex::new(Instant::now()),
            v4: Mutex::new(None),
            v6: Mutex::new(None),
            ss2022: Mutex::new(ss2022),
        }
    }

    fn touch(&self) {
        *self
            .last_active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Instant::now();
    }

    fn last_active(&self) -> Instant {
        *self
            .last_active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn client_addr(&self) -> SocketAddr {
        *self
            .client_addr
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn update_client_addr(&self, addr: SocketAddr) {
        *self
            .client_addr
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = addr;
    }

    fn abort_tasks(&self) {
        if let Some((_, handle)) = self
            .v4
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            handle.abort();
        }
        if let Some((_, handle)) = self
            .v6
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            handle.abort();
        }
    }
}

fn reap_idle_udp_sessions(
    sessions: &Arc<Mutex<HashMap<UdpSessionKey, Arc<UdpNatSession>>>>,
    timeout: Duration,
    now: Instant,
) {
    let mut expired = Vec::new();
    {
        let mut map = sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.retain(|_, session| {
            let alive = now.saturating_duration_since(session.last_active()) <= timeout;
            if !alive {
                expired.push(Arc::clone(session));
            }
            alive
        });
    }
    for session in expired {
        session.abort_tasks();
    }
}

async fn send_via_udp_nat<F>(
    session: &Arc<UdpNatSession>,
    addresses: Vec<SocketAddr>,
    payload: &[u8],
    inbound: Arc<UdpSocket>,
    dialer: Arc<dyn Dialer>,
    context: SessionContext,
    encode_reply: F,
) where
    F: Fn(SocketAddr, &[u8]) -> Result<Vec<u8>> + Send + Sync + 'static,
{
    let encoder = Arc::new(encode_reply);
    for address in addresses.into_iter().map(canonical_address) {
        let is_v4 = address.is_ipv4();
        let existing = {
            let slot = if is_v4 { &session.v4 } else { &session.v6 };
            slot.lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_ref()
                .map(|(s, _)| Arc::clone(s))
        };
        let socket = if let Some(sock) = existing {
            sock
        } else {
            let bind = if is_v4 { "0.0.0.0:0" } else { "[::]:0" };
            let Ok(created) = UdpSocket::bind(bind).await else {
                continue;
            };
            let created = Arc::new(created);
            let recv_sock = Arc::clone(&created);
            let inbound_clone = Arc::clone(&inbound);
            let session_clone = Arc::clone(session);
            let encoder_clone = Arc::clone(&encoder);
            let dialer_clone = Arc::clone(&dialer);
            let ctx_clone = context.clone();
            let handle = tokio::spawn(async move {
                let mut rbuf = vec![0u8; 65_535];
                loop {
                    let (n, src) = match recv_sock.recv_from(&mut rbuf).await {
                        Ok(pair) => pair,
                        Err(err)
                            if matches!(
                                err.kind(),
                                io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted
                            ) =>
                        {
                            continue;
                        }
                        Err(_) => break,
                    };
                    session_clone.touch();
                    dialer_clone.record_udp(&ctx_clone, 0, n as u64);
                    if let Ok(encoded) = encoder_clone(canonical_address(src), &rbuf[..n]) {
                        let _ = inbound_clone
                            .send_to(&encoded, session_clone.client_addr())
                            .await;
                    }
                }
            });
            let slot = if is_v4 { &session.v4 } else { &session.v6 };
            let mut guard = slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some((already, _)) = guard.as_ref() {
                handle.abort();
                Arc::clone(already)
            } else {
                *guard = Some((Arc::clone(&created), handle));
                created
            }
        };
        if let Ok(sent) = socket.send_to(payload, address).await {
            dialer.record_udp(&context, sent as u64, 0);
            break;
        }
    }
}

async fn relay_tcp<R, W>(mut client_read: R, mut client_write: W, target: rose_core::MeteredTcpStream) -> Result<()>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let (mut target_read, mut target_write) = target.into_split();
    let upload = async {
        tokio::io::copy(&mut client_read, &mut target_write).await?;
        let _ = target_write.shutdown().await;
        Ok::<(), Error>(())
    };
    let download = async {
        tokio::io::copy(&mut target_read, &mut client_write).await?;
        let _ = client_write.shutdown().await;
        Ok::<(), Error>(())
    };
    let (u, d) = tokio::join!(upload, download);
    u?;
    d?;
    Ok(())
}

fn canonical_address(address: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = address {
        if let Some(ip) = v6.ip().to_ipv4_mapped() {
            return SocketAddr::new(ip.into(), v6.port());
        }
    }
    address
}
