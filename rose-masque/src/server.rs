use crate::capsule::{AssignedAddress, Capsule, IpRoute};
use crate::h3::{
    decode_qpack_header_block, decode_varint, discard_bytes, encode_h3_frame,
    encode_response_headers, encode_server_settings_stream, encode_varint, is_grease,
    parse_settings_frame, read_varint, FRAME_DATA, FRAME_HEADERS, FRAME_SETTINGS,
    MAX_HEADERS_FRAME_LEN, MAX_SETTINGS_FRAME_LEN, UNI_CONTROL, UNI_QPACK_DECODER,
    UNI_QPACK_ENCODER,
};
use crate::{BoxFuture, Dialer, Endpoint, Error, IpPool, Result, SessionContext, TlsConfig};
use base64ct::{Base64, Encoding};
use bytes::Bytes;
use rose_core::quic::{self, quinn};
use rose_core::{with_optional_timeout, DefaultDialer};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt as _;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Semaphore};

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CAPSULE_BUF: usize = 128 * 1024;
const MAX_GREASE_FRAMES: usize = 16;

const H3_NO_ERROR: u32 = 0x0100;
const H3_STREAM_CREATION_ERROR: u32 = 0x0103;
const H3_CLOSED_CRITICAL_STREAM: u32 = 0x0104;
const H3_FRAME_UNEXPECTED: u32 = 0x0105;
const H3_SETTINGS_ERROR: u32 = 0x0109;
const H3_REQUEST_INCOMPLETE: u32 = 0x010d;
const H3_MESSAGE_ERROR: u32 = 0x010e;

/// HTTP Basic credential for MASQUE authentication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MasqueUser {
    pub username: String,
    pub password: String,
}

impl MasqueUser {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
        }
    }
}

/// Handle passed to [`IpTunnelHandler`] for sending L3 IP packets back to a `connect-ip` client.
#[derive(Clone)]
pub struct IpTunnelSession {
    conn: quinn::Connection,
    peer_h3_datagram: Arc<AtomicBool>,
    quarter_stream_id: u64,
    capsule_tx: mpsc::Sender<Vec<u8>>,
    assigned_ips: Vec<IpAddr>,
    peer: SocketAddr,
    user: Option<String>,
}

impl IpTunnelSession {
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    pub fn user(&self) -> Option<&str> {
        self.user.as_deref()
    }

    pub fn assigned_ips(&self) -> &[IpAddr] {
        &self.assigned_ips
    }

    /// Sends an L3 IPv4/IPv6 packet back to the client via HTTP/3 QUIC Datagram
    /// when the client negotiated `SETTINGS_H3_DATAGRAM = 1` (returning `InvalidInput`
    /// rather than silently degrading to head-of-line-blocked Capsules if the packet
    /// exceeds the QUIC datagram MTU), or via an HTTP `DATAGRAM` Capsule when the
    /// client did not negotiate HTTP/3 Datagrams.
    pub async fn send_ip_packet(&self, packet: &[u8]) -> io::Result<()> {
        if self.peer_h3_datagram.load(Ordering::Relaxed) {
            let mut dg = Vec::with_capacity(16 + packet.len());
            encode_varint(self.quarter_stream_id, &mut dg)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            encode_varint(0, &mut dg)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            dg.extend_from_slice(packet);

            let max_dg = self.conn.max_datagram_size().unwrap_or(0);
            if dg.len() > max_dg {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "IP packet ({} bytes framed) exceeds QUIC datagram MTU ({max_dg} bytes)",
                        dg.len()
                    ),
                ));
            }
            return self
                .conn
                .send_datagram(Bytes::from(dg))
                .map_err(|e| io::Error::other(e.to_string()));
        }
        let cap = Capsule::Datagram {
            context_id: 0,
            payload: packet.to_vec(),
        }
        .encode()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let frame = encode_h3_frame(FRAME_DATA, &cap)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        self.capsule_tx
            .send(frame)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "connect-ip tunnel closed"))
    }
}

/// Pluggable L3 packet handler for RFC 9484 `connect-ip` sessions.
pub trait IpTunnelHandler: Send + Sync {
    fn on_tunnel<'a>(
        &'a self,
        session: IpTunnelSession,
        rx: mpsc::Receiver<Vec<u8>>,
    ) -> BoxFuture<'a, ()>;
}

/// Configuration for [`MasqueServer`].
#[derive(Clone)]
pub struct ServerConfig {
    pub listen: Endpoint,
    pub tls: TlsConfig,
    /// HTTP Basic credentials (required unless `allow_anonymous` is `true`).
    pub users: Vec<MasqueUser>,
    /// Explicitly allow unauthenticated access when `users` is empty (default: `false`).
    pub allow_anonymous: bool,
    /// Path prefix for RFC 9298 `connect-udp` (default: `"/.well-known/masque/udp/"`).
    pub udp_path_prefix: String,
    /// Path prefix for RFC 9484 `connect-ip` (default: `"/.well-known/masque/ip/"`).
    pub ip_path_prefix: String,
    /// Optional IPv4 address pool for `connect-ip`.
    pub ipv4_pool: Option<Arc<IpPool>>,
    /// Optional IPv6 address pool for `connect-ip`.
    pub ipv6_pool: Option<Arc<IpPool>>,
    /// Optional L3 packet handler for `connect-ip`.
    pub ip_handler: Option<Arc<dyn IpTunnelHandler>>,
    /// Optional custom async dialer / destination policy hook for `connect-udp`.
    pub dialer: Option<Arc<dyn Dialer>>,
    pub handshake_timeout: Option<Duration>,
    pub connect_timeout: Option<Duration>,
    pub udp_idle_timeout: Duration,
    pub max_idle_timeout: Duration,
    pub max_connections: Option<usize>,
}

impl ServerConfig {
    pub fn new(listen: Endpoint, tls: TlsConfig) -> Self {
        Self {
            listen,
            tls,
            users: Vec::new(),
            allow_anonymous: false,
            udp_path_prefix: "/.well-known/masque/udp/".to_string(),
            ip_path_prefix: "/.well-known/masque/ip/".to_string(),
            ipv4_pool: None,
            ipv6_pool: None,
            ip_handler: None,
            dialer: None,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            connect_timeout: None,
            udp_idle_timeout: DEFAULT_UDP_IDLE_TIMEOUT,
            max_idle_timeout: DEFAULT_MAX_IDLE_TIMEOUT,
            max_connections: None,
        }
    }

    pub fn with_users(mut self, users: Vec<MasqueUser>) -> Self {
        self.users = users;
        self
    }

    pub fn with_connect_ip(
        mut self,
        ipv4_pool: Option<Arc<IpPool>>,
        ipv6_pool: Option<Arc<IpPool>>,
        handler: Arc<dyn IpTunnelHandler>,
    ) -> Self {
        self.ipv4_pool = ipv4_pool;
        self.ipv6_pool = ipv6_pool;
        self.ip_handler = Some(handler);
        self
    }
}

struct ServerState {
    listen: Endpoint,
    users: RwLock<HashMap<String, String>>,
    allow_anonymous: bool,
    udp_path_prefix: String,
    ip_path_prefix: String,
    ipv4_pool: Option<Arc<IpPool>>,
    ipv6_pool: Option<Arc<IpPool>>,
    ip_handler: Option<Arc<dyn IpTunnelHandler>>,
    server_config: quinn::ServerConfig,
    dialer: Arc<dyn Dialer>,
    handshake_timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
    udp_idle_timeout: Duration,
    limiter: Option<Arc<Semaphore>>,
}

impl ServerState {
    fn authenticate(&self, headers: &[(String, String)]) -> std::result::Result<Option<String>, ()> {
        let guard = self.users.read().unwrap_or_else(|e| e.into_inner());
        if guard.is_empty() {
            return if self.allow_anonymous {
                Ok(None)
            } else {
                Err(())
            };
        }
        for (k, raw) in headers {
            if k != "proxy-authorization" && k != "authorization" {
                continue;
            }
            let t = raw.trim();
            if t.as_bytes()
                .get(..6)
                .is_none_or(|p| !p.eq_ignore_ascii_case(b"basic "))
            {
                continue;
            }
            let Ok(decoded) = Base64::decode_vec(t[6..].trim()) else {
                continue;
            };
            let Ok(creds) = std::str::from_utf8(&decoded) else {
                continue;
            };
            let Some((user, pass)) = creds.split_once(':') else {
                continue;
            };
            if let Some(expected) = guard.get(user)
                && constant_time_eq(expected.as_bytes(), pass.as_bytes())
            {
                return Ok(Some(user.to_string()));
            }
        }
        Err(())
    }
}

fn build_masque_user_map(
    users: Vec<MasqueUser>,
    allow_anonymous: bool,
) -> Result<HashMap<String, String>> {
    if users.is_empty() && !allow_anonymous {
        return Err(Error::InvalidConfig(
            "at least one MasqueUser is required unless allow_anonymous is true".into(),
        ));
    }
    let mut user_map = HashMap::with_capacity(users.len());
    for u in users {
        if u.username.is_empty() || u.username.contains(':') {
            return Err(Error::InvalidConfig("invalid MASQUE username".into()));
        }
        if user_map.insert(u.username.clone(), u.password).is_some() {
            return Err(Error::InvalidConfig(format!(
                "duplicate MASQUE user: {}",
                u.username
            )));
        }
    }
    Ok(user_map)
}

/// 100% pure-Rust async Tokio MASQUE server (`connect-udp` & `connect-ip` over HTTP/3 QUIC).
#[derive(Clone)]
pub struct MasqueServer {
    state: Arc<ServerState>,
}

impl MasqueServer {
    pub fn new(config: ServerConfig) -> Result<Self> {
        config.tls.validate()?;
        if config.max_connections == Some(0) {
            return Err(Error::InvalidConfig(
                "max_connections must be greater than zero".into(),
            ));
        }
        if config.max_idle_timeout.is_zero() {
            return Err(Error::InvalidConfig(
                "max_idle_timeout must be non-zero".into(),
            ));
        }
        let idle = quinn::IdleTimeout::try_from(config.max_idle_timeout).map_err(|_| {
            Error::InvalidConfig("max_idle_timeout exceeds QUIC VarInt maximum".into())
        })?;
        if config.udp_idle_timeout.is_zero() {
            return Err(Error::InvalidConfig(
                "udp_idle_timeout must be non-zero".into(),
            ));
        }

        let user_map = build_masque_user_map(config.users, config.allow_anonymous)?;

        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(idle));
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        transport.datagram_send_buffer_size(2 * 1024 * 1024);

        let alpn_refs: Vec<&str> = if config.tls.alpn.is_empty() {
            vec!["h3"]
        } else {
            config.tls.alpn.iter().map(String::as_str).collect()
        };
        let server_config = quic::build_server_config(&config.tls, Some(&alpn_refs), transport)?;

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
                users: RwLock::new(user_map),
                allow_anonymous: config.allow_anonymous,
                // The target follows the prefix as `{host}/{port}/`, so the prefix must
                // end in a slash for the split to work.
                udp_path_prefix: if config.udp_path_prefix.ends_with('/') {
                    config.udp_path_prefix
                } else {
                    format!("{}/", config.udp_path_prefix)
                },
                ip_path_prefix: config.ip_path_prefix,
                ipv4_pool: config.ipv4_pool,
                ipv6_pool: config.ipv6_pool,
                ip_handler: config.ip_handler,
                server_config,
                dialer,
                handshake_timeout: config.handshake_timeout,
                connect_timeout: config.connect_timeout,
                udp_idle_timeout: config.udp_idle_timeout,
                limiter,
            }),
        })
    }

    /// Atomically replaces the active HTTP Basic user list at runtime.
    pub fn update_users(&self, users: Vec<MasqueUser>) -> Result<()> {
        let map = build_masque_user_map(users, self.state.allow_anonymous)?;
        let mut guard = self.state.users.write().unwrap_or_else(|e| e.into_inner());
        *guard = map;
        Ok(())
    }

    /// Binds a pure-Rust [`quinn::Endpoint`] (supports IPv4, bare IPv6, and hostnames).
    pub fn bind_endpoint(&self) -> Result<(quinn::Endpoint, SocketAddr)> {
        let addr = (self.state.listen.host.as_str(), self.state.listen.port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| {
                Error::InvalidConfig(format!(
                    "unable to resolve listen address: {}",
                    self.state.listen
                ))
            })?;
        let std_sock = std::net::UdpSocket::bind(addr)?;
        std_sock.set_nonblocking(true)?;
        let local = std_sock.local_addr()?;
        let runtime = quinn::default_runtime()
            .ok_or_else(|| Error::InvalidConfig("no async runtime available".into()))?;
        let endpoint = quinn::Endpoint::new(
            quic::build_endpoint_config(),
            Some(self.state.server_config.clone()),
            std_sock,
            runtime,
        )?;
        Ok((endpoint, local))
    }

    pub async fn run(&self) -> Result<()> {
        let (endpoint, _) = self.bind_endpoint()?;
        self.run_endpoint(endpoint).await
    }

    pub async fn run_endpoint(&self, endpoint: quinn::Endpoint) -> Result<()> {
        while let Some(incoming) = endpoint.accept().await {
            let permit = match &self.state.limiter {
                Some(sem) => match sem.clone().try_acquire_owned() {
                    Ok(p) => Some(p),
                    Err(_) => {
                        incoming.refuse();
                        continue;
                    }
                },
                None => None,
            };
            let state = Arc::clone(&self.state);
            tokio::spawn(async move {
                let _permit = permit;
                if let Ok(conn) = incoming.await {
                    let _ = handle_connection(state, conn).await;
                }
            });
        }
        Ok(())
    }
}

type DatagramRoutes = Arc<Mutex<HashMap<u64, mpsc::Sender<Vec<u8>>>>>;

struct RouteGuard {
    routes: DatagramRoutes,
    qsid: u64,
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        let mut map = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&self.qsid);
    }
}

struct IpLeaseGuard {
    v4_pool: Option<Arc<IpPool>>,
    v6_pool: Option<Arc<IpPool>>,
    ips: Vec<IpAddr>,
}

impl Drop for IpLeaseGuard {
    fn drop(&mut self) {
        for ip in self.ips.drain(..) {
            if let Some(p) = &self.v4_pool {
                p.release(ip);
            }
            if let Some(p) = &self.v6_pool {
                p.release(ip);
            }
        }
    }
}

async fn handle_connection(state: Arc<ServerState>, conn: quinn::Connection) -> Result<()> {
    let peer = conn.remote_address();

    // Send server HTTP/3 Control Stream + SETTINGS (ENABLE_CONNECT_PROTOCOL=1, H3_DATAGRAM=1)
    let mut ctrl_stream = conn
        .open_uni()
        .await
        .map_err(|e| Error::Http3(e.to_string()))?;
    ctrl_stream
        .write_all(&encode_server_settings_stream())
        .await
        .map_err(|e| Error::Http3(e.to_string()))?;

    let routes: DatagramRoutes = Arc::new(Mutex::new(HashMap::new()));
    let peer_h3_datagram = Arc::new(AtomicBool::new(false));
    let seen_control = Arc::new(AtomicBool::new(false));
    let seen_qpack_enc = Arc::new(AtomicBool::new(false));
    let seen_qpack_dec = Arc::new(AtomicBool::new(false));

    // Accept and strictly validate client uni-streams (RFC 9114 §6.2 & RFC 9297 §2.1.1)
    let uni_conn = conn.clone();
    let uni_dg = Arc::clone(&peer_h3_datagram);
    let uni_task = tokio::spawn(async move {
        while let Ok(mut recv) = uni_conn.accept_uni().await {
            let conn = uni_conn.clone();
            let dg_flag = Arc::clone(&uni_dg);
            let seen_ctrl = Arc::clone(&seen_control);
            let seen_enc = Arc::clone(&seen_qpack_enc);
            let seen_dec = Arc::clone(&seen_qpack_dec);
            tokio::spawn(async move {
                let Ok(stype) = read_varint(&mut recv).await else {
                    return;
                };
                match stype {
                    UNI_CONTROL => {
                        if seen_ctrl.swap(true, Ordering::AcqRel) {
                            conn.close(H3_STREAM_CREATION_ERROR.into(), b"duplicate control stream");
                            return;
                        }
                        // First frame on Control Stream MUST be SETTINGS (RFC 9114 §6.2.1)
                        let Ok(ftype) = read_varint(&mut recv).await else {
                            conn.close(H3_CLOSED_CRITICAL_STREAM.into(), b"control stream closed");
                            return;
                        };
                        if ftype != FRAME_SETTINGS {
                            conn.close(H3_FRAME_UNEXPECTED.into(), b"expected SETTINGS frame");
                            return;
                        }
                        let Ok(flen_u64) = read_varint(&mut recv).await else {
                            conn.close(H3_CLOSED_CRITICAL_STREAM.into(), b"control stream closed");
                            return;
                        };
                        let Ok(flen) = usize::try_from(flen_u64) else {
                            conn.close(H3_SETTINGS_ERROR.into(), b"SETTINGS frame overflow");
                            return;
                        };
                        if flen > MAX_SETTINGS_FRAME_LEN {
                            conn.close(H3_SETTINGS_ERROR.into(), b"SETTINGS frame too large");
                            return;
                        }
                        let mut payload = vec![0u8; flen];
                        if recv.read_exact(&mut payload).await.is_err() {
                            conn.close(H3_CLOSED_CRITICAL_STREAM.into(), b"control stream closed");
                            return;
                        }
                        match parse_settings_frame(&payload) {
                            Ok(settings) => {
                                dg_flag.store(settings.h3_datagram, Ordering::Release);
                            }
                            Err(_) => {
                                conn.close(H3_SETTINGS_ERROR.into(), b"malformed SETTINGS");
                                return;
                            }
                        }
                        // Drain subsequent control frames (e.g., GOAWAY / GREASE); close conn on EOF
                        loop {
                            let Ok(ft) = read_varint(&mut recv).await else {
                                conn.close(H3_CLOSED_CRITICAL_STREAM.into(), b"control stream closed");
                                return;
                            };
                            let Ok(fl_u64) = read_varint(&mut recv).await else {
                                conn.close(H3_CLOSED_CRITICAL_STREAM.into(), b"control stream closed");
                                return;
                            };
                            if ft == FRAME_SETTINGS {
                                conn.close(H3_FRAME_UNEXPECTED.into(), b"duplicate SETTINGS");
                                return;
                            }
                            let Ok(fl) = usize::try_from(fl_u64) else {
                                conn.close(H3_FRAME_UNEXPECTED.into(), b"control frame overflow");
                                return;
                            };
                            if fl > MAX_HEADERS_FRAME_LEN
                                || discard_bytes(&mut recv, fl).await.is_err()
                            {
                                conn.close(H3_CLOSED_CRITICAL_STREAM.into(), b"control stream closed");
                                return;
                            }
                        }
                    }
                    UNI_QPACK_ENCODER => {
                        if seen_enc.swap(true, Ordering::AcqRel) {
                            conn.close(H3_STREAM_CREATION_ERROR.into(), b"duplicate qpack encoder");
                            return;
                        }
                        let mut sink = [0u8; 256];
                        while let Ok(Some(n)) = recv.read(&mut sink).await {
                            if n == 0 {
                                break;
                            }
                        }
                        conn.close(H3_CLOSED_CRITICAL_STREAM.into(), b"qpack encoder closed");
                    }
                    UNI_QPACK_DECODER => {
                        if seen_dec.swap(true, Ordering::AcqRel) {
                            conn.close(H3_STREAM_CREATION_ERROR.into(), b"duplicate qpack decoder");
                            return;
                        }
                        let mut sink = [0u8; 256];
                        while let Ok(Some(n)) = recv.read(&mut sink).await {
                            if n == 0 {
                                break;
                            }
                        }
                        conn.close(H3_CLOSED_CRITICAL_STREAM.into(), b"qpack decoder closed");
                    }
                    other if is_grease(other) => {}
                    _ => {}
                }
            });
        }
    });

    // Dispatch incoming HTTP/3 QUIC Datagrams by Quarter Stream ID
    let dg_conn = conn.clone();
    let dg_routes = Arc::clone(&routes);
    let dg_task = tokio::spawn(async move {
        while let Ok(raw) = dg_conn.read_datagram().await {
            let Some((qsid, n1)) = decode_varint(&raw) else {
                continue;
            };
            let Some((ctx_id, n2)) = decode_varint(&raw[n1..]) else {
                continue;
            };
            if ctx_id != 0 {
                continue;
            }
            let payload = raw[n1 + n2..].to_vec();
            let tx = {
                let map = dg_routes.lock().unwrap_or_else(|e| e.into_inner());
                map.get(&qsid).cloned()
            };
            if let Some(tx) = tx {
                let _ = tx.try_send(payload);
            }
        }
    });

    // Accept HTTP/3 request streams (Extended CONNECT for connect-udp and connect-ip)
    while let Ok((send, recv)) = conn.accept_bi().await {
        let state = Arc::clone(&state);
        let conn = conn.clone();
        let routes = Arc::clone(&routes);
        let peer_h3_dg = Arc::clone(&peer_h3_datagram);
        tokio::spawn(async move {
            let _ = handle_request_stream(state, conn, peer, peer_h3_dg, routes, send, recv).await;
        });
    }

    let _ = ctrl_stream.finish();
    uni_task.abort();
    dg_task.abort();
    Ok(())
}

/// Reads the request's HEADERS frame and decodes its field section.
async fn read_request_headers(
    recv: &mut quinn::RecvStream,
    timeout: Option<Duration>,
) -> Result<Vec<(String, String)>> {
    // Read first non-GREASE frame expecting HEADERS (0x01), bounding GREASE frames & using stack discard.
    let header_block = with_optional_timeout(timeout, async {
        let mut grease_count = 0usize;
        loop {
            let ftype = read_varint(recv).await?;
            let flen_u64 = read_varint(recv).await?;
            let flen = usize::try_from(flen_u64)
                .map_err(|_| Error::Http3("frame length overflow".into()))?;
            if is_grease(ftype) {
                grease_count += 1;
                if grease_count > MAX_GREASE_FRAMES || flen > MAX_HEADERS_FRAME_LEN {
                    return Err(Error::Http3("excessive GREASE frames".into()));
                }
                discard_bytes(recv, flen).await?;
                continue;
            }
            if ftype == FRAME_SETTINGS {
                return Err(Error::Http3(
                    "SETTINGS frame unexpected on request stream".into(),
                ));
            }
            if ftype != FRAME_HEADERS {
                return Err(Error::Http3(format!(
                    "expected HEADERS frame, got 0x{ftype:x}"
                )));
            }
            if flen > MAX_HEADERS_FRAME_LEN {
                return Err(Error::Http3("HEADERS frame exceeds 64 KiB".into()));
            }
            let mut block = vec![0u8; flen];
            recv.read_exact(&mut block).await?;
            return Ok::<Vec<u8>, Error>(block);
        }
    })
    .await?;

    decode_qpack_header_block(&header_block)
}

async fn handle_request_stream(
    state: Arc<ServerState>,
    conn: quinn::Connection,
    peer: SocketAddr,
    peer_h3_datagram: Arc<AtomicBool>,
    routes: DatagramRoutes,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) -> Result<()> {
    let quarter_stream_id = recv.id().index();

    let headers = match read_request_headers(&mut recv, state.handshake_timeout).await {
        Ok(headers) => headers,
        Err(err) => {
            // Dropping `send` would end the response cleanly, as if it were complete.
            let code = match &err {
                Error::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof => H3_REQUEST_INCOMPLETE,
                _ => H3_MESSAGE_ERROR,
            };
            let _ = send.reset(quinn::VarInt::from_u32(code));
            let _ = recv.stop(quinn::VarInt::from_u32(code));
            return Err(err);
        }
    };

    let user = match state.authenticate(&headers) {
        Ok(u) => u,
        Err(()) => {
            let resp = encode_response_headers(
                407,
                &[(
                    "proxy-authenticate",
                    r#"Basic realm="masque", charset="UTF-8""#,
                )],
            );
            let _ = send.write_all(&resp).await;
            let _ = send.finish();
            return Ok(());
        }
    };

    // Validate Capsule-Protocol header if present (RFC 9297 §3.4: structured boolean `?1`)
    if let Some(cp) = find_header(&headers, "capsule-protocol") {
        let trimmed = cp.trim();
        if trimmed != "?1" && !trimmed.starts_with("?1;") {
            let resp = encode_response_headers(400, &[]);
            let _ = send.write_all(&resp).await;
            let _ = send.finish();
            return Ok(());
        }
    }

    let method = find_header(&headers, ":method").unwrap_or("");
    let protocol = find_header(&headers, ":protocol").unwrap_or("");
    let path = find_header(&headers, ":path").unwrap_or("");

    if method != "CONNECT" {
        let resp = encode_response_headers(404, &[]);
        let _ = send.write_all(&resp).await;
        let _ = send.finish();
        return Ok(());
    }

    match protocol {
        "connect-udp" => {
            handle_connect_udp(
                state,
                conn,
                peer,
                peer_h3_datagram,
                user,
                quarter_stream_id,
                path,
                routes,
                send,
                recv,
            )
            .await
        }
        "connect-ip" => {
            handle_connect_ip(
                state,
                conn,
                peer,
                peer_h3_datagram,
                user,
                quarter_stream_id,
                path,
                routes,
                send,
                recv,
            )
            .await
        }
        _ => {
            let resp = encode_response_headers(501, &[]);
            let _ = send.write_all(&resp).await;
            let _ = send.finish();
            Ok(())
        }
    }
}

/// Spawns a dedicated HTTP/3 DATA frame reader task so `tokio::select!` in tunnel
/// loops only awaits cancel-safe channel `recv()` (never drops a partially read frame!).
///
/// Once the receiver is dropped the client is told to stop sending, with
/// `H3_MESSAGE_ERROR` if `malformed` was set by then.
fn spawn_data_frame_reader(
    mut recv: quinn::RecvStream,
    malformed: Arc<AtomicBool>,
) -> mpsc::Receiver<Result<Vec<u8>>> {
    let (tx, rx) = mpsc::channel::<Result<Vec<u8>>>(32);
    tokio::spawn(async move {
        let mut data_left = 0u64;
        loop {
            let frame_res = tokio::select! {
                biased;
                _ = tx.closed() => break,
                res = read_next_data_frame(&mut recv, &mut data_left) => res,
            };
            match frame_res {
                Ok(Some(data)) => {
                    if tx.send(Ok(data)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    malformed.store(true, Ordering::Release);
                    let _ = tx.send(Err(err)).await;
                    break;
                }
            }
        }
        let code = if malformed.load(Ordering::Acquire) {
            H3_MESSAGE_ERROR
        } else {
            H3_NO_ERROR
        };
        let _ = recv.stop(quinn::VarInt::from_u32(code));
    });
    rx
}

#[allow(clippy::too_many_arguments)]
async fn handle_connect_udp(
    state: Arc<ServerState>,
    conn: quinn::Connection,
    peer: SocketAddr,
    peer_h3_datagram: Arc<AtomicBool>,
    user: Option<String>,
    quarter_stream_id: u64,
    path: &str,
    routes: DatagramRoutes,
    mut send: quinn::SendStream,
    recv: quinn::RecvStream,
) -> Result<()> {
    let Some((target_host, target_port)) = parse_connect_udp_path(&state.udp_path_prefix, path)
    else {
        let resp = encode_response_headers(400, &[]);
        let _ = send.write_all(&resp).await;
        let _ = send.finish();
        return Ok(());
    };

    let ctx = SessionContext {
        peer: Some(peer),
        user,
    };
    let endpoint = Endpoint::new(target_host, target_port);
    let resolve_res = with_optional_timeout(
        state.connect_timeout.or(state.handshake_timeout),
        async { state.dialer.resolve_udp(&ctx, &endpoint).await.map_err(Error::from) },
    )
    .await;
    let addrs = match resolve_res {
        Ok(a) if !a.is_empty() => a,
        Ok(_) => {
            let resp = encode_response_headers(502, &[]);
            let _ = send.write_all(&resp).await;
            let _ = send.finish();
            return Ok(());
        }
        Err(Error::Core(rose_core::Error::PolicyDenied(_))) => {
            let resp = encode_response_headers(403, &[]);
            let _ = send.write_all(&resp).await;
            let _ = send.finish();
            return Ok(());
        }
        Err(_) => {
            let resp = encode_response_headers(502, &[]);
            let _ = send.write_all(&resp).await;
            let _ = send.finish();
            return Ok(());
        }
    };

    // Multi-address fallback + IPv4-mapped IPv6 canonicalization + connect() source filtering
    let mut connected: Option<(Arc<UdpSocket>, SocketAddr)> = None;
    for raw_addr in addrs {
        let target = SocketAddr::new(raw_addr.ip().to_canonical(), raw_addr.port());
        let bind_addr = if target.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        if let Ok(sock) = UdpSocket::bind(bind_addr).await
            && sock.connect(target).await.is_ok()
        {
            connected = Some((Arc::new(sock), target));
            break;
        }
    }
    let Some((udp_sock, _target_addr)) = connected else {
        let resp = encode_response_headers(502, &[]);
        let _ = send.write_all(&resp).await;
        let _ = send.finish();
        return Ok(());
    };

    // Register datagram route BEFORE sending 200 OK (with RAII cleanup) to accept early datagrams.
    let (dg_tx, mut dg_rx) = mpsc::channel::<Vec<u8>>(128);
    {
        let mut map = routes.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(quarter_stream_id, dg_tx);
    }
    let _route_guard = RouteGuard {
        routes: Arc::clone(&routes),
        qsid: quarter_stream_id,
    };

    let resp = encode_response_headers(200, &[("capsule-protocol", "?1")]);
    send.write_all(&resp)
        .await
        .map_err(|e| Error::Http3(e.to_string()))?;

    let (cap_out_tx, mut cap_out_rx) = mpsc::channel::<Vec<u8>>(64);
    let last_active = Arc::new(Mutex::new(Instant::now()));

    // Upstream -> Client task (notifies main loop via channel close / done signal)
    let (up_done_tx, mut up_done_rx) = tokio::sync::oneshot::channel::<()>();
    let up_sock = Arc::clone(&udp_sock);
    let up_conn = conn.clone();
    let up_dg_flag = Arc::clone(&peer_h3_datagram);
    let up_last = Arc::clone(&last_active);
    let up_dialer = Arc::clone(&state.dialer);
    let up_ctx = ctx.clone();
    let idle = state.udp_idle_timeout;
    let cap_out_clone = cap_out_tx.clone();
    let up_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        let poll_step = idle.min(Duration::from_secs(5)).max(Duration::from_millis(50));
        loop {
            match tokio::time::timeout(poll_step, up_sock.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    *up_last.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
                    rose_core::wait_udp_rate_limit(up_dialer.record_udp(&up_ctx, 0, n as u64)).await;
                    if up_dg_flag.load(Ordering::Relaxed) {
                        // When SETTINGS_H3_DATAGRAM is negotiated, drop oversized UDP packets
                        // rather than degrading to reliable HTTP/3 DATA Capsules (avoids HoL blocking).
                        let mut dg = Vec::with_capacity(16 + n);
                        if encode_varint(quarter_stream_id, &mut dg).is_ok()
                            && encode_varint(0, &mut dg).is_ok()
                        {
                            dg.extend_from_slice(&buf[..n]);
                            let max_dg = up_conn.max_datagram_size().unwrap_or(0);
                            if dg.len() <= max_dg {
                                let _ = up_conn.send_datagram(Bytes::from(dg));
                            }
                        }
                        continue;
                    }
                    let Ok(cap) = (Capsule::Datagram {
                        context_id: 0,
                        payload: buf[..n].to_vec(),
                    })
                    .encode() else {
                        continue;
                    };
                    let Ok(frame) = encode_h3_frame(FRAME_DATA, &cap) else {
                        continue;
                    };
                    if cap_out_clone.send(frame).await.is_err() {
                        break;
                    }
                }
                Ok(Err(e)) if is_transient_udp_error(&e) => continue,
                Ok(Err(_)) => break,
                Err(_) => {
                    let elapsed = up_last.lock().unwrap_or_else(|e| e.into_inner()).elapsed();
                    if elapsed >= idle {
                        break;
                    }
                }
            }
        }
        let _ = up_done_tx.send(());
    });

    // Capsule writer task (notifies main loop on exit so tunnel tears down promptly)
    let (write_done_tx, mut write_done_rx) = tokio::sync::oneshot::channel::<()>();
    // RFC 9297 §3.3: a malformed capsule makes the request malformed, so the stream
    // is reset with H3_MESSAGE_ERROR rather than ended cleanly.
    let malformed = Arc::new(AtomicBool::new(false));
    let write_malformed = Arc::clone(&malformed);
    let mut write_task = tokio::spawn(async move {
        while let Some(frame) = cap_out_rx.recv().await {
            if send.write_all(&frame).await.is_err() {
                break;
            }
        }
        if write_malformed.load(Ordering::Acquire) {
            let _ = send.reset(quinn::VarInt::from_u32(H3_MESSAGE_ERROR));
        } else {
            let _ = send.finish();
        }
        let _ = write_done_tx.send(());
    });

    let mut data_rx = spawn_data_frame_reader(recv, Arc::clone(&malformed));
    let mut cap_buf = Vec::new();
    'outer: loop {
        tokio::select! {
            _ = &mut up_done_rx => break 'outer,
            _ = &mut write_done_rx => break 'outer,
            maybe_dg = dg_rx.recv() => {
                let Some(payload) = maybe_dg else { break 'outer };
                *last_active.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
                if let Ok(sent) = udp_sock.send(&payload).await {
                    rose_core::wait_udp_rate_limit(state.dialer.record_udp(&ctx, sent as u64, 0)).await;
                }
            }
            maybe_frame = data_rx.recv() => {
                match maybe_frame {
                    Some(Ok(data)) => {
                        if cap_buf.len() + data.len() > MAX_CAPSULE_BUF {
                            malformed.store(true, Ordering::Release);
                            break 'outer;
                        }
                        cap_buf.extend_from_slice(&data);
                        loop {
                            match Capsule::decode(&cap_buf) {
                                Ok(Some((cap, consumed))) => {
                                    cap_buf.drain(..consumed);
                                    if let Capsule::Datagram { context_id: 0, payload } = cap {
                                        *last_active.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
                                        if let Ok(sent) = udp_sock.send(&payload).await {
                                            rose_core::wait_udp_rate_limit(state.dialer.record_udp(&ctx, sent as u64, 0)).await;
                                        }
                                    }
                                }
                                Ok(None) => break,
                                Err(_) => {
                                    malformed.store(true, Ordering::Release);
                                    break 'outer;
                                }
                            }
                        }
                    }
                    Some(Err(_)) => {
                        malformed.store(true, Ordering::Release);
                        break 'outer;
                    }
                    None => {
                        // The stream ended inside a capsule (RFC 9297 §3.3).
                        if !cap_buf.is_empty() {
                            malformed.store(true, Ordering::Release);
                        }
                        break 'outer;
                    }
                }
            }
        }
    }

    up_task.abort();
    let _ = up_task.await;
    drop(cap_out_tx);
    if tokio::time::timeout(Duration::from_secs(2), &mut write_task)
        .await
        .is_err()
    {
        write_task.abort();
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_connect_ip(
    state: Arc<ServerState>,
    conn: quinn::Connection,
    peer: SocketAddr,
    peer_h3_datagram: Arc<AtomicBool>,
    user: Option<String>,
    quarter_stream_id: u64,
    path: &str,
    routes: DatagramRoutes,
    mut send: quinn::SendStream,
    recv: quinn::RecvStream,
) -> Result<()> {
    if !matches_ip_path(&state.ip_path_prefix, path) {
        let resp = encode_response_headers(404, &[]);
        let _ = send.write_all(&resp).await;
        let _ = send.finish();
        return Ok(());
    }

    let Some(ip_handler) = &state.ip_handler else {
        let resp = encode_response_headers(501, &[]);
        let _ = send.write_all(&resp).await;
        let _ = send.finish();
        return Ok(());
    };

    // RAII guard ensures allocated IPs are ALWAYS returned to IpPool on any error or cancellation.
    let mut lease = IpLeaseGuard {
        v4_pool: state.ipv4_pool.clone(),
        v6_pool: state.ipv6_pool.clone(),
        ips: Vec::new(),
    };
    let mut assigned_caps = Vec::new();
    let mut routes_caps = Vec::new();

    if let Some(pool) = &state.ipv4_pool
        && let Ok(ip) = pool.allocate()
    {
        lease.ips.push(ip);
        assigned_caps.push(AssignedAddress {
            request_id: 0,
            ip,
            prefix_len: 32,
        });
        routes_caps.push(IpRoute {
            start_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            end_ip: IpAddr::V4(Ipv4Addr::BROADCAST),
            ip_protocol: 0,
        });
    }
    if let Some(pool) = &state.ipv6_pool
        && let Ok(ip) = pool.allocate()
    {
        lease.ips.push(ip);
        assigned_caps.push(AssignedAddress {
            request_id: 0,
            ip,
            prefix_len: 128,
        });
        routes_caps.push(IpRoute {
            start_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            end_ip: IpAddr::V6(Ipv6Addr::from(u128::MAX)),
            ip_protocol: 0,
        });
    }
    if lease.ips.is_empty() {
        let resp = encode_response_headers(503, &[]);
        let _ = send.write_all(&resp).await;
        let _ = send.finish();
        return Ok(());
    }

    let assigned_ips = lease.ips.clone();

    // Register datagram route BEFORE writing 200 OK (with RAII guard).
    let (dg_tx, mut dg_rx) = mpsc::channel::<Vec<u8>>(256);
    {
        let mut map = routes.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(quarter_stream_id, dg_tx);
    }
    let _route_guard = RouteGuard {
        routes: Arc::clone(&routes),
        qsid: quarter_stream_id,
    };

    let mut init_bytes = encode_response_headers(200, &[("capsule-protocol", "?1")]);
    let assign_cap = Capsule::AddressAssign(assigned_caps).encode()?;
    let route_cap = Capsule::RouteAdvertisement(routes_caps).encode()?;
    init_bytes.extend_from_slice(&encode_h3_frame(FRAME_DATA, &assign_cap)?);
    init_bytes.extend_from_slice(&encode_h3_frame(FRAME_DATA, &route_cap)?);
    send.write_all(&init_bytes)
        .await
        .map_err(|e| Error::Http3(e.to_string()))?;

    let (cap_out_tx, mut cap_out_rx) = mpsc::channel::<Vec<u8>>(64);
    let (pkt_in_tx, pkt_in_rx) = mpsc::channel::<Vec<u8>>(256);

    let session = IpTunnelSession {
        conn: conn.clone(),
        peer_h3_datagram,
        quarter_stream_id,
        capsule_tx: cap_out_tx.clone(),
        assigned_ips: assigned_ips.clone(),
        peer,
        user,
    };

    let (handler_done_tx, mut handler_done_rx) = tokio::sync::oneshot::channel::<()>();
    let handler = Arc::clone(ip_handler);
    let mut handler_task = tokio::spawn(async move {
        handler.on_tunnel(session, pkt_in_rx).await;
        let _ = handler_done_tx.send(());
    });

    let (write_done_tx, mut write_done_rx) = tokio::sync::oneshot::channel::<()>();
    // RFC 9297 §3.3: a malformed capsule makes the request malformed, so the stream
    // is reset with H3_MESSAGE_ERROR rather than ended cleanly.
    let malformed = Arc::new(AtomicBool::new(false));
    let write_malformed = Arc::clone(&malformed);
    let mut write_task = tokio::spawn(async move {
        while let Some(frame) = cap_out_rx.recv().await {
            if send.write_all(&frame).await.is_err() {
                break;
            }
        }
        if write_malformed.load(Ordering::Acquire) {
            let _ = send.reset(quinn::VarInt::from_u32(H3_MESSAGE_ERROR));
        } else {
            let _ = send.finish();
        }
        let _ = write_done_tx.send(());
    });

    let mut data_rx = spawn_data_frame_reader(recv, Arc::clone(&malformed));
    let mut cap_buf = Vec::new();
    'outer: loop {
        tokio::select! {
            _ = &mut handler_done_rx => break 'outer,
            _ = &mut write_done_rx => break 'outer,
            maybe_dg = dg_rx.recv() => {
                let Some(pkt) = maybe_dg else { break 'outer };
                if pkt_in_tx.send(pkt).await.is_err() {
                    break 'outer;
                }
            }
            maybe_frame = data_rx.recv() => {
                match maybe_frame {
                    Some(Ok(data)) => {
                        if cap_buf.len() + data.len() > MAX_CAPSULE_BUF {
                            malformed.store(true, Ordering::Release);
                            break 'outer;
                        }
                        cap_buf.extend_from_slice(&data);
                        loop {
                            match Capsule::decode(&cap_buf) {
                                Ok(Some((cap, consumed))) => {
                                    cap_buf.drain(..consumed);
                                    match cap {
                                        Capsule::Datagram { context_id: 0, payload } => {
                                            if pkt_in_tx.send(payload).await.is_err() {
                                                break 'outer;
                                            }
                                        }
                                        Capsule::AddressRequest(reqs) => {
                                            // RFC 9484 §4.7.2: reply for every request_id (reject unavailable/duplicate families
                                            // with 0.0.0.0/32 or ::/128) AND retain untouched assigned families (request_id=0).
                                            let mut replies = Vec::new();
                                            let mut used_v4 = false;
                                            let mut used_v6 = false;
                                            for req in reqs {
                                                let is_v4 = req.ip.is_ipv4();
                                                let already = if is_v4 { &mut used_v4 } else { &mut used_v6 };
                                                if !*already
                                                    && let Some(&ip) = assigned_ips.iter().find(|ip| ip.is_ipv4() == is_v4)
                                                {
                                                    *already = true;
                                                    replies.push(AssignedAddress {
                                                        request_id: req.request_id,
                                                        ip,
                                                        prefix_len: if is_v4 { 32 } else { 128 },
                                                    });
                                                    continue;
                                                }
                                                replies.push(AssignedAddress {
                                                    request_id: req.request_id,
                                                    ip: if is_v4 {
                                                        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                                                    } else {
                                                        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                                                    },
                                                    prefix_len: if is_v4 { 32 } else { 128 },
                                                });
                                            }
                                            for &ip in &assigned_ips {
                                                let keep = if ip.is_ipv4() { !used_v4 } else { !used_v6 };
                                                if keep {
                                                    replies.push(AssignedAddress {
                                                        request_id: 0,
                                                        ip,
                                                        prefix_len: if ip.is_ipv4() { 32 } else { 128 },
                                                    });
                                                }
                                            }
                                            let ack = Capsule::AddressAssign(replies).encode()?;
                                            let ack_frame = encode_h3_frame(FRAME_DATA, &ack)?;
                                            if cap_out_tx.send(ack_frame).await.is_err() {
                                                break 'outer;
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                                Ok(None) => break,
                                Err(_) => {
                                    malformed.store(true, Ordering::Release);
                                    break 'outer;
                                }
                            }
                        }
                    }
                    Some(Err(_)) => {
                        malformed.store(true, Ordering::Release);
                        break 'outer;
                    }
                    None => {
                        // The stream ended inside a capsule (RFC 9297 §3.3).
                        if !cap_buf.is_empty() {
                            malformed.store(true, Ordering::Release);
                        }
                        break 'outer;
                    }
                }
            }
        }
    }

    drop(pkt_in_tx);
    drop(cap_out_tx);
    if tokio::time::timeout(Duration::from_secs(2), &mut handler_task)
        .await
        .is_err()
    {
        handler_task.abort();
        let _ = handler_task.await;
    }
    if tokio::time::timeout(Duration::from_secs(2), &mut write_task)
        .await
        .is_err()
    {
        write_task.abort();
    }
    drop(lease);
    Ok(())
}

/// Largest piece of a DATA frame payload handed to the capsule parser at once.
const DATA_CHUNK: usize = 16 * 1024;

/// Returns the next piece of DATA frame payload. DATA frames carry a capsule *byte
/// stream* (RFC 9297) and may be arbitrarily large (up to 2^62-1 for a long-lived
/// tunnel), so the payload is handed over as soon as any of it arrives, at most
/// `DATA_CHUNK` at a time, with `data_left` tracking the unread rest of the frame.
async fn read_next_data_frame(
    recv: &mut quinn::RecvStream,
    data_left: &mut u64,
) -> Result<Option<Vec<u8>>> {
    if *data_left > 0 {
        return read_data_payload(recv, data_left).await.map(Some);
    }
    let mut skipped_frames = 0usize;
    loop {
        // Only an end between frames is a clean one.
        let mut first = [0u8; 1];
        if recv.read(&mut first).await.map_err(io::Error::from)?.is_none() {
            return Ok(None);
        }
        let ftype = read_varint(&mut first.as_slice().chain(&mut *recv)).await?;
        let flen_u64 = read_varint(recv).await?;
        if ftype == FRAME_DATA {
            if flen_u64 == 0 {
                continue;
            }
            *data_left = flen_u64;
            return read_data_payload(recv, data_left).await.map(Some);
        }
        let flen = usize::try_from(flen_u64)
            .map_err(|_| Error::Http3("frame length overflow".into()))?;
        if flen > MAX_CAPSULE_BUF {
            return Err(Error::Http3("frame exceeds capsule buffer limit".into()));
        }
        if ftype == FRAME_SETTINGS || ftype == FRAME_HEADERS {
            return Err(Error::Http3(format!(
                "unexpected frame 0x{ftype:x} on tunnel stream"
            )));
        }
        // RFC 9114 §9: ignore unknown / GREASE frames cleanly (with a cap against spin DoS).
        skipped_frames += 1;
        if skipped_frames > MAX_GREASE_FRAMES {
            return Err(Error::Http3("too many consecutive non-DATA frames".into()));
        }
        discard_bytes(recv, flen).await?;
    }
}

/// Reads whatever part of the current DATA frame payload is available (non-empty).
async fn read_data_payload(recv: &mut quinn::RecvStream, data_left: &mut u64) -> Result<Vec<u8>> {
    let want = usize::try_from(*data_left).unwrap_or(usize::MAX).min(DATA_CHUNK);
    let mut buf = vec![0u8; want];
    match recv.read(&mut buf).await.map_err(io::Error::from)? {
        Some(n) => {
            buf.truncate(n);
            *data_left -= n as u64;
            Ok(buf)
        }
        None => Err(Error::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "stream finished inside a DATA frame",
        ))),
    }
}

fn matches_ip_path(prefix: &str, path: &str) -> bool {
    let clean = path.split('?').next().unwrap_or(path);
    let norm_prefix = prefix.trim_end_matches('/');
    if norm_prefix.is_empty() {
        return clean == "/";
    }
    clean == norm_prefix
        || (clean.starts_with(norm_prefix)
            && clean.as_bytes().get(norm_prefix.len()) == Some(&b'/'))
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn parse_connect_udp_path(prefix: &str, path: &str) -> Option<(String, u16)> {
    let clean = path.split('?').next()?;
    let rest = clean.strip_prefix(prefix)?;
    let trimmed = rest.trim_end_matches('/');
    let (raw_host, raw_port) = trimmed.split_once('/')?;
    if raw_port.contains('/') {
        return None;
    }
    let host = percent_decode(raw_host)?;
    let host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&host)
        .to_string();
    if host.is_empty() {
        return None;
    }
    let port: u16 = raw_port.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some((host, port))
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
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
