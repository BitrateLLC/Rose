use crate::capsule::{AssignedAddress, Capsule, IpRoute};
use crate::h3::{
    decode_qpack_header_block, decode_varint, encode_h3_frame, encode_response_headers,
    encode_server_settings_stream, encode_varint, is_grease, read_varint, FRAME_DATA,
    FRAME_HEADERS, FRAME_SETTINGS, MAX_HEADERS_FRAME_LEN, UNI_CONTROL, UNI_QPACK_DECODER,
    UNI_QPACK_ENCODER,
};
use crate::{BoxFuture, Dialer, Endpoint, Error, IpPool, Result, SessionContext, TlsConfig};
use base64ct::{Base64, Encoding};
use bytes::Bytes;
use rose_core::quic::{self, quinn};
use rose_core::{with_optional_timeout, DefaultDialer};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Semaphore};

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CAPSULE_BUF: usize = 128 * 1024;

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

    /// Sends an L3 IPv4/IPv6 packet back to the client via QUIC Datagram,
    /// falling back to a `DATAGRAM` HTTP Capsule if the packet exceeds QUIC datagram MTU.
    pub async fn send_ip_packet(&self, packet: &[u8]) -> io::Result<()> {
        let mut dg = Vec::with_capacity(16 + packet.len());
        encode_varint(self.quarter_stream_id, &mut dg);
        encode_varint(0, &mut dg); // Context ID 0
        dg.extend_from_slice(packet);

        let max_dg = self.conn.max_datagram_size().unwrap_or(0);
        if dg.len() <= max_dg && self.conn.send_datagram(Bytes::from(dg)).is_ok() {
            return Ok(());
        }
        let cap = Capsule::Datagram {
            context_id: 0,
            payload: packet.to_vec(),
        }
        .encode();
        self.capsule_tx
            .send(encode_h3_frame(FRAME_DATA, &cap))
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
    /// Optional HTTP Basic credentials. Empty allows unauthenticated access.
    pub users: Vec<MasqueUser>,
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
    udp_path_prefix: String,
    ip_path_prefix: String,
    ipv4_pool: Option<Arc<IpPool>>,
    ipv6_pool: Option<Arc<IpPool>>,
    ip_handler: Option<Arc<dyn IpTunnelHandler>>,
    server_config: quinn::ServerConfig,
    dialer: Arc<dyn Dialer>,
    handshake_timeout: Option<Duration>,
    udp_idle_timeout: Duration,
    limiter: Option<Arc<Semaphore>>,
}

impl ServerState {
    fn authenticate(&self, headers: &[(String, String)]) -> std::result::Result<Option<String>, ()> {
        let guard = self.users.read().unwrap_or_else(|e| e.into_inner());
        if guard.is_empty() {
            return Ok(None);
        }
        let raw = headers
            .iter()
            .find(|(k, _)| k == "proxy-authorization" || k == "authorization")
            .map(|(_, v)| v.as_str())
            .ok_or(())?;
        let token = raw
            .trim()
            .strip_prefix("Basic ")
            .or_else(|| {
                let t = raw.trim();
                if t.len() >= 6 && t[..6].eq_ignore_ascii_case("basic ") {
                    Some(&t[6..])
                } else {
                    None
                }
            })
            .ok_or(())?;
        let decoded = Base64::decode_vec(token.trim()).map_err(|_| ())?;
        let creds = std::str::from_utf8(&decoded).map_err(|_| ())?;
        let (user, pass) = creds.split_once(':').ok_or(())?;
        let expected = guard.get(user).ok_or(())?;
        if constant_time_eq(expected.as_bytes(), pass.as_bytes()) {
            Ok(Some(user.to_string()))
        } else {
            Err(())
        }
    }
}

/// 100% pure-Rust async Tokio MASQUE server (`connect-udp` & `connect-ip` over HTTP/3 QUIC).
#[derive(Clone)]
pub struct MasqueServer {
    state: Arc<ServerState>,
}

impl MasqueServer {
    pub fn new(config: ServerConfig) -> Result<Self> {
        config.tls.validate()?;

        let mut user_map = HashMap::with_capacity(config.users.len());
        for u in config.users {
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

        let mut transport = quinn::TransportConfig::default();
        if let Ok(idle) = quinn::IdleTimeout::try_from(config.max_idle_timeout) {
            transport.max_idle_timeout(Some(idle));
        }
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
            .map(|limit| Arc::new(Semaphore::new(limit.max(1))));

        Ok(Self {
            state: Arc::new(ServerState {
                listen: config.listen,
                users: RwLock::new(user_map),
                udp_path_prefix: config.udp_path_prefix,
                ip_path_prefix: config.ip_path_prefix,
                ipv4_pool: config.ipv4_pool,
                ipv6_pool: config.ipv6_pool,
                ip_handler: config.ip_handler,
                server_config,
                dialer,
                handshake_timeout: config.handshake_timeout,
                udp_idle_timeout: config.udp_idle_timeout,
                limiter,
            }),
        })
    }

    pub fn bind_endpoint(&self) -> Result<(quinn::Endpoint, SocketAddr)> {
        let addr: SocketAddr = format!("{}:{}", self.state.listen.host, self.state.listen.port)
            .parse()
            .map_err(|_| Error::InvalidConfig(format!("invalid listen address: {}", self.state.listen)))?;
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

async fn handle_connection(state: Arc<ServerState>, conn: quinn::Connection) -> Result<()> {
    let peer = conn.remote_address();

    // Open server HTTP/3 Control Stream and send SETTINGS (ENABLE_CONNECT_PROTOCOL + H3_DATAGRAM)
    let mut ctrl_stream = conn
        .open_uni()
        .await
        .map_err(|e| Error::Http3(e.to_string()))?;
    ctrl_stream
        .write_all(&encode_server_settings_stream())
        .await
        .map_err(|e| Error::Http3(e.to_string()))?;

    let routes: DatagramRoutes = Arc::new(Mutex::new(HashMap::new()));

    // Accept client uni-streams (Control, QPACK encoder/decoder, GREASE)
    let uni_conn = conn.clone();
    let uni_task = tokio::spawn(async move {
        while let Ok(mut recv) = uni_conn.accept_uni().await {
            tokio::spawn(async move {
                let Ok(stype) = read_varint(&mut recv).await else {
                    return;
                };
                match stype {
                    UNI_CONTROL => {
                        // Read frames and keep stream open for connection lifetime
                        let mut sink = [0u8; 512];
                        while let Ok(Some(n)) = recv.read(&mut sink).await {
                            if n == 0 {
                                break;
                            }
                        }
                    }
                    UNI_QPACK_ENCODER | UNI_QPACK_DECODER => {
                        let mut sink = [0u8; 256];
                        while let Ok(Some(n)) = recv.read(&mut sink).await {
                            if n == 0 {
                                break;
                            }
                        }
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
        tokio::spawn(async move {
            let _ = handle_request_stream(state, conn, peer, routes, send, recv).await;
        });
    }

    let _ = ctrl_stream.finish();
    uni_task.abort();
    dg_task.abort();
    Ok(())
}

async fn handle_request_stream(
    state: Arc<ServerState>,
    conn: quinn::Connection,
    peer: SocketAddr,
    routes: DatagramRoutes,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) -> Result<()> {
    let stream_id = recv.id().index();
    let quarter_stream_id = stream_id; // quinn StreamId::index() is already stream_id / 4!

    // Read first non-GREASE frame expecting HEADERS (0x01)
    let header_block = with_optional_timeout(state.handshake_timeout, async {
        loop {
            let ftype = read_varint(&mut recv).await?;
            let flen_u64 = read_varint(&mut recv).await?;
            let flen = usize::try_from(flen_u64)
                .map_err(|_| Error::Http3("frame length overflow".into()))?;
            if is_grease(ftype) {
                if flen > MAX_HEADERS_FRAME_LEN {
                    return Err(Error::Http3("oversized GREASE frame".into()));
                }
                let mut skip = vec![0u8; flen];
                recv.read_exact(&mut skip).await?;
                continue;
            }
            if ftype == FRAME_SETTINGS {
                return Err(Error::Http3("SETTINGS frame unexpected on request stream".into()));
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

    let headers = decode_qpack_header_block(&header_block)?;

    let user = match state.authenticate(&headers) {
        Ok(u) => u,
        Err(()) => {
            let resp = encode_response_headers(
                407,
                &[("proxy-authenticate", r#"Basic realm="masque", charset="UTF-8""#)],
            );
            let _ = send.write_all(&resp).await;
            let _ = send.finish();
            return Ok(());
        }
    };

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
            handle_connect_udp(state, conn, peer, user, quarter_stream_id, path, routes, send, recv)
                .await
        }
        "connect-ip" => {
            handle_connect_ip(state, conn, peer, user, quarter_stream_id, path, routes, send, recv)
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

#[allow(clippy::too_many_arguments)]
async fn handle_connect_udp(
    state: Arc<ServerState>,
    conn: quinn::Connection,
    peer: SocketAddr,
    user: Option<String>,
    quarter_stream_id: u64,
    path: &str,
    routes: DatagramRoutes,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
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
    let addrs = match state.dialer.resolve_udp(&ctx, &endpoint).await {
        Ok(a) if !a.is_empty() => a,
        Ok(_) => {
            let resp = encode_response_headers(502, &[]);
            let _ = send.write_all(&resp).await;
            let _ = send.finish();
            return Ok(());
        }
        Err(rose_core::Error::PolicyDenied(_)) => {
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
    let target_addr = addrs[0];

    let bind_addr = if target_addr.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let udp_sock = Arc::new(UdpSocket::bind(bind_addr).await?);

    // Send 200 OK with Capsule-Protocol: ?1
    let resp = encode_response_headers(200, &[("capsule-protocol", "?1")]);
    send.write_all(&resp)
        .await
        .map_err(|e| Error::Http3(e.to_string()))?;

    let (dg_tx, mut dg_rx) = mpsc::channel::<Vec<u8>>(128);
    {
        let mut map = routes.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(quarter_stream_id, dg_tx);
    }

    let (cap_out_tx, mut cap_out_rx) = mpsc::channel::<Vec<u8>>(64);

    // Upstream -> Client task
    let up_sock = Arc::clone(&udp_sock);
    let up_conn = conn.clone();
    let idle = state.udp_idle_timeout;
    let cap_out_clone = cap_out_tx.clone();
    let up_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        loop {
            match tokio::time::timeout(idle, up_sock.recv_from(&mut buf)).await {
                Ok(Ok((n, src))) if src == target_addr => {
                    let mut dg = Vec::with_capacity(16 + n);
                    encode_varint(quarter_stream_id, &mut dg);
                    encode_varint(0, &mut dg);
                    dg.extend_from_slice(&buf[..n]);
                    let max_dg = up_conn.max_datagram_size().unwrap_or(0);
                    if dg.len() <= max_dg && up_conn.send_datagram(Bytes::from(dg)).is_ok() {
                        continue;
                    }
                    let cap = Capsule::Datagram {
                        context_id: 0,
                        payload: buf[..n].to_vec(),
                    }
                    .encode();
                    if cap_out_clone
                        .send(encode_h3_frame(FRAME_DATA, &cap))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Ok(Ok(_)) => continue,
                Ok(Err(e)) if is_transient_udp_error(&e) => continue,
                _ => break,
            }
        }
    });

    // Capsule writer task
    let write_task = tokio::spawn(async move {
        while let Some(frame) = cap_out_rx.recv().await {
            if send.write_all(&frame).await.is_err() {
                break;
            }
        }
        let _ = send.finish();
    });

    // Client -> Upstream loop (both QUIC Datagrams and HTTP Capsules on request stream)
    let mut cap_buf = Vec::new();
    loop {
        tokio::select! {
            maybe_dg = dg_rx.recv() => {
                let Some(payload) = maybe_dg else { break };
                let _ = udp_sock.send_to(&payload, target_addr).await;
            }
            frame_res = read_next_data_frame(&mut recv) => {
                match frame_res {
                    Ok(Some(data)) => {
                        if cap_buf.len() + data.len() > MAX_CAPSULE_BUF {
                            break;
                        }
                        cap_buf.extend_from_slice(&data);
                        while let Ok((cap, consumed)) = Capsule::decode(&cap_buf) {
                            cap_buf.drain(..consumed);
                            if let Capsule::Datagram { context_id: 0, payload } = cap {
                                let _ = udp_sock.send_to(&payload, target_addr).await;
                            }
                        }
                    }
                    _ => break,
                }
            }
        }
    }

    {
        let mut map = routes.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&quarter_stream_id);
    }
    up_task.abort();
    drop(cap_out_tx);
    write_task.abort();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_connect_ip(
    state: Arc<ServerState>,
    conn: quinn::Connection,
    peer: SocketAddr,
    user: Option<String>,
    quarter_stream_id: u64,
    path: &str,
    routes: DatagramRoutes,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) -> Result<()> {
    let prefix = state.ip_path_prefix.trim_end_matches('/');
    let req_trimmed = path.split('?').next().unwrap_or(path).trim_end_matches('/');
    if !prefix.is_empty() && req_trimmed != prefix && !path.starts_with(&state.ip_path_prefix) {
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

    let mut assigned_ips = Vec::new();
    let mut assigned_caps = Vec::new();
    let mut routes_caps = Vec::new();

    if let Some(pool) = &state.ipv4_pool {
        if let Ok(ip) = pool.allocate() {
            assigned_ips.push(ip);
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
    }
    if let Some(pool) = &state.ipv6_pool {
        if let Ok(ip) = pool.allocate() {
            assigned_ips.push(ip);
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
    }
    if assigned_ips.is_empty() {
        let resp = encode_response_headers(503, &[]);
        let _ = send.write_all(&resp).await;
        let _ = send.finish();
        return Ok(());
    }

    // Respond 200 OK + Capsule-Protocol: ?1 + ADDRESS_ASSIGN + ROUTE_ADVERTISEMENT
    let mut init_bytes = encode_response_headers(200, &[("capsule-protocol", "?1")]);
    let assign_cap = Capsule::AddressAssign(assigned_caps.clone()).encode();
    let route_cap = Capsule::RouteAdvertisement(routes_caps).encode();
    init_bytes.extend_from_slice(&encode_h3_frame(FRAME_DATA, &assign_cap));
    init_bytes.extend_from_slice(&encode_h3_frame(FRAME_DATA, &route_cap));
    send.write_all(&init_bytes)
        .await
        .map_err(|e| Error::Http3(e.to_string()))?;

    let (dg_tx, mut dg_rx) = mpsc::channel::<Vec<u8>>(256);
    {
        let mut map = routes.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(quarter_stream_id, dg_tx);
    }

    let (cap_out_tx, mut cap_out_rx) = mpsc::channel::<Vec<u8>>(64);
    let (pkt_in_tx, pkt_in_rx) = mpsc::channel::<Vec<u8>>(256);

    let session = IpTunnelSession {
        conn: conn.clone(),
        quarter_stream_id,
        capsule_tx: cap_out_tx.clone(),
        assigned_ips: assigned_ips.clone(),
        peer,
        user,
    };

    let handler = Arc::clone(ip_handler);
    let handler_task = tokio::spawn(async move {
        handler.on_tunnel(session, pkt_in_rx).await;
    });

    let write_task = tokio::spawn(async move {
        while let Some(frame) = cap_out_rx.recv().await {
            if send.write_all(&frame).await.is_err() {
                break;
            }
        }
        let _ = send.finish();
    });

    let mut cap_buf = Vec::new();
    loop {
        tokio::select! {
            maybe_dg = dg_rx.recv() => {
                let Some(pkt) = maybe_dg else { break };
                if pkt_in_tx.send(pkt).await.is_err() {
                    break;
                }
            }
            frame_res = read_next_data_frame(&mut recv) => {
                match frame_res {
                    Ok(Some(data)) => {
                        if cap_buf.len() + data.len() > MAX_CAPSULE_BUF {
                            break;
                        }
                        cap_buf.extend_from_slice(&data);
                        while let Ok((cap, consumed)) = Capsule::decode(&cap_buf) {
                            cap_buf.drain(..consumed);
                            match cap {
                                Capsule::Datagram { context_id: 0, payload } => {
                                    if pkt_in_tx.send(payload).await.is_err() {
                                        break;
                                    }
                                }
                                Capsule::AddressRequest(reqs) => {
                                    // Acknowledge with our assigned addresses mapped to client request IDs
                                    let mut replies = Vec::new();
                                    for req in reqs {
                                        if let Some(&ip) = assigned_ips.iter().find(|ip| ip.is_ipv4() == req.ip.is_ipv4()) {
                                            replies.push(AssignedAddress {
                                                request_id: req.request_id,
                                                ip,
                                                prefix_len: if ip.is_ipv4() { 32 } else { 128 },
                                            });
                                        }
                                    }
                                    if !replies.is_empty() {
                                        let ack = Capsule::AddressAssign(replies).encode();
                                        let _ = cap_out_tx.send(encode_h3_frame(FRAME_DATA, &ack)).await;
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => break,
                }
            }
        }
    }

    {
        let mut map = routes.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&quarter_stream_id);
    }
    drop(pkt_in_tx);
    drop(cap_out_tx);
    handler_task.abort();
    write_task.abort();

    for ip in assigned_ips {
        if let Some(pool) = &state.ipv4_pool {
            pool.release(ip);
        }
        if let Some(pool) = &state.ipv6_pool {
            pool.release(ip);
        }
    }
    Ok(())
}

async fn read_next_data_frame(recv: &mut quinn::RecvStream) -> Result<Option<Vec<u8>>> {
    loop {
        let ftype = match read_varint(recv).await {
            Ok(v) => v,
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        };
        let flen_u64 = read_varint(recv).await?;
        let flen = usize::try_from(flen_u64)
            .map_err(|_| Error::Http3("DATA frame length overflow".into()))?;
        if flen > MAX_CAPSULE_BUF {
            return Err(Error::Http3("DATA frame exceeds capsule buffer limit".into()));
        }
        let mut buf = vec![0u8; flen];
        recv.read_exact(&mut buf).await?;
        if ftype == FRAME_DATA {
            return Ok(Some(buf));
        }
        if is_grease(ftype) {
            continue;
        }
        return Err(Error::Http3(format!("unexpected frame 0x{ftype:x} on tunnel stream")));
    }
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
