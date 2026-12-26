use crate::h3::{
    decode_qpack_headers, encode_h3_response, encode_server_control_stream,
    generate_hysteria_padding, H3_FRAME_HEADERS, H3_STREAM_CONTROL, H3_STREAM_QPACK_DECODER,
    H3_STREAM_QPACK_ENCODER,
};
use crate::protocol::{
    constant_time_eq, decode_udp_message, read_tcp_request, read_varint, write_tcp_response,
    HYSTERIA_TCP_REQUEST_TYPE, TCP_STATUS_ERROR, TCP_STATUS_OK,
};
use crate::salamander::{SalamanderObfs, SalamanderUdpSocket};
use crate::udp::{UdpDropCounters, UdpDropStats, UdpState};
use crate::{Error, Result};
use bytes::Bytes;
use rose_core::quic::quinn::{self, Connection, Endpoint as QuicEndpoint, TransportConfig};
use rose_core::quic::{
    apply_congestion_control, build_endpoint_config, build_server_config, BrutalControllerFactory,
    BrutalHandle, CongestionControl, RelaySend,
};
use rose_core::tls::TlsConfig;
use rose_core::{
    configure_std_udp_socket, configure_udp_socket, with_optional_timeout, DefaultDialer, Dialer,
    Endpoint, SessionContext, DEFAULT_UDP_SOCKET_BUFFER_SIZE,
};
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;

const DEFAULT_AUTH_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_H3_HEADERS_LEN: usize = 16 * 1024;
const H3_ERR_NO_ERROR: u32 = 0x0100;
const H3_ERR_FRAME_UNEXPECTED: u32 = 0x0105;

/// A configured Hysteria 2 user credential.
#[derive(Clone)]
pub struct Hysteria2User {
    name: Option<String>,
    password: String,
}

impl Hysteria2User {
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

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }
}

impl fmt::Debug for Hysteria2User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hysteria2User")
            .field("name", &self.name)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// HTTP/3 masquerade response served to non-auth requests and active probers.
#[derive(Clone, Debug)]
pub struct MasqueradeConfig {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

impl Default for MasqueradeConfig {
    fn default() -> Self {
        Self {
            status: 404,
            headers: vec![("content-type".into(), "text/plain; charset=utf-8".into())],
            body: Bytes::from_static(b"404 page not found\n"),
        }
    }
}

/// Configuration for [`Hysteria2Server`].
#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub listen: Endpoint,
    pub users: Vec<Hysteria2User>,
    pub tls: TlsConfig,
    pub salamander_password: Option<String>,
    pub masquerade: MasqueradeConfig,
    /// Server max transmit bandwidth in bytes/sec (`0` = no limit of its own: Brutal then
    /// runs at the rate the client asks for, see [`Self::ignore_client_bandwidth`]).
    pub send_bps: u64,
    /// Advertised `Hysteria-CC-RX` receive bandwidth in bytes/sec (`0` = unlimited).
    pub recv_bps: u64,
    /// When `true`, ignores client `Hysteria-CC-RX` and uses BBR (`auto`) congestion control.
    pub ignore_client_bandwidth: bool,
    pub udp_enabled: bool,
    /// Connection-level authentication watchdog timeout (default: 10s).
    pub auth_timeout: Duration,
    pub dial_timeout: Option<Duration>,
    pub udp_idle_timeout: Duration,
    pub max_idle_timeout: Duration,
}

impl ServerConfig {
    pub fn new(listen: Endpoint, users: Vec<Hysteria2User>, tls: TlsConfig) -> Self {
        Self {
            listen,
            users,
            tls,
            salamander_password: None,
            masquerade: MasqueradeConfig::default(),
            send_bps: 0,
            recv_bps: 0,
            ignore_client_bandwidth: false,
            udp_enabled: true,
            auth_timeout: DEFAULT_AUTH_TIMEOUT,
            dial_timeout: Some(DEFAULT_DIAL_TIMEOUT),
            udp_idle_timeout: DEFAULT_UDP_IDLE_TIMEOUT,
            max_idle_timeout: DEFAULT_MAX_IDLE_TIMEOUT,
        }
    }

    pub fn with_salamander(mut self, password: impl Into<String>) -> Self {
        let p = password.into();
        self.salamander_password = if p.is_empty() { None } else { Some(p) };
        self
    }

    pub fn with_masquerade(mut self, masquerade: MasqueradeConfig) -> Self {
        self.masquerade = masquerade;
        self
    }

    pub fn with_send_bps(mut self, send_bps: u64) -> Self {
        self.send_bps = send_bps;
        self
    }

    pub fn with_recv_bps(mut self, recv_bps: u64) -> Self {
        self.recv_bps = recv_bps;
        self
    }

    pub fn with_ignore_client_bandwidth(mut self, ignore: bool) -> Self {
        self.ignore_client_bandwidth = ignore;
        self
    }

    pub fn with_auth_timeout(mut self, timeout: Duration) -> Self {
        self.auth_timeout = timeout;
        self
    }

    pub fn with_udp_enabled(mut self, enabled: bool) -> Self {
        self.udp_enabled = enabled;
        self
    }

    pub fn with_dial_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.dial_timeout = timeout;
        self
    }

    pub fn with_udp_idle_timeout(mut self, timeout: Duration) -> Self {
        self.udp_idle_timeout = timeout;
        self
    }
}

fn validate_users(users: &[Hysteria2User]) -> Result<()> {
    if users.is_empty() {
        return Err(Error::MissingUsers);
    }
    for (idx, u) in users.iter().enumerate() {
        if u.password.is_empty() {
            return Err(Error::EmptyPassword);
        }
        if users[..idx].iter().any(|other| other.password == u.password) {
            return Err(Error::DuplicateUser);
        }
    }
    Ok(())
}

/// Async Tokio pure-Rust Hysteria 2 QUIC proxy server.
pub struct Hysteria2Server<D: Dialer = DefaultDialer> {
    listen: Endpoint,
    users: Arc<RwLock<Vec<Hysteria2User>>>,
    tls: TlsConfig,
    salamander_password: Option<String>,
    masquerade: MasqueradeConfig,
    send_bps: u64,
    recv_bps: u64,
    ignore_client_bandwidth: bool,
    udp_enabled: bool,
    auth_timeout: Duration,
    dial_timeout: Option<Duration>,
    udp_idle_timeout: Duration,
    max_idle_timeout: Duration,
    dialer: Arc<D>,
    udp_drops: Arc<UdpDropCounters>,
}

impl<D: Dialer> Clone for Hysteria2Server<D> {
    fn clone(&self) -> Self {
        Self {
            listen: self.listen.clone(),
            users: Arc::clone(&self.users),
            tls: self.tls.clone(),
            salamander_password: self.salamander_password.clone(),
            masquerade: self.masquerade.clone(),
            send_bps: self.send_bps,
            recv_bps: self.recv_bps,
            ignore_client_bandwidth: self.ignore_client_bandwidth,
            udp_enabled: self.udp_enabled,
            auth_timeout: self.auth_timeout,
            dial_timeout: self.dial_timeout,
            udp_idle_timeout: self.udp_idle_timeout,
            max_idle_timeout: self.max_idle_timeout,
            dialer: Arc::clone(&self.dialer),
            udp_drops: Arc::clone(&self.udp_drops),
        }
    }
}

impl Hysteria2Server<DefaultDialer> {
    pub fn new(config: ServerConfig) -> Result<Self> {
        let dial_timeout = config.dial_timeout;
        Self::with_dialer(config, DefaultDialer::new(dial_timeout))
    }
}

impl<D: Dialer + 'static> Hysteria2Server<D> {
    pub fn with_dialer(config: ServerConfig, dialer: D) -> Result<Self> {
        validate_users(&config.users)?;
        config.tls.validate()?;
        Ok(Self {
            listen: config.listen,
            users: Arc::new(RwLock::new(config.users)),
            tls: config.tls,
            salamander_password: config.salamander_password,
            masquerade: config.masquerade,
            send_bps: config.send_bps,
            recv_bps: config.recv_bps,
            ignore_client_bandwidth: config.ignore_client_bandwidth,
            udp_enabled: config.udp_enabled,
            auth_timeout: config.auth_timeout,
            dial_timeout: config.dial_timeout,
            udp_idle_timeout: config.udp_idle_timeout,
            max_idle_timeout: config.max_idle_timeout,
            dialer: Arc::new(dialer),
            udp_drops: Arc::new(UdpDropCounters::default()),
        })
    }

    /// Returns a snapshot of server-wide UDP drop counters across connections.
    pub fn udp_drop_stats(&self) -> UdpDropStats {
        self.udp_drops.snapshot()
    }

    fn build_connection_transport(&self, brutal: Option<BrutalHandle>) -> TransportConfig {
        let mut transport = TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        transport.datagram_send_buffer_size(2 * 1024 * 1024);
        // Every TCP relay is a stream; quinn's default of 100 caps a client at 100
        // connections at once. The official server allows 1024.
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(1024));
        if let Some(handle) = brutal {
            transport.congestion_controller_factory(Arc::new(BrutalControllerFactory::new(
                handle,
                CongestionControl::Bbr,
            )));
        } else {
            apply_congestion_control(&mut transport, CongestionControl::Bbr);
        }
        // quinn treats a zero idle timeout as "never time out"; use the default instead.
        let max_idle = if self.max_idle_timeout.is_zero() {
            DEFAULT_MAX_IDLE_TIMEOUT
        } else {
            self.max_idle_timeout
        };
        if let Ok(idle) = max_idle.try_into() {
            transport.max_idle_timeout(Some(idle));
        }
        transport
    }

    pub fn update_users(&self, users: Vec<Hysteria2User>) -> Result<()> {
        validate_users(&users)?;
        let mut guard = self.users.write().expect("users lock poisoned");
        *guard = users;
        Ok(())
    }

    /// Binds a QUIC endpoint on `config.listen` (wrapping with Salamander if configured).
    pub async fn bind_endpoint(&self) -> Result<(QuicEndpoint, SocketAddr)> {
        let transport = self.build_connection_transport(None);
        let server_cfg = build_server_config(&self.tls, Some(&["h3"]), transport)?;

        if let Some(psk) = &self.salamander_password {
            let tokio_sock = tokio::net::UdpSocket::bind(self.listen.to_string()).await?;
            configure_udp_socket(&tokio_sock, DEFAULT_UDP_SOCKET_BUFFER_SIZE);
            let local_addr = tokio_sock.local_addr()?;
            let wrapped = Arc::new(SalamanderUdpSocket::new(
                tokio_sock,
                SalamanderObfs::new(psk.as_bytes()),
            ));
            let endpoint = QuicEndpoint::new_with_abstract_socket(
                build_endpoint_config(),
                Some(server_cfg),
                wrapped,
                Arc::new(quinn::TokioRuntime),
            )?;
            Ok((endpoint, local_addr))
        } else {
            let std_sock = std::net::UdpSocket::bind(self.listen.to_string())?;
            configure_std_udp_socket(&std_sock, DEFAULT_UDP_SOCKET_BUFFER_SIZE);
            std_sock.set_nonblocking(true)?;
            let local_addr = std_sock.local_addr()?;
            let endpoint = QuicEndpoint::new(
                build_endpoint_config(),
                Some(server_cfg),
                std_sock,
                Arc::new(quinn::TokioRuntime),
            )?;
            Ok((endpoint, local_addr))
        }
    }

    /// Binds and serves Hysteria 2 connections forever.
    pub async fn serve(&self) -> Result<()> {
        let (endpoint, _) = self.bind_endpoint().await?;
        self.serve_endpoint(endpoint).await
    }

    /// Serves incoming QUIC connections on an existing [`QuicEndpoint`].
    pub async fn serve_endpoint(&self, endpoint: QuicEndpoint) -> Result<()> {
        let base_cfg =
            build_server_config(&self.tls, Some(&["h3"]), self.build_connection_transport(None))?;
        while let Some(incoming) = endpoint.accept().await {
            let server = self.clone();
            let mut conn_cfg = base_cfg.clone();
            let brutal = BrutalHandle::new(0);
            conn_cfg.transport_config(Arc::new(
                server.build_connection_transport(Some(brutal.clone())),
            ));
            tokio::spawn(async move {
                let Ok(connecting) = incoming.accept_with(Arc::new(conn_cfg)) else {
                    return;
                };
                if let Ok(conn) = connecting.await {
                    let _ = server.serve_connection_with_cc(conn, Some(brutal)).await;
                }
            });
        }
        Ok(())
    }

    /// Handles a single established QUIC connection speaking HTTP/3 + Hysteria 2.
    pub async fn serve_connection(&self, conn: Connection) -> Result<()> {
        self.serve_connection_with_cc(conn, None).await
    }

    async fn serve_connection_with_cc(
        &self,
        conn: Connection,
        brutal: Option<BrutalHandle>,
    ) -> Result<()> {
        let peer_addr = conn.remote_address();
        let (auth_tx, auth_rx) = watch::channel::<Option<Option<String>>>(None);
        let auth_claimed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let udp_state = Arc::new(UdpState::new(Arc::clone(&self.udp_drops)));

        // Connection-level authentication watchdog (closes idle unauthenticated QUIC
        // connections with H3_NO_ERROR so active probers see normal HTTP/3 closure).
        let conn_watchdog = conn.clone();
        let mut watchdog_rx = auth_rx.clone();
        let auth_timeout = self.auth_timeout;
        tokio::spawn(async move {
            tokio::select! {
                _ = tokio::time::sleep(auth_timeout) => {
                    if watchdog_rx.borrow().is_none() {
                        conn_watchdog.close(H3_ERR_NO_ERROR.into(), b"");
                    }
                }
                _ = watchdog_rx.changed() => {}
                _ = conn_watchdog.closed() => {}
            }
        });

        // Open server HTTP/3 control stream (SETTINGS: QPACK capacity 0, H3_DATAGRAM = 1)
        let control_stream = conn.open_uni().await;
        let _keep_control_open = if let Ok(mut ctrl) = control_stream {
            let _ = ctrl.write_all(&encode_server_control_stream()).await;
            Some(ctrl)
        } else {
            None
        };

        // Periodic UDP idle reaper
        let udp_reaper = Arc::clone(&udp_state);
        let conn_reaper = conn.clone();
        let udp_idle = self.udp_idle_timeout;
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            loop {
                tokio::select! {
                    _ = interval.tick() => udp_reaper.reap_idle(udp_idle),
                    _ = conn_reaper.closed() => break,
                }
            }
            udp_reaper.shutdown_all();
        });

        // Drain incoming client HTTP/3 unidirectional control / QPACK streams
        let conn_uni = conn.clone();
        let uni_task = tokio::spawn(async move {
            while let Ok(mut recv) = conn_uni.accept_uni().await {
                tokio::spawn(async move {
                    if let Ok(stream_type) = read_varint(&mut recv).await
                        && matches!(
                            stream_type,
                            H3_STREAM_CONTROL | H3_STREAM_QPACK_ENCODER | H3_STREAM_QPACK_DECODER
                        ) {
                            let mut discard = [0u8; 512];
                            while let Ok(Some(_)) = recv.read(&mut discard).await {}
                        }
                });
            }
        });

        // Handle bidirectional streams: HTTP/3 requests (0x01) & Hysteria 2 TCP proxy (0x401)
        let server_bi = self.clone();
        let conn_bi = conn.clone();
        let auth_tx_bi = auth_tx.clone();
        let auth_rx_bi = auth_rx.clone();
        let auth_claimed_bi = Arc::clone(&auth_claimed);
        let brutal_bi = brutal.clone();
        let bi_task = tokio::spawn(async move {
            while let Ok((mut send, mut recv)) = conn_bi.accept_bi().await {
                let srv = server_bi.clone();
                let a_tx = auth_tx_bi.clone();
                let a_rx = auth_rx_bi.clone();
                let a_claimed = Arc::clone(&auth_claimed_bi);
                let brutal_stream = brutal_bi.clone();
                tokio::spawn(async move {
                    let first_varint =
                        match read_first_non_grease_frame(&mut recv, srv.auth_timeout).await {
                            Ok(v) => v,
                            Err(_) => {
                                let _ = send.reset(H3_ERR_FRAME_UNEXPECTED.into());
                                return;
                            }
                        };

                    if first_varint == H3_FRAME_HEADERS {
                        // HTTP/3 request stream (/auth or masquerade)
                        srv.handle_h3_request(send, recv, a_tx, a_claimed, brutal_stream)
                            .await;
                    } else if first_varint == HYSTERIA_TCP_REQUEST_TYPE {
                        // Hysteria 2 TCP proxy stream — MUST be authenticated first!
                        // Use identical H3 error code as unknown frames when unauthenticated
                        // so active probers cannot distinguish Hysteria 2 from a standard H3 server.
                        let Some(user_name) = a_rx.borrow().clone() else {
                            let _ = send.reset(H3_ERR_FRAME_UNEXPECTED.into());
                            return;
                        };
                        srv.handle_tcp_stream(peer_addr, user_name, send, recv).await;
                    } else {
                        let _ = send.reset(H3_ERR_FRAME_UNEXPECTED.into());
                    }
                });
            }
        });

        // Handle QUIC Datagrams (UDP relay — only when authenticated & udp_enabled)
        let server_dg = self.clone();
        let conn_dg = conn.clone();
        let udp_dg = Arc::clone(&udp_state);
        let auth_rx_dg = auth_rx.clone();
        let dg_task = tokio::spawn(async move {
            while let Ok(dgram) = conn_dg.read_datagram().await {
                if !server_dg.udp_enabled {
                    continue;
                }
                let Some(user_name) = auth_rx_dg.borrow().clone() else {
                    continue;
                };
                if let Ok(msg) = decode_udp_message(&dgram) {
                    udp_dg
                        .handle_message(&conn_dg, &server_dg.dialer, peer_addr, user_name, msg)
                        .await;
                }
            }
        });

        let _ = tokio::join!(uni_task, bi_task, dg_task);
        udp_state.shutdown_all();
        Ok(())
    }

    async fn handle_h3_request(
        &self,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
        auth_tx: watch::Sender<Option<Option<String>>>,
        auth_claimed: Arc<std::sync::atomic::AtomicBool>,
        brutal: Option<BrutalHandle>,
    ) {
        let Ok(raw_len) =
            with_optional_timeout(Some(self.auth_timeout), read_varint(&mut recv)).await
        else {
            return;
        };
        let Ok(headers_len) = usize::try_from(raw_len) else {
            return;
        };
        if headers_len == 0 || headers_len > MAX_H3_HEADERS_LEN {
            return;
        }
        let mut header_block = vec![0u8; headers_len];
        if with_optional_timeout(Some(self.auth_timeout), async {
            recv.read_exact(&mut header_block)
                .await
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, e.to_string()))
        })
        .await
        .is_err()
        {
            return;
        }
        let Ok(headers) = decode_qpack_headers(&header_block) else {
            return;
        };

        let method = headers
            .iter()
            .find(|(k, _)| k == ":method")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        let path = headers
            .iter()
            .find(|(k, _)| k == ":path")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        let authority = headers
            .iter()
            .find(|(k, _)| k == ":authority" || k == "host")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        let auth_header = headers
            .iter()
            .find(|(k, _)| k == "hysteria-auth")
            .map(|(_, v)| v.as_str());
        let client_cc_rx = headers
            .iter()
            .find(|(k, _)| k == "hysteria-cc-rx")
            .and_then(|(_, v)| v.trim().parse::<u64>().ok())
            .unwrap_or(0);

        let already_authed = auth_claimed.load(std::sync::atomic::Ordering::Acquire);
        if !already_authed
            && method == "POST"
            && path == "/auth"
            && authority.eq_ignore_ascii_case("hysteria")
            && let Some(presented) = auth_header
                && let Some(user_name) = self.authenticate(presented)
                    && auth_claimed
                        .compare_exchange(
                            false,
                            true,
                            std::sync::atomic::Ordering::AcqRel,
                            std::sync::atomic::Ordering::Acquire,
                        )
                        .is_ok()
                {
                    let _ = auth_tx.send(Some(user_name));
                    let udp_val = if self.udp_enabled { "true" } else { "false" };
                    if !self.ignore_client_bandwidth
                        && let Some(bps) = brutal_send_bps(self.send_bps, client_cc_rx)
                        && let Some(handle) = &brutal
                    {
                        handle.set_bps(bps);
                    }
                    // Official server (`AuthResponseToHeader`): "auto" only when it ignores
                    // the client's bandwidth, otherwise its MaxRx (`0` = unlimited), which the
                    // client uses to size its own Brutal sender.
                    let rx_val = if self.ignore_client_bandwidth {
                        "auto".to_string()
                    } else {
                        self.recv_bps.to_string()
                    };
                    let padding = generate_hysteria_padding();
                    let resp = encode_h3_response(
                        233,
                        &[
                            ("hysteria-udp", udp_val),
                            ("hysteria-cc-rx", &rx_val),
                            ("hysteria-padding", &padding),
                        ],
                        &[],
                    );
                    let _ = send.write_all(&resp).await;
                    let _ = send.finish();
                    return;
                }

        // Serve masquerade response for any non-auth or failed-auth HTTP/3 request
        let hdr_refs: Vec<(&str, &str)> = self
            .masquerade
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let resp = encode_h3_response(self.masquerade.status, &hdr_refs, &self.masquerade.body);
        let _ = send.write_all(&resp).await;
        let _ = send.finish();
    }

    async fn handle_tcp_stream(
        &self,
        peer_addr: SocketAddr,
        user_name: Option<String>,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
    ) {
        let Ok(dest) = with_optional_timeout(self.dial_timeout, read_tcp_request(&mut recv)).await
        else {
            let _ = write_tcp_response(&mut send, TCP_STATUS_ERROR, "invalid request").await;
            let _ = send.finish();
            return;
        };

        let ctx = SessionContext {
            peer: Some(peer_addr),
            user: user_name,
        };
        let endpoint = Endpoint::new(dest.address.to_string(), dest.port);
        let remote = match with_optional_timeout(
            self.dial_timeout,
            self.dialer.connect_tcp_metered(&ctx, &endpoint),
        )
        .await
        {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                stream
            }
            Err(err) => {
                let _ = write_tcp_response(&mut send, TCP_STATUS_ERROR, &err.to_string()).await;
                let _ = send.finish();
                return;
            }
        };

        if write_tcp_response(&mut send, TCP_STATUS_OK, "").await.is_err() {
            return;
        }

        let (mut r_read, mut r_write) = remote.into_split();
        let upload = async {
            let _ = tokio::io::copy(&mut recv, &mut r_write).await;
            let _ = r_write.shutdown().await;
        };
        let download = async {
            let mut send = RelaySend::new(send);
            let _ = tokio::io::copy(&mut r_read, &mut send).await;
            let _ = send.shutdown().await;
        };
        let _ = tokio::join!(upload, download);
    }

    fn authenticate(&self, presented: &str) -> Option<Option<String>> {
        let guard = self.users.read().expect("users lock poisoned");
        let mut matched: Option<Option<String>> = None;
        for user in guard.iter() {
            if constant_time_eq(user.password.as_bytes(), presented.as_bytes()) {
                matched = Some(user.name.clone());
            }
        }
        matched
    }
}

/// Brutal sending rate for a client that announced `client_rx` in `Hysteria-CC-RX`, or
/// `None` to stay on BBR. Like the official server, sing-box and Xray-core, the client's
/// rate is used as is when the server has no limit (`server_tx == 0`).
fn brutal_send_bps(server_tx: u64, client_rx: u64) -> Option<u64> {
    const MIN_BRUTAL_BPS: u64 = 65_536;
    if client_rx == 0 {
        return None;
    }
    let limit = if server_tx == 0 { u64::MAX } else { server_tx };
    Some(
        client_rx
            .min(limit)
            .clamp(MIN_BRUTAL_BPS, rose_core::quic::MAX_BRUTAL_BPS),
    )
}

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

/// Reads the first non-GREASE frame/request varint on a bidirectional stream,
/// skipping up to 8 RFC 9114 §7.2.8 GREASE frames (`0x1f * N + 0x21`).
async fn read_first_non_grease_frame(
    recv: &mut quinn::RecvStream,
    timeout: Duration,
) -> Result<u64> {
    with_optional_timeout(Some(timeout), async {
        for _ in 0..8 {
            let ft = read_varint(recv).await?;
            // Note: Hysteria 2 deliberately uses 0x401 (0x1f * 32 + 0x21), which sits inside
            // the RFC 9114 GREASE space, so check HYSTERIA_TCP_REQUEST_TYPE before skipping GREASE.
            if ft == HYSTERIA_TCP_REQUEST_TYPE {
                return Ok(ft);
            }
            if ft >= 0x21 && (ft - 0x21) % 0x1f == 0 {
                let len = usize::try_from(read_varint(recv).await?)
                    .map_err(|_| Error::InvalidHttp3Frame)?;
                if len > 4096 {
                    return Err(Error::InvalidHttp3Frame);
                }
                let mut rem = len;
                let mut skip = [0u8; 512];
                while rem > 0 {
                    let take = rem.min(skip.len());
                    recv.read_exact(&mut skip[..take]).await.map_err(|e| {
                        std::io::Error::new(std::io::ErrorKind::UnexpectedEof, e.to_string())
                    })?;
                    rem -= take;
                }
                continue;
            }
            return Ok(ft);
        }
        Err(Error::InvalidHttp3Frame)
    })
    .await
}
