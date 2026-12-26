use crate::protocol::{
    read_client_hello, read_client_request, write_server_hello, write_server_response,
    ServerHello, ServerResponse,
};
use crate::udp::{UdpDropCounters, UdpDropStats, UdpManager};
use crate::{Dialer, Endpoint, Error, Result, SessionContext, TlsConfig, XPlusObfs, XPlusUdpSocket};
use rose_core::quic::{
    self, quinn, BrutalControllerFactory, BrutalHandle, CongestionControl, RelaySend,
};
use rose_core::{
    configure_std_udp_socket, configure_udp_socket, with_optional_timeout, DefaultDialer,
    DEFAULT_UDP_SOCKET_BUFFER_SIZE,
};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// A configured Hysteria v1 user (auth string / payload).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HysteriaUser {
    pub name: String,
    pub auth: Vec<u8>,
}

impl HysteriaUser {
    pub fn new(name: impl Into<String>, auth: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            auth: auth.into(),
        }
    }
}

/// Configuration for [`HysteriaServer`].
#[derive(Clone)]
pub struct ServerConfig {
    pub listen: Endpoint,
    pub tls: TlsConfig,
    /// Multi-user authentication list (required unless `allow_anonymous` is `true`).
    pub users: Vec<HysteriaUser>,
    /// Explicitly allow unauthenticated clients when `users` is empty (default: `false`).
    pub allow_anonymous: bool,
    /// Optional XPlus UDP obfuscation password.
    pub obfs: Option<String>,
    /// Maximum send rate per client (bytes/sec, server -> client). `0`, the default, means no
    /// limit: the rate the client asks for is used.
    pub send_bps: u64,
    /// Maximum receive rate per client (bytes/sec, client -> server). `0`, the default, means
    /// no limit.
    pub recv_bps: u64,
    /// Optional custom async dialer / destination policy hook.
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
            obfs: None,
            send_bps: 0,
            recv_bps: 0,
            dialer: None,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            connect_timeout: None,
            udp_idle_timeout: DEFAULT_UDP_IDLE_TIMEOUT,
            max_idle_timeout: DEFAULT_MAX_IDLE_TIMEOUT,
            max_connections: None,
        }
    }

    pub fn with_users(mut self, users: Vec<HysteriaUser>) -> Self {
        self.users = users;
        self
    }

    pub fn with_obfs(mut self, obfs: impl Into<String>) -> Self {
        self.obfs = Some(obfs.into());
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
}

/// Like the official server, `0` on either side means "no limit": take the client's rate,
/// capped by ours only when ours is configured.
fn min_limited(a: u64, b: u64) -> u64 {
    match (a, b) {
        (0, x) | (x, 0) => x,
        (x, y) => x.min(y),
    }
}

struct ServerState {
    listen: Endpoint,
    users: RwLock<Vec<HysteriaUser>>,
    allow_anonymous: bool,
    obfs: Option<XPlusObfs>,
    send_bps: u64,
    recv_bps: u64,
    max_idle_timeout: quinn::IdleTimeout,
    server_config: quinn::ServerConfig,
    dialer: Arc<dyn Dialer>,
    handshake_timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
    udp_idle_timeout: Duration,
    limiter: Option<Arc<Semaphore>>,
    udp_drops: Arc<UdpDropCounters>,
}

impl ServerState {
    fn authenticate(&self, auth: &[u8]) -> Option<Option<String>> {
        let guard = self.users.read().unwrap_or_else(|e| e.into_inner());
        if guard.is_empty() {
            return self.allow_anonymous.then_some(None);
        }
        // Scan all configured users without early-return to avoid leaking matched index timing.
        let mut matched: Option<String> = None;
        for u in guard.iter() {
            if constant_time_eq(&u.auth, auth) && matched.is_none() {
                matched = Some(u.name.clone());
            }
        }
        matched.map(Some)
    }
}

/// 100% pure-Rust async Tokio Hysteria v1 inbound server.
#[derive(Clone)]
pub struct HysteriaServer {
    state: Arc<ServerState>,
}

impl HysteriaServer {
    pub fn new(config: ServerConfig) -> Result<Self> {
        config.tls.validate()?;
        if config.max_connections == Some(0) {
            return Err(Error::InvalidConfig(
                "max_connections must be greater than zero".into(),
            ));
        }
        if config.users.is_empty() && !config.allow_anonymous {
            return Err(Error::InvalidConfig(
                "at least one HysteriaUser is required unless allow_anonymous is true".into(),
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

        let transport = build_hysteria_transport(idle, None);

        let alpn_refs: Vec<&str> = if config.tls.alpn.is_empty() {
            vec!["hysteria"]
        } else {
            config.tls.alpn.iter().map(String::as_str).collect()
        };
        let server_config = quic::build_server_config(&config.tls, Some(&alpn_refs), transport)?;

        let obfs = config.obfs.filter(|s| !s.is_empty()).map(XPlusObfs::new);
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
                users: RwLock::new(config.users),
                allow_anonymous: config.allow_anonymous,
                obfs,
                send_bps: config.send_bps,
                recv_bps: config.recv_bps,
                max_idle_timeout: idle,
                server_config,
                dialer,
                handshake_timeout: config.handshake_timeout,
                connect_timeout: config.connect_timeout,
                udp_idle_timeout: config.udp_idle_timeout,
                limiter,
                udp_drops: Arc::new(UdpDropCounters::default()),
            }),
        })
    }

    /// Returns a snapshot of server-wide UDP drop counters across connections.
    pub fn udp_drop_stats(&self) -> UdpDropStats {
        self.state.udp_drops.snapshot()
    }

    pub fn update_users(&self, users: Vec<HysteriaUser>) -> Result<()> {
        if users.is_empty() && !self.state.allow_anonymous {
            return Err(Error::InvalidConfig(
                "at least one HysteriaUser is required unless allow_anonymous is true".into(),
            ));
        }
        let mut guard = self.state.users.write().unwrap_or_else(|e| e.into_inner());
        *guard = users;
        Ok(())
    }

    pub async fn bind_endpoint(&self) -> Result<(quinn::Endpoint, SocketAddr)> {
        let addr = tokio::net::lookup_host((self.state.listen.host.as_str(), self.state.listen.port))
            .await?
            .next()
            .ok_or_else(|| {
                Error::InvalidConfig(format!(
                    "unable to resolve listen address: {}",
                    self.state.listen
                ))
            })?;
        let runtime = quinn::default_runtime()
            .ok_or_else(|| Error::InvalidConfig("no async runtime available".into()))?;
        if let Some(obfs) = &self.state.obfs {
            let udp = UdpSocket::bind(addr).await?;
            configure_udp_socket(&udp, DEFAULT_UDP_SOCKET_BUFFER_SIZE);
            let local = udp.local_addr()?;
            let wrapped = Arc::new(XPlusUdpSocket::new(udp, obfs.clone()));
            let endpoint = quinn::Endpoint::new_with_abstract_socket(
                quic::build_endpoint_config(),
                Some(self.state.server_config.clone()),
                wrapped,
                runtime,
            )?;
            Ok((endpoint, local))
        } else {
            let std_sock = std::net::UdpSocket::bind(addr)?;
            configure_std_udp_socket(&std_sock, DEFAULT_UDP_SOCKET_BUFFER_SIZE);
            std_sock.set_nonblocking(true)?;
            let local = std_sock.local_addr()?;
            let endpoint = quinn::Endpoint::new(
                quic::build_endpoint_config(),
                Some(self.state.server_config.clone()),
                std_sock,
                runtime,
            )?;
            Ok((endpoint, local))
        }
    }

    pub async fn run(&self) -> Result<()> {
        let (endpoint, _) = self.bind_endpoint().await?;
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
            let mut conn_cfg = state.server_config.clone();
            let brutal = BrutalHandle::new(0);
            conn_cfg.transport_config(Arc::new(build_hysteria_transport(
                state.max_idle_timeout,
                Some(brutal.clone()),
            )));
            tokio::spawn(async move {
                let _permit = permit;
                let Ok(connecting) = incoming.accept_with(Arc::new(conn_cfg)) else {
                    return;
                };
                if let Ok(conn) = connecting.await {
                    let _ = handle_connection(state, conn, brutal).await;
                }
            });
        }
        Ok(())
    }
}

fn build_hysteria_transport(
    idle: quinn::IdleTimeout,
    brutal: Option<BrutalHandle>,
) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(idle));
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(0));
    // Every TCP relay is a stream; quinn's default of 100 caps a client at 100
    // connections at once. The official server allows 1024.
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(1024));
    transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    transport.datagram_send_buffer_size(2 * 1024 * 1024);
    if let Some(handle) = brutal {
        transport.congestion_controller_factory(Arc::new(BrutalControllerFactory::new(
            handle,
            CongestionControl::Bbr,
        )));
    } else {
        quic::apply_congestion_control(&mut transport, CongestionControl::Bbr);
    }
    transport
}

async fn handle_connection(
    state: Arc<ServerState>,
    conn: quinn::Connection,
    brutal: BrutalHandle,
) -> Result<()> {
    let peer = conn.remote_address();

    // Step 1: Accept the dedicated Hysteria v1 Control Stream and complete ClientHello / ServerHello
    let (mut ctrl_send, mut ctrl_recv) =
        with_optional_timeout(state.handshake_timeout, async {
            conn.accept_bi()
                .await
                .map_err(|e| Error::Io(io::Error::other(e.to_string())))
        })
        .await?;

    let hello = with_optional_timeout(state.handshake_timeout, async {
        read_client_hello(&mut ctrl_recv).await
    })
    .await?;

    let Some(user) = state.authenticate(&hello.auth) else {
        let _ = write_server_hello(
            &mut ctrl_send,
            &ServerHello {
                ok: false,
                send_bps: 0,
                recv_bps: 0,
                message: "authentication failed".into(),
            },
        )
        .await;
        conn.close(0x01u32.into(), b"auth failed");
        return Err(Error::AuthenticationFailed);
    };

    let negotiated_send = min_limited(state.send_bps, hello.recv_bps);
    let negotiated_recv = min_limited(state.recv_bps, hello.send_bps);

    if negotiated_send > 0 {
        brutal.set_bps(negotiated_send);
    }

    write_server_hello(
        &mut ctrl_send,
        &ServerHello {
            ok: true,
            send_bps: negotiated_send,
            recv_bps: negotiated_recv,
            message: String::new(),
        },
    )
    .await?;

    let udp_mgr = UdpManager::new(
        conn.clone(),
        Arc::clone(&state.dialer),
        peer,
        user.clone(),
        state.connect_timeout.or(state.handshake_timeout),
        state.udp_idle_timeout,
        Arc::clone(&state.udp_drops),
    );

    // Background datagram reader
    let dg_conn = conn.clone();
    let dg_mgr = Arc::clone(&udp_mgr);
    let dg_task = tokio::spawn(async move {
        while let Ok(datagram) = dg_conn.read_datagram().await {
            dg_mgr.handle_datagram(&datagram).await;
        }
    });

    // Monitor control stream: if client closes the control stream, close the QUIC connection cleanly.
    let ctrl_conn = conn.clone();
    let ctrl_task = tokio::spawn(async move {
        let mut sink = [0u8; 64];
        while let Ok(Some(n)) = ctrl_recv.read(&mut sink).await {
            if n == 0 {
                break;
            }
        }
        ctrl_conn.close(0u32.into(), b"control stream closed");
    });

    // Accept session streams (TCP or UDP association)
    while let Ok((send, recv)) = conn.accept_bi().await {
        let state = Arc::clone(&state);
        let udp_mgr = Arc::clone(&udp_mgr);
        let user = user.clone();
        tokio::spawn(async move {
            let _ = handle_stream(state, udp_mgr, peer, user, send, recv).await;
        });
    }

    dg_task.abort();
    ctrl_task.abort();
    udp_mgr.close_all();
    Ok(())
}

struct UdpSessionGuard {
    mgr: Arc<UdpManager>,
    session_id: u32,
}

impl Drop for UdpSessionGuard {
    fn drop(&mut self) {
        self.mgr.close_session(self.session_id);
    }
}

async fn handle_stream(
    state: Arc<ServerState>,
    udp_mgr: Arc<UdpManager>,
    peer: SocketAddr,
    user: Option<String>,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) -> Result<()> {
    let req = with_optional_timeout(state.handshake_timeout, async {
        read_client_request(&mut recv).await
    })
    .await?;

    if req.udp {
        let Some(session_id) = udp_mgr.create_session() else {
            let _ = write_server_response(
                &mut send,
                &ServerResponse {
                    ok: false,
                    udp_session_id: 0,
                    message: "too many UDP sessions".into(),
                },
            )
            .await;
            return Ok(());
        };
        // RAII guard ensures the session slot is always released on write failure or task cancellation.
        let _guard = UdpSessionGuard {
            mgr: Arc::clone(&udp_mgr),
            session_id,
        };
        write_server_response(
            &mut send,
            &ServerResponse {
                ok: true,
                udp_session_id: session_id,
                message: String::new(),
            },
        )
        .await?;

        // Hold UDP session open until client closes this control stream
        let mut drain = [0u8; 64];
        while let Ok(Some(n)) = recv.read(&mut drain).await {
            if n == 0 {
                break;
            }
        }
        let _ = send.finish();
        return Ok(());
    }

    if req.port == 0 || req.host.is_empty() {
        let _ = write_server_response(
            &mut send,
            &ServerResponse {
                ok: false,
                udp_session_id: 0,
                message: "invalid target address".into(),
            },
        )
        .await;
        return Ok(());
    }

    let ctx = SessionContext {
        peer: Some(peer),
        user,
    };
    let endpoint = Endpoint::new(req.host, req.port);
    let upstream = match with_optional_timeout(state.connect_timeout, async {
        state
            .dialer
            .connect_tcp_metered(&ctx, &endpoint)
            .await
            .map_err(Error::from)
    })
    .await
    {
        Ok(stream) => stream,
        Err(err) => {
            let _ = write_server_response(
                &mut send,
                &ServerResponse {
                    ok: false,
                    udp_session_id: 0,
                    message: err.to_string(),
                },
            )
            .await;
            return Ok(());
        }
    };

    write_server_response(
        &mut send,
        &ServerResponse {
            ok: true,
            udp_session_id: 0,
            message: String::new(),
        },
    )
    .await?;

    let (mut up_r, mut up_w) = upstream.into_split();
    let c2u = async {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match recv.read(&mut buf).await {
                Ok(Some(0)) | Ok(None) => {
                    let _ = up_w.shutdown().await;
                    return Ok::<(), io::Error>(());
                }
                Ok(Some(n)) => up_w.write_all(&buf[..n]).await?,
                Err(e) => return Err(io::Error::other(e.to_string())),
            }
        }
    };
    let mut send = RelaySend::new(send);
    let u2c = async {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = up_r.read(&mut buf).await?;
            if n == 0 {
                let _ = send.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            send.write_all(&buf[..n]).await?;
        }
    };
    let _ = tokio::try_join!(c2u, u2c);
    Ok(())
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
