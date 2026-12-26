use crate::protocol::{
    constant_time_eq, decode_packet_body, read_packet_body, read_tuic_address, CMD_AUTHENTICATE,
    CMD_CONNECT, CMD_DISSOCIATE, CMD_HEARTBEAT, CMD_PACKET, TUIC_VERSION,
};
use crate::udp::{UdpRelayMode, UdpState};
use crate::{Error, Result};
use rose_core::quic::quinn::{self, Connection, Endpoint as QuicEndpoint, TransportConfig};
use rose_core::quic::{
    apply_congestion_control, build_endpoint_config, build_server_config, CongestionControl,
    RelaySend,
};
use rose_core::tls::TlsConfig;
use rose_core::{with_optional_timeout, DefaultDialer, Dialer, Endpoint, SessionContext, Uuid};
use std::collections::VecDeque;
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

/// A configured TUIC v5 user credential (`uuid` + `password`).
#[derive(Clone)]
pub struct TuicUser {
    pub uuid: Uuid,
    password: String,
    pub name: Option<String>,
}

impl TuicUser {
    pub fn new(uuid: Uuid, password: impl Into<String>) -> Self {
        Self {
            uuid,
            password: password.into(),
            name: None,
        }
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    pub fn password(&self) -> &str {
        &self.password
    }
}

impl fmt::Debug for TuicUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TuicUser")
            .field("uuid", &self.uuid)
            .field("name", &self.name)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Configuration for [`TuicServer`].
#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub listen: Endpoint,
    pub users: Vec<TuicUser>,
    pub tls: TlsConfig,
    pub congestion_control: CongestionControl,
    pub auth_timeout: Duration,
    pub dial_timeout: Option<Duration>,
    pub udp_idle_timeout: Duration,
    pub max_idle_timeout: Duration,
}

impl ServerConfig {
    pub fn new(listen: Endpoint, users: Vec<TuicUser>, tls: TlsConfig) -> Self {
        Self {
            listen,
            users,
            tls,
            congestion_control: CongestionControl::Bbr,
            auth_timeout: DEFAULT_AUTH_TIMEOUT,
            dial_timeout: Some(DEFAULT_DIAL_TIMEOUT),
            udp_idle_timeout: DEFAULT_UDP_IDLE_TIMEOUT,
            max_idle_timeout: DEFAULT_MAX_IDLE_TIMEOUT,
        }
    }

    pub fn with_congestion_control(mut self, cc: CongestionControl) -> Self {
        self.congestion_control = cc;
        self
    }

    pub fn with_auth_timeout(mut self, timeout: Duration) -> Self {
        self.auth_timeout = timeout;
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

    pub fn with_max_idle_timeout(mut self, timeout: Duration) -> Self {
        self.max_idle_timeout = timeout;
        self
    }
}

fn validate_users(users: &[TuicUser]) -> Result<()> {
    if users.is_empty() {
        return Err(Error::MissingUsers);
    }
    for (idx, u) in users.iter().enumerate() {
        if users[..idx].iter().any(|other| other.uuid == u.uuid) {
            return Err(Error::DuplicateUser);
        }
    }
    Ok(())
}

/// Async Tokio pure-Rust TUIC v5 QUIC proxy server.
pub struct TuicServer<D: Dialer = DefaultDialer> {
    listen: Endpoint,
    users: Arc<RwLock<Vec<TuicUser>>>,
    tls: TlsConfig,
    congestion_control: CongestionControl,
    auth_timeout: Duration,
    dial_timeout: Option<Duration>,
    udp_idle_timeout: Duration,
    max_idle_timeout: Duration,
    dialer: Arc<D>,
}

impl<D: Dialer> Clone for TuicServer<D> {
    fn clone(&self) -> Self {
        Self {
            listen: self.listen.clone(),
            users: Arc::clone(&self.users),
            tls: self.tls.clone(),
            congestion_control: self.congestion_control,
            auth_timeout: self.auth_timeout,
            dial_timeout: self.dial_timeout,
            udp_idle_timeout: self.udp_idle_timeout,
            max_idle_timeout: self.max_idle_timeout,
            dialer: Arc::clone(&self.dialer),
        }
    }
}

/// Concurrent streams of each direction a client may open on one connection.
const MAX_CONCURRENT_STREAMS: u32 = 4096;

impl TuicServer<DefaultDialer> {
    pub fn new(config: ServerConfig) -> Result<Self> {
        let dial_timeout = config.dial_timeout;
        Self::with_dialer(config, DefaultDialer::new(dial_timeout))
    }
}

impl<D: Dialer + 'static> TuicServer<D> {
    pub fn with_dialer(config: ServerConfig, dialer: D) -> Result<Self> {
        validate_users(&config.users)?;
        config.tls.validate()?;
        Ok(Self {
            listen: config.listen,
            users: Arc::new(RwLock::new(config.users)),
            tls: config.tls,
            congestion_control: config.congestion_control,
            auth_timeout: config.auth_timeout,
            dial_timeout: config.dial_timeout,
            udp_idle_timeout: config.udp_idle_timeout,
            max_idle_timeout: config.max_idle_timeout,
            dialer: Arc::new(dialer),
        })
    }

    pub fn update_users(&self, users: Vec<TuicUser>) -> Result<()> {
        validate_users(&users)?;
        let mut guard = self.users.write().expect("users lock poisoned");
        *guard = users;
        Ok(())
    }

    /// Binds a QUIC endpoint on `config.listen` and returns it alongside its local address.
    pub fn bind_endpoint(&self) -> Result<(QuicEndpoint, SocketAddr)> {
        let std_sock = std::net::UdpSocket::bind(self.listen.to_string())?;
        std_sock.set_nonblocking(true)?;
        let local_addr = std_sock.local_addr()?;

        let mut transport = TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        apply_congestion_control(&mut transport, self.congestion_control);
        // quinn treats a zero idle timeout as "never time out"; use the default instead.
        let max_idle = if self.max_idle_timeout.is_zero() {
            DEFAULT_MAX_IDLE_TIMEOUT
        } else {
            self.max_idle_timeout
        };
        if let Ok(idle) = max_idle.try_into() {
            transport.max_idle_timeout(Some(idle));
        }
        // Every TCP relay is a bidirectional stream, and in `quic` UDP relay mode every
        // datagram is its own unidirectional stream: quinn's default of 100 each stalls
        // busy clients (sing-box allows practically unlimited streams).
        transport.max_concurrent_bidi_streams(MAX_CONCURRENT_STREAMS.into());
        transport.max_concurrent_uni_streams(MAX_CONCURRENT_STREAMS.into());

        let alpn_refs: Vec<&str> = if self.tls.alpn.is_empty() {
            vec!["h3"]
        } else {
            self.tls.alpn.iter().map(String::as_str).collect()
        };
        let server_cfg = build_server_config(&self.tls, Some(&alpn_refs), transport)?;
        let endpoint = QuicEndpoint::new(
            build_endpoint_config(),
            Some(server_cfg),
            std_sock,
            Arc::new(quinn::TokioRuntime),
        )?;
        Ok((endpoint, local_addr))
    }

    /// Binds and serves TUIC v5 connections forever.
    pub async fn serve(&self) -> Result<()> {
        let (endpoint, _) = self.bind_endpoint()?;
        self.serve_endpoint(endpoint).await
    }

    /// Serves incoming QUIC connections on an existing [`QuicEndpoint`].
    pub async fn serve_endpoint(&self, endpoint: QuicEndpoint) -> Result<()> {
        while let Some(incoming) = endpoint.accept().await {
            let server = self.clone();
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    let _ = server.serve_connection(conn).await;
                }
            });
        }
        Ok(())
    }

    /// Handles a single established QUIC connection speaking TUIC v5.
    pub async fn serve_connection(&self, conn: Connection) -> Result<()> {
        let peer_addr = conn.remote_address();
        let (auth_tx, auth_rx) = watch::channel::<Option<Option<String>>>(None);
        let udp_state = Arc::new(UdpState::new());

        // Spawn auth timeout watchdog
        let conn_watchdog = conn.clone();
        let mut watchdog_rx = auth_rx.clone();
        let auth_timeout = self.auth_timeout;
        tokio::spawn(async move {
            tokio::select! {
                _ = tokio::time::sleep(auth_timeout) => {
                    if watchdog_rx.borrow().is_none() {
                        conn_watchdog.close(1u32.into(), b"auth timeout");
                    }
                }
                _ = watchdog_rx.changed() => {}
                _ = conn_watchdog.closed() => {}
            }
        });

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

        // Unidirectional streams: Authenticate, Packet (quic mode), Dissociate, Heartbeat
        let server_uni = self.clone();
        let conn_uni = conn.clone();
        let udp_uni = Arc::clone(&udp_state);
        // Move the sole `auth_tx` into `uni_task` so when the connection closes unauthenticated,
        // `auth_tx` drops immediately and unblocks all waiting tasks.
        let auth_tx_uni = auth_tx;
        let auth_rx_uni = auth_rx.clone();
        let uni_task = tokio::spawn(async move {
            while let Ok(mut recv) = conn_uni.accept_uni().await {
                let srv = server_uni.clone();
                let c = conn_uni.clone();
                let udp = Arc::clone(&udp_uni);
                let a_tx = auth_tx_uni.clone();
                let a_rx = auth_rx_uni.clone();
                tokio::spawn(async move {
                    let mut head = [0u8; 2];
                    if with_optional_timeout(Some(srv.auth_timeout), async {
                        recv.read_exact(&mut head)
                            .await
                            .map_err(|e| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, e.to_string()))
                    })
                    .await
                    .is_err()
                    {
                        return;
                    }
                    if head[0] != TUIC_VERSION {
                        c.close(2u32.into(), b"bad version");
                        return;
                    }
                    match head[1] {
                        CMD_AUTHENTICATE => {
                            // Ignore duplicate Authenticate frames once authenticated (never overwrite user).
                            if a_rx.borrow().is_some() {
                                return;
                            }
                            let mut auth_bytes = [0u8; 48];
                            if with_optional_timeout(Some(srv.auth_timeout), async {
                                recv.read_exact(&mut auth_bytes).await.map_err(|e| {
                                    std::io::Error::new(
                                        std::io::ErrorKind::UnexpectedEof,
                                        e.to_string(),
                                    )
                                })
                            })
                            .await
                            .is_err()
                            {
                                c.close(3u32.into(), b"bad auth frame");
                                return;
                            }
                            let mut uuid_bytes = [0u8; 16];
                            let mut token = [0u8; 32];
                            uuid_bytes.copy_from_slice(&auth_bytes[..16]);
                            token.copy_from_slice(&auth_bytes[16..]);
                            let presented_uuid = Uuid::from_bytes(uuid_bytes);
                            if let Some(user_name) = srv.verify_auth(&c, presented_uuid, &token) {
                                let _ = a_tx.send(Some(user_name));
                            } else {
                                c.close(4u32.into(), b"auth failed");
                            }
                        }
                        CMD_PACKET => {
                            // Drop our Sender clone before waiting so we never self-deadlock on close!
                            drop(a_tx);
                            let Some(user_name) = wait_authenticated(a_rx).await else {
                                return;
                            };
                            if let Ok(frag) =
                                with_optional_timeout(Some(srv.auth_timeout), read_packet_body(&mut recv)).await
                            {
                                udp.handle_fragment(
                                    &c,
                                    &srv.dialer,
                                    peer_addr,
                                    user_name,
                                    UdpRelayMode::UniStream,
                                    frag,
                                )
                                .await;
                            }
                        }
                        CMD_DISSOCIATE => {
                            drop(a_tx);
                            if wait_authenticated(a_rx).await.is_none() {
                                return;
                            }
                            let mut id = [0u8; 2];
                            if with_optional_timeout(Some(srv.auth_timeout), async {
                                recv.read_exact(&mut id).await.map_err(|e| {
                                    std::io::Error::new(
                                        std::io::ErrorKind::UnexpectedEof,
                                        e.to_string(),
                                    )
                                })
                            })
                            .await
                            .is_ok()
                            {
                                udp.dissociate(u16::from_be_bytes(id));
                            }
                        }
                        CMD_HEARTBEAT => {}
                        _ => {}
                    }
                });
            }
        });

        // Bidirectional streams: Connect (TCP relay)
        let server_bi = self.clone();
        let conn_bi = conn.clone();
        let auth_rx_bi = auth_rx.clone();
        let bi_task = tokio::spawn(async move {
            while let Ok((mut send, mut recv)) = conn_bi.accept_bi().await {
                let srv = server_bi.clone();
                let a_rx = auth_rx_bi.clone();
                tokio::spawn(async move {
                    let Some(user_name) = wait_authenticated(a_rx).await else {
                        let _ = send.reset(4u32.into());
                        return;
                    };
                    let mut head = [0u8; 2];
                    if with_optional_timeout(Some(srv.auth_timeout), async {
                        recv.read_exact(&mut head).await.map_err(|e| {
                            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, e.to_string())
                        })
                    })
                    .await
                    .is_err()
                        || head[0] != TUIC_VERSION
                        || head[1] != CMD_CONNECT
                    {
                        let _ = send.reset(2u32.into());
                        return;
                    }
                    let Ok(Some(dest)) =
                        with_optional_timeout(Some(srv.auth_timeout), read_tuic_address(&mut recv))
                            .await
                    else {
                        let _ = send.reset(2u32.into());
                        return;
                    };
                    let ctx = SessionContext {
                        peer: Some(peer_addr),
                        user: user_name,
                    };
                    let endpoint = Endpoint::new(dest.address.to_string(), dest.port);
                    let Ok(remote) = with_optional_timeout(
                        srv.dial_timeout,
                        srv.dialer.connect_tcp_metered(&ctx, &endpoint),
                    )
                    .await
                    else {
                        let _ = send.reset(5u32.into());
                        return;
                    };
                    let _ = remote.set_nodelay(true);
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
                });
            }
        });

        // Native QUIC Datagrams: Packet / Heartbeat.
        // Buffer up to 16 first-flight datagrams arriving alongside CMD_AUTHENTICATE (TUIC v5 pipelining).
        let server_dg = self.clone();
        let conn_dg = conn.clone();
        let udp_dg = Arc::clone(&udp_state);
        let mut auth_rx_dg = auth_rx.clone();
        let dg_task = tokio::spawn(async move {
            const MAX_PRE_AUTH_DGRAMS: usize = 16;
            let mut pre_auth_buf: VecDeque<bytes::Bytes> = VecDeque::new();
            let mut authed_user: Option<Option<String>> = auth_rx_dg.borrow().clone();

            let dispatch_dgram = |dgram: bytes::Bytes, user_name: Option<String>| {
                let udp_dg = &udp_dg;
                let conn_dg = &conn_dg;
                let server_dg = &server_dg;
                async move {
                    if dgram.len() < 2 || dgram[0] != TUIC_VERSION {
                        return;
                    }
                    if dgram[1] == CMD_PACKET
                        && let Ok(frag) = decode_packet_body(&dgram[2..])
                    {
                        udp_dg
                            .handle_fragment(
                                conn_dg,
                                &server_dg.dialer,
                                peer_addr,
                                user_name,
                                UdpRelayMode::NativeDatagram,
                                frag,
                            )
                            .await;
                    }
                }
            };

            loop {
                if let Some(ref user_name) = authed_user {
                    while let Some(dgram) = pre_auth_buf.pop_front() {
                        dispatch_dgram(dgram, user_name.clone()).await;
                    }
                    let Ok(dgram) = conn_dg.read_datagram().await else {
                        break;
                    };
                    dispatch_dgram(dgram, user_name.clone()).await;
                } else {
                    tokio::select! {
                        changed = auth_rx_dg.changed() => {
                            if changed.is_err() {
                                break;
                            }
                            authed_user = auth_rx_dg.borrow().clone();
                        }
                        dgram_res = conn_dg.read_datagram() => {
                            let Ok(dgram) = dgram_res else {
                                break;
                            };
                            if dgram.len() >= 2 && dgram[0] == TUIC_VERSION && dgram[1] == CMD_PACKET
                                && pre_auth_buf.len() < MAX_PRE_AUTH_DGRAMS
                            {
                                pre_auth_buf.push_back(dgram);
                            }
                        }
                    }
                }
            }
        });

        let _ = tokio::join!(uni_task, bi_task, dg_task);
        udp_state.shutdown_all();
        Ok(())
    }

    fn verify_auth(&self, conn: &Connection, uuid: Uuid, token: &[u8; 32]) -> Option<Option<String>> {
        let user_info = {
            let guard = self.users.read().expect("users lock poisoned");
            guard
                .iter()
                .find(|u| u.uuid == uuid)
                .map(|u| (u.password.clone(), u.name.clone()))
        }?;

        let mut expected = [0u8; 32];
        conn.export_keying_material(&mut expected, uuid.as_bytes(), user_info.0.as_bytes())
            .ok()?;

        if constant_time_eq(&expected, token) {
            Some(user_info.1)
        } else {
            None
        }
    }
}

async fn wait_authenticated(mut rx: watch::Receiver<Option<Option<String>>>) -> Option<Option<String>> {
    if let Some(user) = rx.borrow().clone() {
        return Some(user);
    }
    while rx.changed().await.is_ok() {
        if let Some(user) = rx.borrow().clone() {
            return Some(user);
        }
    }
    None
}

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;
