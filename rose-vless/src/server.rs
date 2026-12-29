use crate::vision::FLOW_VISION;
use crate::{session, Dialer, Endpoint, Error, Result, TlsConfig, Uuid};
use rose_core::reality::{self, HandshakeOutcome, RealityConfig};
use rose_core::xudp::XudpRegistry;
use rose_core::{configure_tcp_stream, tls, with_optional_timeout, DefaultDialer};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/unit/reality.rs"]
mod reality_tests;

/// Inbound transport security mode for [`VlessServer`].
#[derive(Clone)]
#[allow(clippy::large_enum_variant)] // one per server
pub enum SecurityMode {
    /// Raw TCP without outer TLS (for local testing or externally wrapped transports).
    None,
    /// Standard TLS 1.3 server termination.
    Tls(TlsConfig),
    /// XTLS/REALITY server termination with transparent fallback on auth failure.
    Reality(RealityConfig),
}

/// A configured VLESS inbound user.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VlessUser {
    pub name: Option<String>,
    pub uuid: Uuid,
    /// Optional VLESS sub-protocol flow (`""` or `"xtls-rprx-vision"`).
    pub flow: String,
}

impl VlessUser {
    pub fn new(uuid: Uuid) -> Self {
        Self {
            name: None,
            uuid,
            flow: String::new(),
        }
    }

    pub fn parse(uuid: &str) -> Result<Self> {
        Ok(Self::new(uuid.parse()?))
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    pub fn with_flow(mut self, flow: impl Into<String>) -> Self {
        self.flow = flow.into();
        self
    }
}

/// Configuration for [`VlessServer`].
#[derive(Clone)]
pub struct ServerConfig {
    pub listen: Endpoint,
    pub users: Vec<VlessUser>,
    pub security: SecurityMode,
    /// Optional custom async dialer / destination policy hook.
    pub dialer: Option<Arc<dyn Dialer>>,
    /// Optional timeout applied while performing TLS/REALITY & VLESS handshakes.
    pub handshake_timeout: Option<Duration>,
    /// Optional TCP connect timeout for the default dialer.
    pub connect_timeout: Option<Duration>,
    /// Optional concurrent connection cap for `run` / `run_listener`.
    pub max_connections: Option<usize>,
}

impl ServerConfig {
    pub fn new(listen: Endpoint, users: Vec<VlessUser>) -> Self {
        Self {
            listen,
            users,
            security: SecurityMode::None,
            dialer: None,
            handshake_timeout: Some(Duration::from_secs(10)),
            connect_timeout: None,
            max_connections: None,
        }
    }

    pub fn with_tls(mut self, tls: TlsConfig) -> Self {
        self.security = SecurityMode::Tls(tls);
        self
    }

    pub fn with_reality(mut self, reality: RealityConfig) -> Self {
        self.security = SecurityMode::Reality(reality);
        self
    }
}

pub(crate) struct UserStore {
    inner: RwLock<HashMap<Uuid, VlessUser>>,
    has_tls: bool,
}

impl UserStore {
    fn new(users: Vec<VlessUser>, has_tls: bool) -> Result<Self> {
        let map = build_user_map(users, has_tls)?;
        Ok(Self {
            inner: RwLock::new(map),
            has_tls,
        })
    }

    fn update(&self, users: Vec<VlessUser>) -> Result<()> {
        let map = build_user_map(users, self.has_tls)?;
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = map;
        Ok(())
    }

    pub(crate) fn authenticate(&self, uuid: &Uuid) -> Result<VlessUser> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.get(uuid).cloned().ok_or(Error::AuthenticationFailed)
    }
}

fn build_user_map(users: Vec<VlessUser>, has_tls: bool) -> Result<HashMap<Uuid, VlessUser>> {
    if users.is_empty() {
        return Err(Error::MissingUsers);
    }
    let mut map = HashMap::with_capacity(users.len());
    for user in users {
        match user.flow.as_str() {
            "" => {}
            FLOW_VISION => {
                if !has_tls {
                    return Err(Error::VisionRequiresTls);
                }
            }
            _ => return Err(Error::UnsupportedFlow(user.flow)),
        }
        let uuid = user.uuid;
        if map.insert(uuid, user).is_some() {
            return Err(Error::DuplicateUser(uuid));
        }
    }
    Ok(map)
}

struct ServerState {
    listen: Endpoint,
    users: UserStore,
    security: SecurityMode,
    dialer: Arc<dyn Dialer>,
    xudp_registry: Arc<XudpRegistry>,
    handshake_timeout: Option<Duration>,
    limiter: Option<Arc<Semaphore>>,
}

/// Async Tokio VLESS v0 inbound server with optional TLS 1.3, REALITY, and
/// `xtls-rprx-vision` support.
#[derive(Clone)]
pub struct VlessServer {
    state: Arc<ServerState>,
}

impl VlessServer {
    pub fn new(config: ServerConfig) -> Result<Self> {
        match &config.security {
            SecurityMode::None => {}
            SecurityMode::Tls(tls_cfg) => tls_cfg.validate()?,
            SecurityMode::Reality(reality_cfg) => reality_cfg.validate()?,
        }
        let has_tls = !matches!(config.security, SecurityMode::None);
        let users = UserStore::new(config.users, has_tls)?;
        let dialer: Arc<dyn Dialer> = config
            .dialer
            .clone()
            .unwrap_or_else(|| Arc::new(DefaultDialer::new(config.connect_timeout)));
        // `Some(0)` means unlimited (a zero-permit semaphore would refuse everything).
        let limiter = config
            .max_connections
            .filter(|&limit| limit > 0)
            .map(|limit| Arc::new(Semaphore::new(limit)));

        Ok(Self {
            state: Arc::new(ServerState {
                listen: config.listen,
                users,
                security: config.security,
                dialer,
                xudp_registry: Arc::new(XudpRegistry::new()),
                handshake_timeout: config.handshake_timeout,
                limiter,
            }),
        })
    }

    /// Atomically replaces the active VLESS user list at runtime.
    pub fn update_users(&self, users: Vec<VlessUser>) -> Result<()> {
        self.state.users.update(users)
    }

    pub async fn run(&self) -> Result<()> {
        let listener = rose_core::bind_tcp_listener((
            self.state.listen.host.as_str(),
            self.state.listen.port,
        ))
        .await?;
        self.run_listener(listener).await
    }

    pub async fn run_listener(&self, listener: TcpListener) -> Result<()> {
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
            let (stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => {
                    // Transient accept errors (ECONNABORTED, EMFILE, ENOBUFS, ...) must
                    // not terminate the listener; back off briefly and keep serving.
                    drop(permit);
                    tokio::time::sleep(rose_core::ACCEPT_ERROR_BACKOFF).await;
                    continue;
                }
            };
            let server = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = server.serve_connection(stream).await;
            });
        }
    }

    /// Serves one accepted TCP connection according to the configured
    /// [`SecurityMode`] (`None`, `Tls`, or `Reality`).
    pub async fn serve_connection(&self, client: TcpStream) -> Result<()> {
        configure_tcp_stream(&client);
        let peer = client.peer_addr().ok();
        match &self.state.security {
            SecurityMode::None => {
                let (reader, writer) = client.into_split();
                session::serve_plain(
                    peer,
                    reader,
                    writer,
                    &self.state.users,
                    self.state.dialer.as_ref(),
                    Arc::clone(&self.state.xudp_registry),
                    self.state.handshake_timeout,
                )
                .await
            }
            SecurityMode::Tls(tls_cfg) => {
                let tls_stream = with_optional_timeout(self.state.handshake_timeout, async {
                    tls::server_handshake(client, tls_cfg)
                        .await
                        .map_err(Error::from)
                })
                .await?;
                let (reader, writer) = tls_stream.split();
                session::serve_tls(
                    peer,
                    reader,
                    writer,
                    &self.state.users,
                    self.state.dialer.as_ref(),
                    Arc::clone(&self.state.xudp_registry),
                    self.state.handshake_timeout,
                )
                .await
            }
            SecurityMode::Reality(reality_cfg) => {
                match reality::server_handshake_with_timeout(
                    client,
                    reality_cfg,
                    self.state.handshake_timeout,
                )
                .await?
                {
                    HandshakeOutcome::Authenticated(tls_stream) => {
                        let (reader, writer) = tls_stream.split();
                        session::serve_tls(
                            peer,
                            reader,
                            writer,
                            &self.state.users,
                            self.state.dialer.as_ref(),
                            Arc::clone(&self.state.xudp_registry),
                            self.state.handshake_timeout,
                        )
                        .await
                    }
                    HandshakeOutcome::FallbackHandled => Ok(()),
                }
            }
        }
    }

    /// Serves one plain VLESS session over a split external async stream (such
    /// as a host-managed WebSocket, HTTPUpgrade, or external TLS transport).
    pub async fn serve_stream<R, W>(
        &self,
        peer: Option<SocketAddr>,
        reader: R,
        writer: W,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        session::serve_plain(
            peer,
            reader,
            writer,
            &self.state.users,
            self.state.dialer.as_ref(),
            Arc::clone(&self.state.xudp_registry),
            self.state.handshake_timeout,
        )
        .await
    }
}
