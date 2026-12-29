use crate::fallback::{Fallback, FallbackMetadata, FallbackTable};
use crate::protocol::{hash_password, PASSWORD_HASH_LEN};
use crate::{session, tls, Dialer, Endpoint, Error, Result, TlsConfig};
use rose_core::{with_optional_timeout, DefaultDialer};
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// A configured Trojan inbound user.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrojanUser {
    pub name: Option<String>,
    pub password: String,
}

impl TrojanUser {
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

/// Configuration for [`TrojanServer`].
#[derive(Clone)]
pub struct ServerConfig {
    pub listen: Endpoint,
    pub users: Vec<TrojanUser>,
    /// Optional built-in pure-Rust TLS 1.3 inbound termination (`rose_core::tls`).
    pub tls: Option<TlsConfig>,
    /// Optional Xray-compatible fallback rules (matched by SNI `name`, `alpn`,
    /// and HTTP `path`).
    pub fallbacks: Vec<Fallback>,
    /// Optional custom async dialer / destination policy hook.
    pub dialer: Option<Arc<dyn Dialer>>,
    /// Optional timeout applied during TLS handshake + Trojan request header read.
    pub handshake_timeout: Option<Duration>,
    /// Optional TCP connect timeout for the default dialer and fallback connections.
    pub connect_timeout: Option<Duration>,
    /// Idle timeout for Trojan UDP relay sessions (default: 60s).
    pub udp_idle_timeout: Duration,
    /// Optional concurrent connection cap for `run` / `run_listener`.
    pub max_connections: Option<usize>,
}

impl ServerConfig {
    pub fn new(listen: Endpoint, users: Vec<TrojanUser>) -> Self {
        Self {
            listen,
            users,
            tls: None,
            fallbacks: Vec::new(),
            dialer: None,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            connect_timeout: None,
            udp_idle_timeout: DEFAULT_UDP_IDLE_TIMEOUT,
            max_connections: None,
        }
    }

    pub fn with_tls(mut self, tls: TlsConfig) -> Self {
        self.tls = Some(tls);
        self
    }

    pub fn with_fallback(mut self, fallback: Fallback) -> Self {
        self.fallbacks.push(fallback);
        self
    }

    pub fn with_fallbacks(mut self, fallbacks: Vec<Fallback>) -> Self {
        self.fallbacks = fallbacks;
        self
    }
}

pub(crate) struct UserStore {
    inner: RwLock<HashMap<[u8; PASSWORD_HASH_LEN], Option<String>>>,
}

impl UserStore {
    fn new(users: Vec<TrojanUser>) -> Result<Self> {
        let map = build_user_map(users)?;
        Ok(Self {
            inner: RwLock::new(map),
        })
    }

    fn update(&self, users: Vec<TrojanUser>) -> Result<()> {
        let map = build_user_map(users)?;
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = map;
        Ok(())
    }

    pub(crate) fn authenticate(&self, hash: &[u8; PASSWORD_HASH_LEN]) -> Option<Option<String>> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.get(hash).cloned()
    }
}

fn build_user_map(users: Vec<TrojanUser>) -> Result<HashMap<[u8; PASSWORD_HASH_LEN], Option<String>>> {
    if users.is_empty() {
        return Err(Error::MissingUsers);
    }
    let mut map = HashMap::with_capacity(users.len());
    for user in users {
        if user.password.is_empty() {
            return Err(Error::EmptyPassword);
        }
        let hash = hash_password(&user.password);
        if map.insert(hash, user.name).is_some() {
            return Err(Error::DuplicateUser);
        }
    }
    Ok(map)
}

struct ServerState {
    listen: Endpoint,
    users: UserStore,
    tls: Option<TlsConfig>,
    fallbacks: Option<FallbackTable>,
    dialer: Arc<dyn Dialer>,
    handshake_timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
    udp_idle_timeout: Duration,
    limiter: Option<Arc<Semaphore>>,
}

/// Async Tokio Trojan inbound server.
#[derive(Clone)]
pub struct TrojanServer {
    state: Arc<ServerState>,
}

impl TrojanServer {
    pub fn new(config: ServerConfig) -> Result<Self> {
        if let Some(tls_cfg) = &config.tls {
            tls_cfg.validate()?;
        }
        let users = UserStore::new(config.users)?;
        let fallbacks = FallbackTable::build(&config.fallbacks)?;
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
                tls: config.tls,
                fallbacks,
                dialer,
                handshake_timeout: config.handshake_timeout,
                connect_timeout: config.connect_timeout,
                udp_idle_timeout: config.udp_idle_timeout,
                limiter,
            }),
        })
    }

    /// Atomically replaces the active Trojan user list at runtime.
    pub fn update_users(&self, users: Vec<TrojanUser>) -> Result<()> {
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

    /// Serves one accepted TCP connection, terminating built-in TLS 1.3 first
    /// if [`ServerConfig::tls`] is configured.
    pub async fn serve_connection(&self, client: TcpStream) -> Result<()> {
        rose_core::configure_tcp_stream(&client);
        let peer = client.peer_addr().ok();
        let local = client.local_addr().ok();
        if let Some(tls_cfg) = &self.state.tls {
            let tls_stream = with_optional_timeout(self.state.handshake_timeout, async {
                tls::server_handshake(client, tls_cfg)
                    .await
                    .map_err(Error::from)
            })
            .await?;
            let metadata = FallbackMetadata {
                peer,
                local,
                server_name: tls_stream.server_name().map(ToOwned::to_owned),
                alpn: tls_stream.negotiated_alpn().map(ToOwned::to_owned),
            };
            let (reader, writer) = tls_stream.split();
            session::serve(
                metadata,
                reader,
                writer,
                &self.state.users,
                self.state.fallbacks.as_ref(),
                self.state.dialer.as_ref(),
                self.state.handshake_timeout,
                self.state.connect_timeout,
                self.state.udp_idle_timeout,
            )
            .await
        } else {
            let metadata = FallbackMetadata {
                peer,
                local,
                server_name: None,
                alpn: None,
            };
            let (reader, writer) = client.into_split();
            session::serve(
                metadata,
                reader,
                writer,
                &self.state.users,
                self.state.fallbacks.as_ref(),
                self.state.dialer.as_ref(),
                self.state.handshake_timeout,
                self.state.connect_timeout,
                self.state.udp_idle_timeout,
            )
            .await
        }
    }

    /// Serves one Trojan session over a split external async stream (such as
    /// `rose-xhttp`, external TLS, or REALITY).
    pub async fn serve_stream<R, W>(
        &self,
        metadata: FallbackMetadata,
        reader: R,
        writer: W,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        session::serve(
            metadata,
            reader,
            writer,
            &self.state.users,
            self.state.fallbacks.as_ref(),
            self.state.dialer.as_ref(),
            self.state.handshake_timeout,
            self.state.connect_timeout,
            self.state.udp_idle_timeout,
        )
        .await
    }
}
