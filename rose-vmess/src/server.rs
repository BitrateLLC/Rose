use crate::crypto::{derive_auth_id_key, derive_cmd_key};
use crate::protocol::{ReplayGuard, UserEntry};
use crate::{session, tls, Dialer, Endpoint, Error, Result, TlsConfig, Uuid};
use rose_core::xudp::XudpRegistry;
use rose_core::{configure_tcp_stream, with_optional_timeout, BehaviorSeedDrainer, DefaultDialer};
use std::collections::HashSet;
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

const DEFAULT_MAX_TIME_DIFF: Duration = Duration::from_secs(120);
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// A configured VMess AEAD inbound user.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VmessUser {
    pub name: Option<String>,
    pub uuid: Uuid,
}

impl VmessUser {
    pub fn new(uuid: Uuid) -> Self {
        Self { name: None, uuid }
    }

    pub fn parse(uuid: &str) -> Result<Self> {
        Ok(Self::new(uuid.parse()?))
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }
}

/// Configuration for [`VmessServer`].
#[derive(Clone)]
pub struct ServerConfig {
    pub listen: Endpoint,
    pub users: Vec<VmessUser>,
    /// Optional built-in pure-Rust TLS 1.3 inbound termination (`rose_core::tls`).
    pub tls: Option<TlsConfig>,
    /// Maximum tolerated clock skew for VMess AEAD `AuthID` timestamps (default: 120s).
    pub max_time_diff: Duration,
    /// Optional custom async dialer / destination policy hook.
    pub dialer: Option<Arc<dyn Dialer>>,
    /// Optional timeout applied while completing TLS + VMess AEAD request handshake.
    pub handshake_timeout: Option<Duration>,
    /// Optional TCP connect timeout for the default dialer.
    pub connect_timeout: Option<Duration>,
    /// Optional concurrent connection cap for `run` / `run_listener`.
    pub max_connections: Option<usize>,
}

impl ServerConfig {
    pub fn new(listen: Endpoint, users: Vec<VmessUser>) -> Self {
        Self {
            listen,
            users,
            tls: None,
            max_time_diff: DEFAULT_MAX_TIME_DIFF,
            dialer: None,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            connect_timeout: None,
            max_connections: None,
        }
    }

    pub fn with_tls(mut self, tls: TlsConfig) -> Self {
        self.tls = Some(tls);
        self
    }

    pub fn with_max_time_diff(mut self, max_time_diff: Duration) -> Self {
        self.max_time_diff = max_time_diff;
        self
    }
}

pub(crate) struct UserStore {
    inner: RwLock<Arc<Vec<UserEntry>>>,
}

impl UserStore {
    fn new(users: Vec<VmessUser>) -> Result<Self> {
        let entries = build_user_entries(users)?;
        Ok(Self {
            inner: RwLock::new(Arc::new(entries)),
        })
    }

    fn update(&self, users: Vec<VmessUser>) -> Result<()> {
        let entries = build_user_entries(users)?;
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Arc::new(entries);
        Ok(())
    }

    pub(crate) fn snapshot(&self) -> Arc<Vec<UserEntry>> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Arc::clone(&guard)
    }
}

fn build_user_entries(users: Vec<VmessUser>) -> Result<Vec<UserEntry>> {
    if users.is_empty() {
        return Err(Error::MissingUsers);
    }
    let mut seen = HashSet::with_capacity(users.len());
    let mut entries = Vec::with_capacity(users.len());
    for user in users {
        if !seen.insert(user.uuid) {
            return Err(Error::DuplicateUser(user.uuid));
        }
        let cmd_key = derive_cmd_key(user.uuid);
        let auth_id_key = derive_auth_id_key(&cmd_key);
        entries.push(UserEntry {
            name: user.name,
            uuid: user.uuid,
            cmd_key,
            auth_id_key,
        });
    }
    Ok(entries)
}

struct ServerState {
    listen: Endpoint,
    users: UserStore,
    tls: Option<TlsConfig>,
    replay_guard: ReplayGuard,
    dialer: Arc<dyn Dialer>,
    xudp_registry: Arc<XudpRegistry>,
    behavior_seed: u64,
    max_time_diff: Duration,
    handshake_timeout: Option<Duration>,
    limiter: Option<Arc<Semaphore>>,
}

/// Async Tokio VMess AEAD inbound server.
#[derive(Clone)]
pub struct VmessServer {
    state: Arc<ServerState>,
}

impl VmessServer {
    pub fn new(config: ServerConfig) -> Result<Self> {
        if let Some(tls_cfg) = &config.tls {
            tls_cfg.validate()?;
        }
        let mut seed_bytes = Vec::with_capacity(config.users.len() * 16);
        for user in &config.users {
            seed_bytes.extend_from_slice(user.uuid.as_bytes());
        }
        let behavior_seed = BehaviorSeedDrainer::seed_from_bytes(&seed_bytes);
        let users = UserStore::new(config.users)?;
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
                replay_guard: ReplayGuard::new(config.max_time_diff),
                dialer,
                xudp_registry: Arc::new(XudpRegistry::new()),
                behavior_seed,
                max_time_diff: config.max_time_diff,
                handshake_timeout: config.handshake_timeout,
                limiter,
            }),
        })
    }

    /// Atomically replaces the active VMess user list at runtime.
    pub fn update_users(&self, users: Vec<VmessUser>) -> Result<()> {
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
        configure_tcp_stream(&client);
        let peer = client.peer_addr().ok();
        if let Some(tls_cfg) = &self.state.tls {
            let tls_stream = with_optional_timeout(self.state.handshake_timeout, async {
                tls::server_handshake(client, tls_cfg)
                    .await
                    .map_err(Error::from)
            })
            .await?;
            let (reader, writer) = tls_stream.split();
            session::serve(
                peer,
                reader,
                writer,
                &self.state.users,
                &self.state.replay_guard,
                self.state.dialer.as_ref(),
                Arc::clone(&self.state.xudp_registry),
                Some(self.state.behavior_seed),
                self.state.max_time_diff,
                self.state.handshake_timeout,
            )
            .await
        } else {
            let (reader, writer) = client.into_split();
            session::serve(
                peer,
                reader,
                writer,
                &self.state.users,
                &self.state.replay_guard,
                self.state.dialer.as_ref(),
                Arc::clone(&self.state.xudp_registry),
                Some(self.state.behavior_seed),
                self.state.max_time_diff,
                self.state.handshake_timeout,
            )
            .await
        }
    }

    /// Serves one VMess AEAD session over a split external async stream (such
    /// as TLS, WebSocket, or HTTPUpgrade provided by the host application).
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
        session::serve(
            peer,
            reader,
            writer,
            &self.state.users,
            &self.state.replay_guard,
            self.state.dialer.as_ref(),
            Arc::clone(&self.state.xudp_registry),
            Some(self.state.behavior_seed),
            self.state.max_time_diff,
            self.state.handshake_timeout,
        )
        .await
    }
}
