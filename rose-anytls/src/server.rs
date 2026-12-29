use crate::padding::PaddingScheme;
use crate::protocol::{constant_time_eq, hash_password, read_auth_hash, read_auth_padding0};
use crate::session::{run_session, SessionConfig, STREAM_STALL_TIMEOUT};
use crate::{Error, Result};
use rose_core::reality::{
    server_handshake_with_timeout as reality_handshake_with_timeout, HandshakeOutcome,
    RealityConfig,
};
use rose_core::tls::{server_handshake as tls_handshake, TlsConfig};
use rose_core::{configure_tcp_stream, with_optional_timeout, DefaultDialer, Dialer, Endpoint};
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const DEFAULT_MAX_STREAMS_PER_SESSION: usize = 1024;

/// A configured AnyTLS user credential.
#[derive(Clone)]
pub struct AnyTlsUser {
    name: Option<String>,
    password_hash: [u8; 32],
}

impl AnyTlsUser {
    /// Creates a user authenticated by `SHA-256(password)`.
    pub fn new(password: impl AsRef<str>) -> Self {
        let pwd = password.as_ref();
        Self {
            name: None,
            password_hash: if pwd.is_empty() {
                [0u8; 32]
            } else {
                hash_password(pwd)
            },
        }
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub fn password_hash(&self) -> &[u8; 32] {
        &self.password_hash
    }
}

impl fmt::Debug for AnyTlsUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnyTlsUser")
            .field("name", &self.name)
            .field("password_hash", &"<redacted>")
            .finish()
    }
}

// One per server; the size difference between variants is irrelevant here.
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
enum SecurityMode {
    Plain,
    Tls(TlsConfig),
    Reality(RealityConfig),
}

/// Configuration for [`AnyTlsServer`].
#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub listen: Endpoint,
    pub users: Vec<AnyTlsUser>,
    security: SecurityMode,
    pub padding_scheme: PaddingScheme,
    pub handshake_timeout: Option<Duration>,
    pub dial_timeout: Option<Duration>,
    pub session_idle_timeout: Option<Duration>,
    pub max_streams_per_session: usize,
    /// Maximum concurrent connections accepted by [`AnyTlsServer::serve_listener`]
    /// (`None` = unlimited).
    pub max_connections: Option<usize>,
}

impl ServerConfig {
    pub fn new(listen: Endpoint, users: Vec<AnyTlsUser>) -> Self {
        Self {
            listen,
            users,
            security: SecurityMode::Plain,
            padding_scheme: PaddingScheme::default(),
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            dial_timeout: Some(DEFAULT_DIAL_TIMEOUT),
            session_idle_timeout: Some(DEFAULT_SESSION_IDLE_TIMEOUT),
            max_streams_per_session: DEFAULT_MAX_STREAMS_PER_SESSION,
            max_connections: None,
        }
    }

    pub fn with_max_connections(mut self, max_connections: Option<usize>) -> Self {
        self.max_connections = max_connections;
        self
    }

    pub fn with_tls(mut self, tls: TlsConfig) -> Self {
        self.security = SecurityMode::Tls(tls);
        self
    }

    pub fn with_reality(mut self, reality: RealityConfig) -> Self {
        self.security = SecurityMode::Reality(reality);
        self
    }

    pub fn with_padding_scheme(mut self, scheme: PaddingScheme) -> Self {
        self.padding_scheme = scheme;
        self
    }

    pub fn with_handshake_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    pub fn with_dial_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.dial_timeout = timeout;
        self
    }

    pub fn with_session_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.session_idle_timeout = timeout;
        self
    }

    pub fn with_max_streams_per_session(mut self, max_streams: usize) -> Self {
        self.max_streams_per_session = max_streams.max(1);
        self
    }
}

fn validate_users(users: &[AnyTlsUser]) -> Result<()> {
    if users.is_empty() {
        return Err(Error::MissingUsers);
    }
    for (idx, user) in users.iter().enumerate() {
        if user.password_hash == [0u8; 32] {
            return Err(Error::EmptyPassword);
        }
        if users[..idx]
            .iter()
            .any(|other| other.password_hash == user.password_hash)
        {
            return Err(Error::DuplicateUser);
        }
    }
    Ok(())
}

/// Async Tokio AnyTLS v1/v2 inbound proxy server.
pub struct AnyTlsServer<D: Dialer = DefaultDialer> {
    listen: Endpoint,
    users: Arc<RwLock<Vec<AnyTlsUser>>>,
    security: SecurityMode,
    padding_scheme: PaddingScheme,
    handshake_timeout: Option<Duration>,
    dial_timeout: Option<Duration>,
    session_idle_timeout: Option<Duration>,
    max_streams_per_session: usize,
    limiter: Option<Arc<Semaphore>>,
    dialer: Arc<D>,
}

impl<D: Dialer> Clone for AnyTlsServer<D> {
    fn clone(&self) -> Self {
        Self {
            listen: self.listen.clone(),
            users: Arc::clone(&self.users),
            security: self.security.clone(),
            padding_scheme: self.padding_scheme.clone(),
            handshake_timeout: self.handshake_timeout,
            dial_timeout: self.dial_timeout,
            session_idle_timeout: self.session_idle_timeout,
            max_streams_per_session: self.max_streams_per_session,
            limiter: self.limiter.clone(),
            dialer: Arc::clone(&self.dialer),
        }
    }
}

impl AnyTlsServer<DefaultDialer> {
    pub fn new(config: ServerConfig) -> Result<Self> {
        let dial_timeout = config.dial_timeout;
        Self::with_dialer(config, DefaultDialer::new(dial_timeout))
    }
}

impl<D: Dialer + 'static> AnyTlsServer<D> {
    pub fn with_dialer(config: ServerConfig, dialer: D) -> Result<Self> {
        validate_users(&config.users)?;
        match &config.security {
            SecurityMode::Plain => {}
            SecurityMode::Tls(tls) => tls.validate()?,
            SecurityMode::Reality(reality) => reality.validate()?,
        }
        Ok(Self {
            listen: config.listen,
            users: Arc::new(RwLock::new(config.users)),
            security: config.security,
            padding_scheme: config.padding_scheme,
            handshake_timeout: config.handshake_timeout,
            dial_timeout: config.dial_timeout,
            session_idle_timeout: config.session_idle_timeout,
            max_streams_per_session: config.max_streams_per_session.max(1),
            limiter: config
                .max_connections
                .map(|limit| Arc::new(Semaphore::new(limit.max(1)))),
            dialer: Arc::new(dialer),
        })
    }

    /// Atomically replaces the authorized user list for subsequent connections.
    pub fn update_users(&self, users: Vec<AnyTlsUser>) -> Result<()> {
        validate_users(&users)?;
        let mut guard = self.users.write().expect("users lock poisoned");
        *guard = users;
        Ok(())
    }

    fn authenticate(&self, presented_hash: &[u8; 32]) -> Option<Option<String>> {
        let guard = self.users.read().expect("users lock poisoned");
        let mut matched: Option<Option<String>> = None;
        for user in guard.iter() {
            if constant_time_eq(&user.password_hash, presented_hash) {
                matched = Some(user.name.clone());
            }
        }
        matched
    }

    /// Binds to `config.listen` and serves incoming AnyTLS connections forever.
    pub async fn serve(&self) -> Result<()> {
        let listener = rose_core::bind_tcp_listener(self.listen.to_string()).await?;
        self.serve_listener(listener).await
    }

    /// Serves incoming AnyTLS connections on an existing [`TcpListener`].
    pub async fn serve_listener(&self, listener: TcpListener) -> Result<()> {
        loop {
            let permit = match &self.limiter {
                Some(sem) => Some(
                    Arc::clone(sem)
                        .acquire_owned()
                        .await
                        .map_err(|_| std::io::Error::other("connection limiter closed"))?,
                ),
                None => None,
            };
            let (stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => {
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

    /// Handles a single accepted TCP connection, applying TLS or REALITY if configured.
    pub async fn serve_connection(&self, stream: TcpStream) -> Result<()> {
        configure_tcp_stream(&stream);
        let peer_addr = stream.peer_addr()?;
        match &self.security {
            SecurityMode::Plain => {
                let (reader, writer) = stream.into_split();
                self.serve_stream(peer_addr, reader, writer).await
            }
            SecurityMode::Tls(tls_cfg) => {
                let tls_stream = with_optional_timeout(
                    self.handshake_timeout,
                    tls_handshake(stream, tls_cfg),
                )
                .await?;
                let (reader, writer) = tls_stream.split();
                self.serve_stream(peer_addr, reader, writer).await
            }
            SecurityMode::Reality(reality_cfg) => {
                let outcome =
                    reality_handshake_with_timeout(stream, reality_cfg, self.handshake_timeout)
                        .await?;
                match outcome {
                    HandshakeOutcome::Authenticated(tls_stream) => {
                        let (reader, writer) = tls_stream.split();
                        self.serve_stream(peer_addr, reader, writer).await
                    }
                    HandshakeOutcome::FallbackHandled => Ok(()),
                }
            }
        }
    }

    /// Handles an already-decrypted bidirectional byte stream (for custom TLS/transport layering).
    pub async fn serve_stream<R, W>(
        &self,
        peer_addr: SocketAddr,
        mut reader: R,
        writer: W,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let auth_hash =
            with_optional_timeout(self.handshake_timeout, read_auth_hash(&mut reader)).await?;

        let Some(user_name) = self.authenticate(&auth_hash) else {
            return Err(Error::AuthenticationFailed);
        };

        with_optional_timeout(self.handshake_timeout, read_auth_padding0(&mut reader)).await?;

        let session_cfg = SessionConfig {
            dialer: Arc::clone(&self.dialer),
            peer_addr,
            user_name,
            padding_scheme: self.padding_scheme.clone(),
            dial_timeout: self.dial_timeout,
            idle_timeout: self.session_idle_timeout,
            stall_timeout: STREAM_STALL_TIMEOUT,
            max_streams: self.max_streams_per_session,
        };

        run_session(reader, writer, session_cfg).await
    }
}

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;
