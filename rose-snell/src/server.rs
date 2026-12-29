use crate::policy::{SnellUser, UserStore};
use crate::protocol::{ProtocolVersion, MAX_PAYLOAD_LEN, SALT_LEN};
use crate::record::{derive_aead, RecordReader, RecordWriter};
use crate::salt_cache::SaltReplayCache;
use crate::{obfs, session, Dialer, Endpoint, Error, ObfsMode, Result};
use rose_core::{configure_tcp_stream, with_optional_timeout, DefaultDialer};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct ServerConfig {
    pub listen: Endpoint,
    pub psk: Vec<u8>,
    /// Legacy unnamed user keys. Combined with `users`; when both are empty and
    /// `multi_user` is `false`, the server runs in single-user mode.
    pub user_keys: Vec<Vec<u8>>,
    /// Multi-user entries with optional display names.
    pub users: Vec<SnellUser>,
    /// Forces multi-user fail-closed authentication even when `users` is initially empty.
    pub multi_user: bool,
    pub obfs_mode: ObfsMode,
    /// Optional custom dialer / destination policy hook.
    pub dialer: Option<Arc<dyn Dialer>>,
    /// Optional timeout applied while reading the initial client handshake (default: 10s).
    pub handshake_timeout: Option<Duration>,
    /// Optional TCP connect timeout for the default dialer.
    pub connect_timeout: Option<Duration>,
    /// Optional concurrent connection cap for `run` / `run_listener`.
    pub max_connections: Option<usize>,
}

impl ServerConfig {
    pub fn new(listen: Endpoint, psk: impl AsRef<[u8]>) -> Self {
        Self {
            listen,
            psk: psk.as_ref().to_vec(),
            user_keys: Vec::new(),
            users: Vec::new(),
            multi_user: false,
            obfs_mode: ObfsMode::None,
            dialer: None,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            connect_timeout: None,
            max_connections: None,
        }
    }
}

#[derive(Clone)]
pub struct SnellServer {
    config: Arc<ServerConfig>,
    users: Arc<UserStore>,
    dialer: Arc<dyn Dialer>,
    salt_cache: Arc<SaltReplayCache>,
    limiter: Option<Arc<Semaphore>>,
}

impl SnellServer {
    pub fn new(config: ServerConfig) -> Result<Self> {
        if config.psk.is_empty() {
            return Err(Error::MissingPsk);
        }
        let users = Arc::new(UserStore::new(
            &config.users,
            &config.user_keys,
            config.multi_user,
        )?);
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
            config: Arc::new(config),
            users,
            dialer,
            salt_cache: Arc::new(SaltReplayCache::new()),
            limiter,
        })
    }

    /// Atomically replaces the active multi-user list at runtime.
    ///
    /// Passing an empty list keeps multi-user mode active and rejects all
    /// subsequent connections (fail-closed) until users are added again.
    pub fn update_users(&self, users: Vec<SnellUser>) -> Result<()> {
        self.users.update(&users)
    }

    pub async fn run(&self) -> Result<()> {
        let listener = rose_core::bind_tcp_listener((
            self.config.listen.host.as_str(),
            self.config.listen.port,
        ))
        .await?;
        self.run_listener(listener).await
    }

    pub async fn run_listener(&self, listener: TcpListener) -> Result<()> {
        loop {
            let permit = match &self.limiter {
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

    /// Handles one accepted TCP connection, including any subsequent reused tunnels.
    pub async fn serve_connection(&self, client: TcpStream) -> Result<()> {
        configure_tcp_stream(&client);
        let peer = client.peer_addr().ok();
        let (reader, writer) = client.into_split();
        self.serve_stream(peer, reader, writer).await
    }

    /// Handles one Snell v4/v5 stream over any async transport (for example TLS,
    /// WebSocket, gRPC, XHTTP, HTTP/2, mKCP, QUIC, ShadowTLS, or Simple-Obfs).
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
        let (mut input, output) = obfs::wrap_halves(reader, writer, self.config.obfs_mode);
        let (reader, writer, first_record) = with_optional_timeout(
            self.config.handshake_timeout,
            async {
                let mut salt = [0; SALT_LEN];
                input.read_exact(&mut salt).await?;
                let mut reader = RecordReader::new(input, derive_aead(&self.config.psk, &salt)?);
                let Some(first_record) = reader.read_record().await? else {
                    return Err(Error::InvalidRequest);
                };
                // Check salt replay only after the first record decrypts cleanly.
                if self.salt_cache.check_and_add(&salt) {
                    return Err(Error::DuplicateSalt);
                }
                let writer = RecordWriter::new(output, &self.config.psk)?;
                Ok((reader, writer, first_record))
            },
        )
        .await?;
        session::serve(
            peer,
            reader,
            writer,
            Some(first_record),
            &self.users,
            Arc::clone(&self.dialer),
            ProtocolVersion::V5,
            MAX_PAYLOAD_LEN,
        )
        .await
    }
}
