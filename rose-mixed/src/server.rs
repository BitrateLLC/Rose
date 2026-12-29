use crate::{Dialer, Endpoint, Error, Result};
use rose_core::DefaultDialer;
use rose_http::{HttpProxyServer, HttpUser};
use rose_socks::{SocksServer, SocksUser};
use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

const VER_SOCKS4: u8 = 0x04;
const VER_SOCKS5: u8 = 0x05;

/// Shared credential accepted by both SOCKS5 (RFC 1929) and HTTP Basic auth.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MixedUser {
    pub username: String,
    pub password: String,
}

impl MixedUser {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
        }
    }
}

/// Configuration for [`MixedServer`].
#[derive(Clone)]
pub struct ServerConfig {
    pub listen: Endpoint,
    /// Shared user list. Empty allows unauthenticated access on SOCKS and HTTP.
    pub users: Vec<MixedUser>,
    /// Allow SOCKS4 / SOCKS4a when no users are configured (default: true).
    pub allow_socks4: bool,
    /// Optional built-in TLS 1.3 inbound termination (applied before sniffing).
    #[cfg(feature = "tls")]
    pub tls: Option<rose_core::TlsConfig>,
    /// Optional custom async dialer / destination policy hook.
    pub dialer: Option<Arc<dyn Dialer>>,
    /// Single overall timeout covering TLS handshake, first-byte sniff, and protocol handshake (default: 10s).
    pub handshake_timeout: Option<Duration>,
    /// Optional TCP connect timeout for the default dialer.
    pub connect_timeout: Option<Duration>,
    /// Upstream HTTP request/response timeout (default: 30s).
    pub upstream_timeout: Option<Duration>,
    /// Idle timeout for SOCKS5 `UDP ASSOCIATE` relays (default: 60s).
    pub udp_idle_timeout: Duration,
    /// Optional concurrent connection cap for `run` / `run_listener`.
    pub max_connections: Option<usize>,
}

impl ServerConfig {
    pub fn new(listen: Endpoint) -> Self {
        Self {
            listen,
            users: Vec::new(),
            allow_socks4: true,
            #[cfg(feature = "tls")]
            tls: None,
            dialer: None,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            connect_timeout: None,
            upstream_timeout: Some(DEFAULT_UPSTREAM_TIMEOUT),
            udp_idle_timeout: DEFAULT_UDP_IDLE_TIMEOUT,
            max_connections: None,
        }
    }

    pub fn with_users(mut self, users: Vec<MixedUser>) -> Self {
        self.users = users;
        self
    }

    #[cfg(feature = "tls")]
    pub fn with_tls(mut self, tls: rose_core::TlsConfig) -> Self {
        self.tls = Some(tls);
        self
    }
}

fn validate_users(users: &[MixedUser]) -> Result<()> {
    let mut seen = HashSet::with_capacity(users.len());
    for u in users {
        if u.username.is_empty()
            || u.username.len() > 255
            || u.password.is_empty()
            || u.password.len() > 255
            || u.username.contains(':')
        {
            return Err(Error::InvalidUserCredentials);
        }
        if !seen.insert(u.username.as_str()) {
            return Err(Error::DuplicateUser(u.username.clone()));
        }
    }
    Ok(())
}

struct ServerState {
    listen: Endpoint,
    socks: SocksServer,
    http: HttpProxyServer,
    #[cfg(feature = "tls")]
    tls: Option<rose_core::TlsConfig>,
    handshake_timeout: Option<Duration>,
    limiter: Option<Arc<Semaphore>>,
    update_lock: Mutex<()>,
}

/// Async Tokio Mixed inbound proxy server (SOCKS4/4a + SOCKS5 + HTTP/HTTPS).
#[derive(Clone)]
pub struct MixedServer {
    state: Arc<ServerState>,
}

impl MixedServer {
    pub fn new(config: ServerConfig) -> Result<Self> {
        #[cfg(feature = "tls")]
        if let Some(tls_cfg) = &config.tls {
            tls_cfg.validate()?;
        }
        validate_users(&config.users)?;

        let dialer: Arc<dyn Dialer> = config
            .dialer
            .clone()
            .unwrap_or_else(|| Arc::new(DefaultDialer::new(config.connect_timeout)));

        let socks_users: Vec<SocksUser> = config
            .users
            .iter()
            .map(|u| SocksUser::new(u.username.clone(), u.password.clone()))
            .collect();
        let http_users: Vec<HttpUser> = config
            .users
            .iter()
            .map(|u| HttpUser::new(u.username.clone(), u.password.clone()))
            .collect();

        let mut socks_cfg = rose_socks::ServerConfig::new(config.listen.clone());
        socks_cfg.users = socks_users;
        socks_cfg.allow_socks4 = config.allow_socks4;
        socks_cfg.dialer = Some(Arc::clone(&dialer));
        socks_cfg.handshake_timeout = config.handshake_timeout;
        socks_cfg.udp_idle_timeout = config.udp_idle_timeout;
        let socks = SocksServer::new(socks_cfg)?;

        let mut http_cfg = rose_http::ServerConfig::new(config.listen.clone());
        http_cfg.users = http_users;
        http_cfg.dialer = Some(dialer);
        http_cfg.handshake_timeout = config.handshake_timeout;
        http_cfg.upstream_timeout = config.upstream_timeout;
        let http = HttpProxyServer::new(http_cfg)?;

        let limiter = config
            .max_connections
            .map(|limit| Arc::new(Semaphore::new(limit.max(1))));

        Ok(Self {
            state: Arc::new(ServerState {
                listen: config.listen,
                socks,
                http,
                #[cfg(feature = "tls")]
                tls: config.tls,
                handshake_timeout: config.handshake_timeout,
                limiter,
                update_lock: Mutex::new(()),
            }),
        })
    }

    /// Atomically updates the user list for both SOCKS5 and HTTP handlers.
    pub fn update_users(&self, users: Vec<MixedUser>) -> Result<()> {
        validate_users(&users)?;
        let _guard = self
            .state
            .update_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let socks_users: Vec<SocksUser> = users
            .iter()
            .map(|u| SocksUser::new(u.username.clone(), u.password.clone()))
            .collect();
        let http_users: Vec<HttpUser> = users
            .into_iter()
            .map(|u| HttpUser::new(u.username, u.password))
            .collect();
        self.state.socks.update_users(socks_users)?;
        self.state.http.update_users(http_users)?;
        Ok(())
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
                Some(semaphore) => Some(Arc::new(
                    semaphore
                        .clone()
                        .acquire_owned()
                        .await
                        .map_err(|_| io::Error::other("connection limiter closed"))?,
                )),
                None => None,
            };
            let (stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => {
                    drop(permit);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let server = self.clone();
            tokio::spawn(async move {
                let _ = server.serve_connection_with_permit(stream, permit).await;
            });
        }
    }

    /// Serves a single accepted TCP connection (with optional TLS 1.3).
    pub async fn serve_connection(&self, client: TcpStream) -> Result<()> {
        let _ = client.set_nodelay(true);
        self.serve_connection_with_permit(client, None).await
    }

    async fn serve_connection_with_permit(
        &self,
        client: TcpStream,
        permit: Option<Arc<OwnedSemaphorePermit>>,
    ) -> Result<()> {
        let peer = client.peer_addr().ok();
        let local = client.local_addr().ok();
        let deadline = self.state.handshake_timeout.map(|d| Instant::now() + d);

        #[cfg(feature = "tls")]
        if let Some(tls_cfg) = &self.state.tls {
            let tls_stream = with_deadline(deadline, async {
                rose_core::tls::server_handshake(client, tls_cfg)
                    .await
                    .map_err(Error::from)
            })
            .await?;
            return self
                .serve_io_with_deadline(tls_stream, peer, local, permit, deadline)
                .await;
        }

        self.serve_tcp_with_deadline(client, peer, local, permit, deadline)
            .await
    }

    /// Serves a mixed SOCKS / HTTP session on a plain TCP connection whose addresses are
    /// already known (for example from a PROXY protocol header). Bulk data is relayed without
    /// copying it through user space.
    pub async fn serve_tcp(
        &self,
        client: TcpStream,
        peer: Option<SocketAddr>,
        local: Option<SocketAddr>,
    ) -> Result<()> {
        let deadline = self.state.handshake_timeout.map(|d| Instant::now() + d);
        self.serve_tcp_with_deadline(client, peer, local, None, deadline)
            .await
    }

    async fn serve_tcp_with_deadline(
        &self,
        client: TcpStream,
        peer: Option<SocketAddr>,
        local: Option<SocketAddr>,
        permit: Option<Arc<OwnedSemaphorePermit>>,
        deadline: Option<Instant>,
    ) -> Result<()> {
        // Only peeked, so the protocol server gets the untouched connection.
        let mut first = [0u8; 1];
        let peeked = with_deadline(deadline, async {
            client.peek(&mut first).await.map_err(Error::from)
        })
        .await?;
        if peeked == 0 {
            return Err(Error::Io(io::ErrorKind::UnexpectedEof.into()));
        }

        let remaining = remaining_until(deadline)?;
        match first[0] {
            VER_SOCKS4 | VER_SOCKS5 => {
                let _permit = permit;
                let (reader, writer) = client.into_split();
                self.state
                    .socks
                    .serve_halves(peer, local, reader, writer, remaining)
                    .await
                    .map_err(Error::from)
            }
            _ => self
                .state
                .http
                .serve_io_with_permit_and_timeout(client, peer, permit, remaining)
                .await
                .map_err(Error::from),
        }
    }

    /// Serves a mixed SOCKS / HTTP session over an arbitrary async stream.
    pub async fn serve_io<IO>(
        &self,
        io: IO,
        peer: Option<SocketAddr>,
        local: Option<SocketAddr>,
    ) -> Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let deadline = self.state.handshake_timeout.map(|d| Instant::now() + d);
        self.serve_io_with_deadline(io, peer, local, None, deadline)
            .await
    }

    async fn serve_io_with_deadline<IO>(
        &self,
        mut io: IO,
        peer: Option<SocketAddr>,
        local: Option<SocketAddr>,
        permit: Option<Arc<OwnedSemaphorePermit>>,
        deadline: Option<Instant>,
    ) -> Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut first = [0u8; 1];
        with_deadline(deadline, async {
            io.read_exact(&mut first).await.map_err(Error::from)
        })
        .await?;

        let prefixed = PrefixedStream {
            prefix: Some(first[0]),
            inner: io,
        };

        match first[0] {
            VER_SOCKS4 | VER_SOCKS5 => {
                let remaining = remaining_until(deadline)?;
                let _permit = permit;
                let (reader, writer) = tokio::io::split(prefixed);
                self.state
                    .socks
                    .serve_stream_with_timeout(peer, local, reader, writer, remaining)
                    .await
                    .map_err(Error::from)
            }
            _ => {
                let remaining = remaining_until(deadline)?;
                self.state
                    .http
                    .serve_io_with_permit_and_timeout(prefixed, peer, permit, remaining)
                    .await
                    .map_err(Error::from)
            }
        }
    }
}

fn remaining_until(deadline: Option<Instant>) -> Result<Option<Duration>> {
    match deadline {
        None => Ok(None),
        Some(dl) => {
            let now = Instant::now();
            if now >= dl {
                Err(Error::Io(io::Error::from(io::ErrorKind::TimedOut)))
            } else {
                Ok(Some(dl - now))
            }
        }
    }
}

async fn with_deadline<T, F>(deadline: Option<Instant>, fut: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    match remaining_until(deadline)? {
        Some(rem) => match tokio::time::timeout(rem, fut).await {
            Ok(res) => res,
            Err(_) => Err(Error::Io(io::Error::from(io::ErrorKind::TimedOut))),
        },
        None => fut.await,
    }
}

struct PrefixedStream<S> {
    prefix: Option<u8>,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(byte) = self.prefix.take() {
            if buf.remaining() == 0 {
                self.prefix = Some(byte);
                return Poll::Ready(Ok(()));
            }
            buf.put_slice(&[byte]);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
