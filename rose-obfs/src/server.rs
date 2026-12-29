use crate::http_obfs::{accept_http_obfs, HttpObfsStream};
use crate::tls_obfs::{accept_tls_obfs, TlsObfsStream};
use crate::{Endpoint, Error, Result};
use rose_core::with_optional_timeout;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_MAX_CONNECTIONS: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObfsMode {
    Http,
    Tls,
}

#[derive(Clone)]
pub struct ServerConfig {
    pub listen: Endpoint,
    pub mode: ObfsMode,
    pub handshake_timeout: Option<Duration>,
    pub max_connections: Option<usize>,
}

impl ServerConfig {
    pub fn new(listen: Endpoint, mode: ObfsMode) -> Self {
        Self {
            listen,
            mode,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            max_connections: Some(DEFAULT_MAX_CONNECTIONS),
        }
    }
}

enum ObfsStreamInner<IO> {
    Http(HttpObfsStream<IO>),
    Tls(TlsObfsStream<IO>),
}

/// Unwrapped bidirectional stream returned by [`ObfsServer`].
pub struct ObfsStream<IO = TcpStream> {
    inner: ObfsStreamInner<IO>,
    peer: Option<SocketAddr>,
}

impl<IO> ObfsStream<IO> {
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for ObfsStream<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.inner {
            ObfsStreamInner::Http(s) => Pin::new(s).poll_read(cx, buf),
            ObfsStreamInner::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for ObfsStream<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.inner {
            ObfsStreamInner::Http(s) => Pin::new(s).poll_write(cx, buf),
            ObfsStreamInner::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            ObfsStreamInner::Http(s) => Pin::new(s).poll_flush(cx),
            ObfsStreamInner::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            ObfsStreamInner::Http(s) => Pin::new(s).poll_shutdown(cx),
            ObfsStreamInner::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

struct ServerState {
    listen: Endpoint,
    mode: ObfsMode,
    handshake_timeout: Option<Duration>,
    limiter: Option<Arc<Semaphore>>,
}

/// Async Tokio `simple-obfs` (HTTP / TLS) server transport.
#[derive(Clone)]
pub struct ObfsServer {
    state: Arc<ServerState>,
}

impl ObfsServer {
    pub fn new(config: ServerConfig) -> Result<Self> {
        if config.max_connections == Some(0) {
            return Err(Error::InvalidConfig(
                "max_connections must be greater than zero".into(),
            ));
        }
        let limiter = config
            .max_connections
            .map(|limit| Arc::new(Semaphore::new(limit)));
        Ok(Self {
            state: Arc::new(ServerState {
                listen: config.listen,
                mode: config.mode,
                handshake_timeout: config.handshake_timeout,
                limiter,
            }),
        })
    }

    pub async fn run<F, Fut>(&self, handler: F) -> Result<()>
    where
        F: Fn(ObfsStream<TcpStream>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let listener = rose_core::bind_tcp_listener((
            self.state.listen.host.as_str(),
            self.state.listen.port,
        ))
        .await?;
        self.run_listener(listener, handler).await
    }

    pub async fn run_listener<F, Fut>(&self, listener: TcpListener, handler: F) -> Result<()>
    where
        F: Fn(ObfsStream<TcpStream>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let handler = Arc::new(handler);
        loop {
            let permit = match &self.state.limiter {
                Some(sem) => Some(
                    sem.clone()
                        .acquire_owned()
                        .await
                        .map_err(|_| io::Error::other("connection limiter closed"))?,
                ),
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
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let _permit = permit;
                if let Ok(obfs_stream) = server.accept_connection(stream).await {
                    handler(obfs_stream).await;
                }
            });
        }
    }

    pub async fn accept_connection(&self, stream: TcpStream) -> Result<ObfsStream<TcpStream>> {
        let _ = stream.set_nodelay(true);
        let peer = stream.peer_addr().ok();
        self.accept_stream(stream, peer).await
    }

    pub async fn accept_stream<IO>(
        &self,
        io: IO,
        peer: Option<SocketAddr>,
    ) -> Result<ObfsStream<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let inner = with_optional_timeout(self.state.handshake_timeout, async {
            match self.state.mode {
                ObfsMode::Http => Ok::<ObfsStreamInner<IO>, crate::Error>(
                    ObfsStreamInner::Http(accept_http_obfs(io).await?),
                ),
                ObfsMode::Tls => Ok(ObfsStreamInner::Tls(accept_tls_obfs(io).await?)),
            }
        })
        .await?;
        Ok(ObfsStream { inner, peer })
    }
}
