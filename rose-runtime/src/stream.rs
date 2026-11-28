use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, ReadHalf, WriteHalf};

/// Supertrait for any type-erasable asynchronous bidirectional byte stream.
pub trait AsyncIo: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T> AsyncIo for T where T: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

/// Type-erased async stream passed across [`StreamTransport`](crate::StreamTransport),
/// [`StreamUpgrade`](crate::StreamUpgrade), and [`StreamProtocol`](crate::StreamProtocol) boundaries.
pub struct BoxedStream {
    inner: Box<dyn AsyncIo>,
}

impl BoxedStream {
    /// Wraps any `AsyncRead + AsyncWrite + Unpin + Send + 'static` stream.
    pub fn new<IO: AsyncIo>(io: IO) -> Self {
        Self {
            inner: Box::new(io),
        }
    }

    /// Splits this boxed stream into owned read and write halves.
    pub fn into_split(self) -> (ReadHalf<Self>, WriteHalf<Self>) {
        tokio::io::split(self)
    }
}

impl AsyncRead for BoxedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for BoxedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

/// Connection metadata propagated along a transport -> upgrade -> protocol pipeline.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StreamMeta {
    pub peer_addr: Option<SocketAddr>,
    pub local_addr: Option<SocketAddr>,
    pub server_name: Option<String>,
    pub alpn: Option<String>,
    pub transport: Option<&'static str>,
    pub user: Option<String>,
}

impl StreamMeta {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_peer(mut self, peer: Option<SocketAddr>) -> Self {
        self.peer_addr = peer;
        self
    }

    pub fn with_local(mut self, local: Option<SocketAddr>) -> Self {
        self.local_addr = local;
        self
    }

    pub fn with_transport(mut self, transport: &'static str) -> Self {
        self.transport = Some(transport);
        self
    }

    pub fn with_server_name(mut self, sni: Option<String>) -> Self {
        self.server_name = sni;
        self
    }

    pub fn with_alpn(mut self, alpn: Option<String>) -> Self {
        self.alpn = alpn;
        self
    }

    pub fn with_user(mut self, user: Option<String>) -> Self {
        self.user = user;
        self
    }
}
