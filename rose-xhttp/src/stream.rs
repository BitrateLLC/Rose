use crate::config::XhttpMode;
use bytes::{Bytes, BytesMut};
use hyper::body::{Body, Frame};
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

const STREAM_BODY_CHUNK_SIZE: usize = 16 * 1024;

/// A logical bidirectional byte stream accepted by [`crate::XhttpServer`].
///
/// Implements [`AsyncRead`] and [`AsyncWrite`] and can be split with
/// [`XhttpStream::into_split`] for full-duplex proxying into upper-layer
/// protocols such as VLESS or VMess.
pub struct XhttpStream {
    reader: DuplexStream,
    writer: DuplexStream,
    remote_addr: SocketAddr,
    local_addr: SocketAddr,
    mode: XhttpMode,
    session_id: Option<String>,
}

/// Read half of an [`XhttpStream`].
pub struct XhttpReadHalf {
    reader: DuplexStream,
}

/// Write half of an [`XhttpStream`].
pub struct XhttpWriteHalf {
    writer: DuplexStream,
}

impl XhttpStream {
    pub(crate) fn new(
        reader: DuplexStream,
        writer: DuplexStream,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
        mode: XhttpMode,
        session_id: Option<String>,
    ) -> Self {
        Self {
            reader,
            writer,
            remote_addr,
            local_addr,
            mode,
            session_id,
        }
    }

    pub fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn mode(&self) -> XhttpMode {
        self.mode
    }

    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    pub fn into_split(self) -> (XhttpReadHalf, XhttpWriteHalf) {
        (
            XhttpReadHalf {
                reader: self.reader,
            },
            XhttpWriteHalf {
                writer: self.writer,
            },
        )
    }
}

impl AsyncRead for XhttpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for XhttpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

impl AsyncRead for XhttpReadHalf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for XhttpWriteHalf {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

/// Streaming HTTP response body backed by a Tokio [`DuplexStream`] with a
/// drop cleanup hook so session state is released immediately on disconnect.
pub(crate) struct DuplexBody {
    reader: DuplexStream,
    /// Reusable read buffer while data keeps coming: only the bytes handed out are re-zeroed.
    buf: BytesMut,
    on_drop: Option<Box<dyn FnOnce() + Send + 'static>>,
}

impl DuplexBody {
    pub(crate) fn new(
        reader: DuplexStream,
        on_drop: impl FnOnce() + Send + 'static,
    ) -> Self {
        Self {
            reader,
            buf: BytesMut::new(),
            on_drop: Some(Box::new(on_drop)),
        }
    }

    pub(crate) fn plain(reader: DuplexStream) -> Self {
        Self {
            reader,
            buf: BytesMut::new(),
            on_drop: None,
        }
    }
}

impl Drop for DuplexBody {
    fn drop(&mut self) {
        if let Some(callback) = self.on_drop.take() {
            callback();
        }
    }
}

impl Body for DuplexBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        let this = &mut *self;
        if this.buf.len() < STREAM_BODY_CHUNK_SIZE {
            this.buf.resize(STREAM_BODY_CHUNK_SIZE, 0);
        }
        let mut read_buf = ReadBuf::new(&mut this.buf[..STREAM_BODY_CHUNK_SIZE]);
        match Pin::new(&mut this.reader).poll_read(cx, &mut read_buf) {
            Poll::Pending => {
                // Sessions outlive the connection they carry by a while; an idle one must
                // not hold on to a full chunk.
                this.buf = BytesMut::new();
                Poll::Pending
            }
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                if n == 0 {
                    Poll::Ready(None)
                } else {
                    Poll::Ready(Some(Ok(Frame::data(this.buf.split_to(n).freeze()))))
                }
            }
            Poll::Ready(Err(_)) => Poll::Ready(None),
        }
    }
}

pub(crate) enum ResponseBody {
    Empty,
    Stream(DuplexBody),
}

impl Body for ResponseBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        match &mut *self {
            Self::Empty => Poll::Ready(None),
            Self::Stream(body) => Pin::new(body).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self, Self::Empty)
    }
}
