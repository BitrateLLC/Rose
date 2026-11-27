use bytes::{Buf, Bytes};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

const CHANNEL_CAPACITY: usize = 64;
const MAX_OUTBOUND_CHUNK: usize = 64 * 1024;
const MAX_CONSECUTIVE_EMPTY_FRAMES: usize = 16;

pub(crate) struct ChannelBody {
    rx: mpsc::Receiver<Bytes>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
        }
    }
}

/// Bidirectional HTTP/2 (`h2` / `h2c`) streaming transport connection.
pub struct H2Stream {
    reader: H2Reader,
    writer: H2Writer,
    peer: Option<SocketAddr>,
    path: String,
    host: Option<String>,
}

pub struct H2Reader {
    rx: mpsc::Receiver<io::Result<Bytes>>,
    buf: Bytes,
    eof: bool,
}

pub struct H2Writer {
    tx: Option<mpsc::Sender<Bytes>>,
    reserve: Option<
        Pin<
            Box<
                dyn Future<
                        Output = std::result::Result<
                            mpsc::OwnedPermit<Bytes>,
                            mpsc::error::SendError<()>,
                        >,
                    > + Send,
            >,
        >,
    >,
}

impl H2Stream {
    pub(crate) fn new(
        mut incoming: Incoming,
        peer: Option<SocketAddr>,
        path: String,
        host: Option<String>,
    ) -> (Self, ChannelBody) {
        let (in_tx, in_rx) = mpsc::channel::<io::Result<Bytes>>(CHANNEL_CAPACITY);
        let (out_tx, out_rx) = mpsc::channel::<Bytes>(CHANNEL_CAPACITY);

        tokio::spawn(async move {
            let mut empty_frames = 0usize;
            loop {
                tokio::select! {
                    biased;
                    _ = in_tx.closed() => {
                        // Reader dropped early: stop polling Incoming immediately to release H2 stream slot.
                        break;
                    }
                    next = incoming.frame() => {
                        let Some(frame_res) = next else { break };
                        match frame_res {
                            Ok(frame) => {
                                if let Ok(data) = frame.into_data() {
                                    if data.is_empty() {
                                        empty_frames += 1;
                                        if empty_frames > MAX_CONSECUTIVE_EMPTY_FRAMES {
                                            let _ = in_tx
                                                .send(Err(io::Error::new(
                                                    io::ErrorKind::InvalidData,
                                                    "too many consecutive empty HTTP/2 DATA frames",
                                                )))
                                                .await;
                                            break;
                                        }
                                        continue;
                                    }
                                    empty_frames = 0;
                                    if in_tx.send(Ok(data)).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Err(err) => {
                                let _ = in_tx.send(Err(io::Error::other(err.to_string()))).await;
                                break;
                            }
                        }
                    }
                }
            }
        });

        let stream = Self {
            reader: H2Reader {
                rx: in_rx,
                buf: Bytes::new(),
                eof: false,
            },
            writer: H2Writer {
                tx: Some(out_tx),
                reserve: None,
            },
            peer,
            path,
            host,
        };
        (stream, ChannelBody { rx: out_rx })
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }

    pub fn into_split(self) -> (H2Reader, H2Writer) {
        (self.reader, self.writer)
    }
}

impl AsyncRead for H2Reader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.buf.is_empty() {
            let take = self.buf.len().min(buf.remaining());
            buf.put_slice(&self.buf[..take]);
            self.buf.advance(take);
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(Err(err))) => {
                self.eof = true;
                Poll::Ready(Err(err))
            }
            Poll::Ready(Some(Ok(bytes))) => {
                let take = bytes.len().min(buf.remaining());
                buf.put_slice(&bytes[..take]);
                if take < bytes.len() {
                    self.buf = bytes.slice(take..);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for H2Writer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(tx) = self.tx.clone() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "h2 writer shut down",
            )));
        };
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(MAX_OUTBOUND_CHUNK);
        if let Some(fut) = self.reserve.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(permit)) => {
                    self.reserve = None;
                    permit.send(Bytes::copy_from_slice(&buf[..n]));
                    return Poll::Ready(Ok(n));
                }
                Poll::Ready(Err(_)) => {
                    self.reserve = None;
                    self.tx = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "h2 stream closed",
                    )));
                }
            }
        }
        match tx.clone().try_reserve_owned() {
            Ok(permit) => {
                permit.send(Bytes::copy_from_slice(&buf[..n]));
                Poll::Ready(Ok(n))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.tx = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "h2 stream closed",
                )))
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                let mut fut = Box::pin(tx.reserve_owned());
                match fut.as_mut().poll(cx) {
                    Poll::Pending => {
                        self.reserve = Some(fut);
                        Poll::Pending
                    }
                    Poll::Ready(Ok(permit)) => {
                        permit.send(Bytes::copy_from_slice(&buf[..n]));
                        Poll::Ready(Ok(n))
                    }
                    Poll::Ready(Err(_)) => {
                        self.tx = None;
                        Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "h2 stream closed",
                        )))
                    }
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Dropping `tx` immediately closes the ChannelBody cleanly without blocking on a full channel.
        self.reserve = None;
        self.tx = None;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for H2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for H2Stream {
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
