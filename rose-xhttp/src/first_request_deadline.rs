//! Local copy of `rose_core::FirstRequestDeadlineIo` (rose-core is an optional
//! dependency of this crate).

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Enforces an initial deadline until the first request has been dispatched (the caller
/// sets `first_request_seen`), covering protocol sniffing such as hyper's HTTP/1 vs
/// HTTP/2 preface detection, which has no timeout of its own. Without it, a client that
/// sends a byte or two and then stalls pins the connection forever.
pub(crate) struct FirstRequestDeadlineIo<IO> {
    inner: IO,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    first_request_seen: Arc<AtomicBool>,
}

impl<IO> FirstRequestDeadlineIo<IO> {
    pub(crate) fn new(
        inner: IO,
        timeout: Option<Duration>,
        first_request_seen: Arc<AtomicBool>,
    ) -> Self {
        Self {
            inner,
            deadline: timeout.map(|d| Box::pin(tokio::time::sleep(d))),
            first_request_seen,
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for FirstRequestDeadlineIo<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.deadline.is_some() && this.first_request_seen.load(Ordering::Acquire) {
            this.deadline = None;
        }
        // Check expiry up front too: a peer that keeps bytes flowing (e.g. a stream of
        // HTTP/2 control frames) never lets the read return Pending.
        if this
            .deadline
            .as_ref()
            .is_some_and(|sleep| sleep.deadline() <= tokio::time::Instant::now())
        {
            this.deadline = None;
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::TimedOut)));
        }
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(res) => Poll::Ready(res),
            Poll::Pending => {
                if this.deadline.is_some() {
                    if this.first_request_seen.load(Ordering::Acquire) {
                        this.deadline = None;
                    } else if let Some(sleep) = this.deadline.as_mut()
                        && sleep.as_mut().poll(cx).is_ready()
                    {
                        this.deadline = None;
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::TimedOut)));
                    }
                }
                Poll::Pending
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for FirstRequestDeadlineIo<IO> {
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
