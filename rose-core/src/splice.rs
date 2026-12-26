//! Zero-copy `splice(2)` relay for hops that are raw TCP on both sides, such as
//! `xtls-rprx-vision` once both peers have switched to direct copy.
//!
//! A layer hands its socket over through [`SpliceSource`] / [`SpliceSink`] only when it no
//! longer buffers any bytes of its own, so from then on the socket carries exactly the bytes the
//! layer would have produced or consumed. Metered target sockets keep their byte accounting,
//! per-user rate limits and revocation: they are applied on every splice, as
//! [`MeteredReadHalf`](crate::MeteredReadHalf) / [`MeteredWriteHalf`](crate::MeteredWriteHalf)
//! do for ordinary reads and writes.
//!
//! Only Linux and Android have `splice(2)`; elsewhere the relay keeps copying in user space.

use crate::policy::{SessionGuard, park_until_revoked, poll_rate_limit_gate, revoked_error};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

/// Bytes moved into a pipe per `splice(2)` call; the kernel caps it at the pipe capacity
/// (64 KiB unless it could be raised).
const SPLICE_CHUNK: usize = 1 << 18;
/// The same while a rate limit is in effect, so that it lets data through in small steps.
const LIMITED_SPLICE_CHUNK: usize = 1 << 16;

static SPLICED_BYTES: AtomicU64 = AtomicU64::new(0);

/// Total bytes this process has relayed through `splice(2)` (both directions).
pub fn spliced_bytes_total() -> u64 {
    SPLICED_BYTES.load(Ordering::Relaxed)
}

/// A raw TCP socket handed over for zero-copy relaying, with the traffic meter that
/// must observe the bytes moved through it.
pub struct SpliceEnd<'a> {
    pub(crate) stream: &'a TcpStream,
    pub(crate) meter: Option<&'a Arc<SessionGuard>>,
    /// End of a rate-limit delay armed before the hand-over.
    pub(crate) not_before: Option<tokio::time::Instant>,
}

impl<'a> SpliceEnd<'a> {
    /// An unmetered socket end.
    pub fn new(stream: &'a TcpStream) -> Self {
        Self {
            stream,
            meter: None,
            not_before: None,
        }
    }
}

/// A reader that can hand its raw socket over to `splice(2)`.
pub trait SpliceSource {
    /// Returns the socket to splice from, or `None` while this reader (or a layer below it)
    /// still frames, decrypts or buffers data. Once it returns `Some`, every later byte of
    /// this reader must come straight from that socket.
    fn splice_source(&self) -> Option<SpliceEnd<'_>>;
}

/// A writer that can hand its raw socket over to `splice(2)`.
pub trait SpliceSink {
    /// Returns the socket to splice into, or `None` while this writer (or a layer below it)
    /// still frames, encrypts or holds unwritten bytes. Once it returns `Some`, bytes written
    /// to the socket must be exactly what this writer would have sent.
    fn splice_sink(&self) -> Option<SpliceEnd<'_>>;
}

impl SpliceSource for OwnedReadHalf {
    fn splice_source(&self) -> Option<SpliceEnd<'_>> {
        Some(SpliceEnd::new(self.as_ref()))
    }
}

impl SpliceSink for OwnedWriteHalf {
    fn splice_sink(&self) -> Option<SpliceEnd<'_>> {
        Some(SpliceEnd::new(self.as_ref()))
    }
}

/// A stream half that is never a raw socket, for code that takes either kind.
pub struct Unspliced<T>(pub T);

impl<T> SpliceSource for Unspliced<T> {
    fn splice_source(&self) -> Option<SpliceEnd<'_>> {
        None
    }
}

impl<T> SpliceSink for Unspliced<T> {
    fn splice_sink(&self) -> Option<SpliceEnd<'_>> {
        None
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Unspliced<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Unspliced<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Finds the raw sockets of one relay direction, if both of its ends are raw right now.
pub(crate) type SpliceProbe<R, W> =
    for<'x> fn(&'x R, &'x W) -> Option<(SpliceEnd<'x>, SpliceEnd<'x>)>;

pub(crate) fn probe<'x, R: SpliceSource, W: SpliceSink>(
    reader: &'x R,
    writer: &'x W,
) -> Option<(SpliceEnd<'x>, SpliceEnd<'x>)> {
    if !sys::SUPPORTED {
        return None;
    }
    Some((reader.splice_source()?, writer.splice_sink()?))
}

pub(crate) enum SpliceOutcome {
    /// The source reached EOF and every byte reached the sink.
    Eof,
    /// The kernel refused to splice this socket before any byte moved; copy in user space.
    Unsupported,
}

/// Per-direction splice state: a pipe and the bytes currently held in it.
pub(crate) struct SpliceState {
    pipe: sys::Pipe,
    in_pipe: usize,
    moved: u64,
    eof: bool,
    /// A traffic meter has asked for a delay on this transfer.
    limited: bool,
    read_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    write_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl SpliceState {
    pub(crate) fn new() -> io::Result<Self> {
        Ok(Self {
            pipe: sys::Pipe::new()?,
            in_pipe: 0,
            moved: 0,
            eof: false,
            limited: false,
            read_sleep: None,
            write_sleep: None,
        })
    }

    pub(crate) fn has_pending(&self) -> bool {
        self.in_pipe > 0
    }

    /// Moves bytes from `src` to `dst` until the source reaches EOF. `written` is increased by
    /// the bytes delivered to `dst`, and `progress` is called after every successful splice.
    pub(crate) fn poll_transfer(
        &mut self,
        cx: &mut Context<'_>,
        src: &SpliceEnd<'_>,
        dst: &SpliceEnd<'_>,
        written: &mut u64,
        mut progress: impl FnMut(),
    ) -> Poll<io::Result<SpliceOutcome>> {
        loop {
            if let Some(err) = revoked_error(src.meter).or_else(|| revoked_error(dst.meter)) {
                return Poll::Ready(Err(err));
            }

            while self.in_pipe > 0 {
                adopt_delay(&mut self.write_sleep, dst.not_before);
                if poll_rate_limit_gate(&mut self.write_sleep, dst.meter, true, cx).is_pending() {
                    return park(src, dst, cx);
                }
                match dst.stream.poll_write_ready(cx) {
                    Poll::Pending => return park(src, dst, cx),
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(())) => {}
                }
                let res = dst.stream.try_io(Interest::WRITABLE, || {
                    sys::splice_out(&self.pipe, dst.stream, self.in_pipe)
                });
                match res {
                    Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Ok(n) => {
                        self.in_pipe -= n;
                        *written += n as u64;
                        SPLICED_BYTES.fetch_add(n as u64, Ordering::Relaxed);
                        progress();
                        if let Some(guard) = dst.meter {
                            guard.hook.on_uplink(n as u64);
                            let delay = guard.hook.reserve_uplink(n);
                            if !delay.is_zero() {
                                self.limited = true;
                                self.write_sleep = Some(Box::pin(tokio::time::sleep(delay)));
                            }
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                    Err(err) => return Poll::Ready(Err(err)),
                }
            }

            if self.eof {
                return Poll::Ready(Ok(SpliceOutcome::Eof));
            }

            adopt_delay(&mut self.read_sleep, src.not_before);
            if poll_rate_limit_gate(&mut self.read_sleep, src.meter, false, cx).is_pending() {
                return park(src, dst, cx);
            }
            match src.stream.poll_read_ready(cx) {
                Poll::Pending => return park(src, dst, cx),
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {}
            }
            let chunk = if self.limited { LIMITED_SPLICE_CHUNK } else { SPLICE_CHUNK };
            let res = src.stream.try_io(Interest::READABLE, || {
                sys::splice_in(src.stream, &self.pipe, chunk)
            });
            match res {
                Ok(0) => self.eof = true,
                Ok(n) => {
                    self.in_pipe = n;
                    self.moved += n as u64;
                    progress();
                    if let Some(guard) = src.meter {
                        guard.hook.on_downlink(n as u64);
                        let delay = guard.hook.reserve_downlink(n);
                        if !delay.is_zero() {
                            self.limited = true;
                            self.read_sleep = Some(Box::pin(tokio::time::sleep(delay)));
                        }
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) if self.moved == 0 && sys::is_unsupported(&err) => {
                    return Poll::Ready(Ok(SpliceOutcome::Unsupported));
                }
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
    }
}

/// Waits out a delay the metered half armed before handing its socket over. That half is no
/// longer polled, so its deadline stays fixed and is honoured at most once.
fn adopt_delay(
    slot: &mut Option<Pin<Box<tokio::time::Sleep>>>,
    not_before: Option<tokio::time::Instant>,
) {
    if slot.is_none()
        && let Some(deadline) = not_before
        && deadline > tokio::time::Instant::now()
    {
        *slot = Some(Box::pin(tokio::time::sleep_until(deadline)));
    }
}

/// Registers revocation wakers on both metered ends before returning `Pending`.
fn park<T>(src: &SpliceEnd<'_>, dst: &SpliceEnd<'_>, cx: &mut Context<'_>) -> Poll<io::Result<T>> {
    if let Poll::Ready(res) = park_until_revoked::<T>(src.meter, true, cx) {
        return Poll::Ready(res);
    }
    park_until_revoked(dst.meter, false, cx)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod sys {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use tokio::net::TcpStream;

    pub(super) const SUPPORTED: bool = true;

    pub(super) struct Pipe {
        read: OwnedFd,
        write: OwnedFd,
    }

    impl Pipe {
        pub(super) fn new() -> io::Result<Self> {
            let mut fds = [0 as libc::c_int; 2];
            // SAFETY: `fds` has room for the two descriptors `pipe2` writes.
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `pipe2` succeeded, so both descriptors are open and owned by us.
            let pipe = unsafe {
                Self {
                    read: OwnedFd::from_raw_fd(fds[0]),
                    write: OwnedFd::from_raw_fd(fds[1]),
                }
            };
            // Best effort: an unprivileged user may only have so much pipe capacity in total.
            // SAFETY: plain `fcntl` on a descriptor we own.
            unsafe {
                libc::fcntl(
                    pipe.write.as_raw_fd(),
                    libc::F_SETPIPE_SZ,
                    super::SPLICE_CHUNK as libc::c_int,
                );
            }
            Ok(pipe)
        }
    }

    /// Socket → pipe.
    pub(super) fn splice_in(src: &TcpStream, pipe: &Pipe, len: usize) -> io::Result<usize> {
        splice(src.as_raw_fd(), pipe.write.as_raw_fd(), len)
    }

    /// Pipe → socket.
    pub(super) fn splice_out(pipe: &Pipe, dst: &TcpStream, len: usize) -> io::Result<usize> {
        splice(pipe.read.as_raw_fd(), dst.as_raw_fd(), len)
    }

    fn splice(from: RawFd, to: RawFd, len: usize) -> io::Result<usize> {
        loop {
            // SAFETY: plain syscall on descriptors the caller keeps open; null offsets are
            // required for sockets and pipes.
            let n = unsafe {
                libc::splice(
                    from,
                    std::ptr::null_mut(),
                    to,
                    std::ptr::null_mut(),
                    len,
                    libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }

    pub(super) fn is_unsupported(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error(),
            Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
        )
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod sys {
    use std::io;
    use tokio::net::TcpStream;

    pub(super) const SUPPORTED: bool = false;

    pub(super) struct Pipe;

    impl Pipe {
        pub(super) fn new() -> io::Result<Self> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    pub(super) fn splice_in(_src: &TcpStream, _pipe: &Pipe, _len: usize) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(super) fn splice_out(_pipe: &Pipe, _dst: &TcpStream, _len: usize) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(super) fn is_unsupported(_err: &io::Error) -> bool {
        true
    }
}

#[cfg(test)]
#[path = "../tests/unit/splice.rs"]
mod tests;
