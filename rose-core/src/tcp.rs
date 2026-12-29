//! Shared TCP socket tuning (`TCP_NODELAY`, `SO_KEEPALIVE`, `SO_LINGER`) and
//! bidirectional relay helpers with inactivity idle and half-close grace timeouts.

use crate::splice::{self, SpliceOutcome, SpliceProbe, SpliceSink, SpliceSource, SpliceState};
use socket2::{SockRef, TcpKeepalive};
use std::cell::Cell;
use std::future::{poll_fn, Future};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};

/// Default TCP keepalive idle time before probes begin (matches sing-box / Xray best practices).
pub const DEFAULT_TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(120);
/// Default TCP keepalive probe interval.
pub const DEFAULT_TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// Default bidirectional TCP relay timeouts (aligned with Xray-core policy defaults).
pub const DEFAULT_RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub const DEFAULT_RELAY_UPLINK_ONLY_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEFAULT_RELAY_DOWNLINK_ONLY_TIMEOUT: Duration = Duration::from_secs(5);

/// Back-off applied by accept loops after a transient `accept()` error
/// (`ECONNABORTED`, `EMFILE`, `ENFILE`, `ENOBUFS`, ...) so a single failure never
/// tears down the listener.
pub const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// How long one connection attempt runs alone before the next address is tried alongside it
/// (RFC 8305 §8 "Connection Attempt Delay").
pub const CONNECT_ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// Upper bound on simultaneous attempts of one dial, so a name with many dead addresses
/// cannot tie up a socket for each of them.
const MAX_CONCURRENT_CONNECTS: usize = 4;

/// Bidirectional TCP relay inactivity & half-close grace timeouts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayTimeouts {
    /// Maximum time with zero traffic in either direction before closing the relay.
    pub idle: Duration,
    /// Grace period after downlink finishes (target closed) for uplink to drain.
    pub uplink_only: Duration,
    /// Grace period after uplink finishes (client closed) for downlink to drain.
    pub downlink_only: Duration,
}

impl Default for RelayTimeouts {
    fn default() -> Self {
        Self {
            idle: DEFAULT_RELAY_IDLE_TIMEOUT,
            uplink_only: DEFAULT_RELAY_UPLINK_ONLY_TIMEOUT,
            downlink_only: DEFAULT_RELAY_DOWNLINK_ONLY_TIMEOUT,
        }
    }
}

/// Applies `TCP_NODELAY` and OS-level `SO_KEEPALIVE` (`time = 120s`, `interval = 30s`)
/// to an accepted or dialed `TcpStream`.
pub fn configure_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock = SockRef::from(stream);
    let _ = sock.set_keepalive(true);
    let ka = TcpKeepalive::new()
        .with_time(DEFAULT_TCP_KEEPALIVE_IDLE)
        .with_interval(DEFAULT_TCP_KEEPALIVE_INTERVAL);
    let _ = sock.set_tcp_keepalive(&ka);
}

/// Resolves `host` and connects to the first of its addresses that answers.
///
/// Unlike `TcpStream::connect((host, port))`, which waits for each address in turn, an
/// address that silently drops packets (typically IPv6 on a host without a working IPv6
/// route) delays the connection by [`CONNECT_ATTEMPT_DELAY`] instead of using up the
/// caller's whole timeout.
pub async fn connect_tcp_host(host: &str, port: u16) -> io::Result<TcpStream> {
    let addrs = tokio::net::lookup_host((host, port)).await?.collect();
    connect_first(addrs, |addr| TcpStream::connect(addr))
        .await
        .unwrap_or_else(|| {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "could not resolve to any address",
            ))
        })
}

/// Runs `connect` over `addrs` in the staggered, family-alternating order of RFC 8305
/// ("Happy Eyeballs") and returns the first success, dropping the other attempts.
///
/// The next address starts when an attempt fails or [`CONNECT_ATTEMPT_DELAY`] passes. If
/// every attempt fails the last error is returned; `None` means `addrs` was empty. There is
/// no overall time limit: callers apply their own.
pub async fn connect_first<T, E, F, Fut>(
    addrs: Vec<SocketAddr>,
    mut connect: F,
) -> Option<std::result::Result<T, E>>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = std::result::Result<T, E>>,
{
    let mut queue = alternate_families(addrs).into_iter();
    let mut attempts: Vec<Pin<Box<Fut>>> = Vec::new();
    let mut last_err = None;
    loop {
        if attempts.len() < MAX_CONCURRENT_CONNECTS
            && let Some(addr) = queue.next()
        {
            attempts.push(Box::pin(connect(addr)));
        }
        if attempts.is_empty() {
            return last_err.map(Err);
        }
        let may_start_next = queue.len() > 0 && attempts.len() < MAX_CONCURRENT_CONNECTS;
        tokio::select! {
            biased;
            finished = poll_fn(|cx| poll_attempts(&mut attempts, cx)) => match finished {
                Ok(connected) => return Some(Ok(connected)),
                Err(err) => last_err = Some(err),
            },
            _ = tokio::time::sleep(CONNECT_ATTEMPT_DELAY), if may_start_next => {}
        }
    }
}

/// Polls every attempt, removing and returning the first one that has finished.
fn poll_attempts<Fut: Future>(
    attempts: &mut Vec<Pin<Box<Fut>>>,
    cx: &mut Context<'_>,
) -> Poll<Fut::Output> {
    for i in 0..attempts.len() {
        if let Poll::Ready(output) = attempts[i].as_mut().poll(cx) {
            drop(attempts.remove(i));
            return Poll::Ready(output);
        }
    }
    Poll::Pending
}

/// Alternates address families, keeping the resolver's first choice and its order within
/// each family.
fn alternate_families(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let first_is_v6 = addrs.first().is_some_and(SocketAddr::is_ipv6);
    let total = addrs.len();
    let (preferred, other): (Vec<_>, Vec<_>) =
        addrs.into_iter().partition(|a| a.is_ipv6() == first_is_v6);
    let (mut preferred, mut other) = (preferred.into_iter(), other.into_iter());
    let mut out = Vec::with_capacity(total);
    while out.len() < total {
        out.extend(preferred.next());
        out.extend(other.next());
    }
    out
}

/// Connections the kernel may queue on a listener until they are accepted; the system limit
/// (`net.core.somaxconn` on Linux) caps it.
const LISTEN_BACKLOG: i32 = 4096;

/// Binds a TCP listener with a queue of [`LISTEN_BACKLOG`] connections. The default of 128
/// overflows when many clients reconnect at once, and the kernel then resets some of them.
pub async fn bind_tcp_listener<A: ToSocketAddrs>(addr: A) -> io::Result<TcpListener> {
    let listener = TcpListener::bind(addr).await?;
    // A second `listen` only changes the queue length; the listener works without it.
    let _ = SockRef::from(&listener).listen(LISTEN_BACKLOG);
    Ok(listener)
}

/// Configures `SO_LINGER(0)` on `stream` so dropping it immediately sends TCP RST
/// (used by Shadowsocks-2022 SIP022 §3.1.4 on handshake authentication errors).
pub fn set_zero_linger(stream: &TcpStream) {
    let sock = SockRef::from(stream);
    let _ = sock.set_linger(Some(Duration::ZERO));
}

#[inline]
fn touch_activity(started_at: Instant, last_activity_ms: &AtomicU64) {
    last_activity_ms.store(started_at.elapsed().as_millis() as u64, Ordering::Relaxed);
}

/// Bytes one direction copies in user space before it may switch to `splice(2)`.
const SPLICE_AFTER: u64 = 64 * 1024;

/// Size of a relay buffer, and the most that is gathered into one write.
const RELAY_BUF_SIZE: usize = 64 * 1024;

thread_local! {
    /// The buffer relays on this thread read into. A relay keeps it only while the other side
    /// has not taken everything yet, so an idle connection costs no buffer memory.
    static SPARE_BUFFER: Cell<Option<Box<[u8]>>> = const { Cell::new(None) };
}

fn take_buffer() -> Box<[u8]> {
    SPARE_BUFFER
        .try_with(Cell::take)
        .ok()
        .flatten()
        .unwrap_or_else(|| vec![0u8; RELAY_BUF_SIZE].into_boxed_slice())
}

fn give_buffer(buffer: Box<[u8]>) {
    let _ = SPARE_BUFFER.try_with(|spare| spare.set(Some(buffer)));
}

/// Poll-based tracked stream copy (modeled on `tokio::io::copy`) that flushes
/// buffered writers whenever `reader` returns `Poll::Pending` or reaches EOF,
/// preventing deadlocks with buffered TLS/Vision/VMess chunk writers.
struct CopyTracked<'a, R, W> {
    reader: &'a mut R,
    writer: &'a mut W,
    started_at: Instant,
    last_activity_ms: &'a AtomicU64,
    /// Held only while it has unwritten bytes (`pos..cap`) or is being filled.
    buf: Option<Box<[u8]>>,
    pos: usize,
    cap: usize,
    need_flush: bool,
    read_done: bool,
    /// Failure seen while gathering, reported once the bytes read before it are delivered.
    read_error: Option<io::Error>,
    /// Gather reads that are ready at once into one write, instead of writing after every read.
    gather: bool,
    shutting_down: bool,
    total: u64,
    /// Set when both ends of this direction may turn into raw TCP sockets.
    splice_probe: Option<SpliceProbe<R, W>>,
    /// Pipe of an active `splice(2)` transfer.
    splice: Option<SpliceState>,
}

impl<'a, R, W> CopyTracked<'a, R, W> {
    fn new(
        reader: &'a mut R,
        writer: &'a mut W,
        started_at: Instant,
        last_activity_ms: &'a AtomicU64,
        gather: bool,
        splice_probe: Option<SpliceProbe<R, W>>,
    ) -> Self {
        Self {
            reader,
            writer,
            started_at,
            last_activity_ms,
            buf: None,
            pos: 0,
            cap: 0,
            need_flush: false,
            read_done: false,
            read_error: None,
            gather,
            shutting_down: false,
            total: 0,
            splice_probe,
            splice: None,
        }
    }
}

impl<R, W> CopyTracked<'_, R, W>
where
    W: AsyncWrite + Unpin,
{
    /// Relays through `splice(2)` once both ends are raw sockets and nothing is buffered here.
    ///
    /// `Ready(Ok(true))`: the source reached EOF and all bytes were delivered.
    /// `Ready(Ok(false))`: splicing does not apply (yet); continue with the user-space copy.
    fn poll_splice(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let Some(probe) = self.splice_probe else {
            return Poll::Ready(Ok(false));
        };
        if self.splice.is_none() {
            // A pipe costs two descriptors and a few system calls: not worth it for a request.
            if self.total < SPLICE_AFTER || probe(&*self.reader, &*self.writer).is_none() {
                return Poll::Ready(Ok(false));
            }
            // Bytes already handed to the writer must leave before the socket is used directly.
            if self.need_flush {
                ready!(Pin::new(&mut *self.writer).poll_flush(cx))?;
                self.need_flush = false;
            }
            match SpliceState::new() {
                Ok(state) => self.splice = Some(state),
                Err(_) => {
                    self.splice_probe = None;
                    return Poll::Ready(Ok(false));
                }
            }
        }

        let Self {
            reader,
            writer,
            started_at,
            last_activity_ms,
            total,
            splice: Some(state),
            ..
        } = self
        else {
            unreachable!("splice state was just created");
        };
        let Some((src, dst)) = probe(&**reader, &**writer) else {
            if state.has_pending() {
                return Poll::Ready(Err(io::Error::other(
                    "splice endpoint stopped being raw with bytes in flight",
                )));
            }
            self.splice = None;
            return Poll::Ready(Ok(false));
        };
        let (started_at, last_activity_ms) = (*started_at, *last_activity_ms);
        let outcome = ready!(state.poll_transfer(cx, &src, &dst, total, || {
            touch_activity(started_at, last_activity_ms)
        }))?;
        match outcome {
            SpliceOutcome::Eof => Poll::Ready(Ok(true)),
            SpliceOutcome::Unsupported => {
                self.splice = None;
                self.splice_probe = None;
                Poll::Ready(Ok(false))
            }
        }
    }
}

impl<R, W> CopyTracked<'_, R, W>
where
    R: AsyncRead + Unpin,
{
    /// Fills the empty buffer. When gathering, keeps reading for as long as the reader has data
    /// at hand, so the records of an encrypted stream leave in one write instead of one each.
    /// It never waits for more: `Pending` means nothing at all was read.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(err) = self.read_error.take() {
            return Poll::Ready(Err(err));
        }
        self.pos = 0;
        self.cap = 0;
        let buf = self.buf.get_or_insert_with(take_buffer);
        loop {
            let mut read_buf = ReadBuf::new(&mut buf[self.cap..]);
            match Pin::new(&mut *self.reader).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let n = read_buf.filled().len();
                    if n == 0 {
                        self.read_done = true;
                        return Poll::Ready(Ok(()));
                    }
                    self.cap += n;
                    touch_activity(self.started_at, self.last_activity_ms);
                }
                Poll::Ready(Err(err)) if self.cap == 0 => return Poll::Ready(Err(err)),
                Poll::Ready(Err(err)) => {
                    self.read_error = Some(err);
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending if self.cap == 0 => return Poll::Pending,
                Poll::Pending => return Poll::Ready(Ok(())),
            }
            if !self.gather || self.cap == buf.len() {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl<R, W> Future for CopyTracked<'_, R, W>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    type Output = io::Result<u64>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let result = this.poll_copy(cx);
        if this.pos == this.cap
            && let Some(buffer) = this.buf.take()
        {
            give_buffer(buffer);
        }
        result
    }
}

impl<R, W> CopyTracked<'_, R, W>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    fn poll_copy(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<u64>> {
        let this = self;
        if this.shutting_down {
            let _ = ready!(Pin::new(&mut *this.writer).poll_shutdown(cx));
            return Poll::Ready(Ok(this.total));
        }

        loop {
            if this.pos == this.cap && !this.read_done && ready!(this.poll_splice(cx))? {
                this.read_done = true;
            }
            if this.pos == this.cap && !this.read_done {
                match this.poll_fill(cx) {
                    Poll::Ready(res) => res?,
                    Poll::Pending => {
                        if this.need_flush {
                            ready!(Pin::new(&mut *this.writer).poll_flush(cx))?;
                            this.need_flush = false;
                            touch_activity(this.started_at, this.last_activity_ms);
                        }
                        return Poll::Pending;
                    }
                }
            }

            while this.pos < this.cap
                && let Some(buf) = &this.buf
            {
                let n = ready!(Pin::new(&mut *this.writer)
                    .poll_write(cx, &buf[this.pos..this.cap]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero byte into writer",
                    )));
                }
                this.pos += n;
                this.total += n as u64;
                this.need_flush = true;
                touch_activity(this.started_at, this.last_activity_ms);
            }

            if this.pos == this.cap && this.read_done {
                if this.need_flush {
                    ready!(Pin::new(&mut *this.writer).poll_flush(cx))?;
                    this.need_flush = false;
                }
                this.shutting_down = true;
                let _ = ready!(Pin::new(&mut *this.writer).poll_shutdown(cx));
                return Poll::Ready(Ok(this.total));
            }
        }
    }
}

/// Relays traffic bidirectionally between `(client_read, client_write)` and
/// `(target_read, target_write)` with activity-based idle and half-close timeouts.
///
/// Half-close timeouts (`downlink_only` / `uplink_only`) act as shortened
/// inactivity thresholds refreshed on every read/write/flush, so active
/// half-closed transfers (e.g. HTTP/1.0, `nc`, `git`, large downloads) are
/// never truncated while bytes keep flowing. Any I/O or protocol error in
/// either direction aborts the relay immediately and returns `Err(e)`.
pub async fn relay_tcp_with_timeouts<CR, CW, TR, TW>(
    client_read: CR,
    client_write: CW,
    target_read: TR,
    target_write: TW,
    timeouts: RelayTimeouts,
) -> io::Result<()>
where
    CR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    TR: AsyncRead + Unpin,
    TW: AsyncWrite + Unpin,
{
    relay_tcp_inner(
        client_read,
        client_write,
        target_read,
        target_write,
        timeouts,
        None,
        None,
    )
    .await
}

/// [`relay_tcp_with_timeouts`] that switches each direction to zero-copy `splice(2)` as soon
/// as both of its ends hand over raw TCP sockets (see [`SpliceSource`] / [`SpliceSink`]), for
/// example once `xtls-rprx-vision` reaches direct copy. The two directions switch
/// independently. Metered target halves keep their byte accounting, rate limits and
/// revocation. Where `splice(2)` is unavailable the relay keeps copying in user space.
pub async fn relay_tcp_with_splice<CR, CW, TR, TW>(
    client_read: CR,
    client_write: CW,
    target_read: TR,
    target_write: TW,
    timeouts: RelayTimeouts,
) -> io::Result<()>
where
    CR: AsyncRead + SpliceSource + Unpin,
    CW: AsyncWrite + SpliceSink + Unpin,
    TR: AsyncRead + SpliceSource + Unpin,
    TW: AsyncWrite + SpliceSink + Unpin,
{
    relay_tcp_inner(
        client_read,
        client_write,
        target_read,
        target_write,
        timeouts,
        Some(splice::probe::<CR, TW>),
        Some(splice::probe::<TR, CW>),
    )
    .await
}

async fn relay_tcp_inner<CR, CW, TR, TW>(
    mut client_read: CR,
    mut client_write: CW,
    mut target_read: TR,
    mut target_write: TW,
    timeouts: RelayTimeouts,
    upload_splice: Option<SpliceProbe<CR, TW>>,
    download_splice: Option<SpliceProbe<TR, CW>>,
) -> io::Result<()>
where
    CR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    TR: AsyncRead + Unpin,
    TW: AsyncWrite + Unpin,
{
    // The upload writes to a raw socket, where fewer and larger writes are cheaper, so it
    // gathers. The download is already read from a raw socket in large pieces, and its writer
    // frames what it is given, so it passes every read on as it came. The buffer fits several
    // full 16,406-byte TLS 1.3 records (also preventing record-straddling in VLESS Vision
    // padding).
    let started_at = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));

    let up_activity = Arc::clone(&last_activity_ms);
    let down_activity = Arc::clone(&last_activity_ms);

    let upload = CopyTracked::new(
        &mut client_read,
        &mut target_write,
        started_at,
        &up_activity,
        true,
        upload_splice,
    );
    let download = CopyTracked::new(
        &mut target_read,
        &mut client_write,
        started_at,
        &down_activity,
        false,
        download_splice,
    );

    tokio::pin!(upload);
    tokio::pin!(download);

    let mut upload_done = false;
    let mut download_done = false;

    loop {
        if upload_done && download_done {
            break;
        }

        let active_timeout = if upload_done && !download_done {
            timeouts.downlink_only
        } else if download_done && !upload_done {
            timeouts.uplink_only
        } else {
            timeouts.idle
        };
        let active_ms = active_timeout.as_millis() as u64;

        let now_elapsed = started_at.elapsed().as_millis() as u64;
        let last_ms = last_activity_ms.load(Ordering::Relaxed);
        let since_activity = now_elapsed.saturating_sub(last_ms);
        if since_activity >= active_ms {
            break;
        }
        let remaining = Duration::from_millis(active_ms.saturating_sub(since_activity));
        let timer = tokio::time::sleep(remaining.max(Duration::from_millis(20)));
        tokio::pin!(timer);

        tokio::select! {
            res = &mut upload, if !upload_done => {
                res?;
                upload_done = true;
                touch_activity(started_at, &last_activity_ms);
            }
            res = &mut download, if !download_done => {
                res?;
                download_done = true;
                touch_activity(started_at, &last_activity_ms);
            }
            _ = &mut timer => {
                let elapsed_since_activity = started_at
                    .elapsed()
                    .as_millis()
                    .saturating_sub(last_activity_ms.load(Ordering::Relaxed) as u128);
                if elapsed_since_activity >= active_ms as u128 {
                    break;
                }
            }
        }
    }

    Ok(())
}

/// Convenience wrapper for bidirectional relay on two unsplit `AsyncRead + AsyncWrite` streams.
pub async fn relay_bidirectional_with_timeouts<A, B>(
    a: A,
    b: B,
    timeouts: RelayTimeouts,
) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);
    relay_tcp_with_timeouts(ar, aw, br, bw, timeouts).await
}

/// Enforces an initial deadline until the first request has been dispatched (the caller
/// sets `first_request_seen`), covering protocol sniffing such as hyper's HTTP/1 vs
/// HTTP/2 preface detection, which has no timeout of its own. Without it, a client that
/// sends a byte or two and then stalls pins the connection forever.
pub struct FirstRequestDeadlineIo<IO> {
    inner: IO,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    first_request_seen: Arc<std::sync::atomic::AtomicBool>,
}

impl<IO> FirstRequestDeadlineIo<IO> {
    pub fn new(
        inner: IO,
        timeout: Option<Duration>,
        first_request_seen: Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        Self {
            inner,
            deadline: timeout.map(|d| Box::pin(tokio::time::sleep(d))),
            first_request_seen,
        }
    }

    pub fn into_inner(self) -> IO {
        self.inner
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A peer that never lets the read go Pending must still hit the deadline.
    #[tokio::test]
    async fn first_request_deadline_fires_under_continuous_input() {
        let seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut io = FirstRequestDeadlineIo::new(
            tokio::io::repeat(0),
            Some(Duration::from_millis(50)),
            seen,
        );
        let mut buf = [0u8; 64];
        let res = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Err(e) = io.read(&mut buf).await {
                    return e.kind();
                }
            }
        })
        .await;
        assert_eq!(res, Ok(io::ErrorKind::TimedOut));
    }

    /// Simulates a buffered writer (like TlsWriter/VisionWriter/ChunkWriter) that
    /// accepts bytes in `poll_write` into an internal buffer and only drains to
    /// the underlying sink on `poll_flush` / `poll_shutdown`.
    struct BufferedSink<W> {
        inner: W,
        buf: Vec<u8>,
    }

    impl<W> BufferedSink<W> {
        fn new(inner: W) -> Self {
            Self {
                inner,
                buf: Vec::new(),
            }
        }
    }

    impl<W: AsyncWrite + Unpin> AsyncWrite for BufferedSink<W> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.buf.extend_from_slice(data);
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            while !this.buf.is_empty() {
                let n = ready!(Pin::new(&mut this.inner).poll_write(cx, &this.buf))?;
                this.buf.drain(..n);
            }
            Pin::new(&mut this.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            ready!(self.as_mut().poll_flush(cx))?;
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn relay_flushes_buffered_writer_when_reader_pending() {
        let (mut client, c_srv) = tokio::io::duplex(4096);
        let (t_srv, mut target) = tokio::io::duplex(4096);
        let (cr, cw) = tokio::io::split(c_srv);
        let (tr, tw) = tokio::io::split(t_srv);
        let buffered_cw = BufferedSink::new(cw);

        let relay = tokio::spawn(relay_tcp_with_timeouts(
            cr,
            buffered_cw,
            tr,
            tw,
            RelayTimeouts::default(),
        ));

        target.write_all(b"ping-from-target").await.unwrap();
        let mut got = [0u8; 16];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut got))
            .await
            .expect("buffered writer must flush without waiting for EOF or idle timeout")
            .unwrap();
        assert_eq!(&got, b"ping-from-target");

        drop(client);
        drop(target);
        relay.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn relay_does_not_truncate_active_half_closed_download() {
        let (mut client, c_srv) = tokio::io::duplex(4096);
        let (t_srv, mut target) = tokio::io::duplex(4096);
        let (cr, cw) = tokio::io::split(c_srv);
        let (tr, tw) = tokio::io::split(t_srv);

        let timeouts = RelayTimeouts {
            idle: Duration::from_secs(5),
            uplink_only: Duration::from_millis(120),
            downlink_only: Duration::from_millis(120),
        };
        let relay = tokio::spawn(relay_tcp_with_timeouts(cr, cw, tr, tw, timeouts));

        // Client immediately half-closes its write side (HTTP/1.0 / nc style).
        client.shutdown().await.unwrap();
        let mut drain = [0u8; 16];
        assert_eq!(target.read(&mut drain).await.unwrap(), 0);

        // Target streams 6 chunks spaced 50ms apart (total 300ms > 120ms downlink_only).
        let sender = tokio::spawn(async move {
            for i in 0u8..6 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                target.write_all(&[i; 16]).await.unwrap();
            }
            target.shutdown().await.unwrap();
        });

        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        sender.await.unwrap();
        relay.await.unwrap().unwrap();
        assert_eq!(received.len(), 6 * 16);
    }

    #[tokio::test]
    async fn relay_propagates_io_error_immediately() {
        struct FailingReader;
        impl AsyncRead for FailingReader {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "aead decrypt error",
                )))
            }
        }

        let (_c, cw) = tokio::io::duplex(1024);
        let (tr, tw) = tokio::io::duplex(1024);
        let started = Instant::now();
        let err = relay_tcp_with_timeouts(
            FailingReader,
            cw,
            tr,
            tw,
            RelayTimeouts {
                idle: Duration::from_secs(60),
                uplink_only: Duration::from_secs(10),
                downlink_only: Duration::from_secs(10),
            },
        )
        .await
        .expect_err("relay must propagate reader errors immediately");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    /// Hands out one step per read, like a stream of decrypted records.
    struct ScriptedReader(std::collections::VecDeque<Step>);

    enum Step {
        Data(usize),
        Pending,
        Fail,
    }

    impl AsyncRead for ScriptedReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.0.pop_front() {
                None => Poll::Ready(Ok(())),
                Some(Step::Pending) => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                Some(Step::Fail) => Poll::Ready(Err(io::ErrorKind::InvalidData.into())),
                Some(Step::Data(len)) => {
                    let n = len.min(buf.remaining());
                    buf.put_slice(&vec![n as u8; n]);
                    if n < len {
                        self.0.push_front(Step::Data(len - n));
                    }
                    Poll::Ready(Ok(()))
                }
            }
        }
    }

    /// Records the size of every write.
    #[derive(Clone, Default)]
    struct WriteSizes(Arc<std::sync::Mutex<Vec<usize>>>);

    impl AsyncWrite for WriteSizes {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.lock().unwrap().push(data.len());
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    async fn upload_write_sizes(steps: Vec<Step>) -> (io::Result<()>, Vec<usize>) {
        let sizes = WriteSizes::default();
        let result = relay_tcp_with_timeouts(
            ScriptedReader(steps.into()),
            tokio::io::sink(),
            tokio::io::empty(),
            sizes.clone(),
            RelayTimeouts::default(),
        )
        .await;
        let sizes = sizes.0.lock().unwrap().clone();
        (result, sizes)
    }

    #[tokio::test]
    async fn upload_gathers_ready_records_but_never_waits_for_more() {
        const RECORD: usize = 16 * 1024;
        // Six records at hand: one full 64 KiB write, then the rest.
        let bulk = (0..6).map(|_| Step::Data(RECORD)).collect();
        let (result, sizes) = upload_write_sizes(bulk).await;
        result.unwrap();
        assert_eq!(sizes, [4 * RECORD, 2 * RECORD]);

        // A small message goes out as soon as the reader has nothing else.
        let chat = vec![Step::Data(100), Step::Pending, Step::Data(200), Step::Data(300)];
        let (result, sizes) = upload_write_sizes(chat).await;
        result.unwrap();
        assert_eq!(sizes, [100, 500]);
    }

    #[tokio::test]
    async fn upload_delivers_gathered_bytes_before_reporting_a_read_error() {
        let steps = vec![Step::Data(100), Step::Data(200), Step::Fail];
        let (result, sizes) = upload_write_sizes(steps).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(sizes, [300]);
    }
}

#[cfg(test)]
mod connect_tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::net::TcpListener;

    fn addrs(list: &[&str]) -> Vec<SocketAddr> {
        list.iter().map(|a| a.parse().unwrap()).collect()
    }

    /// Nothing is accepted here, so every connection has to fit in the kernel's queue. One that
    /// does not is retried after a second at the earliest.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn listener_queues_a_burst_of_connections() {
        const BURST: usize = 300;
        let limit = std::fs::read_to_string("/proc/sys/net/core/somaxconn").unwrap();
        if limit.trim().parse::<usize>().unwrap() < BURST {
            return;
        }
        let listener = bind_tcp_listener("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut queued = Vec::new();
        for i in 0..BURST {
            let connect = tokio::time::timeout(Duration::from_millis(900), TcpStream::connect(addr));
            queued.push(connect.await.unwrap_or_else(|_| panic!("connection {i} waits")).unwrap());
        }
    }

    #[test]
    fn families_alternate_from_the_resolvers_first_choice() {
        assert_eq!(
            alternate_families(addrs(&["[::1]:1", "[::2]:1", "[::3]:1", "1.1.1.1:1", "2.2.2.2:1"])),
            addrs(&["[::1]:1", "1.1.1.1:1", "[::2]:1", "2.2.2.2:1", "[::3]:1"]),
        );
        assert_eq!(
            alternate_families(addrs(&["1.1.1.1:1", "2.2.2.2:1", "[::1]:1"])),
            addrs(&["1.1.1.1:1", "[::1]:1", "2.2.2.2:1"]),
        );
        assert!(alternate_families(Vec::new()).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn black_holed_ipv6_only_costs_the_attempt_delay() {
        let started = tokio::time::Instant::now();
        let got = connect_first(
            addrs(&["[2001:db8::1]:443", "[2001:db8::2]:443", "192.0.2.1:443"]),
            |addr| async move {
                if addr.is_ipv6() {
                    std::future::pending::<()>().await;
                }
                Ok::<_, io::Error>(addr)
            },
        )
        .await;
        assert_eq!(got.unwrap().unwrap(), addrs(&["192.0.2.1:443"])[0]);
        assert!(started.elapsed() < CONNECT_ATTEMPT_DELAY * 2);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_first_address_still_wins_when_it_answers_first() {
        let got = connect_first(addrs(&["[2001:db8::1]:443", "192.0.2.1:443"]), |addr| async move {
            let delay = if addr.is_ipv6() { 300 } else { 5_000 };
            tokio::time::sleep(Duration::from_millis(delay)).await;
            Ok::<_, io::Error>(addr)
        })
        .await;
        assert!(got.unwrap().unwrap().is_ipv6());
    }

    #[tokio::test(start_paused = true)]
    async fn healthy_first_address_is_the_only_one_dialed() {
        let dialed = Mutex::new(0);
        let got = connect_first(addrs(&["192.0.2.1:1", "192.0.2.2:1"]), |addr| {
            *dialed.lock().unwrap() += 1;
            async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                Ok::<_, io::Error>(addr)
            }
        })
        .await;
        assert_eq!(got.unwrap().unwrap(), addrs(&["192.0.2.1:1"])[0]);
        assert_eq!(*dialed.lock().unwrap(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn failures_move_on_at_once_and_the_last_error_is_returned() {
        let started = tokio::time::Instant::now();
        let got = connect_first(addrs(&["192.0.2.1:1", "192.0.2.2:2", "192.0.2.3:3"]), |addr| {
            async move { Err::<(), _>(addr.port()) }
        })
        .await;
        assert_eq!(got, Some(Err(3)));
        assert_eq!(started.elapsed(), Duration::ZERO);

        let none = connect_first(Vec::new(), |_| async { Ok::<(), ()>(()) }).await;
        assert_eq!(none, None);
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_attempts_are_capped() {
        let dialed = Mutex::new(0);
        let list = (1..=20).map(|p| SocketAddr::from(([192, 0, 2, 1], p))).collect();
        let race = connect_first(list, |_| {
            *dialed.lock().unwrap() += 1;
            std::future::pending::<std::result::Result<(), ()>>()
        });
        assert!(tokio::time::timeout(Duration::from_secs(60), race).await.is_err());
        assert_eq!(*dialed.lock().unwrap(), MAX_CONCURRENT_CONNECTS);
    }

    #[tokio::test]
    async fn connects_to_literal_and_named_hosts() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        for host in ["127.0.0.1", "localhost"] {
            let stream = connect_tcp_host(host, port).await.unwrap();
            assert_eq!(stream.peer_addr().unwrap().port(), port);
        }
    }
}
