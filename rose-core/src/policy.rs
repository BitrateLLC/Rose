use crate::{Endpoint, Error, Result};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;

/// Heap-allocated `Send` future alias used by object-safe [`Dialer`] hooks.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Context passed to [`Dialer`] hooks for each logical request.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SessionContext {
    pub peer: Option<SocketAddr>,
    pub user: Option<String>,
}

/// Optional per-session telemetry and bandwidth-limiting hook attached to
/// outbound streams by [`Dialer::open_session`].
///
/// Kept free of any panel/billing logic so protocol crates remain pure.
pub trait TrafficHook: Send + Sync {
    /// Records `bytes` uploaded from the client toward the remote target.
    fn on_uplink(&self, bytes: u64);

    /// Records `bytes` downloaded from the remote target toward the client.
    fn on_downlink(&self, bytes: u64);

    /// Optional uplink rate-limit delay to apply after transmitting `bytes`.
    fn reserve_uplink(&self, _bytes: usize) -> Duration {
        Duration::ZERO
    }

    /// Optional downlink rate-limit delay to apply after receiving `bytes`.
    fn reserve_downlink(&self, _bytes: usize) -> Duration {
        Duration::ZERO
    }

    /// Called exactly once when the logical session closes (both halves dropped
    /// or outbound dial fails).
    fn on_close(&self) {}
}

struct SessionGuard {
    hook: Arc<dyn TrafficHook>,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.hook.on_close();
    }
}

/// Wrapper around [`TcpStream`] carrying an optional [`TrafficHook`] for
/// per-session byte accounting, connection lifecycle tracking, and rate limiting.
///
/// When `hook` is `None`, reads and writes forward directly to `TcpStream` with
/// zero atomic overhead.
pub struct MeteredTcpStream {
    inner: TcpStream,
    guard: Option<Arc<SessionGuard>>,
    read_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    write_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl MeteredTcpStream {
    pub fn new(inner: TcpStream, hook: Option<Arc<dyn TrafficHook>>) -> Self {
        Self {
            inner,
            guard: hook.map(|hook| Arc::new(SessionGuard { hook })),
            read_sleep: None,
            write_sleep: None,
        }
    }

    fn from_guard(inner: TcpStream, guard: Option<Arc<SessionGuard>>) -> Self {
        Self {
            inner,
            guard,
            read_sleep: None,
            write_sleep: None,
        }
    }

    pub fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        self.inner.set_nodelay(nodelay)
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.inner.peer_addr()
    }

    pub fn into_inner(self) -> TcpStream {
        self.inner
    }

    pub fn into_split(self) -> (MeteredReadHalf, MeteredWriteHalf) {
        let (r, w) = self.inner.into_split();
        let r_guard = self.guard.clone();
        let w_guard = self.guard;
        (
            MeteredReadHalf {
                inner: r,
                guard: r_guard,
                sleep: self.read_sleep,
            },
            MeteredWriteHalf {
                inner: w,
                guard: w_guard,
                sleep: self.write_sleep,
            },
        )
    }
}

fn poll_rate_limit_gate(
    sleep_slot: &mut Option<Pin<Box<tokio::time::Sleep>>>,
    guard: Option<&Arc<SessionGuard>>,
    is_uplink: bool,
    cx: &mut Context<'_>,
) -> Poll<()> {
    loop {
        if let Some(sleep) = sleep_slot {
            match sleep.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => *sleep_slot = None,
            }
        }
        let Some(guard) = guard else {
            return Poll::Ready(());
        };
        let delay = if is_uplink {
            guard.hook.reserve_uplink(0)
        } else {
            guard.hook.reserve_downlink(0)
        };
        if delay.is_zero() {
            return Poll::Ready(());
        }
        *sleep_slot = Some(Box::pin(tokio::time::sleep(delay)));
    }
}

impl AsyncRead for MeteredTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if poll_rate_limit_gate(&mut this.read_sleep, this.guard.as_ref(), false, cx).is_pending() {
            return Poll::Pending;
        }
        let before = buf.filled().len();
        let res = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let n = buf.filled().len().saturating_sub(before);
            if n > 0
                && let Some(guard) = &this.guard
            {
                guard.hook.on_downlink(n as u64);
                let delay = guard.hook.reserve_downlink(n);
                if !delay.is_zero() {
                    this.read_sleep = Some(Box::pin(tokio::time::sleep(delay)));
                }
            }
        }
        res
    }
}

impl AsyncWrite for MeteredTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if poll_rate_limit_gate(&mut this.write_sleep, this.guard.as_ref(), true, cx).is_pending() {
            return Poll::Pending;
        }
        let res = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res
            && *n > 0
            && let Some(guard) = &this.guard
        {
            guard.hook.on_uplink(*n as u64);
            let delay = guard.hook.reserve_uplink(*n);
            if !delay.is_zero() {
                this.write_sleep = Some(Box::pin(tokio::time::sleep(delay)));
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Owned read half of a [`MeteredTcpStream`].
pub struct MeteredReadHalf {
    inner: OwnedReadHalf,
    guard: Option<Arc<SessionGuard>>,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl AsyncRead for MeteredReadHalf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if poll_rate_limit_gate(&mut this.sleep, this.guard.as_ref(), false, cx).is_pending() {
            return Poll::Pending;
        }
        let before = buf.filled().len();
        let res = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let n = buf.filled().len().saturating_sub(before);
            if n > 0
                && let Some(guard) = &this.guard
            {
                guard.hook.on_downlink(n as u64);
                let delay = guard.hook.reserve_downlink(n);
                if !delay.is_zero() {
                    this.sleep = Some(Box::pin(tokio::time::sleep(delay)));
                }
            }
        }
        res
    }
}

/// Owned write half of a [`MeteredTcpStream`].
pub struct MeteredWriteHalf {
    inner: OwnedWriteHalf,
    guard: Option<Arc<SessionGuard>>,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl AsyncWrite for MeteredWriteHalf {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if poll_rate_limit_gate(&mut this.sleep, this.guard.as_ref(), true, cx).is_pending() {
            return Poll::Pending;
        }
        let res = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res
            && *n > 0
            && let Some(guard) = &this.guard
        {
            guard.hook.on_uplink(*n as u64);
            let delay = guard.hook.reserve_uplink(*n);
            if !delay.is_zero() {
                this.sleep = Some(Box::pin(tokio::time::sleep(delay)));
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Async outbound dialer and destination policy hook.
///
/// Implement this trait to enforce destination ACLs (for example blocking
/// private IPs), apply custom DNS resolution, enforce device/bandwidth limits,
/// or attach socket options and traffic telemetry.
pub trait Dialer: Send + Sync {
    fn connect_tcp<'a>(
        &'a self,
        context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, Result<TcpStream>>;

    /// Optional pre-connect session hook returning a [`TrafficHook`] for
    /// byte accounting, online IP tracking, device limits, and rate limiting.
    ///
    /// Returning `Err(Error::PolicyDenied(...))` rejects the session before dialing.
    fn open_session(&self, _context: &SessionContext) -> Result<Option<Arc<dyn TrafficHook>>> {
        Ok(None)
    }

    /// Connects to `destination` and attaches the optional [`TrafficHook`]
    /// returned by [`Dialer::open_session`].
    fn connect_tcp_metered<'a>(
        &'a self,
        context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, Result<MeteredTcpStream>> {
        Box::pin(async move {
            let guard = self
                .open_session(context)?
                .map(|hook| Arc::new(SessionGuard { hook }));
            let stream = self.connect_tcp(context, destination).await?;
            Ok(MeteredTcpStream::from_guard(stream, guard))
        })
    }

    /// Records UDP uplink/downlink byte counts for `context` (default: no-op).
    fn record_udp(&self, _context: &SessionContext, _up_bytes: u64, _down_bytes: u64) {}

    fn resolve_udp<'a>(
        &'a self,
        _context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, Result<Vec<SocketAddr>>> {
        Box::pin(async move {
            let trimmed = destination
                .host
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']');
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                return Ok(vec![SocketAddr::new(ip, destination.port)]);
            }
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((destination.host.as_str(), destination.port))
                    .await?
                    .collect();
            if addrs.is_empty() {
                return Err(Error::InvalidEndpoint(destination.to_string()));
            }
            Ok(addrs)
        })
    }
}

impl<T: Dialer + ?Sized> Dialer for Arc<T> {
    fn connect_tcp<'a>(
        &'a self,
        context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, Result<TcpStream>> {
        (**self).connect_tcp(context, destination)
    }

    fn open_session(&self, context: &SessionContext) -> Result<Option<Arc<dyn TrafficHook>>> {
        (**self).open_session(context)
    }

    fn connect_tcp_metered<'a>(
        &'a self,
        context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, Result<MeteredTcpStream>> {
        (**self).connect_tcp_metered(context, destination)
    }

    fn record_udp(&self, context: &SessionContext, up_bytes: u64, down_bytes: u64) {
        (**self).record_udp(context, up_bytes, down_bytes)
    }

    fn resolve_udp<'a>(
        &'a self,
        context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, Result<Vec<SocketAddr>>> {
        (**self).resolve_udp(context, destination)
    }
}

/// Default [`Dialer`] backed by `tokio::net::TcpStream` and `tokio::net::lookup_host`.
pub struct DefaultDialer {
    connect_timeout: Option<Duration>,
}

impl DefaultDialer {
    pub fn new(connect_timeout: Option<Duration>) -> Self {
        Self { connect_timeout }
    }
}

impl Dialer for DefaultDialer {
    fn connect_tcp<'a>(
        &'a self,
        _context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, Result<TcpStream>> {
        let timeout = self.connect_timeout;
        Box::pin(async move {
            let fut = TcpStream::connect((destination.host.as_str(), destination.port));
            let stream = match timeout {
                Some(duration) => match tokio::time::timeout(duration, fut).await {
                    Ok(result) => result?,
                    Err(_) => return Err(io::Error::from(io::ErrorKind::TimedOut).into()),
                },
                None => fut.await?,
            };
            crate::tcp::configure_tcp_stream(&stream);
            Ok(stream)
        })
    }
}

/// Runs `future` with an optional timeout, mapping expiry to `ErrorKind::TimedOut`.
pub async fn with_optional_timeout<T, E, F>(
    timeout: Option<Duration>,
    future: F,
) -> std::result::Result<T, E>
where
    E: From<io::Error>,
    F: Future<Output = std::result::Result<T, E>>,
{
    match timeout {
        Some(duration) => match tokio::time::timeout(duration, future).await {
            Ok(result) => result,
            Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut).into()),
        },
        None => future.await,
    }
}
