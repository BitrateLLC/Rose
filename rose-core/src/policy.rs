use crate::{Endpoint, Error, Result};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;
use tokio::net::TcpStream;

/// Heap-allocated `Send` future alias used by object-safe [`Dialer`] hooks.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Context passed to [`Dialer`] hooks for each logical request.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SessionContext {
    pub peer: Option<SocketAddr>,
    pub user: Option<String>,
}

/// Async outbound dialer and destination policy hook.
///
/// Implement this trait to enforce destination ACLs (for example blocking
/// private IPs), apply custom DNS resolution, or attach socket options.
pub trait Dialer: Send + Sync {
    fn connect_tcp<'a>(
        &'a self,
        context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, Result<TcpStream>>;

    fn resolve_udp<'a>(
        &'a self,
        _context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, Result<Vec<SocketAddr>>> {
        Box::pin(async move {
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

impl<T: Dialer + ?Sized> Dialer for std::sync::Arc<T> {
    fn connect_tcp<'a>(
        &'a self,
        context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, Result<TcpStream>> {
        (**self).connect_tcp(context, destination)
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
            match timeout {
                Some(duration) => match tokio::time::timeout(duration, fut).await {
                    Ok(result) => Ok(result?),
                    Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut).into()),
                },
                None => Ok(fut.await?),
            }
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
