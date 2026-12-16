use crate::policy::{Dialer, SessionContext};
use crate::{Destination, Error, Result};
use socket2::SockRef;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio::time::Instant;

/// Default kernel `SO_RCVBUF`/`SO_SNDBUF` target (2 MiB) for high-throughput
/// QUIC and outbound UDP relay sockets.
pub const DEFAULT_UDP_SOCKET_BUFFER_SIZE: usize = 2 * 1024 * 1024;

/// A UDP relay session with no datagram in either direction for this long ends
/// (Xray `connIdle` default).
pub const UDP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// After the client's uplink reaches EOF, replies are still relayed until the downlink
/// has been idle this long (Xray's `downlinkOnly` timer, slightly relaxed for slow
/// paths), instead of being cut off the instant the uplink closes.
pub const UDP_DOWNLINK_GRACE: Duration = Duration::from_secs(2);

/// Shared activity clock deciding when a UDP relay session is over: after
/// [`UDP_SESSION_IDLE_TIMEOUT`] of silence, or [`UDP_DOWNLINK_GRACE`] of downlink
/// silence once the uplink has finished.
pub struct UdpSessionTimer {
    start: Instant,
    last_ms: AtomicU64,
    uplink_done: AtomicBool,
    changed: Notify,
    idle: Duration,
    grace: Duration,
}

impl Default for UdpSessionTimer {
    fn default() -> Self {
        Self::new(UDP_SESSION_IDLE_TIMEOUT, UDP_DOWNLINK_GRACE)
    }
}

impl UdpSessionTimer {
    /// `grace` never exceeds `idle`, so a short configured idle timeout is honoured.
    pub fn new(idle: Duration, grace: Duration) -> Self {
        let grace = grace.min(idle);
        Self {
            start: Instant::now(),
            last_ms: AtomicU64::new(0),
            uplink_done: AtomicBool::new(false),
            changed: Notify::new(),
            idle,
            grace,
        }
    }

    /// Records traffic in either direction.
    pub fn touch(&self) {
        let ms = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_ms.fetch_max(ms, Ordering::Relaxed);
    }

    /// Marks the uplink as finished, switching to the short downlink grace period.
    pub fn finish_uplink(&self) {
        self.touch();
        self.uplink_done.store(true, Ordering::Release);
        self.changed.notify_one();
    }

    fn deadline(&self) -> Instant {
        let limit = if self.uplink_done.load(Ordering::Acquire) {
            self.grace
        } else {
            self.idle
        };
        self.start + Duration::from_millis(self.last_ms.load(Ordering::Relaxed)) + limit
    }

    /// Resolves once the session has expired.
    pub async fn expired(&self) {
        loop {
            let deadline = self.deadline();
            tokio::select! {
                () = tokio::time::sleep_until(deadline) => {
                    if self.deadline() <= Instant::now() {
                        return;
                    }
                }
                () = self.changed.notified() => {}
            }
        }
    }
}

/// Best-effort raises `SO_RCVBUF` and `SO_SNDBUF` on a Tokio [`UdpSocket`].
///
/// Errors (for example when OS `rmem_max`/`wmem_max` is lower than requested)
/// are intentionally ignored so binding always succeeds across environments.
pub fn configure_udp_socket(socket: &UdpSocket, buf_size: usize) {
    let sock = SockRef::from(socket);
    let _ = sock.set_recv_buffer_size(buf_size);
    let _ = sock.set_send_buffer_size(buf_size);
}

/// Best-effort raises `SO_RCVBUF` and `SO_SNDBUF` on a standard [`std::net::UdpSocket`].
pub fn configure_std_udp_socket(socket: &std::net::UdpSocket, buf_size: usize) {
    let sock = SockRef::from(socket);
    let _ = sock.set_recv_buffer_size(buf_size);
    let _ = sock.set_send_buffer_size(buf_size);
}

/// Async reader yielding discrete framed UDP datagrams (returning `Ok(None)` on EOF).
pub trait PacketReader: Send {
    fn read_packet(&mut self) -> impl Future<Output = Result<Option<Vec<u8>>>> + Send;
}

/// Async writer sending discrete framed UDP datagrams.
pub trait PacketWriter: Send {
    fn write_packet<'a>(
        &'a mut self,
        packet: &'a [u8],
    ) -> impl Future<Output = Result<()>> + Send + 'a;
}

/// Canonicalizes IPv4-mapped IPv6 addresses to IPv4.
/// Picks the first resolved address of a family this host can route, falling back to
/// the first one. On a single-stack server the resolver may list the other family
/// first, and datagrams sent there would fail with ENETUNREACH.
pub fn pick_routable(addresses: impl IntoIterator<Item = SocketAddr>) -> Option<SocketAddr> {
    let mut first = None;
    for address in addresses.into_iter().map(canonical_address) {
        if family_routable(address.is_ipv6()) {
            return Some(address);
        }
        first.get_or_insert(address);
    }
    first
}

/// How long a [`family_routable`] answer is reused. Routes come and go (DHCPv6, router
/// advertisements, VPNs), often only after this process started.
const FAMILY_ROUTE_TTL: Duration = Duration::from_secs(30);

/// Whether this host currently has a route for the address family: a UDP `connect` only
/// looks up the route and sends nothing.
fn family_routable(ipv6: bool) -> bool {
    static V4: RouteCache = RouteCache::new();
    static V6: RouteCache = RouteCache::new();
    let probe = |bind: &str, target: &str| {
        std::net::UdpSocket::bind(bind).and_then(|s| s.connect(target)).is_ok()
    };
    let now = std::time::Instant::now();
    if ipv6 {
        V6.get(now, || probe("[::]:0", "[2001:4860:4860::8888]:53"))
    } else {
        V4.get(now, || probe("0.0.0.0:0", "8.8.8.8:53"))
    }
}

/// A probe result reused for [`FAMILY_ROUTE_TTL`].
struct RouteCache(std::sync::Mutex<Option<(std::time::Instant, bool)>>);

impl RouteCache {
    const fn new() -> Self {
        Self(std::sync::Mutex::new(None))
    }

    fn get(&self, now: std::time::Instant, probe: impl FnOnce() -> bool) -> bool {
        let mut cached = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match *cached {
            Some((at, routable)) if now.saturating_duration_since(at) < FAMILY_ROUTE_TTL => {
                routable
            }
            _ => cached.insert((now, probe())).1,
        }
    }
}

pub fn canonical_address(address: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = address
        && let Some(ip) = v6.ip().to_ipv4_mapped()
    {
        return SocketAddr::new(ip.into(), v6.port());
    }
    address
}

/// Relays raw datagrams for a single fixed UDP destination (e.g. native VLESS
/// or VMess UDP `0x02` without `packetaddr`) using a connected Tokio `UdpSocket`.
pub async fn relay_single_destination<R, W>(
    destination: &Destination,
    max_packet: usize,
    context: &SessionContext,
    dialer: &dyn Dialer,
    mut reader: R,
    mut writer: W,
) -> Result<()>
where
    R: PacketReader,
    W: PacketWriter,
{
    let endpoint = destination.to_endpoint();
    let addresses = dialer.resolve_udp(context, &endpoint).await?;
    // Take the first address this host can route to: on a single-stack server the
    // resolver may list the other family first, and connecting fails with ENETUNREACH.
    let mut socket = None;
    let mut last_err = None;
    for target in addresses.into_iter().map(canonical_address) {
        let bind = match target.ip() {
            IpAddr::V4(_) => "0.0.0.0:0",
            IpAddr::V6(_) => "[::]:0",
        };
        let attempt = async {
            let sock = UdpSocket::bind(bind).await?;
            sock.connect(target).await?;
            Ok::<_, io::Error>(sock)
        };
        match attempt.await {
            Ok(sock) => {
                socket = Some(sock);
                break;
            }
            Err(err) => last_err = Some(err),
        }
    }
    let socket = match (socket, last_err) {
        (Some(sock), _) => sock,
        (None, Some(err)) => return Err(err.into()),
        (None, None) => return Err(Error::InvalidEndpoint(destination.to_string())),
    };

    let timer = UdpSessionTimer::default();
    let upload_fut = async {
        while let Some(payload) = reader.read_packet().await? {
            if payload.len() > max_packet {
                return Err(Error::PayloadTooLarge(payload.len()));
            }
            timer.touch();
            if let Ok(sent) = socket.send(&payload).await {
                crate::wait_udp_rate_limit(dialer.record_udp(context, sent as u64, 0)).await;
            }
        }
        // Keep relaying late replies; `timer` ends the session.
        timer.finish_uplink();
        std::future::pending::<()>().await;
        Ok::<(), Error>(())
    };

    let download_fut = async {
        let mut buf = vec![0u8; 1 << 16];
        loop {
            match socket.recv(&mut buf).await {
                Ok(len) => {
                    timer.touch();
                    if len <= max_packet {
                        crate::wait_udp_rate_limit(dialer.record_udp(context, 0, len as u64)).await;
                        writer.write_packet(&buf[..len]).await?;
                    }
                }
                Err(err) if is_ignorable_udp_error(&err) => continue,
                Err(err) => return Err(Error::Io(err)),
            }
        }
    };

    tokio::select! {
        res = upload_fut => res,
        res = download_fut => res,
        () = timer.expired() => Ok(()),
    }
}

/// Receive errors that do not end a UDP relay: ICMP-induced errors surfaced on the
/// socket (port unreachable on a connected socket shows up as `ConnectionRefused`,
/// Windows reports `ConnectionReset`, routes can flap) and interrupts.
pub(crate) fn is_ignorable_udp_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A family that gains a route after startup becomes usable without a restart.
    #[test]
    fn route_probe_is_repeated_after_its_ttl() {
        let cache = RouteCache::new();
        let start = std::time::Instant::now();
        assert!(!cache.get(start, || false));
        assert!(!cache.get(start + FAMILY_ROUTE_TTL / 2, || panic!("cached answer expected")));
        assert!(cache.get(start + FAMILY_ROUTE_TTL, || true));
    }
}
