use crate::{Address, Destination, Dialer, Endpoint, Error, Result, SessionContext};
#[cfg(feature = "tls")]
use rose_core::with_optional_timeout;
use rose_core::{DefaultDialer, SpliceSink, SpliceSource, Unspliced};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Semaphore};

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_MAX_UDP_SESSIONS: usize = 4096;
const MAX_CONCURRENT_UDP_CREATES: usize = 64;
const UDP_SESSION_QUEUE_CAP: usize = 64;
const UDP_REAP_INTERVAL: Duration = Duration::from_secs(10);

/// Configuration for [`DokodemoServer`].
#[derive(Clone)]
pub struct ServerConfig {
    pub listen: Endpoint,
    /// Fixed target host override (IP or domain).
    pub override_address: Option<Address>,
    /// Fixed target port override.
    pub override_port: Option<u16>,
    /// Per-local-port target mapping (matches Xray-core `portMap`).
    pub port_map: HashMap<u16, Destination>,
    /// Optional built-in TLS 1.3 inbound termination.
    #[cfg(feature = "tls")]
    pub tls: Option<rose_core::TlsConfig>,
    /// When `tls` is enabled and the client sends a TLS SNI, route to
    /// `(Address::Domain(sni), port)` (matches Xray-core `followRedirect` SNI).
    #[cfg(feature = "tls")]
    pub follow_sni: bool,
    /// Optional custom async dialer / destination policy hook.
    pub dialer: Option<Arc<dyn Dialer>>,
    /// Optional timeout for TLS handshake (default: 10s).
    pub handshake_timeout: Option<Duration>,
    /// Optional TCP connect timeout for the default dialer.
    pub connect_timeout: Option<Duration>,
    /// Idle timeout for UDP NAT forwarding sessions (default: 60s; must be > 0).
    pub udp_idle_timeout: Duration,
    /// Maximum active UDP NAT sessions (default: 4096).
    pub max_udp_sessions: usize,
    /// Optional concurrent TCP connection cap for `run` / `run_listener`.
    pub max_connections: Option<usize>,
    /// Prepends a PROXY protocol v2 header to every forwarded TCP connection so
    /// the target learns the real client address (TCP only; UDP is forwarded as-is).
    pub send_proxy_protocol: bool,
}

impl ServerConfig {
    pub fn new(listen: Endpoint) -> Self {
        Self {
            listen,
            override_address: None,
            override_port: None,
            port_map: HashMap::new(),
            #[cfg(feature = "tls")]
            tls: None,
            #[cfg(feature = "tls")]
            follow_sni: false,
            dialer: None,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            connect_timeout: None,
            udp_idle_timeout: DEFAULT_UDP_IDLE_TIMEOUT,
            max_udp_sessions: DEFAULT_MAX_UDP_SESSIONS,
            max_connections: None,
            send_proxy_protocol: false,
        }
    }

    pub fn with_target(mut self, address: Address, port: u16) -> Self {
        self.override_address = Some(address);
        self.override_port = Some(port);
        self
    }

    pub fn with_port_map(mut self, port_map: HashMap<u16, Destination>) -> Self {
        self.port_map = port_map;
        self
    }

    #[cfg(feature = "tls")]
    pub fn with_tls(mut self, tls: rose_core::TlsConfig) -> Self {
        self.tls = Some(tls);
        self
    }
}

struct ServerState {
    listen: Endpoint,
    override_address: Option<Address>,
    override_port: Option<u16>,
    port_map: HashMap<u16, Destination>,
    #[cfg(feature = "tls")]
    tls: Option<rose_core::TlsConfig>,
    #[cfg(feature = "tls")]
    follow_sni: bool,
    dialer: Arc<dyn Dialer>,
    #[cfg(feature = "tls")]
    handshake_timeout: Option<Duration>,
    udp_idle_timeout: Duration,
    max_udp_sessions: usize,
    limiter: Option<Arc<Semaphore>>,
    send_proxy_protocol: bool,
}

/// Async Tokio Dokodemo-Door / Direct TCP & UDP forwarding inbound server.
#[derive(Clone)]
pub struct DokodemoServer {
    state: Arc<ServerState>,
}

impl DokodemoServer {
    pub fn new(config: ServerConfig) -> Result<Self> {
        #[cfg(feature = "tls")]
        if let Some(tls_cfg) = &config.tls {
            tls_cfg.validate()?;
        }
        if config.override_port == Some(0) {
            return Err(Error::InvalidPort);
        }
        if let Some(Address::Domain(d)) = &config.override_address
            && !is_valid_host_domain(d)
        {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid override_address domain",
            )));
        }
        if config.udp_idle_timeout.is_zero() {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "udp_idle_timeout must be non-zero",
            )));
        }
        for dest in config.port_map.values() {
            if dest.port == 0 {
                return Err(Error::InvalidPort);
            }
            if let Address::Domain(d) = &dest.address
                && !is_valid_host_domain(d)
            {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid port_map domain",
                )));
            }
        }
        let dialer: Arc<dyn Dialer> = config
            .dialer
            .clone()
            .unwrap_or_else(|| Arc::new(DefaultDialer::new(config.connect_timeout)));
        let limiter = config
            .max_connections
            .map(|limit| Arc::new(Semaphore::new(limit.max(1))));

        Ok(Self {
            state: Arc::new(ServerState {
                listen: config.listen,
                override_address: config.override_address,
                override_port: config.override_port,
                port_map: config.port_map,
                #[cfg(feature = "tls")]
                tls: config.tls,
                #[cfg(feature = "tls")]
                follow_sni: config.follow_sni,
                dialer,
                #[cfg(feature = "tls")]
                handshake_timeout: config.handshake_timeout,
                udp_idle_timeout: config.udp_idle_timeout,
                max_udp_sessions: config.max_udp_sessions.max(1),
                limiter,
                send_proxy_protocol: config.send_proxy_protocol,
            }),
        })
    }

    /// Runs the TCP forwarding listener.
    pub async fn run(&self) -> Result<()> {
        let listener = rose_core::bind_tcp_listener((
            self.state.listen.host.as_str(),
            self.state.listen.port,
        ))
        .await?;
        self.run_listener(listener).await
    }

    /// Runs TCP forwarding over an already-bound [`TcpListener`].
    pub async fn run_listener(&self, listener: TcpListener) -> Result<()> {
        loop {
            let permit = match &self.state.limiter {
                Some(semaphore) => Some(
                    semaphore
                        .clone()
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
            tokio::spawn(async move {
                let _permit = permit;
                let _ = server.serve_connection(stream).await;
            });
        }
    }

    /// Serves one accepted TCP connection.
    pub async fn serve_connection(&self, client: TcpStream) -> Result<()> {
        rose_core::configure_tcp_stream(&client);
        let peer = client.peer_addr().ok();
        let local = client.local_addr().ok();

        #[cfg(feature = "tls")]
        if let Some(tls_cfg) = &self.state.tls {
            let tls_stream = with_optional_timeout(self.state.handshake_timeout, async {
                rose_core::tls::server_handshake(client, tls_cfg)
                    .await
                    .map_err(Error::from)
            })
            .await?;
            let sni = if self.state.follow_sni {
                tls_stream.server_name().map(ToOwned::to_owned)
            } else {
                None
            };
            let dest = self.resolve_destination(local, sni.as_deref())?;
            let (reader, writer) = tls_stream.split();
            return self
                .forward_tcp(peer, local, dest, Unspliced(reader), Unspliced(writer))
                .await;
        }

        self.serve_tcp(client, peer, local).await
    }

    /// Forwards one plain TCP connection whose addresses are already known (for example from
    /// a PROXY protocol header), without copying bulk data through user space.
    pub async fn serve_tcp(
        &self,
        client: TcpStream,
        peer: Option<SocketAddr>,
        local: Option<SocketAddr>,
    ) -> Result<()> {
        let dest = self.resolve_destination(local, None)?;
        let (reader, writer) = client.into_split();
        self.forward_tcp(peer, local, dest, reader, writer).await
    }

    /// Serves one TCP forwarding stream over an arbitrary async pair.
    pub async fn serve_stream<R, W>(
        &self,
        peer: Option<SocketAddr>,
        local: Option<SocketAddr>,
        reader: R,
        writer: W,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        let dest = self.resolve_destination(local, None)?;
        self.forward_tcp(peer, local, dest, Unspliced(reader), Unspliced(writer))
            .await
    }

    fn resolve_destination(
        &self,
        local: Option<SocketAddr>,
        sni: Option<&str>,
    ) -> Result<Destination> {
        if let Some(local_addr) = local
            && let Some(mapped) = self.state.port_map.get(&local_addr.port())
        {
            return Ok(mapped.clone());
        }

        let port = self
            .state
            .override_port
            .or_else(|| local.map(|a| a.port()))
            .filter(|&p| p != 0)
            .ok_or(Error::NoDestination)?;

        if let Some(host) = sni
            && is_valid_host_domain(host)
        {
            return Ok(Destination::new(Address::Domain(host.to_string()), port));
        }

        if let Some(addr) = &self.state.override_address {
            return Ok(Destination::new(addr.clone(), port));
        }

        Err(Error::NoDestination)
    }

    async fn forward_tcp<R, W>(
        &self,
        peer: Option<SocketAddr>,
        local: Option<SocketAddr>,
        destination: Destination,
        reader: R,
        writer: W,
    ) -> Result<()>
    where
        R: AsyncRead + SpliceSource + Unpin + Send,
        W: AsyncWrite + SpliceSink + Unpin + Send,
    {
        let ctx = SessionContext { peer, user: None };
        let endpoint = destination.to_endpoint();
        let upstream = self.state.dialer.connect_tcp_metered(&ctx, &endpoint).await?;
        let _ = upstream.set_nodelay(true);
        let (up_r, mut up_w) = upstream.into_split();
        if self.state.send_proxy_protocol
            && let Some(source) = peer
        {
            let local = local
                .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
            up_w.write_all(&rose_core::encode_proxy_v2(source, local)).await?;
        }
        relay_tcp(reader, writer, up_r, up_w).await;
        Ok(())
    }

    /// Runs the UDP forwarding listener.
    pub async fn run_udp(&self) -> Result<()> {
        let socket =
            UdpSocket::bind((self.state.listen.host.as_str(), self.state.listen.port)).await?;
        self.serve_udp_socket(Arc::new(socket)).await
    }

    /// Serves UDP forwarding over an already-bound [`UdpSocket`].
    pub async fn serve_udp_socket(&self, socket: Arc<UdpSocket>) -> Result<()> {
        let local = socket.local_addr().ok();
        let dest = self.resolve_destination(local, None)?;

        let sessions: Arc<Mutex<UdpNatTable>> = Arc::new(Mutex::new(UdpNatTable {
            closed: false,
            next_gen: 1,
            entries: HashMap::new(),
        }));
        // RAII guard ensures all NAT tasks/sockets are aborted even if this Future is cancelled.
        let _cleanup = UdpNatCleanup(Arc::clone(&sessions));
        let create_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_UDP_CREATES));

        let mut reap_interval = tokio::time::interval(
            UDP_REAP_INTERVAL.min(self.state.udp_idle_timeout.max(Duration::from_secs(1))),
        );
        reap_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let mut buf = vec![0u8; 65535];
        loop {
            tokio::select! {
                _ = reap_interval.tick() => {
                    reap_idle_sessions(&sessions, self.state.udp_idle_timeout);
                }
                recv = socket.recv_from(&mut buf) => {
                    let (n, raw_client_addr) = match recv {
                        Ok(pair) => pair,
                        Err(err) if is_transient_udp_error(&err) => continue,
                        Err(err) => return Err(Error::Io(err)),
                    };
                    let client_addr = canonicalize_socket_addr(raw_client_addr);
                    let payload = buf[..n].to_vec();

                    // Fast path: deliver in-order to existing per-client session worker without spawning
                    let existing_tx = {
                        let mut table = sessions
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        if let Some(entry) = table.entries.get_mut(&client_addr) {
                            entry.last_active = Instant::now();
                            Some(entry.tx.clone())
                        } else {
                            None
                        }
                    };
                    if let Some(tx) = existing_tx {
                        let _ = tx.try_send(payload);
                        continue;
                    }

                    // Check capacity BEFORE spawning DNS/socket creation
                    {
                        let table = sessions
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        if table.closed || table.entries.len() >= self.state.max_udp_sessions {
                            continue;
                        }
                    }
                    let Ok(permit) = create_sem.clone().try_acquire_owned() else {
                        continue;
                    };

                    // Reserve session slot immediately so concurrent packets for the same client reuse one worker
                    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(UDP_SESSION_QUEUE_CAP);
                    let _ = tx.try_send(payload);
                    let generation = {
                        let mut table = sessions
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        if table.closed {
                            continue;
                        }
                        if let Some(existing) = table.entries.get_mut(&client_addr) {
                            existing.last_active = Instant::now();
                            if let Ok(first) = rx.try_recv() {
                                let _ = existing.tx.try_send(first);
                            }
                            continue;
                        }
                        if table.entries.len() >= self.state.max_udp_sessions {
                            continue;
                        }
                        let g = table.next_gen;
                        table.next_gen = table.next_gen.wrapping_add(1).max(1);
                        let state = Arc::clone(&self.state);
                        let inbound_sock = Arc::clone(&socket);
                        let sessions_ref = Arc::clone(&sessions);
                        let dest_clone = dest.clone();
                        let task = tokio::spawn(async move {
                            run_udp_nat_session(
                                state,
                                inbound_sock,
                                sessions_ref,
                                client_addr,
                                raw_client_addr,
                                g,
                                dest_clone,
                                rx,
                                permit,
                            )
                            .await;
                        });
                        table.entries.insert(
                            client_addr,
                            UdpNatSession {
                                generation: g,
                                tx,
                                task,
                                last_active: Instant::now(),
                            },
                        );
                        g
                    };
                    let _ = generation;
                }
            }
        }
    }
}

struct UdpNatSession {
    generation: u64,
    tx: mpsc::Sender<Vec<u8>>,
    task: tokio::task::JoinHandle<()>,
    last_active: Instant,
}

struct UdpNatTable {
    closed: bool,
    next_gen: u64,
    entries: HashMap<SocketAddr, UdpNatSession>,
}

struct UdpNatCleanup(Arc<Mutex<UdpNatTable>>);

impl Drop for UdpNatCleanup {
    fn drop(&mut self) {
        let mut table = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        table.closed = true;
        for (_, session) in table.entries.drain() {
            session.task.abort();
        }
    }
}

fn reap_idle_sessions(sessions: &Arc<Mutex<UdpNatTable>>, idle_timeout: Duration) {
    let now = Instant::now();
    let mut table = sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let expired: Vec<SocketAddr> = table
        .entries
        .iter()
        .filter(|(_, s)| now.saturating_duration_since(s.last_active) >= idle_timeout)
        .map(|(&addr, _)| addr)
        .collect();
    for addr in expired {
        if let Some(s) = table.entries.remove(&addr) {
            s.task.abort();
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_udp_nat_session(
    state: Arc<ServerState>,
    inbound_sock: Arc<UdpSocket>,
    sessions: Arc<Mutex<UdpNatTable>>,
    client_key: SocketAddr,
    reply_addr: SocketAddr,
    generation: u64,
    dest: Destination,
    mut rx: mpsc::Receiver<Vec<u8>>,
    create_permit: tokio::sync::OwnedSemaphorePermit,
) {
    let ctx = SessionContext {
        peer: Some(client_key),
        user: None,
    };
    let endpoint = dest.to_endpoint();
    let connected_sock = async {
        let addrs = state.dialer.resolve_udp(&ctx, &endpoint).await.ok()?;
        for raw_addr in addrs {
            let target = canonicalize_socket_addr(raw_addr);
            let bind_addr = if target.is_ipv6() {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            };
            if let Ok(sock) = UdpSocket::bind(bind_addr).await {
                // Connect restricts inbound datagrams strictly to `target` (prevents spoofed replies).
                if sock.connect(target).await.is_ok() {
                    return Some(sock);
                }
            }
        }
        None
    }
    .await;
    drop(create_permit);

    if let Some(out_sock) = connected_sock {
        let mut rbuf = vec![0u8; 65535];
        let mut last_active = Instant::now();
        let mut check_interval = tokio::time::interval(
            state.udp_idle_timeout.min(Duration::from_secs(5)).max(Duration::from_millis(50)),
        );
        check_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                maybe_pkt = rx.recv() => {
                    let Some(pkt) = maybe_pkt else { break };
                    last_active = Instant::now();
                    if let Ok(sent) = out_sock.send(&pkt).await {
                        rose_core::wait_udp_rate_limit(state.dialer.record_udp(&ctx, sent as u64, 0)).await;
                    }
                }
                recv_res = out_sock.recv(&mut rbuf) => {
                    match recv_res {
                        Ok(n) => {
                            last_active = Instant::now();
                            rose_core::wait_udp_rate_limit(state.dialer.record_udp(&ctx, 0, n as u64)).await;
                            {
                                let mut t = sessions
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                                if let Some(e) = t.entries.get_mut(&client_key)
                                    && e.generation == generation
                                {
                                    e.last_active = last_active;
                                }
                            }
                            let _ = inbound_sock.send_to(&rbuf[..n], reply_addr).await;
                        }
                        Err(err) if is_transient_udp_error(&err) => continue,
                        Err(_) => break,
                    }
                }
                _ = check_interval.tick() => {
                    if last_active.elapsed() >= state.udp_idle_timeout {
                        break;
                    }
                }
            }
        }
    }

    let mut t = sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if t.entries
        .get(&client_key)
        .is_some_and(|e| e.generation == generation)
    {
        t.entries.remove(&client_key);
    }
}

fn is_valid_host_domain(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|b|
    {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')
    })
}

fn canonicalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

async fn relay_tcp<CR, CW, UR, UW>(
    client_r: CR,
    client_w: CW,
    upstream_r: UR,
    upstream_w: UW,
) where
    CR: AsyncRead + SpliceSource + Unpin,
    CW: AsyncWrite + SpliceSink + Unpin,
    UR: AsyncRead + SpliceSource + Unpin,
    UW: AsyncWrite + SpliceSink + Unpin,
{
    let _ = rose_core::relay_tcp_with_splice(
        client_r,
        client_w,
        upstream_r,
        upstream_w,
        rose_core::RelayTimeouts::default(),
    )
    .await;
}

fn is_transient_udp_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
    ) || matches!(err.raw_os_error(), Some(10054) | Some(10040))
}
