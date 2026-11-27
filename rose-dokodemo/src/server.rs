use crate::{Address, Destination, Dialer, Endpoint, Error, Result, SessionContext};
#[cfg(feature = "tls")]
use rose_core::with_optional_timeout;
use rose_core::DefaultDialer;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_MAX_UDP_SESSIONS: usize = 4096;
const MAX_CONCURRENT_UDP_DISPATCH: usize = 64;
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
    /// Idle timeout for UDP NAT forwarding sessions (default: 60s).
    pub udp_idle_timeout: Duration,
    /// Maximum active UDP NAT sessions (default: 4096).
    pub max_udp_sessions: usize,
    /// Optional concurrent TCP connection cap for `run` / `run_listener`.
    pub max_connections: Option<usize>,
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
        for dest in config.port_map.values() {
            if dest.port == 0 {
                return Err(Error::InvalidPort);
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
            }),
        })
    }

    /// Runs the TCP forwarding listener.
    pub async fn run(&self) -> Result<()> {
        let listener =
            TcpListener::bind((self.state.listen.host.as_str(), self.state.listen.port)).await?;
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
            let server = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = server.serve_connection(stream).await;
            });
        }
    }

    /// Serves one accepted TCP connection.
    pub async fn serve_connection(&self, client: TcpStream) -> Result<()> {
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
            return self.forward_tcp(peer, dest, reader, writer).await;
        }

        let dest = self.resolve_destination(local, None)?;
        let (reader, writer) = client.into_split();
        self.forward_tcp(peer, dest, reader, writer).await
    }

    /// Serves one TCP forwarding stream over an arbitrary async pair with an explicit destination.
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
        self.forward_tcp(peer, dest, reader, writer).await
    }

    fn resolve_destination(
        &self,
        local: Option<SocketAddr>,
        sni: Option<&str>,
    ) -> Result<Destination> {
        if let Some(local_addr) = local {
            if let Some(mapped) = self.state.port_map.get(&local_addr.port()) {
                return Ok(mapped.clone());
            }
        }

        let port = self
            .state
            .override_port
            .or_else(|| local.map(|a| a.port()))
            .filter(|&p| p != 0)
            .ok_or(Error::NoDestination)?;

        if let Some(host) = sni {
            if !host.is_empty() {
                return Ok(Destination::new(Address::Domain(host.to_string()), port));
            }
        }

        if let Some(addr) = &self.state.override_address {
            return Ok(Destination::new(addr.clone(), port));
        }

        Err(Error::NoDestination)
    }

    async fn forward_tcp<R, W>(
        &self,
        peer: Option<SocketAddr>,
        destination: Destination,
        reader: R,
        writer: W,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        let ctx = SessionContext { peer, user: None };
        let endpoint = destination.to_endpoint();
        let upstream = self.state.dialer.connect_tcp(&ctx, &endpoint).await?;
        let (up_r, up_w) = upstream.into_split();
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
            next_gen: 1,
            entries: HashMap::new(),
        }));
        let dispatch_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_UDP_DISPATCH));

        let mut reap_interval = tokio::time::interval(UDP_REAP_INTERVAL.min(self.state.udp_idle_timeout.max(Duration::from_secs(1))));
        reap_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let mut buf = vec![0u8; 65535];
        let res = loop {
            tokio::select! {
                _ = reap_interval.tick() => {
                    reap_idle_sessions(&sessions, self.state.udp_idle_timeout);
                }
                recv = socket.recv_from(&mut buf) => {
                    let (n, client_addr) = match recv {
                        Ok(pair) => pair,
                        Err(err) if is_transient_udp_error(&err) => continue,
                        Err(err) => break Err(Error::Io(err)),
                    };
                    if n == 0 {
                        continue;
                    }
                    let Ok(permit) = dispatch_sem.clone().try_acquire_owned() else {
                        continue;
                    };
                    let payload = buf[..n].to_vec();
                    let state = Arc::clone(&self.state);
                    let inbound_sock = Arc::clone(&socket);
                    let sessions_ref = Arc::clone(&sessions);
                    let dest_clone = dest.clone();

                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = dispatch_udp_packet(
                            state,
                            inbound_sock,
                            sessions_ref,
                            client_addr,
                            dest_clone,
                            payload,
                        )
                        .await;
                    });
                }
            }
        };
        {
            let mut table = sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for (_, mut entry) in table.entries.drain() {
                entry.abort_tasks();
            }
        }
        res
    }
}

struct UdpNatSession {
    generation: u64,
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
    v4_task: Option<tokio::task::JoinHandle<()>>,
    v6_task: Option<tokio::task::JoinHandle<()>>,
    last_active: Instant,
}

impl UdpNatSession {
    fn abort_tasks(&mut self) {
        if let Some(h) = self.v4_task.take() {
            h.abort();
        }
        if let Some(h) = self.v6_task.take() {
            h.abort();
        }
    }
}

struct UdpNatTable {
    next_gen: u64,
    entries: HashMap<SocketAddr, UdpNatSession>,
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
        if let Some(mut s) = table.entries.remove(&addr) {
            s.abort_tasks();
        }
    }
}

async fn dispatch_udp_packet(
    state: Arc<ServerState>,
    inbound_sock: Arc<UdpSocket>,
    sessions: Arc<Mutex<UdpNatTable>>,
    client_addr: SocketAddr,
    dest: Destination,
    payload: Vec<u8>,
) -> Result<()> {
    let ctx = SessionContext {
        peer: Some(client_addr),
        user: None,
    };
    let endpoint = dest.to_endpoint();
    let addrs = state.dialer.resolve_udp(&ctx, &endpoint).await?;
    let resolved = *addrs.first().ok_or(Error::NoDestination)?;
    let is_v6 = resolved.is_ipv6();

    let existing = {
        let mut table = sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = table.entries.get_mut(&client_addr) {
            entry.last_active = Instant::now();
            if is_v6 {
                entry.v6.clone()
            } else {
                entry.v4.clone()
            }
        } else {
            None
        }
    };

    let out_sock = if let Some(sock) = existing {
        sock
    } else {
        let bind_addr = if is_v6 {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let new_sock = Arc::new(UdpSocket::bind(bind_addr).await?);

        let mut table = sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !table.entries.contains_key(&client_addr)
            && table.entries.len() >= state.max_udp_sessions
        {
            return Ok(());
        }

        let generation = if let Some(entry) = table.entries.get(&client_addr) {
            entry.generation
        } else {
            let g = table.next_gen;
            table.next_gen = table.next_gen.wrapping_add(1).max(1);
            table.entries.insert(
                client_addr,
                UdpNatSession {
                    generation: g,
                    v4: None,
                    v6: None,
                    v4_task: None,
                    v6_task: None,
                    last_active: Instant::now(),
                },
            );
            g
        };

        let entry = table.entries.get_mut(&client_addr).unwrap();
        entry.last_active = Instant::now();
        let slot = if is_v6 { &mut entry.v6 } else { &mut entry.v4 };
        if let Some(already) = slot {
            Arc::clone(already)
        } else {
            *slot = Some(Arc::clone(&new_sock));
            let recv_sock = Arc::clone(&new_sock);
            let inbound_clone = Arc::clone(&inbound_sock);
            let sessions_clone = Arc::clone(&sessions);
            let idle_timeout = state.udp_idle_timeout;
            let handle = tokio::spawn(async move {
                let mut rbuf = vec![0u8; 65535];
                loop {
                    let res = tokio::time::timeout(idle_timeout, recv_sock.recv_from(&mut rbuf)).await;
                    match res {
                        Ok(Ok((n, _))) => {
                            {
                                let mut t = sessions_clone
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                                if let Some(e) = t.entries.get_mut(&client_addr) {
                                    if e.generation == generation {
                                        e.last_active = Instant::now();
                                    }
                                }
                            }
                            let _ = inbound_clone.send_to(&rbuf[..n], client_addr).await;
                        }
                        Ok(Err(err)) if is_transient_udp_error(&err) => continue,
                        _ => break,
                    }
                }
                let mut t = sessions_clone
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(e) = t.entries.get_mut(&client_addr) {
                    if e.generation == generation {
                        if is_v6 {
                            e.v6 = None;
                            e.v6_task = None;
                        } else {
                            e.v4 = None;
                            e.v4_task = None;
                        }
                        if e.v4.is_none() && e.v6.is_none() {
                            t.entries.remove(&client_addr);
                        }
                    }
                }
            });
            if is_v6 {
                entry.v6_task = Some(handle);
            } else {
                entry.v4_task = Some(handle);
            }
            new_sock
        }
    };

    let _ = out_sock.send_to(&payload, resolved).await;
    Ok(())
}

async fn relay_tcp<CR, CW, UR, UW>(
    mut client_r: CR,
    mut client_w: CW,
    mut upstream_r: UR,
    mut upstream_w: UW,
) where
    CR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    UR: AsyncRead + Unpin,
    UW: AsyncWrite + Unpin,
{
    let c2u = async {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = client_r.read(&mut buf).await?;
            if n == 0 {
                let _ = upstream_w.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            upstream_w.write_all(&buf[..n]).await?;
        }
    };
    let u2c = async {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = upstream_r.read(&mut buf).await?;
            if n == 0 {
                let _ = client_w.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            client_w.write_all(&buf[..n]).await?;
        }
    };
    let _ = tokio::try_join!(c2u, u2c);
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
