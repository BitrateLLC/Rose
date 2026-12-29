use crate::protocol::{
    decode_udp_datagram, encode_udp_datagram, map_error_to_socks5_rep, read_socks4_request,
    read_socks5_methods, read_socks5_request, read_socks5_userpass, write_socks4_reply,
    write_socks5_reply, Socks5Command, AUTH_NONE, AUTH_NO_ACCEPTABLE, AUTH_USERPASS,
    AUTH_USERPASS_VER, REP_ADDRESS_TYPE_NOT_SUPPORTED, REP_COMMAND_NOT_SUPPORTED,
    REP_GENERAL_FAILURE, REP_NOT_ALLOWED, REP_SUCCEEDED, SOCKS4_REP_GRANTED, SOCKS4_REP_REJECTED,
    VER_SOCKS4, VER_SOCKS5,
};
use crate::{Destination, Dialer, Endpoint, Error, Result, SessionContext};
use rose_core::{with_optional_timeout, Address, DefaultDialer, SpliceSink, SpliceSource, Unspliced};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Semaphore};

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_CONCURRENT_UDP_DISPATCH: usize = 32;

/// A configured SOCKS5 RFC 1929 username/password credential.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SocksUser {
    pub username: String,
    pub password: String,
}

impl SocksUser {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
        }
    }
}

/// Configuration for [`SocksServer`].
#[derive(Clone)]
pub struct ServerConfig {
    pub listen: Endpoint,
    /// Configured RFC 1929 users. Empty allows no-auth (`0x00`); non-empty
    /// requires username/password authentication (`0x02`).
    pub users: Vec<SocksUser>,
    /// Whether to accept SOCKS4 / SOCKS4a (`0x04`) when no users are configured (default: true).
    pub allow_socks4: bool,
    /// Optional built-in TLS 1.3 inbound termination (enabled with the `tls` feature).
    #[cfg(feature = "tls")]
    pub tls: Option<rose_core::TlsConfig>,
    /// Optional custom async dialer / destination policy hook.
    pub dialer: Option<Arc<dyn Dialer>>,
    /// Optional total handshake timeout covering reads and replies (default: 10s).
    pub handshake_timeout: Option<Duration>,
    /// Optional TCP connect timeout for the default dialer.
    pub connect_timeout: Option<Duration>,
    /// Idle timeout for SOCKS5 `UDP ASSOCIATE` relays (default: 60s).
    pub udp_idle_timeout: Duration,
    /// Optional concurrent connection cap for `run` / `run_listener`.
    pub max_connections: Option<usize>,
}

impl ServerConfig {
    pub fn new(listen: Endpoint) -> Self {
        Self {
            listen,
            users: Vec::new(),
            allow_socks4: true,
            #[cfg(feature = "tls")]
            tls: None,
            dialer: None,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            connect_timeout: None,
            udp_idle_timeout: DEFAULT_UDP_IDLE_TIMEOUT,
            max_connections: None,
        }
    }

    pub fn with_users(mut self, users: Vec<SocksUser>) -> Self {
        self.users = users;
        self
    }

    #[cfg(feature = "tls")]
    pub fn with_tls(mut self, tls: rose_core::TlsConfig) -> Self {
        self.tls = Some(tls);
        self
    }
}

struct UserStore {
    inner: RwLock<HashMap<String, String>>,
}

impl UserStore {
    fn new(users: Vec<SocksUser>) -> Result<Self> {
        let map = build_user_map(users)?;
        Ok(Self {
            inner: RwLock::new(map),
        })
    }

    fn update(&self, users: Vec<SocksUser>) -> Result<()> {
        let map = build_user_map(users)?;
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = map;
        Ok(())
    }

    fn requires_auth(&self) -> bool {
        !self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_empty()
    }

    fn verify(&self, username: &str, password: &str) -> bool {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .get(username)
            .is_some_and(|expected| constant_time_eq(expected.as_bytes(), password.as_bytes()))
    }
}

fn build_user_map(users: Vec<SocksUser>) -> Result<HashMap<String, String>> {
    let mut map = HashMap::with_capacity(users.len());
    for u in users {
        if u.username.is_empty()
            || u.username.len() > 255
            || u.password.is_empty()
            || u.password.len() > 255
        {
            return Err(Error::InvalidUserCredentials);
        }
        if map.insert(u.username.clone(), u.password).is_some() {
            return Err(Error::DuplicateUser(u.username));
        }
    }
    Ok(map)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

struct ServerState {
    listen: Endpoint,
    users: UserStore,
    allow_socks4: bool,
    #[cfg(feature = "tls")]
    tls: Option<rose_core::TlsConfig>,
    dialer: Arc<dyn Dialer>,
    handshake_timeout: Option<Duration>,
    udp_idle_timeout: Duration,
    limiter: Option<Arc<Semaphore>>,
}

/// Async Tokio SOCKS5 / SOCKS4a inbound proxy server.
#[derive(Clone)]
pub struct SocksServer {
    state: Arc<ServerState>,
}

impl SocksServer {
    pub fn new(config: ServerConfig) -> Result<Self> {
        #[cfg(feature = "tls")]
        if let Some(tls_cfg) = &config.tls {
            tls_cfg.validate()?;
        }
        let users = UserStore::new(config.users)?;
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
                users,
                allow_socks4: config.allow_socks4,
                #[cfg(feature = "tls")]
                tls: config.tls,
                dialer,
                handshake_timeout: config.handshake_timeout,
                udp_idle_timeout: config.udp_idle_timeout,
                limiter,
            }),
        })
    }

    /// Atomically replaces the active SOCKS5 user list at runtime.
    pub fn update_users(&self, users: Vec<SocksUser>) -> Result<()> {
        self.state.users.update(users)
    }

    pub async fn run(&self) -> Result<()> {
        let listener = rose_core::bind_tcp_listener((
            self.state.listen.host.as_str(),
            self.state.listen.port,
        ))
        .await?;
        self.run_listener(listener).await
    }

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

    /// Serves one accepted TCP connection (with optional built-in TLS 1.3).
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
            let (reader, writer) = tls_stream.split();
            return self.serve_stream(peer, local, reader, writer).await;
        }
        self.serve_tcp(client, peer, local).await
    }

    /// Serves one SOCKS session on a plain TCP connection whose addresses are already known
    /// (for example from a PROXY protocol header). Bulk data is relayed without copying it
    /// through user space.
    pub async fn serve_tcp(
        &self,
        client: TcpStream,
        peer: Option<SocketAddr>,
        local: Option<SocketAddr>,
    ) -> Result<()> {
        let (reader, writer) = client.into_split();
        self.serve_halves(peer, local, reader, writer, self.state.handshake_timeout)
            .await
    }

    /// Serves one SOCKS session over an arbitrary split async stream.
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
        self.serve_stream_with_timeout(peer, local, reader, writer, self.state.handshake_timeout)
            .await
    }

    /// Serves one SOCKS session with an explicit remaining handshake timeout override.
    pub async fn serve_stream_with_timeout<R, W>(
        &self,
        peer: Option<SocketAddr>,
        local: Option<SocketAddr>,
        reader: R,
        writer: W,
        handshake_timeout: Option<Duration>,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        self.serve_halves(
            peer,
            local,
            Unspliced(reader),
            Unspliced(writer),
            handshake_timeout,
        )
        .await
    }

    /// Serves one SOCKS session over stream halves that may turn out to be raw TCP sockets.
    pub async fn serve_halves<R, W>(
        &self,
        peer: Option<SocketAddr>,
        local: Option<SocketAddr>,
        mut reader: R,
        mut writer: W,
        handshake_timeout: Option<Duration>,
    ) -> Result<()>
    where
        R: AsyncRead + SpliceSource + Unpin + Send,
        W: AsyncWrite + SpliceSink + Unpin + Send,
    {
        // Single overall handshake deadline covering version + auth + request + reply.
        let deadline = handshake_timeout.map(|d| Instant::now() + d);

        let mut ver = [0u8; 1];
        with_deadline(deadline, async {
            reader.read_exact(&mut ver).await.map_err(Error::from)
        })
        .await?;

        match ver[0] {
            VER_SOCKS5 => self.handle_socks5(peer, local, deadline, reader, writer).await,
            VER_SOCKS4 if self.state.allow_socks4 && !self.state.users.requires_auth() => {
                self.handle_socks4(peer, deadline, reader, writer).await
            }
            VER_SOCKS4 => {
                // Drain SOCKS4 request cleanly before replying REJECTED to avoid TCP RST.
                let _ = with_deadline(deadline, read_socks4_request(&mut reader)).await;
                let _ = with_deadline(deadline, write_socks4_reply(&mut writer, SOCKS4_REP_REJECTED)).await;
                Err(Error::AuthenticationFailed)
            }
            other => Err(Error::UnsupportedVersion(other)),
        }
    }

    async fn handle_socks4<R, W>(
        &self,
        peer: Option<SocketAddr>,
        deadline: Option<Instant>,
        mut reader: R,
        mut writer: W,
    ) -> Result<()>
    where
        R: AsyncRead + SpliceSource + Unpin + Send,
        W: AsyncWrite + SpliceSink + Unpin + Send,
    {
        let (user, destination) = with_deadline(deadline, read_socks4_request(&mut reader)).await?;

        let context = SessionContext { peer, user };
        match self
            .state
            .dialer
            .connect_tcp_metered(&context, &destination.to_endpoint())
            .await
        {
            Ok(target) => {
                with_optional_timeout(
                    self.state.handshake_timeout,
                    write_socks4_reply(&mut writer, SOCKS4_REP_GRANTED),
                )
                .await?;
                relay_tcp(reader, writer, target).await
            }
            Err(err) => {
                let _ = with_optional_timeout(
                    self.state.handshake_timeout,
                    write_socks4_reply(&mut writer, SOCKS4_REP_REJECTED),
                )
                .await;
                Err(err.into())
            }
        }
    }

    async fn handle_socks5<R, W>(
        &self,
        peer: Option<SocketAddr>,
        local: Option<SocketAddr>,
        deadline: Option<Instant>,
        mut reader: R,
        mut writer: W,
    ) -> Result<()>
    where
        R: AsyncRead + SpliceSource + Unpin + Send,
        W: AsyncWrite + SpliceSink + Unpin + Send,
    {
        let (user, command) = with_deadline(deadline, async {
            let methods = read_socks5_methods(&mut reader).await?;
            let requires_auth = self.state.users.requires_auth();
            let chosen = if requires_auth {
                if methods.contains(&AUTH_USERPASS) {
                    AUTH_USERPASS
                } else {
                    AUTH_NO_ACCEPTABLE
                }
            } else if methods.contains(&AUTH_NONE) {
                AUTH_NONE
            } else {
                AUTH_NO_ACCEPTABLE
            };

            writer.write_all(&[VER_SOCKS5, chosen]).await?;
            writer.flush().await?;
            if chosen == AUTH_NO_ACCEPTABLE {
                return Err(Error::NoAcceptableAuthMethod);
            }

            let user = if chosen == AUTH_USERPASS {
                let creds = match read_socks5_userpass(&mut reader).await {
                    Ok(pair) => Some(pair),
                    Err(Error::AuthenticationFailed) => None,
                    Err(err) => return Err(err),
                };
                match creds {
                    Some((username, password)) if self.state.users.verify(&username, &password) => {
                        writer.write_all(&[AUTH_USERPASS_VER, 0x00]).await?;
                        writer.flush().await?;
                        Some(username)
                    }
                    _ => {
                        writer.write_all(&[AUTH_USERPASS_VER, 0x01]).await?;
                        writer.flush().await?;
                        return Err(Error::AuthenticationFailed);
                    }
                }
            } else {
                None
            };

            let cmd = match read_socks5_request(&mut reader).await {
                Ok(cmd) => cmd,
                Err(Error::UnsupportedCommand(c)) => {
                    let _ = write_socks5_reply(
                        &mut writer,
                        REP_COMMAND_NOT_SUPPORTED,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    )
                    .await;
                    return Err(Error::UnsupportedCommand(c));
                }
                Err(Error::Core(rose_core::Error::InvalidAddressType(atyp))) => {
                    let _ = write_socks5_reply(
                        &mut writer,
                        REP_ADDRESS_TYPE_NOT_SUPPORTED,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    )
                    .await;
                    return Err(Error::Core(rose_core::Error::InvalidAddressType(atyp)));
                }
                Err(err) => {
                    let _ = write_socks5_reply(
                        &mut writer,
                        REP_GENERAL_FAILURE,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    )
                    .await;
                    return Err(err);
                }
            };
            Ok((user, cmd))
        })
        .await?;

        let context = SessionContext { peer, user };
        match command {
            Socks5Command::Connect(destination) => {
                match self
                    .state
                    .dialer
                    .connect_tcp_metered(&context, &destination.to_endpoint())
                    .await
                {
                    Ok(target) => {
                        let bind_addr = target.local_addr().unwrap_or_else(|_| {
                            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                        });
                        with_optional_timeout(
                            self.state.handshake_timeout,
                            write_socks5_reply(&mut writer, REP_SUCCEEDED, bind_addr),
                        )
                        .await?;
                        relay_tcp(reader, writer, target).await
                    }
                    Err(err) => {
                        let rep = map_error_to_socks5_rep(&err);
                        let _ = with_optional_timeout(
                            self.state.handshake_timeout,
                            write_socks5_reply(
                                &mut writer,
                                rep,
                                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                            ),
                        )
                        .await;
                        Err(err.into())
                    }
                }
            }
            Socks5Command::UdpAssociate(expected_client) => {
                // Refuse open UDP relay when neither TCP peer IP nor explicit DST.ADDR is known.
                let has_explicit_ip = match expected_client.address {
                    Address::Ipv4(ip) => !ip.is_unspecified(),
                    Address::Ipv6(ip) => !ip.is_unspecified(),
                    Address::Domain(_) => false,
                };
                if peer.is_none() && !has_explicit_ip {
                    let _ = with_optional_timeout(
                        self.state.handshake_timeout,
                        write_socks5_reply(
                            &mut writer,
                            REP_NOT_ALLOWED,
                            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                        ),
                    )
                    .await;
                    return Err(Error::InvalidRequest);
                }

                let bind_ip = local
                    .map(|addr| canonical_address(addr).ip())
                    .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
                let udp_socket = match UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await {
                    Ok(sock) => sock,
                    Err(err) => {
                        let _ = with_optional_timeout(
                            self.state.handshake_timeout,
                            write_socks5_reply(
                                &mut writer,
                                REP_GENERAL_FAILURE,
                                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                            ),
                        )
                        .await;
                        return Err(err.into());
                    }
                };
                let udp_local = udp_socket.local_addr()?;
                with_optional_timeout(
                    self.state.handshake_timeout,
                    write_socks5_reply(&mut writer, REP_SUCCEEDED, udp_local),
                )
                .await?;
                relay_udp_associate(
                    peer,
                    expected_client,
                    context,
                    Arc::clone(&self.state.dialer),
                    reader,
                    Arc::new(udp_socket),
                    self.state.udp_idle_timeout,
                )
                .await
            }
        }
    }
}

async fn with_deadline<T, F>(deadline: Option<Instant>, fut: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    let Some(dl) = deadline else {
        return fut.await;
    };
    let rem = dl.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(io::Error::from(io::ErrorKind::TimedOut).into());
    }
    match tokio::time::timeout(rem, fut).await {
        Ok(res) => res,
        Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut).into()),
    }
}

async fn relay_tcp<R, W>(
    client_read: R,
    client_write: W,
    target: rose_core::MeteredTcpStream,
) -> Result<()>
where
    R: AsyncRead + SpliceSource + Unpin + Send,
    W: AsyncWrite + SpliceSink + Unpin + Send,
{
    let (target_read, target_write) = target.into_split();
    rose_core::relay_tcp_with_splice(
        client_read,
        client_write,
        target_read,
        target_write,
        rose_core::RelayTimeouts::default(),
    )
    .await?;
    Ok(())
}

struct UdpSockets {
    closed: bool,
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
}

struct UdpRelayShared {
    client_socket: Arc<UdpSocket>,
    locked_client: Mutex<Option<SocketAddr>>,
    last_active: Mutex<Instant>,
    sockets: Mutex<UdpSockets>,
    shutdown_tx: watch::Sender<bool>,
    dialer: Arc<dyn Dialer>,
    context: SessionContext,
}

impl UdpRelayShared {
    fn shutdown(&self) {
        {
            let mut guard = self.sockets.lock().unwrap_or_else(|e| e.into_inner());
            guard.closed = true;
            guard.v4 = None;
            guard.v6 = None;
        }
        let _ = self.shutdown_tx.send(true);
    }

    fn get_or_spawn_upstream(self: &Arc<Self>, is_ipv6: bool) -> Option<Arc<UdpSocket>> {
        let mut guard = self.sockets.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed {
            return None;
        }
        if is_ipv6 {
            if let Some(existing) = guard.v6.as_ref() {
                return Some(Arc::clone(existing));
            }
        } else if let Some(existing) = guard.v4.as_ref() {
            return Some(Arc::clone(existing));
        }
        let bind_addr = if is_ipv6 {
            SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let std_sock = std::net::UdpSocket::bind(bind_addr).ok()?;
        std_sock.set_nonblocking(true).ok()?;
        let sock = Arc::new(UdpSocket::from_std(std_sock).ok()?);
        if is_ipv6 {
            guard.v6 = Some(Arc::clone(&sock));
        } else {
            guard.v4 = Some(Arc::clone(&sock));
        }
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        drop(guard);

        let recv_sock = Arc::clone(&sock);
        let shared = Arc::clone(self);
        tokio::spawn(async move {
            if *shutdown_rx.borrow_and_update() {
                return;
            }
            let mut buf = vec![0u8; 65_535];
            loop {
                let res = tokio::select! {
                    r = recv_sock.recv_from(&mut buf) => r,
                    _ = shutdown_rx.changed() => break,
                };
                let (len, src) = match res {
                    Ok(pair) => pair,
                    Err(err) if is_transient_udp_error(&err) => continue,
                    Err(_) => break,
                };
                let target_client = *shared
                    .locked_client
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(client_addr) = target_client {
                    *shared.last_active.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
                    rose_core::wait_udp_rate_limit(shared.dialer.record_udp(&shared.context, 0, len as u64)).await;
                    if let Ok(dgram) =
                        encode_udp_datagram(&Destination::from(canonical_address(src)), &buf[..len])
                    {
                        let _ = shared.client_socket.send_to(&dgram, client_addr).await;
                    }
                }
            }
        });

        Some(sock)
    }
}

async fn relay_udp_associate<R: AsyncRead + Unpin>(
    peer: Option<SocketAddr>,
    expected_client: Destination,
    context: SessionContext,
    dialer: Arc<dyn Dialer>,
    mut control_reader: R,
    client_socket: Arc<UdpSocket>,
    idle_timeout: Duration,
) -> Result<()> {
    // Determine authorized client IP/port filter from DST.ADDR/DST.PORT + TCP peer.
    let expected_dst_ip: Option<IpAddr> = match expected_client.address {
        Address::Ipv4(ip) if !ip.is_unspecified() => Some(IpAddr::V4(ip)),
        Address::Ipv6(ip) if !ip.is_unspecified() => Some(IpAddr::V6(ip)),
        _ => None,
    };
    // A client behind NAT announces its private address and port, which never match
    // what arrives here. The TCP peer's address is authoritative; DST.PORT is only
    // trusted when DST.ADDR is that very address (no NAT in between).
    let peer_ip = peer.map(|a| canonical_address(a).ip());
    let announced_is_peer = expected_dst_ip.is_some() && expected_dst_ip == peer_ip;
    let expected_dst_port = (expected_client.port != 0 && (announced_is_peer || peer_ip.is_none()))
        .then_some(expected_client.port);
    let expected_ip = peer_ip.or(expected_dst_ip);

    let (shutdown_tx, _shutdown_rx) = watch::channel(false);
    let shared = Arc::new(UdpRelayShared {
        client_socket: Arc::clone(&client_socket),
        locked_client: Mutex::new(None),
        last_active: Mutex::new(Instant::now()),
        sockets: Mutex::new(UdpSockets {
            closed: false,
            v4: None,
            v6: None,
        }),
        shutdown_tx,
        dialer: Arc::clone(&dialer),
        context: context.clone(),
    });
    let dispatch_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_UDP_DISPATCH));
    let ctx = Arc::new(context);

    let mut cbuf = vec![0u8; 65_535];
    let mut ctrl_drain = [0u8; 64];
    let mut idle_check = tokio::time::interval(Duration::from_secs(1).min(idle_timeout.max(Duration::from_millis(50))));

    let result = loop {
        tokio::select! {
            _ = idle_check.tick() => {
                let last = *shared.last_active.lock().unwrap_or_else(|e| e.into_inner());
                if Instant::now().duration_since(last) >= idle_timeout {
                    break Ok(());
                }
            }
            ctrl = control_reader.read(&mut ctrl_drain) => {
                match ctrl {
                    Ok(0) | Err(_) => break Ok(()),
                    Ok(_) => {}
                }
            }
            recv = client_socket.recv_from(&mut cbuf) => {
                let (len, from) = match recv {
                    Ok(pair) => pair,
                    Err(err) if is_transient_udp_error(&err) => continue,
                    Err(err) => break Err(err.into()),
                };
                let canon_from = canonical_address(from);
                if let Some(ip) = expected_ip
                    && canon_from.ip() != ip
                {
                    continue;
                }
                if let Some(port) = expected_dst_port
                    && canon_from.port() != port
                {
                    continue;
                }

                // Validate SOCKS5 UDP framing BEFORE locking onto `from` so stray junk cannot lock a wrong port.
                let Ok((dest, payload)) = decode_udp_datagram(&cbuf[..len]) else {
                    continue;
                };

                {
                    let mut locked = shared.locked_client.lock().unwrap_or_else(|e| e.into_inner());
                    match *locked {
                        Some(existing) if existing != from => continue,
                        None => *locked = Some(from),
                        Some(_) => {}
                    }
                }

                *shared.last_active.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();

                // IP destinations go out inline, in order and without the task budget
                // (the dialer still applies its policy to literal IPs).
                if matches!(dest.address, Address::Ipv4(_) | Address::Ipv6(_)) {
                    let endpoint = dest.to_endpoint();
                    let Ok(addresses) = dialer.resolve_udp(&ctx, &endpoint).await else {
                        continue;
                    };
                    for address in addresses.into_iter().map(canonical_address) {
                        let Some(sock) = shared.get_or_spawn_upstream(address.is_ipv6()) else {
                            continue;
                        };
                        if let Ok(sent) = sock.send_to(payload, address).await {
                            rose_core::wait_udp_rate_limit(dialer.record_udp(&ctx, sent as u64, 0)).await;
                            break;
                        }
                    }
                    continue;
                }

                // Domain destinations: bounded async DNS + send (never stalls the UDP associate loop).
                let Ok(permit) = Arc::clone(&dispatch_sem).try_acquire_owned() else {
                    continue;
                };
                let payload_owned = payload.to_vec();
                let endpoint = dest.to_endpoint();
                let dialer = Arc::clone(&dialer);
                let ctx = Arc::clone(&ctx);
                let shared = Arc::clone(&shared);
                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(addresses) = dialer.resolve_udp(&ctx, &endpoint).await else {
                        return;
                    };
                    for address in addresses.into_iter().map(canonical_address) {
                        let Some(sock) = shared.get_or_spawn_upstream(address.is_ipv6()) else {
                            continue;
                        };
                        if let Ok(sent) = sock.send_to(&payload_owned, address).await {
                            rose_core::wait_udp_rate_limit(dialer.record_udp(&ctx, sent as u64, 0)).await;
                            break;
                        }
                    }
                });
            }
        }
    };

    shared.shutdown();
    result
}

fn is_transient_udp_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    ) || matches!(err.raw_os_error(), Some(10040 | 10052 | 10054))
}

fn canonical_address(address: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = address
        && let Some(ip) = v6.ip().to_ipv4_mapped()
    {
        return SocketAddr::new(ip.into(), v6.port());
    }
    address
}
