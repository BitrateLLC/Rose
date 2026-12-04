//! The Bud proxy client: one outer connection, opened on first use and re-opened after
//! it dies, carrying relayed TCP connections and UDP sessions.

use crate::congestion::{
    BrutalFactory, BrutalHandle, CongestionControl, bbr_factory, cubic_factory,
};
use crate::connector::{BudConnecting, BudConnection, BudConnector, BudConnectorConfig};
use crate::protocol::{
    DEFAULT_FLOW_TABLE_SIZE, FEATURE_UDP, Hello, MAX_FLOW_TABLE_SIZE, Settings, encode_tcp_request,
    random_padding,
};
use crate::quic::{LossGate, QuicPolicy};
use crate::stream::BudStream;
use crate::udp::{Direction, FlowKey, Mux, UdpCounters, UdpStats};
use crate::{BudCipher, BudTransport, Error, Result, ServerPublicKey, UserKey};
use bytes::Bytes;
use rose_core::{Address, Destination, Endpoint};
use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

/// Bytes of early data that are written before the first flight is released, so that
/// they can share the first datagram with the handshake and the request.
const FIRST_FLIGHT_DATA: usize = 1024;
/// Sender-side flows idle for this long are forgotten.
const FLOW_IDLE: Duration = Duration::from_secs(60);

/// Configuration of a [`BudClient`].
#[derive(Clone, Debug)]
pub struct BudClientConfig {
    /// The server's UDP address; a host name is resolved again for every connection.
    pub server: Endpoint,
    /// The server's static public key.
    pub server_public_key: ServerPublicKey,
    /// This user's key.
    pub user_key: UserKey,
    /// Packet AEAD. Defaults to [`BudCipher::preferred`].
    pub cipher: BudCipher,
    /// Transport tuning. A congestion controller set here overrides
    /// [`BudClientConfig::congestion`]; a keep-alive interval set here is replaced by
    /// [`BudClientConfig::keep_alive`] when that is set.
    pub transport: BudTransport,
    /// Congestion control of the client's sending direction.
    pub congestion: CongestionControl,
    /// The upload rate in bytes per second: the target of [`CongestionControl::Brutal`]
    /// (required for it, capped by the receive rate the server announces).
    pub up_rate: u64,
    /// The download rate in bytes per second, declared to the server as this client's
    /// receive rate. `0` declares nothing; a server running Brutal then falls back.
    pub down_rate: u64,
    /// How QUIC flows to port 443 are treated; `None` follows the server's advice.
    pub quic: Option<QuicPolicy>,
    /// Whether requests may ride in the first flight (0-RTT). When `false`, nothing is
    /// sent before the handshake completed, which costs one round trip on a cold start
    /// and gives every request forward secrecy. Must be `false` towards servers that
    /// do not accept 0-RTT.
    pub zero_rtt: bool,
    /// How long a handshake may take.
    pub handshake_timeout: Duration,
    /// Each connection keeps itself alive with an interval drawn from this range
    /// (section 7 of the design: 15 to 25 seconds, not a constant).
    pub keep_alive: Option<(Duration, Duration)>,
    /// Requests are padded with a random number of bytes up to this.
    pub request_padding: u16,
    /// Local address to bind; defaults to the wildcard address of the server's family.
    pub bind_addr: Option<SocketAddr>,
    /// Flow identifiers accepted from the server (the receive table size).
    pub flow_table_size: u32,
    /// Packets buffered for a UDP session whose owner is not reading.
    pub udp_queue: usize,
}

impl BudClientConfig {
    pub fn new(server: Endpoint, server_public_key: ServerPublicKey, user_key: UserKey) -> Self {
        Self {
            server,
            server_public_key,
            user_key,
            cipher: BudCipher::preferred(),
            transport: BudTransport::client_default(),
            congestion: CongestionControl::default(),
            up_rate: 0,
            down_rate: 0,
            quic: None,
            zero_rtt: true,
            handshake_timeout: Duration::from_secs(10),
            keep_alive: Some((Duration::from_secs(15), Duration::from_secs(25))),
            request_padding: 0,
            bind_addr: None,
            flow_table_size: DEFAULT_FLOW_TABLE_SIZE,
            udp_queue: 1024,
        }
    }

    pub fn with_congestion(mut self, congestion: CongestionControl) -> Self {
        self.congestion = congestion;
        self
    }

    /// Sets the upload and download rates in bytes per second.
    pub fn with_rates(mut self, up: u64, down: u64) -> Self {
        self.up_rate = up;
        self.down_rate = down;
        self
    }

    pub fn with_quic(mut self, policy: QuicPolicy) -> Self {
        self.quic = Some(policy);
        self
    }

    pub fn with_zero_rtt(mut self, zero_rtt: bool) -> Self {
        self.zero_rtt = zero_rtt;
        self
    }

    fn validate(&self) -> Result<()> {
        if self.congestion == CongestionControl::Brutal
            && self.up_rate == 0
            && self.transport.congestion.is_none()
        {
            return Err(Error::Config("brutal needs an upload rate"));
        }
        if self.flow_table_size > MAX_FLOW_TABLE_SIZE {
            return Err(Error::Config("flow_table_size exceeds MAX_FLOW_TABLE_SIZE"));
        }
        if self.udp_queue == 0 {
            return Err(Error::Config("udp_queue must be non-zero"));
        }
        if let Some((low, high)) = self.keep_alive
            && (low > high || low.is_zero())
        {
            return Err(Error::Config("invalid keep_alive range"));
        }
        Ok(())
    }
}

/// Progress of a tunnel's handshake.
#[derive(Clone, Debug)]
enum Phase {
    Handshaking,
    Established {
        zero_rtt_accepted: bool,
    },
    /// The handshake failed; `None` stands for a timeout.
    Failed(Option<quinn::ConnectionError>),
}

/// One outer connection and the proxy state that lives and dies with it.
struct Tunnel {
    connection: quinn::Connection,
    /// The connection attempt until its first flight is released.
    connecting: Mutex<Option<BudConnecting>>,
    /// Keeps the endpoint (and its socket) alive after the handshake.
    established: OnceLock<BudConnection>,
    phase: watch::Sender<Phase>,
    settings: OnceLock<Settings>,
    mux: Mutex<Mux>,
    dead: AtomicBool,
    /// Whether a QUIC flow to port 443 that starts now is blocked.
    block_quic: AtomicBool,
    brutal: Option<BrutalHandle>,
}

impl Tunnel {
    fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }

    /// Waits until the handshake completed or failed.
    async fn ready(&self) -> Result<bool> {
        let mut phase = self.phase.subscribe();
        let phase = phase
            .wait_for(|phase| !matches!(phase, Phase::Handshaking))
            .await
            .map_err(|_| Error::TunnelClosed)?;
        match &*phase {
            Phase::Established { zero_rtt_accepted } => Ok(*zero_rtt_accepted),
            Phase::Failed(Some(reason)) => Err(Error::Connection(reason.clone())),
            _ => Err(Error::HandshakeTimeout),
        }
    }
}

/// Releases a new tunnel's first flight when dropped, whether or not the request that
/// was meant to ride in it could be written.
struct Release<'a> {
    inner: &'a Arc<Inner>,
    tunnel: &'a Arc<Tunnel>,
    fresh: bool,
}

impl Drop for Release<'_> {
    fn drop(&mut self) {
        if self.fresh {
            self.inner.start(self.tunnel);
        }
    }
}

type UdpDelivery = (Bytes, SocketAddr);

struct Inner {
    config: BudClientConfig,
    tunnel: tokio::sync::Mutex<Option<Arc<Tunnel>>>,
    sessions: Mutex<HashMap<u64, mpsc::Sender<UdpDelivery>>>,
    next_session: AtomicU64,
    counters: Arc<UdpCounters>,
    connections_opened: AtomicU64,
}

impl Inner {
    /// The current tunnel, or a new one. The flag is `true` for the caller that created
    /// it and therefore has to release its first flight.
    async fn tunnel(self: &Arc<Self>) -> Result<(Arc<Tunnel>, bool)> {
        let (tunnel, fresh) = {
            let mut slot = self.tunnel.lock().await;
            match &*slot {
                Some(tunnel) if !tunnel.is_dead() => (tunnel.clone(), false),
                _ => {
                    let tunnel = self.open().await?;
                    *slot = Some(tunnel.clone());
                    (tunnel, true)
                }
            }
        };
        if !self.config.zero_rtt {
            if fresh {
                self.start(&tunnel);
            }
            tunnel.ready().await?;
            return Ok((tunnel, false));
        }
        Ok((tunnel, fresh))
    }

    /// Prepares a connection attempt. Nothing is sent yet.
    async fn open(self: &Arc<Self>) -> Result<Arc<Tunnel>> {
        let config = &self.config;
        let server_addr = config.server.resolve().await.map_err(Error::Core)?;
        let mut transport = config.transport.clone();
        let mut brutal = None;
        if transport.congestion.is_none() {
            transport.congestion = Some(match config.congestion {
                CongestionControl::Cubic => cubic_factory(),
                CongestionControl::Bbr => bbr_factory(),
                CongestionControl::Brutal => {
                    let factory = BrutalFactory::new(config.up_rate);
                    brutal = Some(factory.handle());
                    factory
                }
            });
        }
        if let Some((low, high)) = config.keep_alive {
            transport.keep_alive_interval = Some(random_between(low, high));
        }
        let hello = Hello {
            rx_rate: config.down_rate,
            features: FEATURE_UDP,
            flow_table_size: config.flow_table_size,
        };
        let mut connector = BudConnectorConfig::new(
            server_addr,
            config.server_public_key,
            config.user_key.clone(),
        );
        connector.client_hello = hello.encode();
        connector.cipher = config.cipher;
        connector.transport = transport;
        connector.handshake_timeout = config.handshake_timeout;
        connector.bind_addr = config.bind_addr;
        let connecting = BudConnector::connect(connector).await?;
        self.connections_opened.fetch_add(1, Ordering::Relaxed);
        Ok(Arc::new(Tunnel {
            connection: connecting.connection().clone(),
            connecting: Mutex::new(Some(connecting)),
            established: OnceLock::new(),
            phase: watch::Sender::new(Phase::Handshaking),
            settings: OnceLock::new(),
            // Until the server's settings arrive its table is assumed to have the
            // default size; binds it does not accept simply stay unacknowledged.
            mux: Mutex::new(Mux::new(
                config.flow_table_size,
                DEFAULT_FLOW_TABLE_SIZE,
                self.counters.clone(),
            )),
            dead: AtomicBool::new(false),
            block_quic: AtomicBool::new(config.quic == Some(QuicPolicy::Block)),
            brutal,
        }))
    }

    /// Releases the first flight of `tunnel` and starts the tasks that serve it.
    /// Does nothing when called again.
    fn start(self: &Arc<Self>, tunnel: &Arc<Tunnel>) {
        let Some(connecting) = tunnel
            .connecting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        else {
            return;
        };

        // Handshake.
        let (inner, this) = (self.clone(), tunnel.clone());
        tokio::spawn(async move {
            match connecting.established().await {
                Ok(connection) => {
                    let settings =
                        Settings::decode(&connection.server_settings).unwrap_or_default();
                    this.mux
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .set_peer_table(settings.flow_table_size);
                    if let Some(brutal) = &this.brutal
                        && settings.rx_rate > 0
                    {
                        brutal.set_rate(inner.config.up_rate.min(settings.rx_rate));
                    }
                    let policy = inner.config.quic.unwrap_or(settings.quic);
                    this.block_quic
                        .store(policy == QuicPolicy::Block, Ordering::Release);
                    let _ = this.settings.set(settings);
                    let zero_rtt_accepted = connection.zero_rtt_accepted;
                    let _ = this.established.set(connection);
                    this.phase
                        .send_replace(Phase::Established { zero_rtt_accepted });
                    // Loss measurement for the `auto` policy, and housekeeping.
                    tokio::spawn(inner.maintain(this, policy));
                }
                Err(error) => {
                    this.dead.store(true, Ordering::Release);
                    this.phase.send_replace(Phase::Failed(match error {
                        Error::Connection(reason) => Some(reason),
                        _ => None,
                    }));
                }
            }
        });

        // Downlink datagrams.
        let (inner, this) = (self.clone(), tunnel.clone());
        tokio::spawn(async move {
            while let Ok(datagram) = this.connection.read_datagram().await {
                inner.on_datagram(&this, datagram);
            }
        });

        // Death notice, so that the next request opens a new tunnel.
        let this = tunnel.clone();
        tokio::spawn(async move {
            this.connection.closed().await;
            this.dead.store(true, Ordering::Release);
        });
    }

    /// Runs once per second while the tunnel lives: feeds the loss gate behind the
    /// `auto` policy and forgets idle flows.
    async fn maintain(self: Arc<Self>, tunnel: Arc<Tunnel>, policy: QuicPolicy) {
        let mut gate = LossGate::new();
        let mut previous = tunnel.connection.stats().path;
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut ticks = 0u64;
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = tunnel.connection.closed() => return,
            }
            let now = Instant::now();
            if policy == QuicPolicy::Auto {
                let path = tunnel.connection.stats().path;
                let sent = path.sent_packets.saturating_sub(previous.sent_packets);
                let lost = path.lost_packets.saturating_sub(previous.lost_packets);
                previous = path;
                tunnel
                    .block_quic
                    .store(gate.update(sent, lost, now), Ordering::Release);
            }
            ticks += 1;
            if ticks.is_multiple_of(10) {
                tunnel
                    .mux
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .sweep(now, FLOW_IDLE);
            }
        }
    }

    fn on_datagram(&self, tunnel: &Tunnel, datagram: Bytes) {
        let mut replies = Vec::new();
        let received = tunnel
            .mux
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .receive(datagram, Instant::now(), &mut replies);
        for reply in replies {
            let _ = tunnel.connection.send_datagram(reply);
        }
        let Some(received) = received else {
            return;
        };
        // Downlink packets carry the address they came from, always an IP address.
        let ip = match received.dest.address {
            Address::Ipv4(ip) => IpAddr::V4(ip),
            Address::Ipv6(ip) => IpAddr::V6(ip),
            Address::Domain(_) => return,
        };
        let source = SocketAddr::new(ip, received.dest.port);
        let sender = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&received.session)
            .cloned();
        if let Some(sender) = sender {
            // A session whose owner does not read loses packets, as a socket would.
            let _ = sender.try_send((received.payload, source));
        }
    }
}

fn random_between(low: Duration, high: Duration) -> Duration {
    let span = high.saturating_sub(low).as_millis() as u64;
    if span == 0 {
        return low;
    }
    let random = u64::from_be_bytes(crate::crypto::random_array::<8>());
    low + Duration::from_millis(random % (span + 1))
}

/// A Bud proxy client.
///
/// It keeps one outer connection. The connection is opened by the first request, whose
/// bytes travel in the very first datagram next to the handshake (unless
/// [`BudClientConfig::zero_rtt`] is off), and a new one is opened by the first request
/// after the old one died. Cloning is cheap and clones share the connection.
#[derive(Clone)]
pub struct BudClient {
    inner: Arc<Inner>,
}

impl fmt::Debug for BudClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BudClient")
            .field("server", &self.inner.config.server)
            .finish_non_exhaustive()
    }
}

impl BudClient {
    /// Creates a client. Nothing is sent until the first request.
    pub fn new(config: BudClientConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            inner: Arc::new(Inner {
                config,
                tunnel: tokio::sync::Mutex::new(None),
                sessions: Mutex::new(HashMap::new()),
                next_session: AtomicU64::new(1),
                counters: Arc::new(UdpCounters::default()),
                connections_opened: AtomicU64::new(0),
            }),
        })
    }

    /// Opens a relayed TCP connection to `destination`.
    ///
    /// Returns as soon as the request is queued, without waiting for the server: data
    /// may be written right away. Whether the destination could be reached shows on
    /// the first read, or through [`BudStream::established`].
    pub async fn connect_tcp(&self, destination: &Destination) -> Result<BudStream> {
        self.connect_tcp_with(destination, &[]).await
    }

    /// Like [`BudClient::connect_tcp`], sending `early_data` right behind the request.
    /// On a new outer connection its first kilobyte shares the first datagram with the
    /// handshake.
    pub async fn connect_tcp_with(
        &self,
        destination: &Destination,
        early_data: &[u8],
    ) -> Result<BudStream> {
        let mut request = Vec::with_capacity(64 + early_data.len().min(FIRST_FLIGHT_DATA));
        encode_tcp_request(
            destination,
            random_padding(self.inner.config.request_padding),
            &mut request,
        )?;
        let first = early_data.len().min(FIRST_FLIGHT_DATA);
        request.extend_from_slice(&early_data[..first]);

        // One retry covers a tunnel that died between two requests.
        let mut attempts = 0;
        loop {
            attempts += 1;
            let (tunnel, fresh) = self.inner.tunnel().await?;
            let opened = async {
                let release = Release {
                    inner: &self.inner,
                    tunnel: &tunnel,
                    fresh,
                };
                let (mut send, recv) = tunnel.connection.open_bi().await?;
                send.write_all(&request)
                    .await
                    .map_err(|error| Error::Io(error.into()))?;
                drop(release);
                if first < early_data.len() {
                    send.write_all(&early_data[first..])
                        .await
                        .map_err(|error| Error::Io(error.into()))?;
                }
                Ok::<_, Error>(BudStream::new(send, recv))
            }
            .await;
            match opened {
                Ok(stream) => return Ok(stream),
                Err(error) => {
                    if tunnel.connection.close_reason().is_some() {
                        tunnel.dead.store(true, Ordering::Release);
                        if attempts < 2 {
                            continue;
                        }
                    }
                    return Err(error);
                }
            }
        }
    }

    /// Opens a UDP session: the equivalent of one local UDP socket, with one outbound
    /// socket on the server. Nothing is sent until the first packet.
    pub fn udp_session(&self) -> BudUdpSession {
        let id = self.inner.next_session.fetch_add(1, Ordering::Relaxed);
        let (sender, receiver) = mpsc::channel(self.inner.config.udp_queue);
        self.inner
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, sender);
        BudUdpSession {
            sender: BudUdpSender {
                shared: Arc::new(SessionShared {
                    id,
                    inner: self.inner.clone(),
                    tunnel: Mutex::new(None),
                }),
            },
            receiver: BudUdpReceiver { receiver },
        }
    }

    /// Opens the outer connection if there is none and waits for its handshake.
    /// Returns whether the server accepted 0-RTT data.
    pub async fn connect(&self) -> Result<bool> {
        let (tunnel, fresh) = self.inner.tunnel().await?;
        if fresh {
            self.inner.start(&tunnel);
        }
        tunnel.ready().await
    }

    /// Closes the outer connection. The next request opens a new one.
    pub fn close(&self) {
        if let Ok(slot) = self.inner.tunnel.try_lock()
            && let Some(tunnel) = &*slot
        {
            tunnel.dead.store(true, Ordering::Release);
            tunnel.connection.close(0u32.into(), b"");
        }
    }

    /// The current outer connection, if one is open.
    pub fn connection(&self) -> Option<quinn::Connection> {
        let slot = self.inner.tunnel.try_lock().ok()?;
        slot.as_ref()
            .filter(|tunnel| !tunnel.is_dead())
            .map(|tunnel| tunnel.connection.clone())
    }

    /// The settings the server sent on the current outer connection, once its
    /// handshake completed.
    pub fn server_settings(&self) -> Option<Settings> {
        let slot = self.inner.tunnel.try_lock().ok()?;
        slot.as_ref()
            .and_then(|tunnel| tunnel.settings.get().copied())
    }

    /// The Brutal controller's handle of the current outer connection, when Brutal is
    /// in use.
    pub fn brutal(&self) -> Option<BrutalHandle> {
        let slot = self.inner.tunnel.try_lock().ok()?;
        slot.as_ref().and_then(|tunnel| tunnel.brutal.clone())
    }

    /// Whether a QUIC flow to port 443 that starts now would be blocked.
    pub fn blocking_quic(&self) -> bool {
        match self.inner.tunnel.try_lock() {
            Ok(slot) => slot.as_ref().map_or(
                self.inner.config.quic == Some(QuicPolicy::Block),
                |tunnel| tunnel.block_quic.load(Ordering::Acquire),
            ),
            Err(_) => self.inner.config.quic == Some(QuicPolicy::Block),
        }
    }

    /// Outer connections opened so far.
    pub fn connections_opened(&self) -> u64 {
        self.inner.connections_opened.load(Ordering::Relaxed)
    }

    /// Counters of the UDP relay, summed over all outer connections.
    pub fn udp_stats(&self) -> UdpStats {
        self.inner.counters.snapshot()
    }
}

struct SessionShared {
    id: u64,
    inner: Arc<Inner>,
    /// The tunnel used by the previous packet, to skip the client-wide lock.
    tunnel: Mutex<Option<Arc<Tunnel>>>,
}

impl Drop for SessionShared {
    fn drop(&mut self) {
        self.inner
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
        let tunnel = self.tunnel.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(tunnel) = tunnel {
            tunnel
                .mux
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove_session(self.id);
        }
    }
}

/// The sending half of a UDP session. Cloning is cheap.
#[derive(Clone)]
pub struct BudUdpSender {
    shared: Arc<SessionShared>,
}

impl BudUdpSender {
    /// The session identifier used on the wire.
    pub fn id(&self) -> u64 {
        self.shared.id
    }

    /// Sends one UDP payload to `destination`.
    ///
    /// Like a UDP socket this gives no delivery guarantee: a packet that is blocked by
    /// the QUIC policy, exceeds what the tunnel can carry, or finds the tunnel's
    /// datagram queue full is dropped without an error.
    pub async fn send_to(&self, payload: &[u8], destination: &Destination) -> Result<()> {
        let shared = &self.shared;
        let cached = shared
            .tunnel
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .filter(|tunnel| !tunnel.is_dead());
        let (tunnel, fresh) = match cached {
            Some(tunnel) => (tunnel, false),
            None => {
                let (tunnel, fresh) = shared.inner.tunnel().await?;
                *shared.tunnel.lock().unwrap_or_else(|e| e.into_inner()) = Some(tunnel.clone());
                (tunnel, fresh)
            }
        };
        let _release = Release {
            inner: &shared.inner,
            tunnel: &tunnel,
            fresh,
        };
        if tunnel.settings.get().is_some_and(|settings| !settings.udp) {
            return Err(Error::UdpDisabled);
        }
        let Some(max_datagram) = tunnel.connection.max_datagram_size() else {
            return Err(Error::UdpDisabled);
        };
        let key = FlowKey {
            session: shared.id,
            dest: destination.clone(),
        };
        let now = Instant::now();
        let mut datagrams = Vec::new();
        {
            let mut mux = tunnel.mux.lock().unwrap_or_else(|e| e.into_inner());
            let block = tunnel.block_quic.load(Ordering::Acquire);
            if !mux.observe_uplink(&key, payload, block, now) {
                return Ok(());
            }
            mux.encode(
                &key,
                payload,
                Direction::Up,
                max_datagram,
                now,
                &mut datagrams,
            );
        }
        for datagram in datagrams {
            match tunnel.connection.send_datagram(datagram) {
                Ok(()) => {}
                Err(quinn::SendDatagramError::ConnectionLost(_)) => {
                    tunnel.dead.store(true, Ordering::Release);
                    return Err(Error::TunnelClosed);
                }
                // The path MTU shrank under us, or the peer cannot take datagrams.
                Err(_) => break,
            }
        }
        Ok(())
    }
}

/// The receiving half of a UDP session.
pub struct BudUdpReceiver {
    receiver: mpsc::Receiver<UdpDelivery>,
}

impl BudUdpReceiver {
    /// Receives the next packet and the address it came from. Returns `None` when the
    /// client and every sender of this session are gone.
    pub async fn recv_from(&mut self) -> Option<(Bytes, SocketAddr)> {
        self.receiver.recv().await
    }
}

/// A UDP session through the tunnel; see [`BudClient::udp_session`].
///
/// The session survives the outer connection: packets sent after a reconnect simply
/// travel on the new connection.
pub struct BudUdpSession {
    sender: BudUdpSender,
    receiver: BudUdpReceiver,
}

impl BudUdpSession {
    /// The session identifier used on the wire.
    pub fn id(&self) -> u64 {
        self.sender.id()
    }

    /// See [`BudUdpSender::send_to`].
    pub async fn send_to(&self, payload: &[u8], destination: &Destination) -> Result<()> {
        self.sender.send_to(payload, destination).await
    }

    /// See [`BudUdpReceiver::recv_from`].
    pub async fn recv_from(&mut self) -> Option<(Bytes, SocketAddr)> {
        self.receiver.recv_from().await
    }

    /// Splits the session so that sending and receiving can live in different tasks.
    pub fn split(self) -> (BudUdpSender, BudUdpReceiver) {
        (self.sender, self.receiver)
    }
}
