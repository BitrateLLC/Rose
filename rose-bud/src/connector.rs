//! The Bud client: one UDP socket and one QUIC connection per [`BudConnector::connect`].

use crate::cid::SERVER_CID_LEN;
use crate::config::{BUD_VERSION, BudTransport, MAX_CLIENT_HELLO};
use crate::congestion::{AckWitness, ClosePass};
use crate::crypto;
use crate::flight::INITIAL_DCID_LEN;
use crate::hop::{Hop, HopConfig, HopMemory, HopShared, HopStats, random_below};
use crate::keys::{Deployment, ServerPublicKey, UserKey};
use crate::mask::{Mask, Shape};
use crate::packet::BudCipher;
use crate::session::{ClientCrypto, ClientOutcome, ResetKey, unix_now};
use crate::socket::{Admission, Admit, BudSocket, SocketCounters};
use crate::wire::{FIXED_BIT, LongHeader, LongType};
use crate::{Error, Result};
use quinn::{AsyncTimer, AsyncUdpSocket, Endpoint, EndpointConfig, Runtime, TokioRuntime, VarInt};
use quinn_proto::{ConnectionId, RandomConnectionIdGenerator};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// What a client's connection looks like from outside; the server has to have the
/// same appearance.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ClientAppearance {
    /// Nothing recognisable: the handshake of this crate in place of TLS, and every
    /// datagram under the mask.
    #[default]
    Stealth,
    /// An HTTP/3 client: standard QUIC with TLS 1.3, and one request that
    /// authenticates.
    #[cfg(feature = "h3")]
    H3(crate::h3::H3ClientConfig),
}

/// Client configuration.
#[derive(Clone, Debug)]
pub struct BudConnectorConfig {
    /// The appearance of the connection. In the HTTP/3 appearance a connection is
    /// made with [`BudConnector::connect_h3`]; it has no first flight to put data
    /// in, TLS chooses its cipher, and it stays on one port:
    /// [`BudConnectorConfig::cipher`] says nothing there, and
    /// [`BudConnectorConfig::hop`] has to be `None`.
    pub appearance: ClientAppearance,
    /// The server's UDP address.
    pub server_addr: SocketAddr,
    /// The server's static public key.
    pub server_public_key: ServerPublicKey,
    /// This user's key.
    pub user_key: UserKey,
    /// Application bytes sent to the server inside handshake message 1
    /// (at most [`MAX_CLIENT_HELLO`] bytes).
    pub client_hello: Vec<u8>,
    /// Packet AEAD. Defaults to [`BudCipher::preferred`].
    pub cipher: BudCipher,
    /// Transport tuning.
    pub transport: BudTransport,
    /// How long [`BudConnecting::established`] waits for the handshake.
    pub handshake_timeout: Duration,
    /// Local address to bind; defaults to the wildcard address of the server's family.
    pub bind_addr: Option<SocketAddr>,
    /// Port hopping: datagrams go to changing ports of the server, which has to accept
    /// on all of them. The port of [`BudConnectorConfig::server_addr`] must be in the
    /// set; it is the port the connection is known by, not necessarily one that is
    /// used first. `None`: one port.
    ///
    /// A port that stops answering is left by the datagram rule alone (see
    /// [`HopConfig::silence`]). The acknowledgement rule, which also notices a port on
    /// which only the client's direction is blocked, is run by
    /// [`BudClient`](crate::BudClient); whoever uses the connector directly can run
    /// it with [`BudConnection::hop_stats`] and its own traffic in mind, or do without.
    pub hop: Option<HopConfig>,
}

impl BudConnectorConfig {
    pub fn new(
        server_addr: SocketAddr,
        server_public_key: ServerPublicKey,
        user_key: UserKey,
    ) -> Self {
        Self {
            appearance: ClientAppearance::Stealth,
            server_addr,
            server_public_key,
            user_key,
            client_hello: Vec::new(),
            cipher: BudCipher::preferred(),
            transport: BudTransport::client_default(),
            handshake_timeout: Duration::from_secs(10),
            bind_addr: None,
            hop: None,
        }
    }
}

/// Client-side socket filter: only datagrams from the server, in this protocol version,
/// reach quinn, and only for as long as the one connection of this socket can use them.
///
/// For a client with a port set the socket presents every datagram from the server's
/// address and a port of the set under the server address used here, so the filter is
/// the same.
///
/// The second half matters because of what quinn does with a packet that belongs to no
/// connection. An endpoint without a server configuration answers an Initial-typed
/// packet with a stateless reset (`Endpoint::handle_first_packet`), a datagram with a
/// constant tail that anyone who knows the deployment key could draw from a client
/// whose connection is gone. So Initial packets are dropped once the handshake is over,
/// and everything is dropped once the connection is gone.
struct ClientAdmission {
    server_addr: SocketAddr,
    outcome: Arc<ClientOutcome>,
    /// The connection has ended.
    closed: Arc<AtomicBool>,
}

impl Admission for ClientAdmission {
    fn admit(&self, shape: Shape, datagram: &[u8], remote: SocketAddr) -> Admit {
        if self.passes(shape, datagram, remote) {
            Admit::Accept
        } else {
            Admit::Drop
        }
    }
}

impl ClientAdmission {
    /// Whether quinn gets to see `datagram`, which is already unmasked.
    fn passes(&self, shape: Shape, datagram: &[u8], remote: SocketAddr) -> bool {
        // Compare address and port only: an IPv6 socket address also carries a flow label
        // and a scope id, and an IPv4 peer shows up IPv4-mapped on a dual-stack socket.
        if remote.port() != self.server_addr.port()
            || remote.ip().to_canonical() != self.server_addr.ip().to_canonical()
        {
            return false;
        }
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        match shape {
            // The fixed bit of QUIC v1: neither end announces that it may be cleared,
            // and quinn drops a packet without it.
            Shape::Short => datagram.first().is_some_and(|first| first & FIXED_BIT != 0),
            Shape::Long => {
                // Every packet of the datagram, not the first one only: quinn hands
                // the others to the connection as well, and a connection reacts to
                // packets a Bud server never sends (a Version Negotiation packet ends
                // a handshake that has authenticated nothing yet).
                let mut rest = datagram;
                let mut handshake_seen = false;
                while let Some(first) = rest.first() {
                    if first & 0x80 == 0 {
                        // A 1-RTT packet is the rest of the datagram.
                        return first & FIXED_BIT != 0;
                    }
                    let Some(header) = LongHeader::parse(rest) else {
                        return false;
                    };
                    let known = header.version == BUD_VERSION
                        // The client's connection id is zero-length, and a server's
                        // has one length.
                        && header.dcid.is_empty()
                        && header.scid.len() == SERVER_CID_LEN
                        && match header.ty {
                            // No token: a server has none to send. Not behind a
                            // Handshake packet: a server puts the packets of a
                            // datagram in the order of their keys, and an Initial
                            // packet in that place was added by somebody who has the
                            // server public key and nothing else. Not once the
                            // handshake is over.
                            LongType::Initial => {
                                header.token_len == 0
                                    && !handshake_seen
                                    && !self.outcome.peer_finished.load(Ordering::Acquire)
                            }
                            LongType::Handshake => true,
                            // A server sends neither 0-RTT packets nor, in this
                            // protocol version, Retry.
                            LongType::ZeroRtt | LongType::Retry => false,
                        };
                    if !known {
                        return false;
                    }
                    handshake_seen |= header.ty == LongType::Handshake;
                    rest = &rest[header.packet_len..];
                }
                true
            }
        }
    }
}

/// Holds back the connection driver task until the application releases it.
///
/// quinn spawns the task that transmits for a connection as soon as the connection is
/// created. On a multi-threaded runtime that task can build the first datagram before the
/// application has written its first request, and the request would then miss the first
/// flight. Delaying the task's first poll gives the application a window in which
/// everything it writes is guaranteed to be considered for the first datagram.
struct Gate {
    /// The next spawned future is the one to hold back.
    armed: AtomicBool,
    open: watch::Sender<bool>,
    /// Set when the connection driver task ends, which is when quinn forgets the
    /// connection.
    closed: Arc<AtomicBool>,
}

/// Sets a flag when dropped.
struct SetOnDrop(Arc<AtomicBool>);

impl Drop for SetOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

impl Gate {
    fn release(&self) {
        self.open.send_replace(true);
    }
}

/// Releases the gate when dropped, so an abandoned connection attempt is still driven to
/// a clean close.
struct GateGuard(Arc<Gate>);

impl Drop for GateGuard {
    fn drop(&mut self) {
        self.0.release();
    }
}

struct GatedRuntime {
    inner: TokioRuntime,
    gate: Arc<Gate>,
}

impl fmt::Debug for GatedRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GatedRuntime")
    }
}

impl Runtime for GatedRuntime {
    fn new_timer(&self, i: Instant) -> Pin<Box<dyn AsyncTimer>> {
        self.inner.new_timer(i)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        if self.gate.armed.swap(false, Ordering::AcqRel) {
            let mut open = self.gate.open.subscribe();
            let closed = SetOnDrop(self.gate.closed.clone());
            tokio::spawn(async move {
                // An error means the sender is gone; run the task anyway.
                let _ = open.wait_for(|open| *open).await;
                future.await;
                // The driver ends when the connection is drained. From here on the
                // endpoint has no connection left and must not see another datagram.
                drop(closed);
            });
        } else {
            tokio::spawn(future);
        }
    }

    fn wrap_udp_socket(&self, t: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        self.inner.wrap_udp_socket(t)
    }

    fn now(&self) -> Instant {
        self.inner.now()
    }
}

/// Entry point for outgoing connections.
pub struct BudConnector;

impl BudConnector {
    /// Starts a connection attempt.
    ///
    /// Nothing is sent until [`BudConnecting::release`] or [`BudConnecting::established`]
    /// is called (or the returned value is dropped). Streams opened and data written on
    /// [`BudConnecting::connection`] before that point travel as 0-RTT data in the very
    /// first datagram, next to the handshake message.
    pub async fn connect(config: BudConnectorConfig) -> Result<BudConnecting> {
        let bind_addr = config.bind_addr.unwrap_or(match config.server_addr {
            SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
        });
        Self::connect_with_socket(std::net::UdpSocket::bind(bind_addr)?, config)
    }

    /// Like [`BudConnector::connect`], on an already bound UDP socket. The socket must not be
    /// shared with another connection. Must be called inside a Tokio runtime.
    pub fn connect_with_socket(
        socket: std::net::UdpSocket,
        config: BudConnectorConfig,
    ) -> Result<BudConnecting> {
        Self::connect_remembering(socket, config, Arc::default())
    }

    /// Like [`BudConnector::connect`], with the ports earlier connections left as dead.
    pub(crate) async fn connect_with_memory(
        config: BudConnectorConfig,
        memory: Arc<HopMemory>,
    ) -> Result<BudConnecting> {
        let bind_addr = config.bind_addr.unwrap_or(match config.server_addr {
            SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
        });
        Self::connect_remembering(std::net::UdpSocket::bind(bind_addr)?, config, memory)
    }

    fn connect_remembering(
        socket: std::net::UdpSocket,
        config: BudConnectorConfig,
        memory: Arc<HopMemory>,
    ) -> Result<BudConnecting> {
        Self::connect_with_crypto(socket, config, memory, |crypto| crypto)
    }

    /// [`BudConnector::connect_remembering`] with a say in what quinn gets as the
    /// connection's crypto configuration: `wrap` is given the one of this protocol and
    /// returns the one to use. (Tests put a client that breaks the handshake there.)
    fn connect_with_crypto(
        socket: std::net::UdpSocket,
        config: BudConnectorConfig,
        memory: Arc<HopMemory>,
        wrap: impl FnOnce(Arc<ClientCrypto>) -> Arc<dyn quinn::crypto::ClientConfig>,
    ) -> Result<BudConnecting> {
        if config.client_hello.len() > MAX_CLIENT_HELLO {
            return Err(Error::Config("client hello exceeds MAX_CLIENT_HELLO"));
        }
        if config.appearance != ClientAppearance::Stealth {
            return Err(Error::Config(
                "a connection of the HTTP/3 appearance is made with connect_h3",
            ));
        }
        if !config.cipher.is_stealth() {
            return Err(Error::Config(
                "AES-256-GCM is a cipher of TLS: choose AES-128-GCM or ChaCha20-Poly1305",
            ));
        }
        // The timestamp of message 1. A clock that gives none (it is set before 1970)
        // is not replaced by a made-up time.
        let timestamp = unix_now().ok_or(Error::Clock)?;
        // Reject low-order server keys up front: the handshake could never succeed.
        if crypto::dh(&crypto::random_array(), config.server_public_key.as_bytes()).is_none() {
            return Err(Error::InvalidKey);
        }
        let deployment = Deployment::new(&config.server_public_key);
        let outcome = Arc::new(ClientOutcome::default());
        let hop = match &config.hop {
            Some(hop) => {
                hop.validate(config.server_addr.port())?;
                Some(Hop::new(
                    config.server_addr,
                    hop.clone(),
                    outcome.clone(),
                    memory,
                    Instant::now(),
                    &mut random_below,
                ))
            }
            None => None,
        };
        let hop_shared = hop.as_ref().map(|hop| hop.shared().clone());
        let mut transport = config.transport;
        if let Some(shared) = &hop_shared {
            // The controllers report what the server newly acknowledged.
            transport.congestion = Some(AckWitness::wrap(
                transport.congestion.take(),
                shared.clone(),
            ));
        }
        // And they let the packet that closes the connection past a full window.
        let pass = Arc::new(ClosePass::default());
        transport.congestion = Some(pass.wrap(transport.congestion.take()));
        let transport = Arc::new(transport.build()?);

        let closed = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(SocketCounters::default());
        let mask = Mask::new(deployment.mask_key());
        let admission = Arc::new(ClientAdmission {
            server_addr: config.server_addr,
            outcome: outcome.clone(),
            closed: closed.clone(),
        });
        let socket = Arc::new(match hop {
            Some(hop) => BudSocket::hopping(socket, hop, mask, admission, counters)?,
            None => BudSocket::new(socket, mask, admission, counters)?,
        });

        let gate = Arc::new(Gate {
            armed: AtomicBool::new(false),
            open: watch::Sender::new(false),
            closed: closed.clone(),
        });
        let runtime = Arc::new(GatedRuntime {
            inner: TokioRuntime,
            gate: gate.clone(),
        });

        let mut endpoint_config = EndpointConfig::new(Arc::new(ResetKey::random()));
        endpoint_config
            .supported_versions(vec![BUD_VERSION])
            .grease_quic_bit(false)
            // Zero-length client connection ids: packets from the server carry none.
            .cid_generator(|| Box::new(RandomConnectionIdGenerator::new(0)));
        let endpoint = Endpoint::new_with_abstract_socket(endpoint_config, None, socket, runtime)?;

        let mut client_config = quinn::ClientConfig::new(wrap(Arc::new(ClientCrypto {
            server_public: config.server_public_key,
            deployment,
            user_key: config.user_key,
            cipher: config.cipher,
            client_hello: config.client_hello,
            timestamp,
            outcome: outcome.clone(),
            hop: hop_shared.clone(),
        })));
        client_config
            .version(BUD_VERSION)
            .transport_config(transport)
            // The Initial keys are a function of this id and the deployment key, so it
            // must be 16 fresh random bytes for every attempt.
            .initial_dst_cid_provider(Arc::new(|| {
                ConnectionId::new(&crypto::random_array::<INITIAL_DCID_LEN>())
            }))
            // Address validation tokens are not used.
            .token_store(Arc::new(quinn::NoneTokenStore));

        // The endpoint driver is already running; the next task quinn spawns on this
        // runtime is the connection driver.
        gate.armed.store(true, Ordering::Release);
        let guard = GateGuard(gate);
        let connecting = endpoint.connect_with(client_config, config.server_addr, "bud")?;
        let (connection, established) = connecting
            .into_0rtt()
            .map_err(|_| Error::Config("0-RTT keys unavailable"))?;

        Ok(BudConnecting {
            connection,
            established,
            gate: guard,
            outcome,
            endpoint,
            closed,
            handshake_timeout: config.handshake_timeout,
            hop: hop_shared,
            pass,
        })
    }
}

#[cfg(feature = "h3")]
impl BudConnector {
    /// Connects in the HTTP/3 appearance
    /// ([`BudConnectorConfig::appearance`]): a standard QUIC connection with TLS
    /// 1.3, on which one request authenticates both ends. Returns when the server
    /// has taken that request; from then on the connection is the tunnel's, as in
    /// the other appearance. Nothing can be sent before, so there is no
    /// [`BudConnecting`] here and no 0-RTT data.
    ///
    /// A server that does not take the request answers it like any other request
    /// that is no GET: [`Error::Refused`] with that status.
    pub async fn connect_h3(config: BudConnectorConfig) -> Result<BudConnection> {
        let bind_addr = config.bind_addr.unwrap_or(match config.server_addr {
            SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
        });
        Self::connect_h3_with_socket(std::net::UdpSocket::bind(bind_addr)?, config).await
    }

    /// Like [`BudConnector::connect_h3`], on an already bound UDP socket. The socket
    /// must not be shared with another connection.
    pub async fn connect_h3_with_socket(
        socket: std::net::UdpSocket,
        config: BudConnectorConfig,
    ) -> Result<BudConnection> {
        let ClientAppearance::H3(h3) = &config.appearance else {
            return Err(Error::Config(
                "connect_h3 needs the HTTP/3 appearance in the configuration",
            ));
        };
        h3.validate()?;
        if config.client_hello.len() > MAX_CLIENT_HELLO {
            return Err(Error::Config("client hello exceeds MAX_CLIENT_HELLO"));
        }
        if config.hop.is_some() {
            return Err(Error::Config(
                "the HTTP/3 appearance stays on one port: no port hopping",
            ));
        }
        if crypto::dh(&crypto::random_array(), config.server_public_key.as_bytes()).is_none() {
            return Err(Error::InvalidKey);
        }
        let pass = Arc::new(ClosePass::default());
        let mut transport = config.transport.clone();
        transport.congestion = Some(pass.wrap(transport.congestion.take()));
        // The server opens the three unidirectional streams of HTTP/3.
        transport.max_concurrent_uni_streams = crate::h3::UNI_STREAMS;
        let transport = transport.build()?;
        let client_config =
            rose_core::quic::build_client_config(&h3.verify, &[crate::h3::ALPN], transport)
                .map_err(Error::Core)?;

        let socket = Arc::new(BudSocket::plain(
            socket,
            Arc::new(SocketCounters::default()),
        )?);
        let endpoint = Endpoint::new_with_abstract_socket(
            rose_core::quic::build_endpoint_config(),
            None,
            socket,
            Arc::new(TokioRuntime),
        )?;
        let connecting =
            endpoint.connect_with(client_config, config.server_addr, &h3.server_name)?;
        // One limit for the TLS handshake and the request that authenticates.
        let deadline = tokio::time::Instant::now() + config.handshake_timeout;
        let connection = match tokio::time::timeout_at(deadline, connecting).await {
            Ok(connection) => connection?,
            // The attempt is closed when it is dropped.
            Err(_) => return Err(Error::HandshakeTimeout),
        };
        // From here on the connection is not closed by being dropped: the tasks that
        // hold its HTTP/3 streams have it for as long as it is open. So it is closed
        // on every way out of here that is not a tunnel, the time limit among them.
        let authenticated = tokio::time::timeout_at(
            deadline,
            crate::h3::client::authenticate(
                &connection,
                &config.server_public_key,
                &config.user_key,
                &config.client_hello,
                h3,
            ),
        )
        .await
        .unwrap_or(Err(Error::HandshakeTimeout));
        let server_settings = match authenticated {
            Ok(settings) => settings,
            Err(error) => {
                pass.close(
                    &connection,
                    VarInt::from_u32(crate::h3::codec::H3_NO_ERROR),
                    b"",
                );
                return Err(error);
            }
        };
        Ok(BudConnection {
            connection,
            server_settings,
            zero_rtt_accepted: false,
            endpoint,
            hop: None,
            pass,
        })
    }
}

/// A connection attempt whose first flight has not necessarily been sent yet.
pub struct BudConnecting {
    connection: quinn::Connection,
    established: quinn::ZeroRttAccepted,
    gate: GateGuard,
    outcome: Arc<ClientOutcome>,
    endpoint: Endpoint,
    closed: Arc<AtomicBool>,
    handshake_timeout: Duration,
    hop: Option<Arc<HopShared>>,
    pass: Arc<ClosePass>,
}

impl BudConnecting {
    /// The QUIC connection, usable for 0-RTT data right away.
    ///
    /// Data written before the handshake completes is not forward secret and is discarded
    /// by a server that does not accept 0-RTT; see [`BudConnection::zero_rtt_accepted`].
    pub fn connection(&self) -> &quinn::Connection {
        &self.connection
    }

    /// The hopping state of a client with a port set.
    pub(crate) fn hop(&self) -> Option<&Arc<HopShared>> {
        self.hop.as_ref()
    }

    /// What the connection is to be closed through.
    pub(crate) fn pass(&self) -> &Arc<ClosePass> {
        &self.pass
    }

    /// Closes the connection. See [`BudConnection::close`].
    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        self.pass.close(&self.connection, error_code, reason);
    }

    /// What the handshake has brought so far.
    pub(crate) fn outcome(&self) -> &Arc<ClientOutcome> {
        &self.outcome
    }

    /// Counters of the port hopping, for a client with a port set.
    pub fn hop_stats(&self) -> Option<HopStats> {
        self.hop.as_ref().map(|hop| hop.stats())
    }

    /// Lets the first flight go out. Idempotent.
    pub fn release(&self) {
        self.gate.0.release();
    }

    /// Releases the first flight if necessary and waits for the handshake to complete.
    pub async fn established(self) -> Result<BudConnection> {
        let Self {
            connection,
            established,
            gate,
            outcome,
            endpoint,
            closed,
            handshake_timeout,
            hop,
            pass,
        } = self;
        drop(gate);
        let accepted = match tokio::time::timeout(handshake_timeout, established).await {
            Ok(accepted) => accepted,
            Err(_) => {
                // Nothing the server might still send is of use.
                closed.store(true, Ordering::Release);
                pass.close(&connection, 0u32.into(), b"");
                return Err(Error::HandshakeTimeout);
            }
        };
        if let Some(reason) = connection.close_reason() {
            closed.store(true, Ordering::Release);
            return Err(Error::Connection(reason));
        }
        Ok(BudConnection {
            connection,
            server_settings: outcome.settings.get().cloned().unwrap_or_default(),
            zero_rtt_accepted: accepted,
            endpoint,
            hop,
            pass,
        })
    }
}

impl fmt::Debug for BudConnecting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BudConnecting")
            .field("remote_address", &self.connection.remote_address())
            .finish_non_exhaustive()
    }
}

/// An established client connection.
pub struct BudConnection {
    /// The QUIC connection.
    pub connection: quinn::Connection,
    /// The application bytes the server put in handshake message 2.
    pub server_settings: Vec<u8>,
    /// Whether the server accepted the data sent before the handshake completed. When
    /// `false`, streams opened before that point were discarded and must be re-opened.
    pub zero_rtt_accepted: bool,
    endpoint: Endpoint,
    hop: Option<Arc<HopShared>>,
    pass: Arc<ClosePass>,
}

impl BudConnection {
    /// The client endpoint that owns this connection's UDP socket.
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Closes the connection and tells the server, whatever the congestion window
    /// says.
    ///
    /// `quinn::Connection::close` on [`BudConnection::connection`] does not send its
    /// packet while data waits behind a full window, and neither does dropping the
    /// last handle of the connection, nor quinn when it closes the connection over a
    /// packet that broke the protocol: the server then keeps its end until its idle
    /// timeout (section 12 of `PROTOCOL.md`). A `BudClient` watches its connection
    /// and lets that packet out whatever closed it.
    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        self.pass.close(&self.connection, error_code, reason);
    }

    /// Counters of the port hopping, for a client with a port set.
    pub fn hop_stats(&self) -> Option<HopStats> {
        self.hop.as_ref().map(|hop| hop.stats())
    }

    /// What the connection is to be closed through.
    #[cfg(feature = "h3")]
    pub(crate) fn pass(&self) -> &Arc<ClosePass> {
        &self.pass
    }
}

impl fmt::Debug for BudConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BudConnection")
            .field("remote_address", &self.connection.remote_address())
            .field("zero_rtt_accepted", &self.zero_rtt_accepted)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[path = "../tests/unit/connector.rs"]
mod tests;
