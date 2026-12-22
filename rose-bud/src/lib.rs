//! The Bud UDP proxy protocol: transport and proxy layer.
//!
//! Bud runs QUIC's transport machinery (loss recovery, congestion control, streams,
//! datagrams, path MTU discovery, connection migration, key update) with three changes:
//!
//! * the TLS 1.3 handshake is replaced by a two-message Noise-style handshake that is
//!   authenticated by the server's static X25519 key and a per-user pre-shared key, and
//!   that lets the client send application data in its very first datagram;
//! * every UDP datagram is covered by a keyed mask, so that no byte on the wire is
//!   constant or recognisable without the server's public key;
//! * the server answers nothing it cannot authenticate: unknown clients, replays, probes
//!   and other QUIC versions get no reply at all.
//!
//! On top of that transport the proxy layer relays TCP connections on QUIC streams and
//! UDP packets in QUIC datagrams.
//!
//! The byte-exact wire format is specified in `PROTOCOL.md` next to this crate.
//!
//! # Layers
//!
//! * [`BudServer`] is the proxy: it relays what authenticated clients ask for to
//!   destinations it dials through a [`rose_core::Dialer`].
//! * [`BudListener`] is the transport on its own. It hands out plain
//!   [`quinn::Connection`]s.
//!
//! Rose is a server: this crate has no client.
//!
//! # Proxy server
//!
//! ```no_run
//! # async fn demo() -> rose_bud::Result<()> {
//! use rose_bud::rose_core::Endpoint;
//! use rose_bud::{BudServer, BudServerConfig, BudUser, ServerKeys, UserKey};
//!
//! let keys = ServerKeys::generate();
//! let users = vec![BudUser::new("alice", UserKey::generate())];
//! let config = BudServerConfig::new(Endpoint::new("0.0.0.0", 443), keys, users);
//! BudServer::new(config)?.run().await
//! # }
//! ```
//!
//! # Transport only
//!
//! ```no_run
//! # async fn demo() -> rose_bud::Result<()> {
//! use rose_bud::{BudListener, BudListenerConfig, BudUser, ServerKeys, UserKey};
//!
//! let keys = ServerKeys::generate();
//! let users = vec![BudUser::new("alice", UserKey::generate())];
//! let listener = BudListener::bind("0.0.0.0:443".parse().unwrap(), BudListenerConfig::new(keys, users))?;
//! while let Some(incoming) = listener.accept().await {
//!     // `incoming.connection` is a `quinn::Connection`; 0-RTT streams are readable now.
//!     let _ = incoming;
//! }
//! # Ok(())
//! # }
//! ```

mod arrival;
pub mod bbr;
mod budget;
mod cid;
pub mod cli;
mod config;
pub mod congestion;
mod crypto;
mod error;
mod flight;
#[cfg(feature = "h3")]
pub mod h3;
mod keys;
mod listener;
mod mask;
mod noise;
mod packet;
mod ports;
pub mod protocol;
mod quarantine;
pub mod quic;
mod server;
mod session;
mod socket;
mod stream;
pub mod udp;
mod users;
mod wire;

pub use config::{
    BUD_VERSION, BudTransport, DECLARED_RATE_RECEIVE_WINDOW, DECLARED_RATE_STREAM_RECEIVE_WINDOW,
    DEFAULT_ACK_THRESHOLD, INITIAL_MTU, MAX_ACK_THRESHOLD, MAX_CLIENT_HELLO, MAX_SERVER_SETTINGS,
    TransportTuner, ZERO_RTT_MAX_BIDI_STREAMS, ZERO_RTT_MAX_DATA, ZERO_RTT_MAX_DATAGRAM_FRAME,
    ZERO_RTT_MAX_STREAM_DATA, ZERO_RTT_STREAM_WINDOW_FACTOR,
};
pub use congestion::{Brutal, BrutalFactory, BrutalHandle, CongestionControl, MIN_BRUTAL_RATE};
pub use error::{Error, Result};
#[cfg(feature = "h3")]
pub use h3::{H3Limits, H3ServerConfig};
pub use keys::{MIN_USER_SECRET_LEN, ServerKeys, ServerPublicKey, UID_LEN, UserKey};
pub use listener::{
    BudIncoming, BudListener, BudListenerConfig, BudStats, BudUser, CongestionSelector,
    MAX_LISTEN_PORTS, ServerAppearance, ServerSettings, SettingsProvider,
};
pub use mask::{MIN_LONG_DATAGRAM, MIN_SHORT_DATAGRAM};
pub use noise::TIMESTAMP_WINDOW_SECS;
pub use packet::BudCipher;
pub use ports::PortSet;
pub use protocol::{Hello, Settings, Status};
pub use quarantine::STARTUP_QUARANTINE;
pub use quic::QuicPolicy;
pub use server::{BudServer, BudServerConfig};
pub use session::BudHandshakeData;
pub use stream::STREAM_ABORTED;
pub use udp::UdpStats;

/// The quinn version this crate is built on; connections are plain [`quinn::Connection`]s.
pub use quinn;
/// The Rose core crate, whose `Dialer`, `Destination` and `Endpoint` appear in this
/// crate's interfaces.
pub use rose_core;

/// Compiles the code in `README.md` as a documentation test.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;
