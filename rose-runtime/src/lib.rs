//! Pluggable, feature-gated assembly runtime for the Rose proxy crate ecosystem.
//!
//! `rose-runtime` unifies every standalone `rose-*` transport, obfuscation layer,
//! stream proxy protocol, integrated QUIC/L3 protocol, and outbound [`Dialer`] behind
//! small, object-safe traits:
//!
//! - [`StreamProtocol`]: handles one accepted [`BoxedStream`] (e.g. VLESS, VMess, Trojan,
//!   Shadowsocks, Snell v4/v5/v6, SOCKS, HTTP, Mixed, Dokodemo, AnyTLS, Naive, or custom).
//! - [`StreamUpgrade`]: stackable stream-level middleware (e.g. WebSocket, HTTPUpgrade,
//!   Simple-Obfs, ShadowTLS) composable ahead of any [`StreamProtocol`] via [`LayeredProtocol`].
//! - [`StreamTransport`]: listener/endpoint accept loop (TCP/TLS/REALITY, WS, gRPC, XHTTP,
//!   HTTPUpgrade, H2, QUIC, mKCP, Obfs, ShadowTLS) dispatching streams to any [`StreamProtocol`].
//! - [`Inbound`]: top-level runnable server unit (either a [`ComposedInbound`] or a standalone
//!   adapter such as Hysteria, Hysteria2, TUIC, Bud, MASQUE, WireGuard, or UDP relays).
//! - [`Registry`]: dynamic plugin registry to register and wire transports, upgrades, protocols,
//!   and dialers by name.
//! - [`RouterDialer`] & [`HookedDialer`]: pluggable ACL/routing/observability [`Dialer`]
//!   middleware shared across all inbounds.
//! - [`Runtime`] & [`RuntimeHandle`]: multi-inbound lifecycle manager supporting graceful
//!   shutdown and live hot-plugging (`spawn_inbound` / `stop_inbound`).

pub mod error;
pub mod inbounds;
pub mod protocols;
pub mod registry;
pub mod router;
pub mod runtime;
pub mod stream;
pub mod traits;
pub mod transports;

pub use error::{BoxError, Error, Result};
pub use registry::Registry;
pub use rose_core::{Address, BoxFuture, DefaultDialer, Destination, Dialer, Endpoint, SessionContext};
pub use router::{
    AllOfRule, AnyRule, CidrRule, DialHook, DomainStrategy, DomainSuffixRule, ExactHostRule, HookedDialer,
    PortRule, RouteAction, RouteRule, RouterDialer, UserRule,
};
pub use runtime::{ComposedInbound, Runtime, RuntimeHandle};
pub use stream::{AsyncIo, BoxedStream, StreamMeta};
pub use traits::{
    Inbound, LayeredProtocol, ShutdownSignal, StreamProtocol, StreamTransport, StreamUpgrade,
    UpgradeOutcome,
};
pub use transports::TcpTransport;
