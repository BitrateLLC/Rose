//! Shared async Tokio core primitives for Rose proxy server crates
//! (`rose-vless`, `rose-vmess`, `rose-xhttp`, `rose-snell`, etc.).
//!
//! Includes address serialization, UUID parsing, async `Dialer` destination
//! policy hooks, pure-Rust RFC 8446 TLS 1.3 server termination, `packetaddr`
//! (V2Ray 5+), `XUDP` (`CommandMux = 0x03`), and event-driven Tokio UDP relay
//! helpers.

pub mod address;
pub mod error;
pub mod packetaddr;
pub mod policy;
#[cfg(feature = "quic")]
pub mod quic;
#[cfg(feature = "tls")]
pub mod reality;
#[cfg(feature = "tls")]
pub mod tls;
pub mod udp;
pub mod uuid;
pub mod xudp;

pub use address::{Address, Destination, Endpoint};
pub use error::{Error, Result};
pub use policy::{
    with_optional_timeout, BoxFuture, DefaultDialer, Dialer, MeteredReadHalf, MeteredTcpStream,
    MeteredWriteHalf, SessionContext, TrafficHook,
};
#[cfg(feature = "tls")]
pub use reality::{parse_short_id, RealityConfig};
#[cfg(feature = "tls")]
pub use tls::{ServerSigningKey, TlsConfig};
pub use uuid::Uuid;
