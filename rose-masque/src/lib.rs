//! 100% pure-Rust async Tokio MASQUE server library supporting both
//! **RFC 9298 (`connect-udp`)** and **RFC 9484 (`connect-ip`)** over HTTP/3 QUIC.

mod capsule;
mod error;
mod h3;
mod pool;
mod server;

pub use capsule::{AssignedAddress, Capsule, IpRoute};
pub use error::{Error, Result};
pub use pool::IpPool;
pub use rose_core::quic;
pub use rose_core::tls;
pub use rose_core::{
    Address, BoxFuture, Destination, Dialer, Endpoint, ServerSigningKey, SessionContext, TlsConfig,
};
pub use server::{IpTunnelHandler, IpTunnelSession, MasqueServer, MasqueUser, ServerConfig};
