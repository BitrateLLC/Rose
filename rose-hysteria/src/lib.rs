//! 100% pure-Rust async Tokio Hysteria v1 inbound server library
//! (QUIC + Control Stream + TCP/UDP Relay + optional XPlus obfuscation).

mod error;
mod protocol;
mod server;
mod udp;
mod xplus;

pub use error::{Error, Result};
pub use rose_core::quic;
pub use rose_core::tls;
pub use rose_core::{
    Address, BoxFuture, Destination, Dialer, Endpoint, ServerSigningKey, SessionContext, TlsConfig,
};
pub use server::{HysteriaServer, HysteriaUser, ServerConfig};
pub use udp::UdpDropStats;
pub use xplus::{XPlusObfs, XPlusUdpSocket};
