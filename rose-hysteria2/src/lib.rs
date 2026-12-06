//! Async Tokio 100% pure-Rust server library for the **Hysteria 2** QUIC proxy protocol.

mod error;
pub mod h3;
pub mod protocol;
pub mod salamander;
mod server;
mod udp;

pub use error::{Error, Result};
pub use rose_core::tls::{ServerSigningKey, TlsConfig};
pub use rose_core::{
    Address, BoxFuture, DefaultDialer, Destination, Dialer, Endpoint, SessionContext,
};
pub use salamander::{blake2b_256, SalamanderObfs, SalamanderUdpSocket};
pub use server::{Hysteria2Server, Hysteria2User, MasqueradeConfig, ServerConfig};
pub use udp::UdpDropStats;
