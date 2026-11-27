//! Async Tokio 100% pure-Rust server library for the **TUIC v5** QUIC proxy protocol.

mod error;
pub mod protocol;
mod server;
mod udp;

pub use error::{Error, Result};
pub use rose_core::tls::{ServerSigningKey, TlsConfig};
pub use rose_core::{
    Address, BoxFuture, DefaultDialer, Destination, Dialer, Endpoint, SessionContext, Uuid,
};
pub use server::{ServerConfig, TuicServer, TuicUser};
