//! Async Tokio VMess AEAD server library (inbound) with built-in TLS 1.3.
//!
//! Built on top of [`rose_core`] for shared Xray/V2Ray address serialization,
//! UUID parsing, async `Dialer` policy hooks, pure-Rust RFC 8446 TLS 1.3,
//! `packetaddr` (`sp.packet-addr.v2fly.arpa`), and `XUDP` (`CommandMux = 0x03`).

mod chunk;
mod crypto;
mod error;
mod protocol;
mod server;
mod session;

pub use error::{Error, Result};
pub use protocol::Security;
pub use rose_core::tls;
pub use rose_core::{
    Address, BoxFuture, Destination, Dialer, Endpoint, ServerSigningKey, SessionContext, TlsConfig,
    Uuid,
};
pub use server::{ServerConfig, VmessServer, VmessUser};
