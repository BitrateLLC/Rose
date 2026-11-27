//! Async Tokio Trojan server library (inbound) with built-in TLS 1.3 and
//! Xray-compatible SNI / ALPN / HTTP path fallback routing.
//!
//! Built on top of [`rose_core`] for shared SOCKS5 address serialization,
//! async `Dialer` destination policy hooks, and pure-Rust RFC 8446 TLS 1.3.

mod error;
mod fallback;
mod protocol;
mod server;
mod session;

pub use error::{Error, Result};
pub use fallback::{Fallback, FallbackMetadata};
pub use protocol::hash_password;
pub use rose_core::tls;
pub use rose_core::{
    Address, BoxFuture, Destination, Dialer, Endpoint, ServerSigningKey, SessionContext, TlsConfig,
};
pub use server::{ServerConfig, TrojanServer, TrojanUser};
