//! Async Tokio Rust pure-Rust RFC 6455 **WebSocket** transport server library.

mod error;
mod server;
mod stream;

pub use error::{Error, Result};
#[cfg(feature = "tls")]
pub use rose_core::reality::RealityConfig;
#[cfg(feature = "tls")]
pub use rose_core::tls::{ServerSigningKey, TlsConfig};
pub use rose_core::Endpoint;
pub use server::{ServerConfig, WsServer};
pub use stream::{WsReader, WsStream, WsWriter};
