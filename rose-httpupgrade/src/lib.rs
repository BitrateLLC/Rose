//! Async Tokio Rust server library for the **HTTPUpgrade** transport protocol.

mod error;
mod server;
mod stream;

pub use error::{Error, Result};
#[cfg(feature = "tls")]
pub use rose_core::reality::RealityConfig;
#[cfg(feature = "tls")]
pub use rose_core::tls::{ServerSigningKey, TlsConfig};
pub use rose_core::Endpoint;
pub use server::{HttpUpgradeServer, ServerConfig, TransportStream};
pub use stream::HttpUpgradeStream;
