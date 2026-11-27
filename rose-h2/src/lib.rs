//! 100% pure-Rust async Tokio V2Ray HTTP/2 (`h2` / `h2c`) and HTTP streaming
//! transport server library modeled after sing-box's `v2rayhttp` transport.

mod error;
mod server;
mod stream;

pub use error::{Error, Result};
#[cfg(feature = "tls")]
pub use rose_core::reality;
#[cfg(feature = "tls")]
pub use rose_core::tls;
#[cfg(feature = "tls")]
pub use rose_core::{RealityConfig, ServerSigningKey, TlsConfig};
pub use rose_core::Endpoint;
pub use server::{H2TransportServer, ServerConfig};
pub use stream::{H2Reader, H2Stream, H2Writer};
