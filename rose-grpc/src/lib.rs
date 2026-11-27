//! Async Tokio Rust HTTP/2 **gRPC (Gun & Multi)** transport server library.

pub mod codec;
mod error;
mod server;
mod stream;

pub use error::{Error, Result};
#[cfg(feature = "tls")]
pub use rose_core::reality::RealityConfig;
#[cfg(feature = "tls")]
pub use rose_core::tls::{ServerSigningKey, TlsConfig};
pub use rose_core::Endpoint;
pub use server::{GrpcServer, ServerConfig};
pub use stream::{GrpcMode, GrpcReader, GrpcResponseBody, GrpcStream, GrpcWriter};
