//! 100% pure-Rust async Tokio mKCP reliable UDP transport server compatible
//! with Xray-core (`transport/internet/kcp` and `finalmask/mkcp`).

mod conn;
mod crypto;
mod error;
mod header;
mod segment;
mod server;

pub use conn::{MkcpReader, MkcpStream, MkcpWriter};
pub use crypto::MkcpSecurity;
pub use error::{Error, Result};
pub use header::MkcpHeader;
#[cfg(feature = "tls")]
pub use rose_core::tls;
#[cfg(feature = "tls")]
pub use rose_core::{ServerSigningKey, TlsConfig};
pub use rose_core::Endpoint;
pub use server::{MkcpConfig, MkcpServer};
