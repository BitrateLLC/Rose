//! Async Tokio HTTP/HTTPS proxy server library (inbound) supporting HTTP
//! `CONNECT` tunneling, plain HTTP request forwarding, Basic authentication,
//! and optional built-in TLS 1.3 via [`rose_core`].

mod error;
mod server;

pub use error::{Error, Result};
#[cfg(feature = "tls")]
pub use rose_core::tls;
#[cfg(feature = "tls")]
pub use rose_core::{ServerSigningKey, TlsConfig};
pub use rose_core::{Address, BoxFuture, Destination, Dialer, Endpoint, SessionContext};
pub use server::{HttpProxyServer, HttpUser, ServerConfig};
