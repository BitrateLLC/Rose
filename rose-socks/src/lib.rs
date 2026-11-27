//! Async Tokio SOCKS5 (RFC 1928 / RFC 1929) and SOCKS4/4a inbound server
//! library built on [`rose_core`].

mod error;
mod protocol;
mod server;

pub use error::{Error, Result};
#[cfg(feature = "tls")]
pub use rose_core::tls;
#[cfg(feature = "tls")]
pub use rose_core::{ServerSigningKey, TlsConfig};
pub use rose_core::{Address, BoxFuture, Destination, Dialer, Endpoint, SessionContext};
pub use server::{ServerConfig, SocksServer, SocksUser};
