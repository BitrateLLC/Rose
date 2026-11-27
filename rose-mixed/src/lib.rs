//! Async Tokio Mixed inbound proxy server serving SOCKS4/4a, SOCKS5, and
//! HTTP/HTTPS (`CONNECT` + forward HTTP) on a single port, modeled after
//! sing-box's `mixed` inbound.

mod error;
mod server;

pub use error::{Error, Result};
#[cfg(feature = "tls")]
pub use rose_core::tls;
#[cfg(feature = "tls")]
pub use rose_core::{ServerSigningKey, TlsConfig};
pub use rose_core::{Address, BoxFuture, Destination, Dialer, Endpoint, SessionContext};
pub use server::{MixedServer, MixedUser, ServerConfig};
