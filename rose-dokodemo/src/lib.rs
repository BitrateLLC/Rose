//! Async Tokio Dokodemo-Door / Direct TCP & UDP forwarding inbound server
//! modeled after Xray-core's `dokodemo-door` and sing-box's `direct` inbound.

mod error;
mod server;

pub use error::{Error, Result};
#[cfg(feature = "tls")]
pub use rose_core::tls;
#[cfg(feature = "tls")]
pub use rose_core::{ServerSigningKey, TlsConfig};
pub use rose_core::{Address, BoxFuture, Destination, Dialer, Endpoint, SessionContext};
pub use server::{DokodemoServer, ServerConfig};
