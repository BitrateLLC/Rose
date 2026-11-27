//! Async Tokio VLESS v0 server library (inbound) with built-in pure-Rust
//! TLS 1.3 (via [`rose_core::tls`]), XTLS/REALITY, and `xtls-rprx-vision` flow
//! support.

mod error;
mod protocol;
mod server;
mod session;
pub mod vision;

pub use error::{Error, Result};
pub use rose_core::reality;
pub use rose_core::tls;
pub use rose_core::{
    parse_short_id, Address, BoxFuture, Destination, Dialer, Endpoint, RealityConfig,
    ServerSigningKey, SessionContext, TlsConfig, Uuid,
};
pub use server::{SecurityMode, ServerConfig, VlessServer, VlessUser};
pub use vision::FLOW_VISION;
