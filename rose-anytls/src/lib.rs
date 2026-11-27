//! Async Tokio Rust server library for the **AnyTLS** (v1/v2) proxy protocol.

mod error;
mod padding;
pub mod protocol;
mod server;
mod session;

pub use error::{Error, Result};
pub use padding::{PaddingScheme, DEFAULT_PADDING_SCHEME};
pub use protocol::hash_password;
pub use rose_core::reality::RealityConfig;
pub use rose_core::tls::{ServerSigningKey, TlsConfig};
pub use rose_core::{
    Address, BoxFuture, DefaultDialer, Destination, Dialer, Endpoint, SessionContext,
};
pub use server::{AnyTlsServer, AnyTlsUser, ServerConfig};
