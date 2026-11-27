//! 100% pure-Rust async Tokio ShadowTLS (v1 / v2 / v3) inbound server library
//! modeled after sing-box's `shadowtls` inbound and `ihciah/shadow-tls`.

mod crypto;
mod error;
mod protocol;
mod server;
mod stream;

pub use error::{Error, Result};
pub use rose_core::{Address, BoxFuture, Destination, Dialer, Endpoint, SessionContext};
pub use server::{
    AcceptOutcome, HandshakeTarget, ServerConfig, ShadowTlsServer, ShadowTlsUser,
    ShadowTlsVersion, WildcardSni,
};
pub use stream::{ShadowTlsReader, ShadowTlsStream, ShadowTlsWriter};
