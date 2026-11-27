//! Async Tokio Rust server library for the **NaiveProxy** protocol over HTTP/1.1 and HTTP/2.

mod error;
pub mod padding;
mod server;

pub use error::{Error, Result};
pub use padding::{
    generate_padding_header, NaivePaddingReader, NaivePaddingWriter, NAIVE_PADDING_COUNT,
};
#[cfg(feature = "tls")]
pub use rose_core::tls::{ServerSigningKey, TlsConfig};
pub use rose_core::{
    Address, BoxFuture, DefaultDialer, Destination, Dialer, Endpoint, SessionContext,
};
pub use server::{MasqueradeResponse, NaiveServer, NaiveUser, ServerConfig};
