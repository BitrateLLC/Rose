//! 100% pure-Rust async Tokio V2Ray QUIC stream transport server library
//! aligned with sing-box's `v2rayquic` transport (plain QUIC + ALPN `h3`,
//! without legacy Xray QUIC outer packet encryption/headers).

mod error;
mod server;
mod stream;

pub use error::{Error, Result};
pub use rose_core::quic;
pub use rose_core::tls;
pub use rose_core::{Endpoint, ServerSigningKey, TlsConfig};
pub use server::{QuicTransportServer, ServerConfig};
pub use stream::{QuicReader, QuicStream, QuicWriter};
