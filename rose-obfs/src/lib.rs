//! 100% pure-Rust async Tokio `simple-obfs` (HTTP and TLS) server transport
//! compatible with `sing-box/transport/simple-obfs` and `shadowsocks/simple-obfs`.

mod error;
mod http_obfs;
mod server;
mod tls_obfs;

pub use error::{Error, Result};
pub use rose_core::Endpoint;
pub use server::{ObfsMode, ObfsServer, ObfsStream, ServerConfig};
