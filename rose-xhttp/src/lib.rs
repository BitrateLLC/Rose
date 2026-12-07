//! Async Tokio Xray XHTTP (SplitHTTP) server transport library.
//!
//! Serves XHTTP over HTTP/1.1, h2c, and HTTP/2 (`stream-one`, `stream-up`, and
//! `packet-up` modes) and yields logical full-duplex [`XhttpStream`]s
//! implementing [`tokio::io::AsyncRead`] and [`tokio::io::AsyncWrite`] for
//! upper-layer protocols such as VLESS or VMess.
//!
//! To run over built-in TLS 1.3 (enabled by the default `tls` feature via
//! `rose-core`), set [`ServerConfig::tls`] via [`ServerConfig::with_tls`].
//! To run over an externally terminated stream (such as REALITY), pass the
//! stream to [`XhttpServer::serve_io`].

mod config;
mod error;
mod first_request_deadline;
mod server;
mod stream;
mod upload_queue;
mod xpadding;

pub use config::{Placement, RangeConfig, ServerConfig, XhttpMode};
pub use error::{Error, Result};
#[cfg(feature = "tls")]
pub use rose_core::reality;
#[cfg(feature = "tls")]
pub use rose_core::tls;
#[cfg(feature = "tls")]
pub use rose_core::{parse_short_id, RealityConfig, ServerSigningKey, TlsConfig};
pub use server::{XhttpListener, XhttpServer};
pub use stream::{XhttpReadHalf, XhttpStream, XhttpWriteHalf};
pub use xpadding::{
    generate_padding, generate_tokenish_padding_base62, huffman_encode_len, PaddingMethod,
};
