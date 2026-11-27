use thiserror::Error;

/// Error type returned by [`crate::HttpUpgradeServer`] operations.
#[derive(Debug, Error)]
pub enum Error {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("core error: {0}")]
    Core(#[from] rose_core::Error),

    #[error("handshake timed out")]
    HandshakeTimeout,

    #[error("invalid HTTP upgrade request")]
    InvalidRequest,

    #[error("HTTP request headers too large")]
    HeadersTooLarge,

    #[error("request host mismatch")]
    HostMismatch,

    #[error("request path mismatch")]
    PathMismatch,
}

pub type Result<T> = std::result::Result<T, Error>;
