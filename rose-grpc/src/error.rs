use thiserror::Error;

/// Error type returned by [`crate::GrpcServer`] operations.
#[derive(Debug, Error)]
pub enum Error {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("core error: {0}")]
    Core(#[from] rose_core::Error),

    #[error("http2 error: {0}")]
    Http2(String),

    #[error("invalid gRPC frame: {0}")]
    InvalidFrame(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;
