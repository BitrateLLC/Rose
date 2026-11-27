use thiserror::Error;

/// Error type returned by [`crate::NaiveServer`] operations.
#[derive(Debug, Error)]
pub enum Error {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("core error: {0}")]
    Core(#[from] rose_core::Error),

    #[error("http error: {0}")]
    Http(String),

    #[error("at least one user must be configured")]
    MissingUsers,

    #[error("username must not be empty or contain ':'")]
    InvalidUsername,

    #[error("duplicate username")]
    DuplicateUser,

    #[error("handshake timed out")]
    HandshakeTimeout,

    #[error("invalid target authority")]
    InvalidTarget,
}

pub type Result<T> = std::result::Result<T, Error>;
