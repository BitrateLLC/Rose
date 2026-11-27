use thiserror::Error;

/// Error type returned by [`crate::AnyTlsServer`] operations.
#[derive(Debug, Error)]
pub enum Error {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("core error: {0}")]
    Core(#[from] rose_core::Error),

    #[error("at least one user must be configured")]
    MissingUsers,

    #[error("user password must not be empty")]
    EmptyPassword,

    #[error("duplicate user password")]
    DuplicateUser,

    #[error("invalid padding scheme")]
    InvalidPaddingScheme,

    #[error("authentication failed")]
    AuthenticationFailed,

    #[error("handshake timed out")]
    HandshakeTimeout,

    #[error("invalid frame")]
    InvalidFrame,

    #[error("stream limit exceeded")]
    StreamLimitExceeded,

    #[error("protocol error: {0}")]
    Protocol(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;
