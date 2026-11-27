use thiserror::Error;

/// Error type returned by [`crate::TuicServer`] operations.
#[derive(Debug, Error)]
pub enum Error {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("core error: {0}")]
    Core(#[from] rose_core::Error),

    #[error("at least one user must be configured")]
    MissingUsers,

    #[error("duplicate user UUID")]
    DuplicateUser,

    #[error("unsupported TUIC version: {0:#04x}")]
    UnsupportedVersion(u8),

    #[error("invalid TUIC command: {0:#04x}")]
    InvalidCommand(u8),

    #[error("invalid TUIC address")]
    InvalidAddress,

    #[error("invalid TUIC packet")]
    InvalidPacket,

    #[error("authentication failed")]
    AuthenticationFailed,

    #[error("authentication timed out")]
    AuthTimeout,
}

pub type Result<T> = std::result::Result<T, Error>;
