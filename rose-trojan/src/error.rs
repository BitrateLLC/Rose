use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("at least one Trojan user must be configured")]
    MissingUsers,
    #[error("Trojan user password must not be empty")]
    EmptyPassword,
    #[error("duplicate Trojan user password")]
    DuplicateUser,
    #[error("authentication failed")]
    AuthenticationFailed,
    #[error("invalid fallback configuration: {0}")]
    InvalidFallback(String),
    #[error("no matching fallback route found")]
    FallbackNotFound,
    #[error("unsupported Trojan command: 0x{0:02x}")]
    UnsupportedCommand(u8),
    #[error("invalid Trojan request header")]
    InvalidHeader,
    #[error("invalid Trojan UDP packet")]
    InvalidPacket,
    #[error(transparent)]
    Core(#[from] rose_core::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
