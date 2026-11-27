use std::io;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("core error: {0}")]
    Core(#[from] rose_core::Error),
    #[error("invalid shadowtls configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid TLS record: {0}")]
    InvalidTlsRecord(String),
    #[error("authentication failed")]
    AuthenticationFailed,
    #[error("strict mode requires TLS 1.3 handshake")]
    StrictModeViolation,
    #[error("HMAC verification failed")]
    InvalidHmac,
}
