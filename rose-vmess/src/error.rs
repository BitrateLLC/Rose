use rose_core::Uuid;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("at least one VMess user must be configured")]
    MissingUsers,
    #[error("duplicate VMess user UUID: {0}")]
    DuplicateUser(Uuid),
    #[error("authentication failed")]
    AuthenticationFailed,
    #[error("replayed VMess AuthID detected")]
    ReplayDetected,
    #[error("bad VMess header version: 0x{0:02x}")]
    BadVersion(u8),
    #[error("unsupported VMess security: 0x{0:02x}")]
    UnsupportedSecurity(u8),
    #[error("unsupported VMess command: 0x{0:02x}")]
    UnsupportedCommand(u8),
    #[error("invalid VMess header")]
    InvalidHeader,
    #[error("invalid VMess chunk")]
    InvalidChunk,
    #[error("cryptographic failure")]
    Crypto,
    #[error(transparent)]
    Core(#[from] rose_core::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
