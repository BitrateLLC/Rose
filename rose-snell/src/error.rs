use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("missing pre-shared key")]
    MissingPsk,
    #[error("user key is longer than 255 bytes")]
    UserKeyTooLong,
    #[error("v6 PSK length must be between 12 and 255 bytes")]
    InvalidPskLength,
    #[error("invalid endpoint: {0}")]
    InvalidEndpoint(String),
    #[error("unsupported command: 0x{0:02x}")]
    UnsupportedCommand(u8),
    #[error("bad protocol version: {0}")]
    BadVersion(u8),
    #[error("reserved header byte is non-zero")]
    ReservedNonZero,
    #[error("payload is too large: {0} bytes")]
    PayloadTooLarge(usize),
    #[error("invalid record length")]
    InvalidRecord,
    #[error("invalid request")]
    InvalidRequest,
    #[error("authentication failed")]
    AuthenticationFailed,
    #[error("duplicated salt")]
    DuplicateSalt,
    #[error("read too much data after request end")]
    TooMuchDataAfterEnd,
    #[error("target denied by policy: {0}")]
    PolicyDenied(String),

    #[error(transparent)]
    Core(rose_core::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("cryptographic error")]
    Crypto,
}

impl From<rose_core::Error> for Error {
    fn from(error: rose_core::Error) -> Self {
        match error {
            rose_core::Error::Io(io_err) => Self::Io(io_err),
            rose_core::Error::PolicyDenied(msg) => Self::PolicyDenied(msg),
            rose_core::Error::InvalidEndpoint(msg) => Self::InvalidEndpoint(msg),
            other => Self::Core(other),
        }
    }
}
