use thiserror::Error;

/// Error type returned by [`crate::Hysteria2Server`] operations.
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

    #[error("invalid QUIC varint")]
    InvalidVarint,

    #[error("invalid HTTP/3 or QPACK frame")]
    InvalidHttp3Frame,

    #[error("invalid Hysteria 2 TCP request")]
    InvalidTcpRequest,

    #[error("invalid Hysteria 2 UDP datagram")]
    InvalidUdpMessage,
}

pub type Result<T> = std::result::Result<T, Error>;
