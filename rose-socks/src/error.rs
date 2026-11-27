use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("unsupported SOCKS version: 0x{0:02x}")]
    UnsupportedVersion(u8),
    #[error("no acceptable SOCKS5 authentication method")]
    NoAcceptableAuthMethod,
    #[error("authentication failed")]
    AuthenticationFailed,
    #[error("duplicate SOCKS username: {0}")]
    DuplicateUser(String),
    #[error("SOCKS username and password must be 1..=255 bytes")]
    InvalidUserCredentials,
    #[error("unsupported SOCKS command: 0x{0:02x}")]
    UnsupportedCommand(u8),
    #[error("invalid SOCKS request")]
    InvalidRequest,
    #[error("invalid SOCKS5 UDP datagram")]
    InvalidUdpPacket,
    #[error(transparent)]
    Core(#[from] rose_core::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
