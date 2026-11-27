use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("unsupported Shadowsocks cipher method: {0}")]
    UnsupportedMethod(String),
    #[error("invalid Shadowsocks key or password: {0}")]
    InvalidKey(String),
    #[error("multi-user EIH mode is only supported for 2022-blake3-aes-128-gcm and 2022-blake3-aes-256-gcm")]
    MultiUserNotSupported,
    #[error("duplicate Shadowsocks user key")]
    DuplicateUser,
    #[error("authentication failed")]
    AuthenticationFailed,
    #[error("replayed salt or packet detected")]
    ReplayDetected,
    #[error("timestamp outside allowed window")]
    BadTimestamp,
    #[error("unexpected SS-2022 header type: 0x{0:02x}")]
    BadHeaderType(u8),
    #[error("invalid Shadowsocks request header")]
    InvalidHeader,
    #[error("invalid Shadowsocks UDP packet")]
    InvalidPacket,
    #[error("payload exceeds maximum chunk size: {0} bytes")]
    PayloadTooLarge(usize),
    #[error("cryptographic failure")]
    Crypto,
    #[error(transparent)]
    Core(#[from] rose_core::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
