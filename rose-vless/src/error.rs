use rose_core::Uuid;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("at least one VLESS user must be configured")]
    MissingUsers,
    #[error("duplicate VLESS user UUID: {0}")]
    DuplicateUser(Uuid),
    #[error("unsupported VLESS flow: {0:?}")]
    UnsupportedFlow(String),
    #[error("xtls-rprx-vision requires TLS 1.3 or REALITY")]
    VisionRequiresTls,
    #[error("VLESS flow mismatch: expected {expected:?}, got {actual:?}")]
    FlowMismatch { expected: String, actual: String },
    #[error("bad VLESS protocol version: 0x{0:02x}")]
    BadVersion(u8),
    #[error("unsupported VLESS command: 0x{0:02x}")]
    UnsupportedCommand(u8),
    #[error("invalid VLESS addons protobuf")]
    InvalidAddons,
    #[error("invalid VLESS request")]
    InvalidRequest,
    #[error("authentication failed")]
    AuthenticationFailed,
    #[error(transparent)]
    Core(#[from] rose_core::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
