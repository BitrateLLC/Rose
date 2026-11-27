use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("upload queue closed")]
    QueueClosed,
    #[error("stream-up reader already exists")]
    StreamConflict,
    #[error("packet queue is too large")]
    PacketQueueOverflow,
    #[cfg(feature = "tls")]
    #[error(transparent)]
    Core(#[from] rose_core::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("HTTP error: {0}")]
    Http(String),
}
