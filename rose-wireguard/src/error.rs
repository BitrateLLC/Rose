use std::io;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid WireGuard configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid key encoding: {0}")]
    InvalidKey(String),
    #[error("handshake failed: {0}")]
    Handshake(String),
    #[error("packet authentication failed")]
    DecryptionFailed,
    #[error("no matching peer for destination IP")]
    NoRoute,
}
