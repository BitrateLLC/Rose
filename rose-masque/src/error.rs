use std::io;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("core error: {0}")]
    Core(#[from] rose_core::Error),
    #[error("invalid config: {0}")]
    InvalidConfig(String),
    #[error("http/3 protocol error: {0}")]
    Http3(String),
    #[error("capsule error: {0}")]
    Capsule(String),
    #[error("address pool exhausted")]
    PoolExhausted,
}

impl From<rose_core::quic::quinn::ReadExactError> for Error {
    fn from(err: rose_core::quic::quinn::ReadExactError) -> Self {
        match err {
            rose_core::quic::quinn::ReadExactError::FinishedEarly(_) => {
                Self::Io(io::Error::new(io::ErrorKind::UnexpectedEof, "stream finished early"))
            }
            rose_core::quic::quinn::ReadExactError::ReadError(e) => {
                Self::Io(io::Error::other(e.to_string()))
            }
        }
    }
}
