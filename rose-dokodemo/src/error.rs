use std::io;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("core error: {0}")]
    Core(#[from] rose_core::Error),
    #[error("unable to determine forwarding destination")]
    NoDestination,
    #[error("invalid destination port: 0")]
    InvalidPort,
}
