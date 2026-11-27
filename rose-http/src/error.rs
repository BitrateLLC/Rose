use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("duplicate HTTP proxy username: {0}")]
    DuplicateUser(String),
    #[error("HTTP proxy username must not be empty")]
    EmptyUsername,
    #[error("HTTP error: {0}")]
    Http(String),
    #[error(transparent)]
    Core(#[from] rose_core::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
