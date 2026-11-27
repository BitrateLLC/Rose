use std::io;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("core error: {0}")]
    Core(#[from] rose_core::Error),
    #[error("socks error: {0}")]
    Socks(#[from] rose_socks::Error),
    #[error("http proxy error: {0}")]
    Http(#[from] rose_http::Error),
    #[error("invalid user credentials: username and password must be 1..=255 bytes and username must not contain ':'")]
    InvalidUserCredentials,
    #[error("duplicate user: {0}")]
    DuplicateUser(String),
}
