use thiserror::Error;

/// Error type returned by the Bud transport layer.
#[derive(Debug, Error)]
pub enum Error {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid key encoding")]
    InvalidKey,

    #[error(
        "user secret too short: at least 16 bytes, and it must be a UUID or a randomly \
         generated text, not a password"
    )]
    WeakSecret,

    #[error("invalid configuration: {0}")]
    Config(&'static str),

    #[error("at least one user must be configured")]
    MissingUsers,

    #[error("duplicate user id (two users share the same key)")]
    DuplicateUser,

    #[error("malformed handshake message")]
    MalformedHandshake,

    #[error("handshake authentication failed")]
    HandshakeAuth,

    #[error("unknown user id")]
    UnknownUser,

    #[error("handshake payload too large")]
    PayloadTooLarge,

    #[error("listener closed")]
    Closed,

    #[error("malformed proxy message: {0}")]
    Protocol(&'static str),

    /// The directory of the web site of the HTTP/3 appearance cannot be served.
    #[error("site directory {0}")]
    Site(String),

    #[error("{0}")]
    Core(#[from] rose_core::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
