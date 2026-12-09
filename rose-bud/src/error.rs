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

    #[error("the system clock is set before 1970")]
    Clock,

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

    #[error("handshake timestamp outside the accepted window")]
    StaleTimestamp,

    #[error("unknown user id")]
    UnknownUser,

    #[error("unsupported handshake flags")]
    UnsupportedFlags,

    #[error("handshake payload too large")]
    PayloadTooLarge,

    #[error("QUIC connect error: {0}")]
    Connect(#[from] quinn::ConnectError),

    #[error("QUIC connection error: {0}")]
    Connection(#[from] quinn::ConnectionError),

    #[error("handshake timed out")]
    HandshakeTimeout,

    #[error("listener closed")]
    Closed,

    #[error("malformed proxy message: {0}")]
    Protocol(&'static str),

    #[error("request failed: {0}")]
    Status(crate::protocol::Status),

    #[error("UDP relay is disabled by the server")]
    UdpDisabled,

    #[error("the tunnel connection is closed")]
    TunnelClosed,

    /// The directory of the web site of the HTTP/3 appearance cannot be served.
    #[error("site directory {0}")]
    Site(String),

    /// The server answered the authentication request of the HTTP/3 appearance with
    /// this status instead of taking it: the user key, the server public key or the
    /// path is not what the server has, or the server is something else.
    #[error("the server refused the authentication request (HTTP status {0})")]
    Refused(u16),

    /// The server answered the authentication request of the HTTP/3 appearance with
    /// something that is no HTTP/3 response.
    #[error("malformed HTTP/3 response: {0}")]
    Http3(&'static str),

    #[error("{0}")]
    Core(#[from] rose_core::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
