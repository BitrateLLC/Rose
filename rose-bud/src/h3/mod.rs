//! The HTTP/3 appearance: Bud inside a standard QUIC connection with TLS 1.3, on a
//! server that is a web site to everybody who does not authenticate.
//!
//! The transport is `quinn` with the `rustls` stack of `rose-core`, unchanged: QUIC
//! version 1, a real certificate, ALPN `h3`. A client proves who it is with one
//! request, `POST <auth_path>`, whose body is message 1 of the Noise handshake the
//! other appearance runs in place of TLS, bound to this TLS connection by exported
//! keying material; the body of the `200` is message 2. From then on the streams and
//! datagrams of the connection are the proxy's, exactly as in the other appearance.
//! Every other request gets what a static web server would answer. `PROTOCOL.md`
//! section 19 is the specification, and says what this does and does not hide.

pub(crate) mod client;
pub(crate) mod codec;
pub(crate) mod conn;
pub(crate) mod server;
pub(crate) mod site;
pub(crate) mod tcp;

#[cfg(test)]
#[path = "../../tests/unit/h3_support.rs"]
pub(crate) mod support;

use crate::{Error, Result};
use rose_core::tls::TlsConfig;
use std::path::PathBuf;
use std::time::Duration;

pub use site::{MAX_SITE_BYTES, MAX_SITE_FILE, MAX_SITE_FILES};

/// How a client of the HTTP/3 appearance verifies the certificate of the server:
/// against the system's roots, against a CA file, against a pin (the SHA-256 of the
/// leaf certificate's DER encoding, [`rose_core::quic::certificate_pin`]), or not at
/// all.
///
/// The tunnel does not rest on this check: the handshake inside authenticates the
/// server by its Bud public key and is bound to the TLS connection, so somebody in
/// the middle with a certificate the client accepts gets a request it cannot use and
/// cannot pass on. What the check keeps from such a party is the request itself: that
/// this client is a Bud client, and the path it posts to.
pub type H3Verify = rose_core::quic::ServerCertVerification;

/// The ALPN protocol of the appearance.
pub(crate) const ALPN: &str = "h3";

/// The most request body that is read before a request is answered. A message 1 is
/// at most 1104 bytes.
pub(crate) const MAX_REQUEST_BODY: usize = 16 << 10;

/// Receive window of a connection that has not authenticated: all its streams
/// together can leave this much unread.
pub(crate) const PRE_AUTH_RECEIVE_WINDOW: u32 = 1 << 20;
/// Send window of a connection that has not authenticated.
pub(crate) const PRE_AUTH_SEND_WINDOW: u64 = 1 << 20;
/// Request streams a connection that has not authenticated may have open at once.
pub(crate) const PRE_AUTH_BIDI_STREAMS: u32 = 100;
/// Unidirectional streams a peer may have open at once. HTTP/3 needs three.
pub(crate) const UNI_STREAMS: u32 = 16;
/// Unidirectional streams a peer may open over the life of a connection.
pub(crate) const MAX_UNI_STREAMS_TOTAL: u32 = 32;
/// The most that is read from a peer's QPACK encoder or decoder stream. With no
/// dynamic table neither has anything to say.
pub(crate) const MAX_QPACK_STREAM_BYTES: usize = 4 << 10;
/// The most that is read from a peer's control stream.
pub(crate) const MAX_CONTROL_STREAM_BYTES: usize = 16 << 10;

/// What a server keeps a client that has not authenticated to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct H3Limits {
    /// QUIC connections that have not authenticated, at most. From half of this on, a
    /// client whose address is not validated is sent a Retry packet first; at this
    /// number new connections are refused.
    pub max_unauthenticated: usize,
    /// QUIC connections of one IP address that have not authenticated, at most. From
    /// half of this on, an address that is not validated is sent a Retry packet first.
    pub max_unauthenticated_per_ip: usize,
    /// How long the QUIC and TLS handshake may take.
    pub handshake_timeout: Duration,
    /// How long a connection that has not authenticated may go without a request. The
    /// QUIC idle timeout is another matter: packets that keep a connection alive are
    /// no requests.
    pub idle_timeout: Duration,
    /// How long a connection may live without authenticating, whatever it does.
    pub max_age: Duration,
    /// Requests a connection that has not authenticated may make, at least two: a
    /// connection that has made the last of them is told to go away, and does not
    /// become a tunnel after that, so the request that authenticates must not be
    /// the last.
    pub max_requests: u32,
    /// How long a client may take to send one request.
    pub request_timeout: Duration,
    /// TCP connections of the HTTPS fallback at once, and (a sixteenth of it, at
    /// least one) of one IP address. The timeouts and the request limit above hold
    /// for them as well.
    pub max_tcp_connections: usize,
}

impl Default for H3Limits {
    fn default() -> Self {
        Self {
            max_unauthenticated: 256,
            max_unauthenticated_per_ip: 16,
            handshake_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(15),
            max_age: Duration::from_secs(60),
            max_requests: 64,
            request_timeout: Duration::from_secs(10),
            max_tcp_connections: 256,
        }
    }
}

impl H3Limits {
    fn validate(&self) -> Result<()> {
        if self.max_unauthenticated == 0
            || self.max_unauthenticated_per_ip == 0
            || self.max_requests == 0
            || self.max_tcp_connections == 0
        {
            return Err(Error::Config("h3 limits: a count must be non-zero"));
        }
        if self.max_requests < 2 {
            return Err(Error::Config("h3 limits: max_requests must be at least 2"));
        }
        if self.handshake_timeout.is_zero()
            || self.idle_timeout.is_zero()
            || self.max_age.is_zero()
            || self.request_timeout.is_zero()
        {
            return Err(Error::Config("h3 limits: a timeout must be non-zero"));
        }
        Ok(())
    }
}

/// The server side of the HTTP/3 appearance.
#[derive(Clone, Debug)]
pub struct H3ServerConfig {
    /// The certificate and key the server shows. ALPN is always `h3` over QUIC and
    /// `http/1.1` over TCP, whatever this says; the server names are honoured.
    pub tls: TlsConfig,
    /// The directory of the web site everybody gets. It is read into memory when the
    /// listener is made and has an `index.html`; at most [`MAX_SITE_FILES`] files of
    /// at most [`MAX_SITE_FILE`] bytes, [`MAX_SITE_BYTES`] in all.
    pub site_dir: PathBuf,
    /// The path clients post their authentication to. It is a secret of the
    /// deployment in the way the port of a service is: nothing tells it from any
    /// other path to somebody who does not hold a user key.
    pub auth_path: String,
    /// Whether the listener also serves the site over HTTPS on the TCP port of the
    /// same number, as a web server that offers HTTP/3 does.
    pub tcp_fallback: bool,
    pub limits: H3Limits,
}

impl H3ServerConfig {
    /// A configuration with the TCP fallback on and the default limits.
    pub fn new(tls: TlsConfig, site_dir: impl Into<PathBuf>, auth_path: impl Into<String>) -> Self {
        Self {
            tls,
            site_dir: site_dir.into(),
            auth_path: auth_path.into(),
            tcp_fallback: true,
            limits: H3Limits::default(),
        }
    }

    pub(crate) fn validate(&self) -> Result<()> {
        validate_auth_path(&self.auth_path)?;
        self.limits.validate()?;
        self.tls.validate().map_err(Error::Core)
    }
}

/// The client side of the HTTP/3 appearance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct H3ClientConfig {
    /// The name the client asks for (SNI) and, unless the certificate is pinned,
    /// checks the certificate against.
    pub server_name: String,
    pub verify: H3Verify,
    /// The path of the authentication request, as the server has it.
    pub auth_path: String,
}

impl H3ClientConfig {
    pub fn new(
        server_name: impl Into<String>,
        verify: H3Verify,
        auth_path: impl Into<String>,
    ) -> Self {
        Self {
            server_name: server_name.into(),
            verify,
            auth_path: auth_path.into(),
        }
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.server_name.is_empty() {
            return Err(Error::Config("h3: server_name must not be empty"));
        }
        validate_auth_path(&self.auth_path)
    }
}

/// An authentication path is the path of a request as it is sent: it begins with a
/// slash, is printable ASCII without spaces, and has no query or fragment.
pub(crate) fn validate_auth_path(path: &str) -> Result<()> {
    if path.len() < 2 || path.len() > crate::noise::MAX_H3_PATH || !path.starts_with('/') {
        return Err(Error::Config(
            "h3: auth_path must begin with a slash and name something (2 to 1024 bytes)",
        ));
    }
    if path
        .bytes()
        .any(|b| !b.is_ascii_graphic() || matches!(b, b'?' | b'#' | b'\\'))
    {
        return Err(Error::Config(
            "h3: auth_path must be printable ASCII without spaces, '?', '#' or a backslash",
        ));
    }
    Ok(())
}
