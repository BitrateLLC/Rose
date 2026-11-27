use crate::stream::{compute_ws_accept, HttpUpgradeStream};
use crate::{Error, Result};
#[cfg(feature = "tls")]
use rose_core::reality::{server_handshake as reality_handshake, HandshakeOutcome, RealityConfig};
#[cfg(feature = "tls")]
use rose_core::tls::{server_handshake as tls_handshake, TlsConfig, TlsStream};
use rose_core::{with_optional_timeout, Endpoint};
use std::future::Future;
use std::net::{Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

const MAX_HEADER_BYTES: usize = 12 * 1024;
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug)]
enum SecurityMode {
    Plain,
    #[cfg(feature = "tls")]
    Tls(TlsConfig),
    #[cfg(feature = "tls")]
    Reality(RealityConfig),
}

/// Unified underlying transport stream (plain TCP or TLS/REALITY).
pub enum TransportStream {
    Plain(TcpStream),
    #[cfg(feature = "tls")]
    Tls(TlsStream),
}

impl AsyncRead for TransportStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            TransportStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "tls")]
            TransportStream::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TransportStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            TransportStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(feature = "tls")]
            TransportStream::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            TransportStream::Plain(s) => Pin::new(s).poll_flush(cx),
            #[cfg(feature = "tls")]
            TransportStream::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            TransportStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "tls")]
            TransportStream::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Configuration for [`HttpUpgradeServer`].
#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub listen: Endpoint,
    pub path: String,
    pub host: Option<String>,
    security: SecurityMode,
    pub handshake_timeout: Option<Duration>,
}

impl ServerConfig {
    pub fn new(listen: Endpoint) -> Self {
        Self {
            listen,
            path: "/".to_string(),
            host: None,
            security: SecurityMode::Plain,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
        }
    }

    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = normalize_path(&path.into());
        self
    }

    pub fn with_host(mut self, host: impl Into<String>) -> Self {
        let h = host.into().trim().to_string();
        self.host = if h.is_empty() { None } else { Some(h) };
        self
    }

    #[cfg(feature = "tls")]
    pub fn with_tls(mut self, tls: TlsConfig) -> Self {
        self.security = SecurityMode::Tls(tls);
        self
    }

    #[cfg(feature = "tls")]
    pub fn with_reality(mut self, reality: RealityConfig) -> Self {
        self.security = SecurityMode::Reality(reality);
        self
    }

    pub fn with_handshake_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.handshake_timeout = timeout;
        self
    }
}

/// Async Tokio HTTPUpgrade transport server.
#[derive(Clone)]
pub struct HttpUpgradeServer {
    listen: Endpoint,
    path: String,
    host: Option<String>,
    security: SecurityMode,
    handshake_timeout: Option<Duration>,
}

impl HttpUpgradeServer {
    pub fn new(config: ServerConfig) -> Self {
        Self {
            listen: config.listen,
            path: normalize_path(&config.path),
            host: config.host,
            security: config.security,
            handshake_timeout: config.handshake_timeout,
        }
    }

    /// Accepts a TCP connection, runs TLS/REALITY (if configured), and performs the HTTPUpgrade handshake.
    pub async fn accept_connection(
        &self,
        stream: TcpStream,
    ) -> Result<(SocketAddr, HttpUpgradeStream<TransportStream>)> {
        let _ = stream.set_nodelay(true);
        let peer_addr = stream.peer_addr()?;
        let transport = match &self.security {
            SecurityMode::Plain => TransportStream::Plain(stream),
            #[cfg(feature = "tls")]
            SecurityMode::Tls(tls_cfg) => {
                let tls =
                    with_optional_timeout(self.handshake_timeout, tls_handshake(stream, tls_cfg))
                        .await?;
                TransportStream::Tls(tls)
            }
            #[cfg(feature = "tls")]
            SecurityMode::Reality(reality_cfg) => {
                let outcome = with_optional_timeout(
                    self.handshake_timeout,
                    reality_handshake(stream, reality_cfg),
                )
                .await?;
                match outcome {
                    HandshakeOutcome::Authenticated(tls) => TransportStream::Tls(tls),
                    HandshakeOutcome::FallbackHandled => return Err(Error::InvalidRequest),
                }
            }
        };
        let upgraded = self.accept_io(transport).await?;
        Ok((peer_addr, upgraded))
    }

    /// Performs the HTTPUpgrade handshake on any `AsyncRead + AsyncWrite` stream.
    pub async fn accept_io<IO>(&self, mut io: IO) -> Result<HttpUpgradeStream<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let (header_bytes, leftover) =
            with_optional_timeout(self.handshake_timeout, read_http_head(&mut io)).await?;

        let req = match parse_upgrade_request(&header_bytes) {
            Ok(req) => req,
            Err(err) => {
                let _ = with_optional_timeout(
                    self.handshake_timeout,
                    write_http_error(&mut io, 400, "Bad Request"),
                )
                .await;
                return Err(err);
            }
        };

        if let Some(expected_host) = &self.host {
            if !host_matches(&req.host, expected_host) {
                let _ = with_optional_timeout(
                    self.handshake_timeout,
                    write_http_error(&mut io, 404, "Not Found"),
                )
                .await;
                return Err(Error::HostMismatch);
            }
        }
        if req.path != self.path {
            let _ = with_optional_timeout(
                self.handshake_timeout,
                write_http_error(&mut io, 404, "Not Found"),
            )
            .await;
            return Err(Error::PathMismatch);
        }
        if !req.has_connection_upgrade || !req.has_upgrade_websocket {
            let _ = with_optional_timeout(
                self.handshake_timeout,
                write_http_error(&mut io, 400, "Bad Request"),
            )
            .await;
            return Err(Error::InvalidRequest);
        }

        let mut resp = String::from(
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n",
        );
        if let Some(ws_key) = req.ws_key {
            let accept = compute_ws_accept(&ws_key);
            resp.push_str("Sec-WebSocket-Accept: ");
            resp.push_str(&accept);
            resp.push_str("\r\n");
        }
        resp.push_str("\r\n");

        with_optional_timeout(self.handshake_timeout, async {
            io.write_all(resp.as_bytes()).await?;
            io.flush().await
        })
        .await?;

        Ok(HttpUpgradeStream::new(io, leftover))
    }

    /// Binds to `config.listen` and passes each upgraded stream to `handler`.
    pub async fn serve_with<F, Fut>(&self, handler: F) -> Result<()>
    where
        F: Fn(SocketAddr, HttpUpgradeStream<TransportStream>) -> Fut + Send + Sync + Clone + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind(self.listen.to_string()).await?;
        self.serve_listener_with(listener, handler).await
    }

    /// Accepts connections on an existing [`TcpListener`] and passes upgraded streams to `handler`.
    pub async fn serve_listener_with<F, Fut>(&self, listener: TcpListener, handler: F) -> Result<()>
    where
        F: Fn(SocketAddr, HttpUpgradeStream<TransportStream>) -> Fut + Send + Sync + Clone + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let server = self.clone();
            let handler = handler.clone();
            tokio::spawn(async move {
                if let Ok((peer, upgraded)) = server.accept_connection(stream).await {
                    handler(peer, upgraded).await;
                }
            });
        }
    }
}

struct ParsedUpgrade {
    path: String,
    host: String,
    has_connection_upgrade: bool,
    has_upgrade_websocket: bool,
    ws_key: Option<String>,
}

async fn read_http_head<IO: AsyncRead + Unpin>(io: &mut IO) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4) {
            let leftover = buf.split_off(end);
            return Ok((buf, leftover));
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(Error::HeadersTooLarge);
        }
        let max_read = (MAX_HEADER_BYTES - buf.len()).min(chunk.len());
        let n = io.read(&mut chunk[..max_read]).await?;
        if n == 0 {
            return Err(Error::InvalidRequest);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn parse_upgrade_request(raw: &[u8]) -> Result<ParsedUpgrade> {
    let text = std::str::from_utf8(raw).map_err(|_| Error::InvalidRequest)?;
    let head = text
        .strip_suffix("\r\n\r\n")
        .ok_or(Error::InvalidRequest)?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or(Error::InvalidRequest)?;
    if request_line.contains('\r') || request_line.contains('\n') {
        return Err(Error::InvalidRequest);
    }
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(Error::InvalidRequest)?;
    let target = parts.next().ok_or(Error::InvalidRequest)?;
    let version = parts.next().ok_or(Error::InvalidRequest)?;
    if parts.next().is_some() || method != "GET" || version != "HTTP/1.1" {
        return Err(Error::InvalidRequest);
    }

    let path = normalize_path(target);
    let mut host: Option<String> = None;
    let mut has_connection_upgrade = false;
    let mut has_upgrade_websocket = false;
    let mut ws_key = None;

    for line in lines {
        if line.is_empty() || line.contains('\r') || line.contains('\n') {
            return Err(Error::InvalidRequest);
        }
        let (name, value) = line.split_once(':').ok_or(Error::InvalidRequest)?;
        if name.is_empty() || name.bytes().any(|b| b <= b' ' || b >= 0x7f) {
            return Err(Error::InvalidRequest);
        }
        let value = value.trim();
        if name.eq_ignore_ascii_case("host") {
            if host.is_some() || value.is_empty() {
                return Err(Error::InvalidRequest);
            }
            host = Some(value.to_string());
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(Error::InvalidRequest);
        } else if name.eq_ignore_ascii_case("content-length") {
            let cl: u64 = value.parse().map_err(|_| Error::InvalidRequest)?;
            if cl != 0 {
                return Err(Error::InvalidRequest);
            }
        } else if name.eq_ignore_ascii_case("connection") {
            if value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
            {
                has_connection_upgrade = true;
            }
        } else if name.eq_ignore_ascii_case("upgrade") {
            if value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"))
            {
                has_upgrade_websocket = true;
            }
        } else if name.eq_ignore_ascii_case("sec-websocket-key") && !value.is_empty() {
            ws_key = Some(value.to_string());
        }
    }

    let Some(host) = host else {
        return Err(Error::InvalidRequest);
    };
    if normalize_host(&host).is_none() {
        return Err(Error::InvalidRequest);
    }

    Ok(ParsedUpgrade {
        path,
        host,
        has_connection_upgrade,
        has_upgrade_websocket,
        ws_key,
    })
}

async fn write_http_error<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    code: u16,
    reason: &str,
) -> std::io::Result<()> {
    let resp = format!("HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    io.write_all(resp.as_bytes()).await?;
    io.flush().await
}

fn normalize_path(path: &str) -> String {
    let without_query = path.split('?').next().unwrap_or(path).trim();
    if without_query.is_empty() {
        "/".to_string()
    } else if without_query.starts_with('/') {
        without_query.to_string()
    } else {
        format!("/{without_query}")
    }
}

fn host_matches(req_host: &str, expected: &str) -> bool {
    match (normalize_host(req_host), normalize_host(expected)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

fn normalize_host(input: &str) -> Option<String> {
    let s = input.trim();
    if s.is_empty() || s.bytes().any(|b| b <= b' ' || b >= 0x7f || b == b'@') {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (ip_str, tail) = rest.split_once(']')?;
        let ip: Ipv6Addr = ip_str.parse().ok()?;
        if !tail.is_empty() {
            let port_str = tail.strip_prefix(':')?;
            let port: u16 = port_str.parse().ok()?;
            if port == 0 {
                return None;
            }
        }
        return Some(ip.to_string());
    }
    if let Ok(ip) = s.parse::<Ipv6Addr>() {
        return Some(ip.to_string());
    }
    if let Some((host_part, port_part)) = s.rsplit_once(':') {
        if host_part.is_empty() || host_part.contains(':') {
            return None;
        }
        let port: u16 = port_part.parse().ok()?;
        if port == 0 {
            return None;
        }
        return Some(host_part.to_ascii_lowercase());
    }
    Some(s.to_ascii_lowercase())
}

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;
