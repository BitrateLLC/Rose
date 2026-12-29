use crate::stream::{compute_ws_accept, decode_early_data, WsStream};
use crate::{Error, Result};
#[cfg(feature = "tls")]
use rose_core::reality::{
    server_handshake_with_timeout as reality_handshake_with_timeout, HandshakeOutcome,
    RealityConfig,
};
#[cfg(feature = "tls")]
use rose_core::tls::{server_handshake as tls_handshake, TlsConfig};
use rose_core::{
    configure_tcp_stream, extract_trusted_xff_multi, with_optional_timeout, Endpoint,
    TrustedProxyNet,
};
use std::future::Future;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

const MAX_HEADER_BYTES: usize = 12 * 1024;
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_MAX_FRAME_SIZE: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)] // one per server
enum SecurityMode {
    Plain,
    #[cfg(feature = "tls")]
    Tls(TlsConfig),
    #[cfg(feature = "tls")]
    Reality(RealityConfig),
}

/// Configuration for [`WsServer`].
#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub listen: Endpoint,
    pub path: String,
    pub host: Option<String>,
    security: SecurityMode,
    pub handshake_timeout: Option<Duration>,
    pub max_frame_size: usize,
    /// Optional concurrent connection cap for `serve_with` / `serve_listener_with`.
    pub max_connections: Option<usize>,
    /// Header names whose presence authorizes trusting `X-Forwarded-For` for peer IP.
    pub trusted_x_forwarded_for: Vec<String>,
    /// Optional trusted reverse-proxy CIDRs allowed to supply forwarding headers.
    pub trusted_proxies: Vec<TrustedProxyNet>,
    /// Accept early data appended to the path as unpadded base64url, which sing-box
    /// clients send with `max_early_data` but no `early_data_header_name`. Off by
    /// default: it makes every base64url-like suffix of `path` a valid path.
    pub path_early_data: bool,
}

impl ServerConfig {
    pub fn new(listen: Endpoint) -> Self {
        Self {
            listen,
            path: "/".to_string(),
            host: None,
            security: SecurityMode::Plain,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_connections: None,
            trusted_x_forwarded_for: Vec::new(),
            trusted_proxies: Vec::new(),
            path_early_data: false,
        }
    }

    pub fn with_path_early_data(mut self, enabled: bool) -> Self {
        self.path_early_data = enabled;
        self
    }

    pub fn with_max_connections(mut self, limit: Option<usize>) -> Self {
        self.max_connections = limit.map(|n| n.max(1));
        self
    }

    pub fn with_trusted_x_forwarded_for(mut self, headers: Vec<String>) -> Self {
        self.trusted_x_forwarded_for = headers;
        self
    }

    pub fn with_trusted_proxies(mut self, proxies: Vec<TrustedProxyNet>) -> Self {
        self.trusted_proxies = proxies;
        self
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

    pub fn with_max_frame_size(mut self, max_frame_size: usize) -> Self {
        self.max_frame_size = max_frame_size.max(1024);
        self
    }
}

/// Async Tokio pure-Rust RFC 6455 WebSocket transport server.
#[derive(Clone)]
pub struct WsServer {
    listen: Endpoint,
    path: String,
    host: Option<String>,
    security: SecurityMode,
    handshake_timeout: Option<Duration>,
    max_frame_size: usize,
    limiter: Option<Arc<Semaphore>>,
    trusted_x_forwarded_for: Vec<String>,
    trusted_proxies: Vec<TrustedProxyNet>,
    path_early_data: bool,
}

impl WsServer {
    pub fn new(config: ServerConfig) -> Self {
        Self {
            listen: config.listen,
            path: normalize_path(&config.path),
            host: config.host,
            security: config.security,
            handshake_timeout: config.handshake_timeout,
            max_frame_size: config.max_frame_size.max(1024),
            limiter: config
                .max_connections
                .map(|limit| Arc::new(Semaphore::new(limit.max(1)))),
            trusted_x_forwarded_for: config.trusted_x_forwarded_for,
            trusted_proxies: config.trusted_proxies,
            path_early_data: config.path_early_data,
        }
    }

    /// Accepts a TCP connection, runs TLS/REALITY if configured, and performs the WebSocket handshake.
    pub async fn accept_connection(&self, stream: TcpStream) -> Result<(SocketAddr, WsStream)> {
        configure_tcp_stream(&stream);
        let peer_addr = stream.peer_addr()?;
        let (ws, effective_peer) = match &self.security {
            SecurityMode::Plain => self.accept_io_with_peer(stream, peer_addr).await?,
            #[cfg(feature = "tls")]
            SecurityMode::Tls(tls_cfg) => {
                let tls =
                    with_optional_timeout(self.handshake_timeout, tls_handshake(stream, tls_cfg))
                        .await?;
                self.accept_io_with_peer(tls, peer_addr).await?
            }
            #[cfg(feature = "tls")]
            SecurityMode::Reality(reality_cfg) => {
                let outcome =
                    reality_handshake_with_timeout(stream, reality_cfg, self.handshake_timeout)
                        .await?;
                match outcome {
                    HandshakeOutcome::Authenticated(tls) => {
                        self.accept_io_with_peer(tls, peer_addr).await?
                    }
                    HandshakeOutcome::FallbackHandled => return Err(Error::InvalidRequest),
                }
            }
        };
        Ok((effective_peer, ws))
    }

    /// Performs the RFC 6455 WebSocket server handshake on any `AsyncRead + AsyncWrite` stream.
    pub async fn accept_io<IO>(&self, io: IO) -> Result<WsStream>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let fallback = SocketAddr::from(([0, 0, 0, 0], 0));
        let (ws, _) = self.accept_io_with_peer(io, fallback).await?;
        Ok(ws)
    }

    /// Performs the RFC 6455 WebSocket server handshake and resolves trusted `X-Forwarded-For` peer IP.
    pub async fn accept_io_with_peer<IO>(
        &self,
        mut io: IO,
        peer_addr: SocketAddr,
    ) -> Result<(WsStream, SocketAddr)>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (header_bytes, leftover) =
            with_optional_timeout(self.handshake_timeout, read_http_head(&mut io)).await?;

        let req = match parse_ws_request(&header_bytes) {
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

        if let Some(expected_host) = &self.host
            && !host_matches(&req.host, expected_host)
        {
            let _ = with_optional_timeout(
                self.handshake_timeout,
                write_http_error(&mut io, 404, "Not Found"),
            )
            .await;
            return Err(Error::HostMismatch);
        }
        let path_early_data = if req.path == self.path || !self.path_early_data {
            None
        } else {
            req.path
                .strip_prefix(self.path.as_str())
                .filter(|rest| !rest.contains(['+', '/', '=', '?']))
                .and_then(decode_early_data)
        };
        if req.path != self.path && path_early_data.is_none() {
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
        let Some(ws_key) = req.ws_key else {
            let _ = with_optional_timeout(
                self.handshake_timeout,
                write_http_error(&mut io, 400, "Bad Request"),
            )
            .await;
            return Err(Error::InvalidRequest);
        };

        let effective_peer = extract_trusted_xff_multi(
            peer_addr.ip(),
            &self.trusted_x_forwarded_for,
            &self.trusted_proxies,
            |name| {
                req.headers
                    .iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.as_str())
                    .collect()
            },
        )
        .map(|ip| SocketAddr::new(ip, peer_addr.port()))
        .unwrap_or(peer_addr);

        let mut early_data = path_early_data.unwrap_or_default();
        let mut echo_protocol: Option<String> = None;
        if early_data.is_empty()
            && let Some(proto) = req.ws_protocol
            && let Some(decoded) = decode_early_data(&proto)
        {
            early_data = decoded;
            echo_protocol = Some(proto);
        }

        let accept = compute_ws_accept(&ws_key);
        let mut resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n"
        );
        if let Some(proto) = echo_protocol {
            resp.push_str("Sec-WebSocket-Protocol: ");
            resp.push_str(&proto);
            resp.push_str("\r\n");
        }
        resp.push_str("\r\n");

        with_optional_timeout(self.handshake_timeout, async {
            io.write_all(resp.as_bytes()).await?;
            io.flush().await
        })
        .await?;

        Ok((
            WsStream::spawn(io, leftover, early_data, self.max_frame_size),
            effective_peer,
        ))
    }

    pub async fn serve_with<F, Fut>(&self, handler: F) -> Result<()>
    where
        F: Fn(SocketAddr, WsStream) -> Fut + Send + Sync + Clone + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let listener = rose_core::bind_tcp_listener(self.listen.to_string()).await?;
        self.serve_listener_with(listener, handler).await
    }

    pub async fn serve_listener_with<F, Fut>(&self, listener: TcpListener, handler: F) -> Result<()>
    where
        F: Fn(SocketAddr, WsStream) -> Fut + Send + Sync + Clone + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        loop {
            let permit = match &self.limiter {
                Some(sem) => Some(
                    sem.clone()
                        .acquire_owned()
                        .await
                        .map_err(|_| std::io::Error::other("connection limiter closed"))?,
                ),
                None => None,
            };
            let (stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => {
                    drop(permit);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let server = self.clone();
            let handler = handler.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Ok((peer, ws)) = server.accept_connection(stream).await {
                    handler(peer, ws).await;
                }
            });
        }
    }
}

struct ParsedWsRequest {
    path: String,
    host: String,
    has_connection_upgrade: bool,
    has_upgrade_websocket: bool,
    ws_key: Option<String>,
    ws_protocol: Option<String>,
    headers: Vec<(String, String)>,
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

fn parse_ws_request(raw: &[u8]) -> Result<ParsedWsRequest> {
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
    let mut ws_protocol = None;
    let mut headers = Vec::new();

    for line in lines {
        if line.is_empty() || line.contains('\r') || line.contains('\n') {
            return Err(Error::InvalidRequest);
        }
        let (name, value) = line.split_once(':').ok_or(Error::InvalidRequest)?;
        if name.is_empty() || name.bytes().any(|b| b <= b' ' || b >= 0x7f) {
            return Err(Error::InvalidRequest);
        }
        let value = value.trim();
        headers.push((name.to_string(), value.to_string()));
        if name.eq_ignore_ascii_case("host") {
            if host.is_some() || value.is_empty() {
                return Err(Error::InvalidRequest);
            }
            host = Some(value.to_string());
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            // Reject Transfer-Encoding on WebSocket GET upgrade (prevents request smuggling)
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
        } else if name.eq_ignore_ascii_case("sec-websocket-protocol") && !value.is_empty() {
            if value.contains('\r') || value.contains('\n') {
                return Err(Error::InvalidRequest);
            }
            ws_protocol = Some(value.to_string());
        }
    }

    let Some(host) = host else {
        return Err(Error::InvalidRequest);
    };
    if normalize_host(&host).is_none() {
        return Err(Error::InvalidRequest);
    }

    Ok(ParsedWsRequest {
        path,
        host,
        has_connection_upgrade,
        has_upgrade_websocket,
        ws_key,
        ws_protocol,
        headers,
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

/// Strictly normalizes an HTTP `Host` header or configured hostname (stripping an optional valid
/// `:port` while rejecting malformed brackets, trailing garbage, or non-numeric ports).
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
    // Raw IPv6 literal without brackets (e.g. `with_host("::1")`)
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
