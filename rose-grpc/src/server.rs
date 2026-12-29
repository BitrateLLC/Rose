use crate::stream::{spawn_grpc_stream, GrpcMode, GrpcResponseBody, GrpcStream};
use crate::{Error, Result};
use http::header::{CONTENT_TYPE, HOST};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper::server::conn::http2::Builder as Http2Builder;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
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
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

const H2_CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const DEFAULT_SERVICE_NAME: &str = "GunService";
const DEFAULT_TUN_NAME: &str = "Tun";
const DEFAULT_TUN_MULTI_NAME: &str = "TunMulti";
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_MAX_MESSAGE_SIZE: usize = 4 * 1024 * 1024;
const DEFAULT_MAX_CONCURRENT_STREAMS: u32 = 256;

#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)] // one per server
enum SecurityMode {
    Plain,
    #[cfg(feature = "tls")]
    Tls(TlsConfig),
    #[cfg(feature = "tls")]
    Reality(RealityConfig),
}

/// Configuration for [`GrpcServer`].
#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub listen: Endpoint,
    pub service_name: String,
    pub tun_name: String,
    pub tun_multi_name: String,
    pub authority: Option<String>,
    security: SecurityMode,
    pub handshake_timeout: Option<Duration>,
    pub max_message_size: usize,
    pub max_concurrent_streams: u32,
    /// Optional concurrent TCP connection cap for `serve_with` / `serve_listener_with`.
    pub max_connections: Option<usize>,
    /// Header names whose presence authorizes trusting `X-Forwarded-For` for peer IP.
    pub trusted_x_forwarded_for: Vec<String>,
    /// Optional trusted reverse-proxy CIDRs allowed to supply forwarding headers.
    pub trusted_proxies: Vec<TrustedProxyNet>,
}

impl ServerConfig {
    pub fn new(listen: Endpoint) -> Self {
        Self {
            listen,
            service_name: DEFAULT_SERVICE_NAME.to_string(),
            tun_name: DEFAULT_TUN_NAME.to_string(),
            tun_multi_name: DEFAULT_TUN_MULTI_NAME.to_string(),
            authority: None,
            security: SecurityMode::Plain,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            max_message_size: DEFAULT_MAX_MESSAGE_SIZE,
            max_concurrent_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
            max_connections: None,
            trusted_x_forwarded_for: Vec::new(),
            trusted_proxies: Vec::new(),
        }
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

    pub fn with_service_name(mut self, service_name: impl Into<String>) -> Self {
        let name = service_name.into();
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            self.service_name = trimmed.to_string();
        }
        self
    }

    pub fn with_tun_name(mut self, tun_name: impl Into<String>) -> Self {
        let name = tun_name.into().trim_matches('/').to_string();
        if !name.is_empty() {
            self.tun_name = name;
        }
        self
    }

    pub fn with_tun_multi_name(mut self, tun_multi_name: impl Into<String>) -> Self {
        let name = tun_multi_name.into().trim_matches('/').to_string();
        if !name.is_empty() {
            self.tun_multi_name = name;
        }
        self
    }

    pub fn with_authority(mut self, authority: impl Into<String>) -> Self {
        let auth = authority.into().trim().to_string();
        self.authority = if auth.is_empty() { None } else { Some(auth) };
        self
    }

    #[cfg(feature = "tls")]
    /// An empty ALPN list defaults to `h2`: gRPC clients refuse a TLS connection that
    /// did not negotiate it.
    pub fn with_tls(mut self, mut tls: TlsConfig) -> Self {
        if tls.alpn.is_empty() {
            tls.alpn = vec!["h2".into()];
        }
        self.security = SecurityMode::Tls(tls);
        self
    }

    #[cfg(feature = "tls")]
    /// An empty ALPN list defaults to `h2`, as for TLS.
    pub fn with_reality(mut self, mut reality: RealityConfig) -> Self {
        if reality.alpn.is_empty() {
            reality.alpn = vec!["h2".into()];
        }
        self.security = SecurityMode::Reality(reality);
        self
    }

    pub fn with_handshake_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    pub fn with_max_message_size(mut self, max_message_size: usize) -> Self {
        self.max_message_size = max_message_size.max(1024);
        self
    }

    pub fn with_max_concurrent_streams(mut self, max_streams: u32) -> Self {
        self.max_concurrent_streams = max_streams.max(1);
        self
    }
}

/// Async Tokio HTTP/2 gRPC (Gun & Multi) transport server.
#[derive(Clone)]
pub struct GrpcServer {
    listen: Endpoint,
    tun_path: String,
    tun_multi_path: String,
    authority: Option<String>,
    security: SecurityMode,
    #[cfg_attr(not(feature = "tls"), allow(dead_code))]
    handshake_timeout: Option<Duration>,
    max_message_size: usize,
    max_concurrent_streams: u32,
    limiter: Option<Arc<Semaphore>>,
    trusted_x_forwarded_for: Vec<String>,
    trusted_proxies: Vec<TrustedProxyNet>,
}

impl GrpcServer {
    pub fn new(config: ServerConfig) -> Self {
        let (tun_path, tun_multi_path) =
            resolve_grpc_paths(&config.service_name, &config.tun_name, &config.tun_multi_name);
        Self {
            listen: config.listen,
            tun_path,
            tun_multi_path,
            authority: config.authority,
            security: config.security,
            handshake_timeout: config.handshake_timeout,
            max_message_size: config.max_message_size.max(1024),
            max_concurrent_streams: config.max_concurrent_streams.max(1),
            limiter: config
                .max_connections
                .map(|limit| Arc::new(Semaphore::new(limit.max(1)))),
            trusted_x_forwarded_for: config.trusted_x_forwarded_for,
            trusted_proxies: config.trusted_proxies,
        }
    }

    pub fn tun_path(&self) -> &str {
        &self.tun_path
    }

    pub fn tun_multi_path(&self) -> &str {
        &self.tun_multi_path
    }

    /// Binds to `config.listen` and serves HTTP/2 gRPC streams via `handler`.
    pub async fn serve_with<F, Fut>(&self, handler: F) -> Result<()>
    where
        F: Fn(SocketAddr, GrpcStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let listener = rose_core::bind_tcp_listener(self.listen.to_string()).await?;
        self.serve_listener_with(listener, handler).await
    }

    /// Serves incoming TCP connections on an existing [`TcpListener`].
    pub async fn serve_listener_with<F, Fut>(&self, listener: TcpListener, handler: F) -> Result<()>
    where
        F: Fn(SocketAddr, GrpcStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let handler = Arc::new(handler);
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
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let _permit = permit;
                let _ = server.serve_connection_arc(stream, h).await;
            });
        }
    }

    /// Serves a single accepted TCP connection, applying TLS or REALITY if configured.
    pub async fn serve_connection<F, Fut>(&self, stream: TcpStream, handler: F) -> Result<()>
    where
        F: Fn(SocketAddr, GrpcStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.serve_connection_arc(stream, Arc::new(handler)).await
    }

    async fn serve_connection_arc<F, Fut>(&self, stream: TcpStream, handler: Arc<F>) -> Result<()>
    where
        F: Fn(SocketAddr, GrpcStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        configure_tcp_stream(&stream);
        let peer_addr = stream.peer_addr()?;
        match &self.security {
            SecurityMode::Plain => self.serve_io_arc(peer_addr, stream, handler).await,
            #[cfg(feature = "tls")]
            SecurityMode::Tls(tls_cfg) => {
                let tls =
                    with_optional_timeout(self.handshake_timeout, tls_handshake(stream, tls_cfg))
                        .await?;
                self.serve_io_arc(peer_addr, tls, handler).await
            }
            #[cfg(feature = "tls")]
            SecurityMode::Reality(reality_cfg) => {
                let outcome =
                    reality_handshake_with_timeout(stream, reality_cfg, self.handshake_timeout)
                        .await?;
                match outcome {
                    HandshakeOutcome::Authenticated(tls) => {
                        self.serve_io_arc(peer_addr, tls, handler).await
                    }
                    HandshakeOutcome::FallbackHandled => Ok(()),
                }
            }
        }
    }

    /// Serves HTTP/2 gRPC streams on any `AsyncRead + AsyncWrite` transport.
    pub async fn serve_io<IO, F, Fut>(&self, peer_addr: SocketAddr, io: IO, handler: F) -> Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: Fn(SocketAddr, GrpcStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.serve_io_arc(peer_addr, io, Arc::new(handler)).await
    }

    async fn serve_io_arc<IO, F, Fut>(
        &self,
        peer_addr: SocketAddr,
        mut io: IO,
        handler: Arc<F>,
    ) -> Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: Fn(SocketAddr, GrpcStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        // Enforce handshake_timeout on the HTTP/2 client connection preface (Slowloris protection
        // for both plaintext and TLS connections).
        let mut preface = [0u8; 24];
        with_optional_timeout(self.handshake_timeout, async {
            io.read_exact(&mut preface).await.map_err(Error::from)
        })
        .await?;
        if &preface != H2_CLIENT_PREFACE {
            return Err(Error::Http2("invalid HTTP/2 connection preface".into()));
        }
        let prefixed = PrefixedIo::new(io, preface);

        let server = self.clone();
        let service = service_fn(move |req: Request<Incoming>| {
            let srv = server.clone();
            let h = Arc::clone(&handler);
            async move {
                Ok::<_, std::convert::Infallible>(srv.handle_request(peer_addr, req, h).await)
            }
        });

        let mut builder = Http2Builder::new(TokioExecutor::new());
        builder
            .timer(TokioTimer::new())
            .adaptive_window(true)
            .max_concurrent_streams(self.max_concurrent_streams)
            .keep_alive_interval(Some(Duration::from_secs(30)))
            .keep_alive_timeout(Duration::from_secs(10));

        builder
            .serve_connection(TokioIo::new(prefixed), service)
            .await
            .map_err(|err| Error::Http2(err.to_string()))
    }

    async fn handle_request<F, Fut>(
        &self,
        peer_addr: SocketAddr,
        req: Request<Incoming>,
        handler: Arc<F>,
    ) -> Response<GrpcResponseBody>
    where
        F: Fn(SocketAddr, GrpcStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        if req.method() != Method::POST {
            return error_response(StatusCode::METHOD_NOT_ALLOWED);
        }

        let content_type_ok = req
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(is_grpc_content_type);
        if !content_type_ok {
            return error_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }

        if let Some(enc) = req
            .headers()
            .get("grpc-encoding")
            .and_then(|v| v.to_str().ok())
            && !enc.trim().eq_ignore_ascii_case("identity") {
                return error_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            }

        if let Some(expected_auth) = &self.authority {
            let req_auth = req
                .uri()
                .authority()
                .map(|a| a.as_str())
                .or_else(|| req.headers().get(HOST).and_then(|v| v.to_str().ok()))
                .unwrap_or("");
            if !host_matches(req_auth, expected_auth) {
                return error_response(StatusCode::NOT_FOUND);
            }
        }

        let path = req.uri().path();
        let mode = if path == self.tun_path {
            GrpcMode::Gun
        } else if path == self.tun_multi_path {
            GrpcMode::Multi
        } else {
            return error_response(StatusCode::NOT_FOUND);
        };

        let effective_peer = extract_trusted_xff_multi(
            peer_addr.ip(),
            &self.trusted_x_forwarded_for,
            &self.trusted_proxies,
            |name| {
                req.headers()
                    .get_all(name)
                    .iter()
                    .filter_map(|v| v.to_str().ok())
                    .collect()
            },
        )
        .map(|ip| SocketAddr::new(ip, peer_addr.port()))
        .unwrap_or(peer_addr);

        let (grpc_stream, body) = spawn_grpc_stream(req.into_body(), mode, self.max_message_size);
        tokio::spawn(async move {
            handler(effective_peer, grpc_stream).await;
        });

        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, HeaderValue::from_static("application/grpc"))
            .body(body)
            .expect("valid gRPC response")
    }
}

/// Resolves Gun / Multi paths exactly like Xray-core `grpc/config.go`:
///
/// * `"GunService"` (no leading `/`) -> `"/GunService/Tun"`, `"/GunService/TunMulti"`
///   (tun names overridable via config).
/// * `"/a/b/c"` -> service `"a/b"`, both streams `"c"`.
/// * `"/a/b|c"` -> service `"a"`, tun `"b"`, multi `"c"`.
///
/// Every segment is escaped with Go `url.PathEscape` semantics so the result matches
/// the `:path` an Xray client sends.
fn resolve_grpc_paths(service_name: &str, tun_name: &str, tun_multi_name: &str) -> (String, String) {
    let name = service_name.trim();
    if !name.starts_with('/') {
        let service = path_escape(name);
        let tun = path_escape(tun_name.trim_matches('/'));
        let tun_multi = path_escape(tun_multi_name.trim_matches('/'));
        return (format!("/{service}/{tun}"), format!("/{service}/{tun_multi}"));
    }
    let last = name.rfind('/').unwrap_or(0);
    let service = name[1..last.max(1)]
        .split('/')
        .map(path_escape)
        .collect::<Vec<_>>()
        .join("/");
    let ending = &name[last + 1..];
    let mut streams = ending.split('|');
    let tun = streams.next().unwrap_or_default();
    let tun_multi = streams.next().unwrap_or(tun);
    (
        format!("/{service}/{}", path_escape(tun)),
        format!("/{service}/{}", path_escape(tun_multi)),
    )
}

/// Go `url.PathEscape`: keeps RFC 3986 unreserved plus `$&+:=@`, escapes the rest
/// (including `/`, `;`, `,` and `?`).
fn path_escape(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for &b in segment.as_bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~$&+:=@".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn is_grpc_content_type(ct: &str) -> bool {
    let ct = ct.trim();
    if ct.len() < "application/grpc".len() {
        return false;
    }
    let (head, tail) = ct.split_at("application/grpc".len());
    head.eq_ignore_ascii_case("application/grpc")
        && (tail.is_empty() || tail.starts_with('+') || tail.starts_with(';'))
}

fn error_response(status: StatusCode) -> Response<GrpcResponseBody> {
    Response::builder()
        .status(status)
        .body(GrpcResponseBody::Empty)
        .expect("valid error response")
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

struct PrefixedIo<IO> {
    inner: IO,
    prefix: [u8; 24],
    pos: usize,
}

impl<IO> PrefixedIo<IO> {
    fn new(inner: IO, prefix: [u8; 24]) -> Self {
        Self {
            inner,
            prefix,
            pos: 0,
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for PrefixedIo<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;
