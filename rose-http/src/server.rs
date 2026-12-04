use crate::{Dialer, Endpoint, Error, Result, SessionContext};
use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue, CONNECTION, HOST, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use rose_core::{with_optional_timeout, DefaultDialer};
use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);

/// A configured HTTP Proxy-Authorization Basic user.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpUser {
    pub username: String,
    pub password: String,
}

impl HttpUser {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
        }
    }
}

/// Configuration for [`HttpProxyServer`].
#[derive(Clone)]
pub struct ServerConfig {
    pub listen: Endpoint,
    /// Optional Basic auth credentials. Empty allows unauthenticated access.
    pub users: Vec<HttpUser>,
    /// Optional built-in TLS 1.3 inbound termination (HTTPS proxy).
    #[cfg(feature = "tls")]
    pub tls: Option<rose_core::TlsConfig>,
    /// Optional custom async dialer / destination policy hook.
    pub dialer: Option<Arc<dyn Dialer>>,
    /// Optional timeout applied to TLS & HTTP header handshake (default: 10s).
    pub handshake_timeout: Option<Duration>,
    /// Optional TCP connect timeout for the default dialer.
    pub connect_timeout: Option<Duration>,
    /// Optional upstream HTTP request/response timeout (default: 30s).
    pub upstream_timeout: Option<Duration>,
    /// Optional concurrent connection cap for `run` / `run_listener`.
    pub max_connections: Option<usize>,
}

impl ServerConfig {
    pub fn new(listen: Endpoint) -> Self {
        Self {
            listen,
            users: Vec::new(),
            #[cfg(feature = "tls")]
            tls: None,
            dialer: None,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            connect_timeout: None,
            upstream_timeout: Some(DEFAULT_UPSTREAM_TIMEOUT),
            max_connections: None,
        }
    }

    pub fn with_users(mut self, users: Vec<HttpUser>) -> Self {
        self.users = users;
        self
    }

    #[cfg(feature = "tls")]
    pub fn with_tls(mut self, tls: rose_core::TlsConfig) -> Self {
        self.tls = Some(tls);
        self
    }
}

struct UserStore {
    inner: RwLock<HashMap<String, String>>,
}

impl UserStore {
    fn new(users: Vec<HttpUser>) -> Result<Self> {
        Ok(Self {
            inner: RwLock::new(build_user_map(users)?),
        })
    }

    fn update(&self, users: Vec<HttpUser>) -> Result<()> {
        let map = build_user_map(users)?;
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = map;
        Ok(())
    }

    fn requires_auth(&self) -> bool {
        !self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_empty()
    }

    fn verify(&self, username: &str, password: &str) -> bool {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .get(username)
            .is_some_and(|expected| constant_time_eq(expected.as_bytes(), password.as_bytes()))
    }
}

fn build_user_map(users: Vec<HttpUser>) -> Result<HashMap<String, String>> {
    let mut map = HashMap::with_capacity(users.len());
    for u in users {
        if u.username.is_empty() {
            return Err(Error::EmptyUsername);
        }
        if u.username.contains(':') {
            return Err(Error::Http("username must not contain ':'".into()));
        }
        if map.insert(u.username.clone(), u.password).is_some() {
            return Err(Error::DuplicateUser(u.username));
        }
    }
    Ok(map)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

struct ServerState {
    listen: Endpoint,
    users: UserStore,
    #[cfg(feature = "tls")]
    tls: Option<rose_core::TlsConfig>,
    dialer: Arc<dyn Dialer>,
    handshake_timeout: Option<Duration>,
    upstream_timeout: Option<Duration>,
    limiter: Option<Arc<Semaphore>>,
}

/// Async Tokio HTTP/HTTPS proxy server (`CONNECT` + forward HTTP).
#[derive(Clone)]
pub struct HttpProxyServer {
    state: Arc<ServerState>,
}

impl HttpProxyServer {
    pub fn new(config: ServerConfig) -> Result<Self> {
        #[cfg(feature = "tls")]
        if let Some(tls_cfg) = &config.tls {
            tls_cfg.validate()?;
        }
        let users = UserStore::new(config.users)?;
        let dialer: Arc<dyn Dialer> = config
            .dialer
            .clone()
            .unwrap_or_else(|| Arc::new(DefaultDialer::new(config.connect_timeout)));
        let limiter = config
            .max_connections
            .map(|limit| Arc::new(Semaphore::new(limit.max(1))));
        Ok(Self {
            state: Arc::new(ServerState {
                listen: config.listen,
                users,
                #[cfg(feature = "tls")]
                tls: config.tls,
                dialer,
                handshake_timeout: config.handshake_timeout,
                upstream_timeout: config.upstream_timeout,
                limiter,
            }),
        })
    }

    pub fn update_users(&self, users: Vec<HttpUser>) -> Result<()> {
        self.state.users.update(users)
    }

    pub async fn run(&self) -> Result<()> {
        let listener =
            TcpListener::bind((self.state.listen.host.as_str(), self.state.listen.port)).await?;
        self.run_listener(listener).await
    }

    pub async fn run_listener(&self, listener: TcpListener) -> Result<()> {
        loop {
            let permit = match &self.state.limiter {
                Some(semaphore) => Some(Arc::new(
                    semaphore
                        .clone()
                        .acquire_owned()
                        .await
                        .map_err(|_| io::Error::other("connection limiter closed"))?,
                )),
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
            tokio::spawn(async move {
                let _ = server.serve_connection_with_permit(stream, permit).await;
            });
        }
    }

    pub async fn serve_connection(&self, client: TcpStream) -> Result<()> {
        self.serve_connection_with_permit(client, None).await
    }

    async fn serve_connection_with_permit(
        &self,
        client: TcpStream,
        permit: Option<Arc<OwnedSemaphorePermit>>,
    ) -> Result<()> {
        rose_core::configure_tcp_stream(&client);
        let peer = client.peer_addr().ok();
        #[cfg(feature = "tls")]
        if let Some(tls_cfg) = &self.state.tls {
            let tls_stream = with_optional_timeout(self.state.handshake_timeout, async {
                rose_core::tls::server_handshake(client, tls_cfg)
                    .await
                    .map_err(Error::from)
            })
            .await?;
            return self.serve_io_with_permit(tls_stream, peer, permit).await;
        }
        self.serve_io_with_permit(client, peer, permit).await
    }

    pub async fn serve_io<IO>(&self, io: IO, peer: Option<SocketAddr>) -> Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.serve_io_with_permit(io, peer, None).await
    }

    pub async fn serve_io_with_permit<IO>(
        &self,
        io: IO,
        peer: Option<SocketAddr>,
        permit: Option<Arc<OwnedSemaphorePermit>>,
    ) -> Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.serve_io_with_permit_and_timeout(io, peer, permit, self.state.handshake_timeout)
            .await
    }

    pub async fn serve_io_with_permit_and_timeout<IO>(
        &self,
        io: IO,
        peer: Option<SocketAddr>,
        permit: Option<Arc<OwnedSemaphorePermit>>,
        initial_handshake_timeout: Option<Duration>,
    ) -> Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let state = Arc::clone(&self.state);
        let first_request_seen = Arc::new(AtomicBool::new(false));
        let first_req_flag = Arc::clone(&first_request_seen);
        let service = service_fn(move |req: Request<Incoming>| {
            first_req_flag.store(true, Ordering::Release);
            let state = Arc::clone(&state);
            let p = permit.clone();
            async move {
                Ok::<Response<BoxBody<Bytes, hyper::Error>>, Infallible>(
                    handle_request(state, peer, req, p).await,
                )
            }
        });

        let mut builder = auto::Builder::new(TokioExecutor::new());
        {
            let mut h1 = builder.http1();
            h1.preserve_header_case(true)
                .title_case_headers(true)
                .timer(TokioTimer::new());
            // Keep full configured header_read_timeout for subsequent HTTP/1.1 keep-alive requests;
            // the initial request's remaining deadline is enforced by VersionSniffTimeoutIo below.
            if let Some(t) = self.state.handshake_timeout {
                h1.header_read_timeout(t);
            }
        }
        builder
            .http2()
            .timer(TokioTimer::new())
            .adaptive_window(true)
            .max_concurrent_streams(256)
            .keep_alive_interval(Some(Duration::from_secs(20)))
            .keep_alive_timeout(Duration::from_secs(10));

        let wrapped =
            VersionSniffTimeoutIo::new(io, initial_handshake_timeout, first_request_seen);
        builder
            .serve_connection_with_upgrades(TokioIo::new(wrapped), service)
            .await
            .map_err(|e| Error::Http(e.to_string()))
    }
}

/// Enforces the initial `handshake_timeout` until `hyper` dispatches the very first
/// request into `service_fn` (covering both HTTP/2 preface sniffing and the initial
/// HTTP/1.x request headers regardless of CRLF vs bare LF or leading blank lines).
struct VersionSniffTimeoutIo<IO> {
    inner: IO,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    first_request_seen: Arc<AtomicBool>,
}

impl<IO> VersionSniffTimeoutIo<IO> {
    fn new(inner: IO, timeout: Option<Duration>, first_request_seen: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            deadline: timeout.map(|d| Box::pin(tokio::time::sleep(d))),
            first_request_seen,
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for VersionSniffTimeoutIo<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.deadline.is_some() && this.first_request_seen.load(Ordering::Acquire) {
            this.deadline = None;
        }
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(res) => Poll::Ready(res),
            Poll::Pending => {
                if this.deadline.is_some() {
                    if this.first_request_seen.load(Ordering::Acquire) {
                        this.deadline = None;
                    } else if let Some(sleep) = this.deadline.as_mut() {
                        if sleep.as_mut().poll(cx).is_ready() {
                            this.deadline = None;
                            return Poll::Ready(Err(io::Error::from(io::ErrorKind::TimedOut)));
                        }
                    }
                }
                Poll::Pending
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for VersionSniffTimeoutIo<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn handle_request(
    state: Arc<ServerState>,
    peer: Option<SocketAddr>,
    mut req: Request<Incoming>,
    permit: Option<Arc<OwnedSemaphorePermit>>,
) -> Response<BoxBody<Bytes, hyper::Error>> {
    let user = if state.users.requires_auth() {
        let Some((u, p)) = req
            .headers()
            .get(PROXY_AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_basic_auth)
        else {
            return auth_required_response();
        };
        if !state.users.verify(&u, &p) {
            return auth_required_response();
        }
        Some(u)
    } else {
        None
    };

    let context = SessionContext { peer, user };

    if req.method() == Method::CONNECT {
        let Some(endpoint) = parse_connect_authority(&req) else {
            return plain_response(StatusCode::BAD_REQUEST, "invalid CONNECT authority");
        };
        let target = match state.dialer.connect_tcp_metered(&context, &endpoint).await {
            Ok(s) => s,
            Err(rose_core::Error::PolicyDenied(_)) => {
                return plain_response(StatusCode::FORBIDDEN, "forbidden by policy");
            }
            Err(_) => return plain_response(StatusCode::BAD_GATEWAY, "upstream connect failed"),
        };

        // Hold cloned permit inside the upgraded CONNECT tunnel so max_connections is never bypassed.
        tokio::spawn(async move {
            let _hold_permit = permit;
            if let Ok(upgraded) = hyper::upgrade::on(req).await {
                let io = TokioIo::new(upgraded);
                let _ = rose_core::relay_bidirectional_with_timeouts(
                    io,
                    target,
                    rose_core::RelayTimeouts::default(),
                )
                .await;
            }
        });
        return plain_response(StatusCode::OK, "");
    }

    // Plain HTTP forward proxy request (strictly http:// only — never downgrade https:// to plaintext)
    let Some((endpoint, origin_uri, host_header)) = parse_forward_target(&req) else {
        return plain_response(StatusCode::BAD_REQUEST, "invalid or unsupported forward proxy URI");
    };
    let target = match state.dialer.connect_tcp_metered(&context, &endpoint).await {
        Ok(s) => s,
        Err(rose_core::Error::PolicyDenied(_)) => {
            return plain_response(StatusCode::FORBIDDEN, "forbidden by policy");
        }
        Err(_) => return plain_response(StatusCode::BAD_GATEWAY, "upstream connect failed"),
    };

    let (mut sender, conn) = match with_optional_timeout(state.upstream_timeout, async {
        hyper::client::conn::http1::handshake(TokioIo::new(target))
            .await
            .map_err(|e| io::Error::other(e.to_string()))
    })
    .await
    {
        Ok(pair) => pair,
        Err(_) => return plain_response(StatusCode::BAD_GATEWAY, "upstream handshake failed"),
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // RFC 9110 §7.6.1: strip all hop-by-hop headers and force Host to match the validated target URI.
    strip_hop_by_hop_headers(req.headers_mut());
    req.headers_mut().insert(HOST, host_header);
    *req.uri_mut() = origin_uri;

    match with_optional_timeout(state.upstream_timeout, async {
        sender
            .send_request(req)
            .await
            .map_err(|e| io::Error::other(e.to_string()))
    })
    .await
    {
        Ok(mut resp) => {
            // RFC 9110 §7.6.1: strip response hop-by-hop headers (prevents origin 407 phishing & conn poisoning).
            strip_hop_by_hop_headers(resp.headers_mut());
            resp.map(|b| b.boxed())
        }
        Err(_) => plain_response(StatusCode::BAD_GATEWAY, "upstream request failed"),
    }
}

/// Removes RFC 9110 §7.6.1 hop-by-hop headers and any header names nominated in `Connection`.
fn strip_hop_by_hop_headers(headers: &mut HeaderMap) {
    let mut nominated = Vec::new();
    for val in headers.get_all(CONNECTION) {
        if let Ok(s) = val.to_str() {
            for tok in s.split(',') {
                let name = tok.trim();
                if !name.is_empty() {
                    if let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) {
                        nominated.push(hn);
                    }
                }
            }
        }
    }
    for hn in nominated {
        headers.remove(hn);
    }
    const HOP_BY_HOP: &[&str] = &[
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ];
    for name in HOP_BY_HOP {
        headers.remove(*name);
    }
}

/// RFC 9110 §9.3.6: CONNECT authority-form requires `host:port` with explicit non-zero port and no userinfo.
fn parse_connect_authority<B>(req: &Request<B>) -> Option<Endpoint> {
    let authority = req.uri().authority()?;
    if authority.as_str().contains('@') {
        return None;
    }
    let host = authority.host().trim_matches(|c| c == '[' || c == ']');
    if host.is_empty() {
        return None;
    }
    let port = authority.port_u16()?;
    if port == 0 {
        return None;
    }
    Some(Endpoint::new(host, port))
}

/// Parses an HTTP forward-proxy request URI. Strictly rejects non-`http` schemes (e.g. `https://`)
/// so plaintext TCP is never used for an HTTPS URL.
fn parse_forward_target<B>(req: &Request<B>) -> Option<(Endpoint, Uri, HeaderValue)> {
    let scheme = req.uri().scheme_str()?;
    if !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let authority = req.uri().authority()?;
    if authority.as_str().contains('@') {
        return None;
    }
    let raw_host = authority.host();
    let host = raw_host.trim_matches(|c| c == '[' || c == ']');
    if host.is_empty() {
        return None;
    }
    let port = match authority.port_u16() {
        Some(0) => return None,
        Some(p) => p,
        None => 80,
    };
    let host_str = match (host.parse::<IpAddr>(), port) {
        (Ok(IpAddr::V6(_)), 80) => format!("[{host}]"),
        (Ok(IpAddr::V6(_)), p) => format!("[{host}]:{p}"),
        (_, 80) => host.to_string(),
        (_, p) => format!("{host}:{p}"),
    };
    let host_header = HeaderValue::from_str(&host_str).ok()?;
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let origin_uri = path_and_query.parse::<Uri>().ok()?;
    Some((Endpoint::new(host, port), origin_uri, host_header))
}

fn parse_basic_auth(header: &str) -> Option<(String, String)> {
    let trimmed = header.trim();
    if trimmed
        .as_bytes()
        .get(..6)
        .is_none_or(|p| !p.eq_ignore_ascii_case(b"basic "))
    {
        return None;
    }
    let rest = trimmed[6..].trim();
    let decoded = decode_base64_std(rest)?;
    let text = String::from_utf8(decoded).ok()?;
    let (user, pass) = text.split_once(':')?;
    Some((user.to_owned(), pass.to_owned()))
}

fn decode_base64_std(input: &str) -> Option<Vec<u8>> {
    let trimmed = input.trim_end_matches('=');
    let mut out = Vec::with_capacity((trimmed.len() * 3) / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for byte in trimmed.bytes() {
        let val = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    if bits >= 6 {
        return None;
    }
    Some(out)
}

fn auth_required_response() -> Response<BoxBody<Bytes, hyper::Error>> {
    Response::builder()
        .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
        .header(PROXY_AUTHENTICATE, "Basic realm=\"rose-http\"")
        .body(empty_body())
        .unwrap()
}

fn plain_response(status: StatusCode, msg: &'static str) -> Response<BoxBody<Bytes, hyper::Error>> {
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::from_static(msg.as_bytes())).map_err(|never| match never {}).boxed())
        .unwrap()
}

fn empty_body() -> BoxBody<Bytes, hyper::Error> {
    Full::new(Bytes::new())
        .map_err(|never| match never {})
        .boxed()
}
