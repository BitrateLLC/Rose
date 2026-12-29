use crate::padding::{generate_padding_header, NaivePaddingReader, NaivePaddingWriter};
use crate::{Error, Result};
use bytes::Bytes;
use http::header::{
    HeaderName, HeaderValue, CONTENT_LENGTH, HOST, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
#[cfg(feature = "tls")]
use rose_core::tls::{server_handshake as tls_handshake, TlsConfig};
use rose_core::{
    with_optional_timeout, Address, DefaultDialer, Destination, Dialer, Endpoint, SessionContext,
};
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_MAX_CONNECTIONS: usize = 4096;
const RELAY_BUF_SIZE: usize = 16 * 1024;

/// A configured NaiveProxy Basic-auth user.
#[derive(Clone)]
pub struct NaiveUser {
    username: String,
    expected_token: String,
}

impl NaiveUser {
    pub fn new(username: impl Into<String>, password: impl AsRef<str>) -> Self {
        let username = username.into();
        let raw = format!("{username}:{}", password.as_ref());
        let expected_token = base64_encode(raw.as_bytes());
        Self {
            username,
            expected_token,
        }
    }

    pub fn username(&self) -> &str {
        &self.username
    }
}

impl fmt::Debug for NaiveUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NaiveUser")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Probe-resistant HTTP masquerade response served to unauthenticated requests and probers.
#[derive(Clone, Debug)]
pub struct MasqueradeResponse {
    pub status: StatusCode,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

impl Default for MasqueradeResponse {
    fn default() -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            headers: vec![("content-type".into(), "text/plain; charset=utf-8".into())],
            body: Bytes::from_static(b"404 page not found\n"),
        }
    }
}

/// Configuration for [`NaiveServer`].
#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub listen: Endpoint,
    pub users: Vec<NaiveUser>,
    #[cfg(feature = "tls")]
    pub tls: Option<TlsConfig>,
    pub require_padding_header: bool,
    pub send_407_on_auth_failure: bool,
    pub masquerade: MasqueradeResponse,
    pub max_connections: Option<usize>,
    pub handshake_timeout: Option<Duration>,
    pub dial_timeout: Option<Duration>,
}

impl ServerConfig {
    pub fn new(listen: Endpoint, users: Vec<NaiveUser>) -> Self {
        Self {
            listen,
            users,
            #[cfg(feature = "tls")]
            tls: None,
            require_padding_header: true,
            send_407_on_auth_failure: false,
            masquerade: MasqueradeResponse::default(),
            max_connections: Some(DEFAULT_MAX_CONNECTIONS),
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            dial_timeout: Some(DEFAULT_DIAL_TIMEOUT),
        }
    }

    #[cfg(feature = "tls")]
    pub fn with_tls(mut self, tls: TlsConfig) -> Self {
        self.tls = Some(tls);
        self
    }

    /// Controls whether `CONNECT` requests without a `Padding` / `Padding-Type-Request` header are rejected.
    pub fn with_require_padding_header(mut self, require: bool) -> Self {
        self.require_padding_header = require;
        self
    }

    /// When `false` (default, probe-resistant), failed/missing auth receives the identical
    /// [`MasqueradeResponse`] as ordinary HTTP probes rather than leaking `407 Proxy-Authenticate`.
    pub fn with_send_407_on_auth_failure(mut self, enabled: bool) -> Self {
        self.send_407_on_auth_failure = enabled;
        self
    }

    pub fn with_masquerade(mut self, masquerade: MasqueradeResponse) -> Self {
        self.masquerade = masquerade;
        self
    }

    pub fn with_max_connections(mut self, max_connections: Option<usize>) -> Self {
        self.max_connections = max_connections.map(|n| n.max(1));
        self
    }

    pub fn with_handshake_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    pub fn with_dial_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.dial_timeout = timeout;
        self
    }
}

fn validate_users(users: &[NaiveUser]) -> Result<()> {
    if users.is_empty() {
        return Err(Error::MissingUsers);
    }
    for (idx, user) in users.iter().enumerate() {
        if user.username.is_empty() || user.username.contains(':') {
            return Err(Error::InvalidUsername);
        }
        if users[..idx].iter().any(|u| u.username == user.username) {
            return Err(Error::DuplicateUser);
        }
    }
    Ok(())
}

/// Async Tokio NaiveProxy inbound server supporting HTTP/1.1 & HTTP/2 `CONNECT`.
pub struct NaiveServer<D: Dialer = DefaultDialer> {
    listen: Endpoint,
    users: Arc<RwLock<Vec<NaiveUser>>>,
    #[cfg(feature = "tls")]
    tls: Option<TlsConfig>,
    require_padding_header: bool,
    send_407_on_auth_failure: bool,
    masquerade: MasqueradeResponse,
    limiter: Option<Arc<Semaphore>>,
    handshake_timeout: Option<Duration>,
    dial_timeout: Option<Duration>,
    dialer: Arc<D>,
}

impl<D: Dialer> Clone for NaiveServer<D> {
    fn clone(&self) -> Self {
        Self {
            listen: self.listen.clone(),
            users: Arc::clone(&self.users),
            #[cfg(feature = "tls")]
            tls: self.tls.clone(),
            require_padding_header: self.require_padding_header,
            send_407_on_auth_failure: self.send_407_on_auth_failure,
            masquerade: self.masquerade.clone(),
            limiter: self.limiter.clone(),
            handshake_timeout: self.handshake_timeout,
            dial_timeout: self.dial_timeout,
            dialer: Arc::clone(&self.dialer),
        }
    }
}

impl NaiveServer<DefaultDialer> {
    pub fn new(config: ServerConfig) -> Result<Self> {
        let dial_timeout = config.dial_timeout;
        Self::with_dialer(config, DefaultDialer::new(dial_timeout))
    }
}

impl<D: Dialer + 'static> NaiveServer<D> {
    pub fn with_dialer(config: ServerConfig, dialer: D) -> Result<Self> {
        validate_users(&config.users)?;
        #[cfg(feature = "tls")]
        let tls = match config.tls {
            Some(mut tls_cfg) => {
                tls_cfg.validate()?;
                if tls_cfg.alpn.is_empty() {
                    tls_cfg.alpn = vec!["h2".into(), "http/1.1".into()];
                }
                Some(tls_cfg)
            }
            None => None,
        };
        let limiter = config.max_connections.map(|n| Arc::new(Semaphore::new(n.max(1))));
        Ok(Self {
            listen: config.listen,
            users: Arc::new(RwLock::new(config.users)),
            #[cfg(feature = "tls")]
            tls,
            require_padding_header: config.require_padding_header,
            send_407_on_auth_failure: config.send_407_on_auth_failure,
            masquerade: config.masquerade,
            limiter,
            handshake_timeout: config.handshake_timeout,
            dial_timeout: config.dial_timeout,
            dialer: Arc::new(dialer),
        })
    }

    pub fn update_users(&self, users: Vec<NaiveUser>) -> Result<()> {
        validate_users(&users)?;
        let mut guard = self.users.write().expect("users lock poisoned");
        *guard = users;
        Ok(())
    }

    fn authenticate(&self, header_value: Option<&HeaderValue>) -> Option<String> {
        let val = header_value.and_then(|v| v.to_str().ok())?.trim();
        if val.len() < 6 || !val[..6].eq_ignore_ascii_case("basic ") {
            return None;
        }
        let token = val[6..].trim();
        let guard = self.users.read().expect("users lock poisoned");
        let mut matched: Option<String> = None;
        for user in guard.iter() {
            if constant_time_eq(user.expected_token.as_bytes(), token.as_bytes()) {
                matched = Some(user.username.clone());
            }
        }
        matched
    }

    pub async fn serve(&self) -> Result<()> {
        let listener = rose_core::bind_tcp_listener(self.listen.to_string()).await?;
        self.serve_listener(listener).await
    }

    pub async fn serve_listener(&self, listener: TcpListener) -> Result<()> {
        loop {
            let permit = match &self.limiter {
                Some(sem) => match Arc::clone(sem).acquire_owned().await {
                    Ok(p) => Some(Arc::new(p)),
                    Err(_) => return Ok(()),
                },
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

    pub async fn serve_connection(&self, stream: TcpStream) -> Result<()> {
        let permit = match &self.limiter {
            Some(sem) => Arc::clone(sem).acquire_owned().await.ok().map(Arc::new),
            None => None,
        };
        self.serve_connection_with_permit(stream, permit).await
    }

    async fn serve_connection_with_permit(
        &self,
        stream: TcpStream,
        permit: Option<Arc<OwnedSemaphorePermit>>,
    ) -> Result<()> {
        let _ = stream.set_nodelay(true);
        let peer_addr = stream.peer_addr()?;
        #[cfg(feature = "tls")]
        if let Some(tls_cfg) = &self.tls {
            let tls_stream =
                with_optional_timeout(self.handshake_timeout, tls_handshake(stream, tls_cfg))
                    .await?;
            return self.serve_io_with_permit(peer_addr, tls_stream, permit).await;
        }
        self.serve_io_with_permit(peer_addr, stream, permit).await
    }

    /// Serves HTTP/1.1 or HTTP/2 NaiveProxy requests on any `AsyncRead + AsyncWrite` transport.
    pub async fn serve_io<IO>(&self, peer_addr: SocketAddr, io: IO) -> Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.serve_io_with_permit(peer_addr, io, None).await
    }

    async fn serve_io_with_permit<IO>(
        &self,
        peer_addr: SocketAddr,
        io: IO,
        permit: Option<Arc<OwnedSemaphorePermit>>,
    ) -> Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let server = self.clone();
        let first_request_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let first_req_flag = Arc::clone(&first_request_seen);
        let service = service_fn(move |req: Request<Incoming>| {
            first_req_flag.store(true, std::sync::atomic::Ordering::Release);
            let srv = server.clone();
            let p = permit.clone();
            async move {
                Ok::<_, std::convert::Infallible>(srv.handle_request(peer_addr, req, p).await)
            }
        });

        let mut builder = AutoBuilder::new(TokioExecutor::new());
        {
            let mut h1 = builder.http1();
            h1.preserve_header_case(true).timer(TokioTimer::new());
            if let Some(t) = self.handshake_timeout {
                h1.header_read_timeout(t);
            }
        }
        builder
            .http2()
            .timer(TokioTimer::new())
            .adaptive_window(true)
            .max_concurrent_streams(256)
            .keep_alive_interval(Some(Duration::from_secs(30)))
            .keep_alive_timeout(Duration::from_secs(10))
            .enable_connect_protocol();

        // hyper's HTTP/1-vs-HTTP/2 sniff and the h2 preface have no deadline of their own.
        let io = rose_core::FirstRequestDeadlineIo::new(io, self.handshake_timeout, first_request_seen);
        builder
            .serve_connection_with_upgrades(TokioIo::new(io), service)
            .await
            .map_err(|err| Error::Http(err.to_string()))
    }

    async fn handle_request(
        &self,
        peer_addr: SocketAddr,
        req: Request<Incoming>,
        permit: Option<Arc<OwnedSemaphorePermit>>,
    ) -> Response<Full<Bytes>> {
        if req.method() != Method::CONNECT {
            // Recent NaiveProxy clients send a browser-like GET/HEAD preamble before CONNECT on
            // the same connection, so these must look like a normal web server's replies.
            return self.masquerade_response_for(req.method() == Method::HEAD);
        }

        // Check Padding requirement BEFORE authentication so even with `send_407_on_auth_failure(true)`
        // active probers without Padding headers receive the identical masquerade response.
        let padding_negotiation = negotiate_padding(&req);
        if self.require_padding_header && padding_negotiation.is_none() {
            return self.masquerade_response();
        }

        let Some(username) = self.authenticate(req.headers().get(PROXY_AUTHORIZATION)) else {
            if self.send_407_on_auth_failure {
                return simple_response(StatusCode::PROXY_AUTHENTICATION_REQUIRED, true);
            }
            return self.masquerade_response();
        };

        let (padding_enabled, padding_type_reply) = padding_negotiation.unwrap_or((false, None));

        let dest = match extract_target(&req) {
            Ok(dest) => dest,
            Err(_) => return simple_response(StatusCode::BAD_REQUEST, false),
        };

        let ctx = SessionContext {
            peer: Some(peer_addr),
            user: Some(username),
        };
        // sing-box `udp_over_tcp` sends UDP as a CONNECT to a magic host.
        let uot = match &dest.address {
            rose_core::Address::Domain(host) => rose_core::uot::version_for(host),
            _ => None,
        };
        if let Some(version) = uot {
            let upgrade = hyper::upgrade::on(req);
            let dialer = Arc::clone(&self.dialer);
            tokio::spawn(async move {
                let _hold_permit = permit;
                if let Ok(upgraded) = upgrade.await {
                    let io = TokioIo::new(upgraded);
                    let (reader, writer) = tokio::io::split(io);
                    relay_padded_uot(reader, writer, padding_enabled, version, ctx, &*dialer).await;
                }
            });
            return connect_response(padding_enabled, padding_type_reply);
        }
        let endpoint = Endpoint::new(dest.address.to_string(), dest.port);
        let remote = match with_optional_timeout(
            self.dial_timeout,
            self.dialer.connect_tcp_metered(&ctx, &endpoint),
        )
        .await
        {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                stream
            }
            Err(rose_core::Error::PolicyDenied(_)) => {
                return simple_response(StatusCode::FORBIDDEN, false);
            }
            Err(_) => return simple_response(StatusCode::BAD_GATEWAY, false),
        };

        let upgrade = hyper::upgrade::on(req);
        tokio::spawn(async move {
            let _hold_permit = permit;
            if let Ok(upgraded) = upgrade.await {
                let io = TokioIo::new(upgraded);
                let (reader, writer) = tokio::io::split(io);
                relay_padded_tunnel(reader, writer, remote, padding_enabled).await;
            }
        });

        connect_response(padding_enabled, padding_type_reply)
    }

    fn masquerade_response(&self) -> Response<Full<Bytes>> {
        self.masquerade_response_for(false)
    }

    /// A `HEAD` reply carries the headers and `Content-Length` of the page but no body:
    /// HTTP/2 peers reset the stream with `PROTOCOL_ERROR` if DATA follows a `HEAD` response.
    fn masquerade_response_for(&self, head: bool) -> Response<Full<Bytes>> {
        let mut builder = Response::builder().status(self.masquerade.status);
        for (k, v) in &self.masquerade.headers {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                builder = builder.header(name, val);
            }
        }
        let body = if head {
            builder = builder.header(CONTENT_LENGTH, self.masquerade.body.len());
            Bytes::new()
        } else {
            self.masquerade.body.clone()
        };
        builder
            .body(Full::new(body))
            .expect("valid masquerade response")
    }
}

/// The `200` reply to an accepted CONNECT, with the negotiated padding headers.
fn connect_response(
    padding_enabled: bool,
    padding_type_reply: Option<&'static str>,
) -> Response<Full<Bytes>> {
    let mut resp = Response::builder().status(StatusCode::OK);
    if padding_enabled {
        let pad = generate_padding_header();
        if let Ok(hv) = HeaderValue::from_str(&pad) {
            resp = resp.header(HeaderName::from_static("padding"), hv);
        }
    }
    if let Some(reply_type) = padding_type_reply {
        resp = resp.header(
            HeaderName::from_static("padding-type-reply"),
            HeaderValue::from_static(reply_type),
        );
    }
    resp.body(Full::new(Bytes::new()))
        .expect("valid CONNECT response")
}

/// Serves a UDP-over-TCP tunnel inside the (optionally padded) CONNECT stream.
async fn relay_padded_uot<R, W>(
    client_reader: R,
    client_writer: W,
    padding_enabled: bool,
    version: rose_core::uot::Version,
    ctx: SessionContext,
    dialer: &dyn Dialer,
) where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let mut padded_reader = NaivePaddingReader::new(client_reader, padding_enabled);
    let padded_writer = NaivePaddingWriter::new(client_writer, padding_enabled);
    // The UoT decoder wants a byte stream; feed it the unpadded bytes through a pipe.
    let (mut pipe_w, pipe_r) = tokio::io::duplex(RELAY_BUF_SIZE * 4);
    let pump = async move {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        loop {
            let n = padded_reader.read_chunk(&mut buf).await?;
            if n == 0 {
                return Ok::<(), std::io::Error>(());
            }
            pipe_w.write_all(&buf[..n]).await?;
        }
    };
    let serve = rose_core::uot::serve(
        version,
        pipe_r,
        PaddedPacketWriter(padded_writer),
        &ctx,
        dialer,
    );
    tokio::pin!(pump);
    tokio::pin!(serve);
    tokio::select! {
        _ = &mut serve => {}
        res = &mut pump => {
            // The client finished sending; late replies still get their grace time.
            if res.is_ok() {
                let _ = serve.await;
            }
        }
    }
}

/// Writes framed UDP-over-TCP replies through the padding layer.
struct PaddedPacketWriter<W>(NaivePaddingWriter<W>);

impl<W: AsyncWrite + Unpin + Send> rose_core::udp::PacketWriter for PaddedPacketWriter<W> {
    async fn write_packet(&mut self, packet: &[u8]) -> rose_core::Result<()> {
        Ok(self.0.write_chunk(packet).await?)
    }
}

/// Negotiates NaiveProxy padding per `Padding-Type-Request` and `Padding` headers.
/// Returns `Some((enable_8frame_padding, optional_padding_type_reply))`.
fn negotiate_padding(req: &Request<Incoming>) -> Option<(bool, Option<&'static str>)> {
    if let Some(ptr) = req
        .headers()
        .get("padding-type-request")
        .and_then(|v| v.to_str().ok())
    {
        let mut supports_v1 = false;
        let mut supports_none = false;
        for tok in ptr.split(',') {
            match tok.trim() {
                "1" => supports_v1 = true,
                "0" => supports_none = true,
                _ => {}
            }
        }
        if supports_v1 {
            return Some((true, Some("1")));
        }
        if supports_none {
            return Some((false, Some("0")));
        }
    }

    let has_padding = req
        .headers()
        .get("padding")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| !s.is_empty());
    if has_padding {
        Some((true, None))
    } else {
        None
    }
}

async fn relay_padded_tunnel<R, W>(
    client_reader: R,
    client_writer: W,
    remote: rose_core::MeteredTcpStream,
    padding_enabled: bool,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut padded_reader = NaivePaddingReader::new(client_reader, padding_enabled);
    let mut padded_writer = NaivePaddingWriter::new(client_writer, padding_enabled);
    let (mut remote_read, mut remote_write) = remote.into_split();
    // Idle / half-close limits as for the other TCP relays (Xray connIdle, uplinkOnly,
    // downlinkOnly), measured from the last byte moved in either direction.
    let timeouts = rose_core::RelayTimeouts::default();
    let epoch = std::time::Instant::now();
    let last_activity_ms = std::sync::atomic::AtomicU64::new(0);
    let touch = || {
        last_activity_ms.store(
            epoch.elapsed().as_millis() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
    };

    let upload = async {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        loop {
            match padded_reader.read_chunk(&mut buf).await {
                Ok(0) => {
                    let _ = remote_write.shutdown().await;
                    return Ok::<(), std::io::Error>(());
                }
                Ok(n) => {
                    touch();
                    remote_write.write_all(&buf[..n]).await?;
                }
                Err(err) => return Err(err),
            }
        }
    };

    let download = async {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        loop {
            match remote_read.read(&mut buf).await {
                Ok(0) => {
                    let _ = padded_writer.shutdown().await;
                    return Ok::<(), std::io::Error>(());
                }
                Ok(n) => {
                    touch();
                    padded_writer.write_chunk(&buf[..n]).await?;
                }
                Err(err) => return Err(err),
            }
        }
    };

    tokio::pin!(upload);
    tokio::pin!(download);

    let mut upload_done = false;
    let mut download_done = false;
    let mut idle_limit = timeouts.idle;
    while !upload_done || !download_done {
        let idle_for = std::time::Duration::from_millis(
            (epoch.elapsed().as_millis() as u64)
                .saturating_sub(last_activity_ms.load(std::sync::atomic::Ordering::Relaxed)),
        );
        let remaining = idle_limit.saturating_sub(idle_for);
        tokio::select! {
            res = &mut upload, if !upload_done => {
                if res.is_err() {
                    break;
                }
                upload_done = true;
                touch();
                idle_limit = timeouts.downlink_only;
            }
            res = &mut download, if !download_done => {
                if res.is_err() {
                    break;
                }
                download_done = true;
                touch();
                idle_limit = timeouts.uplink_only;
            }
            () = tokio::time::sleep(remaining) => {
                let idle_for = std::time::Duration::from_millis(
                    (epoch.elapsed().as_millis() as u64).saturating_sub(
                        last_activity_ms.load(std::sync::atomic::Ordering::Relaxed),
                    ),
                );
                if idle_for >= idle_limit {
                    break;
                }
            }
        }
    }
}

fn extract_target(req: &Request<Incoming>) -> Result<Destination> {
    if let Some(auth) = req
        .headers()
        .get("-connect-authority")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return parse_authority(auth);
    }
    if let Some(auth) = req.uri().authority() {
        return parse_authority(auth.as_str());
    }
    if let Some(host) = req
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return parse_authority(host);
    }
    Err(Error::InvalidTarget)
}

fn parse_authority(authority: &str) -> Result<Destination> {
    let authority = authority.trim();
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| b <= b' ' || b >= 0x7f || b == b'@' || b == b'/')
    {
        return Err(Error::InvalidTarget);
    }
    let (host, port_str, is_bracketed_v6) = if let Some(rest) = authority.strip_prefix('[') {
        let (ip_part, tail) = rest.split_once(']').ok_or(Error::InvalidTarget)?;
        let port_str = tail.strip_prefix(':').ok_or(Error::InvalidTarget)?;
        (ip_part, port_str, true)
    } else {
        let (h, p) = authority.rsplit_once(':').ok_or(Error::InvalidTarget)?;
        if h.contains(':') || h.contains('[') || h.contains(']') {
            return Err(Error::InvalidTarget);
        }
        (h, p, false)
    };
    let port: u16 = port_str.parse().map_err(|_| Error::InvalidTarget)?;
    // Port 0 is only meaningful for the UDP-over-TCP magic hosts (`...arpa:0`).
    if (port == 0 && rose_core::uot::version_for(host).is_none()) || host.is_empty() {
        return Err(Error::InvalidTarget);
    }
    if is_bracketed_v6 {
        let ip: Ipv6Addr = host.parse().map_err(|_| Error::InvalidTarget)?;
        return Ok(Destination {
            address: Address::Ipv6(ip),
            port,
        });
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        Ok(Destination {
            address: match ip {
                IpAddr::V4(v4) => Address::Ipv4(v4),
                IpAddr::V6(v6) => Address::Ipv6(v6),
            },
            port,
        })
    } else {
        Ok(Destination::domain(host.to_string(), port))
    }
}

fn simple_response(status: StatusCode, include_proxy_auth: bool) -> Response<Full<Bytes>> {
    let mut builder = Response::builder().status(status);
    if include_proxy_auth {
        builder = builder.header(PROXY_AUTHENTICATE, r#"Basic realm="proxy""#);
    }
    builder
        .body(Full::new(Bytes::new()))
        .expect("valid error response")
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;
