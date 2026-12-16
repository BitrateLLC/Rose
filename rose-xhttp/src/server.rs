// SPDX-License-Identifier: GPL-3.0-or-later
//
// XHTTP server hub adapted from Xray-core
// (transport/internet/splithttp/hub.go).

use crate::config::{
    apply_trusted_xff_with_proxies, cookie_value, decode_base64_raw_url, header_str,
    is_valid_http_host, parse_proxy_cidr, request_host, Placement, ProxyCidr, ServerConfig,
    XhttpMode,
};
use crate::stream::{DuplexBody, ResponseBody, XhttpStream};
use crate::upload_queue::UploadQueue;
use crate::xpadding::{apply_x_padding_to_response, extract_x_padding, is_padding_valid};
use crate::{Error, Result};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};

const DUPLEX_BUF_SIZE: usize = 64 * 1024;
const DEFAULT_MAX_H2_CONCURRENT_STREAMS: u32 = 256;
const PACKET_BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

struct HttpSession {
    upload_queue: UploadQueue,
    created_at: Instant,
    is_connected: Mutex<bool>,
}

impl HttpSession {
    fn new(max_buffered_posts: usize, global_packet_bytes: Arc<AtomicUsize>) -> Self {
        Self {
            upload_queue: UploadQueue::new_with_budget(
                max_buffered_posts,
                Some(global_packet_bytes),
            ),
            created_at: Instant::now(),
            is_connected: Mutex::new(false),
        }
    }

    fn is_connected(&self) -> bool {
        *self
            .is_connected
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn try_claim_downlink(&self) -> bool {
        let mut guard = self
            .is_connected
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *guard {
            return false;
        }
        *guard = true;
        true
    }

    fn is_expired_unconnected(&self, now: Instant, ttl: Duration) -> bool {
        let connected = *self
            .is_connected
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        !connected && now.saturating_duration_since(self.created_at) >= ttl
    }
}

struct SessionTable {
    map: HashMap<String, Arc<HttpSession>>,
    last_sweep: Instant,
}

#[derive(Debug)]
enum UpsertError {
    SessionIdTooLong,
    CapacityExceeded,
}

struct ServerState {
    config: ServerConfig,
    normalized_path: String,
    trusted_proxies: Vec<ProxyCidr>,
    global_packet_bytes: Arc<AtomicUsize>,
    sessions: Mutex<SessionTable>,
    reaper_running: AtomicBool,
    limiter: Option<Arc<Semaphore>>,
}

impl ServerState {
    fn sweep_expired(table: &mut SessionTable, ttl: Duration, now: Instant) -> Vec<Arc<HttpSession>> {
        table.last_sweep = now;
        let mut expired = Vec::new();
        table.map.retain(|_, sess| {
            if sess.is_expired_unconnected(now, ttl) {
                expired.push(Arc::clone(sess));
                false
            } else {
                true
            }
        });
        expired
    }

    fn ensure_reaper(self: &Arc<Self>) {
        if self
            .reaper_running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let weak: Weak<ServerState> = Arc::downgrade(self);
        let ttl = self.config.session_ttl;
        let tick = (ttl / 3).clamp(Duration::from_millis(10), Duration::from_secs(2));
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tick);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let Some(state) = weak.upgrade() else {
                    break;
                };
                let (expired, is_empty) = {
                    let mut table = state
                        .sessions
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let exp = Self::sweep_expired(&mut table, ttl, Instant::now());
                    let empty = table.map.is_empty();
                    if empty {
                        state.reaper_running.store(false, Ordering::Release);
                    }
                    (exp, empty)
                };
                for old in expired {
                    old.upload_queue.close();
                }
                if is_empty {
                    break;
                }
            }
        });
    }

    fn upsert_session(
        self: &Arc<Self>,
        session_id: &str,
    ) -> std::result::Result<Arc<HttpSession>, UpsertError> {
        let max_id_len = self.config.max_session_id_len.max(1);
        if session_id.len() > max_id_len {
            return Err(UpsertError::SessionIdTooLong);
        }
        let max_sessions = self.config.max_sessions.max(1);
        let ttl = self.config.session_ttl;
        let sweep_interval = (ttl / 2).clamp(Duration::from_millis(250), Duration::from_secs(5));
        let now = Instant::now();

        let (result, expired) = {
            let mut table = self
                .sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());

            let mut expired = Vec::new();
            if table.map.len() >= max_sessions
                || now.saturating_duration_since(table.last_sweep) >= sweep_interval
            {
                expired = Self::sweep_expired(&mut table, ttl, now);
            }

            if let Some(existing) = table.map.get(session_id) {
                if !existing.is_expired_unconnected(now, ttl) {
                    (Ok(Arc::clone(existing)), expired)
                } else {
                    if let Some(old) = table.map.remove(session_id) {
                        expired.push(old);
                    }
                    let session = Arc::new(HttpSession::new(
                        self.config.normalized_max_buffered_posts(),
                        Arc::clone(&self.global_packet_bytes),
                    ));
                    table
                        .map
                        .insert(session_id.to_owned(), Arc::clone(&session));
                    (Ok(session), expired)
                }
            } else if table.map.len() >= max_sessions {
                (Err(UpsertError::CapacityExceeded), expired)
            } else {
                let session = Arc::new(HttpSession::new(
                    self.config.normalized_max_buffered_posts(),
                    Arc::clone(&self.global_packet_bytes),
                ));
                table
                    .map
                    .insert(session_id.to_owned(), Arc::clone(&session));
                (Ok(session), expired)
            }
        };

        for old in expired {
            old.upload_queue.close();
        }
        if result.is_ok() {
            self.ensure_reaper();
        }
        result
    }

    fn remove_session(&self, session_id: &str, expected: &Arc<HttpSession>) {
        let mut table = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if table
            .map
            .get(session_id)
            .is_some_and(|cur| Arc::ptr_eq(cur, expected))
        {
            table.map.remove(session_id);
        }
    }
}

/// Async XHTTP (SplitHTTP) server supporting HTTP/1.1, h2c, and HTTP/2.
///
/// Accepts XHTTP sessions (`stream-one`, `stream-up`, and `packet-up`) and
/// yields logical full-duplex [`XhttpStream`]s to a user-provided handler.
/// Use [`XhttpServer::serve_io`] to wrap any externally terminated TLS or
/// REALITY stream.
#[derive(Clone)]
pub struct XhttpServer {
    state: Arc<ServerState>,
}

impl XhttpServer {
    #[cfg_attr(not(feature = "tls"), allow(unused_mut))]
    pub fn new(mut config: ServerConfig) -> Result<Self> {
        config.validate()?;
        // Connections are served by HTTP version sniffing, so offer both by default;
        // without ALPN, clients fall back to HTTP/1.1 and lose stream-up/stream-one.
        #[cfg(feature = "tls")]
        if let Some(tls) = config.tls.as_mut()
            && tls.alpn.is_empty()
        {
            tls.alpn = vec!["h2".into(), "http/1.1".into()];
        }
        #[cfg(feature = "tls")]
        if let Some(reality) = config.reality.as_mut()
            && reality.alpn.is_empty()
        {
            reality.alpn = vec!["h2".into(), "http/1.1".into()];
        }
        let normalized_path = config.normalized_path();
        let trusted_proxies = config
            .trusted_proxies
            .iter()
            .map(|s| parse_proxy_cidr(s))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::InvalidConfig)?;
        let limiter = config
            .max_connections
            .map(|limit| Arc::new(Semaphore::new(limit.max(1))));
        Ok(Self {
            state: Arc::new(ServerState {
                config,
                normalized_path,
                trusted_proxies,
                global_packet_bytes: Arc::new(AtomicUsize::new(0)),
                sessions: Mutex::new(SessionTable {
                    map: HashMap::new(),
                    last_sweep: Instant::now(),
                }),
                reaper_running: AtomicBool::new(false),
                limiter,
            }),
        })
    }

    pub fn config(&self) -> &ServerConfig {
        &self.state.config
    }

    /// Binds `config.listen` and serves incoming TCP connections.
    pub async fn run<H, Fut>(&self, handler: H) -> Result<()>
    where
        H: Fn(XhttpStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind(&self.state.config.listen).await?;
        self.run_listener(listener, handler).await
    }

    /// Accepts TCP connections from an existing `TcpListener` and serves XHTTP.
    pub async fn run_listener<H, Fut>(&self, listener: TcpListener, handler: H) -> Result<()>
    where
        H: Fn(XhttpStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let handler = Arc::new(handler);
        loop {
            let permit = match &self.state.limiter {
                Some(semaphore) => Some(
                    semaphore
                        .clone()
                        .acquire_owned()
                        .await
                        .map_err(|_| io::Error::other("connection limiter closed"))?,
                ),
                None => None,
            };
            let (stream, remote_addr) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => {
                    drop(permit);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let local_addr = stream
                .local_addr()
                .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
            let server = self.clone();
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let _permit = permit;
                let _ = server
                    .serve_tcp_arc(stream, remote_addr, local_addr, handler)
                    .await;
            });
        }
    }

    /// Serves HTTP/1.1, h2c, or HTTP/2 over a single accepted `TcpStream`,
    /// terminating built-in TLS 1.3 first when `config.tls` is configured.
    pub async fn serve_connection<H, Fut>(&self, stream: TcpStream, handler: H) -> Result<()>
    where
        H: Fn(XhttpStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let remote_addr = stream
            .peer_addr()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
        let local_addr = stream
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
        self.serve_tcp_arc(stream, remote_addr, local_addr, Arc::new(handler))
            .await
    }

    async fn serve_tcp_arc<H, Fut>(
        &self,
        stream: TcpStream,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
        handler: Arc<H>,
    ) -> Result<()>
    where
        H: Fn(XhttpStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        #[cfg(feature = "tls")]
        rose_core::configure_tcp_stream(&stream);
        #[cfg(feature = "tls")]
        if let Some(reality_cfg) = &self.state.config.reality {
            return match rose_core::reality::server_handshake_with_timeout(
                stream,
                reality_cfg,
                self.state.config.handshake_timeout,
            )
            .await?
            {
                rose_core::reality::HandshakeOutcome::Authenticated(tls_stream) => {
                    self.serve_io_arc(tls_stream, remote_addr, local_addr, handler)
                        .await
                }
                rose_core::reality::HandshakeOutcome::FallbackHandled => Ok(()),
            };
        }
        #[cfg(feature = "tls")]
        if let Some(tls_cfg) = &self.state.config.tls {
            let tls_stream =
                rose_core::with_optional_timeout(self.state.config.handshake_timeout, async {
                    rose_core::tls::server_handshake(stream, tls_cfg)
                        .await
                        .map_err(Error::from)
                })
                .await?;
            return self
                .serve_io_arc(tls_stream, remote_addr, local_addr, handler)
                .await;
        }
        self.serve_io_arc(stream, remote_addr, local_addr, handler)
            .await
    }

    /// Serves HTTP/1.1, h2c, or HTTP/2 over any async stream (for example an
    /// externally terminated TLS or REALITY stream).
    pub async fn serve_io<IO, H, Fut>(
        &self,
        io: IO,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
        handler: H,
    ) -> Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        H: Fn(XhttpStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.serve_io_arc(io, remote_addr, local_addr, Arc::new(handler))
            .await
    }

    async fn serve_io_arc<IO, H, Fut>(
        &self,
        io: IO,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
        handler: Arc<H>,
    ) -> Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        H: Fn(XhttpStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let state = Arc::clone(&self.state);
        let first_request_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let first_req_flag = Arc::clone(&first_request_seen);
        let service = service_fn(move |req: Request<Incoming>| {
            first_req_flag.store(true, std::sync::atomic::Ordering::Release);
            let state = Arc::clone(&state);
            let handler = Arc::clone(&handler);
            async move {
                Ok::<Response<ResponseBody>, Infallible>(
                    handle_request(state, req, remote_addr, local_addr, handler).await,
                )
            }
        });

        let max_header = self.state.config.normalized_server_max_header_bytes();
        let mut builder = auto::Builder::new(TokioExecutor::new());
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(Some(self.state.config.read_header_timeout))
            .max_buf_size(max_header.max(8192));
        builder
            .http2()
            .timer(TokioTimer::new())
            .max_concurrent_streams(DEFAULT_MAX_H2_CONCURRENT_STREAMS)
            .keep_alive_interval(Some(Duration::from_secs(30)))
            .keep_alive_timeout(Duration::from_secs(10))
            .max_header_list_size(max_header as u32);

        // hyper's HTTP/1-vs-HTTP/2 sniff and the h2 preface have no deadline of their own;
        // `read_header_timeout` only starts once HTTP/1 parsing does.
        let io = crate::first_request_deadline::FirstRequestDeadlineIo::new(
            io,
            Some(self.state.config.read_header_timeout),
            first_request_seen,
        );
        builder
            .serve_connection(TokioIo::new(io), service)
            .await
            .map_err(|error| Error::Http(error.to_string()))
    }
}

/// Convenience accept-loop wrapper around [`XhttpServer`] modeled after
/// `tokio::net::TcpListener`.
pub struct XhttpListener {
    local_addr: SocketAddr,
    rx: mpsc::Receiver<XhttpStream>,
    task: tokio::task::JoinHandle<()>,
}

impl XhttpListener {
    pub async fn bind(config: ServerConfig) -> Result<Self> {
        let server = XhttpServer::new(config)?;
        let listener = TcpListener::bind(&server.config().listen).await?;
        Self::from_listener(server, listener)
    }

    pub fn from_listener(server: XhttpServer, listener: TcpListener) -> Result<Self> {
        let local_addr = listener.local_addr()?;
        let (tx, rx) = mpsc::channel(256);
        let task = tokio::spawn(async move {
            let _ = server
                .run_listener(listener, move |stream| {
                    let tx = tx.clone();
                    async move {
                        let _ = tx.send(stream).await;
                    }
                })
                .await;
        });
        Ok(Self {
            local_addr,
            rx,
            task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn accept(&mut self) -> Option<XhttpStream> {
        self.rx.recv().await
    }
}

impl Drop for XhttpListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn empty_response(status: StatusCode, headers: HeaderMap) -> Response<ResponseBody> {
    let mut response = Response::new(ResponseBody::Empty);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

fn approx_header_bytes<B>(req: &Request<B>) -> usize {
    let mut total = req.method().as_str().len() + req.uri().to_string().len() + 16;
    for (name, value) in req.headers() {
        total += name.as_str().len() + value.len() + 4;
    }
    total
}

async fn handle_request<H, Fut>(
    state: Arc<ServerState>,
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    handler: Arc<H>,
) -> Response<ResponseBody>
where
    H: Fn(XhttpStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let config = &state.config;
    if approx_header_bytes(&req) > config.normalized_server_max_header_bytes() {
        return empty_response(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE, HeaderMap::new());
    }

    if !config.host.is_empty() && !is_valid_http_host(&request_host(&req), &config.host) {
        return empty_response(StatusCode::NOT_FOUND, HeaderMap::new());
    }

    if !req.uri().path().starts_with(&state.normalized_path) {
        return empty_response(StatusCode::NOT_FOUND, HeaderMap::new());
    }

    let mut resp_headers = HeaderMap::new();
    config.write_cors_headers(&mut resp_headers, req.method(), req.headers());
    apply_x_padding_to_response(&mut resp_headers, config);

    // Real CORS preflight carries Access-Control-Request-Method; an OPTIONS
    // request without it is an XHTTP uplink request (`uplinkHTTPMethod: OPTIONS`).
    if req.method() == Method::OPTIONS
        && req
            .headers()
            .get(http::header::ACCESS_CONTROL_REQUEST_METHOD)
            .is_some_and(|v| !v.is_empty())
    {
        return empty_response(StatusCode::OK, resp_headers);
    }

    let valid_range = config.normalized_x_padding_bytes();
    let (padding_value, _placement) = extract_x_padding(&req, config);
    if !is_padding_valid(&padding_value, valid_range, config.x_padding_method) {
        return empty_response(StatusCode::BAD_REQUEST, resp_headers);
    }
    let obfs_padding_accepted = config.x_padding_obfs_mode && !padding_value.is_empty();

    let (session_id, seq_str) = config.extract_meta(&req, &state.normalized_path);

    if session_id.is_empty() && !config.mode.allows_stream_one() {
        return empty_response(StatusCode::BAD_REQUEST, resp_headers);
    }

    let remote_addr = apply_trusted_xff_with_proxies(
        req.headers(),
        &config.trusted_x_forwarded_for,
        &state.trusted_proxies,
        peer_addr,
    );
    let current_session = if !session_id.is_empty() {
        match state.upsert_session(&session_id) {
            Ok(session) => Some(session),
            Err(UpsertError::SessionIdTooLong) => {
                return empty_response(StatusCode::BAD_REQUEST, resp_headers);
            }
            Err(UpsertError::CapacityExceeded) => {
                return empty_response(StatusCode::SERVICE_UNAVAILABLE, resp_headers);
            }
        }
    } else {
        None
    };

    let is_uplink_request = match *req.method() {
        Method::GET => !seq_str.is_empty(),
        _ => true,
    };

    if is_uplink_request && !session_id.is_empty() {
        let session = current_session.expect("session created for non-empty session_id");
        if seq_str.is_empty() {
            // stream-up
            if !config.mode.allows_stream_up() {
                return empty_response(StatusCode::BAD_REQUEST, resp_headers);
            }
            let stream_writer = match session.upload_queue.attach_stream() {
                Ok(writer) => writer,
                Err(_) => return empty_response(StatusCode::CONFLICT, resp_headers),
            };

            resp_headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
            resp_headers.insert(
                http::header::CACHE_CONTROL,
                HeaderValue::from_static("no-store"),
            );

            let has_referer = req
                .headers()
                .get(http::header::REFERER)
                .is_some_and(|v| !v.is_empty());
            let keepalive_range = config.sc_stream_up_server_secs;
            let padding_range = config.normalized_x_padding_bytes();
            let enable_keepalive =
                (has_referer || obfs_padding_accepted) && keepalive_range.to > 0;

            let (mut resp_tx, resp_rx) = tokio::io::duplex(8 * 1024);
            let mut body = req.into_body();
            let queue_for_drop = session.upload_queue.clone();

            tokio::spawn(async move {
                // The upload and the keep-alive padding run side by side, as in Xray-core:
                // a client that is slow to read the response must not stall the upload,
                // and a slow upload target must not stop the keep-alive.
                let upload = async {
                    loop {
                        let frame = tokio::select! {
                            frame = body.frame() => frame,
                            () = stream_writer.wait_closed() => break,
                        };
                        let chunk = match frame {
                            Some(Ok(frame)) => match frame.into_data() {
                                Ok(data) if !data.is_empty() => Ok(data),
                                _ => continue,
                            },
                            Some(Err(error)) => Err(io::Error::other(error.to_string())),
                            None => break,
                        };
                        let failed = chunk.is_err();
                        let pushed = tokio::select! {
                            res = stream_writer.push(chunk) => res.is_ok(),
                            () = stream_writer.wait_closed() => false,
                        };
                        if failed || !pushed {
                            break;
                        }
                    }
                };
                let keepalive = async {
                    if !enable_keepalive {
                        return std::future::pending::<()>().await;
                    }
                    loop {
                        let secs = keepalive_range.rand().max(1) as u64;
                        tokio::time::sleep(Duration::from_secs(secs)).await;
                        let pad_len = padding_range.rand().max(0) as usize;
                        if pad_len > 0 && resp_tx.write_all(&vec![b'X'; pad_len]).await.is_err() {
                            // The response is gone; keep uploading until the body ends.
                            return std::future::pending::<()>().await;
                        }
                    }
                };
                tokio::select! {
                    () = upload => {}
                    () = keepalive => {}
                }
                let _ = resp_tx.shutdown().await;
            });

            let resp_body = DuplexBody::new(resp_rx, move || {
                // If the stream-up HTTP response is dropped early, do not tear down
                // unrelated packets, but wake any waiter if queue is already closing.
                let _ = queue_for_drop;
            });
            let mut response = Response::new(ResponseBody::Stream(resp_body));
            *response.status_mut() = StatusCode::OK;
            *response.headers_mut() = resp_headers;
            return response;
        }

        // packet-up
        if !config.mode.allows_packet_up() {
            return empty_response(StatusCode::BAD_REQUEST, resp_headers);
        }

        let max_each_post = config.normalized_max_each_post_bytes();
        let data_placement = config.uplink_data_placement;
        let data_key = &config.uplink_data_key;

        let mut header_payload = Vec::new();
        if matches!(data_placement, Placement::Auto | Placement::Header) {
            let mut encoded = String::new();
            for i in 0.. {
                let Some(chunk) = header_str(req.headers(), &format!("{data_key}-{i}"))
                    .filter(|v| !v.is_empty())
                else {
                    break;
                };
                encoded.push_str(&chunk);
            }
            match decode_base64_raw_url(&encoded) {
                Ok(decoded) => header_payload = decoded,
                Err(_) => return empty_response(StatusCode::BAD_REQUEST, resp_headers),
            }
        }

        let mut cookie_payload = Vec::new();
        if matches!(data_placement, Placement::Auto | Placement::Cookie) {
            let mut encoded = String::new();
            for i in 0.. {
                let Some(chunk) = cookie_value(req.headers(), &format!("{data_key}_{i}")) else {
                    break;
                };
                encoded.push_str(&chunk);
            }
            match decode_base64_raw_url(&encoded) {
                Ok(decoded) => cookie_payload = decoded,
                Err(_) => return empty_response(StatusCode::BAD_REQUEST, resp_headers),
            }
        }

        let mut body_payload = Vec::new();
        if matches!(data_placement, Placement::Auto | Placement::Body) {
            if let Some(exact) = req.body().size_hint().exact()
                && exact as usize > max_each_post
            {
                return empty_response(StatusCode::PAYLOAD_TOO_LARGE, resp_headers);
            }
            let mut incoming = req.into_body();
            let read_body = async {
                while let Some(frame) = incoming.frame().await {
                    match frame {
                        Ok(frame) => {
                            if let Ok(data) = frame.into_data() {
                                if body_payload.len() + data.len() > max_each_post {
                                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                                }
                                body_payload.extend_from_slice(&data);
                            }
                        }
                        Err(_) => return Err(StatusCode::BAD_REQUEST),
                    }
                }
                Ok(())
            };
            match tokio::time::timeout(PACKET_BODY_READ_TIMEOUT, read_body).await {
                Ok(Ok(())) => {}
                Ok(Err(status)) => return empty_response(status, resp_headers),
                Err(_) => return empty_response(StatusCode::REQUEST_TIMEOUT, resp_headers),
            }
        }

        let body_payload_empty = body_payload.is_empty();
        let payload: Vec<u8> = match data_placement {
            Placement::Header => header_payload,
            Placement::Cookie => cookie_payload,
            Placement::Body => body_payload,
            Placement::Auto => {
                let mut combined = Vec::with_capacity(
                    header_payload.len() + cookie_payload.len() + body_payload.len(),
                );
                combined.extend_from_slice(&header_payload);
                combined.extend_from_slice(&cookie_payload);
                combined.extend_from_slice(&body_payload);
                combined
            }
            _ => Vec::new(),
        };

        if payload.len() > max_each_post {
            return empty_response(StatusCode::PAYLOAD_TOO_LARGE, resp_headers);
        }

        let Ok(seq) = seq_str.parse::<u64>() else {
            return empty_response(StatusCode::INTERNAL_SERVER_ERROR, resp_headers);
        };

        if session
            .upload_queue
            .push_packet_checked(seq, Bytes::from(payload), session.is_connected())
            .await
            .is_err()
        {
            return empty_response(StatusCode::SERVICE_UNAVAILABLE, resp_headers);
        }

        if body_payload_empty {
            resp_headers.insert(
                http::header::CACHE_CONTROL,
                HeaderValue::from_static("no-store"),
            );
        }

        return empty_response(StatusCode::OK, resp_headers);
    }

    if req.method() == Method::GET || session_id.is_empty() {
        // stream-down (with session_id) or stream-one (without session_id)
        resp_headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
        resp_headers.insert(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
        if !config.no_sse_header {
            resp_headers.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("text/event-stream"),
            );
        }

        if let Some(session) = &current_session
            && !session.try_claim_downlink()
        {
            return empty_response(StatusCode::CONFLICT, resp_headers);
        }

        let (mut up_tx, up_rx) = tokio::io::duplex(DUPLEX_BUF_SIZE);
        let (down_tx, down_rx) = tokio::io::duplex(DUPLEX_BUF_SIZE);

        let (mode, session_opt, resp_body) = if let Some(session) = current_session {
            let queue_for_pump = session.upload_queue.clone();
            tokio::spawn(async move {
                while let Ok(Some(chunk)) = queue_for_pump.next_chunk().await {
                    if up_tx.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                let _ = up_tx.shutdown().await;
                queue_for_pump.close();
            });

            let state_for_drop = Arc::clone(&state);
            let id_for_drop = session_id.clone();
            let session_for_drop = Arc::clone(&session);
            let queue_for_drop = session.upload_queue.clone();
            let body = DuplexBody::new(down_rx, move || {
                state_for_drop.remove_session(&id_for_drop, &session_for_drop);
                queue_for_drop.close();
            });

            let resolved_mode = match config.mode {
                XhttpMode::PacketUp => XhttpMode::PacketUp,
                XhttpMode::StreamUp => XhttpMode::StreamUp,
                _ => XhttpMode::Auto,
            };
            (resolved_mode, Some(session_id), body)
        } else {
            let mut incoming = req.into_body();
            tokio::spawn(async move {
                while let Some(frame) = incoming.frame().await {
                    match frame {
                        Ok(frame) => {
                            if let Ok(data) = frame.into_data()
                                && !data.is_empty() && up_tx.write_all(&data).await.is_err()
                            {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = up_tx.shutdown().await;
            });
            (XhttpMode::StreamOne, None, DuplexBody::plain(down_rx))
        };

        let xhttp_stream =
            XhttpStream::new(up_rx, down_tx, remote_addr, local_addr, mode, session_opt);
        tokio::spawn(handler(xhttp_stream));

        let mut response = Response::new(ResponseBody::Stream(resp_body));
        *response.status_mut() = StatusCode::OK;
        *response.headers_mut() = resp_headers;
        return response;
    }

    empty_response(StatusCode::METHOD_NOT_ALLOWED, resp_headers)
}

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;
