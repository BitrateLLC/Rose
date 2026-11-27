use crate::stream::ChannelBody;
use crate::{Endpoint, Error, H2Stream, Result};
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue, CACHE_CONTROL, HOST};
use http::{Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
#[cfg(feature = "tls")]
use rose_core::with_optional_timeout;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration for [`H2TransportServer`].
#[derive(Clone)]
pub struct ServerConfig {
    pub listen: Endpoint,
    /// Required request path prefix (normalized to start with `/`, default: `"/"`).
    pub path: String,
    /// Allowed Host / `:authority` values (empty allows any host).
    pub hosts: Vec<String>,
    /// Required HTTP method (e.g. `Some("PUT")`, `None` allows any method).
    pub method: Option<String>,
    /// Extra response headers sent on accepted streams.
    pub headers: Vec<(String, String)>,
    #[cfg(feature = "tls")]
    pub tls: Option<rose_core::TlsConfig>,
    #[cfg(feature = "tls")]
    pub reality: Option<rose_core::RealityConfig>,
    pub handshake_timeout: Option<Duration>,
    pub max_connections: Option<usize>,
}

impl ServerConfig {
    pub fn new(listen: Endpoint) -> Self {
        Self {
            listen,
            path: "/".to_string(),
            hosts: Vec::new(),
            method: None,
            headers: Vec::new(),
            #[cfg(feature = "tls")]
            tls: None,
            #[cfg(feature = "tls")]
            reality: None,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            max_connections: None,
        }
    }

    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        let p = path.into();
        let stripped = p.split('?').next().unwrap_or(&p);
        self.path = if stripped.starts_with('/') {
            stripped.to_string()
        } else {
            format!("/{stripped}")
        };
        self
    }

    pub fn with_hosts(mut self, hosts: Vec<String>) -> Self {
        self.hosts = hosts;
        self
    }

    pub fn with_method(mut self, method: impl Into<String>) -> Self {
        self.method = Some(method.into());
        self
    }
}

struct ServerState {
    listen: Endpoint,
    path: String,
    hosts: Vec<String>,
    method: Option<String>,
    headers: Vec<(HeaderName, HeaderValue)>,
    #[cfg(feature = "tls")]
    tls: Option<rose_core::TlsConfig>,
    #[cfg(feature = "tls")]
    reality: Option<rose_core::RealityConfig>,
    handshake_timeout: Option<Duration>,
    limiter: Option<Arc<Semaphore>>,
}

/// Pure-Rust V2Ray HTTP/2 (`h2` / `h2c`) and HTTP streaming transport server.
#[derive(Clone)]
pub struct H2TransportServer {
    state: Arc<ServerState>,
}

impl H2TransportServer {
    pub fn new(config: ServerConfig) -> Result<Self> {
        #[cfg(feature = "tls")]
        {
            if config.tls.is_some() && config.reality.is_some() {
                return Err(Error::InvalidConfig(
                    "tls and reality cannot both be enabled".into(),
                ));
            }
            if let Some(tls_cfg) = &config.tls {
                tls_cfg.validate()?;
            }
            if let Some(reality_cfg) = &config.reality {
                reality_cfg.validate()?;
            }
        }

        let path = {
            let p = config.path.split('?').next().unwrap_or(&config.path);
            if p.starts_with('/') {
                p.to_string()
            } else {
                format!("/{p}")
            }
        };

        let mut hosts = Vec::with_capacity(config.hosts.len());
        for h in &config.hosts {
            let norm = normalize_host(h)
                .ok_or_else(|| Error::InvalidConfig(format!("invalid host: {h}")))?;
            hosts.push(norm);
        }

        let mut headers = Vec::with_capacity(config.headers.len());
        for (k, v) in &config.headers {
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|_| Error::InvalidConfig(format!("invalid header name: {k}")))?;
            let val = HeaderValue::from_str(v)
                .map_err(|_| Error::InvalidConfig(format!("invalid header value for {k}")))?;
            headers.push((name, val));
        }

        #[cfg(feature = "tls")]
        let tls = config.tls.map(|mut t| {
            if t.alpn.is_empty() {
                t.alpn = vec!["h2".into(), "http/1.1".into()];
            }
            t
        });

        let limiter = config
            .max_connections
            .map(|limit| Arc::new(Semaphore::new(limit.max(1))));

        Ok(Self {
            state: Arc::new(ServerState {
                listen: config.listen,
                path,
                hosts,
                method: config.method,
                headers,
                #[cfg(feature = "tls")]
                tls,
                #[cfg(feature = "tls")]
                reality: config.reality,
                handshake_timeout: config.handshake_timeout,
                limiter,
            }),
        })
    }

    pub async fn run<F, Fut>(&self, handler: F) -> Result<()>
    where
        F: Fn(H2Stream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let listener =
            TcpListener::bind((self.state.listen.host.as_str(), self.state.listen.port)).await?;
        self.run_listener(listener, handler).await
    }

    pub async fn run_listener<F, Fut>(&self, listener: TcpListener, handler: F) -> Result<()>
    where
        F: Fn(H2Stream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let handler = Arc::new(handler);
        loop {
            let permit = match &self.state.limiter {
                Some(sem) => Some(
                    sem.clone()
                        .acquire_owned()
                        .await
                        .map_err(|_| io::Error::other("connection limiter closed"))?,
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
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let _permit = permit;
                let _ = server.serve_connection(stream, handler).await;
            });
        }
    }

    pub async fn serve_connection<F, Fut>(&self, client: TcpStream, handler: Arc<F>) -> Result<()>
    where
        F: Fn(H2Stream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let peer = client.peer_addr().ok();
        #[cfg(feature = "tls")]
        if let Some(reality_cfg) = &self.state.reality {
            match with_optional_timeout(self.state.handshake_timeout, async {
                rose_core::reality::server_handshake(client, reality_cfg)
                    .await
                    .map_err(Error::from)
            })
            .await?
            {
                rose_core::reality::HandshakeOutcome::Authenticated(tls_stream) => {
                    return self.serve_io(tls_stream, peer, handler).await;
                }
                rose_core::reality::HandshakeOutcome::FallbackHandled => return Ok(()),
            }
        }
        #[cfg(feature = "tls")]
        if let Some(tls_cfg) = &self.state.tls {
            let tls_stream = with_optional_timeout(self.state.handshake_timeout, async {
                rose_core::tls::server_handshake(client, tls_cfg)
                    .await
                    .map_err(Error::from)
            })
            .await?;
            return self.serve_io(tls_stream, peer, handler).await;
        }
        self.serve_io(client, peer, handler).await
    }

    pub async fn serve_io<IO, F, Fut>(
        &self,
        io: IO,
        peer: Option<SocketAddr>,
        handler: Arc<F>,
    ) -> Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: Fn(H2Stream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let state = Arc::clone(&self.state);
        let service = service_fn(move |req: Request<Incoming>| {
            let state = Arc::clone(&state);
            let handler = Arc::clone(&handler);
            async move {
                Ok::<Response<BoxBody<Bytes, Infallible>>, Infallible>(
                    handle_http_request(state, peer, req, handler).await,
                )
            }
        });

        let mut builder = auto::Builder::new(TokioExecutor::new());
        {
            let mut h1 = builder.http1();
            h1.timer(TokioTimer::new());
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

        builder
            .serve_connection(TokioIo::new(io), service)
            .await
            .map_err(|e| Error::Http(e.to_string()))
    }
}

async fn handle_http_request<F, Fut>(
    state: Arc<ServerState>,
    peer: Option<SocketAddr>,
    req: Request<Incoming>,
    handler: Arc<F>,
) -> Response<BoxBody<Bytes, Infallible>>
where
    F: Fn(H2Stream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let raw_host = req
        .uri()
        .authority()
        .map(|a| a.as_str())
        .or_else(|| req.headers().get(HOST).and_then(|v| v.to_str().ok()));
    let norm_host = raw_host.and_then(normalize_host);

    if !state.hosts.is_empty() {
        let valid = norm_host
            .as_deref()
            .is_some_and(|h| state.hosts.iter().any(|allowed| allowed == h));
        if !valid {
            return plain_response(StatusCode::BAD_REQUEST);
        }
    }

    let req_path = req.uri().path().to_string();
    if !req_path.starts_with(&state.path) {
        return plain_response(StatusCode::NOT_FOUND);
    }

    if let Some(expected_method) = &state.method {
        if !req.method().as_str().eq_ignore_ascii_case(expected_method) {
            return plain_response(StatusCode::NOT_FOUND);
        }
    }

    let (stream, body): (H2Stream, ChannelBody) =
        H2Stream::new(req.into_body(), peer, req_path, norm_host);

    tokio::spawn(async move {
        handler(stream).await;
    });

    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header(CACHE_CONTROL, "no-store");
    for (k, v) in &state.headers {
        resp = resp.header(k.clone(), v.clone());
    }
    resp.body(body.boxed())
        .unwrap_or_else(|_| plain_response(StatusCode::INTERNAL_SERVER_ERROR))
}

fn plain_response(status: StatusCode) -> Response<BoxBody<Bytes, Infallible>> {
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::new()).boxed())
        .unwrap()
}

fn normalize_host(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let close = rest.find(']')?;
        let ip_part = &rest[..close];
        let after = &rest[close + 1..];
        if !after.is_empty() {
            let port_str = after.strip_prefix(':')?;
            let port: u16 = port_str.parse().ok()?;
            if port == 0 {
                return None;
            }
        }
        return Some(format!("[{}]", ip_part.to_ascii_lowercase()));
    }
    if let Some((host, port_str)) = s.rsplit_once(':') {
        if host.contains(':') {
            return None;
        }
        let port: u16 = port_str.parse().ok()?;
        if port == 0 || host.is_empty() {
            return None;
        }
        return Some(host.to_ascii_lowercase());
    }
    Some(s.to_ascii_lowercase())
}
