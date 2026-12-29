//! Built-in [`TcpTransport`] and feature-gated [`StreamTransport`] / [`StreamUpgrade`]
//! adapters for all Rose transport and obfuscation crates.

use crate::{BoxedStream, Error, Result, ShutdownSignal, StreamMeta, StreamProtocol, StreamTransport};
#[cfg(any(feature = "ws", feature = "httpupgrade", feature = "obfs", feature = "shadowtls"))]
use crate::{StreamUpgrade, UpgradeOutcome};
use rose_core::{
    configure_tcp_stream, is_trusted_proxy_ip, proxy_header_prefix, read_proxy_protocol,
    with_optional_timeout, BoxFuture, Endpoint, TrustedProxyNet,
};
#[cfg(feature = "tls")]
use rose_core::{RealityConfig, TlsConfig};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

const DEFAULT_MAX_CONNECTIONS: usize = 4096;
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

#[cfg(any(
    feature = "ws",
    feature = "grpc",
    feature = "xhttp",
    feature = "httpupgrade",
    feature = "h2",
    feature = "quic",
    feature = "mkcp",
    feature = "obfs",
))]
async fn run_until_shutdown<F, E>(
    mut shutdown: ShutdownSignal,
    fut: F,
    map_err: impl FnOnce(E) -> Error,
) -> Result<()>
where
    F: std::future::Future<Output = std::result::Result<(), E>>,
{
    tokio::select! {
        biased;
        _ = shutdown.cancelled() => Ok(()),
        res = fut => res.map_err(map_err),
    }
}

enum TcpSource {
    Bind(Endpoint),
    Prebound(Mutex<Option<TcpListener>>),
}

impl TcpSource {
    async fn take_or_bind(&self) -> Result<TcpListener> {
        match self {
            Self::Bind(ep) => Ok(rose_core::bind_tcp_listener((ep.host.as_str(), ep.port)).await?),
            Self::Prebound(slot) => slot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .ok_or(Error::ListenerConsumed),
        }
    }
}

#[cfg(any(
    feature = "ws",
    feature = "grpc",
    feature = "xhttp",
    feature = "httpupgrade",
    feature = "h2",
    feature = "obfs",
))]
enum ListenerMode {
    Bind,
    Prebound(Mutex<Option<TcpListener>>),
}

#[cfg(any(
    feature = "ws",
    feature = "grpc",
    feature = "xhttp",
    feature = "httpupgrade",
    feature = "h2",
    feature = "obfs",
))]
impl ListenerMode {
    fn take_prebound(&self) -> Result<Option<TcpListener>> {
        match self {
            Self::Bind => Ok(None),
            Self::Prebound(slot) => slot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .map(Some)
                .ok_or(Error::ListenerConsumed),
        }
    }
}

#[cfg(feature = "mkcp")]
enum UdpSocketMode {
    Bind,
    Prebound(Mutex<Option<Arc<tokio::net::UdpSocket>>>),
}

#[cfg(feature = "mkcp")]
impl UdpSocketMode {
    fn take_prebound(&self) -> Result<Option<Arc<tokio::net::UdpSocket>>> {
        match self {
            Self::Bind => Ok(None),
            Self::Prebound(slot) => slot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .map(Some)
                .ok_or(Error::ListenerConsumed),
        }
    }
}

#[cfg(feature = "tls")]
#[derive(Clone)]
enum TcpSecurity {
    Plain,
    Tls(Arc<TlsConfig>),
    Reality(Arc<RealityConfig>),
}

/// Peeks (without consuming) until the connection either starts with a PROXY
/// protocol v1/v2 preamble or cannot. Real clients differ within the first bytes;
/// only a peer that trickles a preamble prefix keeps this polling, bounded by the
/// handshake timeout.
async fn peek_proxy_header(stream: &tokio::net::TcpStream) -> io::Result<bool> {
    let mut buf = [0u8; 12];
    loop {
        let n = stream.peek(&mut buf).await?;
        if n == 0 {
            return Ok(false);
        }
        if let Some(found) = proxy_header_prefix(&buf[..n]) {
            return Ok(found);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Built-in TCP listener transport with optional PROXY protocol v1/v2 parsing,
/// pure-Rust TLS 1.3 or REALITY termination, handshake timeout protection,
/// transient accept error backoff, and connection limiting.
pub struct TcpTransport {
    source: TcpSource,
    max_connections: Option<usize>,
    accept_proxy_protocol: bool,
    detect_proxy_protocol: bool,
    trusted_proxies: Vec<TrustedProxyNet>,
    handshake_timeout: Option<Duration>,
    #[cfg(feature = "tls")]
    security: TcpSecurity,
}

impl TcpTransport {
    pub fn bind(listen: Endpoint) -> Self {
        Self {
            source: TcpSource::Bind(listen),
            max_connections: Some(DEFAULT_MAX_CONNECTIONS),
            accept_proxy_protocol: false,
            detect_proxy_protocol: false,
            trusted_proxies: Vec::new(),
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            #[cfg(feature = "tls")]
            security: TcpSecurity::Plain,
        }
    }

    pub fn from_listener(listener: TcpListener) -> Self {
        Self {
            source: TcpSource::Prebound(Mutex::new(Some(listener))),
            max_connections: Some(DEFAULT_MAX_CONNECTIONS),
            accept_proxy_protocol: false,
            detect_proxy_protocol: false,
            trusted_proxies: Vec::new(),
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            #[cfg(feature = "tls")]
            security: TcpSecurity::Plain,
        }
    }

    /// Enables inbound HAProxy PROXY protocol v1/v2 parsing before TLS/protocol handshakes.
    pub fn with_accept_proxy_protocol(mut self, enabled: bool) -> Self {
        self.accept_proxy_protocol = enabled;
        self
    }

    /// Accepts a PROXY protocol v1/v2 header when the connection starts with one and
    /// serves the connection as-is otherwise, so one listener can take both direct
    /// clients and a forwarding relay (for example Rose's dokodemo with
    /// `send_proxy_protocol`). The header is detected by peeking, never consumed
    /// from a direct client. A header from a peer outside `trusted_proxies` is
    /// stripped without changing the client address.
    pub fn with_detect_proxy_protocol(mut self, enabled: bool) -> Self {
        self.detect_proxy_protocol = enabled;
        self
    }

    /// Restricts inbound PROXY protocol acceptance to peers matching `trusted_proxies`.
    pub fn with_trusted_proxies(mut self, proxies: Vec<TrustedProxyNet>) -> Self {
        self.trusted_proxies = proxies;
        self
    }

    /// Sets the maximum number of concurrent connections (`None` disables the limit).
    ///
    /// Returns an error if `Some(0)` is passed.
    pub fn with_max_connections(mut self, max_connections: Option<usize>) -> Result<Self> {
        if max_connections == Some(0) {
            return Err(Error::InvalidConfig(
                "max_connections must be at least 1".into(),
            ));
        }
        self.max_connections = max_connections;
        Ok(self)
    }

    /// Sets the timeout applied to PROXY protocol & outer TLS / REALITY handshakes (default: 15s).
    pub fn with_handshake_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    #[cfg(feature = "tls")]
    pub fn with_tls(mut self, tls: TlsConfig) -> Result<Self> {
        tls.validate()?;
        self.security = TcpSecurity::Tls(Arc::new(tls));
        Ok(self)
    }

    #[cfg(feature = "tls")]
    pub fn with_reality(mut self, reality: RealityConfig) -> Result<Self> {
        reality.validate()?;
        self.security = TcpSecurity::Reality(Arc::new(reality));
        Ok(self)
    }
}

impl StreamTransport for TcpTransport {
    fn transport_name(&self) -> &'static str {
        #[cfg(feature = "tls")]
        match self.security {
            TcpSecurity::Plain => "tcp",
            TcpSecurity::Tls(_) => "tcp+tls",
            TcpSecurity::Reality(_) => "tcp+reality",
        }
        #[cfg(not(feature = "tls"))]
        {
            "tcp"
        }
    }

    fn serve<'a>(
        &'a self,
        protocol: Arc<dyn StreamProtocol>,
        mut shutdown: ShutdownSignal,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let listener = self.source.take_or_bind().await?;
            let limiter = self.max_connections.map(|n| Arc::new(Semaphore::new(n)));
            let transport_name = self.transport_name();
            let accept_proxy_protocol = self.accept_proxy_protocol;
            let detect_proxy_protocol = self.detect_proxy_protocol;
            let trusted_proxies = Arc::new(self.trusted_proxies.clone());
            let handshake_timeout = self.handshake_timeout;
            #[cfg(feature = "tls")]
            let security = self.security.clone();

            loop {
                let permit = match &limiter {
                    Some(sem) => {
                        let acq = sem.clone().acquire_owned();
                        tokio::select! {
                            biased;
                            _ = shutdown.cancelled() => return Ok(()),
                            res = acq => Some(res.map_err(|_| io::Error::other("connection limiter closed"))?),
                        }
                    }
                    None => None,
                };

                let accepted = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return Ok(()),
                    res = listener.accept() => res,
                };
                let (mut stream, mut peer) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => {
                        drop(permit);
                        tokio::select! {
                            biased;
                            _ = shutdown.cancelled() => return Ok(()),
                            _ = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => continue,
                        }
                    }
                };
                configure_tcp_stream(&stream);
                let local = stream.local_addr().ok();
                let protocol = Arc::clone(&protocol);
                let trusted_proxies = Arc::clone(&trusted_proxies);
                #[cfg(feature = "tls")]
                let security = security.clone();

                tokio::spawn(async move {
                    let _permit = permit;
                    if accept_proxy_protocol {
                        if !is_trusted_proxy_ip(&trusted_proxies, peer.ip()) {
                            return;
                        }
                        let read_res = match handshake_timeout {
                            Some(t) => {
                                match tokio::time::timeout(t, read_proxy_protocol(&mut stream)).await
                                {
                                    Ok(res) => res,
                                    Err(_) => return,
                                }
                            }
                            None => read_proxy_protocol(&mut stream).await,
                        };
                        let Ok((hdr, _leftover)) = read_res else {
                            return;
                        };
                        if let Some(real_src) = hdr.source {
                            peer = real_src;
                        }
                    } else if detect_proxy_protocol {
                        match with_optional_timeout(handshake_timeout, peek_proxy_header(&stream)).await {
                            Ok(true) => {
                                let read_res = with_optional_timeout(
                                    handshake_timeout,
                                    read_proxy_protocol(&mut stream),
                                )
                                .await;
                                let Ok((hdr, _)) = read_res else {
                                    return;
                                };
                                if let Some(real_src) = hdr.source
                                    && is_trusted_proxy_ip(&trusted_proxies, peer.ip())
                                {
                                    peer = SocketAddr::new(real_src.ip().to_canonical(), real_src.port());
                                }
                            }
                            Ok(false) => {}
                            Err(_) => return,
                        }
                    }

                    let base_meta = StreamMeta::new()
                        .with_peer(Some(peer))
                        .with_local(local)
                        .with_transport(transport_name);

                    #[cfg(feature = "tls")]
                    let (boxed, meta) = match security {
                        TcpSecurity::Plain => (BoxedStream::from_tcp(stream), base_meta),
                        TcpSecurity::Tls(cfg) => {
                            let Ok(tls_stream) = with_optional_timeout(
                                handshake_timeout,
                                rose_core::tls::server_handshake(stream, &cfg),
                            )
                            .await
                            else {
                                return;
                            };
                            let meta = base_meta
                                .with_server_name(tls_stream.server_name().map(str::to_owned))
                                .with_alpn(tls_stream.negotiated_alpn().map(str::to_owned));
                            (BoxedStream::new(tls_stream), meta)
                        }
                        TcpSecurity::Reality(cfg) => {
                            match rose_core::reality::server_handshake_with_timeout(
                                stream,
                                &cfg,
                                handshake_timeout,
                            )
                            .await
                            {
                                Ok(rose_core::reality::HandshakeOutcome::Authenticated(
                                    tls_stream,
                                )) => {
                                    let meta = base_meta
                                        .with_server_name(
                                            tls_stream.server_name().map(str::to_owned),
                                        )
                                        .with_alpn(
                                            tls_stream.negotiated_alpn().map(str::to_owned),
                                        );
                                    (BoxedStream::new(tls_stream), meta)
                                }
                                Ok(rose_core::reality::HandshakeOutcome::FallbackHandled)
                                | Err(_) => return,
                            }
                        }
                    };

                    #[cfg(not(feature = "tls"))]
                    let (boxed, meta) = (BoxedStream::from_tcp(stream), base_meta);

                    let _ = protocol.serve_stream(boxed, meta).await;
                });
            }
        })
    }
}

// ---------------------------------------------------------------------------
// rose-ws
// ---------------------------------------------------------------------------

#[cfg(feature = "ws")]
pub struct WsTransport {
    server: rose_ws::WsServer,
    mode: ListenerMode,
}

#[cfg(feature = "ws")]
impl WsTransport {
    pub fn new(server: rose_ws::WsServer) -> Self {
        Self {
            server,
            mode: ListenerMode::Bind,
        }
    }

    pub fn from_listener(server: rose_ws::WsServer, listener: TcpListener) -> Self {
        Self {
            server,
            mode: ListenerMode::Prebound(Mutex::new(Some(listener))),
        }
    }
}

#[cfg(feature = "ws")]
impl StreamTransport for WsTransport {
    fn transport_name(&self) -> &'static str {
        "ws"
    }

    fn serve<'a>(
        &'a self,
        protocol: Arc<dyn StreamProtocol>,
        shutdown: ShutdownSignal,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let prebound = self.mode.take_prebound()?;
            let local_addr = prebound.as_ref().and_then(|l| l.local_addr().ok());
            let handler = move |peer, ws_stream| {
                let protocol = Arc::clone(&protocol);
                async move {
                    let meta = StreamMeta::new()
                        .with_peer(Some(peer))
                        .with_local(local_addr)
                        .with_transport("ws");
                    let _ = protocol.serve_stream(BoxedStream::new(ws_stream), meta).await;
                }
            };
            match prebound {
                Some(listener) => {
                    run_until_shutdown(
                        shutdown,
                        self.server.serve_listener_with(listener, handler),
                        |err| Error::transport("ws", err),
                    )
                    .await
                }
                None => {
                    run_until_shutdown(shutdown, self.server.serve_with(handler), |err| {
                        Error::transport("ws", err)
                    })
                    .await
                }
            }
        })
    }
}

/// Stackable WebSocket [`StreamUpgrade`] middleware backed by `rose-ws`.
#[cfg(feature = "ws")]
#[derive(Clone)]
pub struct WsUpgrade {
    server: rose_ws::WsServer,
}

#[cfg(feature = "ws")]
impl WsUpgrade {
    pub fn new(server: rose_ws::WsServer) -> Self {
        Self { server }
    }
}

#[cfg(feature = "ws")]
impl StreamUpgrade for WsUpgrade {
    fn upgrade_name(&self) -> &'static str {
        "ws"
    }

    fn upgrade<'a>(
        &'a self,
        stream: BoxedStream,
        meta: StreamMeta,
    ) -> BoxFuture<'a, Result<UpgradeOutcome>> {
        Box::pin(async move {
            let fallback_peer =
                meta.peer_addr.unwrap_or_else(|| std::net::SocketAddr::from(([0, 0, 0, 0], 0)));
            let (upgraded, effective_peer) = self
                .server
                .accept_io_with_peer(stream, fallback_peer)
                .await
                .map_err(|err| Error::upgrade("ws", err))?;
            let next_meta = if meta.peer_addr.is_some() || effective_peer != fallback_peer {
                meta.with_peer(Some(effective_peer)).with_transport("ws")
            } else {
                meta.with_transport("ws")
            };
            Ok(UpgradeOutcome::Stream(BoxedStream::new(upgraded), next_meta))
        })
    }
}

// ---------------------------------------------------------------------------
// rose-grpc
// ---------------------------------------------------------------------------

#[cfg(feature = "grpc")]
pub struct GrpcTransport {
    server: rose_grpc::GrpcServer,
    mode: ListenerMode,
}

#[cfg(feature = "grpc")]
impl GrpcTransport {
    pub fn new(server: rose_grpc::GrpcServer) -> Self {
        Self {
            server,
            mode: ListenerMode::Bind,
        }
    }

    pub fn from_listener(server: rose_grpc::GrpcServer, listener: TcpListener) -> Self {
        Self {
            server,
            mode: ListenerMode::Prebound(Mutex::new(Some(listener))),
        }
    }
}

#[cfg(feature = "grpc")]
impl StreamTransport for GrpcTransport {
    fn transport_name(&self) -> &'static str {
        "grpc"
    }

    fn serve<'a>(
        &'a self,
        protocol: Arc<dyn StreamProtocol>,
        shutdown: ShutdownSignal,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let prebound = self.mode.take_prebound()?;
            let local_addr = prebound.as_ref().and_then(|l| l.local_addr().ok());
            let handler = move |peer, grpc_stream| {
                let protocol = Arc::clone(&protocol);
                async move {
                    let meta = StreamMeta::new()
                        .with_peer(Some(peer))
                        .with_local(local_addr)
                        .with_transport("grpc");
                    let _ = protocol
                        .serve_stream(BoxedStream::new(grpc_stream), meta)
                        .await;
                }
            };
            match prebound {
                Some(listener) => {
                    run_until_shutdown(
                        shutdown,
                        self.server.serve_listener_with(listener, handler),
                        |err| Error::transport("grpc", err),
                    )
                    .await
                }
                None => {
                    run_until_shutdown(shutdown, self.server.serve_with(handler), |err| {
                        Error::transport("grpc", err)
                    })
                    .await
                }
            }
        })
    }
}

// ---------------------------------------------------------------------------
// rose-xhttp
// ---------------------------------------------------------------------------

#[cfg(feature = "xhttp")]
pub struct XhttpTransport {
    server: rose_xhttp::XhttpServer,
    mode: ListenerMode,
}

#[cfg(feature = "xhttp")]
impl XhttpTransport {
    pub fn new(server: rose_xhttp::XhttpServer) -> Self {
        Self {
            server,
            mode: ListenerMode::Bind,
        }
    }

    pub fn from_listener(server: rose_xhttp::XhttpServer, listener: TcpListener) -> Self {
        Self {
            server,
            mode: ListenerMode::Prebound(Mutex::new(Some(listener))),
        }
    }
}

#[cfg(feature = "xhttp")]
impl StreamTransport for XhttpTransport {
    fn transport_name(&self) -> &'static str {
        "xhttp"
    }

    fn serve<'a>(
        &'a self,
        protocol: Arc<dyn StreamProtocol>,
        shutdown: ShutdownSignal,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let prebound = self.mode.take_prebound()?;
            let handler = move |xhttp_stream: rose_xhttp::XhttpStream| {
                let protocol = Arc::clone(&protocol);
                async move {
                    let meta = StreamMeta::new()
                        .with_peer(Some(xhttp_stream.remote_addr()))
                        .with_local(Some(xhttp_stream.local_addr()))
                        .with_transport("xhttp");
                    let _ = protocol
                        .serve_stream(BoxedStream::new(xhttp_stream), meta)
                        .await;
                }
            };
            match prebound {
                Some(listener) => {
                    run_until_shutdown(
                        shutdown,
                        self.server.run_listener(listener, handler),
                        |err| Error::transport("xhttp", err),
                    )
                    .await
                }
                None => {
                    run_until_shutdown(shutdown, self.server.run(handler), |err| {
                        Error::transport("xhttp", err)
                    })
                    .await
                }
            }
        })
    }
}

// ---------------------------------------------------------------------------
// rose-httpupgrade
// ---------------------------------------------------------------------------

#[cfg(feature = "httpupgrade")]
pub struct HttpUpgradeTransport {
    server: rose_httpupgrade::HttpUpgradeServer,
    mode: ListenerMode,
}

#[cfg(feature = "httpupgrade")]
impl HttpUpgradeTransport {
    pub fn new(server: rose_httpupgrade::HttpUpgradeServer) -> Self {
        Self {
            server,
            mode: ListenerMode::Bind,
        }
    }

    pub fn from_listener(
        server: rose_httpupgrade::HttpUpgradeServer,
        listener: TcpListener,
    ) -> Self {
        Self {
            server,
            mode: ListenerMode::Prebound(Mutex::new(Some(listener))),
        }
    }
}

#[cfg(feature = "httpupgrade")]
impl StreamTransport for HttpUpgradeTransport {
    fn transport_name(&self) -> &'static str {
        "httpupgrade"
    }

    fn serve<'a>(
        &'a self,
        protocol: Arc<dyn StreamProtocol>,
        shutdown: ShutdownSignal,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let prebound = self.mode.take_prebound()?;
            let local_addr = prebound.as_ref().and_then(|l| l.local_addr().ok());
            let handler = move |peer, stream| {
                let protocol = Arc::clone(&protocol);
                async move {
                    let meta = StreamMeta::new()
                        .with_peer(Some(peer))
                        .with_local(local_addr)
                        .with_transport("httpupgrade");
                    let _ = protocol.serve_stream(BoxedStream::new(stream), meta).await;
                }
            };
            match prebound {
                Some(listener) => {
                    run_until_shutdown(
                        shutdown,
                        self.server.serve_listener_with(listener, handler),
                        |err| Error::transport("httpupgrade", err),
                    )
                    .await
                }
                None => {
                    run_until_shutdown(shutdown, self.server.serve_with(handler), |err| {
                        Error::transport("httpupgrade", err)
                    })
                    .await
                }
            }
        })
    }
}

/// Stackable HTTPUpgrade [`StreamUpgrade`] middleware backed by `rose-httpupgrade`.
#[cfg(feature = "httpupgrade")]
#[derive(Clone)]
pub struct HttpUpgrade {
    server: rose_httpupgrade::HttpUpgradeServer,
}

#[cfg(feature = "httpupgrade")]
impl HttpUpgrade {
    pub fn new(server: rose_httpupgrade::HttpUpgradeServer) -> Self {
        Self { server }
    }
}

#[cfg(feature = "httpupgrade")]
impl StreamUpgrade for HttpUpgrade {
    fn upgrade_name(&self) -> &'static str {
        "httpupgrade"
    }

    fn upgrade<'a>(
        &'a self,
        stream: BoxedStream,
        meta: StreamMeta,
    ) -> BoxFuture<'a, Result<UpgradeOutcome>> {
        Box::pin(async move {
            let fallback_peer =
                meta.peer_addr.unwrap_or_else(|| std::net::SocketAddr::from(([0, 0, 0, 0], 0)));
            let (upgraded, effective_peer) = self
                .server
                .accept_io_with_peer(stream, fallback_peer)
                .await
                .map_err(|err| Error::upgrade("httpupgrade", err))?;
            let next_meta = if meta.peer_addr.is_some() || effective_peer != fallback_peer {
                meta.with_peer(Some(effective_peer))
                    .with_transport("httpupgrade")
            } else {
                meta.with_transport("httpupgrade")
            };
            Ok(UpgradeOutcome::Stream(BoxedStream::new(upgraded), next_meta))
        })
    }
}

// ---------------------------------------------------------------------------
// rose-h2
// ---------------------------------------------------------------------------

#[cfg(feature = "h2")]
pub struct H2Transport {
    server: rose_h2::H2TransportServer,
    mode: ListenerMode,
}

#[cfg(feature = "h2")]
impl H2Transport {
    pub fn new(server: rose_h2::H2TransportServer) -> Self {
        Self {
            server,
            mode: ListenerMode::Bind,
        }
    }

    pub fn from_listener(server: rose_h2::H2TransportServer, listener: TcpListener) -> Self {
        Self {
            server,
            mode: ListenerMode::Prebound(Mutex::new(Some(listener))),
        }
    }
}

#[cfg(feature = "h2")]
impl StreamTransport for H2Transport {
    fn transport_name(&self) -> &'static str {
        "h2"
    }

    fn serve<'a>(
        &'a self,
        protocol: Arc<dyn StreamProtocol>,
        shutdown: ShutdownSignal,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let prebound = self.mode.take_prebound()?;
            let local_addr = prebound.as_ref().and_then(|l| l.local_addr().ok());
            let handler = move |h2_stream: rose_h2::H2Stream| {
                let protocol = Arc::clone(&protocol);
                async move {
                    let meta = StreamMeta::new()
                        .with_peer(h2_stream.peer_addr())
                        .with_local(local_addr)
                        .with_transport("h2");
                    let _ = protocol
                        .serve_stream(BoxedStream::new(h2_stream), meta)
                        .await;
                }
            };
            match prebound {
                Some(listener) => {
                    run_until_shutdown(
                        shutdown,
                        self.server.run_listener(listener, handler),
                        |err| Error::transport("h2", err),
                    )
                    .await
                }
                None => {
                    run_until_shutdown(shutdown, self.server.run(handler), |err| {
                        Error::transport("h2", err)
                    })
                    .await
                }
            }
        })
    }
}

// ---------------------------------------------------------------------------
// rose-quic
// ---------------------------------------------------------------------------

#[cfg(feature = "quic")]
#[derive(Clone)]
pub struct QuicTransport {
    server: rose_quic::QuicTransportServer,
}

#[cfg(feature = "quic")]
impl QuicTransport {
    pub fn new(server: rose_quic::QuicTransportServer) -> Self {
        Self { server }
    }
}

#[cfg(feature = "quic")]
impl StreamTransport for QuicTransport {
    fn transport_name(&self) -> &'static str {
        "quic"
    }

    fn serve<'a>(
        &'a self,
        protocol: Arc<dyn StreamProtocol>,
        shutdown: ShutdownSignal,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let (endpoint, local_addr) = self
                .server
                .bind_endpoint()
                .map_err(|err| Error::transport("quic", err))?;
            let handler = move |quic_stream: rose_quic::QuicStream| {
                let protocol = Arc::clone(&protocol);
                async move {
                    let meta = StreamMeta::new()
                        .with_peer(Some(quic_stream.peer_addr()))
                        .with_local(Some(local_addr))
                        .with_transport("quic");
                    let _ = protocol
                        .serve_stream(BoxedStream::new(quic_stream), meta)
                        .await;
                }
            };
            run_until_shutdown(
                shutdown,
                self.server.run_endpoint(endpoint, handler),
                |err| Error::transport("quic", err),
            )
            .await
        })
    }
}

// ---------------------------------------------------------------------------
// rose-mkcp
// ---------------------------------------------------------------------------

#[cfg(feature = "mkcp")]
pub struct MkcpTransport {
    server: rose_mkcp::MkcpServer,
    mode: UdpSocketMode,
}

#[cfg(feature = "mkcp")]
impl MkcpTransport {
    pub fn new(server: rose_mkcp::MkcpServer) -> Self {
        Self {
            server,
            mode: UdpSocketMode::Bind,
        }
    }

    pub fn from_socket(server: rose_mkcp::MkcpServer, socket: Arc<tokio::net::UdpSocket>) -> Self {
        Self {
            server,
            mode: UdpSocketMode::Prebound(Mutex::new(Some(socket))),
        }
    }
}

#[cfg(feature = "mkcp")]
impl StreamTransport for MkcpTransport {
    fn transport_name(&self) -> &'static str {
        "mkcp"
    }

    fn serve<'a>(
        &'a self,
        protocol: Arc<dyn StreamProtocol>,
        shutdown: ShutdownSignal,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let prebound = self.mode.take_prebound()?;
            let local_addr = prebound.as_ref().and_then(|s| s.local_addr().ok());
            let handler = move |mkcp_stream: rose_mkcp::MkcpStream| {
                let protocol = Arc::clone(&protocol);
                async move {
                    let meta = StreamMeta::new()
                        .with_peer(Some(mkcp_stream.peer_addr()))
                        .with_local(local_addr)
                        .with_transport("mkcp");
                    let _ = protocol
                        .serve_stream(BoxedStream::new(mkcp_stream), meta)
                        .await;
                }
            };
            match prebound {
                Some(socket) => {
                    run_until_shutdown(
                        shutdown,
                        self.server.serve_socket(socket, handler),
                        |err| Error::transport("mkcp", err),
                    )
                    .await
                }
                None => {
                    run_until_shutdown(shutdown, self.server.run(handler), |err| {
                        Error::transport("mkcp", err)
                    })
                    .await
                }
            }
        })
    }
}

// ---------------------------------------------------------------------------
// rose-obfs
// ---------------------------------------------------------------------------

#[cfg(feature = "obfs")]
pub struct ObfsTransport {
    server: rose_obfs::ObfsServer,
    mode: ListenerMode,
}

#[cfg(feature = "obfs")]
impl ObfsTransport {
    pub fn new(server: rose_obfs::ObfsServer) -> Self {
        Self {
            server,
            mode: ListenerMode::Bind,
        }
    }

    pub fn from_listener(server: rose_obfs::ObfsServer, listener: TcpListener) -> Self {
        Self {
            server,
            mode: ListenerMode::Prebound(Mutex::new(Some(listener))),
        }
    }
}

#[cfg(feature = "obfs")]
impl StreamTransport for ObfsTransport {
    fn transport_name(&self) -> &'static str {
        "obfs"
    }

    fn serve<'a>(
        &'a self,
        protocol: Arc<dyn StreamProtocol>,
        shutdown: ShutdownSignal,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let prebound = self.mode.take_prebound()?;
            let local_addr = prebound.as_ref().and_then(|l| l.local_addr().ok());
            let handler = move |obfs_stream: rose_obfs::ObfsStream<tokio::net::TcpStream>| {
                let protocol = Arc::clone(&protocol);
                async move {
                    let meta = StreamMeta::new()
                        .with_peer(obfs_stream.peer_addr())
                        .with_local(local_addr)
                        .with_transport("obfs");
                    let _ = protocol
                        .serve_stream(BoxedStream::new(obfs_stream), meta)
                        .await;
                }
            };
            match prebound {
                Some(listener) => {
                    run_until_shutdown(
                        shutdown,
                        self.server.run_listener(listener, handler),
                        |err| Error::transport("obfs", err),
                    )
                    .await
                }
                None => {
                    run_until_shutdown(shutdown, self.server.run(handler), |err| {
                        Error::transport("obfs", err)
                    })
                    .await
                }
            }
        })
    }
}

/// Stackable Simple-Obfs [`StreamUpgrade`] middleware backed by `rose-obfs`.
#[cfg(feature = "obfs")]
#[derive(Clone)]
pub struct ObfsUpgrade {
    server: rose_obfs::ObfsServer,
}

#[cfg(feature = "obfs")]
impl ObfsUpgrade {
    pub fn new(server: rose_obfs::ObfsServer) -> Self {
        Self { server }
    }
}

#[cfg(feature = "obfs")]
impl StreamUpgrade for ObfsUpgrade {
    fn upgrade_name(&self) -> &'static str {
        "obfs"
    }

    fn upgrade<'a>(
        &'a self,
        stream: BoxedStream,
        meta: StreamMeta,
    ) -> BoxFuture<'a, Result<UpgradeOutcome>> {
        Box::pin(async move {
            let upgraded = self
                .server
                .accept_stream(stream, meta.peer_addr)
                .await
                .map_err(|err| Error::upgrade("obfs", err))?;
            Ok(UpgradeOutcome::Stream(
                BoxedStream::new(upgraded),
                meta.with_transport("obfs"),
            ))
        })
    }
}

// ---------------------------------------------------------------------------
// rose-shadowtls
// ---------------------------------------------------------------------------

#[cfg(feature = "shadowtls")]
pub struct ShadowTlsTransport {
    server: rose_shadowtls::ShadowTlsServer,
    source: TcpSource,
    max_connections: Option<usize>,
}

#[cfg(feature = "shadowtls")]
impl ShadowTlsTransport {
    pub fn bind(listen: Endpoint, server: rose_shadowtls::ShadowTlsServer) -> Self {
        Self {
            server,
            source: TcpSource::Bind(listen),
            max_connections: Some(DEFAULT_MAX_CONNECTIONS),
        }
    }

    pub fn from_listener(
        listener: TcpListener,
        server: rose_shadowtls::ShadowTlsServer,
    ) -> Self {
        Self {
            server,
            source: TcpSource::Prebound(Mutex::new(Some(listener))),
            max_connections: Some(DEFAULT_MAX_CONNECTIONS),
        }
    }

    pub fn with_max_connections(mut self, max_connections: Option<usize>) -> Result<Self> {
        if max_connections == Some(0) {
            return Err(Error::InvalidConfig(
                "max_connections must be at least 1".into(),
            ));
        }
        self.max_connections = max_connections;
        Ok(self)
    }
}

#[cfg(feature = "shadowtls")]
impl StreamTransport for ShadowTlsTransport {
    fn transport_name(&self) -> &'static str {
        "shadowtls"
    }

    fn serve<'a>(
        &'a self,
        protocol: Arc<dyn StreamProtocol>,
        mut shutdown: ShutdownSignal,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let listener = self.source.take_or_bind().await?;
            let limiter = self.max_connections.map(|n| Arc::new(Semaphore::new(n)));

            loop {
                let permit = match &limiter {
                    Some(sem) => {
                        let acq = sem.clone().acquire_owned();
                        tokio::select! {
                            biased;
                            _ = shutdown.cancelled() => return Ok(()),
                            res = acq => Some(res.map_err(|_| io::Error::other("connection limiter closed"))?),
                        }
                    }
                    None => None,
                };

                let accepted = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return Ok(()),
                    res = listener.accept() => res,
                };
                let (stream, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => {
                        drop(permit);
                        tokio::select! {
                            biased;
                            _ = shutdown.cancelled() => return Ok(()),
                            _ = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => continue,
                        }
                    }
                };
                let _ = stream.set_nodelay(true);
                let local = stream.local_addr().ok();
                let server = self.server.clone();
                let protocol = Arc::clone(&protocol);

                tokio::spawn(async move {
                    let _permit = permit;
                    match server.accept_connection(stream).await {
                        Ok(rose_shadowtls::AcceptOutcome::Authenticated(st_stream)) => {
                            let user = st_stream.user().map(str::to_owned);
                            let sni = st_stream.server_name().map(str::to_owned);
                            let meta = StreamMeta::new()
                                .with_peer(Some(peer))
                                .with_local(local)
                                .with_transport("shadowtls")
                                .with_server_name(sni)
                                .with_user(user);
                            let _ = protocol
                                .serve_stream(BoxedStream::new(st_stream), meta)
                                .await;
                        }
                        Ok(rose_shadowtls::AcceptOutcome::FallbackHandled) | Err(_) => {}
                    }
                });
            }
        })
    }
}

/// Stackable ShadowTLS [`StreamUpgrade`] middleware backed by `rose-shadowtls`.
#[cfg(feature = "shadowtls")]
#[derive(Clone)]
pub struct ShadowTlsUpgrade {
    server: rose_shadowtls::ShadowTlsServer,
}

#[cfg(feature = "shadowtls")]
impl ShadowTlsUpgrade {
    pub fn new(server: rose_shadowtls::ShadowTlsServer) -> Self {
        Self { server }
    }
}

#[cfg(feature = "shadowtls")]
impl StreamUpgrade for ShadowTlsUpgrade {
    fn upgrade_name(&self) -> &'static str {
        "shadowtls"
    }

    fn upgrade<'a>(
        &'a self,
        stream: BoxedStream,
        meta: StreamMeta,
    ) -> BoxFuture<'a, Result<UpgradeOutcome>> {
        Box::pin(async move {
            match self
                .server
                .accept_stream(stream, meta.peer_addr)
                .await
                .map_err(|err| Error::upgrade("shadowtls", err))?
            {
                rose_shadowtls::AcceptOutcome::Authenticated(st_stream) => {
                    let user = st_stream.user().map(str::to_owned).or(meta.user.clone());
                    let sni = st_stream
                        .server_name()
                        .map(str::to_owned)
                        .or(meta.server_name.clone());
                    let next_meta = meta
                        .with_transport("shadowtls")
                        .with_server_name(sni)
                        .with_user(user);
                    Ok(UpgradeOutcome::Stream(BoxedStream::new(st_stream), next_meta))
                }
                rose_shadowtls::AcceptOutcome::FallbackHandled => Ok(UpgradeOutcome::Handled),
            }
        })
    }
}
