use crate::{Endpoint, Error, QuicStream, Result, TlsConfig};
use rose_core::quic::{self, quinn};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_KEEP_ALIVE: Duration = Duration::from_secs(10);
const DEFAULT_MAX_BIDI_STREAMS: u32 = 256;

/// Configuration for [`QuicTransportServer`].
#[derive(Clone)]
pub struct ServerConfig {
    pub listen: Endpoint,
    pub tls: TlsConfig,
    /// ALPN protocols advertised on QUIC TLS handshake (default: `["h3"]` if `tls.alpn` is empty).
    pub alpn: Vec<String>,
    pub max_idle_timeout: Duration,
    pub keep_alive_interval: Option<Duration>,
    pub max_concurrent_bidi_streams: u32,
    pub max_connections: Option<usize>,
}

impl ServerConfig {
    pub fn new(listen: Endpoint, tls: TlsConfig) -> Self {
        Self {
            listen,
            tls,
            alpn: Vec::new(),
            max_idle_timeout: DEFAULT_IDLE_TIMEOUT,
            keep_alive_interval: Some(DEFAULT_KEEP_ALIVE),
            max_concurrent_bidi_streams: DEFAULT_MAX_BIDI_STREAMS,
            max_connections: None,
        }
    }
}

struct ServerState {
    listen: Endpoint,
    server_config: quinn::ServerConfig,
    limiter: Option<Arc<Semaphore>>,
}

/// Pure-Rust V2Ray QUIC stream transport server.
#[derive(Clone)]
pub struct QuicTransportServer {
    state: Arc<ServerState>,
}

impl QuicTransportServer {
    pub fn new(config: ServerConfig) -> Result<Self> {
        config.tls.validate()?;

        let mut transport = quinn::TransportConfig::default();
        if let Ok(idle) = quinn::IdleTimeout::try_from(config.max_idle_timeout) {
            transport.max_idle_timeout(Some(idle));
        }
        transport.keep_alive_interval(config.keep_alive_interval);
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(
            config.max_concurrent_bidi_streams.max(1),
        ));
        transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(0));

        let alpn_list: Vec<String> = if !config.alpn.is_empty() {
            config.alpn.clone()
        } else if !config.tls.alpn.is_empty() {
            config.tls.alpn.clone()
        } else {
            vec!["h3".to_string()]
        };
        let alpn_refs: Vec<&str> = alpn_list.iter().map(String::as_str).collect();
        let server_config = quic::build_server_config(&config.tls, Some(&alpn_refs), transport)?;

        let limiter = config
            .max_connections
            .map(|limit| Arc::new(Semaphore::new(limit.max(1))));

        Ok(Self {
            state: Arc::new(ServerState {
                listen: config.listen,
                server_config,
                limiter,
            }),
        })
    }

    /// Binds a pure-Rust [`quinn::Endpoint`] on the configured listen address.
    pub fn bind_endpoint(&self) -> Result<(quinn::Endpoint, SocketAddr)> {
        let addr: SocketAddr = format!("{}:{}", self.state.listen.host, self.state.listen.port)
            .parse()
            .map_err(|_| Error::InvalidConfig(format!("invalid listen address: {}", self.state.listen)))?;
        let std_sock = std::net::UdpSocket::bind(addr)?;
        std_sock.set_nonblocking(true)?;
        let local = std_sock.local_addr()?;
        let runtime = quinn::default_runtime()
            .ok_or_else(|| Error::InvalidConfig("no async runtime available".into()))?;
        let endpoint = quinn::Endpoint::new(
            quic::build_endpoint_config(),
            Some(self.state.server_config.clone()),
            std_sock,
            runtime,
        )?;
        Ok((endpoint, local))
    }

    /// Runs the QUIC transport server and invokes `handler` for every accepted bidirectional stream.
    pub async fn run<F, Fut>(&self, handler: F) -> Result<()>
    where
        F: Fn(QuicStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let (endpoint, _) = self.bind_endpoint()?;
        self.run_endpoint(endpoint, handler).await
    }

    /// Serves an already-bound [`quinn::Endpoint`], invoking `handler` per accepted bidirectional stream.
    pub async fn run_endpoint<F, Fut>(&self, endpoint: quinn::Endpoint, handler: F) -> Result<()>
    where
        F: Fn(QuicStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let handler = Arc::new(handler);
        while let Some(incoming) = endpoint.accept().await {
            let permit = match &self.state.limiter {
                Some(sem) => match sem.clone().try_acquire_owned() {
                    Ok(p) => Some(p),
                    Err(_) => {
                        incoming.refuse();
                        continue;
                    }
                },
                None => None,
            };
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let _permit = permit;
                let Ok(conn) = incoming.await else {
                    return;
                };
                let peer = conn.remote_address();
                while let Ok((send, recv)) = conn.accept_bi().await {
                    let stream = QuicStream::new(send, recv, peer);
                    let h = Arc::clone(&handler);
                    tokio::spawn(async move {
                        h(stream).await;
                    });
                }
            });
        }
        Ok(())
    }
}
