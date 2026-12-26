//! Feature-gated [`StreamProtocol`] adapters for all Rose stream proxy protocol crates.

#[cfg(any(
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "shadowsocks",
    feature = "snell",
    feature = "socks",
    feature = "http",
    feature = "mixed",
    feature = "dokodemo",
    feature = "anytls",
    feature = "naive",
))]
use crate::{BoxedStream, Error, Result, StreamMeta, StreamProtocol};
#[cfg(any(
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "shadowsocks",
    feature = "snell",
    feature = "socks",
    feature = "http",
    feature = "mixed",
    feature = "dokodemo",
    feature = "anytls",
    feature = "naive",
))]
use rose_core::BoxFuture;

#[cfg(any(feature = "anytls", feature = "naive"))]
fn unspecified_peer() -> std::net::SocketAddr {
    std::net::SocketAddr::from(([0, 0, 0, 0], 0))
}

#[cfg(feature = "vless")]
#[derive(Clone)]
pub struct VlessProtocol {
    server: rose_vless::VlessServer,
}

#[cfg(feature = "vless")]
impl VlessProtocol {
    pub fn new(server: rose_vless::VlessServer) -> Self {
        Self { server }
    }

    pub fn server(&self) -> &rose_vless::VlessServer {
        &self.server
    }
}

#[cfg(feature = "vless")]
impl From<rose_vless::VlessServer> for VlessProtocol {
    fn from(server: rose_vless::VlessServer) -> Self {
        Self::new(server)
    }
}

#[cfg(feature = "vless")]
impl StreamProtocol for VlessProtocol {
    fn protocol_name(&self) -> &'static str {
        "vless"
    }

    fn serve_stream<'a>(
        &'a self,
        stream: BoxedStream,
        meta: StreamMeta,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let (reader, writer) = stream.into_split();
            self.server
                .serve_stream(meta.peer_addr, reader, writer)
                .await
                .map_err(|err| Error::protocol("vless", err))
        })
    }
}

#[cfg(feature = "vmess")]
#[derive(Clone)]
pub struct VmessProtocol {
    server: rose_vmess::VmessServer,
}

#[cfg(feature = "vmess")]
impl VmessProtocol {
    pub fn new(server: rose_vmess::VmessServer) -> Self {
        Self { server }
    }

    pub fn server(&self) -> &rose_vmess::VmessServer {
        &self.server
    }
}

#[cfg(feature = "vmess")]
impl From<rose_vmess::VmessServer> for VmessProtocol {
    fn from(server: rose_vmess::VmessServer) -> Self {
        Self::new(server)
    }
}

#[cfg(feature = "vmess")]
impl StreamProtocol for VmessProtocol {
    fn protocol_name(&self) -> &'static str {
        "vmess"
    }

    fn serve_stream<'a>(
        &'a self,
        stream: BoxedStream,
        meta: StreamMeta,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let (reader, writer) = stream.into_split();
            self.server
                .serve_stream(meta.peer_addr, reader, writer)
                .await
                .map_err(|err| Error::protocol("vmess", err))
        })
    }
}

#[cfg(feature = "trojan")]
#[derive(Clone)]
pub struct TrojanProtocol {
    server: rose_trojan::TrojanServer,
}

#[cfg(feature = "trojan")]
impl TrojanProtocol {
    pub fn new(server: rose_trojan::TrojanServer) -> Self {
        Self { server }
    }

    pub fn server(&self) -> &rose_trojan::TrojanServer {
        &self.server
    }
}

#[cfg(feature = "trojan")]
impl From<rose_trojan::TrojanServer> for TrojanProtocol {
    fn from(server: rose_trojan::TrojanServer) -> Self {
        Self::new(server)
    }
}

#[cfg(feature = "trojan")]
impl StreamProtocol for TrojanProtocol {
    fn protocol_name(&self) -> &'static str {
        "trojan"
    }

    fn serve_stream<'a>(
        &'a self,
        stream: BoxedStream,
        meta: StreamMeta,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let (reader, writer) = stream.into_split();
            let fallback_meta = rose_trojan::FallbackMetadata {
                peer: meta.peer_addr,
                local: meta.local_addr,
                server_name: meta.server_name,
                alpn: meta.alpn,
            };
            self.server
                .serve_stream(fallback_meta, reader, writer)
                .await
                .map_err(|err| Error::protocol("trojan", err))
        })
    }
}

#[cfg(feature = "shadowsocks")]
#[derive(Clone)]
pub struct ShadowsocksProtocol {
    server: rose_shadowsocks::ShadowsocksServer,
}

#[cfg(feature = "shadowsocks")]
impl ShadowsocksProtocol {
    pub fn new(server: rose_shadowsocks::ShadowsocksServer) -> Self {
        Self { server }
    }

    pub fn server(&self) -> &rose_shadowsocks::ShadowsocksServer {
        &self.server
    }
}

#[cfg(feature = "shadowsocks")]
impl From<rose_shadowsocks::ShadowsocksServer> for ShadowsocksProtocol {
    fn from(server: rose_shadowsocks::ShadowsocksServer) -> Self {
        Self::new(server)
    }
}

#[cfg(feature = "shadowsocks")]
impl StreamProtocol for ShadowsocksProtocol {
    fn protocol_name(&self) -> &'static str {
        "shadowsocks"
    }

    fn serve_stream<'a>(
        &'a self,
        stream: BoxedStream,
        meta: StreamMeta,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let (reader, writer) = stream.into_split();
            self.server
                .serve_tcp_stream(meta.peer_addr, reader, writer)
                .await
                .map_err(|err| Error::protocol("shadowsocks", err))
        })
    }
}

#[cfg(feature = "snell")]
#[derive(Clone)]
pub struct SnellProtocol {
    server: rose_snell::SnellServer,
}

#[cfg(feature = "snell")]
impl SnellProtocol {
    pub fn new(server: rose_snell::SnellServer) -> Self {
        Self { server }
    }

    pub fn server(&self) -> &rose_snell::SnellServer {
        &self.server
    }
}

#[cfg(feature = "snell")]
impl From<rose_snell::SnellServer> for SnellProtocol {
    fn from(server: rose_snell::SnellServer) -> Self {
        Self::new(server)
    }
}

#[cfg(feature = "snell")]
impl StreamProtocol for SnellProtocol {
    fn protocol_name(&self) -> &'static str {
        "snell"
    }

    fn serve_stream<'a>(
        &'a self,
        stream: BoxedStream,
        meta: StreamMeta,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let (reader, writer) = stream.into_split();
            self.server
                .serve_stream(meta.peer_addr, reader, writer)
                .await
                .map_err(|err| Error::protocol("snell", err))
        })
    }
}

#[cfg(feature = "snell")]
#[derive(Clone)]
pub struct SnellV6Protocol {
    server: rose_snell::SnellV6Server,
}

#[cfg(feature = "snell")]
impl SnellV6Protocol {
    pub fn new(server: rose_snell::SnellV6Server) -> Self {
        Self { server }
    }

    pub fn server(&self) -> &rose_snell::SnellV6Server {
        &self.server
    }
}

#[cfg(feature = "snell")]
impl From<rose_snell::SnellV6Server> for SnellV6Protocol {
    fn from(server: rose_snell::SnellV6Server) -> Self {
        Self::new(server)
    }
}

#[cfg(feature = "snell")]
impl StreamProtocol for SnellV6Protocol {
    fn protocol_name(&self) -> &'static str {
        "snell-v6"
    }

    fn serve_stream<'a>(
        &'a self,
        stream: BoxedStream,
        meta: StreamMeta,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let (reader, writer) = stream.into_split();
            self.server
                .serve_stream(meta.peer_addr, reader, writer)
                .await
                .map_err(|err| Error::protocol("snell-v6", err))
        })
    }
}

#[cfg(feature = "socks")]
#[derive(Clone)]
pub struct SocksProtocol {
    server: rose_socks::SocksServer,
}

#[cfg(feature = "socks")]
impl SocksProtocol {
    pub fn new(server: rose_socks::SocksServer) -> Self {
        Self { server }
    }

    pub fn server(&self) -> &rose_socks::SocksServer {
        &self.server
    }
}

#[cfg(feature = "socks")]
impl From<rose_socks::SocksServer> for SocksProtocol {
    fn from(server: rose_socks::SocksServer) -> Self {
        Self::new(server)
    }
}

#[cfg(feature = "socks")]
impl StreamProtocol for SocksProtocol {
    fn protocol_name(&self) -> &'static str {
        "socks"
    }

    fn serve_stream<'a>(
        &'a self,
        stream: BoxedStream,
        meta: StreamMeta,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            match stream.into_tcp() {
                Ok(tcp) => self.server.serve_tcp(tcp, meta.peer_addr, meta.local_addr).await,
                Err(stream) => {
                    let (reader, writer) = stream.into_split();
                    self.server
                        .serve_stream(meta.peer_addr, meta.local_addr, reader, writer)
                        .await
                }
            }
            .map_err(|err| Error::protocol("socks", err))
        })
    }
}

#[cfg(feature = "http")]
#[derive(Clone)]
pub struct HttpProtocol {
    server: rose_http::HttpProxyServer,
}

#[cfg(feature = "http")]
impl HttpProtocol {
    pub fn new(server: rose_http::HttpProxyServer) -> Self {
        Self { server }
    }

    pub fn server(&self) -> &rose_http::HttpProxyServer {
        &self.server
    }
}

#[cfg(feature = "http")]
impl From<rose_http::HttpProxyServer> for HttpProtocol {
    fn from(server: rose_http::HttpProxyServer) -> Self {
        Self::new(server)
    }
}

#[cfg(feature = "http")]
impl StreamProtocol for HttpProtocol {
    fn protocol_name(&self) -> &'static str {
        "http"
    }

    fn serve_stream<'a>(
        &'a self,
        stream: BoxedStream,
        meta: StreamMeta,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            match stream.into_tcp() {
                Ok(tcp) => self.server.serve_io(tcp, meta.peer_addr).await,
                Err(stream) => self.server.serve_io(stream, meta.peer_addr).await,
            }
            .map_err(|err| Error::protocol("http", err))
        })
    }
}

#[cfg(feature = "mixed")]
#[derive(Clone)]
pub struct MixedProtocol {
    server: rose_mixed::MixedServer,
}

#[cfg(feature = "mixed")]
impl MixedProtocol {
    pub fn new(server: rose_mixed::MixedServer) -> Self {
        Self { server }
    }

    pub fn server(&self) -> &rose_mixed::MixedServer {
        &self.server
    }
}

#[cfg(feature = "mixed")]
impl From<rose_mixed::MixedServer> for MixedProtocol {
    fn from(server: rose_mixed::MixedServer) -> Self {
        Self::new(server)
    }
}

#[cfg(feature = "mixed")]
impl StreamProtocol for MixedProtocol {
    fn protocol_name(&self) -> &'static str {
        "mixed"
    }

    fn serve_stream<'a>(
        &'a self,
        stream: BoxedStream,
        meta: StreamMeta,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            match stream.into_tcp() {
                Ok(tcp) => self.server.serve_tcp(tcp, meta.peer_addr, meta.local_addr).await,
                Err(stream) => {
                    self.server.serve_io(stream, meta.peer_addr, meta.local_addr).await
                }
            }
            .map_err(|err| Error::protocol("mixed", err))
        })
    }
}

#[cfg(feature = "dokodemo")]
#[derive(Clone)]
pub struct DokodemoProtocol {
    server: rose_dokodemo::DokodemoServer,
}

#[cfg(feature = "dokodemo")]
impl DokodemoProtocol {
    pub fn new(server: rose_dokodemo::DokodemoServer) -> Self {
        Self { server }
    }

    pub fn server(&self) -> &rose_dokodemo::DokodemoServer {
        &self.server
    }
}

#[cfg(feature = "dokodemo")]
impl From<rose_dokodemo::DokodemoServer> for DokodemoProtocol {
    fn from(server: rose_dokodemo::DokodemoServer) -> Self {
        Self::new(server)
    }
}

#[cfg(feature = "dokodemo")]
impl StreamProtocol for DokodemoProtocol {
    fn protocol_name(&self) -> &'static str {
        "dokodemo"
    }

    fn serve_stream<'a>(
        &'a self,
        stream: BoxedStream,
        meta: StreamMeta,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            match stream.into_tcp() {
                Ok(tcp) => self.server.serve_tcp(tcp, meta.peer_addr, meta.local_addr).await,
                Err(stream) => {
                    let (reader, writer) = stream.into_split();
                    self.server
                        .serve_stream(meta.peer_addr, meta.local_addr, reader, writer)
                        .await
                }
            }
            .map_err(|err| Error::protocol("dokodemo", err))
        })
    }
}

#[cfg(feature = "anytls")]
pub struct AnyTlsProtocol<D: rose_core::Dialer + 'static = rose_core::DefaultDialer> {
    server: rose_anytls::AnyTlsServer<D>,
}

#[cfg(feature = "anytls")]
impl<D: rose_core::Dialer + 'static> Clone for AnyTlsProtocol<D> {
    fn clone(&self) -> Self {
        Self {
            server: self.server.clone(),
        }
    }
}

#[cfg(feature = "anytls")]
impl<D: rose_core::Dialer + 'static> AnyTlsProtocol<D> {
    pub fn new(server: rose_anytls::AnyTlsServer<D>) -> Self {
        Self { server }
    }

    pub fn server(&self) -> &rose_anytls::AnyTlsServer<D> {
        &self.server
    }
}

#[cfg(feature = "anytls")]
impl<D: rose_core::Dialer + 'static> From<rose_anytls::AnyTlsServer<D>> for AnyTlsProtocol<D> {
    fn from(server: rose_anytls::AnyTlsServer<D>) -> Self {
        Self::new(server)
    }
}

#[cfg(feature = "anytls")]
impl<D: rose_core::Dialer + 'static> StreamProtocol for AnyTlsProtocol<D> {
    fn protocol_name(&self) -> &'static str {
        "anytls"
    }

    fn serve_stream<'a>(
        &'a self,
        stream: BoxedStream,
        meta: StreamMeta,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let peer = meta.peer_addr.unwrap_or_else(unspecified_peer);
            let (reader, writer) = stream.into_split();
            self.server
                .serve_stream(peer, reader, writer)
                .await
                .map_err(|err| Error::protocol("anytls", err))
        })
    }
}

#[cfg(feature = "naive")]
pub struct NaiveProtocol<D: rose_core::Dialer + 'static = rose_core::DefaultDialer> {
    server: rose_naive::NaiveServer<D>,
}

#[cfg(feature = "naive")]
impl<D: rose_core::Dialer + 'static> Clone for NaiveProtocol<D> {
    fn clone(&self) -> Self {
        Self {
            server: self.server.clone(),
        }
    }
}

#[cfg(feature = "naive")]
impl<D: rose_core::Dialer + 'static> NaiveProtocol<D> {
    pub fn new(server: rose_naive::NaiveServer<D>) -> Self {
        Self { server }
    }

    pub fn server(&self) -> &rose_naive::NaiveServer<D> {
        &self.server
    }
}

#[cfg(feature = "naive")]
impl<D: rose_core::Dialer + 'static> From<rose_naive::NaiveServer<D>> for NaiveProtocol<D> {
    fn from(server: rose_naive::NaiveServer<D>) -> Self {
        Self::new(server)
    }
}

#[cfg(feature = "naive")]
impl<D: rose_core::Dialer + 'static> StreamProtocol for NaiveProtocol<D> {
    fn protocol_name(&self) -> &'static str {
        "naive"
    }

    fn serve_stream<'a>(
        &'a self,
        stream: BoxedStream,
        meta: StreamMeta,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let peer = meta.peer_addr.unwrap_or_else(unspecified_peer);
            self.server
                .serve_io(peer, stream)
                .await
                .map_err(|err| Error::protocol("naive", err))
        })
    }
}
