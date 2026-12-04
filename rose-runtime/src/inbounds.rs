//! Feature-gated standalone [`Inbound`] adapters for integrated QUIC/L3 and UDP protocol crates.

#[cfg(any(
    feature = "bud",
    feature = "hysteria",
    feature = "hysteria2",
    feature = "tuic",
    feature = "masque",
    feature = "wireguard",
    feature = "shadowsocks",
    feature = "dokodemo",
))]
use crate::{Error, Inbound, Result, ShutdownSignal};
#[cfg(any(
    feature = "bud",
    feature = "hysteria",
    feature = "hysteria2",
    feature = "tuic",
    feature = "masque",
    feature = "wireguard",
    feature = "shadowsocks",
    feature = "dokodemo",
))]
use rose_core::BoxFuture;

#[cfg(any(
    feature = "hysteria",
    feature = "hysteria2",
    feature = "tuic",
    feature = "masque",
    feature = "wireguard",
    feature = "shadowsocks",
    feature = "dokodemo",
))]
async fn run_until_shutdown<F, E>(
    mut shutdown: ShutdownSignal,
    fut: F,
    tag: &str,
) -> Result<()>
where
    F: std::future::Future<Output = std::result::Result<(), E>>,
    E: std::error::Error + Send + Sync + 'static,
{
    tokio::select! {
        biased;
        _ = shutdown.cancelled() => Ok(()),
        res = fut => res.map_err(|err| Error::inbound(tag, err)),
    }
}

#[cfg(any(feature = "wireguard", feature = "dokodemo"))]
enum SharedUdpMode {
    Bind,
    Prebound(std::sync::Mutex<Option<std::sync::Arc<tokio::net::UdpSocket>>>),
}

#[cfg(any(feature = "wireguard", feature = "dokodemo"))]
impl SharedUdpMode {
    fn take_prebound(&self) -> Result<Option<std::sync::Arc<tokio::net::UdpSocket>>> {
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

#[cfg(feature = "shadowsocks")]
enum OwnedUdpMode {
    Bind,
    Prebound(std::sync::Mutex<Option<tokio::net::UdpSocket>>),
}

#[cfg(feature = "shadowsocks")]
impl OwnedUdpMode {
    fn take_prebound(&self) -> Result<Option<tokio::net::UdpSocket>> {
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

#[cfg(feature = "hysteria")]
pub struct HysteriaInbound {
    tag: String,
    server: rose_hysteria::HysteriaServer,
}

#[cfg(feature = "hysteria")]
impl HysteriaInbound {
    pub fn new(tag: impl Into<String>, server: rose_hysteria::HysteriaServer) -> Self {
        Self {
            tag: tag.into(),
            server,
        }
    }

    pub fn server(&self) -> &rose_hysteria::HysteriaServer {
        &self.server
    }
}

#[cfg(feature = "hysteria")]
impl Inbound for HysteriaInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "hysteria"
    }

    fn run<'a>(&'a self, shutdown: ShutdownSignal) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { run_until_shutdown(shutdown, self.server.run(), &self.tag).await })
    }
}

#[cfg(feature = "hysteria2")]
pub struct Hysteria2Inbound<D: rose_core::Dialer + 'static = rose_core::DefaultDialer> {
    tag: String,
    server: rose_hysteria2::Hysteria2Server<D>,
}

#[cfg(feature = "hysteria2")]
impl<D: rose_core::Dialer + 'static> Hysteria2Inbound<D> {
    pub fn new(tag: impl Into<String>, server: rose_hysteria2::Hysteria2Server<D>) -> Self {
        Self {
            tag: tag.into(),
            server,
        }
    }

    pub fn server(&self) -> &rose_hysteria2::Hysteria2Server<D> {
        &self.server
    }
}

#[cfg(feature = "hysteria2")]
impl<D: rose_core::Dialer + 'static> Inbound for Hysteria2Inbound<D> {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "hysteria2"
    }

    fn run<'a>(&'a self, shutdown: ShutdownSignal) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { run_until_shutdown(shutdown, self.server.serve(), &self.tag).await })
    }
}

#[cfg(feature = "bud")]
pub struct BudInbound<D: rose_core::Dialer + 'static = rose_core::DefaultDialer> {
    tag: String,
    server: rose_bud::BudServer<D>,
}

#[cfg(feature = "bud")]
impl<D: rose_core::Dialer + 'static> BudInbound<D> {
    pub fn new(tag: impl Into<String>, server: rose_bud::BudServer<D>) -> Self {
        Self {
            tag: tag.into(),
            server,
        }
    }

    pub fn server(&self) -> &rose_bud::BudServer<D> {
        &self.server
    }
}

#[cfg(feature = "bud")]
impl<D: rose_core::Dialer + 'static> Inbound for BudInbound<D> {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "bud"
    }

    /// Unlike the other QUIC adapters, shutdown goes through the server so that clients
    /// are told at once: Bud has no stateless reset, and a client whose server vanished
    /// would otherwise only notice through its idle timeout.
    fn run<'a>(&'a self, mut shutdown: ShutdownSignal) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.server
                .run_until(async move { shutdown.cancelled().await })
                .await
                .map_err(|err| Error::inbound(&self.tag, err))
        })
    }
}

#[cfg(feature = "tuic")]
pub struct TuicInbound<D: rose_core::Dialer + 'static = rose_core::DefaultDialer> {
    tag: String,
    server: rose_tuic::TuicServer<D>,
}

#[cfg(feature = "tuic")]
impl<D: rose_core::Dialer + 'static> TuicInbound<D> {
    pub fn new(tag: impl Into<String>, server: rose_tuic::TuicServer<D>) -> Self {
        Self {
            tag: tag.into(),
            server,
        }
    }

    pub fn server(&self) -> &rose_tuic::TuicServer<D> {
        &self.server
    }
}

#[cfg(feature = "tuic")]
impl<D: rose_core::Dialer + 'static> Inbound for TuicInbound<D> {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "tuic"
    }

    fn run<'a>(&'a self, shutdown: ShutdownSignal) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { run_until_shutdown(shutdown, self.server.serve(), &self.tag).await })
    }
}

#[cfg(feature = "masque")]
pub struct MasqueInbound {
    tag: String,
    server: rose_masque::MasqueServer,
}

#[cfg(feature = "masque")]
impl MasqueInbound {
    pub fn new(tag: impl Into<String>, server: rose_masque::MasqueServer) -> Self {
        Self {
            tag: tag.into(),
            server,
        }
    }

    pub fn server(&self) -> &rose_masque::MasqueServer {
        &self.server
    }
}

#[cfg(feature = "masque")]
impl Inbound for MasqueInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "masque"
    }

    fn run<'a>(&'a self, shutdown: ShutdownSignal) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { run_until_shutdown(shutdown, self.server.run(), &self.tag).await })
    }
}

#[cfg(feature = "wireguard")]
pub type WireGuardPacketHandler = std::sync::Arc<
    dyn Fn(
            rose_wireguard::WireGuardHandle,
            rose_wireguard::PeerInfo,
            Vec<u8>,
        ) -> BoxFuture<'static, ()>
        + Send
        + Sync,
>;

#[cfg(feature = "wireguard")]
pub struct WireGuardInbound {
    tag: String,
    server: rose_wireguard::WireGuardServer,
    on_packet: WireGuardPacketHandler,
    mode: SharedUdpMode,
}

#[cfg(feature = "wireguard")]
impl WireGuardInbound {
    pub fn new<F, Fut>(
        tag: impl Into<String>,
        server: rose_wireguard::WireGuardServer,
        on_packet: F,
    ) -> Self
    where
        F: Fn(rose_wireguard::WireGuardHandle, rose_wireguard::PeerInfo, Vec<u8>) -> Fut
            + Send
            + Sync
            + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        Self {
            tag: tag.into(),
            server,
            on_packet: std::sync::Arc::new(move |h, info, pkt| Box::pin(on_packet(h, info, pkt))),
            mode: SharedUdpMode::Bind,
        }
    }

    pub fn with_socket(mut self, socket: std::sync::Arc<tokio::net::UdpSocket>) -> Self {
        self.mode = SharedUdpMode::Prebound(std::sync::Mutex::new(Some(socket)));
        self
    }
}

#[cfg(feature = "wireguard")]
impl Inbound for WireGuardInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "wireguard"
    }

    fn run<'a>(&'a self, shutdown: ShutdownSignal) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let prebound = self.mode.take_prebound()?;
            let cb = std::sync::Arc::clone(&self.on_packet);
            let handler = move |h, info, pkt| {
                let cb = std::sync::Arc::clone(&cb);
                async move { cb(h, info, pkt).await }
            };
            match prebound {
                Some(socket) => {
                    run_until_shutdown(
                        shutdown,
                        self.server.serve_socket(socket, handler),
                        &self.tag,
                    )
                    .await
                }
                None => {
                    run_until_shutdown(shutdown, self.server.run(handler), &self.tag).await
                }
            }
        })
    }
}

#[cfg(feature = "shadowsocks")]
pub struct ShadowsocksUdpInbound {
    tag: String,
    server: rose_shadowsocks::ShadowsocksServer,
    mode: OwnedUdpMode,
}

#[cfg(feature = "shadowsocks")]
impl ShadowsocksUdpInbound {
    pub fn new(tag: impl Into<String>, server: rose_shadowsocks::ShadowsocksServer) -> Self {
        Self {
            tag: tag.into(),
            server,
            mode: OwnedUdpMode::Bind,
        }
    }

    pub fn from_socket(
        tag: impl Into<String>,
        server: rose_shadowsocks::ShadowsocksServer,
        socket: tokio::net::UdpSocket,
    ) -> Self {
        Self {
            tag: tag.into(),
            server,
            mode: OwnedUdpMode::Prebound(std::sync::Mutex::new(Some(socket))),
        }
    }
}

#[cfg(feature = "shadowsocks")]
impl Inbound for ShadowsocksUdpInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "shadowsocks-udp"
    }

    fn run<'a>(&'a self, shutdown: ShutdownSignal) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let prebound = self.mode.take_prebound()?;
            match prebound {
                Some(socket) => {
                    run_until_shutdown(shutdown, self.server.serve_udp_socket(socket), &self.tag)
                        .await
                }
                None => run_until_shutdown(shutdown, self.server.run_udp(), &self.tag).await,
            }
        })
    }
}

#[cfg(feature = "dokodemo")]
pub struct DokodemoUdpInbound {
    tag: String,
    server: rose_dokodemo::DokodemoServer,
    mode: SharedUdpMode,
}

#[cfg(feature = "dokodemo")]
impl DokodemoUdpInbound {
    pub fn new(tag: impl Into<String>, server: rose_dokodemo::DokodemoServer) -> Self {
        Self {
            tag: tag.into(),
            server,
            mode: SharedUdpMode::Bind,
        }
    }

    pub fn from_socket(
        tag: impl Into<String>,
        server: rose_dokodemo::DokodemoServer,
        socket: std::sync::Arc<tokio::net::UdpSocket>,
    ) -> Self {
        Self {
            tag: tag.into(),
            server,
            mode: SharedUdpMode::Prebound(std::sync::Mutex::new(Some(socket))),
        }
    }
}

#[cfg(feature = "dokodemo")]
impl Inbound for DokodemoUdpInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "dokodemo-udp"
    }

    fn run<'a>(&'a self, shutdown: ShutdownSignal) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let prebound = self.mode.take_prebound()?;
            match prebound {
                Some(socket) => {
                    run_until_shutdown(shutdown, self.server.serve_udp_socket(socket), &self.tag)
                        .await
                }
                None => run_until_shutdown(shutdown, self.server.run_udp(), &self.tag).await,
            }
        })
    }
}
