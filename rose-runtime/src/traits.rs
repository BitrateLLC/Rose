use crate::{BoxedStream, Result, StreamMeta};
use rose_core::BoxFuture;
use std::sync::Arc;
use tokio::sync::watch;

/// Cooperative shutdown signal passed to running transports and inbounds.
#[derive(Clone, Debug)]
pub struct ShutdownSignal {
    rx: watch::Receiver<bool>,
}

impl ShutdownSignal {
    /// Creates a `(watch::Sender<bool>, ShutdownSignal)` pair.
    pub fn channel() -> (watch::Sender<bool>, Self) {
        let (tx, rx) = watch::channel(false);
        (tx, Self { rx })
    }

    /// Creates a `ShutdownSignal` from an existing `watch::Receiver<bool>`.
    pub fn from_receiver(rx: watch::Receiver<bool>) -> Self {
        Self { rx }
    }

    /// Returns `true` if shutdown has already been triggered or the sender was dropped.
    pub fn is_shutdown(&self) -> bool {
        *self.rx.borrow() || self.rx.has_changed().is_err()
    }

    /// Resolves once shutdown has been triggered (or when the signal sender is dropped).
    pub async fn cancelled(&mut self) {
        if *self.rx.borrow() {
            return;
        }
        while self.rx.changed().await.is_ok() {
            if *self.rx.borrow() {
                return;
            }
        }
    }
}

/// Pluggable proxy protocol that serves one accepted bidirectional byte stream.
///
/// Implement this trait to plug built-in `rose-*` protocol servers or custom
/// third-party protocols into any [`StreamTransport`], [`LayeredProtocol`],
/// or [`Registry`](crate::Registry).
pub trait StreamProtocol: Send + Sync + 'static {
    /// Stable protocol identifier (for example `"vless"`, `"snell"`, `"socks"`).
    fn protocol_name(&self) -> &'static str;

    /// Handles a single accepted stream until completion or error.
    fn serve_stream<'a>(
        &'a self,
        stream: BoxedStream,
        meta: StreamMeta,
    ) -> BoxFuture<'a, Result<()>>;
}

/// Outcome of a [`StreamUpgrade`] handshake step.
pub enum UpgradeOutcome {
    /// Handshake succeeded; pass the upgraded stream and updated metadata to the next stage.
    Stream(BoxedStream, StreamMeta),
    /// The upgrade handled the connection completely (for example an active-probe
    /// camouflage fallback in ShadowTLS or REALITY); do not invoke inner stages.
    Handled,
}

/// Stackable stream-level transport/obfuscation middleware.
///
/// Multiple [`StreamUpgrade`] layers can be chained in order ahead of any
/// [`StreamProtocol`] via [`LayeredProtocol`].
pub trait StreamUpgrade: Send + Sync + 'static {
    /// Stable upgrade layer name (for example `"ws"`, `"obfs"`, `"shadowtls"`).
    fn upgrade_name(&self) -> &'static str;

    /// Performs the server-side stream upgrade handshake.
    fn upgrade<'a>(
        &'a self,
        stream: BoxedStream,
        meta: StreamMeta,
    ) -> BoxFuture<'a, Result<UpgradeOutcome>>;
}

/// Composes zero or more [`StreamUpgrade`] middleware layers in front of a [`StreamProtocol`].
///
/// Because `LayeredProtocol` itself implements [`StreamProtocol`], upgraded pipelines
/// can be mounted on any [`StreamTransport`] (including plain TCP, TLS/REALITY,
/// mKCP, QUIC, H2, etc.).
#[derive(Clone)]
pub struct LayeredProtocol {
    upgrades: Vec<Arc<dyn StreamUpgrade>>,
    inner: Arc<dyn StreamProtocol>,
}

impl LayeredProtocol {
    pub fn new(inner: Arc<dyn StreamProtocol>) -> Self {
        Self {
            upgrades: Vec::new(),
            inner,
        }
    }

    pub fn with_upgrade(mut self, upgrade: Arc<dyn StreamUpgrade>) -> Self {
        self.upgrades.push(upgrade);
        self
    }

    pub fn with_upgrades(mut self, upgrades: Vec<Arc<dyn StreamUpgrade>>) -> Self {
        self.upgrades.extend(upgrades);
        self
    }

    pub fn upgrades(&self) -> &[Arc<dyn StreamUpgrade>] {
        &self.upgrades
    }

    pub fn inner(&self) -> &Arc<dyn StreamProtocol> {
        &self.inner
    }
}

impl StreamProtocol for LayeredProtocol {
    fn protocol_name(&self) -> &'static str {
        self.inner.protocol_name()
    }

    fn serve_stream<'a>(
        &'a self,
        mut stream: BoxedStream,
        mut meta: StreamMeta,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            for layer in &self.upgrades {
                match layer.upgrade(stream, meta).await? {
                    UpgradeOutcome::Stream(next_stream, next_meta) => {
                        stream = next_stream;
                        meta = next_meta;
                    }
                    UpgradeOutcome::Handled => return Ok(()),
                }
            }
            self.inner.serve_stream(stream, meta).await
        })
    }
}

/// Pluggable listener/endpoint transport that accepts connections and dispatches
/// each stream to any [`StreamProtocol`].
pub trait StreamTransport: Send + Sync + 'static {
    /// Stable transport identifier (for example `"tcp"`, `"ws"`, `"grpc"`, `"mkcp"`, `"quic"`).
    fn transport_name(&self) -> &'static str;

    /// Runs the transport accept loop until `shutdown` fires or a fatal listener error occurs.
    fn serve<'a>(
        &'a self,
        protocol: Arc<dyn StreamProtocol>,
        shutdown: ShutdownSignal,
    ) -> BoxFuture<'a, Result<()>>;
}

/// Top-level runnable inbound unit managed by [`Runtime`](crate::Runtime).
///
/// Implemented both by [`ComposedInbound`](crate::ComposedInbound) (pairing any
/// [`StreamTransport`] with any [`StreamProtocol`]) and by standalone/integrated
/// protocol inbounds (Hysteria, Hysteria2, TUIC, Bud, MASQUE, WireGuard, UDP servers,
/// or custom user inbounds).
pub trait Inbound: Send + Sync + 'static {
    /// Unique tag identifying this inbound inside a [`Runtime`](crate::Runtime).
    fn tag(&self) -> &str;

    /// Descriptive inbound kind (for example `"composed"`, `"hysteria2"`, `"wireguard"`).
    fn kind(&self) -> &'static str;

    /// Runs the inbound until `shutdown` triggers or a fatal error occurs.
    fn run<'a>(&'a self, shutdown: ShutdownSignal) -> BoxFuture<'a, Result<()>>;
}
