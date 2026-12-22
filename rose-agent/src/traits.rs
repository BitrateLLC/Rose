//! Pluggable control-plane trait and hot-reloadable [`DynamicRouterDialer`].

use crate::json::JsonValue;
use crate::protocol::{AgentMessage, DesiredState};
use crate::Result;
use rose_core::{BoxFuture, DefaultDialer, Dialer, Endpoint, MeteredTcpStream, SessionContext, TrafficHook};
use rose_runtime::{RouterDialer, ShutdownSignal};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

/// Events delivered from any [`ControlPlane`] provider to the local [`AgentRunner`](crate::AgentRunner).
#[derive(Clone, Debug)]
pub enum ControlEvent {
    /// Connected / reconnected to the control plane (triggers an immediate status/hello sync).
    Connected,
    /// Full desired state snapshot pushed or polled from the control plane.
    SyncDesiredState(DesiredState),
    /// High-frequency, zero-downtime user list update for a single node.
    UpdateNodeUsers {
        node_id: u64,
        users: Vec<JsonValue>,
    },
    /// Zero-downtime update of global routing / ACL rules.
    UpdateRouting { routing: JsonValue },
    /// Acknowledgement that metrics batch `batch_id` was persisted by the panel.
    Ack { batch_id: u64 },
    /// Control plane requests an immediate metrics + status report.
    ForceReport,
    /// Control plane asks this host to upgrade to release `version`; `id` names the request.
    Upgrade { id: String, version: String },
}

/// Pluggable control-plane provider (for example WSS push, HTTP polling / Xboard, or local file).
///
/// Providers are responsible for maintaining connectivity (including reconnect backoff),
/// translating wire messages into [`ControlEvent`]s, and forwarding outbound [`AgentMessage`]s.
pub trait ControlPlane: Send + Sync + 'static {
    /// Stable provider name (for example `"ws-panel"`, `"xboard-http"`, `"local-file"`).
    fn name(&self) -> &'static str;

    /// Runs the provider loop until `shutdown` triggers or a fatal error occurs.
    fn run<'a>(
        &'a self,
        events_tx: mpsc::Sender<ControlEvent>,
        outbound_rx: mpsc::Receiver<AgentMessage>,
        shutdown: ShutdownSignal,
    ) -> BoxFuture<'a, Result<()>>;
}

/// Hot-reloadable wrapper around [`RouterDialer`] shared by all dynamically managed nodes.
///
/// Replacing the active router atomically updates ACL/routing rules for every new
/// connection across all running nodes without restarting any listener.
#[derive(Clone)]
pub struct DynamicRouterDialer {
    inner: Arc<RwLock<Arc<RouterDialer>>>,
}

impl Default for DynamicRouterDialer {
    fn default() -> Self {
        Self::new(RouterDialer::new(Arc::new(DefaultDialer::new(Some(
            std::time::Duration::from_secs(15),
        )))))
    }
}

impl DynamicRouterDialer {
    pub fn new(router: RouterDialer) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(router))),
        }
    }

    pub fn replace(&self, router: RouterDialer) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        *guard = Arc::new(router);
    }

    fn current(&self) -> Arc<RouterDialer> {
        Arc::clone(&self.inner.read().unwrap_or_else(|e| e.into_inner()))
    }
}

impl Dialer for DynamicRouterDialer {
    fn connect_tcp<'a>(
        &'a self,
        context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, rose_core::Result<TcpStream>> {
        let router = self.current();
        Box::pin(async move { router.connect_tcp(context, destination).await })
    }

    fn open_session(
        &self,
        context: &SessionContext,
    ) -> rose_core::Result<Option<Arc<dyn TrafficHook>>> {
        self.current().open_session(context)
    }

    fn connect_tcp_metered<'a>(
        &'a self,
        context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, rose_core::Result<MeteredTcpStream>> {
        let router = self.current();
        Box::pin(async move { router.connect_tcp_metered(context, destination).await })
    }

    fn record_udp(
        &self,
        context: &SessionContext,
        up_bytes: u64,
        down_bytes: u64,
    ) -> std::time::Duration {
        self.current().record_udp(context, up_bytes, down_bytes)
    }

    fn resolve_udp<'a>(
        &'a self,
        context: &'a SessionContext,
        destination: &'a Endpoint,
    ) -> BoxFuture<'a, rose_core::Result<Vec<SocketAddr>>> {
        let router = self.current();
        Box::pin(async move { router.resolve_udp(context, destination).await })
    }
}
