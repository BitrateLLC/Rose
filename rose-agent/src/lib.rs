//! Pluggable control-plane agent for the Rose proxy ecosystem.
//!
//! Keeps all business/control-plane concerns (panel connection, dynamic node reconciliation,
//! per-node/per-user traffic accounting, online IP tracking, device limits, per-user rate
//! limiting, host telemetry, and local snapshot caching) completely isolated from the
//! underlying `rose-*` protocol and transport crates.

pub mod builder;
pub mod error;
pub mod host;
pub mod json;
pub mod protocol;
pub mod reconciler;
pub mod runner;
pub mod telemetry;
pub mod traits;
pub mod upgrade;
pub mod ws_client;

pub use error::{Error, Result};
pub use host::{HostCollector, HostInfo, SystemStats};
pub use protocol::{
    AgentMessage, DesiredState, NodeSpec, SUPPORTED_PROTOCOLS, SUPPORTED_TRANSPORTS, SyncError,
    SyncErrors, SyncKind,
};
pub use reconciler::Reconciler;
pub use runner::{AgentConfig, AgentRunner};
pub use telemetry::{
    NodeAccountingDialer, NodeMetrics, NodeMetricsDelta, UserPolicy, UserTrafficDelta,
};
pub use traits::{ControlEvent, ControlPlane, DynamicRouterDialer};
pub use upgrade::{UpgradeOutcome, UpgradeStatus, Upgrader};
pub use ws_client::{WsPanelConfig, WsPanelProvider};
