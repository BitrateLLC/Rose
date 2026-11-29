//! Declarative node reconciler: diffs desired panel state against live inbounds,
//! performs zero-downtime `update_users`, flushes final traffic on node teardown,
//! and atomically persists `snapshot.json` in the configured directory.

use crate::builder::{build_node, build_router, UserUpdater};
use crate::error::{Error, Result};
use crate::json::{self, JsonValue};
use crate::protocol::{DesiredState, NodeSpec};
use crate::telemetry::{NodeMetrics, NodeMetricsDelta};
use crate::traits::DynamicRouterDialer;
use rose_core::Dialer;
use rose_runtime::RuntimeHandle;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct ActiveNode {
    inbound_tags: Vec<String>,
    metrics: Arc<NodeMetrics>,
    updater: Option<UserUpdater>,
    structural_fingerprint: String,
    error: Option<String>,
}

/// Manages live proxy nodes inside a [`RuntimeHandle`] to converge toward panel [`DesiredState`].
pub struct Reconciler {
    runtime: RuntimeHandle,
    router: DynamicRouterDialer,
    nodes: BTreeMap<u64, ActiveNode>,
    desired: DesiredState,
    snapshot_path: Option<PathBuf>,
}

impl Reconciler {
    pub fn new(
        runtime: RuntimeHandle,
        router: DynamicRouterDialer,
        snapshot_path: Option<PathBuf>,
    ) -> Self {
        Self {
            runtime,
            router,
            nodes: BTreeMap::new(),
            desired: DesiredState::default(),
            snapshot_path,
        }
    }

    pub fn current_revision(&self) -> u64 {
        self.desired.revision
    }

    pub fn snapshot_path(&self) -> Option<&Path> {
        self.snapshot_path.as_deref()
    }

    /// Loads and applies a previously persisted `snapshot.json` if present.
    pub async fn bootstrap_from_snapshot(&mut self) -> Result<bool> {
        let Some(path) = self.snapshot_path.clone() else {
            return Ok(false);
        };
        if !path.exists() {
            return Ok(false);
        }
        let raw = std::fs::read_to_string(&path)?;
        let val = json::parse(&raw).map_err(|e| Error::Config(format!("snapshot parse error: {e}")))?;
        let state = DesiredState::from_json(&val)?;
        let _ = self.apply_desired_state(state, false).await;
        Ok(true)
    }

    /// Hot-reloads global ACL / routing rules without restarting any node.
    pub fn apply_routing(&mut self, routing_json: JsonValue) -> Result<()> {
        let router = build_router(&routing_json)?;
        self.router.replace(router);
        self.desired.routing = Some(routing_json);
        self.persist_snapshot();
        Ok(())
    }

    /// Reconciles live inbounds against `state`.
    ///
    /// Returns any final traffic deltas flushed from nodes that were stopped or recreated,
    /// ensuring zero bytes are lost across node lifecycle transitions.
    pub async fn apply_desired_state(
        &mut self,
        state: DesiredState,
        persist: bool,
    ) -> Vec<NodeMetricsDelta> {
        let mut flushed = Vec::new();

        // 1. Update global routing rules first (zero-downtime).
        if let Some(routing_val) = &state.routing {
            if let Ok(router) = build_router(routing_val) {
                self.router.replace(router);
            }
        }

        // Deduplicate desired nodes by node_id (last wins).
        let mut target_map: BTreeMap<u64, NodeSpec> = BTreeMap::new();
        for spec in state.nodes {
            target_map.insert(spec.node_id, spec);
        }

        let desired_ids: HashSet<u64> = target_map.keys().copied().collect();

        // 2. Stop nodes removed from desired state and flush their final traffic.
        let to_remove: Vec<u64> = self
            .nodes
            .keys()
            .copied()
            .filter(|id| !desired_ids.contains(id))
            .collect();
        for node_id in to_remove {
            if let Some(delta) = self.stop_and_remove_node(node_id).await {
                flushed.push(delta);
            }
        }

        // 3. Reconcile added, user-updated, and structurally-changed nodes.
        for (node_id, spec) in &target_map {
            let need_recreate = match self.nodes.get(node_id) {
                None => true,
                Some(active) => {
                    active.error.is_some()
                        || active.structural_fingerprint != spec.structural_fingerprint
                }
            };

            if !need_recreate {
                // Structural config identical -> zero-downtime in-place user update!
                if let Some(active) = self.nodes.get_mut(node_id) {
                    if let Some(updater) = &active.updater {
                        match updater(&spec.users) {
                            Ok(()) => active.error = None,
                            Err(err) => active.error = Some(err.to_string()),
                        }
                    }
                }
                continue;
            }

            if self.nodes.contains_key(node_id) {
                if let Some(delta) = self.stop_and_remove_node(*node_id).await {
                    flushed.push(delta);
                }
            }

            self.spawn_node(spec).await;
        }

        self.desired = DesiredState {
            revision: state.revision,
            routing: state.routing.or_else(|| self.desired.routing.clone()),
            nodes: target_map.into_values().collect(),
        };

        if persist {
            self.persist_snapshot();
        }

        flushed
    }

    /// Zero-downtime user list update for a single running node.
    pub fn apply_user_update(&mut self, node_id: u64, users: Vec<JsonValue>) -> Result<()> {
        let active = self
            .nodes
            .get_mut(&node_id)
            .ok_or(Error::NodeNotFound { node_id })?;
        if let Some(updater) = &active.updater {
            updater(&users)?;
            active.error = None;
        }
        // Update stored desired state + snapshot so restarts keep the latest users.
        for spec in &mut self.desired.nodes {
            if spec.node_id == node_id {
                *spec = spec.with_users(users);
                break;
            }
        }
        self.persist_snapshot();
        Ok(())
    }

    /// Atomically collects traffic deltas and current statuses for all managed nodes.
    pub async fn collect_metrics_deltas(&self) -> Vec<NodeMetricsDelta> {
        let active_tags: HashSet<String> = self
            .runtime
            .active_inbounds()
            .await
            .into_iter()
            .map(|(tag, _)| tag)
            .collect();

        let mut out = Vec::with_capacity(self.nodes.len());
        for active in self.nodes.values() {
            let (status, err) = if let Some(msg) = &active.error {
                ("error", Some(msg.clone()))
            } else if !active.inbound_tags.is_empty()
                && active
                    .inbound_tags
                    .iter()
                    .all(|t| active_tags.contains(t))
            {
                ("running", None)
            } else {
                ("stopped", Some("inbound task exited".to_owned()))
            };
            out.push(active.metrics.take_delta(status, err));
        }
        out
    }

    /// Rolls back an unacknowledged batch of traffic deltas into live node counters.
    ///
    /// Any delta belonging to a node that has already been removed (and still carries
    /// non-zero traffic) is returned so the caller can re-queue it into `carry_flushed`.
    pub fn rollback_metrics_deltas(&self, deltas: &[NodeMetricsDelta]) -> Vec<NodeMetricsDelta> {
        let mut orphaned = Vec::new();
        for delta in deltas {
            if let Some(active) = self.nodes.get(&delta.node_id) {
                active.metrics.rollback_delta(delta);
            } else if delta.total_up > 0
                || delta.total_down > 0
                || delta.users.iter().any(|u| u.up > 0 || u.down > 0)
            {
                orphaned.push(delta.clone());
            }
        }
        orphaned
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    async fn spawn_node(&mut self, spec: &NodeSpec) {
        let base_dialer: Arc<dyn Dialer> = Arc::new(self.router.clone());
        match build_node(spec, base_dialer) {
            Ok(built) => {
                let mut spawned_tags = Vec::new();
                let mut spawn_err: Option<String> = None;
                for (tag, inbound) in built.inbound_tags.iter().zip(built.inbounds.into_iter()) {
                    match self.runtime.spawn_arc_inbound(inbound).await {
                        Ok(()) => spawned_tags.push(tag.clone()),
                        Err(err) => {
                            spawn_err = Some(err.to_string());
                            break;
                        }
                    }
                }
                if let Some(err_msg) = spawn_err {
                    for tag in &spawned_tags {
                        let _ = self.runtime.stop_inbound(tag).await;
                    }
                    self.nodes.insert(
                        spec.node_id,
                        ActiveNode {
                            inbound_tags: Vec::new(),
                            metrics: built.metrics,
                            updater: None,
                            structural_fingerprint: built.structural_fingerprint,
                            error: Some(err_msg),
                        },
                    );
                } else {
                    self.nodes.insert(
                        spec.node_id,
                        ActiveNode {
                            inbound_tags: spawned_tags,
                            metrics: built.metrics,
                            updater: built.updater,
                            structural_fingerprint: built.structural_fingerprint,
                            error: None,
                        },
                    );
                }
            }
            Err(err) => {
                self.nodes.insert(
                    spec.node_id,
                    ActiveNode {
                        inbound_tags: Vec::new(),
                        metrics: Arc::new(NodeMetrics::new(spec.node_id, spec.tag.clone())),
                        updater: None,
                        structural_fingerprint: spec.structural_fingerprint.clone(),
                        error: Some(err.to_string()),
                    },
                );
            }
        }
    }

    async fn stop_and_remove_node(&mut self, node_id: u64) -> Option<NodeMetricsDelta> {
        let active = self.nodes.remove(&node_id)?;
        for tag in &active.inbound_tags {
            let _ = self.runtime.stop_inbound(tag).await;
        }
        let delta = active.metrics.take_delta("stopped", None);
        if delta.total_up > 0 || delta.total_down > 0 || !delta.users.is_empty() {
            Some(delta)
        } else {
            None
        }
    }

    fn persist_snapshot(&self) {
        let Some(path) = &self.snapshot_path else {
            return;
        };
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        let payload = self.desired.to_json().to_json_string();
        let tmp_path = path.with_extension("json.tmp");
        if std::fs::write(&tmp_path, payload).is_ok() {
            // Atomic rename on Unix; fallback remove+rename on Windows if target exists.
            if std::fs::rename(&tmp_path, path).is_err() {
                let _ = std::fs::remove_file(path);
                let _ = std::fs::rename(&tmp_path, path);
            }
        }
    }
}
