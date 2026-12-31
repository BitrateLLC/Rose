//! Declarative node reconciler: diffs desired panel state against live inbounds,
//! performs zero-downtime `update_users`, flushes final traffic on node teardown,
//! and atomically persists `snapshot.json` in the configured directory.

use crate::builder::{build_node, build_routing, extract_user_names, has_fixed_target, UserUpdater};
use crate::error::{Error, Result};
use crate::json::{self, JsonValue};
use crate::protocol::{DesiredState, NodeSpec};
use crate::telemetry::{NodeMetrics, NodeMetricsDelta};
use crate::traits::DynamicRouterDialer;
use rose_core::Dialer;
use rose_runtime::RuntimeHandle;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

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
    draining_metrics: Mutex<Vec<Arc<NodeMetrics>>>,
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
            draining_metrics: Mutex::new(Vec::new()),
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
        if let Some(routing_val) = &state.routing {
            build_routing(routing_val)?;
        }
        self.apply_desired_state(state, false).await?;
        Ok(true)
    }

    /// Hot-reloads global ACL / routing rules without restarting any node.
    pub fn apply_routing(&mut self, routing_json: JsonValue) -> Result<()> {
        self.router.replace(build_routing(&routing_json)?);
        self.desired.routing = Some(routing_json);
        self.persist_snapshot();
        Ok(())
    }

    /// Reconciles live inbounds against `state`.
    ///
    /// Returns any final traffic deltas flushed from nodes that were stopped or recreated,
    /// ensuring zero bytes are lost across node lifecycle transitions, or the routing error
    /// for which the whole state was rejected (nothing is changed then).
    pub async fn apply_desired_state(
        &mut self,
        state: DesiredState,
        persist: bool,
    ) -> Result<Vec<NodeMetricsDelta>> {
        let mut flushed = Vec::new();

        // 1. Validate & update global routing rules BEFORE mutating any nodes, desired state,
        // or snapshot. If routing is invalid, atomically reject the entire desired-state sync
        // so live nodes, routing, current_revision, and snapshot.json never diverge.
        if let Some(routing_val) = &state.routing {
            match build_routing(routing_val) {
                Ok(routing) => self.router.replace(routing),
                Err(err) => {
                    eprintln!(
                        "rose-agent: rejecting desired state rev {} due to invalid routing: {err}",
                        state.revision
                    );
                    return Err(err);
                }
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
            // Deleted (not recreated) nodes must not keep relaying for established sessions.
            if let Some(active) = self.nodes.get(&node_id) {
                active.metrics.revoke_all();
            }
            // Previous instances of this node (rebuilt earlier) may still carry sessions.
            for metrics in self
                .draining_metrics
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .filter(|m| m.node_id == node_id)
            {
                metrics.revoke_all();
            }
            if let Some(delta) = self.stop_and_remove_node(node_id).await {
                flushed.push(delta);
            }
        }

        // Snapshot currently live runtime inbound tags so nodes whose listener exited
        // (e.g. transient port conflict) are automatically recreated on retry.
        let active_tags: HashSet<String> = self
            .runtime
            .active_inbounds()
            .await
            .into_iter()
            .map(|(tag, _)| tag)
            .collect();

        // 3. Reconcile added, user-updated, exited, and structurally-changed nodes.
        for (node_id, spec) in &target_map {
            let need_recreate = match self.nodes.get(node_id) {
                None => true,
                Some(active) => {
                    let all_running = !active.inbound_tags.is_empty()
                        && active
                            .inbound_tags
                            .iter()
                            .all(|t| active_tags.contains(t));
                    active.error.is_some()
                        || !all_running
                        || active.structural_fingerprint != spec.structural_fingerprint
                }
            };

            if !need_recreate {
                // Structural config identical -> zero-downtime in-place user update!
                if let Some(active) = self.nodes.get_mut(node_id)
                    && let Some(updater) = &active.updater
                {
                    match updater(&spec.users) {
                        Ok(()) => active.error = None,
                        Err(err) => active.error = Some(err.to_string()),
                    }
                }
                self.sync_draining_users(*node_id, &spec.users);
                continue;
            }

            if self.nodes.contains_key(node_id)
                && let Some(delta) = self.stop_and_remove_node(*node_id).await
            {
                flushed.push(delta);
            }

            self.spawn_node(spec).await;
            // Sessions still draining on replaced instance(s) of this node must also
            // lose users the new user list dropped.
            self.sync_draining_users(*node_id, &spec.users);
        }

        self.desired = DesiredState {
            revision: state.revision,
            routing: state.routing.or_else(|| self.desired.routing.clone()),
            nodes: target_map.into_values().collect(),
        };

        if persist {
            self.persist_snapshot();
        }

        Ok(flushed)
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
        self.sync_draining_users(node_id, &users);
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

    /// Atomically collects traffic deltas and current statuses for all managed nodes,
    /// including any residual traffic from still-open TCP sessions on stopped/rebuilt nodes.
    pub async fn collect_metrics_deltas(&self) -> Vec<NodeMetricsDelta> {
        let active_tags: HashSet<String> = self
            .runtime
            .active_inbounds()
            .await
            .into_iter()
            .map(|(tag, _)| tag)
            .collect();

        let mut out = Vec::with_capacity(self.nodes.len());
        let mut node_idx: HashMap<u64, usize> = HashMap::with_capacity(self.nodes.len());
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
                let mut reason = None;
                for tag in &active.inbound_tags {
                    if !active_tags.contains(tag)
                        && let Some(err_msg) = self.runtime.inbound_error(tag).await
                    {
                        reason = Some(err_msg);
                        break;
                    }
                }
                ("stopped", Some(reason.unwrap_or_else(|| "inbound task exited".to_owned())))
            };
            let delta = active.metrics.take_delta(status, err);
            node_idx.insert(delta.node_id, out.len());
            out.push(delta);
        }

        // Poll draining metrics from stopped/rebuilt nodes whose existing TCP sessions
        // are still transferring bytes, folding them cleanly into live or stopped deltas.
        let mut draining = self
            .draining_metrics
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut keep = Vec::with_capacity(draining.len());
        for metrics in draining.drain(..) {
            let delta = metrics.take_delta("stopped", None);
            let has_traffic = delta.total_up > 0
                || delta.total_down > 0
                || delta.users.iter().any(|u| u.up > 0 || u.down > 0);
            if has_traffic {
                if let Some(&idx) = node_idx.get(&delta.node_id) {
                    let target = &mut out[idx];
                    target.total_up = target.total_up.saturating_add(delta.total_up);
                    target.total_down = target.total_down.saturating_add(delta.total_down);
                    let mut user_idx: HashMap<String, usize> = target
                        .users
                        .iter()
                        .enumerate()
                        .map(|(i, u)| (u.user.clone(), i))
                        .collect();
                    for mut u in delta.users {
                        if let Some(&ui) = user_idx.get(&u.user) {
                            target.users[ui].up = target.users[ui].up.saturating_add(u.up);
                            target.users[ui].down = target.users[ui].down.saturating_add(u.down);
                        } else if u.up > 0 || u.down > 0 {
                            u.active_conns = 0;
                            u.online_ips.clear();
                            user_idx.insert(u.user.clone(), target.users.len());
                            target.users.push(u);
                        }
                    }
                } else {
                    node_idx.insert(delta.node_id, out.len());
                    out.push(delta);
                }
            }
            // Keep tracking while any open session still holds a clone of `Arc<NodeMetrics>`.
            if Arc::strong_count(&metrics) > 1 {
                keep.push(metrics);
            }
        }
        *draining = keep;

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

    /// Applies `users` (the node's current panel user list) to metrics of previous
    /// instances of `node_id` that still have open sessions, so users removed from the
    /// list are revoked there too instead of keeping their pre-rebuild connections.
    fn sync_draining_users(&self, node_id: u64, users: &[JsonValue]) {
        let draining = self
            .draining_metrics
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !draining.iter().any(|m| m.node_id == node_id) {
            return;
        }
        let names = extract_user_names(users);
        for metrics in draining.iter().filter(|m| m.node_id == node_id) {
            metrics.sync_users(names.clone());
        }
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    async fn spawn_node(&mut self, spec: &NodeSpec) {
        let base_dialer: Arc<dyn Dialer> = Arc::new(if has_fixed_target(spec) {
            self.router.for_fixed_targets()
        } else {
            self.router.clone()
        });
        match build_node(spec, base_dialer) {
            Ok(built) => {
                let mut spawned_tags = Vec::new();
                let mut spawn_err: Option<String> = None;
                for (tag, inbound) in built.inbound_tags.iter().zip(built.inbounds) {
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
        if Arc::strong_count(&active.metrics) > 1 {
            self.draining_metrics
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(active.metrics);
        }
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
        let _ = std::fs::remove_file(&tmp_path);

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let write_ok = match opts.open(&tmp_path) {
            Ok(mut file) => file.write_all(payload.as_bytes()).is_ok() && file.sync_all().is_ok(),
            Err(_) => false,
        };
        if write_ok {
            // Atomic rename on Unix; fallback remove+rename on Windows if target exists.
            if std::fs::rename(&tmp_path, path).is_err() {
                let _ = std::fs::remove_file(path);
                let _ = std::fs::rename(&tmp_path, path);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            }
        } else {
            let _ = std::fs::remove_file(&tmp_path);
        }
    }
}
