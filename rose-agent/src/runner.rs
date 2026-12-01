//! Top-level [`AgentRunner`] orchestrating any [`ControlPlane`] provider,
//! [`Reconciler`], periodic metrics reporting with ACK-verified rollback (including
//! deleted-node carry-over), and graceful final-batch flushing on shutdown.

use crate::error::Result;
use crate::host::HostCollector;
use crate::protocol::AgentMessage;
use crate::reconciler::Reconciler;
use crate::telemetry::NodeMetricsDelta;
use crate::traits::{ControlEvent, ControlPlane, DynamicRouterDialer};
use rose_runtime::{Runtime, ShutdownSignal};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;

/// Configuration for [`AgentRunner`].
#[derive(Clone, Debug)]
pub struct AgentConfig {
    pub machine_id: String,
    pub version: String,
    pub report_interval: Duration,
    /// Optional local snapshot file path (e.g. `/usr/local/bin/Rose/snapshot.json`).
    pub snapshot_path: Option<PathBuf>,
}

impl AgentConfig {
    pub fn new(machine_id: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            machine_id: machine_id.into(),
            version: version.into(),
            report_interval: Duration::from_secs(30),
            snapshot_path: None,
        }
    }
}

/// Runs a Rose Agent backed by any pluggable [`ControlPlane`] provider.
pub struct AgentRunner {
    config: AgentConfig,
    provider: Arc<dyn ControlPlane>,
}

impl AgentRunner {
    pub fn new(config: AgentConfig, provider: Arc<dyn ControlPlane>) -> Self {
        Self { config, provider }
    }

    /// Starts the runtime, loads any local snapshot, connects to the control plane,
    /// and runs until `shutdown` triggers.
    pub async fn run(self, mut shutdown: ShutdownSignal) -> Result<()> {
        let started_at = Instant::now();
        let mut host_collector = HostCollector::new(started_at);
        let runtime_handle = Runtime::new().start();
        let router = DynamicRouterDialer::default();
        let mut reconciler = Reconciler::new(
            runtime_handle.clone(),
            router,
            self.config.snapshot_path.clone(),
        );

        match reconciler.bootstrap_from_snapshot().await {
            Ok(true) => {
                if let Some(p) = reconciler.snapshot_path() {
                    println!(
                        "rose-agent: bootstrapped {} node(s) from snapshot '{}'",
                        reconciler.node_count(),
                        p.display()
                    );
                }
            }
            Ok(false) => {}
            Err(err) => {
                eprintln!("rose-agent: failed to load snapshot (continuing): {err}");
            }
        }

        let (events_tx, mut events_rx) = mpsc::channel::<ControlEvent>(64);
        let (outbound_tx, outbound_rx) = mpsc::channel::<AgentMessage>(64);

        // Give the provider its OWN shutdown signal so that during graceful shutdown
        // the runner can first enqueue the final metrics report, drop `outbound_tx`,
        // and let the provider drain & transmit it cleanly before closing.
        let (provider_shutdown_tx, provider_shutdown_sig) = ShutdownSignal::channel();
        let provider = Arc::clone(&self.provider);
        let provider_task = tokio::spawn(async move {
            provider
                .run(events_tx, outbound_rx, provider_shutdown_sig)
                .await
        });

        let mut has_connected = false;
        let mut next_batch_id: u64 = 1;
        let mut pending_batches: BTreeMap<u64, Vec<NodeMetricsDelta>> = BTreeMap::new();
        let mut carry_flushed: BTreeMap<u64, NodeMetricsDelta> = BTreeMap::new();
        let mut report_timer = tokio::time::interval(self.config.report_interval);
        report_timer.tick().await; // skip immediate first tick

        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => {
                    if has_connected {
                        // Collect all remaining live + deleted-node traffic and enqueue it
                        // BEFORE dropping `outbound_tx` so the provider flushes it cleanly.
                        let final_nodes = combine_live_and_carry_deltas(
                            reconciler.collect_metrics_deltas().await,
                            &mut carry_flushed,
                        );
                        if !final_nodes.is_empty() {
                            let batch_id = next_batch_id;
                            let msg = AgentMessage::ReportMetrics {
                                batch_id,
                                timestamp: unix_timestamp(),
                                current_revision: reconciler.current_revision(),
                                system: host_collector.collect(),
                                nodes: final_nodes,
                            };
                            let _ = tokio::time::timeout(
                                Duration::from_millis(500),
                                outbound_tx.send(msg),
                            )
                            .await;
                        }
                    }
                    break;
                }
                _ = report_timer.tick() => {
                    if !has_connected {
                        continue;
                    }
                    let deltas = combine_live_and_carry_deltas(
                        reconciler.collect_metrics_deltas().await,
                        &mut carry_flushed,
                    );
                    send_metrics_batch(
                        &outbound_tx,
                        &mut next_batch_id,
                        &mut pending_batches,
                        &mut carry_flushed,
                        &reconciler,
                        &mut host_collector,
                        deltas,
                    );
                }
                maybe_event = events_rx.recv() => {
                    let Some(event) = maybe_event else {
                        break;
                    };
                    match event {
                        ControlEvent::Connected => {
                            has_connected = true;
                            // Roll back any unacked batches from before disconnect: live nodes
                            // go back into their live counters, and deleted nodes return to
                            // `carry_flushed` so ZERO traffic is lost across reconnects.
                            for (_, unacked) in std::mem::take(&mut pending_batches) {
                                let orphaned = reconciler.rollback_metrics_deltas(&unacked);
                                merge_carry_deltas(&mut carry_flushed, orphaned);
                            }
                            let hello = AgentMessage::Hello {
                                machine_id: self.config.machine_id.clone(),
                                version: self.config.version.clone(),
                                current_revision: reconciler.current_revision(),
                                os: std::env::consts::OS,
                                arch: std::env::consts::ARCH,
                                host_info: host_collector.host_info().clone(),
                            };
                            let _ = outbound_tx.try_send(hello);
                        }
                        ControlEvent::SyncDesiredState(state) => {
                            let flushed = reconciler.apply_desired_state(state, true).await;
                            merge_carry_deltas(&mut carry_flushed, flushed);
                            // Push an immediate status report so the panel sees new node states right away.
                            let deltas = combine_live_and_carry_deltas(
                                reconciler.collect_metrics_deltas().await,
                                &mut carry_flushed,
                            );
                            send_metrics_batch(
                                &outbound_tx,
                                &mut next_batch_id,
                                &mut pending_batches,
                                &mut carry_flushed,
                                &reconciler,
                                &mut host_collector,
                                deltas,
                            );
                        }
                        ControlEvent::UpdateNodeUsers { node_id, users } => {
                            if let Err(err) = reconciler.apply_user_update(node_id, users) {
                                eprintln!("rose-agent: update_users({node_id}) failed: {err}");
                            }
                        }
                        ControlEvent::UpdateRouting { routing } => {
                            if let Err(err) = reconciler.apply_routing(routing) {
                                eprintln!("rose-agent: update_routing failed: {err}");
                            }
                        }
                        ControlEvent::Ack { batch_id } => {
                            pending_batches.remove(&batch_id);
                        }
                        ControlEvent::ForceReport => {
                            let deltas = combine_live_and_carry_deltas(
                                reconciler.collect_metrics_deltas().await,
                                &mut carry_flushed,
                            );
                            send_metrics_batch(
                                &outbound_tx,
                                &mut next_batch_id,
                                &mut pending_batches,
                                &mut carry_flushed,
                                &reconciler,
                                &mut host_collector,
                                deltas,
                            );
                        }
                    }
                }
            }
        }

        // Drop `outbound_tx` FIRST so a connected provider drains the final metrics batch
        // and sends a clean WebSocket Close frame. If we never connected to the panel at all,
        // signal `provider_shutdown_tx` immediately so offline shutdown exits without waiting.
        drop(outbound_tx);
        let mut provider_task = provider_task;
        if !has_connected {
            let _ = provider_shutdown_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(1), provider_task).await;
        } else if tokio::time::timeout(Duration::from_millis(1500), &mut provider_task)
            .await
            .is_err()
        {
            let _ = provider_shutdown_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(1), provider_task).await;
        }

        runtime_handle.shutdown().await?;
        Ok(())
    }
}

fn send_metrics_batch(
    outbound_tx: &mpsc::Sender<AgentMessage>,
    next_batch_id: &mut u64,
    pending_batches: &mut BTreeMap<u64, Vec<NodeMetricsDelta>>,
    carry_flushed: &mut BTreeMap<u64, NodeMetricsDelta>,
    reconciler: &Reconciler,
    host_collector: &mut HostCollector,
    deltas: Vec<NodeMetricsDelta>,
) {
    let batch_id = *next_batch_id;
    *next_batch_id += 1;
    let msg = AgentMessage::ReportMetrics {
        batch_id,
        timestamp: unix_timestamp(),
        current_revision: reconciler.current_revision(),
        system: host_collector.collect(),
        nodes: deltas.clone(),
    };
    if outbound_tx.try_send(msg).is_ok() {
        if !deltas.is_empty() {
            pending_batches.insert(batch_id, deltas);
        }
    } else if !deltas.is_empty() {
        let orphaned = reconciler.rollback_metrics_deltas(&deltas);
        merge_carry_deltas(carry_flushed, orphaned);
    }
}

/// Combines live node deltas with flushed deltas from stopped/rebuilt/deleted nodes.
///
/// If a `node_id` exists in both `live` and `carry` (i.e. the node was rebuilt in place
/// with updated port/transport config), its carried traffic counters are folded into the
/// live entry so `ReportMetrics.nodes` never emits duplicate `node_id` records or
/// overwrites the live `"running"` status with a stale `"stopped"` record.
fn combine_live_and_carry_deltas(
    mut live: Vec<NodeMetricsDelta>,
    carry: &mut BTreeMap<u64, NodeMetricsDelta>,
) -> Vec<NodeMetricsDelta> {
    for (node_id, carried) in std::mem::take(carry) {
        if let Some(active) = live.iter_mut().find(|d| d.node_id == node_id) {
            active.total_up = active.total_up.saturating_add(carried.total_up);
            active.total_down = active.total_down.saturating_add(carried.total_down);
            for mut u in carried.users {
                if let Some(eu) = active.users.iter_mut().find(|x| x.user == u.user) {
                    eu.up = eu.up.saturating_add(u.up);
                    eu.down = eu.down.saturating_add(u.down);
                } else if u.up > 0 || u.down > 0 {
                    u.active_conns = 0;
                    u.online_ips.clear();
                    active.users.push(u);
                }
            }
        } else {
            live.push(carried);
        }
    }
    live
}

fn merge_carry_deltas(
    carry: &mut BTreeMap<u64, NodeMetricsDelta>,
    incoming: Vec<NodeMetricsDelta>,
) {
    for delta in incoming {
        if let Some(existing) = carry.get_mut(&delta.node_id) {
            existing.total_up = existing.total_up.saturating_add(delta.total_up);
            existing.total_down = existing.total_down.saturating_add(delta.total_down);
            for u in delta.users {
                if let Some(eu) = existing.users.iter_mut().find(|x| x.user == u.user) {
                    eu.up = eu.up.saturating_add(u.up);
                    eu.down = eu.down.saturating_add(u.down);
                } else {
                    existing.users.push(u);
                }
            }
        } else {
            carry.insert(delta.node_id, delta);
        }
    }
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
