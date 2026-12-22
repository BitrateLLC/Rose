//! Top-level [`AgentRunner`] orchestrating any [`ControlPlane`] provider,
//! [`Reconciler`], periodic metrics reporting with ACK-verified rollback (including
//! deleted-node carry-over), and graceful final-batch flushing on shutdown.

use crate::error::Result;
use crate::host::HostCollector;
use crate::protocol::{AgentMessage, SyncError, SyncErrors, SyncKind};
use crate::reconciler::Reconciler;
use crate::telemetry::NodeMetricsDelta;
use crate::traits::{ControlEvent, ControlPlane, DynamicRouterDialer};
use crate::upgrade::{UpgradeStatus, Upgrader};
use rose_runtime::{Runtime, ShutdownSignal};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;

/// Hard upper bound on unacknowledged in-flight traffic batches retained for
/// exact `(boot_id, batch_id)` replay. If the panel stays connected without ACKing
/// beyond this window, the oldest batch is folded into bounded `carry_flushed`.
const MAX_PENDING_BATCHES: usize = 64;

/// How often to look for the outcome of an upgrade.
const UPGRADE_POLL: Duration = Duration::from_secs(2);

struct PendingBatch {
    timestamp: u64,
    current_revision: u64,
    nodes: Vec<NodeMetricsDelta>,
}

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
    upgrader: Option<Arc<dyn Upgrader>>,
}

impl AgentRunner {
    pub fn new(config: AgentConfig, provider: Arc<dyn ControlPlane>) -> Self {
        Self {
            config,
            provider,
            upgrader: None,
        }
    }

    /// Lets the panel upgrade this host through `upgrader`.
    pub fn with_upgrader(mut self, upgrader: Arc<dyn Upgrader>) -> Self {
        self.upgrader = Some(upgrader);
        self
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
        // Reserve capacity for `Hello` + full `MAX_PENDING_BATCHES` replay + live traffic headroom.
        let (outbound_tx, outbound_rx) = mpsc::channel::<AgentMessage>(MAX_PENDING_BATCHES + 64);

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
        let boot_id = generate_boot_id();
        let mut next_batch_id: u64 = 1;
        let mut pending_batches: BTreeMap<u64, PendingBatch> = BTreeMap::new();
        let mut carry_flushed: BTreeMap<u64, NodeMetricsDelta> = BTreeMap::new();
        let mut sync_errors = SyncErrors::default();
        let mut report_timer = tokio::time::interval(self.config.report_interval);
        report_timer.tick().await; // skip immediate first tick
        let mut upgrade_timer = tokio::time::interval(UPGRADE_POLL);
        upgrade_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The outcome already reported on this connection, by request id. An older one is
        // reported again after a reconnect; the panel ignores ids it is not waiting for.
        let mut reported_upgrade: Option<String> = None;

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
                                boot_id: boot_id.clone(),
                                timestamp: unix_timestamp(),
                                current_revision: reconciler.current_revision(),
                                system: host_collector.collect(),
                                nodes: final_nodes,
                                sync_errors: sync_errors.clone(),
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
                        &boot_id,
                        &mut next_batch_id,
                        &mut pending_batches,
                        &mut carry_flushed,
                        &reconciler,
                        &mut host_collector,
                        &sync_errors,
                        deltas,
                    );
                }
                _ = upgrade_timer.tick(), if has_connected && self.upgrader.is_some() => {
                    let outcome = self.upgrader.as_ref().and_then(|u| u.outcome());
                    if let Some(outcome) = outcome
                        && reported_upgrade.as_ref() != Some(&outcome.id)
                    {
                        let status = match outcome.error {
                            Some(error) => UpgradeStatus::Failed(error),
                            None => UpgradeStatus::Done,
                        };
                        let msg = AgentMessage::UpgradeStatus {
                            id: outcome.id.clone(),
                            status,
                        };
                        if outbound_tx.try_send(msg).is_ok() {
                            reported_upgrade = Some(outcome.id);
                        }
                    }
                }
                maybe_event = events_rx.recv() => {
                    let Some(event) = maybe_event else {
                        break;
                    };
                    match event {
                        ControlEvent::Connected => {
                            has_connected = true;
                            reported_upgrade = None;
                            host_collector.refresh_dynamic_host_info();
                            let hello = AgentMessage::Hello {
                                machine_id: self.config.machine_id.clone(),
                                boot_id: boot_id.clone(),
                                version: self.config.version.clone(),
                                current_revision: reconciler.current_revision(),
                                os: std::env::consts::OS,
                                arch: std::env::consts::ARCH,
                                host_info: host_collector.host_info().clone(),
                                self_upgrade: self.upgrader.is_some(),
                            };
                            let _ = tokio::time::timeout(
                                Duration::from_millis(500),
                                outbound_tx.send(hello),
                            )
                            .await;
                            // Replay unacked traffic batches with their ORIGINAL `(boot_id, batch_id)`
                            // and payload so the panel can deduplicate already-committed batches after lost ACKs.
                            // Sample host stats ONCE outside the loop to avoid repeated `/proc` reads.
                            if !pending_batches.is_empty() {
                                let system = host_collector.collect();
                                for (&orig_batch_id, batch) in &pending_batches {
                                    let replay = AgentMessage::ReportMetrics {
                                        batch_id: orig_batch_id,
                                        boot_id: boot_id.clone(),
                                        timestamp: batch.timestamp,
                                        current_revision: batch.current_revision,
                                        system: system.clone(),
                                        nodes: batch.nodes.clone(),
                                        sync_errors: sync_errors.clone(),
                                    };
                                    if tokio::time::timeout(
                                        Duration::from_millis(500),
                                        outbound_tx.send(replay),
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                        }
                        ControlEvent::SyncDesiredState(state) => {
                            let revision = state.revision;
                            match reconciler.apply_desired_state(state, true).await {
                                Ok(flushed) => {
                                    merge_carry_deltas(&mut carry_flushed, flushed);
                                    sync_errors.clear_all();
                                }
                                Err(err) => sync_errors.record(SyncError {
                                    kind: SyncKind::SyncNodes,
                                    revision: Some(revision),
                                    node_id: None,
                                    error: err.to_string(),
                                    at: unix_timestamp(),
                                }),
                            }
                            // Push an immediate status report so the panel sees new node states right away.
                            let deltas = combine_live_and_carry_deltas(
                                reconciler.collect_metrics_deltas().await,
                                &mut carry_flushed,
                            );
                            send_metrics_batch(
                                &outbound_tx,
                                &boot_id,
                                &mut next_batch_id,
                                &mut pending_batches,
                                &mut carry_flushed,
                                &reconciler,
                                &mut host_collector,
                                &sync_errors,
                                deltas,
                            );
                        }
                        ControlEvent::UpdateNodeUsers { node_id, users } => {
                            let changed = match reconciler.apply_user_update(node_id, users) {
                                Ok(()) => sync_errors.clear(SyncKind::UpdateUsers, Some(node_id)),
                                Err(err) => {
                                    eprintln!("rose-agent: update_users({node_id}) failed: {err}");
                                    sync_errors.record(SyncError {
                                        kind: SyncKind::UpdateUsers,
                                        revision: None,
                                        node_id: Some(node_id),
                                        error: err.to_string(),
                                        at: unix_timestamp(),
                                    });
                                    true
                                }
                            };
                            // Tell the panel at once when a failure appears or clears.
                            if changed {
                                let deltas = combine_live_and_carry_deltas(
                                    reconciler.collect_metrics_deltas().await,
                                    &mut carry_flushed,
                                );
                                send_metrics_batch(
                                    &outbound_tx,
                                    &boot_id,
                                    &mut next_batch_id,
                                    &mut pending_batches,
                                    &mut carry_flushed,
                                    &reconciler,
                                    &mut host_collector,
                                    &sync_errors,
                                    deltas,
                                );
                            }
                        }
                        ControlEvent::UpdateRouting { routing } => {
                            let changed = match reconciler.apply_routing(routing) {
                                Ok(()) => sync_errors.clear(SyncKind::UpdateRouting, None),
                                Err(err) => {
                                    eprintln!("rose-agent: update_routing failed: {err}");
                                    sync_errors.record(SyncError {
                                        kind: SyncKind::UpdateRouting,
                                        revision: None,
                                        node_id: None,
                                        error: err.to_string(),
                                        at: unix_timestamp(),
                                    });
                                    true
                                }
                            };
                            if changed {
                                let deltas = combine_live_and_carry_deltas(
                                    reconciler.collect_metrics_deltas().await,
                                    &mut carry_flushed,
                                );
                                send_metrics_batch(
                                    &outbound_tx,
                                    &boot_id,
                                    &mut next_batch_id,
                                    &mut pending_batches,
                                    &mut carry_flushed,
                                    &reconciler,
                                    &mut host_collector,
                                    &sync_errors,
                                    deltas,
                                );
                            }
                        }
                        ControlEvent::Ack { batch_id } => {
                            pending_batches.remove(&batch_id);
                        }
                        ControlEvent::Upgrade { id, version } => {
                            let status = request_upgrade(self.upgrader.clone(), &id, &version).await;
                            match status.error() {
                                Some(error) => {
                                    eprintln!("rose-agent: upgrade to {version} refused: {error}");
                                }
                                None => println!("rose-agent: upgrade to {version} requested"),
                            }
                            let _ = outbound_tx.try_send(AgentMessage::UpgradeStatus { id, status });
                        }
                        ControlEvent::ForceReport => {
                            let deltas = combine_live_and_carry_deltas(
                                reconciler.collect_metrics_deltas().await,
                                &mut carry_flushed,
                            );
                            send_metrics_batch(
                                &outbound_tx,
                                &boot_id,
                                &mut next_batch_id,
                                &mut pending_batches,
                                &mut carry_flushed,
                                &reconciler,
                                &mut host_collector,
                                &sync_errors,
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
        let drained = has_connected
            && tokio::time::timeout(Duration::from_millis(1500), &mut provider_task)
                .await
                .is_ok();
        if !drained {
            let _ = provider_shutdown_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(1), provider_task).await;
        }

        runtime_handle.shutdown().await?;
        Ok(())
    }
}

async fn request_upgrade(
    upgrader: Option<Arc<dyn Upgrader>>,
    id: &str,
    version: &str,
) -> UpgradeStatus {
    let Some(upgrader) = upgrader else {
        return UpgradeStatus::Refused("this agent cannot upgrade itself".to_owned());
    };
    let (id, version) = (id.to_owned(), version.to_owned());
    match tokio::task::spawn_blocking(move || upgrader.request(&id, &version)).await {
        Ok(Ok(())) => UpgradeStatus::Accepted,
        Ok(Err(error)) => UpgradeStatus::Refused(error),
        Err(_) => UpgradeStatus::Refused("the upgrade request crashed".to_owned()),
    }
}

fn batch_has_traffic(deltas: &[NodeMetricsDelta]) -> bool {
    deltas.iter().any(|d| {
        d.total_up > 0
            || d.total_down > 0
            || d.users.iter().any(|u| u.up > 0 || u.down > 0)
    })
}

#[allow(clippy::too_many_arguments)]
fn send_metrics_batch(
    outbound_tx: &mpsc::Sender<AgentMessage>,
    boot_id: &str,
    next_batch_id: &mut u64,
    pending_batches: &mut BTreeMap<u64, PendingBatch>,
    carry_flushed: &mut BTreeMap<u64, NodeMetricsDelta>,
    reconciler: &Reconciler,
    host_collector: &mut HostCollector,
    sync_errors: &SyncErrors,
    deltas: Vec<NodeMetricsDelta>,
) {
    let batch_id = *next_batch_id;
    let timestamp = unix_timestamp();
    let current_revision = reconciler.current_revision();
    let has_traffic = batch_has_traffic(&deltas);
    let msg = AgentMessage::ReportMetrics {
        batch_id,
        boot_id: boot_id.to_owned(),
        timestamp,
        current_revision,
        system: host_collector.collect(),
        nodes: deltas.clone(),
        sync_errors: sync_errors.clone(),
    };
    if outbound_tx.try_send(msg).is_ok() {
        *next_batch_id += 1;
        if has_traffic {
            while pending_batches.len() >= MAX_PENDING_BATCHES {
                if let Some((evicted_id, evicted)) = pending_batches.pop_first() {
                    eprintln!(
                        "rose-agent: unacked batch queue full ({MAX_PENDING_BATCHES}); folding batch {evicted_id} into carry buffer"
                    );
                    let orphaned = reconciler.rollback_metrics_deltas(&evicted.nodes);
                    merge_carry_deltas(carry_flushed, orphaned);
                }
            }
            pending_batches.insert(
                batch_id,
                PendingBatch {
                    timestamp,
                    current_revision,
                    nodes: deltas,
                },
            );
        }
    } else if has_traffic {
        let orphaned = reconciler.rollback_metrics_deltas(&deltas);
        merge_carry_deltas(carry_flushed, orphaned);
    }
}

fn generate_boot_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("b-{}-{}-{seq}", std::process::id(), nanos)
}

fn merge_user_deltas(
    target: &mut Vec<crate::telemetry::UserTrafficDelta>,
    incoming: Vec<crate::telemetry::UserTrafficDelta>,
    zero_online_on_insert: bool,
) {
    if incoming.is_empty() {
        return;
    }
    let mut index: HashMap<String, usize> = target
        .iter()
        .enumerate()
        .map(|(i, u)| (u.user.clone(), i))
        .collect();
    for mut u in incoming {
        if let Some(&idx) = index.get(&u.user) {
            target[idx].up = target[idx].up.saturating_add(u.up);
            target[idx].down = target[idx].down.saturating_add(u.down);
        } else if !zero_online_on_insert || u.up > 0 || u.down > 0 {
            if zero_online_on_insert {
                u.active_conns = 0;
                u.online_ips.clear();
            }
            index.insert(u.user.clone(), target.len());
            target.push(u);
        }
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
    if carry.is_empty() {
        return live;
    }
    let live_index: HashMap<u64, usize> = live
        .iter()
        .enumerate()
        .map(|(i, d)| (d.node_id, i))
        .collect();
    for (node_id, carried) in std::mem::take(carry) {
        if let Some(&idx) = live_index.get(&node_id) {
            let active = &mut live[idx];
            active.total_up = active.total_up.saturating_add(carried.total_up);
            active.total_down = active.total_down.saturating_add(carried.total_down);
            merge_user_deltas(&mut active.users, carried.users, true);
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
            merge_user_deltas(&mut existing.users, delta.users, false);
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
