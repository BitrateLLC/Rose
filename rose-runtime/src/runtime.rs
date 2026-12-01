use crate::{
    Error, Inbound, LayeredProtocol, Result, ShutdownSignal, StreamProtocol, StreamTransport,
    StreamUpgrade,
};
use rose_core::BoxFuture;
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::sync::{watch, Mutex};
use tokio::task::JoinHandle;

/// An [`Inbound`] formed by snapping any [`StreamTransport`] onto any [`StreamProtocol`]
/// (optionally with intermediate [`StreamUpgrade`] layers).
pub struct ComposedInbound {
    tag: String,
    transport: Arc<dyn StreamTransport>,
    upgrades: Vec<Arc<dyn StreamUpgrade>>,
    protocol: Arc<dyn StreamProtocol>,
}

impl ComposedInbound {
    pub fn new(
        tag: impl Into<String>,
        transport: Arc<dyn StreamTransport>,
        protocol: Arc<dyn StreamProtocol>,
    ) -> Self {
        Self {
            tag: tag.into(),
            transport,
            upgrades: Vec::new(),
            protocol,
        }
    }

    /// Appends a [`StreamUpgrade`] middleware layer to the pipeline.
    ///
    /// Layers execute in registration order:
    /// `.with_upgrade(A).with_upgrade(B)` runs `A -> B -> protocol`, matching
    /// [`LayeredProtocol::with_upgrade`] and [`Registry::compose`](crate::Registry::compose).
    pub fn with_upgrade(mut self, upgrade: Arc<dyn StreamUpgrade>) -> Self {
        self.upgrades.push(upgrade);
        self
    }

    /// Appends multiple [`StreamUpgrade`] middleware layers in order.
    pub fn with_upgrades(mut self, upgrades: Vec<Arc<dyn StreamUpgrade>>) -> Self {
        self.upgrades.extend(upgrades);
        self
    }

    pub fn transport_name(&self) -> &'static str {
        self.transport.transport_name()
    }

    pub fn protocol_name(&self) -> &'static str {
        self.protocol.protocol_name()
    }
}

impl Inbound for ComposedInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "composed"
    }

    fn run<'a>(&'a self, shutdown: ShutdownSignal) -> BoxFuture<'a, Result<()>> {
        let protocol: Arc<dyn StreamProtocol> = if self.upgrades.is_empty() {
            Arc::clone(&self.protocol)
        } else {
            Arc::new(
                LayeredProtocol::new(Arc::clone(&self.protocol))
                    .with_upgrades(self.upgrades.clone()),
            )
        };
        self.transport.serve(protocol, shutdown)
    }
}

/// Builder / container for assembling and launching multiple pluggable [`Inbound`]s.
#[derive(Default)]
pub struct Runtime {
    inbounds: BTreeMap<String, Arc<dyn Inbound>>,
}

impl Runtime {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an [`Inbound`] by its unique tag.
    pub fn add_inbound<I: Inbound>(&mut self, inbound: I) -> Result<&mut Self> {
        self.add_arc_inbound(Arc::new(inbound))
    }

    /// Registers an `Arc<dyn Inbound>` by its unique tag.
    pub fn add_arc_inbound(&mut self, inbound: Arc<dyn Inbound>) -> Result<&mut Self> {
        let tag = inbound.tag().to_owned();
        if tag.is_empty() {
            return Err(Error::InvalidConfig("inbound tag must not be empty".into()));
        }
        if self.inbounds.contains_key(&tag) {
            return Err(Error::DuplicateInbound(tag));
        }
        self.inbounds.insert(tag, inbound);
        Ok(self)
    }

    /// Convenience builder method that accepts any [`Inbound`].
    pub fn with_inbound<I: Inbound>(mut self, inbound: I) -> Result<Self> {
        self.add_inbound(inbound)?;
        Ok(self)
    }

    pub fn tags(&self) -> Vec<String> {
        self.inbounds.keys().cloned().collect()
    }

    /// Starts all registered inbounds on the current Tokio runtime and returns a
    /// [`RuntimeHandle`] supporting graceful shutdown and dynamic hot-plugging.
    pub fn start(self) -> RuntimeHandle {
        let (global_tx, _global_rx) = ShutdownSignal::channel();
        let (error_tx, _error_rx) = watch::channel::<Option<(String, String)>>(None);
        let mut tasks = BTreeMap::new();
        for (tag, inbound) in self.inbounds {
            let entry = spawn_inbound_task(inbound, &global_tx, &error_tx);
            tasks.insert(tag, entry);
        }
        RuntimeHandle {
            global_shutdown: global_tx,
            fatal_error: error_tx,
            tasks: Arc::new(Mutex::new(tasks)),
        }
    }
}

struct RunningInbound {
    kind: &'static str,
    stop_tx: watch::Sender<bool>,
    exit_error: Arc<std::sync::Mutex<Option<String>>>,
    handle: JoinHandle<Result<()>>,
}

fn spawn_inbound_task(
    inbound: Arc<dyn Inbound>,
    global_shutdown: &watch::Sender<bool>,
    fatal_error: &watch::Sender<Option<(String, String)>>,
) -> RunningInbound {
    let kind = inbound.kind();
    let tag = inbound.tag().to_owned();
    let (stop_tx, mut local_sig) = ShutdownSignal::channel();
    let mut global_sig = ShutdownSignal::from_receiver(global_shutdown.subscribe());

    // Combine global shutdown and per-inbound stop into a single signal for the inbound.
    // Also exit cleanly if the inbound finishes early and drops `combined_sig`.
    let (combined_tx, combined_sig) = ShutdownSignal::channel();
    tokio::spawn(async move {
        tokio::select! {
            _ = global_sig.cancelled() => {
                let _ = combined_tx.send(true);
            }
            _ = local_sig.cancelled() => {
                let _ = combined_tx.send(true);
            }
            _ = combined_tx.closed() => {}
        }
    });

    let exit_error = Arc::new(std::sync::Mutex::new(None));
    let exit_error_task = Arc::clone(&exit_error);
    let fatal_error_task = fatal_error.clone();
    let handle = tokio::spawn(async move {
        struct PanicGuard {
            tag: String,
            exit_error: Arc<std::sync::Mutex<Option<String>>>,
            fatal_error: watch::Sender<Option<(String, String)>>,
            armed: bool,
        }
        impl Drop for PanicGuard {
            fn drop(&mut self) {
                if self.armed && std::thread::panicking() {
                    let msg = format!("inbound '{}' task panicked", self.tag);
                    *self.exit_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg.clone());
                    self.fatal_error.send_if_modified(|slot| {
                        if slot.is_none() {
                            *slot = Some((self.tag.clone(), msg));
                            true
                        } else {
                            false
                        }
                    });
                }
            }
        }

        let mut guard = PanicGuard {
            tag: tag.clone(),
            exit_error: Arc::clone(&exit_error_task),
            fatal_error: fatal_error_task.clone(),
            armed: true,
        };
        let res = inbound
            .run(combined_sig)
            .await
            .map_err(|err| Error::inbound(tag.clone(), err));
        guard.armed = false;
        if let Err(ref err) = res {
            let msg = err.to_string();
            *exit_error_task.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg.clone());
            fatal_error_task.send_if_modified(|slot| {
                if slot.is_none() {
                    *slot = Some((tag, msg));
                    true
                } else {
                    false
                }
            });
        }
        res
    });

    RunningInbound {
        kind,
        stop_tx,
        exit_error,
        handle,
    }
}

/// Handle to a running [`Runtime`] supporting hot-plugging and graceful shutdown.
#[derive(Clone)]
pub struct RuntimeHandle {
    global_shutdown: watch::Sender<bool>,
    fatal_error: watch::Sender<Option<(String, String)>>,
    tasks: Arc<Mutex<BTreeMap<String, RunningInbound>>>,
}

impl RuntimeHandle {
    /// Dynamically mounts and starts a new [`Inbound`] while the runtime is live.
    pub async fn spawn_inbound<I: Inbound>(&self, inbound: I) -> Result<()> {
        self.spawn_arc_inbound(Arc::new(inbound)).await
    }

    /// Dynamically mounts and starts an `Arc<dyn Inbound>` while the runtime is live.
    ///
    /// Fails if global shutdown has already been triggered or if a live inbound
    /// with the same tag is still running. Finished (exited/failed) entries with
    /// the same tag are automatically reaped before mounting the replacement.
    pub async fn spawn_arc_inbound(&self, inbound: Arc<dyn Inbound>) -> Result<()> {
        if *self.global_shutdown.borrow() {
            return Err(Error::InvalidConfig("runtime is shutting down".into()));
        }
        let tag = inbound.tag().to_owned();
        if tag.is_empty() {
            return Err(Error::InvalidConfig("inbound tag must not be empty".into()));
        }
        let mut tasks = self.tasks.lock().await;
        if *self.global_shutdown.borrow() {
            return Err(Error::InvalidConfig("runtime is shutting down".into()));
        }
        if let Some(existing) = tasks.get(&tag) {
            if existing.handle.is_finished() {
                tasks.remove(&tag);
            } else {
                return Err(Error::DuplicateInbound(tag));
            }
        }
        let entry = spawn_inbound_task(inbound, &self.global_shutdown, &self.fatal_error);
        tasks.insert(tag, entry);
        Ok(())
    }

    /// Gracefully stops and removes a single inbound by tag without affecting other inbounds.
    pub async fn stop_inbound(&self, tag: &str) -> Result<()> {
        let entry = {
            let mut tasks = self.tasks.lock().await;
            tasks
                .remove(tag)
                .ok_or_else(|| Error::InboundNotFound(tag.to_owned()))?
        };
        let _ = entry.stop_tx.send(true);
        match entry.handle.await {
            Ok(res) => res,
            Err(join_err) => Err(Error::inbound(tag, join_err)),
        }
    }

    /// Lists currently running `(tag, kind)` pairs (excluding tasks that have already exited).
    pub async fn active_inbounds(&self) -> Vec<(String, &'static str)> {
        let tasks = self.tasks.lock().await;
        tasks
            .iter()
            .filter(|(_, entry)| !entry.handle.is_finished())
            .map(|(tag, entry)| (tag.clone(), entry.kind))
            .collect()
    }

    /// Returns the captured exit error message for a failed inbound task, if any.
    pub async fn inbound_error(&self, tag: &str) -> Option<String> {
        let tasks = self.tasks.lock().await;
        tasks.get(tag).and_then(|entry| {
            entry
                .exit_error
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        })
    }

    /// Waits until any inbound task exits with an error, or returns `None` if
    /// global shutdown is triggered first.
    pub async fn wait_for_error(&self) -> Option<(String, String)> {
        let mut err_rx = self.fatal_error.subscribe();
        let mut shutdown_sig = ShutdownSignal::from_receiver(self.global_shutdown.subscribe());
        loop {
            if let Some(err) = err_rx.borrow_and_update().clone() {
                return Some(err);
            }
            tokio::select! {
                _ = shutdown_sig.cancelled() => return None,
                changed = err_rx.changed() => {
                    if changed.is_err() {
                        return None;
                    }
                }
            }
        }
    }

    /// Signals every running inbound to shut down cooperatively.
    pub fn trigger_shutdown(&self) {
        self.global_shutdown.send_replace(true);
    }

    /// Triggers shutdown and waits for every running inbound task to exit cleanly.
    pub async fn shutdown(self) -> Result<()> {
        self.trigger_shutdown();
        let drained: Vec<(String, RunningInbound)> = {
            let mut tasks = self.tasks.lock().await;
            std::mem::take(&mut *tasks).into_iter().collect()
        };
        let mut first_err: Option<Error> = None;
        for (tag, entry) in drained {
            let _ = entry.stop_tx.send(true);
            let outcome = match entry.handle.await {
                Ok(res) => res,
                Err(join_err) => Err(Error::inbound(tag, join_err)),
            };
            if let Err(err) = outcome
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}
