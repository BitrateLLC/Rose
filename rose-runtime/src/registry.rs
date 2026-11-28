use crate::{
    ComposedInbound, Error, LayeredProtocol, Result, StreamProtocol, StreamTransport, StreamUpgrade,
};
use rose_core::Dialer;
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

/// Dynamic plugin registry for composing transports, upgrades, protocols, and dialers by name.
///
/// Plugins can be registered at startup or at runtime, and combined into runnable
/// [`ComposedInbound`] instances without compile-time coupling between crates.
#[derive(Clone, Default)]
pub struct Registry {
    inner: Arc<RwLock<RegistryInner>>,
}

#[derive(Default)]
struct RegistryInner {
    protocols: BTreeMap<String, Arc<dyn StreamProtocol>>,
    upgrades: BTreeMap<String, Arc<dyn StreamUpgrade>>,
    transports: BTreeMap<String, Arc<dyn StreamTransport>>,
    dialers: BTreeMap<String, Arc<dyn Dialer>>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a named [`StreamProtocol`] plugin. Fails if `name` is already registered.
    pub fn register_protocol(
        &self,
        name: impl Into<String>,
        protocol: Arc<dyn StreamProtocol>,
    ) -> Result<()> {
        let name = name.into();
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if inner.protocols.contains_key(&name) {
            return Err(Error::DuplicatePlugin {
                kind: "protocol",
                name,
            });
        }
        inner.protocols.insert(name, protocol);
        Ok(())
    }

    /// Registers or replaces a named [`StreamProtocol`] plugin.
    pub fn replace_protocol(
        &self,
        name: impl Into<String>,
        protocol: Arc<dyn StreamProtocol>,
    ) -> Option<Arc<dyn StreamProtocol>> {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.protocols.insert(name.into(), protocol)
    }

    pub fn protocol(&self, name: &str) -> Result<Arc<dyn StreamProtocol>> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner
            .protocols
            .get(name)
            .cloned()
            .ok_or_else(|| Error::PluginNotFound {
                kind: "protocol",
                name: name.to_owned(),
            })
    }

    pub fn protocol_names(&self) -> Vec<String> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.protocols.keys().cloned().collect()
    }

    /// Registers a named [`StreamUpgrade`] middleware plugin.
    pub fn register_upgrade(
        &self,
        name: impl Into<String>,
        upgrade: Arc<dyn StreamUpgrade>,
    ) -> Result<()> {
        let name = name.into();
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if inner.upgrades.contains_key(&name) {
            return Err(Error::DuplicatePlugin {
                kind: "upgrade",
                name,
            });
        }
        inner.upgrades.insert(name, upgrade);
        Ok(())
    }

    pub fn upgrade(&self, name: &str) -> Result<Arc<dyn StreamUpgrade>> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner
            .upgrades
            .get(name)
            .cloned()
            .ok_or_else(|| Error::PluginNotFound {
                kind: "upgrade",
                name: name.to_owned(),
            })
    }

    pub fn upgrade_names(&self) -> Vec<String> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.upgrades.keys().cloned().collect()
    }

    /// Registers a named [`StreamTransport`] plugin.
    pub fn register_transport(
        &self,
        name: impl Into<String>,
        transport: Arc<dyn StreamTransport>,
    ) -> Result<()> {
        let name = name.into();
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if inner.transports.contains_key(&name) {
            return Err(Error::DuplicatePlugin {
                kind: "transport",
                name,
            });
        }
        inner.transports.insert(name, transport);
        Ok(())
    }

    pub fn transport(&self, name: &str) -> Result<Arc<dyn StreamTransport>> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner
            .transports
            .get(name)
            .cloned()
            .ok_or_else(|| Error::PluginNotFound {
                kind: "transport",
                name: name.to_owned(),
            })
    }

    pub fn transport_names(&self) -> Vec<String> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.transports.keys().cloned().collect()
    }

    /// Registers a named outbound [`Dialer`] plugin.
    pub fn register_dialer(
        &self,
        name: impl Into<String>,
        dialer: Arc<dyn Dialer>,
    ) -> Result<()> {
        let name = name.into();
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if inner.dialers.contains_key(&name) {
            return Err(Error::DuplicatePlugin {
                kind: "dialer",
                name,
            });
        }
        inner.dialers.insert(name, dialer);
        Ok(())
    }

    pub fn dialer(&self, name: &str) -> Result<Arc<dyn Dialer>> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner
            .dialers
            .get(name)
            .cloned()
            .ok_or_else(|| Error::PluginNotFound {
                kind: "dialer",
                name: name.to_owned(),
            })
    }

    pub fn dialer_names(&self) -> Vec<String> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.dialers.keys().cloned().collect()
    }

    /// Composes a [`ComposedInbound`] dynamically from registered plugin names:
    /// `transport -> upgrades[0] -> upgrades[1] -> ... -> protocol`.
    pub fn compose(
        &self,
        tag: impl Into<String>,
        transport_name: &str,
        upgrade_names: &[&str],
        protocol_name: &str,
    ) -> Result<ComposedInbound> {
        let transport = self.transport(transport_name)?;
        let protocol = self.protocol(protocol_name)?;
        if upgrade_names.is_empty() {
            return Ok(ComposedInbound::new(tag, transport, protocol));
        }
        let mut upgrades = Vec::with_capacity(upgrade_names.len());
        for &name in upgrade_names {
            upgrades.push(self.upgrade(name)?);
        }
        let layered = Arc::new(LayeredProtocol::new(protocol).with_upgrades(upgrades));
        Ok(ComposedInbound::new(tag, transport, layered))
    }
}
