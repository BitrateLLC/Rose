//! Control-plane JSON wire protocol schema shared between Rose Agent and Panel.

use crate::error::{Error, Result};
use crate::host::{HostInfo, SystemStats};
use crate::json::{self, obj, JsonValue};
use crate::telemetry::NodeMetricsDelta;
use crate::traits::ControlEvent;
use std::collections::BTreeMap;

/// Full list of proxy protocols supported by `rose-agent`.
pub const SUPPORTED_PROTOCOLS: &[&str] = &[
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "snell",
    "snell-v6",
    "socks",
    "http",
    "mixed",
    "dokodemo",
    "anytls",
    "naive",
    "hysteria",
    "hysteria2",
    "tuic",
    "masque",
];

/// Full list of transports supported by `rose-agent`.
pub const SUPPORTED_TRANSPORTS: &[&str] = &[
    "tcp",
    "ws",
    "grpc",
    "xhttp",
    "httpupgrade",
    "h2",
    "quic",
    "mkcp",
    "obfs",
    "shadowtls",
];

/// Desired configuration for a single managed proxy node.
#[derive(Clone, Debug, PartialEq)]
pub struct NodeSpec {
    pub node_id: u64,
    pub tag: String,
    pub raw: BTreeMap<String, JsonValue>,
    /// Canonical JSON fingerprint of all fields EXCEPT `users`, enabling O(1)
    /// detection of user-only updates (zero-downtime `update_users`) vs structural changes.
    pub structural_fingerprint: String,
    pub users: Vec<JsonValue>,
}

impl NodeSpec {
    pub fn from_json(val: &JsonValue, path: &str) -> Result<Self> {
        let map = val
            .as_object()
            .ok_or_else(|| Error::Config(format!("{path}: expected JSON object")))?;
        let node_id = map
            .get("node_id")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| Error::Config(format!("{path}.node_id is required (u64)")))?;
        let tag = map
            .get("tag")
            .and_then(JsonValue::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("node-{node_id}"));

        let users = match map.get("users") {
            None | Some(JsonValue::Null) => Vec::new(),
            Some(v) => v
                .as_array()
                .ok_or_else(|| Error::Config(format!("{path}.users: expected JSON array")))?
                .to_vec(),
        };

        // Compute structural fingerprint excluding `users`.
        let mut structural = map.clone();
        structural.remove("users");
        let structural_fingerprint = JsonValue::Object(structural).to_json_string();

        Ok(Self {
            node_id,
            tag,
            raw: map.clone(),
            structural_fingerprint,
            users,
        })
    }

    pub fn with_users(&self, users: Vec<JsonValue>) -> Self {
        let mut raw = self.raw.clone();
        raw.insert("users".to_owned(), JsonValue::Array(users.clone()));
        Self {
            node_id: self.node_id,
            tag: self.tag.clone(),
            raw,
            structural_fingerprint: self.structural_fingerprint.clone(),
            users,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::Object(self.raw.clone())
    }
}

/// Complete desired state of all nodes and routing rules assigned to this Rose machine.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DesiredState {
    pub revision: u64,
    pub routing: Option<JsonValue>,
    pub nodes: Vec<NodeSpec>,
}

impl DesiredState {
    pub fn from_json(val: &JsonValue) -> Result<Self> {
        let map = val
            .as_object()
            .ok_or_else(|| Error::Config("desired state must be a JSON object".into()))?;
        let revision = map.get("revision").and_then(JsonValue::as_u64).unwrap_or(0);
        let routing = map
            .get("routing")
            .filter(|v| !matches!(v, JsonValue::Null))
            .cloned();
        let nodes_val = map
            .get("nodes")
            .ok_or_else(|| Error::Config("desired state missing 'nodes' array".into()))?;
        let nodes_arr = nodes_val
            .as_array()
            .ok_or_else(|| Error::Config("'nodes' must be a JSON array".into()))?;
        let mut nodes = Vec::with_capacity(nodes_arr.len());
        for (i, item) in nodes_arr.iter().enumerate() {
            nodes.push(NodeSpec::from_json(item, &format!("nodes[{i}]"))?);
        }
        Ok(Self {
            revision,
            routing,
            nodes,
        })
    }

    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("revision".to_owned(), JsonValue::UInt(self.revision));
        if let Some(routing) = &self.routing {
            map.insert("routing".to_owned(), routing.clone());
        }
        map.insert(
            "nodes".to_owned(),
            JsonValue::Array(self.nodes.iter().map(NodeSpec::to_json).collect()),
        );
        JsonValue::Object(map)
    }
}

/// Outbound messages sent from Rose Agent to the Panel.
#[derive(Clone, Debug)]
pub enum AgentMessage {
    Hello {
        machine_id: String,
        boot_id: String,
        version: String,
        current_revision: u64,
        os: &'static str,
        arch: &'static str,
        host_info: HostInfo,
    },
    ReportMetrics {
        batch_id: u64,
        boot_id: String,
        timestamp: u64,
        current_revision: u64,
        system: SystemStats,
        nodes: Vec<NodeMetricsDelta>,
    },
}

impl AgentMessage {
    pub fn to_json_string(&self) -> String {
        match self {
            Self::Hello {
                machine_id,
                boot_id,
                version,
                current_revision,
                os,
                arch,
                host_info,
            } => {
                let mut hi = BTreeMap::new();
                hi.insert("os".to_owned(), JsonValue::String(host_info.os.into()));
                hi.insert("arch".to_owned(), JsonValue::String(host_info.arch.into()));
                hi.insert(
                    "cpu_cores".to_owned(),
                    JsonValue::UInt(host_info.cpu_cores as u64),
                );
                if let Some(os_name) = &host_info.os_name {
                    hi.insert("os_name".to_owned(), JsonValue::String(os_name.clone()));
                }
                if let Some(kernel) = &host_info.kernel_version {
                    hi.insert(
                        "kernel_version".to_owned(),
                        JsonValue::String(kernel.clone()),
                    );
                }
                if let Some(cpu_model) = &host_info.cpu_model {
                    hi.insert("cpu_model".to_owned(), JsonValue::String(cpu_model.clone()));
                }
                if let Some(virt) = &host_info.virtualization {
                    hi.insert("virtualization".to_owned(), JsonValue::String(virt.clone()));
                }
                if let Some(tcp_cc) = &host_info.tcp_cc {
                    hi.insert("tcp_cc".to_owned(), JsonValue::String(tcp_cc.clone()));
                }
                if let Some(ipv4) = &host_info.ipv4 {
                    hi.insert("ipv4".to_owned(), JsonValue::String(ipv4.clone()));
                }
                if let Some(ipv6) = &host_info.ipv6 {
                    hi.insert("ipv6".to_owned(), JsonValue::String(ipv6.clone()));
                }
                if let Some(v) = host_info.mem_total_bytes {
                    hi.insert("mem_total_bytes".to_owned(), JsonValue::UInt(v));
                }
                if let Some(v) = host_info.swap_total_bytes {
                    hi.insert("swap_total_bytes".to_owned(), JsonValue::UInt(v));
                }
                if let Some(v) = host_info.disk_total_bytes {
                    hi.insert("disk_total_bytes".to_owned(), JsonValue::UInt(v));
                }

                obj([
                    ("type", JsonValue::String("hello".into())),
                    ("machine_id", JsonValue::String(machine_id.clone())),
                    ("boot_id", JsonValue::String(boot_id.clone())),
                    ("version", JsonValue::String(version.clone())),
                    ("current_revision", JsonValue::UInt(*current_revision)),
                    ("os", JsonValue::String((*os).into())),
                    ("arch", JsonValue::String((*arch).into())),
                    ("host_info", JsonValue::Object(hi)),
                    (
                        "protocols",
                        JsonValue::Array(
                            SUPPORTED_PROTOCOLS
                                .iter()
                                .map(|p| JsonValue::String((*p).into()))
                                .collect(),
                        ),
                    ),
                    (
                        "transports",
                        JsonValue::Array(
                            SUPPORTED_TRANSPORTS
                                .iter()
                                .map(|t| JsonValue::String((*t).into()))
                                .collect(),
                        ),
                    ),
                ])
                .to_json_string()
            }

            Self::ReportMetrics {
                batch_id,
                boot_id,
                timestamp,
                current_revision,
                system,
                nodes,
            } => {
                let mut sys_map = BTreeMap::new();
                sys_map.insert("uptime_secs".to_owned(), JsonValue::UInt(system.uptime_secs));
                if let Some(v) = system.host_uptime_secs {
                    sys_map.insert("host_uptime_secs".to_owned(), JsonValue::UInt(v));
                }
                sys_map.insert("os".to_owned(), JsonValue::String(system.os.into()));
                sys_map.insert("arch".to_owned(), JsonValue::String(system.arch.into()));
                if let Some(v) = system.cpu_percent {
                    sys_map.insert("cpu_percent".to_owned(), JsonValue::Float(v));
                }
                if let Some(load) = system.load_1m {
                    sys_map.insert("load_1m".to_owned(), JsonValue::Float(load));
                }
                if let Some(load) = system.load_5m {
                    sys_map.insert("load_5m".to_owned(), JsonValue::Float(load));
                }
                if let Some(load) = system.load_15m {
                    sys_map.insert("load_15m".to_owned(), JsonValue::Float(load));
                }
                if let Some(v) = system.processes {
                    sys_map.insert("processes".to_owned(), JsonValue::UInt(v as u64));
                }
                if let Some(mem_t) = system.mem_total_kb {
                    sys_map.insert("mem_total_kb".to_owned(), JsonValue::UInt(mem_t));
                }
                if let Some(mem_a) = system.mem_avail_kb {
                    sys_map.insert("mem_avail_kb".to_owned(), JsonValue::UInt(mem_a));
                }
                if let Some(v) = system.mem_total_bytes {
                    sys_map.insert("mem_total_bytes".to_owned(), JsonValue::UInt(v));
                }
                if let Some(v) = system.mem_used_bytes {
                    sys_map.insert("mem_used_bytes".to_owned(), JsonValue::UInt(v));
                }
                if let Some(v) = system.swap_total_bytes {
                    sys_map.insert("swap_total_bytes".to_owned(), JsonValue::UInt(v));
                }
                if let Some(v) = system.swap_used_bytes {
                    sys_map.insert("swap_used_bytes".to_owned(), JsonValue::UInt(v));
                }
                if let Some(v) = system.disk_total_bytes {
                    sys_map.insert("disk_total_bytes".to_owned(), JsonValue::UInt(v));
                }
                if let Some(v) = system.disk_used_bytes {
                    sys_map.insert("disk_used_bytes".to_owned(), JsonValue::UInt(v));
                }
                if let Some(v) = system.net_rx_bps {
                    sys_map.insert("net_rx_bps".to_owned(), JsonValue::UInt(v));
                }
                if let Some(v) = system.net_tx_bps {
                    sys_map.insert("net_tx_bps".to_owned(), JsonValue::UInt(v));
                }
                if let Some(v) = system.net_total_rx_bytes {
                    sys_map.insert("net_total_rx_bytes".to_owned(), JsonValue::UInt(v));
                }
                if let Some(v) = system.net_total_tx_bytes {
                    sys_map.insert("net_total_tx_bytes".to_owned(), JsonValue::UInt(v));
                }
                if let Some(v) = system.tcp_conns {
                    sys_map.insert("tcp_conns".to_owned(), JsonValue::UInt(v));
                }
                if let Some(v) = system.udp_conns {
                    sys_map.insert("udp_conns".to_owned(), JsonValue::UInt(v));
                }

                let node_vals: Vec<JsonValue> = nodes
                    .iter()
                    .map(|n| {
                        let mut nm = BTreeMap::new();
                        nm.insert("node_id".to_owned(), JsonValue::UInt(n.node_id));
                        nm.insert("tag".to_owned(), JsonValue::String(n.tag.clone()));
                        nm.insert("status".to_owned(), JsonValue::String(n.status.clone()));
                        if let Some(err) = &n.error {
                            nm.insert("error".to_owned(), JsonValue::String(err.clone()));
                        }
                        nm.insert("total_up".to_owned(), JsonValue::UInt(n.total_up));
                        nm.insert("total_down".to_owned(), JsonValue::UInt(n.total_down));
                        nm.insert(
                            "active_conns".to_owned(),
                            JsonValue::UInt(n.active_conns as u64),
                        );
                        nm.insert("total_conns".to_owned(), JsonValue::UInt(n.total_conns));
                        let user_vals: Vec<JsonValue> = n
                            .users
                            .iter()
                            .map(|u| {
                                obj([
                                    ("user", JsonValue::String(u.user.clone())),
                                    ("up", JsonValue::UInt(u.up)),
                                    ("down", JsonValue::UInt(u.down)),
                                    ("active_conns", JsonValue::UInt(u.active_conns as u64)),
                                    (
                                        "online_ips",
                                        JsonValue::Array(
                                            u.online_ips
                                                .iter()
                                                .map(|ip| JsonValue::String(ip.clone()))
                                                .collect(),
                                        ),
                                    ),
                                ])
                            })
                            .collect();
                        nm.insert("users".to_owned(), JsonValue::Array(user_vals));
                        JsonValue::Object(nm)
                    })
                    .collect();

                obj([
                    ("type", JsonValue::String("report_metrics".into())),
                    ("batch_id", JsonValue::UInt(*batch_id)),
                    ("boot_id", JsonValue::String(boot_id.clone())),
                    ("timestamp", JsonValue::UInt(*timestamp)),
                    ("current_revision", JsonValue::UInt(*current_revision)),
                    ("system", JsonValue::Object(sys_map)),
                    ("nodes", JsonValue::Array(node_vals)),
                ])
                .to_json_string()
            }
        }
    }
}

/// Parses an inbound JSON text message from the Panel into a [`ControlEvent`].
pub fn parse_control_event(text: &str) -> Result<ControlEvent> {
    let val = json::parse(text).map_err(|e| Error::Protocol(e.to_string()))?;
    let map = val
        .as_object()
        .ok_or_else(|| Error::Protocol("panel message must be a JSON object".into()))?;
    let msg_type = map
        .get("type")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| Error::Protocol("panel message missing string 'type'".into()))?;

    match msg_type {
        "sync_nodes" => Ok(ControlEvent::SyncDesiredState(DesiredState::from_json(&val)?)),
        "update_users" => {
            let node_id = map
                .get("node_id")
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| Error::Protocol("update_users missing u64 'node_id'".into()))?;
            let users = map
                .get("users")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| Error::Protocol("update_users missing array 'users'".into()))?
                .to_vec();
            Ok(ControlEvent::UpdateNodeUsers { node_id, users })
        }
        "update_routing" => {
            let routing = map
                .get("routing")
                .cloned()
                .ok_or_else(|| Error::Protocol("update_routing missing 'routing'".into()))?;
            Ok(ControlEvent::UpdateRouting { routing })
        }
        "ack" => {
            let batch_id = map
                .get("batch_id")
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| Error::Protocol("ack missing u64 'batch_id'".into()))?;
            Ok(ControlEvent::Ack { batch_id })
        }
        "force_report" => Ok(ControlEvent::ForceReport),
        other => Err(Error::Protocol(format!("unknown panel message type '{other}'"))),
    }
}
