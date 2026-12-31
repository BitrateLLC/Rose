//! Dynamic builder translating [`NodeSpec`] JSON into live `rose-runtime` [`Inbound`]s,
//! zero-downtime user updaters, and per-node [`NodeAccountingDialer`] instrumentation.

use crate::error::{Error, Result};
use crate::json::JsonValue;
use crate::protocol::NodeSpec;
use crate::telemetry::{NodeAccountingDialer, NodeMetrics, UserPolicy};
use rose_core::{
    Address, BoxFuture, DefaultDialer, Dialer, Endpoint, RealityConfig, TlsConfig, Uuid,
};
use rose_runtime::inbounds::{
    DokodemoUdpInbound, Hysteria2Inbound, HysteriaInbound, MasqueInbound, ShadowsocksUdpInbound,
    TuicInbound,
};
use rose_runtime::protocols::{
    AnyTlsProtocol, DokodemoProtocol, HttpProtocol, MixedProtocol, NaiveProtocol,
    ShadowsocksProtocol, SnellProtocol, SnellV6Protocol, SocksProtocol, TrojanProtocol,
    VlessProtocol, VmessProtocol,
};
use rose_runtime::transports::{
    GrpcTransport, H2Transport, HttpUpgradeTransport, MkcpTransport, ObfsTransport, QuicTransport,
    ShadowTlsTransport, WsTransport, XhttpTransport,
};
use rose_runtime::{
    AllOfRule, CidrRule, ComposedInbound, DomainStrategy, DomainSuffixRule, ExactHostRule, Inbound,
    PortRule,
    RouterDialer, ShutdownSignal, StreamProtocol, StreamTransport, TcpTransport, UserRule,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Callback invoking a concrete protocol server's atomic `update_users` method
/// alongside updating [`NodeMetrics`] user policies (speed limit & device limit).
pub type UserUpdater = Arc<dyn Fn(&[JsonValue]) -> Result<()> + Send + Sync>;

/// Fully constructed node ready to be mounted into a running [`RuntimeHandle`](rose_runtime::RuntimeHandle).
pub struct BuiltNode {
    pub node_id: u64,
    pub tag: String,
    pub inbound_tags: Vec<String>,
    pub inbounds: Vec<Arc<dyn Inbound>>,
    pub metrics: Arc<NodeMetrics>,
    pub updater: Option<UserUpdater>,
    pub structural_fingerprint: String,
}

/// Direct VLESS inbound preserving zero-copy Vision (`xtls-rprx-vision`) splicing.
struct DirectVlessInbound {
    tag: String,
    server: rose_vless::VlessServer,
}

impl Inbound for DirectVlessInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "vless-direct"
    }

    fn run<'a>(&'a self, mut shutdown: ShutdownSignal) -> BoxFuture<'a, rose_runtime::Result<()>> {
        Box::pin(async move {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => Ok(()),
                res = self.server.run() => res.map_err(|e| rose_runtime::Error::inbound(&self.tag, e)),
            }
        })
    }
}

/// What a node's users may not reach unless the panel sets `"block_private": false`: the
/// host itself, its network (cloud metadata included), and SMTP.
const PRIVATE_NETWORKS: [&str; 15] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];
const SMTP_PORT: u16 = 25;

/// The routers made from one panel `routing` object.
pub struct Routing {
    /// For destinations that users choose.
    pub users: RouterDialer,
    /// For destinations that the administrator wrote into a node, which may be private.
    pub fixed: RouterDialer,
}

impl Default for Routing {
    fn default() -> Self {
        let timeout = Some(DEFAULT_CONNECT_TIMEOUT);
        Self {
            users: RouterDialer::new(block_private(timeout)),
            fixed: RouterDialer::new(Arc::new(DefaultDialer::new(timeout))),
        }
    }
}

/// Dials anything but [`PRIVATE_NETWORKS`] and SMTP. A router of its own behind the panel's
/// rules, so that it looks domains up whatever `domain_strategy` those use.
fn block_private(connect_timeout: Option<Duration>) -> Arc<dyn Dialer> {
    let guard = RouterDialer::new(Arc::new(DefaultDialer::new(connect_timeout)))
        .with_dial_timeout(connect_timeout)
        .with_domain_strategy(DomainStrategy::IpIfNonMatch)
        .reject(PortRule::exact(SMTP_PORT));
    Arc::new(PRIVATE_NETWORKS.iter().fold(guard, |guard, cidr| {
        guard.reject(CidrRule::parse(cidr).expect("a valid CIDR"))
    }))
}

/// Builds the routers for a panel `routing` JSON object.
pub fn build_routing(val: &JsonValue) -> Result<Routing> {
    let obj = expect_object(val, "routing")?;
    let connect_timeout = opt_u64(obj, "connect_timeout_secs", "routing")?
        .map(Duration::from_secs)
        .or(Some(DEFAULT_CONNECT_TIMEOUT));
    let direct = || Arc::new(DefaultDialer::new(connect_timeout));
    let outbound = if opt_bool(obj, "block_private", "routing")?.unwrap_or(true) {
        block_private(connect_timeout)
    } else {
        direct()
    };
    Ok(Routing {
        users: build_router(obj, outbound, connect_timeout)?,
        fixed: build_router(obj, direct(), connect_timeout)?,
    })
}

/// Whether the administrator chose where this node's connections go.
pub(crate) fn has_fixed_target(spec: &NodeSpec) -> bool {
    let text = |key| spec.raw.get(key).and_then(JsonValue::as_str);
    text("type").is_some_and(|t| t.eq_ignore_ascii_case("dokodemo")) && text("target").is_some()
}

/// Puts the panel's rules in front of `outbound`.
fn build_router(
    obj: &BTreeMap<String, JsonValue>,
    outbound: Arc<dyn Dialer>,
    connect_timeout: Option<Duration>,
) -> Result<RouterDialer> {
    let path = "routing";
    let mut router = RouterDialer::new(outbound).with_dial_timeout(connect_timeout);
    if let Some(ds) = opt_str(obj, "domain_strategy", path)? {
        let strategy = DomainStrategy::parse(ds)
            .map_err(|e| Error::Config(format!("{path}.domain_strategy: {e}")))?;
        router = router.with_domain_strategy(strategy);
    }

    if let Some(rules_val) = obj.get("rules") {
        let rules = expect_array(rules_val, "routing.rules")?;
        for (idx, rule_val) in rules.iter().enumerate() {
            let rpath = format!("routing.rules[{idx}]");
            let robj = expect_object(rule_val, &rpath)?;
            let action = opt_str(robj, "action", &rpath)?.unwrap_or("reject");
            if !action.eq_ignore_ascii_case("reject") {
                return Err(Error::Config(format!(
                    "{rpath}.action: unsupported action '{action}'"
                )));
            }
            // All matchers in one rule object are combined with logical AND
            // (Xray-compatible), e.g. `{cidr: 10.0.0.0/8, port: 22}` rejects only 10/8:22.
            let mut all_of = AllOfRule::new();
            let mut matched_any = false;
            if let Some(cidr) = opt_str(robj, "cidr", &rpath)? {
                let rule =
                    CidrRule::parse(cidr).map_err(|e| Error::Config(format!("{rpath}.cidr: {e}")))?;
                all_of.push(rule);
                matched_any = true;
            }
            if let Some(suffix) = opt_str(robj, "domain_suffix", &rpath)? {
                all_of.push(DomainSuffixRule::new(suffix));
                matched_any = true;
            }
            if let Some(host) = opt_str(robj, "host", &rpath)? {
                all_of.push(ExactHostRule::new(host));
                matched_any = true;
            }
            if let Some(port) = opt_u16(robj, "port", &rpath)? {
                all_of.push(PortRule::exact(port));
                matched_any = true;
            }
            if let Some(range_val) = robj.get("port_range") {
                let arr = expect_array(range_val, &format!("{rpath}.port_range"))?;
                if arr.len() != 2 {
                    return Err(Error::Config(format!("{rpath}.port_range must be [start, end]")));
                }
                let start = expect_u16(&arr[0], &format!("{rpath}.port_range[0]"))?;
                let end = expect_u16(&arr[1], &format!("{rpath}.port_range[1]"))?;
                all_of.push(PortRule::range(start, end));
                matched_any = true;
            }
            if let Some(user) = opt_str(robj, "user", &rpath)? {
                all_of.push(UserRule::new(user));
                matched_any = true;
            }
            if !matched_any {
                return Err(Error::Config(format!(
                    "{rpath}: specify at least one matcher"
                )));
            }
            router = router.reject(all_of);
        }
    }

    Ok(router)
}

/// Builds a [`BuiltNode`] from a panel [`NodeSpec`], wiring per-node traffic accounting,
/// per-user speed/device limits, and zero-downtime `update_users` support.
pub fn build_node(spec: &NodeSpec, base_dialer: Arc<dyn Dialer>) -> Result<BuiltNode> {
    let path = format!("node({})", spec.node_id);
    let obj = &spec.raw;
    let tag = spec.tag.clone();
    let proto_type = req_str(obj, "type", &path)?.to_ascii_lowercase();
    let listen_host = opt_str(obj, "listen", &path)?.unwrap_or("0.0.0.0");
    let listen_port = req_u16(obj, "port", &path)?;
    let listen = Endpoint::new(listen_host, listen_port);

    let metrics = Arc::new(NodeMetrics::new(spec.node_id, tag.clone()));
    apply_users_to_metrics(&metrics, &spec.users)?;
    let dialer: Arc<dyn Dialer> = Arc::new(NodeAccountingDialer::new(
        base_dialer,
        Arc::clone(&metrics),
    ));

    let mut tls = match obj.get("tls") {
        Some(v) if !matches!(v, JsonValue::Null) => Some(parse_tls(v, &format!("{path}.tls"))?),
        _ => None,
    };
    let mut reality = match obj.get("reality") {
        Some(v) if !matches!(v, JsonValue::Null) => {
            Some(parse_reality(v, &format!("{path}.reality"))?)
        }
        _ => None,
    };
    if tls.is_some() && reality.is_some() {
        return Err(Error::Config(format!(
            "{path}: cannot enable both 'tls' and 'reality'"
        )));
    }
    // NaiveProxy needs HTTP/2. The TLS layer belongs to the transport here, so the
    // naive server's own ALPN default never applies; offer the same list.
    if proto_type == "naive" {
        let default_alpn = || vec!["h2".to_owned(), "http/1.1".to_owned()];
        if let Some(t) = tls.as_mut().filter(|t| t.alpn.is_empty()) {
            t.alpn = default_alpn();
        }
        if let Some(r) = reality.as_mut().filter(|r| r.alpn.is_empty()) {
            r.alpn = default_alpn();
        }
    }

    let max_connections = opt_usize(obj, "max_connections", &path)?;
    let handshake_timeout = opt_u64(obj, "handshake_timeout_secs", &path)?
        .map(Duration::from_secs)
        .or(Some(Duration::from_secs(10)));

    // 1. Integrated QUIC protocols.
    match proto_type.as_str() {
        "hysteria" => {
            reject_transport(obj, &path, "hysteria")?;
            let tls_cfg =
                tls.ok_or_else(|| Error::Config(format!("{path}.tls is required for hysteria")))?;
            let mut cfg = rose_hysteria::ServerConfig::new(listen, tls_cfg);
            let users = parse_hysteria_users(&spec.users, &path)?;
            if !users.is_empty() {
                cfg = cfg.with_users(users);
            } else {
                cfg.allow_anonymous = opt_bool(obj, "allow_anonymous", &path)?.unwrap_or(false);
            }
            if let Some(obfs) = opt_str(obj, "obfs", &path)? {
                cfg = cfg.with_obfs(obfs);
            }
            if let Some(bps) = opt_u64(obj, "send_bps", &path)? {
                cfg = cfg.with_send_bps(bps);
            } else if let Some(up_mbps) = opt_u64(obj, "up_mbps", &path)? {
                cfg = cfg.with_send_bps(up_mbps.saturating_mul(125_000));
            }
            if let Some(bps) = opt_u64(obj, "recv_bps", &path)? {
                cfg = cfg.with_recv_bps(bps);
            } else if let Some(down_mbps) = opt_u64(obj, "down_mbps", &path)? {
                cfg = cfg.with_recv_bps(down_mbps.saturating_mul(125_000));
            }
            cfg.dialer = Some(dialer);
            if let Some(mc) = max_connections {
                cfg.max_connections = Some(mc);
            }
            let server = rose_hysteria::HysteriaServer::new(cfg)
                .map_err(|e| Error::Config(format!("{path}: {e}")))?;
            let updater_srv = server.clone();
            let updater_metrics = Arc::clone(&metrics);
            let updater_path = path.clone();
            let updater: UserUpdater = Arc::new(move |users_json| {
                let parsed = parse_hysteria_users(users_json, &updater_path)?;
                updater_srv
                    .update_users(parsed)
                    .map_err(|e| Error::Config(format!("{updater_path}: {e}")))?;
                apply_users_to_metrics(&updater_metrics, users_json)?;
                Ok(())
            });
            return Ok(BuiltNode {
                node_id: spec.node_id,
                tag: tag.clone(),
                inbound_tags: vec![tag.clone()],
                inbounds: vec![Arc::new(HysteriaInbound::new(tag, server))],
                metrics,
                updater: Some(updater),
                structural_fingerprint: spec.structural_fingerprint.clone(),
            });
        }
        "hysteria2" => {
            reject_transport(obj, &path, "hysteria2")?;
            let tls_cfg =
                tls.ok_or_else(|| Error::Config(format!("{path}.tls is required for hysteria2")))?;
            let users = parse_hysteria2_users(&spec.users, &path)?;
            let mut cfg = rose_hysteria2::ServerConfig::new(listen, users, tls_cfg);
            if let Some(sal) = opt_str(obj, "salamander", &path)? {
                cfg = cfg.with_salamander(sal);
            }
            if let Some(bps) = opt_u64(obj, "send_bps", &path)? {
                cfg = cfg.with_send_bps(bps);
            } else if let Some(up_mbps) = opt_u64(obj, "up_mbps", &path)? {
                cfg = cfg.with_send_bps(up_mbps.saturating_mul(125_000));
            }
            if let Some(bps) = opt_u64(obj, "recv_bps", &path)? {
                cfg = cfg.with_recv_bps(bps);
            } else if let Some(down_mbps) = opt_u64(obj, "down_mbps", &path)? {
                cfg = cfg.with_recv_bps(down_mbps.saturating_mul(125_000));
            }
            if let Some(ignore) = opt_bool(obj, "ignore_client_bandwidth", &path)? {
                cfg = cfg.with_ignore_client_bandwidth(ignore);
            }
            if let Some(auth_secs) = opt_u64(obj, "auth_timeout_secs", &path)? {
                cfg = cfg.with_auth_timeout(Duration::from_secs(auth_secs.max(1)));
            }
            if let Some(udp) = opt_bool(obj, "udp", &path)? {
                cfg = cfg.with_udp_enabled(udp);
            }
            let server = rose_hysteria2::Hysteria2Server::with_dialer(cfg, dialer)
                .map_err(|e| Error::Config(format!("{path}: {e}")))?;
            let updater_srv = server.clone();
            let updater_metrics = Arc::clone(&metrics);
            let updater_path = path.clone();
            let updater: UserUpdater = Arc::new(move |users_json| {
                let parsed = parse_hysteria2_users(users_json, &updater_path)?;
                updater_srv
                    .update_users(parsed)
                    .map_err(|e| Error::Config(format!("{updater_path}: {e}")))?;
                apply_users_to_metrics(&updater_metrics, users_json)?;
                Ok(())
            });
            return Ok(BuiltNode {
                node_id: spec.node_id,
                tag: tag.clone(),
                inbound_tags: vec![tag.clone()],
                inbounds: vec![Arc::new(Hysteria2Inbound::new(tag, server))],
                metrics,
                updater: Some(updater),
                structural_fingerprint: spec.structural_fingerprint.clone(),
            });
        }
        "tuic" => {
            reject_transport(obj, &path, "tuic")?;
            let tls_cfg =
                tls.ok_or_else(|| Error::Config(format!("{path}.tls is required for tuic")))?;
            let users = parse_tuic_users(&spec.users, &path)?;
            let mut cfg = rose_tuic::ServerConfig::new(listen, users, tls_cfg);
            if let Some(cc) = opt_str(obj, "congestion_control", &path)? {
                let parsed = rose_core::quic::CongestionControl::parse(cc)
                    .map_err(|e| Error::Config(format!("{path}.congestion_control: {e}")))?;
                cfg = cfg.with_congestion_control(parsed);
            }
            let server = rose_tuic::TuicServer::with_dialer(cfg, dialer)
                .map_err(|e| Error::Config(format!("{path}: {e}")))?;
            let updater_srv = server.clone();
            let updater_metrics = Arc::clone(&metrics);
            let updater_path = path.clone();
            let updater: UserUpdater = Arc::new(move |users_json| {
                let parsed = parse_tuic_users(users_json, &updater_path)?;
                updater_srv
                    .update_users(parsed)
                    .map_err(|e| Error::Config(format!("{updater_path}: {e}")))?;
                apply_users_to_metrics(&updater_metrics, users_json)?;
                Ok(())
            });
            return Ok(BuiltNode {
                node_id: spec.node_id,
                tag: tag.clone(),
                inbound_tags: vec![tag.clone()],
                inbounds: vec![Arc::new(TuicInbound::new(tag, server))],
                metrics,
                updater: Some(updater),
                structural_fingerprint: spec.structural_fingerprint.clone(),
            });
        }
        "masque" => {
            reject_transport(obj, &path, "masque")?;
            let tls_cfg =
                tls.ok_or_else(|| Error::Config(format!("{path}.tls is required for masque")))?;
            let mut cfg = rose_masque::ServerConfig::new(listen, tls_cfg);
            let users = parse_masque_users(&spec.users, &path)?;
            if !users.is_empty() {
                cfg = cfg.with_users(users);
            } else {
                cfg.allow_anonymous = opt_bool(obj, "allow_anonymous", &path)?.unwrap_or(false);
            }
            cfg.dialer = Some(dialer);
            if let Some(mc) = max_connections {
                cfg.max_connections = Some(mc);
            }
            let server = rose_masque::MasqueServer::new(cfg)
                .map_err(|e| Error::Config(format!("{path}: {e}")))?;
            let updater_srv = server.clone();
            let updater_metrics = Arc::clone(&metrics);
            let updater_path = path.clone();
            let updater: UserUpdater = Arc::new(move |users_json| {
                let parsed = parse_masque_users(users_json, &updater_path)?;
                updater_srv
                    .update_users(parsed)
                    .map_err(|e| Error::Config(format!("{updater_path}: {e}")))?;
                apply_users_to_metrics(&updater_metrics, users_json)?;
                Ok(())
            });
            return Ok(BuiltNode {
                node_id: spec.node_id,
                tag: tag.clone(),
                inbound_tags: vec![tag.clone()],
                inbounds: vec![Arc::new(MasqueInbound::new(tag, server))],
                metrics,
                updater: Some(updater),
                structural_fingerprint: spec.structural_fingerprint.clone(),
            });
        }
        _ => {}
    }

    // 2. Direct VLESS over TCP+TLS/REALITY: always use DirectVlessInbound when no
    // outer non-TCP transport (or PROXY protocol) is configured so hot `update_users`
    // can freely add or remove `xtls-rprx-vision` users without restarting the listener.
    let (is_direct_tcp_transport, tcp_accept_proxy_protocol) = match obj.get("transport") {
        None | Some(JsonValue::Null) => (true, false),
        Some(v) => {
            let tobj = expect_object(v, &format!("{path}.transport"))?;
            let kind = opt_str(tobj, "type", &format!("{path}.transport"))?
                .unwrap_or("tcp")
                .to_ascii_lowercase();
            // Detecting a relay's PROXY header needs the composed TCP path too.
            let pp = if kind == "tcp" {
                let tpath = format!("{path}.transport");
                opt_bool(tobj, "accept_proxy_protocol", &tpath)?.unwrap_or(false)
                    || opt_bool(tobj, "detect_proxy_protocol", &tpath)?.unwrap_or(false)
            } else {
                false
            };
            (kind == "tcp", pp)
        }
    };
    if proto_type == "vless" && is_direct_tcp_transport && (tls.is_some() || reality.is_some()) {
        let users = parse_vless_users(&spec.users, &path)?;
        if tcp_accept_proxy_protocol {
            if users.iter().any(|u| u.flow == rose_vless::FLOW_VISION) {
                return Err(Error::Config(format!(
                    "{path}.transport: PROXY protocol (accept_proxy_protocol / detect_proxy_protocol) is not supported together with VLESS xtls-rprx-vision"
                )));
            }
            // Fall through to ComposedInbound(TcpTransport + VlessProtocol) so PROXY protocol works.
        } else {
            let mut cfg = rose_vless::ServerConfig::new(listen, users);
            if let Some(t) = tls {
                cfg = cfg.with_tls(t);
            } else if let Some(r) = reality {
                cfg = cfg.with_reality(r);
            }
            cfg.dialer = Some(dialer);
            if let Some(mc) = max_connections {
                cfg.max_connections = Some(mc);
            }
            if let Some(ht) = handshake_timeout {
                cfg.handshake_timeout = Some(ht);
            }
            let server = rose_vless::VlessServer::new(cfg)
                .map_err(|e| Error::Config(format!("{path}: {e}")))?;
            let updater_srv = server.clone();
            let updater_metrics = Arc::clone(&metrics);
            let updater_path = path.clone();
            let updater: UserUpdater = Arc::new(move |users_json| {
                let parsed = parse_vless_users(users_json, &updater_path)?;
                updater_srv
                    .update_users(parsed)
                    .map_err(|e| Error::Config(format!("{updater_path}: {e}")))?;
                apply_users_to_metrics(&updater_metrics, users_json)?;
                Ok(())
            });
            return Ok(BuiltNode {
                node_id: spec.node_id,
                tag: tag.clone(),
                inbound_tags: vec![tag.clone()],
                inbounds: vec![Arc::new(DirectVlessInbound { tag, server })],
                metrics,
                updater: Some(updater),
                structural_fingerprint: spec.structural_fingerprint.clone(),
            });
        }
    }

    // 3. Composable StreamProtocol + optional paired UDP inbound.
    let mut extra_inbounds: Vec<(String, Arc<dyn Inbound>)> = Vec::new();
    let (protocol, updater): (Arc<dyn StreamProtocol>, Option<UserUpdater>) =
        match proto_type.as_str() {
            "vless" => {
                let users = parse_vless_users(&spec.users, &path)?;
                let mut cfg = rose_vless::ServerConfig::new(listen.clone(), users);
                cfg.dialer = Some(dialer);
                if let Some(ht) = handshake_timeout {
                    cfg.handshake_timeout = Some(ht);
                }
                let server = rose_vless::VlessServer::new(cfg)
                    .map_err(|e| Error::Config(format!("{path}: {e}")))?;
                let updater_srv = server.clone();
                let updater_metrics = Arc::clone(&metrics);
                let updater_path = path.clone();
                let updater: UserUpdater = Arc::new(move |users_json| {
                    let parsed = parse_vless_users(users_json, &updater_path)?;
                    updater_srv
                        .update_users(parsed)
                        .map_err(|e| Error::Config(format!("{updater_path}: {e}")))?;
                    apply_users_to_metrics(&updater_metrics, users_json)?;
                    Ok(())
                });
                (Arc::new(VlessProtocol::new(server)), Some(updater))
            }
            "vmess" => {
                let users = parse_vmess_users(&spec.users, &path)?;
                let mut cfg = rose_vmess::ServerConfig::new(listen.clone(), users);
                cfg.dialer = Some(dialer);
                if let Some(ht) = handshake_timeout {
                    cfg.handshake_timeout = Some(ht);
                }
                let server = rose_vmess::VmessServer::new(cfg)
                    .map_err(|e| Error::Config(format!("{path}: {e}")))?;
                let updater_srv = server.clone();
                let updater_metrics = Arc::clone(&metrics);
                let updater_path = path.clone();
                let updater: UserUpdater = Arc::new(move |users_json| {
                    let parsed = parse_vmess_users(users_json, &updater_path)?;
                    updater_srv
                        .update_users(parsed)
                        .map_err(|e| Error::Config(format!("{updater_path}: {e}")))?;
                    apply_users_to_metrics(&updater_metrics, users_json)?;
                    Ok(())
                });
                (Arc::new(VmessProtocol::new(server)), Some(updater))
            }
            "trojan" => {
                let users = parse_trojan_users(&spec.users, &path)?;
                let mut cfg = rose_trojan::ServerConfig::new(listen.clone(), users);
                cfg.dialer = Some(dialer);
                if let Some(ht) = handshake_timeout {
                    cfg.handshake_timeout = Some(ht);
                }
                if let Some(fb_val) = obj.get("fallbacks") {
                    let fb_arr = expect_array(fb_val, &format!("{path}.fallbacks"))?;
                    let mut fallbacks = Vec::with_capacity(fb_arr.len());
                    for (i, item) in fb_arr.iter().enumerate() {
                        let fpath = format!("{path}.fallbacks[{i}]");
                        let fobj = expect_object(item, &fpath)?;
                        let dest =
                            parse_endpoint(req_str(fobj, "dest", &fpath)?, &format!("{fpath}.dest"))?;
                        let mut fb = rose_trojan::Fallback::new(dest);
                        if let Some(name) = opt_str(fobj, "name", &fpath)? {
                            fb = fb.with_name(name);
                        }
                        if let Some(alpn) = opt_str(fobj, "alpn", &fpath)? {
                            fb = fb.with_alpn(alpn);
                        }
                        if let Some(p) = opt_str(fobj, "path", &fpath)? {
                            fb = fb.with_path(p);
                        }
                        if let Some(xver) = opt_u64(fobj, "xver", &fpath)? {
                            let xver = u8::try_from(xver)
                                .map_err(|_| Error::Config(format!("{fpath}.xver out of range")))?;
                            fb = fb.with_xver(xver);
                        }
                        fallbacks.push(fb);
                    }
                    cfg = cfg.with_fallbacks(fallbacks);
                }
                let server = rose_trojan::TrojanServer::new(cfg)
                    .map_err(|e| Error::Config(format!("{path}: {e}")))?;
                let updater_srv = server.clone();
                let updater_metrics = Arc::clone(&metrics);
                let updater_path = path.clone();
                let updater: UserUpdater = Arc::new(move |users_json| {
                    let parsed = parse_trojan_users(users_json, &updater_path)?;
                    updater_srv
                        .update_users(parsed)
                        .map_err(|e| Error::Config(format!("{updater_path}: {e}")))?;
                    apply_users_to_metrics(&updater_metrics, users_json)?;
                    Ok(())
                });
                (Arc::new(TrojanProtocol::new(server)), Some(updater))
            }
            "shadowsocks" => {
                let method = rose_shadowsocks::Method::parse(req_str(obj, "method", &path)?)
                    .map_err(|e| Error::Config(format!("{path}.method: {e}")))?;
                let password = opt_str(obj, "password", &path)?.unwrap_or("");
                let mut cfg =
                    rose_shadowsocks::ServerConfig::new(listen.clone(), method, password);
                let users = parse_ss_users(&spec.users, &path)?;
                if !users.is_empty() {
                    cfg = cfg.with_users(users);
                }
                cfg.dialer = Some(dialer);
                if let Some(ht) = handshake_timeout {
                    cfg.handshake_timeout = Some(ht);
                }
                let server = rose_shadowsocks::ShadowsocksServer::new(cfg)
                    .map_err(|e| Error::Config(format!("{path}: {e}")))?;
                if opt_bool(obj, "udp", &path)?.unwrap_or(false) {
                    let udp_tag = format!("{tag}-udp");
                    extra_inbounds.push((
                        udp_tag.clone(),
                        Arc::new(ShadowsocksUdpInbound::new(udp_tag, server.clone())),
                    ));
                }
                let updater_srv = server.clone();
                let updater_metrics = Arc::clone(&metrics);
                let updater_path = path.clone();
                let updater: UserUpdater = Arc::new(move |users_json| {
                    let parsed = parse_ss_users(users_json, &updater_path)?;
                    updater_srv
                        .update_users(parsed)
                        .map_err(|e| Error::Config(format!("{updater_path}: {e}")))?;
                    apply_users_to_metrics(&updater_metrics, users_json)?;
                    Ok(())
                });
                (Arc::new(ShadowsocksProtocol::new(server)), Some(updater))
            }
            "snell" => {
                let psk = req_str(obj, "psk", &path)?;
                let version = opt_u64(obj, "version", &path)?.unwrap_or(5);
                match version {
                    4 | 5 => {
                        let mut cfg =
                            rose_snell::ServerConfig::new(listen.clone(), psk.as_bytes());
                        cfg.users = parse_snell_users(&spec.users, &path)?;
                        // Panel-managed Snell nodes always run fail-closed multi-user mode so
                        // hot `UpdateUsers` never locks out even if `users` was initially omitted.
                        cfg.multi_user = true;
                        if let Some(obfs) = opt_str(obj, "obfs", &path)? {
                            cfg.obfs_mode = match obfs.to_ascii_lowercase().as_str() {
                                "none" | "" => rose_snell::ObfsMode::None,
                                "http" => rose_snell::ObfsMode::Http,
                                "tls" => rose_snell::ObfsMode::Tls,
                                other => {
                                    return Err(Error::Config(format!(
                                        "{path}.obfs: unknown mode '{other}'"
                                    )));
                                }
                            };
                        }
                        cfg.dialer = Some(dialer);
                        if let Some(ht) = handshake_timeout {
                            cfg.handshake_timeout = Some(ht);
                        }
                        let server = rose_snell::SnellServer::new(cfg)
                            .map_err(|e| Error::Config(format!("{path}: {e}")))?;
                        let updater_srv = server.clone();
                        let updater_metrics = Arc::clone(&metrics);
                        let updater_path = path.clone();
                        let updater: UserUpdater = Arc::new(move |users_json| {
                            let parsed = parse_snell_users(users_json, &updater_path)?;
                            updater_srv
                                .update_users(parsed)
                                .map_err(|e| Error::Config(format!("{updater_path}: {e}")))?;
                            apply_users_to_metrics(&updater_metrics, users_json)?;
                            Ok(())
                        });
                        (Arc::new(SnellProtocol::new(server)), Some(updater))
                    }
                    6 => {
                        let mut cfg =
                            rose_snell::V6ServerConfig::new(listen.clone(), psk.as_bytes());
                        cfg.users = parse_snell_users(&spec.users, &path)?;
                        cfg.multi_user = true;
                        if let Some(mode) = opt_str(obj, "mode", &path)? {
                            cfg.mode = match mode.to_ascii_lowercase().as_str() {
                                "default" => rose_snell::V6Mode::Default,
                                "unshaped" => rose_snell::V6Mode::Unshaped,
                                "unsafe-raw" => rose_snell::V6Mode::UnsafeRaw,
                                other => {
                                    return Err(Error::Config(format!(
                                        "{path}.mode: unknown mode '{other}'"
                                    )));
                                }
                            };
                        }
                        if cfg.mode == rose_snell::V6Mode::UnsafeRaw
                            && !is_loopback_listen(listen_host)
                        {
                            if !opt_bool(obj, "allow_unsafe_raw_public", &path)?.unwrap_or(false) {
                                return Err(Error::Config(format!(
                                    "{path}.mode: 'unsafe-raw' disables encryption and PSK authentication; bind to loopback (127.0.0.1/::1) or set 'allow_unsafe_raw_public': true to override"
                                )));
                            }
                            eprintln!(
                                "[rose-agent] WARNING: node {path} runs Snell v6 in plaintext 'unsafe-raw' mode on non-loopback address {listen_host}"
                            );
                        }
                        cfg.dialer = Some(dialer);
                        if let Some(ht) = handshake_timeout {
                            cfg.handshake_timeout = Some(ht);
                        }
                        let server = rose_snell::SnellV6Server::new(cfg)
                            .map_err(|e| Error::Config(format!("{path}: {e}")))?;
                        let updater_srv = server.clone();
                        let updater_metrics = Arc::clone(&metrics);
                        let updater_path = path.clone();
                        let updater: UserUpdater = Arc::new(move |users_json| {
                            let parsed = parse_snell_users(users_json, &updater_path)?;
                            updater_srv
                                .update_users(parsed)
                                .map_err(|e| Error::Config(format!("{updater_path}: {e}")))?;
                            apply_users_to_metrics(&updater_metrics, users_json)?;
                            Ok(())
                        });
                        (Arc::new(SnellV6Protocol::new(server)), Some(updater))
                    }
                    other => {
                        return Err(Error::Config(format!(
                            "{path}.version: unsupported snell version {other} (supported: 4, 5, 6)"
                        )));
                    }
                }
            }
            "snell-v6" => {
                if let Some(v) = opt_u64(obj, "version", &path)?
                    && v != 6
                {
                    return Err(Error::Config(format!(
                        "{path}.version: snell-v6 only supports version 6, got {v}"
                    )));
                }
                let psk = req_str(obj, "psk", &path)?;
                let mut cfg = rose_snell::V6ServerConfig::new(listen.clone(), psk.as_bytes());
                cfg.users = parse_snell_users(&spec.users, &path)?;
                cfg.multi_user = true;
                if let Some(mode) = opt_str(obj, "mode", &path)? {
                    cfg.mode = match mode.to_ascii_lowercase().as_str() {
                        "default" => rose_snell::V6Mode::Default,
                        "unshaped" => rose_snell::V6Mode::Unshaped,
                        "unsafe-raw" => rose_snell::V6Mode::UnsafeRaw,
                        other => {
                            return Err(Error::Config(format!(
                                "{path}.mode: unknown mode '{other}'"
                            )));
                        }
                    };
                }
                if cfg.mode == rose_snell::V6Mode::UnsafeRaw && !is_loopback_listen(listen_host) {
                    if !opt_bool(obj, "allow_unsafe_raw_public", &path)?.unwrap_or(false) {
                        return Err(Error::Config(format!(
                            "{path}.mode: 'unsafe-raw' disables encryption and PSK authentication; bind to loopback (127.0.0.1/::1) or set 'allow_unsafe_raw_public': true to override"
                        )));
                    }
                    eprintln!(
                        "[rose-agent] WARNING: node {path} runs Snell v6 in plaintext 'unsafe-raw' mode on non-loopback address {listen_host}"
                    );
                }
                cfg.dialer = Some(dialer);
                if let Some(ht) = handshake_timeout {
                    cfg.handshake_timeout = Some(ht);
                }
                let server = rose_snell::SnellV6Server::new(cfg)
                    .map_err(|e| Error::Config(format!("{path}: {e}")))?;
                let updater_srv = server.clone();
                let updater_metrics = Arc::clone(&metrics);
                let updater_path = path.clone();
                let updater: UserUpdater = Arc::new(move |users_json| {
                    let parsed = parse_snell_users(users_json, &updater_path)?;
                    updater_srv
                        .update_users(parsed)
                        .map_err(|e| Error::Config(format!("{updater_path}: {e}")))?;
                    apply_users_to_metrics(&updater_metrics, users_json)?;
                    Ok(())
                });
                (Arc::new(SnellV6Protocol::new(server)), Some(updater))
            }
            "socks" => {
                let mut cfg = rose_socks::ServerConfig::new(listen.clone());
                let users = parse_userpass_list(&spec.users, &path)?
                    .into_iter()
                    .map(|(u, p)| rose_socks::SocksUser::new(u, p))
                    .collect::<Vec<_>>();
                if !users.is_empty() {
                    cfg = cfg.with_users(users);
                }
                cfg.dialer = Some(dialer);
                if let Some(ht) = handshake_timeout {
                    cfg.handshake_timeout = Some(ht);
                }
                let server = rose_socks::SocksServer::new(cfg)
                    .map_err(|e| Error::Config(format!("{path}: {e}")))?;
                let updater_srv = server.clone();
                let updater_metrics = Arc::clone(&metrics);
                let updater_path = path.clone();
                let updater: UserUpdater = Arc::new(move |users_json| {
                    let parsed = parse_userpass_list(users_json, &updater_path)?
                        .into_iter()
                        .map(|(u, p)| rose_socks::SocksUser::new(u, p))
                        .collect();
                    updater_srv
                        .update_users(parsed)
                        .map_err(|e| Error::Config(format!("{updater_path}: {e}")))?;
                    apply_users_to_metrics(&updater_metrics, users_json)?;
                    Ok(())
                });
                (Arc::new(SocksProtocol::new(server)), Some(updater))
            }
            "http" => {
                let mut cfg = rose_http::ServerConfig::new(listen.clone());
                let users = parse_userpass_list(&spec.users, &path)?
                    .into_iter()
                    .map(|(u, p)| rose_http::HttpUser::new(u, p))
                    .collect::<Vec<_>>();
                if !users.is_empty() {
                    cfg = cfg.with_users(users);
                }
                cfg.dialer = Some(dialer);
                if let Some(ht) = handshake_timeout {
                    cfg.handshake_timeout = Some(ht);
                }
                let server = rose_http::HttpProxyServer::new(cfg)
                    .map_err(|e| Error::Config(format!("{path}: {e}")))?;
                let updater_srv = server.clone();
                let updater_metrics = Arc::clone(&metrics);
                let updater_path = path.clone();
                let updater: UserUpdater = Arc::new(move |users_json| {
                    let parsed = parse_userpass_list(users_json, &updater_path)?
                        .into_iter()
                        .map(|(u, p)| rose_http::HttpUser::new(u, p))
                        .collect();
                    updater_srv
                        .update_users(parsed)
                        .map_err(|e| Error::Config(format!("{updater_path}: {e}")))?;
                    apply_users_to_metrics(&updater_metrics, users_json)?;
                    Ok(())
                });
                (Arc::new(HttpProtocol::new(server)), Some(updater))
            }
            "mixed" => {
                let mut cfg = rose_mixed::ServerConfig::new(listen.clone());
                let users = parse_userpass_list(&spec.users, &path)?
                    .into_iter()
                    .map(|(u, p)| rose_mixed::MixedUser::new(u, p))
                    .collect::<Vec<_>>();
                if !users.is_empty() {
                    cfg = cfg.with_users(users);
                }
                cfg.dialer = Some(dialer);
                if let Some(ht) = handshake_timeout {
                    cfg.handshake_timeout = Some(ht);
                }
                let server = rose_mixed::MixedServer::new(cfg)
                    .map_err(|e| Error::Config(format!("{path}: {e}")))?;
                let updater_srv = server.clone();
                let updater_metrics = Arc::clone(&metrics);
                let updater_path = path.clone();
                let updater: UserUpdater = Arc::new(move |users_json| {
                    let parsed = parse_userpass_list(users_json, &updater_path)?
                        .into_iter()
                        .map(|(u, p)| rose_mixed::MixedUser::new(u, p))
                        .collect();
                    updater_srv
                        .update_users(parsed)
                        .map_err(|e| Error::Config(format!("{updater_path}: {e}")))?;
                    apply_users_to_metrics(&updater_metrics, users_json)?;
                    Ok(())
                });
                (Arc::new(MixedProtocol::new(server)), Some(updater))
            }
            "dokodemo" => {
                let mut cfg = rose_dokodemo::ServerConfig::new(listen.clone());
                if let Some(target) = opt_str(obj, "target", &path)? {
                    let ep = parse_endpoint(target, &format!("{path}.target"))?;
                    let addr = match ep.host.parse::<IpAddr>() {
                        Ok(ip) => Address::from_ip(ip),
                        Err(_) => Address::Domain(ep.host),
                    };
                    cfg = cfg.with_target(addr, ep.port);
                }
                cfg.dialer = Some(dialer);
                if let Some(ht) = handshake_timeout {
                    cfg.handshake_timeout = Some(ht);
                }
                cfg.send_proxy_protocol =
                    opt_bool(obj, "send_proxy_protocol", &path)?.unwrap_or(false);
                let server = rose_dokodemo::DokodemoServer::new(cfg)
                    .map_err(|e| Error::Config(format!("{path}: {e}")))?;
                if opt_bool(obj, "udp", &path)?.unwrap_or(false) {
                    let udp_tag = format!("{tag}-udp");
                    extra_inbounds.push((
                        udp_tag.clone(),
                        Arc::new(DokodemoUdpInbound::new(udp_tag, server.clone())),
                    ));
                }
                (Arc::new(DokodemoProtocol::new(server)), None)
            }
            "anytls" => {
                let users = parse_anytls_users(&spec.users, &path)?;
                let mut cfg = rose_anytls::ServerConfig::new(listen.clone(), users);
                if let Some(ht) = handshake_timeout {
                    cfg = cfg.with_handshake_timeout(Some(ht));
                }
                let server = rose_anytls::AnyTlsServer::with_dialer(cfg, dialer)
                    .map_err(|e| Error::Config(format!("{path}: {e}")))?;
                let updater_srv = server.clone();
                let updater_metrics = Arc::clone(&metrics);
                let updater_path = path.clone();
                let updater: UserUpdater = Arc::new(move |users_json| {
                    let parsed = parse_anytls_users(users_json, &updater_path)?;
                    updater_srv
                        .update_users(parsed)
                        .map_err(|e| Error::Config(format!("{updater_path}: {e}")))?;
                    apply_users_to_metrics(&updater_metrics, users_json)?;
                    Ok(())
                });
                (Arc::new(AnyTlsProtocol::new(server)), Some(updater))
            }
            "naive" => {
                let users = parse_userpass_list(&spec.users, &path)?
                    .into_iter()
                    .map(|(u, p)| rose_naive::NaiveUser::new(u, p))
                    .collect::<Vec<_>>();
                let mut cfg = rose_naive::ServerConfig::new(listen.clone(), users);
                if let Some(ht) = handshake_timeout {
                    cfg = cfg.with_handshake_timeout(Some(ht));
                }
                let server = rose_naive::NaiveServer::with_dialer(cfg, dialer)
                    .map_err(|e| Error::Config(format!("{path}: {e}")))?;
                let updater_srv = server.clone();
                let updater_metrics = Arc::clone(&metrics);
                let updater_path = path.clone();
                let updater: UserUpdater = Arc::new(move |users_json| {
                    let parsed = parse_userpass_list(users_json, &updater_path)?
                        .into_iter()
                        .map(|(u, p)| rose_naive::NaiveUser::new(u, p))
                        .collect();
                    updater_srv
                        .update_users(parsed)
                        .map_err(|e| Error::Config(format!("{updater_path}: {e}")))?;
                    apply_users_to_metrics(&updater_metrics, users_json)?;
                    Ok(())
                });
                (Arc::new(NaiveProtocol::new(server)), Some(updater))
            }
            other => {
                return Err(Error::Config(format!(
                    "{path}.type: unsupported protocol '{other}'"
                )));
            }
        };

    let transport = build_transport(
        obj.get("transport"),
        &format!("{path}.transport"),
        listen,
        tls,
        reality,
        max_connections,
        handshake_timeout,
    )?;

    let mut inbound_tags = vec![tag.clone()];
    let mut inbounds: Vec<Arc<dyn Inbound>> =
        vec![Arc::new(ComposedInbound::new(tag.clone(), transport, protocol))];
    for (extra_tag, extra_in) in extra_inbounds {
        inbound_tags.push(extra_tag);
        inbounds.push(extra_in);
    }

    Ok(BuiltNode {
        node_id: spec.node_id,
        tag,
        inbound_tags,
        inbounds,
        metrics,
        updater,
        structural_fingerprint: spec.structural_fingerprint.clone(),
    })
}

fn reject_transport(
    obj: &BTreeMap<String, JsonValue>,
    path: &str,
    proto: &str,
) -> Result<()> {
    if obj
        .get("transport")
        .is_some_and(|v| !matches!(v, JsonValue::Null))
    {
        return Err(Error::Config(format!(
            "{path}.transport: '{proto}' uses built-in QUIC transport"
        )));
    }
    Ok(())
}

fn build_transport(
    val: Option<&JsonValue>,
    path: &str,
    listen: Endpoint,
    tls: Option<TlsConfig>,
    reality: Option<RealityConfig>,
    max_connections: Option<usize>,
    handshake_timeout: Option<Duration>,
) -> Result<Arc<dyn StreamTransport>> {
    let Some(val) = val.filter(|v| !matches!(v, JsonValue::Null)) else {
        let mut tcp = TcpTransport::bind(listen);
        if let Some(mc) = max_connections {
            tcp = tcp
                .with_max_connections(Some(mc))
                .map_err(|e| Error::Config(format!("{path}: {e}")))?;
        }
        if let Some(ht) = handshake_timeout {
            tcp = tcp.with_handshake_timeout(Some(ht));
        }
        if let Some(t) = tls {
            tcp = tcp
                .with_tls(t)
                .map_err(|e| Error::Config(format!("{path}: {e}")))?;
        } else if let Some(r) = reality {
            tcp = tcp
                .with_reality(r)
                .map_err(|e| Error::Config(format!("{path}: {e}")))?;
        }
        return Ok(Arc::new(tcp));
    };

    let obj = expect_object(val, path)?;
    let kind = opt_str(obj, "type", path)?.unwrap_or("tcp").to_ascii_lowercase();
    warn_if_client_ip_trust_open(obj, path);
    match kind.as_str() {
        "tcp" => {
            let mut tcp = TcpTransport::bind(listen);
            if let Some(pp) = opt_bool(obj, "accept_proxy_protocol", path)? {
                tcp = tcp.with_accept_proxy_protocol(pp);
            }
            if let Some(detect) = opt_bool(obj, "detect_proxy_protocol", path)? {
                tcp = tcp.with_detect_proxy_protocol(detect);
            }
            if let Some(tp_raw) = opt_string_vec(obj, "trusted_proxies", path)? {
                let tp = rose_core::parse_trusted_proxies(&tp_raw)
                    .map_err(|e| Error::Config(format!("{path}.trusted_proxies: {e}")))?;
                tcp = tcp.with_trusted_proxies(tp);
            }
            if let Some(mc) = max_connections {
                tcp = tcp
                    .with_max_connections(Some(mc))
                    .map_err(|e| Error::Config(format!("{path}: {e}")))?;
            }
            if let Some(ht) = handshake_timeout {
                tcp = tcp.with_handshake_timeout(Some(ht));
            }
            if let Some(t) = tls {
                tcp = tcp
                    .with_tls(t)
                    .map_err(|e| Error::Config(format!("{path}: {e}")))?;
            } else if let Some(r) = reality {
                tcp = tcp
                    .with_reality(r)
                    .map_err(|e| Error::Config(format!("{path}: {e}")))?;
            }
            Ok(Arc::new(tcp))
        }
        "ws" => {
            let mut cfg = rose_ws::ServerConfig::new(listen);
            if let Some(p) = opt_str(obj, "path", path)? {
                cfg = cfg.with_path(p);
            }
            if let Some(h) = opt_str(obj, "host", path)? {
                cfg = cfg.with_host(h);
            }
            if let Some(xff) = opt_string_vec(obj, "trusted_x_forwarded_for", path)? {
                cfg = cfg.with_trusted_x_forwarded_for(xff);
            }
            if let Some(tp_raw) = opt_string_vec(obj, "trusted_proxies", path)? {
                let tp = rose_core::parse_trusted_proxies(&tp_raw)
                    .map_err(|e| Error::Config(format!("{path}.trusted_proxies: {e}")))?;
                cfg = cfg.with_trusted_proxies(tp);
            }
            if let Some(enabled) = opt_bool(obj, "path_early_data", path)? {
                cfg = cfg.with_path_early_data(enabled);
            }
            if let Some(mc) = max_connections {
                cfg = cfg.with_max_connections(Some(mc));
            }
            if let Some(t) = tls {
                cfg = cfg.with_tls(t);
            } else if let Some(r) = reality {
                cfg = cfg.with_reality(r);
            }
            if let Some(ht) = handshake_timeout {
                cfg = cfg.with_handshake_timeout(Some(ht));
            }
            Ok(Arc::new(WsTransport::new(rose_ws::WsServer::new(cfg))))
        }
        "grpc" => {
            let mut cfg = rose_grpc::ServerConfig::new(listen);
            if let Some(s) = opt_str(obj, "service_name", path)? {
                cfg = cfg.with_service_name(s);
            }
            if let Some(a) = opt_str(obj, "authority", path)? {
                cfg = cfg.with_authority(a);
            }
            if let Some(xff) = opt_string_vec(obj, "trusted_x_forwarded_for", path)? {
                cfg = cfg.with_trusted_x_forwarded_for(xff);
            }
            if let Some(tp_raw) = opt_string_vec(obj, "trusted_proxies", path)? {
                let tp = rose_core::parse_trusted_proxies(&tp_raw)
                    .map_err(|e| Error::Config(format!("{path}.trusted_proxies: {e}")))?;
                cfg = cfg.with_trusted_proxies(tp);
            }
            if let Some(mc) = max_connections {
                cfg = cfg.with_max_connections(Some(mc));
            }
            if let Some(t) = tls {
                cfg = cfg.with_tls(t);
            } else if let Some(r) = reality {
                cfg = cfg.with_reality(r);
            }
            if let Some(ht) = handshake_timeout {
                cfg = cfg.with_handshake_timeout(Some(ht));
            }
            Ok(Arc::new(GrpcTransport::new(rose_grpc::GrpcServer::new(cfg))))
        }
        "xhttp" => {
            let mut cfg = rose_xhttp::ServerConfig::new(listen.to_string());
            if let Some(p) = opt_str(obj, "path", path)? {
                cfg.path = p.to_owned();
            }
            if let Some(h) = opt_str(obj, "host", path)? {
                cfg.host = h.to_owned();
            }
            if let Some(m) = opt_str(obj, "mode", path)? {
                cfg.mode = match m.to_ascii_lowercase().as_str() {
                    "auto" => rose_xhttp::XhttpMode::Auto,
                    "packet-up" => rose_xhttp::XhttpMode::PacketUp,
                    "stream-up" => rose_xhttp::XhttpMode::StreamUp,
                    "stream-one" => rose_xhttp::XhttpMode::StreamOne,
                    other => {
                        return Err(Error::Config(format!(
                            "{path}.mode: unknown xhttp mode '{other}'"
                        )));
                    }
                };
            }
            if let Some(xff) = opt_string_vec(obj, "trusted_x_forwarded_for", path)? {
                cfg.trusted_x_forwarded_for = xff;
            }
            if let Some(tp_raw) = opt_string_vec(obj, "trusted_proxies", path)? {
                cfg.trusted_proxies = tp_raw;
            }
            if let Some(ms) = opt_u64(obj, "max_sessions", path)? {
                cfg.max_sessions = (ms as usize).max(1);
            }
            cfg.tls = tls;
            cfg.reality = reality;
            if let Some(mc) = max_connections {
                cfg.max_connections = Some(mc);
            }
            if let Some(ht) = handshake_timeout {
                cfg.handshake_timeout = Some(ht);
            }
            let server = rose_xhttp::XhttpServer::new(cfg)
                .map_err(|e| Error::Config(format!("{path}: {e}")))?;
            Ok(Arc::new(XhttpTransport::new(server)))
        }
        "httpupgrade" => {
            let mut cfg = rose_httpupgrade::ServerConfig::new(listen);
            if let Some(p) = opt_str(obj, "path", path)? {
                cfg = cfg.with_path(p);
            }
            if let Some(h) = opt_str(obj, "host", path)? {
                cfg = cfg.with_host(h);
            }
            if let Some(xff) = opt_string_vec(obj, "trusted_x_forwarded_for", path)? {
                cfg = cfg.with_trusted_x_forwarded_for(xff);
            }
            if let Some(tp_raw) = opt_string_vec(obj, "trusted_proxies", path)? {
                let tp = rose_core::parse_trusted_proxies(&tp_raw)
                    .map_err(|e| Error::Config(format!("{path}.trusted_proxies: {e}")))?;
                cfg = cfg.with_trusted_proxies(tp);
            }
            if let Some(mc) = max_connections {
                cfg = cfg.with_max_connections(Some(mc));
            }
            if let Some(t) = tls {
                cfg = cfg.with_tls(t);
            } else if let Some(r) = reality {
                cfg = cfg.with_reality(r);
            }
            if let Some(ht) = handshake_timeout {
                cfg = cfg.with_handshake_timeout(Some(ht));
            }
            Ok(Arc::new(HttpUpgradeTransport::new(
                rose_httpupgrade::HttpUpgradeServer::new(cfg),
            )))
        }
        "h2" => {
            let mut cfg = rose_h2::ServerConfig::new(listen);
            if let Some(p) = opt_str(obj, "path", path)? {
                cfg = cfg.with_path(p);
            }
            if let Some(hosts) = opt_string_vec(obj, "hosts", path)? {
                cfg = cfg.with_hosts(hosts);
            }
            if let Some(xff) = opt_string_vec(obj, "trusted_x_forwarded_for", path)? {
                cfg = cfg.with_trusted_x_forwarded_for(xff);
            }
            if let Some(tp_raw) = opt_string_vec(obj, "trusted_proxies", path)? {
                let tp = rose_core::parse_trusted_proxies(&tp_raw)
                    .map_err(|e| Error::Config(format!("{path}.trusted_proxies: {e}")))?;
                cfg = cfg.with_trusted_proxies(tp);
            }
            cfg.tls = tls;
            cfg.reality = reality;
            if let Some(ht) = handshake_timeout {
                cfg.handshake_timeout = Some(ht);
            }
            if let Some(mc) = max_connections {
                cfg.max_connections = Some(mc);
            }
            let server = rose_h2::H2TransportServer::new(cfg)
                .map_err(|e| Error::Config(format!("{path}: {e}")))?;
            Ok(Arc::new(H2Transport::new(server)))
        }
        "quic" => {
            let tls_cfg =
                tls.ok_or_else(|| Error::Config(format!("{path}: quic transport requires 'tls'")))?;
            let mut cfg = rose_quic::ServerConfig::new(listen, tls_cfg);
            if let Some(mc) = max_connections {
                cfg.max_connections = Some(mc);
            }
            let server = rose_quic::QuicTransportServer::new(cfg)
                .map_err(|e| Error::Config(format!("{path}: {e}")))?;
            Ok(Arc::new(QuicTransport::new(server)))
        }
        "mkcp" => {
            if tls.is_some() || reality.is_some() {
                return Err(Error::Config(format!(
                    "{path}: mkcp transport does not support top-level 'tls' or 'reality'"
                )));
            }
            let mut cfg = rose_mkcp::MkcpConfig::new(listen);
            if let Some(sec) = opt_str(obj, "security", path)? {
                let security = match sec.to_ascii_lowercase().as_str() {
                    "none" | "" => rose_mkcp::MkcpSecurity::None,
                    "original" => rose_mkcp::MkcpSecurity::Original,
                    "aes-128-gcm" => {
                        let seed = opt_str(obj, "seed", path)?.unwrap_or("").to_owned();
                        rose_mkcp::MkcpSecurity::Aes128Gcm { seed }
                    }
                    other => {
                        return Err(Error::Config(format!(
                            "{path}.security: unknown mode '{other}'"
                        )));
                    }
                };
                cfg = cfg.with_security(security);
            }
            if let Some(hdr) = opt_str(obj, "header", path)? {
                let header = match hdr.to_ascii_lowercase().as_str() {
                    "none" | "" => rose_mkcp::MkcpHeader::None,
                    "srtp" => rose_mkcp::MkcpHeader::Srtp,
                    "utp" => rose_mkcp::MkcpHeader::Utp,
                    "wechat-video" => rose_mkcp::MkcpHeader::WechatVideo,
                    "dtls" => rose_mkcp::MkcpHeader::Dtls,
                    "wireguard" => rose_mkcp::MkcpHeader::Wireguard,
                    "dns" => {
                        let domain = req_str(obj, "dns_domain", path)?.to_owned();
                        rose_mkcp::MkcpHeader::Dns { domain }
                    }
                    other => {
                        return Err(Error::Config(format!(
                            "{path}.header: unknown disguise '{other}'"
                        )));
                    }
                };
                cfg = cfg.with_header(header);
            }
            let server = rose_mkcp::MkcpServer::new(cfg)
                .map_err(|e| Error::Config(format!("{path}: {e}")))?;
            Ok(Arc::new(MkcpTransport::new(server)))
        }
        "obfs" => {
            if tls.is_some() || reality.is_some() {
                return Err(Error::Config(format!(
                    "{path}: obfs transport does not support top-level 'tls' or 'reality'"
                )));
            }
            let mode = match opt_str(obj, "mode", path)?
                .unwrap_or("http")
                .to_ascii_lowercase()
                .as_str()
            {
                "http" => rose_obfs::ObfsMode::Http,
                "tls" => rose_obfs::ObfsMode::Tls,
                other => {
                    return Err(Error::Config(format!(
                        "{path}.mode: unknown obfs mode '{other}'"
                    )));
                }
            };
            let mut cfg = rose_obfs::ServerConfig::new(listen, mode);
            if let Some(mc) = max_connections {
                cfg.max_connections = Some(mc);
            }
            if let Some(ht) = handshake_timeout {
                cfg.handshake_timeout = Some(ht);
            }
            let server = rose_obfs::ObfsServer::new(cfg)
                .map_err(|e| Error::Config(format!("{path}: {e}")))?;
            Ok(Arc::new(ObfsTransport::new(server)))
        }
        "shadowtls" => {
            if tls.is_some() || reality.is_some() {
                return Err(Error::Config(format!(
                    "{path}: shadowtls transport does not support top-level 'tls' or 'reality'"
                )));
            }
            let version = match opt_u64(obj, "version", path)?.unwrap_or(3) {
                1 => rose_shadowtls::ShadowTlsVersion::V1,
                2 => rose_shadowtls::ShadowTlsVersion::V2,
                3 => rose_shadowtls::ShadowTlsVersion::V3,
                other => {
                    return Err(Error::Config(format!(
                        "{path}.version: unsupported version {other}"
                    )));
                }
            };
            let hs = parse_endpoint(
                req_str(obj, "handshake", path)?,
                &format!("{path}.handshake"),
            )?;
            let target = rose_shadowtls::HandshakeTarget::new(hs.host, hs.port);
            let mut cfg = rose_shadowtls::ServerConfig::new(listen.clone(), version, target);
            if let Some(pw) = opt_str(obj, "password", path)? {
                cfg = cfg.with_password(pw);
            }
            if let Some(users_val) = obj.get("users") {
                let arr = expect_array(users_val, &format!("{path}.users"))?;
                let mut users = Vec::with_capacity(arr.len());
                for (i, item) in arr.iter().enumerate() {
                    let upath = format!("{path}.users[{i}]");
                    let uobj = expect_object(item, &upath)?;
                    let name = req_str(uobj, "name", &upath)?;
                    let pw = req_str(uobj, "password", &upath)?;
                    users.push(rose_shadowtls::ShadowTlsUser::new(name, pw));
                }
                cfg = cfg.with_users(users);
            }
            if let Some(strict) = opt_bool(obj, "strict_mode", path)? {
                cfg.strict_mode = strict;
            }
            let server = rose_shadowtls::ShadowTlsServer::new(cfg)
                .map_err(|e| Error::Config(format!("{path}: {e}")))?;
            let mut st = ShadowTlsTransport::bind(listen, server);
            if let Some(mc) = max_connections {
                st = st
                    .with_max_connections(Some(mc))
                    .map_err(|e| Error::Config(format!("{path}: {e}")))?;
            }
            Ok(Arc::new(st))
        }
        other => Err(Error::Config(format!(
            "{path}.type: unsupported transport '{other}'"
        ))),
    }
}

/// Pushes a panel user list into [`NodeMetrics`]: per-user policies plus the set of
/// listed names, so users removed from the list get their live sessions revoked.
fn apply_users_to_metrics(metrics: &NodeMetrics, users: &[JsonValue]) -> Result<()> {
    metrics.update_policies(extract_user_policies(users)?);
    metrics.sync_users(extract_user_names(users));
    Ok(())
}

/// Collects every name a session context may carry for the listed users
/// (`name` and `username`, since protocols differ in which one they report).
pub(crate) fn extract_user_names(users: &[JsonValue]) -> HashSet<String> {
    let mut names = HashSet::new();
    for item in users {
        let Some(obj) = item.as_object() else { continue };
        for key in ["name", "username"] {
            if let Some(name) = obj.get(key).and_then(JsonValue::as_str)
                && !name.is_empty()
            {
                names.insert(name.to_owned());
            }
        }
    }
    names
}

fn extract_user_policies(users: &[JsonValue]) -> Result<HashMap<String, UserPolicy>> {
    let mut map = HashMap::new();
    for (i, item) in users.iter().enumerate() {
        let upath = format!("users[{i}]");
        let uobj = expect_object(item, &upath)?;
        // Key the policy under every name a session may report (see
        // `extract_user_names`): protocols that report `username` must get it too.
        let keys: Vec<String> = [opt_str(uobj, "name", &upath)?, opt_str(uobj, "username", &upath)?]
            .into_iter()
            .flatten()
            .filter(|k| !k.is_empty())
            .map(str::to_owned)
            .collect();
        if keys.is_empty() {
            continue;
        }
        let speed_limit_bps = opt_u64(uobj, "speed_limit_bps", &upath)?.unwrap_or(0);
        let device_limit = opt_usize(uobj, "device_limit", &upath)?.unwrap_or(0);
        if speed_limit_bps > 0 || device_limit > 0 {
            for key in keys {
                map.insert(
                    key,
                    UserPolicy {
                        speed_limit_bps,
                        device_limit,
                    },
                );
            }
        }
    }
    Ok(map)
}

fn parse_tls(val: &JsonValue, path: &str) -> Result<TlsConfig> {
    let obj = expect_object(val, path)?;
    let mut cfg = if let (Some(cert_pem), Some(key_pem)) = (
        opt_str(obj, "cert_pem", path)?,
        opt_str(obj, "key_pem", path)?,
    ) {
        TlsConfig::from_pem(cert_pem, key_pem).map_err(|e| Error::Config(format!("{path}: {e}")))?
    } else {
        let cert_path = req_str(obj, "cert_path", path)?;
        let key_path = req_str(obj, "key_path", path)?;
        TlsConfig::from_pem_files(cert_path, key_path)
            .map_err(|e| Error::Config(format!("{path}: {e}")))?
    };
    if let Some(alpn) = opt_string_vec(obj, "alpn", path)? {
        cfg = cfg.with_alpn(alpn);
    }
    if let Some(sni) = opt_string_vec(obj, "server_names", path)? {
        cfg = cfg.with_server_names(sni);
    }
    cfg.validate()
        .map_err(|e| Error::Config(format!("{path}: {e}")))?;
    Ok(cfg)
}

fn parse_reality(val: &JsonValue, path: &str) -> Result<RealityConfig> {
    let obj = expect_object(val, path)?;
    let priv_key = req_str(obj, "private_key", path)?;
    let dest = parse_endpoint(req_str(obj, "dest", path)?, &format!("{path}.dest"))?;
    let mut cfg = RealityConfig::from_base64url_key(priv_key, dest)
        .map_err(|e| Error::Config(format!("{path}.private_key: {e}")))?;
    if let Some(names) = opt_string_vec(obj, "server_names", path)? {
        cfg = cfg.with_server_names(names);
    }
    if let Some(sids) = opt_string_vec(obj, "short_ids", path)? {
        cfg = cfg
            .with_hex_short_ids(&sids)
            .map_err(|e| Error::Config(format!("{path}.short_ids: {e}")))?;
    }
    if let Some(alpn) = opt_string_vec(obj, "alpn", path)? {
        cfg = cfg.with_alpn(alpn);
    }
    if let Some(diff) = opt_u64(obj, "max_time_diff_secs", path)? {
        cfg = cfg.with_max_time_diff(Duration::from_secs(diff));
    }
    if let Some(min_v) = opt_str(obj, "min_client_ver", path)? {
        let ver = rose_core::reality::parse_client_ver(min_v)
            .map_err(|e| Error::Config(format!("{path}.min_client_ver: {e}")))?;
        cfg = cfg.with_min_client_ver(ver);
    }
    if let Some(max_v) = opt_str(obj, "max_client_ver", path)? {
        let ver = rose_core::reality::parse_client_ver(max_v)
            .map_err(|e| Error::Config(format!("{path}.max_client_ver: {e}")))?;
        cfg = cfg.with_max_client_ver(ver);
    }
    if let Some(secs) = opt_u64(obj, "dest_connect_timeout_secs", path)? {
        cfg = cfg.with_dest_connect_timeout(Some(Duration::from_secs(secs.max(1))));
    }
    if let Some(imitate) = opt_bool(obj, "imitate_dest", path)? {
        cfg = cfg.with_imitate_dest(imitate);
    }
    cfg.validate()
        .map_err(|e| Error::Config(format!("{path}: {e}")))?;
    Ok(cfg)
}

fn parse_endpoint(s: &str, path: &str) -> Result<Endpoint> {
    let trimmed = s.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, port_part) = rest
            .split_once("]:")
            .ok_or_else(|| Error::Config(format!("{path}: expected [ipv6]:port, got '{s}'")))?;
        let port: u16 = port_part
            .parse()
            .map_err(|_| Error::Config(format!("{path}: invalid port '{port_part}'")))?;
        return Ok(Endpoint::new(host, port));
    }
    let (host, port_part) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| Error::Config(format!("{path}: expected host:port, got '{s}'")))?;
    let port: u16 = port_part
        .parse()
        .map_err(|_| Error::Config(format!("{path}: invalid port '{port_part}'")))?;
    Ok(Endpoint::new(host, port))
}

fn parse_vless_users(arr: &[JsonValue], path: &str) -> Result<Vec<rose_vless::VlessUser>> {
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let upath = format!("{path}.users[{i}]");
        let uobj = expect_object(item, &upath)?;
        let mut u = rose_vless::VlessUser::parse(req_str(uobj, "uuid", &upath)?)
            .map_err(|e| Error::Config(format!("{upath}.uuid: {e}")))?;
        if let Some(name) = opt_str(uobj, "name", &upath)? {
            u = u.with_name(name);
        }
        if let Some(flow) = opt_str(uobj, "flow", &upath)? {
            u = u.with_flow(flow);
        }
        out.push(u);
    }
    Ok(out)
}

fn parse_vmess_users(arr: &[JsonValue], path: &str) -> Result<Vec<rose_vmess::VmessUser>> {
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let upath = format!("{path}.users[{i}]");
        let uobj = expect_object(item, &upath)?;
        let mut u = rose_vmess::VmessUser::parse(req_str(uobj, "uuid", &upath)?)
            .map_err(|e| Error::Config(format!("{upath}.uuid: {e}")))?;
        if let Some(name) = opt_str(uobj, "name", &upath)? {
            u = u.with_name(name);
        }
        out.push(u);
    }
    Ok(out)
}

fn parse_trojan_users(arr: &[JsonValue], path: &str) -> Result<Vec<rose_trojan::TrojanUser>> {
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let upath = format!("{path}.users[{i}]");
        let uobj = expect_object(item, &upath)?;
        let mut u = rose_trojan::TrojanUser::new(req_str(uobj, "password", &upath)?);
        if let Some(name) = opt_str(uobj, "name", &upath)? {
            u = u.with_name(name);
        }
        out.push(u);
    }
    Ok(out)
}

fn parse_ss_users(arr: &[JsonValue], path: &str) -> Result<Vec<rose_shadowsocks::ShadowsocksUser>> {
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let upath = format!("{path}.users[{i}]");
        let uobj = expect_object(item, &upath)?;
        let mut u = rose_shadowsocks::ShadowsocksUser::new(req_str(uobj, "password", &upath)?);
        if let Some(name) = opt_str(uobj, "name", &upath)? {
            u = u.with_name(name);
        }
        out.push(u);
    }
    Ok(out)
}

fn parse_snell_users(arr: &[JsonValue], path: &str) -> Result<Vec<rose_snell::SnellUser>> {
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let upath = format!("{path}.users[{i}]");
        let uobj = expect_object(item, &upath)?;
        let key = req_str(uobj, "key", &upath)?;
        let u = match opt_str(uobj, "name", &upath)? {
            Some(name) => rose_snell::SnellUser::named(name, key.as_bytes()),
            None => rose_snell::SnellUser::new(key.as_bytes()),
        };
        out.push(u);
    }
    Ok(out)
}

fn parse_anytls_users(arr: &[JsonValue], path: &str) -> Result<Vec<rose_anytls::AnyTlsUser>> {
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let upath = format!("{path}.users[{i}]");
        let uobj = expect_object(item, &upath)?;
        let mut u = rose_anytls::AnyTlsUser::new(req_str(uobj, "password", &upath)?);
        if let Some(name) = opt_str(uobj, "name", &upath)? {
            u = u.with_name(name);
        }
        out.push(u);
    }
    Ok(out)
}

fn parse_hysteria_users(arr: &[JsonValue], path: &str) -> Result<Vec<rose_hysteria::HysteriaUser>> {
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let upath = format!("{path}.users[{i}]");
        let uobj = expect_object(item, &upath)?;
        let name = opt_str(uobj, "name", &upath)?.unwrap_or("default");
        let auth = req_str(uobj, "auth", &upath)?;
        out.push(rose_hysteria::HysteriaUser::new(
            name,
            auth.as_bytes().to_vec(),
        ));
    }
    Ok(out)
}

fn parse_hysteria2_users(
    arr: &[JsonValue],
    path: &str,
) -> Result<Vec<rose_hysteria2::Hysteria2User>> {
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let upath = format!("{path}.users[{i}]");
        let uobj = expect_object(item, &upath)?;
        let mut u = rose_hysteria2::Hysteria2User::new(req_str(uobj, "password", &upath)?);
        if let Some(name) = opt_str(uobj, "name", &upath)? {
            u = u.with_name(name);
        }
        out.push(u);
    }
    Ok(out)
}

fn parse_tuic_users(arr: &[JsonValue], path: &str) -> Result<Vec<rose_tuic::TuicUser>> {
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let upath = format!("{path}.users[{i}]");
        let uobj = expect_object(item, &upath)?;
        let uuid: Uuid = req_str(uobj, "uuid", &upath)?
            .parse()
            .map_err(|e| Error::Config(format!("{upath}.uuid: {e}")))?;
        let password = req_str(uobj, "password", &upath)?;
        let mut u = rose_tuic::TuicUser::new(uuid, password);
        if let Some(name) = opt_str(uobj, "name", &upath)? {
            u = u.with_name(name);
        }
        out.push(u);
    }
    Ok(out)
}

fn parse_masque_users(arr: &[JsonValue], path: &str) -> Result<Vec<rose_masque::MasqueUser>> {
    Ok(parse_userpass_list(arr, path)?
        .into_iter()
        .map(|(u, p)| rose_masque::MasqueUser::new(u, p))
        .collect())
}

fn parse_userpass_list(arr: &[JsonValue], path: &str) -> Result<Vec<(String, String)>> {
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let upath = format!("{path}.users[{i}]");
        let uobj = expect_object(item, &upath)?;
        let user = req_str(uobj, "username", &upath)?.to_owned();
        let pass = req_str(uobj, "password", &upath)?.to_owned();
        out.push((user, pass));
    }
    Ok(out)
}

fn expect_object<'a>(val: &'a JsonValue, path: &str) -> Result<&'a BTreeMap<String, JsonValue>> {
    val.as_object()
        .ok_or_else(|| Error::Config(format!("{path}: expected JSON object")))
}

fn expect_array<'a>(val: &'a JsonValue, path: &str) -> Result<&'a [JsonValue]> {
    val.as_array()
        .ok_or_else(|| Error::Config(format!("{path}: expected JSON array")))
}

fn req_str<'a>(obj: &'a BTreeMap<String, JsonValue>, key: &str, path: &str) -> Result<&'a str> {
    opt_str(obj, key, path)?.ok_or_else(|| Error::Config(format!("{path}.{key} is required")))
}

fn opt_str<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> Result<Option<&'a str>> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .map(Some)
            .ok_or_else(|| Error::Config(format!("{path}.{key}: expected string"))),
    }
}

fn opt_bool(obj: &BTreeMap<String, JsonValue>, key: &str, path: &str) -> Result<Option<bool>> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| Error::Config(format!("{path}.{key}: expected boolean"))),
    }
}

fn opt_u64(obj: &BTreeMap<String, JsonValue>, key: &str, path: &str) -> Result<Option<u64>> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| Error::Config(format!("{path}.{key}: expected non-negative integer"))),
    }
}

fn opt_usize(obj: &BTreeMap<String, JsonValue>, key: &str, path: &str) -> Result<Option<usize>> {
    match opt_u64(obj, key, path)? {
        None => Ok(None),
        Some(n) => usize::try_from(n)
            .map(Some)
            .map_err(|_| Error::Config(format!("{path}.{key}: integer out of usize range"))),
    }
}

fn expect_u16(val: &JsonValue, path: &str) -> Result<u16> {
    let n = val
        .as_u64()
        .ok_or_else(|| Error::Config(format!("{path}: expected non-negative integer")))?;
    u16::try_from(n).map_err(|_| Error::Config(format!("{path}: port {n} out of u16 range")))
}

fn req_u16(obj: &BTreeMap<String, JsonValue>, key: &str, path: &str) -> Result<u16> {
    opt_u16(obj, key, path)?.ok_or_else(|| Error::Config(format!("{path}.{key} is required")))
}

fn opt_u16(obj: &BTreeMap<String, JsonValue>, key: &str, path: &str) -> Result<Option<u16>> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => expect_u16(v, &format!("{path}.{key}")).map(Some),
    }
}

fn opt_string_vec(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    path: &str,
) -> Result<Option<Vec<String>>> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => {
            let arr = expect_array(v, &format!("{path}.{key}"))?;
            let mut out = Vec::with_capacity(arr.len());
            for (i, item) in arr.iter().enumerate() {
                let s = item
                    .as_str()
                    .ok_or_else(|| Error::Config(format!("{path}.{key}[{i}]: expected string")))?;
                out.push(s.to_owned());
            }
            Ok(Some(out))
        }
    }
}

fn is_loopback_listen(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Warns when a transport derives the client IP from PROXY protocol or forwarding
/// headers while accepting them from *any* peer (empty `trusted_proxies`). Any
/// directly connecting client could then spoof its source IP (bypassing per-user
/// device limits and polluting online-IP reports). Kept as a warning (not an
/// error) so existing CDN deployments keep working.
fn warn_if_client_ip_trust_open(obj: &BTreeMap<String, JsonValue>, path: &str) {
    let flag = |key| opt_bool(obj, key, path).ok().flatten().unwrap_or(false);
    let pp = flag("accept_proxy_protocol") || flag("detect_proxy_protocol");
    let xff = opt_string_vec(obj, "trusted_x_forwarded_for", path)
        .ok()
        .flatten()
        .is_some_and(|v| v.iter().any(|s| !s.trim().is_empty()));
    let restricted = opt_string_vec(obj, "trusted_proxies", path)
        .ok()
        .flatten()
        .is_some_and(|v| !v.is_empty());
    if (pp || xff) && !restricted {
        eprintln!(
            "[WARN] {path}: {} accepted from any peer because 'trusted_proxies' is empty; \
             clients can spoof their source IP (device limits / online IPs). \
             Set 'trusted_proxies' to your load balancer / CDN ranges.",
            if pp { "PROXY protocol" } else { "trusted_x_forwarded_for" }
        );
    }
}
