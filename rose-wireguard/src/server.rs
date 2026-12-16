use crate::crypto::{aead_decrypt, aead_encrypt, blake2s_mac_128, x25519_dh, x25519_public};
use crate::noise::{
    build_cookie_reply, build_response, mac1_key, verify_initiation, verify_initiation_mac1,
    verify_initiation_mac2, AEAD_TAG_LEN, MSG_HANDSHAKE_INIT, MSG_TRANSPORT_DATA,
    TRANSPORT_HEADER_LEN,
};
use crate::replay::ReplayWindow;
use crate::{Endpoint, Error, Result};
use base64ct::{Base64, Encoding};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use zeroize::Zeroize;

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
const KEEPALIVE_CHECK_INTERVAL: Duration = Duration::from_secs(2);
const SESSION_REAP_INTERVAL: Duration = Duration::from_secs(30);
const COOKIE_ROTATE_INTERVAL: Duration = Duration::from_secs(120);
const UNDER_LOAD_HANDSHAKES_PER_SEC: u32 = 64;
const PEER_DELIVERY_QUEUE_CAP: usize = 256;

/// Validated CIDR prefix for WireGuard `AllowedIPs` routing and source-IP validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct IpPrefix {
    ip: IpAddr,
    prefix_len: u8,
}

impl IpPrefix {
    pub fn new(ip: IpAddr, prefix_len: u8) -> Result<Self> {
        let masked = match ip {
            IpAddr::V4(v4) => {
                if prefix_len > 32 {
                    return Err(Error::InvalidConfig("IPv4 prefix_len must be <= 32".into()));
                }
                let mask = if prefix_len == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix_len)
                };
                IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
            }
            IpAddr::V6(v6) => {
                if prefix_len > 128 {
                    return Err(Error::InvalidConfig(
                        "IPv6 prefix_len must be <= 128".into(),
                    ));
                }
                let mask = if prefix_len == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix_len)
                };
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
            }
        };
        Ok(Self {
            ip: masked,
            prefix_len,
        })
    }

    pub fn ip(&self) -> IpAddr {
        self.ip
    }

    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub fn contains(&self, target: IpAddr) -> bool {
        match (self.ip, target) {
            (IpAddr::V4(net), IpAddr::V4(addr)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = !0u32 << (32 - self.prefix_len);
                (u32::from(net) & mask) == (u32::from(addr) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(addr)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = !0u128 << (128 - self.prefix_len);
                (u128::from(net) & mask) == (u128::from(addr) & mask)
            }
            _ => false,
        }
    }
}

/// Configured WireGuard peer.
#[derive(Clone, Debug)]
pub struct PeerConfig {
    pub name: String,
    pub public_key: [u8; 32],
    pub preshared_key: [u8; 32],
    pub allowed_ips: Vec<IpPrefix>,
}

impl Drop for PeerConfig {
    fn drop(&mut self) {
        self.preshared_key.zeroize();
    }
}

impl PeerConfig {
    pub fn new(name: impl Into<String>, public_key: [u8; 32], allowed_ips: Vec<IpPrefix>) -> Self {
        Self {
            name: name.into(),
            public_key,
            preshared_key: [0u8; 32],
            allowed_ips,
        }
    }

    pub fn with_preshared_key(mut self, psk: [u8; 32]) -> Self {
        self.preshared_key = psk;
        self
    }

    pub fn parse_key_base64(b64: &str) -> Result<[u8; 32]> {
        let raw = Base64::decode_vec(b64.trim())
            .map_err(|_| Error::InvalidKey("invalid base64 WireGuard key".into()))?;
        if raw.len() != 32 {
            return Err(Error::InvalidKey("WireGuard key must be 32 bytes".into()));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        Ok(out)
    }
}

/// Metadata passed to the L3 packet handler for each authenticated WireGuard packet.
#[derive(Clone, Debug)]
pub struct PeerInfo {
    pub name: String,
    pub public_key: [u8; 32],
    pub endpoint: SocketAddr,
}

/// Configuration for [`WireGuardServer`].
#[derive(Clone)]
pub struct ServerConfig {
    pub listen: Endpoint,
    pub private_key: [u8; 32],
    pub peers: Vec<PeerConfig>,
}

impl Drop for ServerConfig {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

impl ServerConfig {
    pub fn new(listen: Endpoint, private_key: [u8; 32], peers: Vec<PeerConfig>) -> Self {
        Self {
            listen,
            private_key,
            peers,
        }
    }
}

struct ActiveSession {
    peer_public: [u8; 32],
    peer_index: u32,
    recv_key: [u8; 32],
    send_key: [u8; 32],
    send_counter: u64,
    replay: ReplayWindow,
    created: Instant,
}

impl Drop for ActiveSession {
    fn drop(&mut self) {
        self.recv_key.zeroize();
        self.send_key.zeroize();
    }
}

struct PeerRuntime {
    config: PeerConfig,
    /// Precomputed static-static X25519 shared secret `DH(S_r, S_i)` (constant-time lookup).
    precomputed_dh_ss: [u8; 32],
    last_timestamp: Option<[u8; 12]>,
    endpoint: Option<SocketAddr>,
    /// Confirmed current session used for outbound encryption.
    current_index: Option<u32>,
    /// Previous session kept for in-flight packets during rekeying.
    previous_index: Option<u32>,
    /// Unconfirmed responder session awaiting first valid Type 4 packet (WireGuard §5.4.5/§6.2).
    next_index: Option<u32>,
    /// WireGuard §6.5 passive keepalive deadline anchor: set when receiving a non-empty
    /// authenticated data packet while no outbound packet has been sent since.
    needs_keepalive_since: Option<Instant>,
}

impl Drop for PeerRuntime {
    fn drop(&mut self) {
        self.precomputed_dh_ss.zeroize();
    }
}

struct CookieState {
    secret: [u8; 32],
    rotated_at: Instant,
    window_start: Instant,
    handshakes_in_window: u32,
}

impl Drop for CookieState {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl CookieState {
    fn new() -> Self {
        let mut secret = [0u8; 32];
        let _ = getrandom::fill(&mut secret);
        let now = Instant::now();
        Self {
            secret,
            rotated_at: now,
            window_start: now,
            handshakes_in_window: 0,
        }
    }

    fn note_handshake_and_check_load(&mut self) -> bool {
        let now = Instant::now();
        if now.saturating_duration_since(self.window_start) >= Duration::from_secs(1) {
            self.window_start = now;
            self.handshakes_in_window = 0;
        }
        self.handshakes_in_window = self.handshakes_in_window.saturating_add(1);
        self.handshakes_in_window > UNDER_LOAD_HANDSHAKES_PER_SEC
    }

    fn cookie_for_ip(&mut self, ip: IpAddr) -> [u8; 16] {
        let now = Instant::now();
        if now.saturating_duration_since(self.rotated_at) >= COOKIE_ROTATE_INTERVAL {
            let _ = getrandom::fill(&mut self.secret);
            self.rotated_at = now;
        }
        match ip {
            IpAddr::V4(v4) => blake2s_mac_128(&self.secret, &v4.octets()),
            IpAddr::V6(v6) => blake2s_mac_128(&self.secret, &v6.octets()),
        }
    }
}

struct DeviceState {
    listen: Endpoint,
    private_key: [u8; 32],
    public_key: [u8; 32],
    mac1_key: [u8; 32],
    inner: Mutex<DeviceInner>,
    cookie: Mutex<CookieState>,
}

impl Drop for DeviceState {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

/// The peer whose AllowedIPs hold the longest prefix containing `ip`.
fn route_peer(peers: &HashMap<[u8; 32], PeerRuntime>, ip: IpAddr) -> Option<[u8; 32]> {
    let mut best: Option<([u8; 32], u8)> = None;
    for (pk, pr) in peers {
        for prefix in &pr.config.allowed_ips {
            if prefix.contains(ip) && best.is_none_or(|(_, len)| prefix.prefix_len() > len) {
                best = Some((*pk, prefix.prefix_len()));
            }
        }
    }
    best.map(|(pk, _)| pk)
}

struct DeviceInner {
    peers: HashMap<[u8; 32], PeerRuntime>,
    sessions: HashMap<u32, ActiveSession>,
}

impl DeviceInner {
    fn allocate_random_index(&self) -> Option<u32> {
        let mut raw = [0u8; 4];
        for _ in 0..16 {
            getrandom::fill(&mut raw).ok()?;
            let idx = u32::from_le_bytes(raw);
            if idx != 0 && !self.sessions.contains_key(&idx) {
                return Some(idx);
            }
        }
        None
    }

    fn reap_expired_sessions(&mut self) {
        let expired: Vec<u32> = self
            .sessions
            .iter()
            .filter(|(_, s)| {
                s.created.elapsed() >= REJECT_AFTER_TIME || s.send_counter >= REJECT_AFTER_MESSAGES
            })
            .map(|(&idx, _)| idx)
            .collect();
        for idx in expired {
            if let Some(sess) = self.sessions.remove(&idx)
                && let Some(pr) = self.peers.get_mut(&sess.peer_public)
            {
                if pr.current_index == Some(idx) {
                    pr.current_index = None;
                }
                if pr.previous_index == Some(idx) {
                    pr.previous_index = None;
                }
                if pr.next_index == Some(idx) {
                    pr.next_index = None;
                }
            }
        }
    }
}

/// Handle for encrypting and sending outbound L3 IP packets to authenticated WireGuard peers.
#[derive(Clone)]
pub struct WireGuardHandle {
    state: Arc<DeviceState>,
    socket: Arc<UdpSocket>,
}

impl WireGuardHandle {
    /// Encrypts an L3 IPv4/IPv6 packet and sends it to the peer whose `AllowedIPs`
    /// matches the packet's destination IP (longest-prefix match).
    ///
    /// Performs ChaCha20-Poly1305 encryption OUTSIDE the device mutex.
    pub async fn send_ip_packet(&self, ip_packet: &[u8]) -> Result<()> {
        let dst_ip = extract_ip_dst(ip_packet).ok_or(Error::NoRoute)?;

        let (endpoint, peer_index, counter, mut send_key) = {
            let mut inner = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            let peer_pk = route_peer(&inner.peers, dst_ip).ok_or(Error::NoRoute)?;
            let (endpoint, local_idx) = {
                let pr = inner.peers.get_mut(&peer_pk).ok_or(Error::NoRoute)?;
                let endpoint = pr.endpoint.ok_or(Error::NoRoute)?;
                let local_idx = pr.current_index.ok_or(Error::NoRoute)?;
                pr.needs_keepalive_since = None;
                (endpoint, local_idx)
            };
            let sess = inner.sessions.get_mut(&local_idx).ok_or(Error::NoRoute)?;
            if sess.created.elapsed() >= REJECT_AFTER_TIME
                || sess.send_counter >= REJECT_AFTER_MESSAGES
            {
                return Err(Error::Handshake("WireGuard session expired".into()));
            }
            let counter = sess.send_counter;
            sess.send_counter += 1;
            (endpoint, sess.peer_index, counter, sess.send_key)
        };

        // Encrypt outside the mutex
        let padded_len = (ip_packet.len() + 15) & !15;
        let mut padded = vec![0u8; padded_len];
        padded[..ip_packet.len()].copy_from_slice(ip_packet);
        let ct = aead_encrypt(&send_key, counter, &padded, &[]);
        send_key.zeroize();
        let ct = ct.ok_or(Error::DecryptionFailed)?;

        let mut wire = Vec::with_capacity(TRANSPORT_HEADER_LEN + ct.len());
        wire.extend_from_slice(&[MSG_TRANSPORT_DATA, 0, 0, 0]);
        wire.extend_from_slice(&peer_index.to_le_bytes());
        wire.extend_from_slice(&counter.to_le_bytes());
        wire.extend_from_slice(&ct);

        self.socket.send_to(&wire, endpoint).await?;
        Ok(())
    }
}

/// 100% pure-Rust async Tokio WireGuard (`Noise_IKpsk2`) inbound server.
#[derive(Clone)]
pub struct WireGuardServer {
    state: Arc<DeviceState>,
}

impl WireGuardServer {
    pub fn new(config: ServerConfig) -> Result<Self> {
        let public_key = x25519_public(&config.private_key);
        let mac1_k = mac1_key(&public_key);
        let mut peers = HashMap::with_capacity(config.peers.len());
        let mut seen_prefixes: HashSet<IpPrefix> = HashSet::new();

        for p in &config.peers {
            if p.public_key == public_key {
                return Err(Error::InvalidConfig(
                    "peer public key must not equal server public key".into(),
                ));
            }
            if peers.contains_key(&p.public_key) {
                return Err(Error::InvalidConfig(
                    "duplicate WireGuard peer public key".into(),
                ));
            }
            for &prefix in &p.allowed_ips {
                if !seen_prefixes.insert(prefix) {
                    return Err(Error::InvalidConfig(
                        "duplicate AllowedIPs prefix across WireGuard peers".into(),
                    ));
                }
            }
            let precomputed_dh_ss = x25519_dh(&config.private_key, &p.public_key)
                .ok_or_else(|| Error::InvalidConfig("low-order peer public key".into()))?;
            peers.insert(
                p.public_key,
                PeerRuntime {
                    config: p.clone(),
                    precomputed_dh_ss,
                    last_timestamp: None,
                    endpoint: None,
                    current_index: None,
                    previous_index: None,
                    next_index: None,
                    needs_keepalive_since: None,
                },
            );
        }

        Ok(Self {
            state: Arc::new(DeviceState {
                listen: config.listen.clone(),
                private_key: config.private_key,
                public_key,
                mac1_key: mac1_k,
                inner: Mutex::new(DeviceInner {
                    peers,
                    sessions: HashMap::new(),
                }),
                cookie: Mutex::new(CookieState::new()),
            }),
        })
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.state.public_key
    }

    pub async fn run<F, Fut>(&self, on_packet: F) -> Result<()>
    where
        F: Fn(WireGuardHandle, PeerInfo, Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let sock =
            UdpSocket::bind((self.state.listen.host.as_str(), self.state.listen.port)).await?;
        self.serve_socket(Arc::new(sock), on_packet).await
    }

    pub async fn serve_socket<F, Fut>(&self, socket: Arc<UdpSocket>, on_packet: F) -> Result<()>
    where
        F: Fn(WireGuardHandle, PeerInfo, Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let handle = WireGuardHandle {
            state: Arc::clone(&self.state),
            socket: Arc::clone(&socket),
        };
        let on_packet = Arc::new(on_packet);

        // Spawn one bounded sequential delivery worker per peer (preserves TCP ordering & prevents OOM)
        let mut peer_senders: HashMap<[u8; 32], mpsc::Sender<(PeerInfo, Vec<u8>)>> = HashMap::new();
        let mut worker_handles = Vec::new();
        {
            let inner = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            for &pk in inner.peers.keys() {
                let (tx, mut rx) = mpsc::channel::<(PeerInfo, Vec<u8>)>(PEER_DELIVERY_QUEUE_CAP);
                let cb = Arc::clone(&on_packet);
                let h = handle.clone();
                let worker = tokio::spawn(async move {
                    while let Some((info, pkt)) = rx.recv().await {
                        cb(h.clone(), info, pkt).await;
                    }
                });
                peer_senders.insert(pk, tx);
                worker_handles.push(worker);
            }
        }
        struct WorkerCleanup(Vec<tokio::task::JoinHandle<()>>);
        impl Drop for WorkerCleanup {
            fn drop(&mut self) {
                for h in &self.0 {
                    h.abort();
                }
            }
        }
        let _worker_cleanup = WorkerCleanup(worker_handles);

        let mut reap_interval = tokio::time::interval(SESSION_REAP_INTERVAL);
        reap_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut keepalive_interval = tokio::time::interval(KEEPALIVE_CHECK_INTERVAL);
        keepalive_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let mut buf = vec![0u8; 65_535];
        loop {
            tokio::select! {
                _ = reap_interval.tick() => {
                    let mut inner = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
                    inner.reap_expired_sessions();
                }
                _ = keepalive_interval.tick() => {
                    // WireGuard §6.5: transmit an empty Type 4 keepalive packet if a peer sent us
                    // authenticated data and we have not sent anything back within KEEPALIVE_TIMEOUT.
                    let due: Vec<(SocketAddr, u32, u64, [u8; 32])> = {
                        let mut inner = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
                        let mut candidates = Vec::new();
                        for pr in inner.peers.values_mut() {
                            if pr
                                .needs_keepalive_since
                                .is_some_and(|t| t.elapsed() >= KEEPALIVE_TIMEOUT)
                            {
                                pr.needs_keepalive_since = None;
                                if let (Some(ep), Some(local_idx)) = (pr.endpoint, pr.current_index) {
                                    candidates.push((ep, local_idx));
                                }
                            }
                        }
                        let mut out = Vec::new();
                        for (ep, local_idx) in candidates {
                            if let Some(sess) = inner.sessions.get_mut(&local_idx)
                                && sess.created.elapsed() < REJECT_AFTER_TIME
                                    && sess.send_counter < REJECT_AFTER_MESSAGES
                                {
                                    let counter = sess.send_counter;
                                    sess.send_counter += 1;
                                    out.push((ep, sess.peer_index, counter, sess.send_key));
                                }
                        }
                        out
                    };
                    for (ep, peer_index, counter, mut send_key) in due {
                        let ct = aead_encrypt(&send_key, counter, &[], &[]);
                        send_key.zeroize();
                        if let Some(ct) = ct {
                            let mut wire = Vec::with_capacity(TRANSPORT_HEADER_LEN + ct.len());
                            wire.extend_from_slice(&[MSG_TRANSPORT_DATA, 0, 0, 0]);
                            wire.extend_from_slice(&peer_index.to_le_bytes());
                            wire.extend_from_slice(&counter.to_le_bytes());
                            wire.extend_from_slice(&ct);
                            let _ = socket.send_to(&wire, ep).await;
                        }
                    }
                }
                recv = socket.recv_from(&mut buf) => {
                    let (n, peer_addr) = match recv {
                        Ok(pair) => pair,
                        Err(err) if is_transient_udp_error(&err) => continue,
                        Err(err) => return Err(Error::Io(err)),
                    };
                    if n < 4 {
                        continue;
                    }
                    match buf[0] {
                        MSG_HANDSHAKE_INIT => {
                            let msg = &buf[..n];
                            // 1. Cheap MAC1 verification completely outside mutex
                            if !verify_initiation_mac1(msg, &self.state.mac1_key) {
                                continue;
                            }

                            // 2. Under-load MAC2 / Cookie Reply DoS defense
                            let cookie_reply = {
                                let mut cs = self.state.cookie.lock().unwrap_or_else(|e| e.into_inner());
                                if cs.note_handshake_and_check_load() {
                                    let cookie = cs.cookie_for_ip(peer_addr.ip());
                                    if !verify_initiation_mac2(msg, &cookie) {
                                        let sender_idx = u32::from_le_bytes(msg[4..8].try_into().unwrap());
                                        let init_mac1: [u8; 16] = msg[116..132].try_into().unwrap();
                                        build_cookie_reply(&self.state.public_key, sender_idx, &init_mac1, &cookie)
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            };
                            if let Some(reply) = cookie_reply {
                                let _ = socket.send_to(&reply, peer_addr).await;
                                continue;
                            }

                            // 3. Verify initiation (X25519 + AEAD) OUTSIDE the mutex; only briefly lock to fetch peer precomputed dh_ss
                            let verified = verify_initiation(
                                msg,
                                &self.state.private_key,
                                &self.state.public_key,
                                |pk| {
                                    let inner = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
                                    inner
                                        .peers
                                        .get(pk)
                                        .map(|p| (p.config.preshared_key, p.precomputed_dh_ss))
                                },
                            );
                            let Ok(init) = verified else {
                                continue;
                            };

                            // 4. Check strict TAI64N monotonicity & allocate collision-free CSPRNG index ONLY after auth succeeds
                            let local_idx = {
                                let inner = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
                                let ts_ok = inner
                                    .peers
                                    .get(&init.peer_public)
                                    .is_some_and(|p| p.last_timestamp.is_none_or(|prev| init.timestamp > prev));
                                if !ts_ok {
                                    continue;
                                }
                                let Some(idx) = inner.allocate_random_index() else {
                                    continue;
                                };
                                idx
                            };

                            // 5. Build Type 2 response (ephemeral X25519 + KDF) OUTSIDE the mutex
                            let Ok(hs_resp) = build_response(&init, local_idx) else {
                                continue;
                            };

                            // 6. Commit into `next_index` (NOT `current_index`! Wait for initiator Type 4 confirmation per §5.4.5/§6.2)
                            let committed = {
                                let mut inner = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
                                if let Some(pr) = inner.peers.get_mut(&init.peer_public) {
                                    if pr.last_timestamp.is_some_and(|prev| init.timestamp <= prev) {
                                        false
                                    } else {
                                        pr.last_timestamp = Some(init.timestamp);
                                        pr.endpoint = Some(peer_addr);
                                        let old_next = pr.next_index.replace(local_idx);
                                        if let Some(evicted) = old_next {
                                            inner.sessions.remove(&evicted);
                                        }
                                        inner.sessions.insert(
                                            local_idx,
                                            ActiveSession {
                                                peer_public: init.peer_public,
                                                peer_index: init.peer_sender_index,
                                                recv_key: hs_resp.recv_key,
                                                send_key: hs_resp.send_key,
                                                send_counter: 0,
                                                replay: ReplayWindow::new(),
                                                created: Instant::now(),
                                            },
                                        );
                                        true
                                    }
                                } else {
                                    false
                                }
                            };
                            if committed {
                                let _ = socket.send_to(&hs_resp.response_bytes, peer_addr).await;
                            }
                        }
                        MSG_TRANSPORT_DATA => {
                            if n < TRANSPORT_HEADER_LEN + AEAD_TAG_LEN || buf[1..4] != [0, 0, 0] {
                                continue;
                            }
                            let recv_idx = u32::from_le_bytes(buf[4..8].try_into().unwrap());
                            let counter = u64::from_le_bytes(buf[8..16].try_into().unwrap());
                            let ciphertext = &buf[16..n];

                            // Snapshot key & run pre-AEAD replay check under brief lock
                            let snapshot = {
                                let inner = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
                                inner.sessions.get(&recv_idx).and_then(|sess| {
                                    if sess.created.elapsed() >= REJECT_AFTER_TIME
                                        || counter >= REJECT_AFTER_MESSAGES
                                        || !sess.replay.check(counter)
                                    {
                                        None
                                    } else {
                                        Some((sess.peer_public, sess.recv_key))
                                    }
                                })
                            };
                            let Some((peer_pk, mut recv_key)) = snapshot else {
                                continue;
                            };

                            // Decrypt OUTSIDE the mutex
                            let plain_opt = aead_decrypt(&recv_key, counter, ciphertext, &[]);
                            recv_key.zeroize();
                            let Some(plain) = plain_opt else {
                                continue;
                            };

                            // Commit replay bit, promote `next_index -> current_index`, update roaming endpoint, check AllowedIPs
                            let delivered = {
                                let mut inner = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
                                let marked = inner
                                    .sessions
                                    .get_mut(&recv_idx)
                                    .is_some_and(|sess| sess.replay.mark(counter));
                                if !marked {
                                    None
                                } else {
                                    let evicted_prev = if let Some(pr) = inner.peers.get_mut(&peer_pk) {
                                        pr.endpoint = Some(peer_addr);
                                        if !plain.is_empty() && pr.needs_keepalive_since.is_none() {
                                            pr.needs_keepalive_since = Some(Instant::now());
                                        }
                                        if pr.next_index == Some(recv_idx) {
                                            pr.next_index = None;
                                            let old_prev = pr.previous_index.take();
                                            pr.previous_index = pr.current_index.replace(recv_idx);
                                            old_prev
                                        } else {
                                            None
                                        }
                                    } else {
                                        None
                                    };
                                    if let Some(old_prev) = evicted_prev {
                                        inner.sessions.remove(&old_prev);
                                    }

                                    if plain.is_empty() {
                                        None // valid keepalive / handshake confirmation packet
                                    } else if let Some((src_ip, real_len)) = parse_ip_packet_src_and_len(&plain) {
                                        // Cryptokey routing: the source must route back to this
                                        // very peer. Merely lying inside one of its AllowedIPs is
                                        // not enough when another peer owns a longer prefix.
                                        inner.peers.get(&peer_pk).and_then(|pr| {
                                            if route_peer(&inner.peers, src_ip) == Some(peer_pk) {
                                                Some((
                                                    peer_pk,
                                                    PeerInfo {
                                                        name: pr.config.name.clone(),
                                                        public_key: peer_pk,
                                                        endpoint: peer_addr,
                                                    },
                                                    plain[..real_len].to_vec(),
                                                ))
                                            } else {
                                                None
                                            }
                                        })
                                    } else {
                                        None
                                    }
                                }
                            };

                            if let Some((pk, info, pkt)) = delivered
                                && let Some(tx) = peer_senders.get(&pk)
                            {
                                let _ = tx.try_send((info, pkt));
                            }
                        }
                        _ => continue,
                    }
                }
            }
        }
    }
}

fn parse_ip_packet_src_and_len(pkt: &[u8]) -> Option<(IpAddr, usize)> {
    let ver = pkt.first()? >> 4;
    match ver {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 {
                return None;
            }
            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if total_len < ihl || total_len > pkt.len() {
                return None;
            }
            let src = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            Some((src, total_len))
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            let total_len = 40usize.checked_add(payload_len)?;
            if total_len > pkt.len() {
                return None;
            }
            let mut src_octs = [0u8; 16];
            src_octs.copy_from_slice(&pkt[8..24]);
            Some((IpAddr::V6(Ipv6Addr::from(src_octs)), total_len))
        }
        _ => None,
    }
}

fn extract_ip_dst(pkt: &[u8]) -> Option<IpAddr> {
    let ver = pkt.first()? >> 4;
    match ver {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            Some(IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])))
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let mut octs = [0u8; 16];
            octs.copy_from_slice(&pkt[24..40]);
            Some(IpAddr::V6(Ipv6Addr::from(octs)))
        }
        _ => None,
    }
}

fn is_transient_udp_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
    ) || matches!(err.raw_os_error(), Some(10054) | Some(10040))
}
