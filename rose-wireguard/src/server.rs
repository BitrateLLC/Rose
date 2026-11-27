use crate::crypto::{aead_decrypt, aead_encrypt, x25519_public};
use crate::noise::{
    mac1_key, respond_to_initiation, AEAD_TAG_LEN, MSG_HANDSHAKE_INIT, MSG_TRANSPORT_DATA,
    TRANSPORT_HEADER_LEN,
};
use crate::replay::ReplayWindow;
use crate::{Endpoint, Error, Result};
use base64ct::{Base64, Encoding};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);

/// CIDR prefix for WireGuard `AllowedIPs` routing and source-IP validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpPrefix {
    pub ip: IpAddr,
    pub prefix_len: u8,
}

impl IpPrefix {
    pub fn new(ip: IpAddr, prefix_len: u8) -> Result<Self> {
        let max_bits = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix_len > max_bits {
            return Err(Error::InvalidConfig("CIDR prefix length out of range".into()));
        }
        Ok(Self { ip, prefix_len })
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

struct PeerRuntime {
    config: PeerConfig,
    last_timestamp: Option<[u8; 12]>,
    endpoint: Option<SocketAddr>,
    current_index: Option<u32>,
    previous_index: Option<u32>,
}

struct DeviceState {
    listen: Endpoint,
    private_key: [u8; 32],
    public_key: [u8; 32],
    mac1_key: [u8; 32],
    next_index: AtomicU32,
    inner: Mutex<DeviceInner>,
}

struct DeviceInner {
    peers: HashMap<[u8; 32], PeerRuntime>,
    sessions: HashMap<u32, ActiveSession>,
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
    pub async fn send_ip_packet(&self, ip_packet: &[u8]) -> Result<()> {
        let dst_ip = extract_ip_dst(ip_packet).ok_or(Error::NoRoute)?;

        let (endpoint, wire) = {
            let mut inner = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            // Longest-prefix match across configured peers
            let mut best_peer: Option<([u8; 32], u8)> = None;
            for (pk, pr) in &inner.peers {
                for prefix in &pr.config.allowed_ips {
                    if prefix.contains(dst_ip)
                        && best_peer.is_none_or(|(_, best_len)| prefix.prefix_len > best_len)
                    {
                        best_peer = Some((*pk, prefix.prefix_len));
                    }
                }
            }
            let (peer_pk, _) = best_peer.ok_or(Error::NoRoute)?;
            let pr = inner.peers.get(&peer_pk).ok_or(Error::NoRoute)?;
            let endpoint = pr.endpoint.ok_or(Error::NoRoute)?;
            let local_idx = pr.current_index.ok_or(Error::NoRoute)?;
            let sess = inner.sessions.get_mut(&local_idx).ok_or(Error::NoRoute)?;
            if sess.created.elapsed() >= REJECT_AFTER_TIME
                || sess.send_counter >= REJECT_AFTER_MESSAGES
            {
                return Err(Error::Handshake("WireGuard session expired".into()));
            }
            let counter = sess.send_counter;
            sess.send_counter += 1;
            let peer_index = sess.peer_index;

            // Pad plaintext to 16-byte multiple per WireGuard spec
            let padded_len = (ip_packet.len() + 15) & !15;
            let mut padded = vec![0u8; padded_len];
            padded[..ip_packet.len()].copy_from_slice(ip_packet);
            let ct = aead_encrypt(&sess.send_key, counter, &padded, &[])
                .ok_or(Error::DecryptionFailed)?;

            let mut wire = Vec::with_capacity(TRANSPORT_HEADER_LEN + ct.len());
            wire.extend_from_slice(&[MSG_TRANSPORT_DATA, 0, 0, 0]);
            wire.extend_from_slice(&peer_index.to_le_bytes());
            wire.extend_from_slice(&counter.to_le_bytes());
            wire.extend_from_slice(&ct);
            (endpoint, wire)
        };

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
        for p in config.peers {
            if p.public_key == public_key {
                return Err(Error::InvalidConfig(
                    "peer public key must not equal server public key".into(),
                ));
            }
            if peers.contains_key(&p.public_key) {
                return Err(Error::InvalidConfig("duplicate WireGuard peer public key".into()));
            }
            peers.insert(
                p.public_key,
                PeerRuntime {
                    config: p,
                    last_timestamp: None,
                    endpoint: None,
                    current_index: None,
                    previous_index: None,
                },
            );
        }
        Ok(Self {
            state: Arc::new(DeviceState {
                listen: config.listen,
                private_key: config.private_key,
                public_key,
                mac1_key: mac1_k,
                next_index: AtomicU32::new(1),
                inner: Mutex::new(DeviceInner {
                    peers,
                    sessions: HashMap::new(),
                }),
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
        let mut buf = vec![0u8; 65_535];

        loop {
            let (n, peer_addr) = match socket.recv_from(&mut buf).await {
                Ok(pair) => pair,
                Err(err) if is_transient_udp_error(&err) => continue,
                Err(err) => return Err(Error::Io(err)),
            };
            if n < 4 {
                continue;
            }
            match buf[0] {
                MSG_HANDSHAKE_INIT => {
                    let local_idx = self.allocate_index();
                    let resp_bytes = {
                        let mut inner = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
                        let res = respond_to_initiation(
                            &buf[..n],
                            &self.state.private_key,
                            &self.state.public_key,
                            &self.state.mac1_key,
                            local_idx,
                            |pk| inner.peers.get(pk).map(|p| p.config.preshared_key),
                            |pk, ts| {
                                inner
                                    .peers
                                    .get(pk)
                                    .is_some_and(|p| p.last_timestamp.is_none_or(|prev| ts > &prev))
                            },
                        );
                        match res {
                            Ok(hs) => {
                                let prev_to_drop = if let Some(pr) = inner.peers.get_mut(&hs.peer_public) {
                                    pr.last_timestamp = Some(hs.timestamp);
                                    pr.endpoint = Some(peer_addr);
                                    let evicted = pr.previous_index.take();
                                    pr.previous_index = pr.current_index.replace(local_idx);
                                    evicted
                                } else {
                                    None
                                };
                                if let Some(old_idx) = prev_to_drop {
                                    inner.sessions.remove(&old_idx);
                                }
                                inner.sessions.insert(
                                    local_idx,
                                    ActiveSession {
                                        peer_public: hs.peer_public,
                                        peer_index: hs.peer_sender_index,
                                        recv_key: hs.recv_key,
                                        send_key: hs.send_key,
                                        send_counter: 0,
                                        replay: ReplayWindow::new(),
                                        created: Instant::now(),
                                    },
                                );
                                Some(hs.response_bytes)
                            }
                            Err(_) => None,
                        }
                    };
                    if let Some(resp) = resp_bytes {
                        let _ = socket.send_to(&resp, peer_addr).await;
                    }
                }
                MSG_TRANSPORT_DATA => {
                    if n < TRANSPORT_HEADER_LEN + AEAD_TAG_LEN {
                        continue;
                    }
                    let recv_idx = u32::from_le_bytes(buf[4..8].try_into().unwrap());
                    let counter = u64::from_le_bytes(buf[8..16].try_into().unwrap());
                    let ciphertext = &buf[16..n];

                    let delivered = {
                        let mut inner = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
                        let decrypted = if let Some(sess) = inner.sessions.get_mut(&recv_idx) {
                            if sess.created.elapsed() >= REJECT_AFTER_TIME
                                || counter >= REJECT_AFTER_MESSAGES
                                || !sess.replay.check(counter)
                            {
                                None
                            } else if let Some(plain) = aead_decrypt(&sess.recv_key, counter, ciphertext, &[]) {
                                if sess.replay.mark(counter) {
                                    Some((sess.peer_public, plain))
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        };

                        if let Some((peer_pk, plain)) = decrypted {
                            if let Some(pr) = inner.peers.get_mut(&peer_pk) {
                                // Authenticated roaming update
                                pr.endpoint = Some(peer_addr);
                                if plain.is_empty() {
                                    // Valid keepalive packet
                                    None
                                } else if let Some((src_ip, real_len)) = parse_ip_packet_src_and_len(&plain) {
                                    let allowed = pr.config.allowed_ips.iter().any(|p| p.contains(src_ip));
                                    if allowed {
                                        let pkt = plain[..real_len].to_vec();
                                        let info = PeerInfo {
                                            name: pr.config.name.clone(),
                                            public_key: peer_pk,
                                            endpoint: peer_addr,
                                        };
                                        Some((info, pkt))
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    };

                    if let Some((info, pkt)) = delivered {
                        let cb = Arc::clone(&on_packet);
                        let h = handle.clone();
                        tokio::spawn(async move {
                            cb(h, info, pkt).await;
                        });
                    }
                }
                _ => continue,
            }
        }
    }

    fn allocate_index(&self) -> u32 {
        loop {
            let v = self.state.next_index.fetch_add(1, Ordering::Relaxed);
            if v != 0 {
                return v;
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
            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if total_len < 20 || total_len > pkt.len() {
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
