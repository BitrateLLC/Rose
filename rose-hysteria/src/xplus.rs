//! Pure-Rust Hysteria v1 **XPlus** UDP packet obfuscator (16-byte salt + SHA-256)
//! and `quinn::AsyncUdpSocket` wrapper.

use rose_core::quic::quinn::udp::{RecvMeta, Transmit};
use rose_core::quic::quinn::{AsyncUdpSocket, UdpPoller};
use sha2::{Digest, Sha256};
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

const SALT_LEN: usize = 16;

/// Hysteria v1 XPlus XOR-with-SHA-256 packet obfuscator.
#[derive(Clone)]
pub struct XPlusObfs {
    psk: Vec<u8>,
}

impl fmt::Debug for XPlusObfs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XPlusObfs")
            .field("psk", &"<redacted>")
            .finish()
    }
}

impl XPlusObfs {
    pub fn new(password: impl Into<Vec<u8>>) -> Self {
        Self {
            psk: password.into(),
        }
    }

    pub fn obfuscate(&self, payload: &[u8]) -> Vec<u8> {
        let mut salt = [0u8; SALT_LEN];
        let _ = getrandom::getrandom(&mut salt);
        self.obfuscate_with_salt(payload, salt)
    }

    pub fn obfuscate_with_salt(&self, payload: &[u8], salt: [u8; SALT_LEN]) -> Vec<u8> {
        let key = self.derive_key(&salt);
        let mut out = Vec::with_capacity(SALT_LEN + payload.len());
        out.extend_from_slice(&salt);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ key[i & 31]);
        }
        out
    }

    pub fn deobfuscate(&self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() <= SALT_LEN {
            return None;
        }
        let key = self.derive_key(&packet[..SALT_LEN]);
        let mut out = Vec::with_capacity(packet.len() - SALT_LEN);
        for (i, &b) in packet[SALT_LEN..].iter().enumerate() {
            out.push(b ^ key[i & 31]);
        }
        Some(out)
    }

    pub fn deobfuscate_into(&self, packet: &[u8], dst: &mut [u8]) -> Option<usize> {
        if packet.len() <= SALT_LEN {
            return None;
        }
        let plain_len = packet.len() - SALT_LEN;
        if plain_len > dst.len() {
            return None;
        }
        let key = self.derive_key(&packet[..SALT_LEN]);
        for (i, (&src, out)) in packet[SALT_LEN..].iter().zip(&mut dst[..plain_len]).enumerate() {
            *out = src ^ key[i & 31];
        }
        Some(plain_len)
    }

    fn derive_key(&self, salt: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(&self.psk);
        h.update(salt);
        h.finalize().into()
    }
}

/// `quinn::AsyncUdpSocket` wrapper applying Hysteria v1 XPlus obfuscation.
pub struct XPlusUdpSocket {
    socket: Arc<UdpSocket>,
    obfs: XPlusObfs,
    recv_scratch: Mutex<Vec<u8>>,
}

impl fmt::Debug for XPlusUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XPlusUdpSocket")
            .field("local_addr", &self.socket.local_addr())
            .field("obfs", &self.obfs)
            .finish()
    }
}

impl XPlusUdpSocket {
    pub fn new(socket: UdpSocket, obfs: XPlusObfs) -> Self {
        Self {
            socket: Arc::new(socket),
            obfs,
            recv_scratch: Mutex::new(vec![0u8; 2048]),
        }
    }
}

struct XPlusPoller(Arc<UdpSocket>);

impl fmt::Debug for XPlusPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("XPlusPoller")
    }
}

impl UdpPoller for XPlusPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_send_ready(cx)
    }
}

fn is_transient_udp_recv_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::Interrupted
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
    ) || matches!(err.raw_os_error(), Some(10040 | 10052 | 10054))
}

impl AsyncUdpSocket for XPlusUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(XPlusPoller(Arc::clone(&self.socket)))
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let obfuscated = self.obfs.obfuscate(transmit.contents);
        self.socket
            .try_send_to(&obfuscated, transmit.destination)
            .map(|_| ())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let needed = bufs[0].len().saturating_add(SALT_LEN).min(65_535);
        let mut scratch = self.recv_scratch.lock().unwrap_or_else(|e| e.into_inner());
        if scratch.len() < needed {
            scratch.resize(needed, 0);
        }
        loop {
            let mut rb = ReadBuf::new(&mut scratch[..needed]);
            match self.socket.poll_recv_from(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::WouldBlock => {
                    return Poll::Pending;
                }
                Poll::Ready(Err(err)) if is_transient_udp_recv_error(&err) => continue,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(addr)) => {
                    let filled = rb.filled();
                    let Some(plain_len) = self.obfs.deobfuscate_into(filled, &mut bufs[0]) else {
                        continue;
                    };
                    meta[0] = RecvMeta {
                        addr,
                        len: plain_len,
                        stride: plain_len,
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn may_fragment(&self) -> bool {
        true
    }
}
