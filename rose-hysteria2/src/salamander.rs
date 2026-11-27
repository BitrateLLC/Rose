//! Pure-Rust Hysteria 2 **Salamander** UDP obfuscator (RFC 7693 BLAKE2b-256)
//! and `quinn::AsyncUdpSocket` wrapper.

use rose_core::quic::quinn::udp::{RecvMeta, Transmit};
use rose_core::quic::quinn::{AsyncUdpSocket, UdpPoller};
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

const SALT_LEN: usize = 8;

/// Hysteria 2 Salamander XOR-with-BLAKE2b-256 packet obfuscator.
#[derive(Clone)]
pub struct SalamanderObfs {
    psk: Vec<u8>,
}

impl fmt::Debug for SalamanderObfs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderObfs")
            .field("psk", &"<redacted>")
            .finish()
    }
}

impl SalamanderObfs {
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
            out.push(b ^ key[i % 32]);
        }
        out
    }

    /// Deobfuscates a Salamander packet. Rejects empty payloads (`len <= 8`) per spec.
    pub fn deobfuscate(&self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() <= SALT_LEN {
            return None;
        }
        let salt = &packet[..SALT_LEN];
        let key = self.derive_key(salt);
        let mut out = Vec::with_capacity(packet.len() - SALT_LEN);
        for (i, &b) in packet[SALT_LEN..].iter().enumerate() {
            out.push(b ^ key[i % 32]);
        }
        Some(out)
    }

    /// Deobfuscates directly into `dst`, returning the number of plaintext bytes written.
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
            *out = src ^ key[i % 32];
        }
        Some(plain_len)
    }

    fn derive_key(&self, salt: &[u8]) -> [u8; 32] {
        let mut input = Vec::with_capacity(self.psk.len() + salt.len());
        input.extend_from_slice(&self.psk);
        input.extend_from_slice(salt);
        blake2b_256(&input)
    }
}

/// `quinn::AsyncUdpSocket` wrapper that applies Hysteria 2 Salamander obfuscation to every UDP datagram.
pub struct SalamanderUdpSocket {
    socket: Arc<UdpSocket>,
    obfs: SalamanderObfs,
    recv_scratch: Mutex<Vec<u8>>,
}

impl fmt::Debug for SalamanderUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderUdpSocket")
            .field("local_addr", &self.socket.local_addr())
            .field("obfs", &self.obfs)
            .finish()
    }
}

impl SalamanderUdpSocket {
    pub fn new(socket: UdpSocket, obfs: SalamanderObfs) -> Self {
        Self {
            socket: Arc::new(socket),
            obfs,
            recv_scratch: Mutex::new(vec![0u8; 2048]),
        }
    }
}

struct SalamanderPoller(Arc<UdpSocket>);

impl fmt::Debug for SalamanderPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SalamanderPoller")
    }
}

impl UdpPoller for SalamanderPoller {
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
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
    ) || matches!(err.raw_os_error(), Some(10040 | 10052 | 10054))
}

impl AsyncUdpSocket for SalamanderUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(SalamanderPoller(Arc::clone(&self.socket)))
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

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        // Underlying socket does not force DF and Salamander adds 8 bytes of salt overhead,
        // so report true to prevent Quinn PMTUD from overshooting the path MTU.
        true
    }
}

/// Pure-Rust RFC 7693 BLAKE2b-256 (unkeyed, 32-byte digest).
pub fn blake2b_256(input: &[u8]) -> [u8; 32] {
    const IV: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    const SIGMA: [[usize; 16]; 12] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    ];

    let mut h = IV;
    h[0] ^= 0x0101_0000 ^ 32;

    let compress = |h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool| {
        let mut m = [0u64; 16];
        for i in 0..16 {
            m[i] = u64::from_le_bytes([
                block[i * 8],
                block[i * 8 + 1],
                block[i * 8 + 2],
                block[i * 8 + 3],
                block[i * 8 + 4],
                block[i * 8 + 5],
                block[i * 8 + 6],
                block[i * 8 + 7],
            ]);
        }
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= t as u64;
        v[13] ^= (t >> 64) as u64;
        if last {
            v[14] = !v[14];
        }

        let mix = |v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64| {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(32);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(24);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(63);
        };

        for s in &SIGMA {
            mix(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            mix(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            mix(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            mix(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            mix(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            mix(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            mix(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            mix(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }

        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
    };

    let mut offset = 0usize;
    let mut t: u128 = 0;
    while input.len().saturating_sub(offset) > 128 {
        let mut block = [0u8; 128];
        block.copy_from_slice(&input[offset..offset + 128]);
        t += 128;
        compress(&mut h, &block, t, false);
        offset += 128;
    }

    let mut last_block = [0u8; 128];
    let rem = input.len() - offset;
    last_block[..rem].copy_from_slice(&input[offset..]);
    t += rem as u128;
    compress(&mut h, &last_block, t, true);

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&h[i].to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn blake2b_256_matches_official_vectors() {
        assert_eq!(
            hex(&blake2b_256(b"")),
            "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
        );
        assert_eq!(
            hex(&blake2b_256(b"abc")),
            "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
        );
    }

    #[test]
    fn salamander_roundtrip() {
        let obfs = SalamanderObfs::new(b"salamander-psk");
        let plain = b"hello-quic-packet";
        let wire = obfs.obfuscate(plain);
        assert_eq!(wire.len(), plain.len() + 8);
        assert_ne!(&wire[8..], plain);
        assert_eq!(obfs.deobfuscate(&wire).unwrap(), plain);
        assert!(obfs.deobfuscate(&[1, 2, 3]).is_none());
        assert!(obfs.deobfuscate(&[0u8; 8]).is_none());
    }
}
