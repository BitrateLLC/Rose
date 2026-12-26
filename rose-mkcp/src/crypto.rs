use rose_core::aes_gcm::aead::{Aead, KeyInit};
use rose_core::aes_gcm::{Aes128Gcm, Nonce};
use sha2::{Digest, Sha256};

/// Xray-core mKCP packet encryption mode.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum MkcpSecurity {
    /// No packet-level encryption (plaintext KCP segments).
    #[default]
    None,
    /// Legacy Xray-core mKCP `original` (FNV1a-32 checksum + length + 4-byte XOR chain).
    Original,
    /// Xray-core mKCP `aes-128-gcm` (12-byte random nonce + AES-128-GCM keyed by `SHA256(seed)[..16]`).
    Aes128Gcm { seed: String },
}

pub(crate) enum PacketCipher {
    None,
    Original,
    Aes128Gcm(Box<Aes128Gcm>),
}

impl PacketCipher {
    pub(crate) fn from_security(sec: &MkcpSecurity) -> Self {
        match sec {
            MkcpSecurity::None => Self::None,
            MkcpSecurity::Original => Self::Original,
            MkcpSecurity::Aes128Gcm { seed } => {
                let hash = Sha256::digest(seed.as_bytes());
                let cipher = Aes128Gcm::new_from_slice(&hash[..16]).expect("16-byte AES-128 key");
                Self::Aes128Gcm(Box::new(cipher))
            }
        }
    }

    pub(crate) fn overhead(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Original => 6,
            Self::Aes128Gcm(_) => 12 + 16,
        }
    }

    pub(crate) fn seal(&self, plaintext: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::None => Some(plaintext.to_vec()),
            Self::Original => {
                let plen = u16::try_from(plaintext.len()).ok()?;
                let mut dst = Vec::with_capacity(6 + plaintext.len() + 4);
                dst.extend_from_slice(&[0u8; 4]);
                dst.extend_from_slice(&plen.to_be_bytes());
                dst.extend_from_slice(plaintext);
                let hash = fnv1a_32(&dst[4..]);
                dst[..4].copy_from_slice(&hash.to_be_bytes());
                let orig_len = dst.len();
                let xtra = (4 - orig_len % 4) % 4;
                dst.resize(orig_len + xtra, 0);
                xor_fwd(&mut dst);
                dst.truncate(orig_len);
                Some(dst)
            }
            Self::Aes128Gcm(cipher) => {
                let mut nonce_bytes = [0u8; 12];
                getrandom::fill(&mut nonce_bytes).ok()?;
                let ct = cipher
                    .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
                    .ok()?;
                let mut out = Vec::with_capacity(12 + ct.len());
                out.extend_from_slice(&nonce_bytes);
                out.extend_from_slice(&ct);
                Some(out)
            }
        }
    }

    pub(crate) fn open(&self, ciphertext: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::None => Some(ciphertext.to_vec()),
            Self::Original => {
                if ciphertext.len() < 6 {
                    return None;
                }
                let mut dst = ciphertext.to_vec();
                let orig_len = dst.len();
                let xtra = (4 - orig_len % 4) % 4;
                dst.resize(orig_len + xtra, 0);
                xor_bkd(&mut dst);
                dst.truncate(orig_len);

                let expected = u32::from_be_bytes([dst[0], dst[1], dst[2], dst[3]]);
                if fnv1a_32(&dst[4..]) != expected {
                    return None;
                }
                let len = u16::from_be_bytes([dst[4], dst[5]]) as usize;
                if dst.len() - 6 != len {
                    return None;
                }
                Some(dst[6..].to_vec())
            }
            Self::Aes128Gcm(cipher) => {
                if ciphertext.len() < 12 + 16 {
                    return None;
                }
                cipher
                    .decrypt(Nonce::from_slice(&ciphertext[..12]), &ciphertext[12..])
                    .ok()
            }
        }
    }
}

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c9dc5;
    for &b in data {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x01000193);
    }
    hash
}

fn xor_fwd(x: &mut [u8]) {
    for i in 4..x.len() {
        x[i] ^= x[i - 4];
    }
}

fn xor_bkd(x: &mut [u8]) {
    for i in (4..x.len()).rev() {
        x[i] ^= x[i - 4];
    }
}
