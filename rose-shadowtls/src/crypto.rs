use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

#[cfg(test)]
#[path = "../tests/unit/crypto.rs"]
mod tests;

/// Stateful HMAC-SHA1 supporting ShadowTLS v2 handshake transcript hashing and v3 frame chaining.
#[derive(Clone)]
pub(crate) struct HmacSha1 {
    inner: Sha1,
    outer_key: [u8; 64],
}

impl HmacSha1 {
    pub(crate) fn new(key: &[u8]) -> Self {
        let mut key_block = [0u8; 64];
        if key.len() > 64 {
            let mut h = Sha1::new();
            h.update(key);
            key_block[..20].copy_from_slice(&h.finalize());
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }
        let mut inner_key = [0x36u8; 64];
        let mut outer_key = [0x5Cu8; 64];
        for i in 0..64 {
            inner_key[i] ^= key_block[i];
            outer_key[i] ^= key_block[i];
        }
        let mut inner = Sha1::new();
        inner.update(inner_key);
        Self { inner, outer_key }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub(crate) fn digest(&self) -> [u8; 20] {
        let inner_hash = self.inner.clone().finalize();
        let mut outer = Sha1::new();
        outer.update(self.outer_key);
        outer.update(inner_hash);
        outer.finalize().into()
    }

    pub(crate) fn digest4(&self) -> [u8; 4] {
        let d = self.digest();
        [d[0], d[1], d[2], d[3]]
    }

    pub(crate) fn digest8(&self) -> [u8; 8] {
        let d = self.digest();
        let mut out = [0u8; 8];
        out.copy_from_slice(&d[..8]);
        out
    }

    pub(crate) fn sign_v3_frame(&mut self, payload: &[u8]) -> [u8; 4] {
        self.update(payload);
        let tag = self.digest4();
        self.update(&tag);
        tag
    }

    pub(crate) fn verify_v3_frame(&mut self, expected_tag: &[u8; 4], payload: &[u8]) -> bool {
        let mut probe = self.clone();
        probe.update(payload);
        let computed = probe.digest4();
        if constant_time_eq(&computed, expected_tag) {
            probe.update(&computed);
            *self = probe;
            true
        } else {
            false
        }
    }
}

/// Computes ShadowTLS v3 `XOR` mask key: `SHA-256(password || server_random)`.
pub(crate) fn v3_xor_key(password: &[u8], server_random: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(password);
    hasher.update(server_random);
    hasher.finalize().into()
}

pub(crate) fn apply_xor_mask(data: &mut [u8], key: &[u8; 32]) {
    for (i, byte) in data.iter_mut().enumerate() {
        *byte ^= key[i & 31];
    }
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}
