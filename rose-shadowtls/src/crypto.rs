use sha2::{Digest, Sha256};

#[cfg(test)]
#[path = "../tests/unit/crypto.rs"]
mod tests;

/// Pure-Rust streaming SHA-1 (RFC 3174) for ShadowTLS HMAC-SHA1.
#[derive(Clone)]
pub(crate) struct Sha1 {
    state: [u32; 5],
    block: [u8; 64],
    block_len: usize,
    total_bits: u64,
}

impl Sha1 {
    pub(crate) fn new() -> Self {
        Self {
            state: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
            block: [0u8; 64],
            block_len: 0,
            total_bits: 0,
        }
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        if self.block_len > 0 {
            let take = (64 - self.block_len).min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 64 {
                let b = self.block;
                self.compress(&b);
                self.block_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut b = [0u8; 64];
            b.copy_from_slice(&data[..64]);
            self.compress(&b);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    pub(crate) fn finalize(mut self) -> [u8; 20] {
        self.block[self.block_len] = 0x80;
        self.block_len += 1;
        if self.block_len > 56 {
            self.block[self.block_len..64].fill(0);
            let b = self.block;
            self.compress(&b);
            self.block_len = 0;
        }
        self.block[self.block_len..56].fill(0);
        self.block[56..64].copy_from_slice(&self.total_bits.to_be_bytes());
        let b = self.block;
        self.compress(&b);

        let mut out = [0u8; 20];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = self.state;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
    }
}

/// Stateful HMAC-SHA1 supporting ShadowTLS v2/v3 incremental chaining.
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
        inner.update(&inner_key);
        Self { inner, outer_key }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Computes the current 20-byte HMAC digest without consuming `self`.
    pub(crate) fn digest(&self) -> [u8; 20] {
        let inner_hash = self.inner.clone().finalize();
        let mut outer = Sha1::new();
        outer.update(&self.outer_key);
        outer.update(&inner_hash);
        outer.finalize()
    }

    /// Returns the first 4 bytes of the current HMAC digest.
    pub(crate) fn digest4(&self) -> [u8; 4] {
        let d = self.digest();
        [d[0], d[1], d[2], d[3]]
    }

    /// Returns the first 8 bytes of the current HMAC digest.
    pub(crate) fn digest8(&self) -> [u8; 8] {
        let d = self.digest();
        let mut out = [0u8; 8];
        out.copy_from_slice(&d[..8]);
        out
    }

    /// ShadowTLS v3 frame signing: updates with `payload`, computes 4-byte tag,
    /// then chains `tag` into the HMAC state.
    pub(crate) fn sign_v3_frame(&mut self, payload: &[u8]) -> [u8; 4] {
        self.update(payload);
        let tag = self.digest4();
        self.update(&tag);
        tag
    }

    /// ShadowTLS v3 frame verification: checks `expected_tag` against `payload`
    /// using a cloned state so failed verification leaves `self` unchanged;
    /// on success commits the chained state.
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

/// Computes ShadowTLS v2 8-byte record tag: `HMAC-SHA1(password, data)[..8]`.
pub(crate) fn v2_record_tag(password: &[u8], data: &[u8]) -> [u8; 8] {
    let mut mac = HmacSha1::new(password);
    mac.update(data);
    mac.digest8()
}

/// Computes ShadowTLS v3 `XOR` mask key: `SHA-256(password || server_random)`.
pub(crate) fn v3_xor_key(password: &[u8], server_random: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(password);
    hasher.update(server_random);
    hasher.finalize().into()
}

/// Applies the ShadowTLS v3 repeating XOR mask in-place.
pub(crate) fn apply_xor_mask(data: &mut [u8], key: &[u8; 32]) {
    for (i, byte) in data.iter_mut().enumerate() {
        *byte ^= key[i & 31];
    }
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
