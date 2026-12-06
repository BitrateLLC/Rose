use crate::protocol::{AEAD_TAG_LEN, HEADER_CIPHER_LEN, SALT_LEN};
use blake2::{digest::consts::U32, Blake2b, Digest};

const GAMMA: u64 = 0x9e3779b97f4a7c15;
const DOMAIN_MUL: u64 = 0xd6e8feb86659fd93;
const NAMESPACE_ADD: u64 = 0xa0761d6478bd642f;
const COEF_B: u64 = 0x589965cc75374cc3;
const ADD_B: u64 = 0x33a213ec50ffe2e9;
const COEF_A: u64 = 0xe7037ed1a0b428db;
const ADD_A: u64 = 0x8f3907f7b2b80c35;
const SALT_NS_XOR: u64 = 0xdaa66d2c7ddf743f;
const MAX_EXTRA_PADDING: usize = 0x02da;
const HANDSHAKE_DOMAIN: u32 = 0x7053;
const MIX_HANDSHAKE_DOMAIN: u32 = 0x51a7;
const CHUNK_INITIAL_DOMAIN: u32 = 0xf17c;

const LABEL_PADDING: u32 = 0;
const LABEL_BIT_PERCENT: u32 = 1;
const LABEL_MOTIF: u32 = 2;
const LABEL_MIX_OFFSET: u32 = 3;
const LABEL_SALT: u32 = 3;
const LABEL_PROFILE_ID: u32 = 5;
const LABEL_GENERATOR: u32 = 6;
const LABEL_PAD_MIN: u32 = 7;
const LABEL_PAD_MAX: u32 = 8;
const LABEL_PAD_COUNT: u32 = 9;
const LABEL_PAD_INTERVAL: u32 = 10;
const LABEL_SMALL_LIMIT: u32 = 11;
const LABEL_BIT_MIN: u32 = 12;
const LABEL_BIT_MAX: u32 = 13;
const LABEL_PREFIX_MIN: u32 = 14;
const LABEL_PREFIX_MAX: u32 = 15;
const LABEL_MIX_MODE: u32 = 16;
const LABEL_MIX_ROUNDS: u32 = 17;
const LABEL_MIX_STRIDE: u32 = 18;
const LABEL_MIX_OFFSET_BASE: u32 = 19;
const LABEL_MIX_BLOCK: u32 = 20;
const LABEL_CHUNK_POLICY: u32 = 21;
const LABEL_CHUNK_INITIAL: u32 = 22;
const LABEL_CHUNK_MAX: u32 = 23;
const LABEL_CHUNK_STEP: u32 = 24;
const LABEL_CHUNK_JITTER: u32 = 25;
const LABEL_CHUNK_BUCKET: u32 = 26;
const LABEL_IDLE_RESET: u32 = 27;
const LABEL_WRITE_POLICY: u32 = 28;
const LABEL_WRITE_FIRST: u32 = 29;
const LABEL_WRITE_BUCKET: u32 = 30;
const LABEL_WRITE_SEQ: u32 = 31;
const LABEL_WRITE_JITTER: u32 = 32;
const LABEL_RECORD_PREFIX: u32 = 33;
const LABEL_PAYLOAD_PAD: u32 = 34;
const LABEL_WRITE_TARGET: u32 = 35;
const LABEL_WRITE_JITTER_V: u32 = 36;
const LABEL_WRITE_NEXT: u32 = 37;
const LABEL_CHUNK_SIZE: u32 = 38;
const LABEL_CHUNK_JITTER_V: u32 = 39;

const NS_PROFILE: u64 = 0xb46c2e7d9a1538f1;
const NS_PREFIX: u64 = 0x5d9217c083e64ab9;
const NS_MOTIF: u64 = 0xa71f0c54d8396e2b;
const NS_SALT: u64 = 0x3e8a91b52740f6cd;
const NS_MIX: u64 = 0xc9f4260b7d1e835a;
const NS_CHUNK: u64 = 0x62d0b5e19c4a783f;
const NS_WRITE: u64 = 0x917b3c48e6a205d4;

const PROFILE_SEED: [u8; 24] = [
    0x8d, 0x41, 0xa7, 0x13, 0x5c, 0xe2, 0x09, 0xbb, 0x70, 0x2f, 0xd6, 0x94, 0x33, 0x18, 0xc0, 0x6e,
    0x4a, 0x91, 0x25, 0xfd, 0xb8, 0x03, 0x77, 0xac,
];

const BIT_ROTATE_TABLE: [u8; 128] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
    0x03, 0x05, 0x09, 0x11, 0x21, 0x41, 0x81, 0x06, 0x0a, 0x12, 0x22, 0x42, 0x82, 0x0c, 0x18, 0x24,
    0x07, 0x0b, 0x13, 0x23, 0x43, 0x83, 0x0d, 0x19, 0x31, 0x61, 0xc1, 0x0e, 0x1c, 0x38, 0x70, 0xe0,
    0x0f, 0x17, 0x27, 0x47, 0x87, 0x1b, 0x33, 0x63, 0xc3, 0x1d, 0x39, 0x71, 0xe1, 0x3c, 0x78, 0xf0,
    0xf8, 0xf4, 0xec, 0xdc, 0xbc, 0x7c, 0xf2, 0xe6, 0xce, 0x9e, 0x3e, 0xf1, 0xe3, 0xc7, 0x8f, 0x1f,
    0xfc, 0xfa, 0xf6, 0xee, 0xde, 0xbe, 0x7e, 0xf9, 0xf5, 0xed, 0xdd, 0xbd, 0x7d, 0xf3, 0xe7, 0xdb,
    0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f, 0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f,
];

#[derive(Clone, Copy)]
struct Namespaces {
    profile: u64,
    prefix: u64,
    motif: u64,
    salt: u64,
    mix: u64,
    chunk: u64,
    write: u64,
}

pub(crate) struct Profile {
    ns: Namespaces,
    generator: u32,
    pad_min: usize,
    pad_max: usize,
    pad_count: u32,
    pad_interval: u32,
    small_limit: usize,
    bit_min: u32,
    bit_max: u32,
    prefix_min: usize,
    prefix_max: usize,
    mix_mode: u32,
    mix_rounds: u32,
    mix_stride: usize,
    mix_offset_base: usize,
    mix_block: usize,
    chunk_policy: u32,
    chunk_initial: usize,
    first_record_cap: usize,
    chunk_max: usize,
    chunk_step: usize,
    chunk_jitter: usize,
    idle_reset_sec: u64,
    write_policy: u32,
    write_first: u32,
    chunk_buckets: [usize; 8],
    write_buckets: [usize; 8],
    write_seq: [usize; 8],
    write_jitter: usize,
    write_jitter_pct: usize,
    g1: usize,
    g2: usize,
    g3: usize,
    g4: usize,
    g5: usize,
    g6: usize,
    pub(crate) salt_block_len: usize,
    mix_stride_handshake: u8,
    mix_rounds_handshake: u32,
}

impl Profile {
    pub(crate) fn new(psk: &[u8]) -> Self {
        let mut hasher = Blake2b::<U32>::new();
        hasher.update(PROFILE_SEED);
        hasher.update(psk);
        let secret = hasher.finalize().into();
        let ns = Namespaces {
            profile: namespace(&secret, LABEL_PROFILE_ID, NS_PROFILE),
            prefix: namespace(&secret, LABEL_PADDING, NS_PREFIX),
            motif: namespace(&secret, LABEL_MOTIF, NS_MOTIF),
            salt: namespace(&secret, LABEL_SALT, NS_SALT),
            mix: namespace(&secret, LABEL_MIX_MODE, NS_MIX),
            chunk: namespace(&secret, LABEL_CHUNK_POLICY, NS_CHUNK),
            write: namespace(&secret, LABEL_WRITE_POLICY, NS_WRITE),
        };
        let pick = |label, domain, lo, hi| pick_i(prf_static(&ns, label, domain), lo, hi);
        let pad_min = pick(LABEL_PAD_MIN, 0, 0x18, 0xa0);
        let pad_max = (pad_min + pick(LABEL_PAD_MAX, 0, 0xa0, 0x3c0)).min(MAX_EXTRA_PADDING);
        let prefix_min_hs = pick(LABEL_PREFIX_MIN, HANDSHAKE_DOMAIN, 0x10, 0x60);
        let prefix_max_hs =
            (prefix_min_hs + pick(LABEL_PREFIX_MAX, HANDSHAKE_DOMAIN, 0x10, 0xa0)).min(0x80);
        let salt_prefix = pick(
            LABEL_RECORD_PREFIX,
            HANDSHAKE_DOMAIN,
            prefix_min_hs.min(prefix_max_hs),
            prefix_max_hs,
        );
        let prefix_min = pick(LABEL_PREFIX_MIN, 0, 8, 0x50);
        let prefix_max = (prefix_min + pick(LABEL_PREFIX_MAX, 0, 0x10, 0xa0)).min(0x80);
        let chunk_initial = pick(LABEL_CHUNK_INITIAL, 0, 0x200, 0x05b4);
        let first_cap = pick(LABEL_CHUNK_INITIAL, CHUNK_INITIAL_DOMAIN, 0x100, 0x300)
            .min(chunk_initial.min(0x300))
            .max(0x100);
        let chunk_max = pick(LABEL_CHUNK_MAX, 0, 0x2000, 0x3fff).max(chunk_initial);
        let mut profile = Self {
            ns,
            generator: prf_static(&ns, LABEL_GENERATOR, 0) & 3,
            pad_min,
            pad_max,
            pad_count: pick_u32(prf_static(&ns, LABEL_PAD_COUNT, 0), 2, 8),
            pad_interval: pick_u32(prf_static(&ns, LABEL_PAD_INTERVAL, 0), 2, 0x0b),
            small_limit: pick(LABEL_SMALL_LIMIT, 0, 0x60, 0x300),
            bit_min: pick_u32(prf_static(&ns, LABEL_BIT_MIN, 0), 0x18, 0x29),
            bit_max: pick_u32(prf_static(&ns, LABEL_BIT_MAX, 0), 0x3a, 0x4c),
            prefix_min: prefix_min.min(prefix_max),
            prefix_max,
            mix_mode: prf_static(&ns, LABEL_MIX_MODE, 0) % 3,
            mix_rounds: pick_u32(prf_static(&ns, LABEL_MIX_ROUNDS, 0), 1, 3),
            mix_stride: pick(LABEL_MIX_STRIDE, 0, 2, 13),
            mix_offset_base: pick(LABEL_MIX_OFFSET_BASE, 0, 0, 15),
            mix_block: pick(LABEL_MIX_BLOCK, 0, 8, 0x40),
            chunk_policy: prf_static(&ns, LABEL_CHUNK_POLICY, 0) % 3,
            chunk_initial,
            first_record_cap: first_cap,
            chunk_max,
            chunk_step: pick(LABEL_CHUNK_STEP, 0, 0x400, 0x1000).min(0x0b68),
            chunk_jitter: pick(LABEL_CHUNK_JITTER, 0, 0x10, 0xc0).min(0x0b6),
            idle_reset_sec: pick(LABEL_IDLE_RESET, 0, 0x0c, 0x5a) as u64,
            write_policy: prf_static(&ns, LABEL_WRITE_POLICY, 0) % 3,
            write_first: pick_u32(prf_static(&ns, LABEL_WRITE_FIRST, 0), 4, 8),
            chunk_buckets: [0; 8],
            write_buckets: [0; 8],
            write_seq: [0; 8],
            write_jitter: pick(LABEL_WRITE_JITTER, 0, 8, 0x60),
            write_jitter_pct: pick(LABEL_WRITE_POLICY, 0x504c, 8, 0x30),
            g1: pick(LABEL_GENERATOR, 1, 0x18, 0x80),
            g2: pick(LABEL_GENERATOR, 2, 0x10, 0x60),
            g3: pick(LABEL_GENERATOR, 3, 0x10, 0x60),
            g4: pick(LABEL_GENERATOR, 4, 0, 9),
            g5: pick(LABEL_GENERATOR, 5, 1, 8),
            g6: pick(LABEL_GENERATOR, 6, 7, 0x17),
            salt_block_len: SALT_LEN + salt_prefix,
            mix_stride_handshake: pick(LABEL_MIX_STRIDE, MIX_HANDSHAKE_DOMAIN, 0x11, 0xfb) as u8,
            mix_rounds_handshake: pick_u32(
                prf_static(&ns, LABEL_MIX_ROUNDS, MIX_HANDSHAKE_DOMAIN),
                1,
                4,
            ),
        };
        for i in 0..8 {
            profile.chunk_buckets[i] = pick(LABEL_CHUNK_BUCKET, i as u32, 0x1000, chunk_max);
            profile.write_buckets[i] = pick(LABEL_WRITE_BUCKET, i as u32, 0x140, 0x05b4);
            profile.write_seq[i] = pick(LABEL_WRITE_SEQ, i as u32, 0x168, 0x05b4);
        }
        profile
    }

    pub(crate) fn prefix_len(&self, seq: u32) -> usize {
        pick_i(
            prf(&self.ns, LABEL_RECORD_PREFIX, seq, 0),
            self.prefix_min,
            self.prefix_max,
        )
    }

    pub(crate) fn chunk_limit(&self, seq: u32, current: usize) -> usize {
        let mut size = if current == 0 {
            self.chunk_initial
        } else {
            current
        };
        if self.chunk_policy == 1 {
            size = self.chunk_buckets[(prf(&self.ns, LABEL_CHUNK_SIZE, seq, size as u32) as usize)
                % self.chunk_buckets.len()];
        } else if self.chunk_policy == 2 {
            let jitter = (prf(&self.ns, LABEL_CHUNK_JITTER_V, seq, size as u32) as usize)
                % (self.chunk_jitter * 2 + 1);
            size = if jitter < self.chunk_jitter {
                size.saturating_sub(self.chunk_jitter - jitter)
            } else {
                size.saturating_add(jitter - self.chunk_jitter)
            };
        }
        size.clamp(0x40, self.chunk_max)
    }

    pub(crate) fn next_chunk(&self, current: usize) -> usize {
        if current == 0 {
            self.chunk_initial
        } else {
            current.saturating_add(self.chunk_step).min(self.chunk_max)
        }
    }

    pub(crate) fn first_cap(&self) -> usize {
        self.first_record_cap
    }
    pub(crate) fn idle_reset_sec(&self) -> u64 {
        self.idle_reset_sec
    }

    pub(crate) fn write_target(&self, seq: u32, frame_len: usize) -> usize {
        if frame_len > 0x05b3 {
            return frame_len.min(0xffff);
        }
        let mut target = if seq < self.write_first {
            self.write_seq[seq as usize]
        } else {
            self.write_buckets
                [(prf(&self.ns, LABEL_WRITE_TARGET, seq, frame_len as u32) as usize) % 8]
        };
        if self.write_policy == 2 {
            let jitter = (prf(&self.ns, LABEL_WRITE_JITTER_V, seq, 0) as usize)
                % (self.write_jitter * 2 + 1);
            target = target
                .saturating_add(jitter)
                .saturating_sub(self.write_jitter)
                .max(1);
        }
        let spread = MAX_EXTRA_PADDING.min(frame_len * self.write_jitter_pct / 100);
        if prf(&self.ns, LABEL_WRITE_TARGET, seq, spread as u32) & 1 == 0 {
            target = (target + spread).min(0xffff);
        } else if target > spread / 2 {
            target -= spread / 2;
        }
        while frame_len > target {
            let next = self.write_buckets
                [(prf(&self.ns, LABEL_WRITE_NEXT, seq, target as u32) as usize) % 8];
            target = if next <= target {
                (target + self.pad_max).min(0xffff)
            } else {
                next
            };
        }
        target
    }

    pub(crate) fn padding_len(
        &self,
        seq: u32,
        payload_len: usize,
        prefix_len: usize,
        salt_prefix_len: usize,
        salt_block_len: usize,
    ) -> usize {
        let mut padding = if seq < self.pad_count
            || (payload_len > 0 && payload_len <= self.small_limit)
            || seq.is_multiple_of(self.pad_interval)
        {
            pick_i(
                prf(&self.ns, LABEL_PAYLOAD_PAD, seq, payload_len as u32),
                self.pad_min,
                self.pad_max,
            )
        } else {
            0
        };
        let tag = if payload_len > 0 { AEAD_TAG_LEN } else { 0 };
        let frame_len =
            salt_block_len + prefix_len + HEADER_CIPHER_LEN + padding + payload_len + tag;
        padding += self
            .write_target(seq, frame_len)
            .saturating_sub(frame_len)
            .min(MAX_EXTRA_PADDING);
        if salt_block_len > 0 {
            let threshold_input = payload_len + if payload_len == 0 { 0x27 } else { 0x37 };
            let threshold = (threshold_input * 25).div_ceil(75).max(0xc0);
            let overhead = salt_prefix_len + prefix_len + padding;
            if overhead < threshold {
                let target = (threshold - salt_prefix_len - prefix_len)
                    .min(self.pad_max + MAX_EXTRA_PADDING);
                if target <= 0xfffe {
                    padding = target;
                }
            }
        }
        padding.min(0xffff)
    }

    pub(crate) fn fill_padding(&self, seq: u32, output: &mut [u8]) {
        if output.is_empty() {
            return;
        }
        self.ns.prf_bytes(LABEL_PADDING, seq, output);
        match self.generator {
            0 => {
                let scaled = pick_u32(
                    prf(&self.ns, LABEL_BIT_PERCENT, seq, 0),
                    self.bit_min,
                    self.bit_max,
                ) as usize
                    * 8;
                let row = if scaled <= 0x31 {
                    1
                } else if scaled <= 0x02ed {
                    ((scaled + 0x32) / 100).max(1)
                } else {
                    7
                };
                for (i, byte) in output.iter_mut().enumerate() {
                    let raw = byte.wrapping_add(i as u8);
                    let table = BIT_ROTATE_TABLE[row * 16 + ((raw ^ *byte) & 0x0f) as usize];
                    *byte = table.rotate_left(((raw ^ (*byte >> 4)) & 7) as u32);
                }
            }
            1 => {
                for (i, byte) in output.iter_mut().enumerate() {
                    let bucket = *byte as usize % (self.g1 + self.g2 + self.g3);
                    let i = i as u8;
                    *byte = if bucket < self.g1 {
                        pick_i(byte.wrapping_add(i) as u32, 0x20, 0x7e) as u8
                    } else if bucket < self.g1 + self.g2 {
                        pick_i((*byte ^ i) as u32, 0x80, 0xbf) as u8
                    } else {
                        pick_i(byte.wrapping_add(i.wrapping_mul(7)) as u32, 0xc0, 0xff) as u8
                    };
                }
            }
            2 => {
                for (i, byte) in output.iter_mut().enumerate() {
                    let low = ((*byte & 0x0f) as usize + self.g4 + (i & 1)) % 10;
                    let high = (*byte as usize + ((i & 3) << 4) + 0x30) & 0xf0;
                    *byte = (high | low) as u8;
                }
            }
            3 => {
                let mut motif = [0; 32];
                self.ns.prf_bytes(LABEL_MOTIF, seq, &mut motif);
                let motif_len = (self.g5 * 4).max(4);
                let period = self.g6.max(5);
                for (i, byte) in output.iter_mut().enumerate() {
                    let offset = i % period;
                    if offset < period - 3 {
                        *byte = ((self.g5 + 3) as u8).wrapping_mul(i as u8) ^ motif[i % motif_len];
                    } else if offset < period - 1 {
                        *byte = 0x30 | (*byte % 10);
                    }
                }
            }
            _ => unreachable!(),
        }
    }

    pub(crate) fn write_salt_block(&self, salt: &[u8; SALT_LEN], block: &mut [u8]) {
        self.fill_padding(u32::MAX, block);
        let permutation = self.permutation(block.len());
        for (i, &value) in salt.iter().enumerate() {
            block[permutation[i] as usize] = self.salt_mask(i as u32) ^ value;
        }
    }

    pub(crate) fn extract_salt(&self, block: &[u8]) -> [u8; SALT_LEN] {
        let permutation = self.permutation(block.len());
        std::array::from_fn(|i| self.salt_mask(i as u32) ^ block[permutation[i] as usize])
    }

    pub(crate) fn mix(&self, seq: u32, padding: &mut [u8], payload: &mut [u8]) {
        let n = padding.len().min(payload.len());
        for round in 0..self.mix_rounds {
            if self.mix_mode == 1 {
                // An incomplete final block is never swapped.
                let block = self.mix_block;
                let mut off = (round as usize & 1) * block;
                while off + block <= n {
                    padding[off..off + block].swap_with_slice(&mut payload[off..off + block]);
                    off += block * 2;
                }
            } else {
                let stride = (self.mix_stride + (round % 3) as usize).max(1);
                let offset = if self.mix_mode == 2 {
                    (u64::from(prf(&self.ns, LABEL_MIX_OFFSET, seq, round))
                        + self.mix_offset_base as u64)
                        % stride as u64
                } else {
                    (self.mix_offset_base % stride) as u64
                };
                for i in (offset as usize..n).step_by(stride) {
                    std::mem::swap(&mut padding[i], &mut payload[i]);
                }
            }
        }
    }

    fn permutation(&self, length: usize) -> Vec<u8> {
        let mut out: Vec<_> = (0..length).map(|i| i as u8).collect();
        for round in 0..self.mix_rounds_handshake.max(1) {
            for i in 0..length {
                let raw = salt_prf(self.ns.salt, MIX_HANDSHAKE_DOMAIN + round, i as u32);
                let j = i + raw as usize % (length - i);
                out.swap(i, j);
            }
        }
        out
    }

    fn salt_mask(&self, index: u32) -> u8 {
        let raw = prf_fold(
            self.ns.salt,
            LABEL_MOTIF,
            u64::from(MIX_HANDSHAKE_DOMAIN),
            u64::from(index),
        );
        (index as u8).wrapping_mul(self.mix_stride_handshake) ^ raw as u8
    }
}

fn splitmix(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58476d1ce4e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d049bb133111eb);
    x ^ (x >> 31)
}
fn namespace(secret: &[u8; 32], label: u32, seed: u64) -> u64 {
    let s0 = u64::from_le_bytes(secret[0..8].try_into().unwrap());
    let s1 = u64::from_le_bytes(secret[8..16].try_into().unwrap());
    let s2 = u64::from_le_bytes(secret[16..24].try_into().unwrap());
    let s3 = u64::from_le_bytes(secret[24..32].try_into().unwrap());
    splitmix(
        (label as u64).wrapping_mul(DOMAIN_MUL)
            ^ seed.wrapping_add(NAMESPACE_ADD)
            ^ s0
            ^ s1.wrapping_add(GAMMA)
            ^ s2.rotate_left(17)
            ^ s3.rotate_right(11),
    )
}
impl Namespaces {
    fn for_label(&self, label: u32) -> u64 {
        match label {
            LABEL_PADDING | LABEL_BIT_PERCENT | LABEL_PREFIX_MIN | LABEL_PREFIX_MAX
            | LABEL_RECORD_PREFIX | LABEL_PAYLOAD_PAD => self.prefix,
            LABEL_MOTIF => self.motif,
            LABEL_MIX_OFFSET | LABEL_MIX_MODE..=LABEL_MIX_BLOCK => self.mix,
            LABEL_CHUNK_POLICY..=LABEL_CHUNK_BUCKET | LABEL_CHUNK_SIZE | LABEL_CHUNK_JITTER_V => {
                self.chunk
            }
            LABEL_WRITE_POLICY..=LABEL_WRITE_JITTER | LABEL_WRITE_TARGET..=LABEL_WRITE_NEXT => {
                self.write
            }
            _ => self.profile,
        }
    }

    fn prf_bytes(&self, label: u32, a: u32, output: &mut [u8]) {
        let mut seed = self.for_label(label)
            ^ u64::from(a)
                .wrapping_mul(DOMAIN_MUL)
                .wrapping_add(0xb57de1f3f82cb33f)
            ^ u64::from(label).wrapping_mul(0xa24baed4963ee407)
            ^ (output.len() as u64)
                .wrapping_mul(0x165667b19e3779f9)
                .wrapping_add(0x0d4cd3e7b14a36d7);
        for chunk in output.chunks_mut(8) {
            seed = seed.wrapping_add(GAMMA);
            chunk.copy_from_slice(&splitmix(seed).to_le_bytes()[..chunk.len()]);
        }
    }
}

fn prf(ns: &Namespaces, label: u32, a: u32, b: u32) -> u32 {
    prf_fold(ns.for_label(label), label, u64::from(a), u64::from(b))
}

fn prf_static(ns: &Namespaces, label: u32, domain: u32) -> u32 {
    prf(ns, label, 0, domain)
}
fn prf_fold(namespace: u64, label: u32, a: u64, b: u64) -> u32 {
    let y = splitmix(
        namespace
            ^ b.wrapping_mul(COEF_B).wrapping_add(ADD_B)
            ^ (label as u64).wrapping_mul(GAMMA)
            ^ a.wrapping_mul(COEF_A).wrapping_add(ADD_A),
    );
    (y ^ (y >> 32)) as u32
}
fn salt_prf(namespace: u64, domain: u32, index: u32) -> u32 {
    let y = splitmix(
        (index as u64).wrapping_mul(COEF_B).wrapping_add(ADD_B)
            ^ (namespace ^ SALT_NS_XOR)
            ^ (domain as u64).wrapping_mul(COEF_A).wrapping_add(ADD_A),
    );
    (y ^ (y >> 32)) as u32
}

fn pick_i(raw: u32, lo: usize, hi: usize) -> usize {
    lo + (raw as usize % (hi - lo + 1))
}
fn pick_u32(raw: u32, lo: u32, hi: u32) -> u32 {
    lo + raw % (hi - lo + 1)
}

#[cfg(test)]
#[path = "../tests/unit/v6_profile.rs"]
mod tests;
