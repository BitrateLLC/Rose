// SPDX-License-Identifier: GPL-3.0-or-later
//
// Bloom-filter salt replay cache adapted from SagerNet/sing-snell
// (snellv5/server.go), matching snell-server v5.0.1.

use std::sync::Mutex;

const GENERATION_SIZE: usize = 500_000;
const FALSE_POSITIVE_RATE: f64 = 1e-10;
const MURMUR_SEED: u32 = 0x9747_b28c;

pub(crate) struct SaltReplayCache {
    inner: Mutex<CacheState>,
}

struct CacheState {
    current: usize,
    counts: [usize; 2],
    filters: [Option<SaltReplayBloom>; 2],
}

struct SaltReplayBloom {
    bits: Vec<u8>,
    bit_count: u32,
    hash_count: usize,
}

impl SaltReplayBloom {
    fn new(expected_entries: usize, false_positive_rate: f64) -> Self {
        let ln2 = std::f64::consts::LN_2;
        let bits_per_entry = -false_positive_rate.ln() / (ln2 * ln2);
        let bit_count = (expected_entries as f64 * bits_per_entry) as u32;
        let hash_count = (bits_per_entry * ln2).ceil() as usize;
        let byte_len = (bit_count as usize).div_ceil(8);
        Self {
            bits: vec![0u8; byte_len],
            bit_count,
            hash_count,
        }
    }

    fn contains(&self, data: &[u8]) -> bool {
        let first_hash = murmur_hash2(data, MURMUR_SEED);
        let hash_step = murmur_hash2(data, first_hash);
        let mut hash_value = first_hash;
        for _ in 0..self.hash_count {
            let bit_index = (hash_value % self.bit_count) as usize;
            if self.bits[bit_index >> 3] & (1 << (bit_index & 7)) == 0 {
                return false;
            }
            hash_value = hash_value.wrapping_add(hash_step);
        }
        true
    }

    fn add(&mut self, data: &[u8]) {
        let first_hash = murmur_hash2(data, MURMUR_SEED);
        let hash_step = murmur_hash2(data, first_hash);
        let mut hash_value = first_hash;
        for _ in 0..self.hash_count {
            let bit_index = (hash_value % self.bit_count) as usize;
            self.bits[bit_index >> 3] |= 1 << (bit_index & 7);
            hash_value = hash_value.wrapping_add(hash_step);
        }
    }

    fn clear(&mut self) {
        self.bits.fill(0);
    }
}

fn murmur_hash2(mut data: &[u8], seed: u32) -> u32 {
    const M: u32 = 0x5bd1_e995;
    let mut hash = seed ^ (data.len() as u32);
    while data.len() >= 4 {
        let mut chunk = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        chunk = chunk.wrapping_mul(M);
        chunk ^= chunk >> 24;
        chunk = chunk.wrapping_mul(M);
        hash = hash.wrapping_mul(M);
        hash ^= chunk;
        data = &data[4..];
    }
    match data.len() {
        3 => {
            hash ^= u32::from(data[2]) << 16;
            hash ^= u32::from(data[1]) << 8;
            hash ^= u32::from(data[0]);
            hash = hash.wrapping_mul(M);
        }
        2 => {
            hash ^= u32::from(data[1]) << 8;
            hash ^= u32::from(data[0]);
            hash = hash.wrapping_mul(M);
        }
        1 => {
            hash ^= u32::from(data[0]);
            hash = hash.wrapping_mul(M);
        }
        _ => {}
    }
    hash ^= hash >> 13;
    hash = hash.wrapping_mul(M);
    hash ^= hash >> 15;
    hash
}

impl SaltReplayCache {
    pub(crate) fn new() -> Self {
        Self {
            inner: Mutex::new(CacheState {
                current: 0,
                counts: [0, 0],
                filters: [None, None],
            }),
        }
    }

    /// Returns `true` if `salt` has already been observed; otherwise inserts it
    /// and returns `false`.
    pub(crate) fn check_and_add(&self, salt: &[u8]) -> bool {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.filters[0].is_none() {
            state.filters[0] = Some(SaltReplayBloom::new(GENERATION_SIZE, FALSE_POSITIVE_RATE));
            state.filters[1] = Some(SaltReplayBloom::new(GENERATION_SIZE, FALSE_POSITIVE_RATE));
        }
        if state.filters[0].as_ref().is_some_and(|f| f.contains(salt))
            || state.filters[1].as_ref().is_some_and(|f| f.contains(salt))
        {
            return true;
        }
        let current = state.current;
        if let Some(filter) = state.filters[current].as_mut() {
            filter.add(salt);
        }
        state.counts[current] += 1;
        if state.counts[current] >= GENERATION_SIZE {
            state.counts[current] = 0;
            state.current ^= 1;
            let next = state.current;
            if let Some(filter) = state.filters[next].as_mut() {
                filter.clear();
            }
        }
        false
    }
}
