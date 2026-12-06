use rose_core::GenerationalReplayFilter;
use std::hash::{BuildHasher, RandomState};
use std::sync::Mutex;
use std::time::Duration;

const DEFAULT_SALT_TTL: Duration = Duration::from_secs(60);
const MAX_SALT_ENTRIES: usize = 65_536;

/// Thread-safe, strictly bounded salt replay filter for TCP handshakes.
///
/// * SS-2022 (SIP022) handshakes carry a ±30s timestamp, so a time-bounded
///   generational set is sufficient ([`Self::new`]).
/// * Classic AEAD (SIP004) handshakes carry **no** timestamp, so a time-bounded
///   filter would accept a recorded handshake replayed a few minutes later (a
///   known active-probing technique). Classic servers therefore use a
///   capacity-bounded ping-pong Bloom filter ([`Self::new_classic`]) that remembers
///   the last ~`2 * capacity` salts regardless of age (like shadowsocks-rust).
///
/// Callers must call [`Self::check`] before authentication and only call
/// [`Self::add_if_absent`] *after* AEAD authentication succeeds so unauthenticated
/// probes cannot pollute the replay table.
pub(crate) struct SaltReplayFilter {
    inner: FilterImpl,
}

enum FilterImpl {
    Generational(GenerationalReplayFilter<[u8; 32]>),
    Bloom(PingPongBloom),
}

/// Classic AEAD salt capacity per Bloom generation (~1.8 MiB per generation).
const CLASSIC_BLOOM_CAPACITY: usize = 500_000;
/// Target false-positive rate per Bloom generation (a false positive only rejects
/// one legitimate handshake, which the client retries).
const CLASSIC_BLOOM_FP_RATE: f64 = 1e-6;

impl SaltReplayFilter {
    pub(crate) fn new() -> Self {
        Self::with_limits(DEFAULT_SALT_TTL, MAX_SALT_ENTRIES)
    }

    pub(crate) fn with_limits(ttl: Duration, max_entries: usize) -> Self {
        Self {
            inner: FilterImpl::Generational(GenerationalReplayFilter::new(ttl, max_entries.max(1))),
        }
    }

    /// Capacity-bounded (time-independent) filter for classic AEAD methods.
    pub(crate) fn new_classic() -> Self {
        Self::with_bloom(CLASSIC_BLOOM_CAPACITY, CLASSIC_BLOOM_FP_RATE)
    }

    pub(crate) fn with_bloom(capacity: usize, fp_rate: f64) -> Self {
        Self {
            inner: FilterImpl::Bloom(PingPongBloom::new(capacity, fp_rate)),
        }
    }

    fn normalize_key(salt: &[u8]) -> [u8; 32] {
        let mut key = [0u8; 32];
        let copy_len = salt.len().min(32);
        key[..copy_len].copy_from_slice(&salt[..copy_len]);
        key
    }

    /// Read-only check: returns `true` if `salt` has not been seen.
    pub(crate) fn check(&self, salt: &[u8]) -> bool {
        let key = Self::normalize_key(salt);
        match &self.inner {
            FilterImpl::Generational(f) => !f.contains(&key),
            FilterImpl::Bloom(b) => !b.contains(&key),
        }
    }

    /// Atomically checks and records an *authenticated* `salt`.
    /// Returns `true` if fresh and inserted; `false` if already seen.
    pub(crate) fn add_if_absent(&self, salt: &[u8]) -> bool {
        let key = Self::normalize_key(salt);
        match &self.inner {
            FilterImpl::Generational(f) => f.check_and_insert(key),
            FilterImpl::Bloom(b) => b.check_and_insert(&key),
        }
    }
}

struct BloomPair {
    current: Vec<u64>,
    previous: Vec<u64>,
    count: usize,
}

/// Two alternating Bloom filters: when `current` reaches `capacity` insertions it
/// becomes `previous` and a cleared filter takes its place, so the most recent
/// `capacity..2*capacity` salts are always remembered.
struct PingPongBloom {
    bits: u64,
    hashes: u32,
    capacity: usize,
    keys: (RandomState, RandomState),
    pair: Mutex<BloomPair>,
}

impl PingPongBloom {
    fn new(capacity: usize, fp_rate: f64) -> Self {
        let capacity = capacity.max(1);
        let fp = fp_rate.clamp(1e-12, 0.5);
        let ln2 = std::f64::consts::LN_2;
        let bits = ((-(capacity as f64) * fp.ln()) / (ln2 * ln2)).ceil().max(64.0) as u64;
        let hashes = ((bits as f64 / capacity as f64) * ln2).round().clamp(1.0, 32.0) as u32;
        let words = bits.div_ceil(64) as usize;
        Self {
            bits,
            hashes,
            capacity,
            keys: (RandomState::new(), RandomState::new()),
            pair: Mutex::new(BloomPair {
                current: vec![0u64; words],
                previous: vec![0u64; words],
                count: 0,
            }),
        }
    }

    fn positions(&self, key: &[u8; 32]) -> impl Iterator<Item = u64> + '_ {
        let h1 = self.keys.0.hash_one(key);
        let h2 = self.keys.1.hash_one(key) | 1;
        (0..u64::from(self.hashes)).map(move |i| h1.wrapping_add(i.wrapping_mul(h2)) % self.bits)
    }

    fn all_set(filter: &[u64], positions: &[u64]) -> bool {
        positions
            .iter()
            .all(|&p| filter[(p / 64) as usize] & (1u64 << (p % 64)) != 0)
    }

    fn contains(&self, key: &[u8; 32]) -> bool {
        let positions: Vec<u64> = self.positions(key).collect();
        let pair = self.pair.lock().unwrap_or_else(|e| e.into_inner());
        Self::all_set(&pair.current, &positions) || Self::all_set(&pair.previous, &positions)
    }

    fn check_and_insert(&self, key: &[u8; 32]) -> bool {
        let positions: Vec<u64> = self.positions(key).collect();
        let mut pair = self.pair.lock().unwrap_or_else(|e| e.into_inner());
        if Self::all_set(&pair.current, &positions) || Self::all_set(&pair.previous, &positions) {
            return false;
        }
        if pair.count >= self.capacity {
            let BloomPair { current, previous, .. } = &mut *pair;
            std::mem::swap(current, previous);
            current.fill(0);
            pair.count = 0;
        }
        for p in positions {
            pair.current[(p / 64) as usize] |= 1u64 << (p % 64);
        }
        pair.count += 1;
        true
    }
}

const SW_BLOCK_BIT_LOG: usize = 6;
const SW_BLOCK_BITS: u64 = 1 << SW_BLOCK_BIT_LOG; // 64
const SW_RING_BLOCKS: usize = 1 << 7; // 128
const SW_BLOCK_MASK: usize = SW_RING_BLOCKS - 1; // 127
const SW_BIT_MASK: u64 = SW_BLOCK_BITS - 1; // 63
const SW_SIZE: u64 = ((SW_RING_BLOCKS - 1) as u64) * SW_BLOCK_BITS; // 8128

/// 8128-bit ring-buffer sliding window replay filter for SS-2022 UDP packet IDs.
#[derive(Clone, Debug)]
pub(crate) struct SlidingWindow {
    last: u64,
    ring: [u64; SW_RING_BLOCKS],
}

impl Default for SlidingWindow {
    fn default() -> Self {
        Self {
            last: 0,
            ring: [0u64; SW_RING_BLOCKS],
        }
    }
}

impl SlidingWindow {
    pub(crate) fn check(&self, counter: u64) -> bool {
        if counter > self.last {
            return true;
        }
        if self.last - counter > SW_SIZE {
            return false;
        }
        let block_idx = ((counter >> SW_BLOCK_BIT_LOG) as usize) & SW_BLOCK_MASK;
        let bit_idx = counter & SW_BIT_MASK;
        ((self.ring[block_idx] >> bit_idx) & 1) == 0
    }

    pub(crate) fn add(&mut self, counter: u64) {
        let mut block_idx = (counter >> SW_BLOCK_BIT_LOG) as usize;
        if counter > self.last {
            let mut last_block_idx = (self.last >> SW_BLOCK_BIT_LOG) as usize;
            let diff = block_idx.saturating_sub(last_block_idx).min(SW_RING_BLOCKS);
            for _ in 0..diff {
                last_block_idx = (last_block_idx + 1) & SW_BLOCK_MASK;
                self.ring[last_block_idx] = 0;
            }
            self.last = counter;
        }
        block_idx &= SW_BLOCK_MASK;
        let bit_idx = counter & SW_BIT_MASK;
        self.ring[block_idx] |= 1u64 << bit_idx;
    }
}

#[cfg(test)]
mod classic_bloom_tests {
    use super::*;

    #[test]
    fn classic_filter_rejects_replay_regardless_of_age() {
        let f = SaltReplayFilter::with_bloom(4, 1e-6);
        let salt = [7u8; 32];
        assert!(f.check(&salt));
        assert!(f.add_if_absent(&salt));
        assert!(!f.check(&salt));
        assert!(!f.add_if_absent(&salt));
    }

    #[test]
    fn classic_filter_remembers_at_least_capacity_recent_salts() {
        let cap = 64;
        let f = SaltReplayFilter::with_bloom(cap, 1e-9);
        let salt_of = |i: u32| {
            let mut s = [0u8; 32];
            s[..4].copy_from_slice(&i.to_le_bytes());
            s[4] = 0xAA;
            s
        };
        for i in 0..(3 * cap as u32) {
            assert!(f.add_if_absent(&salt_of(i)), "fresh salt {i} rejected");
        }
        // The most recent `capacity` salts must still be rejected as replays.
        for i in (2 * cap as u32)..(3 * cap as u32) {
            assert!(!f.check(&salt_of(i)), "recent salt {i} forgotten");
        }
        // The oldest generation has been rotated out.
        assert!(f.check(&salt_of(0)));
    }
}
