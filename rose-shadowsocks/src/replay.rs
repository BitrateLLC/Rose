use rose_core::GenerationalReplayFilter;
use std::time::Duration;

const DEFAULT_SALT_TTL: Duration = Duration::from_secs(60);
const MAX_SALT_ENTRIES: usize = 65_536;

/// Thread-safe, strictly bounded O(1) generational salt replay filter for TCP handshakes.
///
/// Callers must call [`Self::check`] before authentication and only call
/// [`Self::add_if_absent`] *after* AEAD authentication succeeds so unauthenticated
/// probes cannot pollute the replay table.
pub(crate) struct SaltReplayFilter {
    filter: GenerationalReplayFilter<[u8; 32]>,
}

impl SaltReplayFilter {
    pub(crate) fn new() -> Self {
        Self::with_limits(DEFAULT_SALT_TTL, MAX_SALT_ENTRIES)
    }

    pub(crate) fn with_limits(ttl: Duration, max_entries: usize) -> Self {
        Self {
            filter: GenerationalReplayFilter::new(ttl, max_entries.max(1)),
        }
    }

    fn normalize_key(salt: &[u8]) -> [u8; 32] {
        let mut key = [0u8; 32];
        let copy_len = salt.len().min(32);
        key[..copy_len].copy_from_slice(&salt[..copy_len]);
        key
    }

    /// Read-only check: returns `true` if `salt` has not been seen within `ttl`.
    pub(crate) fn check(&self, salt: &[u8]) -> bool {
        let key = Self::normalize_key(salt);
        !self.filter.contains(&key)
    }

    /// Atomically checks and records an *authenticated* `salt`.
    /// Returns `true` if fresh and inserted; `false` if already seen within `ttl`.
    pub(crate) fn add_if_absent(&self, salt: &[u8]) -> bool {
        let key = Self::normalize_key(salt);
        self.filter.check_and_insert(key)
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
