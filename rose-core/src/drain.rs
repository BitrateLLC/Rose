//! Xray-core compatible seeded connection drainer (`BehaviorSeedLimitedDrainer`)
//! to mitigate active-probe EOF/RST length fingerprinting on VMess and classic
//! AEAD Shadowsocks authentication failures.

use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt};

const DRAIN_FOUNDATION: usize = 54;
const MAX_BASE_DRAIN_SIZE: u64 = 3266;
const MAX_RAND_DRAIN: u64 = 64;
const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Deterministic+randomized byte drainer matching Xray-core's `common/drain`.
#[derive(Clone, Copy, Debug)]
pub struct BehaviorSeedDrainer {
    drain_size: usize,
}

impl BehaviorSeedDrainer {
    /// Derives a connection-specific drain budget from a server-wide `behavior_seed`.
    pub fn new(behavior_seed: u64) -> Self {
        let base = splitmix64(behavior_seed ^ 0x9e37_79b9_7f4a_7c15) % MAX_BASE_DRAIN_SIZE;
        let max_rand = (splitmix64(behavior_seed ^ 0xbf58_476d_1ce4_e5b9) % MAX_RAND_DRAIN) + 1;
        let jitter_seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
            ^ behavior_seed;
        let rand_part = splitmix64(jitter_seed) % max_rand;
        let drain_size = DRAIN_FOUNDATION + (base as usize) + (rand_part as usize);
        Self { drain_size }
    }

    /// Computes a deterministic 64-bit behavior seed from an arbitrary byte slice
    /// (e.g. concatenated user keys/UUIDs).
    pub fn seed_from_bytes(bytes: &[u8]) -> u64 {
        // FNV-1a 64-bit mixed through splitmix64.
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        splitmix64(h)
    }

    /// Deducts bytes already read from the connection before failure.
    pub fn acknowledge(&mut self, bytes_read: usize) {
        self.drain_size = self.drain_size.saturating_sub(bytes_read);
    }

    /// Reads and discards up to the remaining `drain_size` bytes from `reader`,
    /// bounded by `timeout` (default 5s) so slow probers cannot hold connections forever.
    pub async fn drain<R: AsyncRead + Unpin>(self, reader: &mut R, timeout: Option<Duration>) {
        if self.drain_size == 0 {
            return;
        }
        let dur = timeout.unwrap_or(DEFAULT_DRAIN_TIMEOUT);
        let _ = tokio::time::timeout(dur, async {
            let mut remaining = self.drain_size;
            let mut sink = [0u8; 2048];
            while remaining > 0 {
                let to_read = remaining.min(sink.len());
                match reader.read(&mut sink[..to_read]).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => remaining = remaining.saturating_sub(n),
                }
            }
        })
        .await;
    }
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}
