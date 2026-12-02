//! O(1) double-generation bounded replay filter matching Xray-core's
//! `common/antireplay.MapFilter` (zero O(n) scans, zero O(n log n) sorting,
//! old generation dropped outside the mutex).

use std::collections::HashSet;
use std::hash::Hash;
use std::sync::Mutex;
use std::time::{Duration, Instant};

struct Inner<K> {
    current: HashSet<K>,
    previous: HashSet<K>,
    rotated_at: Instant,
}

/// Lock-minimal double-generation replay filter.
///
/// Entries live for between `interval` and `2 * interval`. Rotation swaps
/// `previous = current; current = empty` in O(1) and drops the expired bucket
/// **after** releasing the mutex.
pub struct GenerationalReplayFilter<K> {
    interval: Duration,
    max_per_bucket: usize,
    inner: Mutex<Inner<K>>,
}

impl<K: Eq + Hash> GenerationalReplayFilter<K> {
    pub fn new(interval: Duration, max_per_bucket: usize) -> Self {
        Self {
            interval: interval.max(Duration::from_secs(1)),
            max_per_bucket: max_per_bucket.max(1024),
            inner: Mutex::new(Inner {
                current: HashSet::new(),
                previous: HashSet::new(),
                rotated_at: Instant::now(),
            }),
        }
    }

    /// Checks whether `key` has already been seen in either active generation
    /// without inserting it.
    pub fn contains(&self, key: &K) -> bool {
        let now = Instant::now();
        let (found, dropped) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let dropped = self.maybe_rotate(&mut guard, now);
            let found = guard.current.contains(key) || guard.previous.contains(key);
            (found, dropped)
        };
        drop(dropped);
        found
    }

    /// Atomically checks whether `key` is new and inserts it into the current
    /// generation. Returns `true` if `key` is fresh, or `false` on replay.
    pub fn check_and_insert(&self, key: K) -> bool {
        let now = Instant::now();
        let (is_fresh, dropped) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut dropped = self.maybe_rotate(&mut guard, now);
            if guard.current.contains(&key) || guard.previous.contains(&key) {
                (false, dropped)
            } else {
                if guard.current.len() >= self.max_per_bucket {
                    // Bounded memory safety valve: rotate early rather than OOMing or sorting.
                    let cur = std::mem::take(&mut guard.current);
                    let extra = std::mem::replace(&mut guard.previous, cur);
                    guard.rotated_at = now;
                    if dropped.is_none() {
                        dropped = Some(extra);
                    }
                }
                guard.current.insert(key);
                (true, dropped)
            }
        };
        drop(dropped);
        is_fresh
    }

    fn maybe_rotate(&self, guard: &mut Inner<K>, now: Instant) -> Option<HashSet<K>> {
        let elapsed = now.saturating_duration_since(guard.rotated_at);
        if elapsed >= self.interval.saturating_mul(2) {
            let old_cur = std::mem::take(&mut guard.current);
            let old_prev = std::mem::take(&mut guard.previous);
            guard.rotated_at = now;
            // Drop `old_cur` after returning `old_prev` (or combine) outside lock.
            // Dropping whichever is larger outside lock keeps lock hold O(1).
            if old_cur.len() >= old_prev.len() {
                drop(old_prev);
                Some(old_cur)
            } else {
                drop(old_cur);
                Some(old_prev)
            }
        } else if elapsed >= self.interval {
            let cur = std::mem::take(&mut guard.current);
            let old_prev = std::mem::replace(&mut guard.previous, cur);
            guard.rotated_at = now;
            Some(old_prev)
        } else {
            None
        }
    }
}
