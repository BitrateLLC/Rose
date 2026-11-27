//! RFC 6479 2048-bit sliding anti-replay window for WireGuard transport packets.

/// Use 64 words (4096 bits) for a 2048-bit window so the head and tail words can NEVER collide.
const WINDOW_WORDS: usize = 64;
const WINDOW_MASK: usize = WINDOW_WORDS - 1;
const WINDOW_SIZE: u64 = 2048;

#[derive(Clone, Debug)]
pub(crate) struct ReplayWindow {
    last: u64,
    bitmap: [u64; WINDOW_WORDS],
    initialized: bool,
}

impl ReplayWindow {
    pub(crate) fn new() -> Self {
        Self {
            last: 0,
            bitmap: [0u64; WINDOW_WORDS],
            initialized: false,
        }
    }

    /// Checks whether `counter` is fresh without mutating state (pre-AEAD check).
    pub(crate) fn check(&self, counter: u64) -> bool {
        if !self.initialized {
            return true;
        }
        if counter > self.last {
            return true;
        }
        let diff = self.last - counter;
        if diff >= WINDOW_SIZE {
            return false;
        }
        let word = ((counter >> 6) as usize) & WINDOW_MASK;
        let bit = counter & 63;
        (self.bitmap[word] & (1u64 << bit)) == 0
    }

    /// Marks `counter` as seen (call ONLY after AEAD authentication succeeds).
    pub(crate) fn mark(&mut self, counter: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.last = counter;
            let word = ((counter >> 6) as usize) & WINDOW_MASK;
            self.bitmap[word] = 1u64 << (counter & 63);
            return true;
        }
        if counter > self.last {
            let cur_word = counter >> 6;
            let old_word = self.last >> 6;
            let word_diff = cur_word - old_word;
            if word_diff >= WINDOW_WORDS as u64 {
                self.bitmap = [0u64; WINDOW_WORDS];
            } else {
                for w in (old_word + 1)..=cur_word {
                    self.bitmap[(w as usize) & WINDOW_MASK] = 0;
                }
            }
            self.last = counter;
            let word = (cur_word as usize) & WINDOW_MASK;
            self.bitmap[word] |= 1u64 << (counter & 63);
            return true;
        }
        let diff = self.last - counter;
        if diff >= WINDOW_SIZE {
            return false;
        }
        let word = ((counter >> 6) as usize) & WINDOW_MASK;
        let bit = counter & 63;
        if (self.bitmap[word] & (1u64 << bit)) != 0 {
            return false;
        }
        self.bitmap[word] |= 1u64 << bit;
        true
    }
}
