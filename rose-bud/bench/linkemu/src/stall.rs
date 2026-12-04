//! Detection of stalls of a forwarding thread.
//!
//! The emulator is a userspace thread on a shared machine. When the thread
//! is not scheduled for a while (hypervisor pause, a real-time throttle, a
//! slow system call), packets wait in the kernel's TUN queue and are only
//! stamped with an arrival time when the thread reads them again. If the
//! modelled bottleneck had less backlog than the stall was long, the model
//! then treats the link as idle for the difference although packets were
//! waiting: a sender that keeps the queue short loses that link time, one
//! that keeps it full does not. The emulator cannot undo that, but it can
//! measure it, so that a run in which it mattered is marked.
//!
//! Like the shaper, this module only sees timestamps passed in by the caller.

/// Gaps shorter than this are normal scheduling noise, not stalls.
pub const STALL_THRESHOLD_NS: u64 = 1_000_000;

/// Watches the timestamps a forwarding thread takes anyway.
#[derive(Debug)]
pub struct StallWatch {
    /// Last instant at which the thread was known to be running.
    last_ns: u64,
    /// Start of a detected stall whose effect on the link has not been
    /// accounted for yet.
    pending_start_ns: Option<u64>,
}

impl StallWatch {
    /// Starts watching at `now_ns`.
    pub fn new(now_ns: u64) -> Self {
        Self {
            last_ns: now_ns,
            pending_start_ns: None,
        }
    }

    /// Feeds a timestamp taken while the thread was busy (between two
    /// packet operations, never across a sleep). Returns the length of the
    /// stall if the gap since the previous timestamp is one.
    pub fn tick(&mut self, now_ns: u64) -> Option<u64> {
        let gap = now_ns.saturating_sub(self.last_ns);
        let stalled = gap > STALL_THRESHOLD_NS;
        if stalled {
            self.pending_start_ns.get_or_insert(self.last_ns);
        }
        self.last_ns = self.last_ns.max(now_ns);
        stalled.then_some(gap)
    }

    /// Feeds the wake-up time of a sleep that started at `from_ns` with a
    /// timeout of `timeout_ns`. Waking up early (a packet arrived) is never
    /// a stall; waking up later than the timeout by more than the threshold
    /// is one, and its length is returned.
    pub fn after_sleep(&mut self, from_ns: u64, timeout_ns: u64, now_ns: u64) -> Option<u64> {
        let expected = from_ns.saturating_add(timeout_ns);
        let over = now_ns.saturating_sub(expected);
        let stalled = over > STALL_THRESHOLD_NS;
        if stalled {
            self.pending_start_ns.get_or_insert(expected);
        }
        self.last_ns = self.last_ns.max(now_ns);
        stalled.then_some(over)
    }

    /// Called for the first read attempt after a stall when it returned a
    /// packet, i.e. one that was (or may have been) waiting during the
    /// stall. `link_free_ns` is the bottleneck's virtual clock before the
    /// packet is offered and `arrival_ns` the time the packet is stamped
    /// with. Returns the time for which the bottleneck is modelled as idle
    /// although the packet was waiting: an upper bound, because the packet
    /// may also have arrived at the very end of the stall.
    pub fn idle_after_stall(&mut self, arrival_ns: u64, link_free_ns: u64) -> u64 {
        match self.pending_start_ns.take() {
            Some(start) => arrival_ns.saturating_sub(link_free_ns.max(start)),
            None => 0,
        }
    }

    /// Called when a read attempt found nothing waiting: whatever stall was
    /// detected before did not keep any packet from the link.
    pub fn nothing_waiting(&mut self) {
        self.pending_start_ns = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shaper::{DirConfig, Proto, QueueLimit, Shaper, Verdict};

    const MS: u64 = 1_000_000;

    #[test]
    fn busy_gaps_and_overslept_timers_are_stalls() {
        let mut w = StallWatch::new(10 * MS);
        assert_eq!(w.tick(10 * MS + 900_000), None);
        assert_eq!(w.tick(14 * MS), Some(3_100_000));
        // An early wake-up (a packet arrived) is not a stall, however long
        // the sleep was.
        assert_eq!(w.after_sleep(14 * MS, 100 * MS, 80 * MS), None);
        assert_eq!(w.tick(80 * MS + 1), None);
        // Timer set for 85 ms, thread back at 108 ms.
        assert_eq!(w.after_sleep(80 * MS, 5 * MS, 108 * MS), Some(23 * MS));
        // The sleep itself must not be reported again as a busy gap.
        assert_eq!(w.tick(108 * MS + 10), None);
        // A clock reading from before the last one never underflows.
        assert_eq!(w.tick(100 * MS), None);
    }

    /// 12 Mbit/s (one 1500-byte packet per millisecond), no delay.
    fn link() -> Shaper {
        Shaper::new(
            DirConfig {
                rate_bps: 12_000_000,
                queue: QueueLimit::Millis(100.0),
                ..DirConfig::default()
            },
            1,
        )
    }

    #[test]
    fn stall_with_a_short_queue_idles_the_modelled_link() {
        // A rate-matched sender: one packet per millisecond for 100 ms, so
        // the bottleneck never holds more than one packet.
        let mut s = link();
        let mut w = StallWatch::new(0);
        for i in 0..100u64 {
            let now = i * MS;
            assert_eq!(w.tick(now), None);
            assert!(matches!(
                s.offer(now, 1500, Proto::Tcp),
                Verdict::Forward { .. }
            ));
        }
        assert_eq!(s.link_free_ns(), 100 * MS);
        // The thread is away from 100 ms to 120 ms; the 20 packets the
        // sender emitted meanwhile are all read at 120 ms.
        assert_eq!(w.tick(120 * MS), Some(21 * MS));
        let idle = w.idle_after_stall(120 * MS, s.link_free_ns());
        // The link sat idle from 100 ms (when it ran dry) to 120 ms.
        assert_eq!(idle, 20 * MS);
        let mut last = 0;
        for _ in 0..20 {
            match s.offer(120 * MS, 1500, Proto::Tcp) {
                Verdict::Forward { due_ns } => last = due_ns,
                other => panic!("{other:?}"),
            }
            // Only the first packet after the stall is charged.
            assert_eq!(w.idle_after_stall(120 * MS, s.link_free_ns()), 0);
        }
        // The batch leaves 20 ms later than on a link that had kept
        // working: this is the capacity the counter reports.
        assert_eq!(last, 140 * MS);
    }

    #[test]
    fn stall_with_a_full_queue_costs_nothing() {
        // A queue-filling sender: 90 packets at once, so the bottleneck is
        // busy until 90 ms.
        let mut s = link();
        let mut w = StallWatch::new(0);
        for _ in 0..90 {
            assert!(matches!(
                s.offer(0, 1500, Proto::Tcp),
                Verdict::Forward { .. }
            ));
        }
        assert_eq!(s.link_free_ns(), 90 * MS);
        // Stalled from 10 ms to 30 ms: the link was busy all along.
        assert_eq!(w.tick(10 * MS), Some(10 * MS));
        w.nothing_waiting();
        assert_eq!(w.tick(30 * MS), Some(20 * MS));
        assert_eq!(w.idle_after_stall(30 * MS, s.link_free_ns()), 0);
    }

    #[test]
    fn stall_without_waiting_packets_is_not_charged() {
        let mut w = StallWatch::new(0);
        assert_eq!(w.tick(50 * MS), Some(50 * MS));
        // The first read after the stall found the queue empty.
        w.nothing_waiting();
        // A packet that arrives later is an ordinary arrival.
        assert_eq!(w.tick(50 * MS + 1000), None);
        assert_eq!(w.idle_after_stall(60 * MS, 0), 0);
    }
}
