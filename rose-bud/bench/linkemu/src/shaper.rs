//! Pure per-direction impairment logic: loss models, the rate-limited
//! bottleneck with its tail-drop queue, and the propagation delay.
//!
//! Nothing in this module touches the clock or a file descriptor: the caller
//! passes the arrival time of each packet and gets back either a drop reason
//! or the instant at which the packet has to leave. That keeps the model
//! deterministic and unit-testable.

use std::collections::VecDeque;

/// Deterministic xoshiro256++ generator (seeded through splitmix64).
#[derive(Debug, Clone)]
pub struct Rng {
    s: [u64; 4],
}

impl Rng {
    /// Creates a generator from a 64-bit seed.
    pub fn new(seed: u64) -> Self {
        let mut z = seed;
        let mut next = || {
            z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut x = z;
            x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            x ^ (x >> 31)
        };
        Self {
            s: [next(), next(), next(), next()],
        }
    }

    /// Next raw 64-bit value.
    pub fn next_u64(&mut self) -> u64 {
        let result = self.s[0]
            .wrapping_add(self.s[3])
            .rotate_left(23)
            .wrapping_add(self.s[0]);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        result
    }

    /// Uniform value in `[0, 1)`.
    pub fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 * (1.0 / (1u64 << 53) as f64)
    }

    /// Returns `true` with probability `p`.
    pub fn chance(&mut self, p: f64) -> bool {
        p > 0.0 && self.next_f64() < p
    }
}

/// Two-state Gilbert-Elliott burst loss model.
///
/// The chain moves once per packet. `p` is the good-to-bad transition
/// probability, `r` the bad-to-good one. A packet is lost with probability
/// `loss_bad` in the bad state and `loss_good` in the good state. The
/// stationary loss rate is `(p * loss_bad + r * loss_good) / (p + r)` and the
/// mean burst (bad-state sojourn) length is `1 / r` packets.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GilbertElliott {
    /// P(good -> bad) per packet.
    pub p: f64,
    /// P(bad -> good) per packet.
    pub r: f64,
    /// Loss probability while in the bad state.
    pub loss_bad: f64,
    /// Loss probability while in the good state.
    pub loss_good: f64,
}

impl GilbertElliott {
    /// Long-run average loss probability of the chain.
    pub fn stationary_loss(&self) -> f64 {
        if self.p + self.r <= 0.0 {
            return self.loss_good;
        }
        (self.p * self.loss_bad + self.r * self.loss_good) / (self.p + self.r)
    }
}

/// Where random loss is applied relative to the bottleneck queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// Loss happens before the bottleneck: lost packets never occupy queue
    /// space or link capacity ("lossy long-haul path, then a rate-limited
    /// access link").
    LossFirst,
    /// Loss happens after the bottleneck: lost packets have already consumed
    /// link capacity ("rate-limited uplink, then a lossy path").
    QueueFirst,
}

/// Size of the bottleneck queue.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum QueueLimit {
    /// Byte limit expressed as milliseconds of the link rate.
    Millis(f64),
    /// Absolute byte limit.
    Bytes(u64),
    /// Packet-count limit.
    Packets(u64),
}

/// UDP-only treatment, to model networks that throttle or block UDP.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum UdpPolicy {
    /// UDP is treated like everything else.
    None,
    /// UDP packets above a token-bucket rate are dropped (policer, no queue).
    Police {
        /// Committed rate in bits per second.
        rate_bps: u64,
        /// Bucket depth in bytes.
        burst_bytes: u64,
    },
    /// Every UDP packet is dropped.
    Block,
}

/// Impairment parameters of one direction of the link.
#[derive(Debug, Clone, PartialEq)]
pub struct DirConfig {
    /// Bottleneck rate in bits per second of IP packets; 0 means unlimited.
    pub rate_bps: u64,
    /// Bottleneck queue size (ignored when the rate is unlimited).
    pub queue: QueueLimit,
    /// Fixed one-way propagation delay in nanoseconds.
    pub delay_ns: u64,
    /// Uniform jitter amplitude in nanoseconds: each packet gets
    /// `delay + U(-jitter, +jitter)`.
    pub jitter_ns: u64,
    /// When `false` (default) jitter never reorders packets: a packet is
    /// released no earlier than its predecessor.
    pub reorder: bool,
    /// Independent (Bernoulli) loss probability.
    pub loss: f64,
    /// Optional burst loss model, applied in addition to `loss`.
    pub ge: Option<GilbertElliott>,
    /// Position of the loss stage relative to the bottleneck.
    pub order: Order,
    /// Largest IP packet the path carries; larger packets are dropped
    /// silently (no ICMP is generated).
    pub mtu: usize,
    /// UDP-specific policy.
    pub udp: UdpPolicy,
}

impl Default for DirConfig {
    fn default() -> Self {
        Self {
            rate_bps: 0,
            queue: QueueLimit::Millis(100.0),
            delay_ns: 0,
            jitter_ns: 0,
            reorder: false,
            loss: 0.0,
            ge: None,
            order: Order::LossFirst,
            mtu: 1500,
            udp: UdpPolicy::None,
        }
    }
}

impl DirConfig {
    /// Queue limit resolved to bytes (`None` for packet-count limits or an
    /// unlimited link).
    pub fn queue_limit_bytes(&self) -> Option<u64> {
        if self.rate_bps == 0 {
            return None;
        }
        match self.queue {
            QueueLimit::Millis(ms) => {
                let bytes = (self.rate_bps as f64 / 8.0 * ms / 1000.0) as u64;
                // Always leave room for a couple of full-size packets.
                Some(bytes.max(2 * self.mtu as u64))
            }
            QueueLimit::Bytes(b) => Some(b.max(self.mtu as u64)),
            QueueLimit::Packets(_) => None,
        }
    }

    /// Queue limit in packets when configured that way.
    pub fn queue_limit_packets(&self) -> Option<u64> {
        match (self.rate_bps, self.queue) {
            (0, _) => None,
            (_, QueueLimit::Packets(n)) => Some(n.max(1)),
            _ => None,
        }
    }
}

/// Why a packet was not forwarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// Random loss (Bernoulli or Gilbert-Elliott).
    Loss,
    /// Bottleneck queue overflow (tail drop).
    Queue,
    /// Larger than the path MTU.
    Mtu,
    /// UDP policer or UDP block.
    Udp,
}

/// Outcome of offering one packet to the shaper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Deliver the packet at `due_ns` (same clock as the arrival time).
    Forward {
        /// Delivery deadline in nanoseconds.
        due_ns: u64,
    },
    /// Discard the packet.
    Drop(DropReason),
}

/// IP protocol class, as far as the shaper cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    /// TCP (IP protocol 6).
    Tcp,
    /// UDP (IP protocol 17).
    Udp,
    /// Anything else.
    Other,
}

impl Proto {
    /// Classifies a raw IPv4 or IPv6 packet (no extension-header walking).
    pub fn classify(packet: &[u8]) -> Self {
        let proto = match packet.first().map(|b| b >> 4) {
            Some(4) if packet.len() >= 20 => packet[9],
            Some(6) if packet.len() >= 40 => packet[6],
            _ => return Self::Other,
        };
        match proto {
            6 => Self::Tcp,
            17 => Self::Udp,
            _ => Self::Other,
        }
    }
}

/// State of one direction of the emulated link.
#[derive(Debug)]
pub struct Shaper {
    cfg: DirConfig,
    rng: Rng,
    ge_bad: bool,
    /// Virtual clock of the bottleneck: instant at which the last accepted
    /// packet finishes transmission.
    link_free_ns: u64,
    /// Packets still inside the bottleneck: (departure time, length).
    backlog: VecDeque<(u64, u32)>,
    backlog_bytes: u64,
    backlog_peak_bytes: u64,
    queue_limit_bytes: Option<u64>,
    queue_limit_packets: Option<u64>,
    last_due_ns: u64,
    /// UDP policer bucket level in bit-nanoseconds (bits * 1e9).
    udp_tokens: u128,
    udp_last_ns: u64,
}

const NS_PER_SEC: u128 = 1_000_000_000;

impl Shaper {
    /// Creates the shaper for one direction.
    pub fn new(cfg: DirConfig, seed: u64) -> Self {
        let udp_tokens = match cfg.udp {
            UdpPolicy::Police { burst_bytes, .. } => u128::from(burst_bytes) * 8 * NS_PER_SEC,
            _ => 0,
        };
        Self {
            queue_limit_bytes: cfg.queue_limit_bytes(),
            queue_limit_packets: cfg.queue_limit_packets(),
            cfg,
            rng: Rng::new(seed),
            ge_bad: false,
            link_free_ns: 0,
            backlog: VecDeque::new(),
            backlog_bytes: 0,
            backlog_peak_bytes: 0,
            last_due_ns: 0,
            udp_tokens,
            udp_last_ns: 0,
        }
    }

    /// Largest bottleneck backlog seen so far, in bytes.
    pub fn backlog_peak_bytes(&self) -> u64 {
        self.backlog_peak_bytes
    }

    fn lose(&mut self) -> bool {
        let mut lost = self.rng.chance(self.cfg.loss);
        if let Some(ge) = self.cfg.ge {
            // Move the chain first, then draw in the new state.
            if self.ge_bad {
                if self.rng.chance(ge.r) {
                    self.ge_bad = false;
                }
            } else if self.rng.chance(ge.p) {
                self.ge_bad = true;
            }
            let p = if self.ge_bad {
                ge.loss_bad
            } else {
                ge.loss_good
            };
            lost |= self.rng.chance(p);
        }
        lost
    }

    fn udp_police(&mut self, now_ns: u64, len: usize) -> bool {
        match self.cfg.udp {
            UdpPolicy::None => true,
            UdpPolicy::Block => false,
            UdpPolicy::Police {
                rate_bps,
                burst_bytes,
            } => {
                let cap = u128::from(burst_bytes) * 8 * NS_PER_SEC;
                let elapsed = now_ns.saturating_sub(self.udp_last_ns);
                self.udp_last_ns = now_ns;
                self.udp_tokens =
                    (self.udp_tokens + u128::from(elapsed) * u128::from(rate_bps)).min(cap);
                let need = len as u128 * 8 * NS_PER_SEC;
                if self.udp_tokens >= need {
                    self.udp_tokens -= need;
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Offers a packet of `len` bytes that arrived at `now_ns`.
    pub fn offer(&mut self, now_ns: u64, len: usize, proto: Proto) -> Verdict {
        if len > self.cfg.mtu {
            return Verdict::Drop(DropReason::Mtu);
        }
        if proto == Proto::Udp && !self.udp_police(now_ns, len) {
            return Verdict::Drop(DropReason::Udp);
        }
        if self.cfg.order == Order::LossFirst && self.lose() {
            return Verdict::Drop(DropReason::Loss);
        }

        let mut t = now_ns;
        if self.cfg.rate_bps > 0 {
            while let Some(&(depart, l)) = self.backlog.front() {
                if depart > now_ns {
                    break;
                }
                self.backlog.pop_front();
                self.backlog_bytes -= u64::from(l);
            }
            // An empty link always accepts a packet, whatever the limit.
            if !self.backlog.is_empty() {
                if let Some(limit) = self.queue_limit_bytes
                    && self.backlog_bytes + len as u64 > limit
                {
                    return Verdict::Drop(DropReason::Queue);
                }
                if let Some(limit) = self.queue_limit_packets
                    && self.backlog.len() as u64 >= limit
                {
                    return Verdict::Drop(DropReason::Queue);
                }
            }
            let tx_ns = (len as u128 * 8 * NS_PER_SEC / u128::from(self.cfg.rate_bps)) as u64;
            self.link_free_ns = self.link_free_ns.max(now_ns) + tx_ns.max(1);
            self.backlog.push_back((self.link_free_ns, len as u32));
            self.backlog_bytes += len as u64;
            self.backlog_peak_bytes = self.backlog_peak_bytes.max(self.backlog_bytes);
            t = self.link_free_ns;
        }

        if self.cfg.order == Order::QueueFirst && self.lose() {
            return Verdict::Drop(DropReason::Loss);
        }

        let mut due = t + self.cfg.delay_ns;
        if self.cfg.jitter_ns > 0 {
            let span = 2 * self.cfg.jitter_ns + 1;
            let off = self.rng.next_u64() % span;
            // delay + U(-jitter, +jitter), never earlier than the arrival.
            due = (due + off).saturating_sub(self.cfg.jitter_ns).max(now_ns);
        }
        if !self.cfg.reorder {
            due = due.max(self.last_due_ns);
            self.last_due_ns = due;
        }
        Verdict::Forward { due_ns: due }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fwd(v: Verdict) -> u64 {
        match v {
            Verdict::Forward { due_ns } => due_ns,
            Verdict::Drop(r) => panic!("unexpected drop: {r:?}"),
        }
    }

    #[test]
    fn rng_is_deterministic_and_uniform() {
        let mut a = Rng::new(7);
        let mut b = Rng::new(7);
        let mut sum = 0.0;
        for _ in 0..100_000 {
            let x = a.next_f64();
            assert_eq!(x.to_bits(), b.next_f64().to_bits());
            assert!((0.0..1.0).contains(&x));
            sum += x;
        }
        assert!((sum / 100_000.0 - 0.5).abs() < 0.01);
        assert_ne!(Rng::new(1).next_u64(), Rng::new(2).next_u64());
    }

    #[test]
    fn unlimited_link_only_delays() {
        let cfg = DirConfig {
            delay_ns: 50_000_000,
            ..DirConfig::default()
        };
        let mut s = Shaper::new(cfg, 1);
        assert_eq!(fwd(s.offer(1_000, 1500, Proto::Tcp)), 50_001_000);
        assert_eq!(fwd(s.offer(2_000, 40, Proto::Tcp)), 50_002_000);
    }

    #[test]
    fn bottleneck_serialises_at_the_configured_rate() {
        // 12 Mbit/s: a 1500-byte packet takes exactly 1 ms.
        let cfg = DirConfig {
            rate_bps: 12_000_000,
            queue: QueueLimit::Bytes(1_000_000),
            ..DirConfig::default()
        };
        let mut s = Shaper::new(cfg, 1);
        for i in 0..100u64 {
            assert_eq!(fwd(s.offer(0, 1500, Proto::Tcp)), (i + 1) * 1_000_000);
        }
        // After the queue drained the link is idle again.
        assert_eq!(
            fwd(s.offer(500_000_000, 750, Proto::Tcp)),
            500_000_000 + 500_000
        );
    }

    #[test]
    fn queue_tail_drops_beyond_the_byte_limit() {
        let cfg = DirConfig {
            rate_bps: 12_000_000,
            queue: QueueLimit::Bytes(15_000),
            ..DirConfig::default()
        };
        let mut s = Shaper::new(cfg, 1);
        let mut accepted = 0;
        let mut dropped = 0;
        for _ in 0..50 {
            match s.offer(0, 1500, Proto::Tcp) {
                Verdict::Forward { .. } => accepted += 1,
                Verdict::Drop(DropReason::Queue) => dropped += 1,
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(accepted, 10);
        assert_eq!(dropped, 40);
        assert_eq!(s.backlog_peak_bytes(), 15_000);
        // Five packets have left after 5 ms, so five more fit.
        let mut again = 0;
        for _ in 0..50 {
            if matches!(
                s.offer(5_000_000, 1500, Proto::Tcp),
                Verdict::Forward { .. }
            ) {
                again += 1;
            }
        }
        assert_eq!(again, 5);
    }

    #[test]
    fn queue_limit_in_milliseconds_and_packets() {
        let cfg = DirConfig {
            rate_bps: 100_000_000,
            queue: QueueLimit::Millis(100.0),
            ..DirConfig::default()
        };
        assert_eq!(cfg.queue_limit_bytes(), Some(1_250_000));
        let cfg = DirConfig {
            rate_bps: 8_000_000,
            queue: QueueLimit::Packets(3),
            ..DirConfig::default()
        };
        let mut s = Shaper::new(cfg, 1);
        let n = (0..10)
            .filter(|_| matches!(s.offer(0, 1000, Proto::Udp), Verdict::Forward { .. }))
            .count();
        assert_eq!(n, 3);
    }

    #[test]
    fn bernoulli_loss_matches_probability_and_seed() {
        let cfg = DirConfig {
            loss: 0.02,
            ..DirConfig::default()
        };
        let run = |seed| {
            let mut s = Shaper::new(cfg.clone(), seed);
            (0..200_000u64)
                .map(|i| matches!(s.offer(i, 100, Proto::Udp), Verdict::Drop(DropReason::Loss)))
                .collect::<Vec<_>>()
        };
        let a = run(42);
        assert_eq!(a, run(42));
        assert_ne!(a, run(43));
        let rate = a.iter().filter(|&&x| x).count() as f64 / a.len() as f64;
        assert!((rate - 0.02).abs() < 0.002, "rate {rate}");
    }

    #[test]
    fn gilbert_elliott_matches_stationary_loss_and_is_bursty() {
        let ge = GilbertElliott {
            p: 0.01,
            r: 0.25,
            loss_bad: 1.0,
            loss_good: 0.0,
        };
        let cfg = DirConfig {
            ge: Some(ge),
            ..DirConfig::default()
        };
        let mut s = Shaper::new(cfg, 9);
        let n = 400_000;
        let mut lost = 0u64;
        let mut bursts = 0u64;
        let mut prev = false;
        for i in 0..n {
            let l = matches!(s.offer(i, 100, Proto::Udp), Verdict::Drop(DropReason::Loss));
            if l {
                lost += 1;
                if !prev {
                    bursts += 1;
                }
            }
            prev = l;
        }
        let rate = lost as f64 / n as f64;
        assert!((rate - ge.stationary_loss()).abs() < 0.004, "rate {rate}");
        let mean_burst = lost as f64 / bursts as f64;
        assert!((mean_burst - 4.0).abs() < 0.4, "burst {mean_burst}");
    }

    #[test]
    fn loss_order_decides_whether_lost_packets_use_capacity() {
        let base = DirConfig {
            rate_bps: 12_000_000,
            queue: QueueLimit::Bytes(10_000_000),
            loss: 0.5,
            ..DirConfig::default()
        };
        let count = |order| {
            let mut s = Shaper::new(
                DirConfig {
                    order,
                    ..base.clone()
                },
                5,
            );
            let mut last = 0;
            let mut n = 0u64;
            for _ in 0..1000 {
                if let Verdict::Forward { due_ns } = s.offer(0, 1500, Proto::Tcp) {
                    last = due_ns;
                    n += 1;
                }
            }
            (n, last)
        };
        let (n1, last1) = count(Order::LossFirst);
        let (n2, last2) = count(Order::QueueFirst);
        // Loss first: only survivors are serialised (1 ms each).
        assert_eq!(last1, n1 * 1_000_000);
        // Queue first: every offered packet occupied the link.
        assert!(last2 > 990 * 1_000_000 && last2 <= 1000 * 1_000_000);
        assert!(n2 > 400 && n2 < 600);
    }

    #[test]
    fn jitter_stays_in_range_and_keeps_order_by_default() {
        let cfg = DirConfig {
            delay_ns: 10_000_000,
            jitter_ns: 2_000_000,
            ..DirConfig::default()
        };
        let mut s = Shaper::new(cfg.clone(), 3);
        let mut prev = 0;
        for i in 0..10_000u64 {
            let now = i * 100_000;
            let due = fwd(s.offer(now, 100, Proto::Udp));
            assert!(due >= prev);
            assert!(due >= now + 8_000_000 && due <= now + 12_000_000 + 2_000_000);
            prev = due;
        }
        let mut s = Shaper::new(
            DirConfig {
                reorder: true,
                ..cfg
            },
            3,
        );
        let mut reordered = false;
        let mut prev = 0;
        for i in 0..10_000u64 {
            let now = i * 100_000;
            let due = fwd(s.offer(now, 100, Proto::Udp));
            assert!(due >= now + 8_000_000 && due <= now + 12_000_000);
            reordered |= due < prev;
            prev = due;
        }
        assert!(reordered);
    }

    #[test]
    fn oversized_packets_are_dropped() {
        let cfg = DirConfig {
            mtu: 1280,
            ..DirConfig::default()
        };
        let mut s = Shaper::new(cfg, 1);
        assert_eq!(s.offer(0, 1281, Proto::Udp), Verdict::Drop(DropReason::Mtu));
        assert!(matches!(
            s.offer(0, 1280, Proto::Udp),
            Verdict::Forward { .. }
        ));
    }

    #[test]
    fn udp_policer_and_block_leave_tcp_alone() {
        // 800 kbit/s = 100 kB/s with a 10 kB bucket.
        let cfg = DirConfig {
            udp: UdpPolicy::Police {
                rate_bps: 800_000,
                burst_bytes: 10_000,
            },
            ..DirConfig::default()
        };
        let mut s = Shaper::new(cfg, 1);
        let mut passed = 0u64;
        // Offer 1000-byte packets at 1 Mbyte/s for one second.
        for i in 0..1000u64 {
            let now = i * 1_000_000;
            if matches!(s.offer(now, 1000, Proto::Udp), Verdict::Forward { .. }) {
                passed += 1;
            }
            assert!(matches!(
                s.offer(now, 1000, Proto::Tcp),
                Verdict::Forward { .. }
            ));
        }
        // 100 kB of rate plus the 10 kB initial burst.
        assert!((108..=111).contains(&passed), "passed {passed}");

        let mut s = Shaper::new(
            DirConfig {
                udp: UdpPolicy::Block,
                ..DirConfig::default()
            },
            1,
        );
        assert_eq!(s.offer(0, 100, Proto::Udp), Verdict::Drop(DropReason::Udp));
        assert!(matches!(
            s.offer(0, 100, Proto::Tcp),
            Verdict::Forward { .. }
        ));
    }

    #[test]
    fn classify_reads_the_ip_protocol_field() {
        let mut v4 = [0u8; 20];
        v4[0] = 0x45;
        v4[9] = 17;
        assert_eq!(Proto::classify(&v4), Proto::Udp);
        v4[9] = 6;
        assert_eq!(Proto::classify(&v4), Proto::Tcp);
        v4[9] = 1;
        assert_eq!(Proto::classify(&v4), Proto::Other);
        let mut v6 = [0u8; 40];
        v6[0] = 0x60;
        v6[6] = 17;
        assert_eq!(Proto::classify(&v6), Proto::Udp);
        assert_eq!(Proto::classify(&[]), Proto::Other);
    }
}
