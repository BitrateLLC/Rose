//! Per-direction counters and their JSON rendering.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::shaper::{DirConfig, DropReason, Order, Proto, QueueLimit, UdpPolicy};
use crate::tun::IfCounters;

/// Upper bounds (microseconds) of the delivery-lateness histogram buckets;
/// one extra bucket collects everything above the last bound.
pub const LATE_BOUNDS_US: [u64; 7] = [50, 100, 250, 500, 1000, 2000, 5000];

/// Counters of one direction. Written by the forwarding thread, read by the
/// main thread when a snapshot is requested.
#[derive(Debug, Default)]
pub struct DirStats {
    rx_packets: AtomicU64,
    rx_bytes: AtomicU64,
    rx_tcp_packets: AtomicU64,
    rx_tcp_bytes: AtomicU64,
    rx_udp_packets: AtomicU64,
    rx_udp_bytes: AtomicU64,
    fwd_packets: AtomicU64,
    fwd_bytes: AtomicU64,
    drop_loss_packets: AtomicU64,
    drop_loss_bytes: AtomicU64,
    drop_queue_packets: AtomicU64,
    drop_queue_bytes: AtomicU64,
    drop_mtu_packets: AtomicU64,
    drop_mtu_bytes: AtomicU64,
    drop_udp_packets: AtomicU64,
    drop_udp_bytes: AtomicU64,
    write_errors: AtomicU64,
    max_packet_len: AtomicU64,
    backlog_peak_bytes: AtomicU64,
    pending_packets: AtomicU64,
    pending_peak_packets: AtomicU64,
    late_sum_ns: AtomicU64,
    late_max_ns: AtomicU64,
    late_buckets: [AtomicU64; LATE_BOUNDS_US.len() + 1],
    stall_count: AtomicU64,
    stall_long_count: AtomicU64,
    stall_sum_ns: AtomicU64,
    stall_max_ns: AtomicU64,
    stall_idle_ns: AtomicU64,
}

impl DirStats {
    /// Records a packet read from the input interface.
    pub fn on_rx(&self, len: usize, proto: Proto) {
        let len = len as u64;
        self.rx_packets.fetch_add(1, Relaxed);
        self.rx_bytes.fetch_add(len, Relaxed);
        match proto {
            Proto::Tcp => {
                self.rx_tcp_packets.fetch_add(1, Relaxed);
                self.rx_tcp_bytes.fetch_add(len, Relaxed);
            }
            Proto::Udp => {
                self.rx_udp_packets.fetch_add(1, Relaxed);
                self.rx_udp_bytes.fetch_add(len, Relaxed);
            }
            Proto::Other => {}
        }
        self.max_packet_len.fetch_max(len, Relaxed);
    }

    /// Records a dropped packet.
    pub fn on_drop(&self, len: usize, reason: DropReason) {
        let (p, b) = match reason {
            DropReason::Loss => (&self.drop_loss_packets, &self.drop_loss_bytes),
            DropReason::Queue => (&self.drop_queue_packets, &self.drop_queue_bytes),
            DropReason::Mtu => (&self.drop_mtu_packets, &self.drop_mtu_bytes),
            DropReason::Udp => (&self.drop_udp_packets, &self.drop_udp_bytes),
        };
        p.fetch_add(1, Relaxed);
        b.fetch_add(len as u64, Relaxed);
    }

    /// Records the scheduler state after a packet was queued for delivery.
    pub fn on_queued(&self, pending: usize, backlog_peak_bytes: u64) {
        self.pending_packets.store(pending as u64, Relaxed);
        self.pending_peak_packets.fetch_max(pending as u64, Relaxed);
        self.backlog_peak_bytes.store(backlog_peak_bytes, Relaxed);
    }

    /// Records a delivered packet and how late it left relative to its
    /// deadline.
    pub fn on_forward(&self, len: usize, late_ns: u64, pending: usize) {
        self.fwd_packets.fetch_add(1, Relaxed);
        self.fwd_bytes.fetch_add(len as u64, Relaxed);
        self.pending_packets.store(pending as u64, Relaxed);
        self.late_sum_ns.fetch_add(late_ns, Relaxed);
        self.late_max_ns.fetch_max(late_ns, Relaxed);
        let us = late_ns / 1000;
        let idx = LATE_BOUNDS_US
            .iter()
            .position(|&b| us <= b)
            .unwrap_or(LATE_BOUNDS_US.len());
        self.late_buckets[idx].fetch_add(1, Relaxed);
    }

    /// Records that the forwarding thread did not run for `over_ns` although
    /// it had work to do or a deadline to meet. Stalls longer than `long_ns`
    /// are also counted separately.
    pub fn on_stall(&self, over_ns: u64, long_ns: u64) {
        self.stall_count.fetch_add(1, Relaxed);
        if over_ns > long_ns {
            self.stall_long_count.fetch_add(1, Relaxed);
        }
        self.stall_sum_ns.fetch_add(over_ns, Relaxed);
        self.stall_max_ns.fetch_max(over_ns, Relaxed);
    }

    /// Records time during which the modelled bottleneck was treated as
    /// idle although packets may have been waiting behind a stalled thread.
    pub fn on_stall_idle(&self, idle_ns: u64) {
        self.stall_idle_ns.fetch_add(idle_ns, Relaxed);
    }

    /// Records a failed write to the output interface.
    pub fn on_write_error(&self) {
        self.write_errors.fetch_add(1, Relaxed);
    }
}

fn kv(out: &mut String, key: &str, value: impl std::fmt::Display) {
    let _ = write!(out, "\"{key}\":{value},");
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn opt(v: Option<u64>) -> String {
    v.map_or_else(|| "null".to_owned(), |v| v.to_string())
}

/// Renders the configuration and counters of one direction as a JSON object.
pub fn render_dir(
    spec: &str,
    cfg: &DirConfig,
    stats: &DirStats,
    tun_in: Option<IfCounters>,
    tun_out: Option<IfCounters>,
) -> String {
    let mut o = String::with_capacity(1024);
    o.push('{');
    kv(&mut o, "spec", json_str(spec));
    kv(&mut o, "rate_bps", cfg.rate_bps);
    kv(&mut o, "queue_limit_bytes", opt(cfg.queue_limit_bytes()));
    kv(
        &mut o,
        "queue_limit_packets",
        opt(cfg.queue_limit_packets()),
    );
    let queue_ms = match cfg.queue {
        QueueLimit::Millis(ms) if cfg.rate_bps > 0 => format!("{ms}"),
        _ => "null".to_owned(),
    };
    kv(&mut o, "queue_ms", queue_ms);
    kv(&mut o, "delay_ns", cfg.delay_ns);
    kv(&mut o, "jitter_ns", cfg.jitter_ns);
    kv(&mut o, "reorder", cfg.reorder);
    kv(&mut o, "loss", cfg.loss);
    match cfg.ge {
        Some(ge) => kv(
            &mut o,
            "ge",
            format!(
                "{{\"p\":{},\"r\":{},\"loss_bad\":{},\"loss_good\":{},\"stationary_loss\":{}}}",
                ge.p,
                ge.r,
                ge.loss_bad,
                ge.loss_good,
                ge.stationary_loss()
            ),
        ),
        None => kv(&mut o, "ge", "null"),
    }
    match cfg.fade {
        Some(fade) => kv(
            &mut o,
            "fade",
            format!(
                "{{\"good_ns\":{},\"bad_ns\":{},\"loss_bad\":{},\"loss_good\":{},\
                 \"periodic\":{},\"stationary_loss\":{}}}",
                fade.good_ns,
                fade.bad_ns,
                fade.loss_bad,
                fade.loss_good,
                fade.periodic,
                fade.stationary_loss()
            ),
        ),
        None => kv(&mut o, "fade", "null"),
    }
    let order = match cfg.order {
        Order::LossFirst => "loss-first",
        Order::QueueFirst => "queue-first",
    };
    kv(&mut o, "order", json_str(order));
    kv(&mut o, "path_mtu", cfg.mtu);
    match cfg.udp {
        UdpPolicy::None => kv(&mut o, "udp_policy", "null"),
        UdpPolicy::Block => kv(&mut o, "udp_policy", "\"block\""),
        UdpPolicy::Police {
            rate_bps,
            burst_bytes,
        } => kv(
            &mut o,
            "udp_policy",
            format!("{{\"rate_bps\":{rate_bps},\"burst_bytes\":{burst_bytes}}}"),
        ),
    }

    let g = |a: &AtomicU64| a.load(Relaxed);
    kv(&mut o, "rx_packets", g(&stats.rx_packets));
    kv(&mut o, "rx_bytes", g(&stats.rx_bytes));
    kv(&mut o, "rx_tcp_packets", g(&stats.rx_tcp_packets));
    kv(&mut o, "rx_tcp_bytes", g(&stats.rx_tcp_bytes));
    kv(&mut o, "rx_udp_packets", g(&stats.rx_udp_packets));
    kv(&mut o, "rx_udp_bytes", g(&stats.rx_udp_bytes));
    kv(&mut o, "fwd_packets", g(&stats.fwd_packets));
    kv(&mut o, "fwd_bytes", g(&stats.fwd_bytes));
    kv(&mut o, "drop_loss_packets", g(&stats.drop_loss_packets));
    kv(&mut o, "drop_loss_bytes", g(&stats.drop_loss_bytes));
    kv(&mut o, "drop_queue_packets", g(&stats.drop_queue_packets));
    kv(&mut o, "drop_queue_bytes", g(&stats.drop_queue_bytes));
    kv(&mut o, "drop_mtu_packets", g(&stats.drop_mtu_packets));
    kv(&mut o, "drop_mtu_bytes", g(&stats.drop_mtu_bytes));
    kv(&mut o, "drop_udp_packets", g(&stats.drop_udp_packets));
    kv(&mut o, "drop_udp_bytes", g(&stats.drop_udp_bytes));
    kv(&mut o, "write_errors", g(&stats.write_errors));
    kv(&mut o, "max_packet_len", g(&stats.max_packet_len));
    kv(&mut o, "backlog_peak_bytes", g(&stats.backlog_peak_bytes));
    kv(&mut o, "pending_packets", g(&stats.pending_packets));
    kv(
        &mut o,
        "pending_peak_packets",
        g(&stats.pending_peak_packets),
    );

    let fwd = g(&stats.fwd_packets);
    let mean_us = if fwd == 0 {
        0.0
    } else {
        g(&stats.late_sum_ns) as f64 / fwd as f64 / 1000.0
    };
    let mut late = String::from("{");
    let _ = write!(late, "\"mean\":{mean_us:.2},");
    let _ = write!(
        late,
        "\"max\":{:.1},",
        g(&stats.late_max_ns) as f64 / 1000.0
    );
    for (i, bound) in LATE_BOUNDS_US.iter().enumerate() {
        let _ = write!(late, "\"le_{bound}\":{},", g(&stats.late_buckets[i]));
    }
    let _ = write!(
        late,
        "\"gt_{}\":{}}}",
        LATE_BOUNDS_US[LATE_BOUNDS_US.len() - 1],
        g(&stats.late_buckets[LATE_BOUNDS_US.len()])
    );
    kv(&mut o, "late_us", late);

    // Stalls of the forwarding thread: gaps of more than a millisecond in
    // which it should have been running. `stall_idle_ns` is the part of them
    // during which the bottleneck was modelled as idle (an upper bound on
    // the link time a stall took away from the sender).
    kv(&mut o, "stall_count", g(&stats.stall_count));
    kv(&mut o, "stall_long_count", g(&stats.stall_long_count));
    kv(&mut o, "stall_sum_ns", g(&stats.stall_sum_ns));
    kv(&mut o, "stall_max_ns", g(&stats.stall_max_ns));
    kv(&mut o, "stall_idle_ns", g(&stats.stall_idle_ns));

    // Kernel-side view: packets the source namespace queued towards us and
    // how many it dropped because we did not read fast enough.
    kv(
        &mut o,
        "tun_in_tx_packets",
        opt(tun_in.map(|c| c.tx_packets)),
    );
    kv(
        &mut o,
        "tun_in_tx_dropped",
        opt(tun_in.map(|c| c.tx_dropped)),
    );
    kv(
        &mut o,
        "tun_out_rx_packets",
        opt(tun_out.map(|c| c.rx_packets)),
    );
    let _ = write!(
        o,
        "\"tun_out_rx_dropped\":{}}}",
        opt(tun_out.map(|c| c.rx_dropped))
    );
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_is_wellformed_and_counts() {
        let stats = DirStats::default();
        stats.on_rx(1500, Proto::Tcp);
        stats.on_rx(100, Proto::Udp);
        stats.on_drop(100, DropReason::Loss);
        stats.on_queued(1, 1500);
        stats.on_forward(1500, 70_000, 0);
        stats.on_stall(3_000_000, 20_000_000);
        stats.on_stall(25_000_000, 20_000_000);
        stats.on_stall_idle(4_000_000);
        let cfg = DirConfig {
            rate_bps: 1_000_000,
            fade: Some(crate::shaper::Fade {
                good_ns: 4_800_000_000,
                bad_ns: 200_000_000,
                loss_bad: 1.0,
                loss_good: 0.0,
                periodic: true,
            }),
            ..DirConfig::default()
        };
        let s = render_dir("rate=1mbit,x=\"y\"", &cfg, &stats, None, None);
        assert!(s.starts_with('{') && s.ends_with('}'));
        assert!(s.contains("\"rx_packets\":2"));
        assert!(s.contains("\"rx_bytes\":1600"));
        assert!(s.contains("\"rx_udp_bytes\":100"));
        assert!(s.contains("\"drop_loss_packets\":1"));
        assert!(s.contains("\"fwd_bytes\":1500"));
        assert!(s.contains("\"le_100\":1"));
        assert!(s.contains("\"max\":70.0"));
        assert!(s.contains("\"queue_limit_bytes\":12500"));
        assert!(s.contains("\\\"y\\\""));
        assert!(s.contains("\"tun_out_rx_dropped\":null"));
        assert!(s.contains("\"stall_count\":2"));
        assert!(s.contains("\"stall_long_count\":1"));
        assert!(s.contains("\"stall_sum_ns\":28000000"));
        assert!(s.contains("\"stall_max_ns\":25000000"));
        assert!(s.contains("\"stall_idle_ns\":4000000"));
        assert!(s.contains(
            "\"fade\":{\"good_ns\":4800000000,\"bad_ns\":200000000,\"loss_bad\":1,\
             \"loss_good\":0,\"periodic\":true,\"stationary_loss\":0.04}"
        ));
        // Balanced braces and quotes.
        assert_eq!(s.matches('{').count(), s.matches('}').count());
    }
}
