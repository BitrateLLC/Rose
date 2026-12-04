//! `benchtool udp`: fixed-rate UDP round-trip probe against the echo server,
//! directly or through a SOCKS5 UDP association.

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::proto;
use crate::util::{Args, UDP_RECV_BUFFER, mean, percentile, r3, set_recv_buffer};

/// Bytes of probe header at the start of each payload: sequence number and
/// send timestamp.
const PROBE_HEADER: usize = 16;

fn build_probe(seq: u64, sent_ns: u64, size: usize) -> Vec<u8> {
    let mut p = vec![0xA5u8; size.max(PROBE_HEADER)];
    p[..8].copy_from_slice(&seq.to_be_bytes());
    p[8..16].copy_from_slice(&sent_ns.to_be_bytes());
    p
}

fn parse_probe(payload: &[u8]) -> Option<(u64, u64)> {
    if payload.len() < PROBE_HEADER {
        return None;
    }
    let seq = u64::from_be_bytes(payload[..8].try_into().ok()?);
    let sent_ns = u64::from_be_bytes(payload[8..16].try_into().ok()?);
    Some((seq, sent_ns))
}

/// Aggregated outcome of a probe run.
#[derive(Debug, Default)]
struct Tally {
    rtts_ms: Vec<Option<f64>>,
    duplicates: u64,
    reordered: u64,
    highest_seq: Option<u64>,
    foreign: u64,
}

impl Tally {
    fn new(count: usize) -> Self {
        Self {
            rtts_ms: vec![None; count],
            ..Self::default()
        }
    }

    fn record(&mut self, seq: u64, rtt_ms: f64) {
        let Some(slot) = self.rtts_ms.get_mut(seq as usize) else {
            self.foreign += 1;
            return;
        };
        if slot.is_some() {
            self.duplicates += 1;
            return;
        }
        *slot = Some(rtt_ms);
        match self.highest_seq {
            Some(h) if seq < h => self.reordered += 1,
            _ => self.highest_seq = Some(seq),
        }
    }

    fn report(&self, sent: u64, skip: usize, pps: u64) -> Value {
        let considered = (sent as usize).min(self.rtts_ms.len());
        let window = &self.rtts_ms[skip.min(considered)..considered];
        let mut rtts: Vec<f64> = window.iter().flatten().copied().collect();
        rtts.sort_by(f64::total_cmp);
        let counted = window.len();
        let received = rtts.len();
        let loss_pct = if counted == 0 {
            None
        } else {
            Some(r3((counted - received) as f64 * 100.0 / counted as f64))
        };
        // Mean absolute difference between consecutive received round trips.
        let seq_rtts: Vec<f64> = window.iter().flatten().copied().collect();
        let jitter: Vec<f64> = seq_rtts.windows(2).map(|w| (w[1] - w[0]).abs()).collect();
        // Per second of send time: median round trip and loss, to show
        // whether delay is steady or builds up.
        let per_second = pps.max(1) as usize;
        let series: Vec<Value> = self.rtts_ms[..considered]
            .chunks(per_second)
            .map(|chunk| {
                let mut got: Vec<f64> = chunk.iter().flatten().copied().collect();
                got.sort_by(f64::total_cmp);
                json!([
                    percentile(&got, 0.5).map(|v| (v * 10.0).round() / 10.0),
                    chunk.len() - got.len()
                ])
            })
            .collect();
        json!({
            "sent": sent,
            "series_p50_ms_and_lost": series,
            "counted": counted,
            "received": received,
            "loss_pct": loss_pct,
            "duplicates": self.duplicates,
            "reordered": self.reordered,
            "foreign": self.foreign,
            "first_rtt_ms": self.rtts_ms.first().copied().flatten().map(r3),
            "rtt_ms": {
                "min": rtts.first().copied().map(r3),
                "mean": mean(&rtts).map(r3),
                "p50": percentile(&rtts, 0.5).map(r3),
                "p90": percentile(&rtts, 0.9).map(r3),
                "p99": percentile(&rtts, 0.99).map(r3),
                "max": rtts.last().copied().map(r3),
            },
            "jitter_ms": mean(&jitter).map(r3),
        })
    }
}

/// Entry point of `benchtool udp`.
pub fn run(args: Vec<String>) -> Result<(), String> {
    let args = Args::parse(
        args,
        &[
            "target", "socks", "size", "pps", "duration", "drain-ms", "skip", "label",
        ],
    )?;
    let target = crate::util::resolve(args.req("target")?)?;
    let socks = args.addr("socks")?;
    let size: usize = args.num("size", 100)?;
    let pps: u64 = args.num("pps", 50)?;
    let duration_s: f64 = args.num("duration", 10.0)?;
    let drain = Duration::from_millis(args.num("drain-ms", 2000)?);
    let skip: usize = args.num("skip", 5)?;
    if !(PROBE_HEADER..=65000).contains(&size) {
        return Err(format!("--size must be between {PROBE_HEADER} and 65000"));
    }
    if pps == 0 || duration_s <= 0.0 {
        return Err("--pps and --duration must be positive".to_owned());
    }
    let count = (pps as f64 * duration_s).round() as usize;
    let interval = Duration::from_nanos(1_000_000_000 / pps);

    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("bind: {e}"))?;
    if let Err(e) = set_recv_buffer(&socket, UDP_RECV_BUFFER) {
        eprintln!("benchtool udp: cannot raise the receive buffer: {e}");
    }
    // The association's control connection has to stay open for the whole run.
    let assoc = socks
        .map(|s| proto::udp_associate(s, Duration::from_secs(20)))
        .transpose()
        .map_err(|e| format!("UDP ASSOCIATE: {e}"))?;
    let dest: SocketAddr = assoc.as_ref().map_or(target, |a| a.relay);
    socket
        .set_read_timeout(Some(Duration::from_millis(50)))
        .map_err(|e| e.to_string())?;
    let socket = Arc::new(socket);

    let start = Instant::now();
    let done = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicU64::new(0));
    let send_errors = Arc::new(AtomicU64::new(0));
    let sender = {
        let socket = Arc::clone(&socket);
        let done = Arc::clone(&done);
        let sent = Arc::clone(&sent);
        let send_errors = Arc::clone(&send_errors);
        let proxied = assoc.is_some();
        std::thread::spawn(move || {
            for i in 0..count {
                let due = start + interval * i as u32;
                let now = Instant::now();
                if due > now {
                    std::thread::sleep(due - now);
                }
                let probe = build_probe(i as u64, start.elapsed().as_nanos() as u64, size);
                let datagram = if proxied {
                    proto::wrap_udp(target, &probe)
                } else {
                    probe
                };
                match socket.send_to(&datagram, dest) {
                    Ok(_) => {
                        sent.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        send_errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            done.store(true, Ordering::Relaxed);
        })
    };

    let mut tally = Tally::new(count);
    let mut buf = vec![0u8; 65536];
    let mut drain_until: Option<Instant> = None;
    loop {
        if drain_until.is_none() && done.load(Ordering::Relaxed) {
            drain_until = Some(Instant::now() + drain);
        }
        if drain_until.is_some_and(|d| Instant::now() >= d) {
            break;
        }
        let Ok((n, _)) = socket.recv_from(&mut buf) else {
            continue;
        };
        let now_ns = start.elapsed().as_nanos() as u64;
        let payload = if assoc.is_some() {
            proto::unwrap_udp(&buf[..n])
        } else {
            Some(&buf[..n])
        };
        match payload.and_then(parse_probe) {
            Some((seq, sent_ns)) if sent_ns <= now_ns => {
                tally.record(seq, (now_ns - sent_ns) as f64 / 1e6);
            }
            _ => tally.foreign += 1,
        }
    }
    let _ = sender.join();
    drop(assoc);

    let mut out = tally.report(sent.load(Ordering::Relaxed), skip, pps);
    let extra = json!({
        "tool": "udp",
        "target": target.to_string(),
        "socks": socks.map(|s| s.to_string()),
        "label": args.get("label"),
        "size": size,
        "pps": pps,
        "duration_s": duration_s,
        "skip": skip,
        "send_errors": send_errors.load(Ordering::Relaxed),
    });
    if let (Some(o), Some(e)) = (out.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            o.insert(k.clone(), v.clone());
        }
    }
    println!("{out}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_roundtrip() {
        let p = build_probe(42, 123_456_789, 100);
        assert_eq!(p.len(), 100);
        assert_eq!(parse_probe(&p), Some((42, 123_456_789)));
        assert_eq!(build_probe(1, 2, 4).len(), PROBE_HEADER);
        assert_eq!(parse_probe(&[0; 8]), None);
    }

    #[test]
    fn tally_counts_loss_duplicates_and_reordering() {
        let mut t = Tally::new(10);
        for (seq, rtt) in [
            (0, 500.0),
            (1, 10.0),
            (2, 12.0),
            (4, 14.0),
            (3, 30.0),
            (4, 99.0),
        ] {
            t.record(seq, rtt);
        }
        t.record(77, 1.0);
        let r = t.report(10, 1, 5);
        assert_eq!(r["sent"], 10);
        assert_eq!(r["series_p50_ms_and_lost"], json!([[14.0, 0], [null, 5]]));
        assert_eq!(r["counted"], 9);
        assert_eq!(r["received"], 4);
        assert_eq!(r["duplicates"], 1);
        assert_eq!(r["reordered"], 1);
        assert_eq!(r["foreign"], 1);
        assert_eq!(r["first_rtt_ms"], 500.0);
        assert_eq!(r["rtt_ms"]["min"], 10.0);
        assert_eq!(r["rtt_ms"]["max"], 30.0);
        assert_eq!(r["rtt_ms"]["p50"], 13.0);
        let loss = r["loss_pct"].as_f64().unwrap();
        assert!((loss - 55.556).abs() < 0.001);
        // Only packets actually sent count towards loss.
        let r = t.report(5, 0, 5);
        assert_eq!(r["counted"], 5);
        assert_eq!(r["received"], 5);
        assert_eq!(r["loss_pct"], 0.0);
    }
}
