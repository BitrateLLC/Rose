//! `benchtool load`: timed TCP download or upload against the sink, directly
//! or through a SOCKS5 proxy.
//!
//! Goodput is always measured where the data is received: by this process
//! for downloads, by the sink (queried out of band over a direct connection)
//! for uploads. That keeps data parked in proxy buffers out of the result.
//! In both directions the window starts when this process starts to connect,
//! so the first second contains the connection (and proxy session) set-up.
//!
//! A transfer is a fixed time window, not a fixed amount of data: only bytes
//! that reach the receiver within `duration` seconds count, and whatever is
//! still in flight or buffered when the window closes is abandoned. A slow
//! path therefore yields a small number, never a hung run.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::proto::{self, Request};
use crate::util::{Args, ms_since, r3};

const CHUNK: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// How long an upload keeps writing past the window: the sink's record runs
/// on this process's clock, but the request that carries the clock offset
/// needs one path delay (plus any proxy buffering) to get there, so without
/// the margin the sink's last second could be starved.
const SENDER_MARGIN: Duration = Duration::from_secs(2);
/// Socket timeout used to notice the end of the window while blocked.
const POLL: Duration = Duration::from_millis(100);

/// Result of one stream.
#[derive(Debug, Default)]
struct StreamResult {
    /// Bytes that reached the receiver inside the window.
    bytes: u64,
    /// The same, per second of the window.
    bins: Vec<u64>,
    /// Everything the receiver had got when the tool finished (equals
    /// `bytes` for downloads; includes the write margin for uploads).
    bytes_total: u64,
    setup_ms: Option<f64>,
    first_byte_ms: Option<f64>,
    client_bytes_written: Option<u64>,
    error: Option<String>,
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

fn add_bin(bins: &mut Vec<u64>, since: Duration, n: usize) {
    let bin = since.as_secs() as usize;
    if bins.len() <= bin {
        bins.resize(bin + 1, 0);
    }
    bins[bin] += n as u64;
}

fn download(target: SocketAddr, socks: Option<SocketAddr>, duration: Duration) -> StreamResult {
    let mut res = StreamResult::default();
    let start = Instant::now();
    let mut stream = match proto::connect(target, socks, CONNECT_TIMEOUT) {
        Ok(s) => s,
        Err(e) => {
            res.error = Some(format!("connect: {e}"));
            return res;
        }
    };
    res.setup_ms = Some(ms_since(start));
    // The sink's clock starts after ours (when the request reaches it), so
    // it is still sending when our window closes.
    let req = Request::SendMillis(duration.as_millis() as u64).encode();
    if let Err(e) = stream.write_all(&req) {
        res.error = Some(format!("send request: {e}"));
        return res;
    }
    let _ = stream.set_read_timeout(Some(POLL));
    let mut buf = vec![0u8; CHUNK];
    loop {
        let read = stream.read(&mut buf);
        let since = start.elapsed();
        if since >= duration {
            break;
        }
        match read {
            Ok(0) => {
                res.error = Some("connection closed before the end of the window".to_owned());
                break;
            }
            Ok(n) => {
                if res.first_byte_ms.is_none() {
                    res.first_byte_ms = Some(since.as_secs_f64() * 1000.0);
                }
                add_bin(&mut res.bins, since, n);
                res.bytes += n as u64;
                res.bytes_total += n as u64;
            }
            Err(e) if is_timeout(&e) => {}
            Err(e) => {
                res.error = Some(format!("read: {e}"));
                break;
            }
        }
    }
    res
}

fn query_sink(control: SocketAddr, id: u64) -> Result<Value, String> {
    let mut stream = proto::connect(control, None, CONNECT_TIMEOUT)
        .map_err(|e| format!("control connect: {e}"))?;
    stream
        .write_all(&Request::Query { id, wait_ms: 500 }.encode())
        .map_err(|e| format!("control write: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let mut line = String::new();
    BufReader::new(stream)
        .read_line(&mut line)
        .map_err(|e| format!("control read: {e}"))?;
    serde_json::from_str(&line).map_err(|e| format!("control reply: {e}"))
}

fn upload(
    target: SocketAddr,
    socks: Option<SocketAddr>,
    control: SocketAddr,
    duration: Duration,
    id: u64,
) -> StreamResult {
    let mut res = StreamResult::default();
    let start = Instant::now();
    let mut stream = match proto::connect(target, socks, CONNECT_TIMEOUT) {
        Ok(s) => s,
        Err(e) => {
            res.error = Some(format!("connect: {e}"));
            return res;
        }
    };
    res.setup_ms = Some(ms_since(start));
    // Tell the sink how much of the window the set-up has used, so that its
    // per-second record starts where ours does.
    let request = Request::Receive {
        id,
        offset_ms: start.elapsed().as_millis() as u64,
    };
    if let Err(e) = stream.write_all(&request.encode()) {
        res.error = Some(format!("send request: {e}"));
        return res;
    }
    // Keep writing a little past the window so the sink's last second
    // stays fed (see `SENDER_MARGIN`).
    let _ = stream.set_write_timeout(Some(POLL));
    let data = vec![0x5Au8; CHUNK];
    let mut written = 0u64;
    while start.elapsed() < duration + SENDER_MARGIN {
        match stream.write(&data) {
            Ok(0) => {
                res.error = Some("connection closed while writing".to_owned());
                break;
            }
            Ok(n) => written += n as u64,
            Err(e) if is_timeout(&e) => {}
            Err(e) => {
                res.error = Some(format!("write: {e}"));
                break;
            }
        }
    }
    res.client_bytes_written = Some(written);
    let _ = stream.shutdown(Shutdown::Write);

    match query_sink(control, id) {
        Ok(v) if v["found"] == json!(true) => {
            let bins: Vec<u64> = v["bins"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_u64).collect())
                .unwrap_or_default();
            res.bytes_total = v["bytes"].as_u64().unwrap_or(0);
            // Only what the sink received inside the window counts.
            res.bins = bins.into_iter().take(duration.as_secs() as usize).collect();
            res.bytes = res.bins.iter().sum();
        }
        Ok(_) => res.error = Some("sink has no record of the upload".to_owned()),
        Err(e) => res.error = Some(e),
    }
    drop(stream);
    res
}

fn mbps(bytes: u64, seconds: f64) -> f64 {
    if seconds <= 0.0 {
        0.0
    } else {
        bytes as f64 * 8.0 / seconds / 1e6
    }
}

/// Goodput over the steady window `[warmup, duration - 1)` seconds, from
/// one-second bins. The last second is left out so that a partially filled
/// final bin can never drag the figure down.
pub fn steady_mbps(bins: &[u64], warmup_s: usize, duration_s: usize) -> Option<f64> {
    let end = duration_s.checked_sub(1)?;
    if end <= warmup_s {
        return None;
    }
    mean_mbps(bins, warmup_s, end)
}

fn mean_mbps(bins: &[u64], from: usize, to: usize) -> Option<f64> {
    if to <= from {
        return None;
    }
    let sum: u64 = (from..to).map(|i| bins.get(i).copied().unwrap_or(0)).sum();
    Some(mbps(sum, (to - from) as f64))
}

/// Second in which the transfer first reached its final rate: the index of
/// the first one-second bin at or above 90 % of the median of the second
/// half of the steady window `[warmup, duration - 1)`.
///
/// "First reached" on purpose: under random loss a converged flow still has
/// isolated slow seconds, which must not count as ramp-up. A flow that is
/// uniformly slow (a loss-based controller collapsed by random loss) reaches
/// its own final rate at once and reports 0.
pub fn ramp_s(bins: &[u64], warmup_s: usize, duration_s: usize) -> Option<usize> {
    let end = duration_s.checked_sub(1)?;
    if end <= warmup_s {
        return None;
    }
    let half = warmup_s + (end - warmup_s) / 2;
    let mut tail: Vec<u64> = (half..end)
        .map(|i| bins.get(i).copied().unwrap_or(0))
        .collect();
    tail.sort_unstable();
    let mid = tail.len() / 2;
    let median = if tail.len() % 2 == 1 {
        tail[mid] as f64
    } else {
        (tail[mid - 1] + tail[mid]) as f64 / 2.0
    };
    let threshold = 0.9 * median;
    (0..end).find(|&i| bins.get(i).copied().unwrap_or(0) as f64 >= threshold)
}

/// Goodput over the last third of the steady window (rounded up to whole
/// seconds): the least start-up-sensitive figure a run can give.
pub fn tail_mbps(bins: &[u64], warmup_s: usize, duration_s: usize) -> Option<f64> {
    let end = duration_s.checked_sub(1)?;
    if end <= warmup_s {
        return None;
    }
    let third = (end - warmup_s).div_ceil(3);
    mean_mbps(bins, end - third, end)
}

/// Entry point of `benchtool load`.
pub fn run(args: Vec<String>) -> Result<(), String> {
    let args = Args::parse(
        args,
        &[
            "mode", "target", "socks", "control", "duration", "warmup", "streams",
        ],
    )?;
    let mode = args.req("mode")?.to_owned();
    if !matches!(mode.as_str(), "download" | "upload") {
        return Err(format!("--mode must be download or upload, got '{mode}'"));
    }
    let target = crate::util::resolve(args.req("target")?)?;
    let socks = args.addr("socks")?;
    let control = args.addr("control")?.unwrap_or(target);
    let duration_s: usize = args.num("duration", 15)?;
    let warmup_s: usize = args.num("warmup", 3)?;
    let streams: usize = args.num("streams", 1)?;
    if duration_s == 0 || streams == 0 {
        return Err("--duration and --streams must be positive".to_owned());
    }
    let duration = Duration::from_secs(duration_s as u64);
    let base_id = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
        ^ (u64::from(std::process::id()) << 32);

    let handles: Vec<_> = (0..streams)
        .map(|i| {
            let mode = mode.clone();
            std::thread::spawn(move || {
                if mode == "download" {
                    download(target, socks, duration)
                } else {
                    upload(
                        target,
                        socks,
                        control,
                        duration,
                        base_id.wrapping_add(i as u64),
                    )
                }
            })
        })
        .collect();
    let results: Vec<StreamResult> = handles
        .into_iter()
        .map(|h| {
            h.join().unwrap_or_else(|_| StreamResult {
                error: Some("stream thread panicked".to_owned()),
                ..StreamResult::default()
            })
        })
        .collect();

    let mut bins: Vec<u64> = vec![0; duration_s];
    let mut bytes = 0u64;
    let mut bytes_total = 0u64;
    for r in &results {
        bytes += r.bytes;
        bytes_total += r.bytes_total;
        for (i, b) in r.bins.iter().enumerate().take(duration_s) {
            bins[i] += b;
        }
    }
    let errors: Vec<&str> = results.iter().filter_map(|r| r.error.as_deref()).collect();
    let written: Option<u64> = results
        .iter()
        .map(|r| r.client_bytes_written)
        .sum::<Option<u64>>();
    let ramp = ramp_s(&bins, warmup_s, duration_s);
    let out = json!({
        "tool": "load",
        "mode": mode,
        "target": target.to_string(),
        "socks": socks.map(|s| s.to_string()),
        "duration_s": duration_s,
        "warmup_s": warmup_s,
        "streams": streams,
        "bytes": bytes,
        "bytes_total": bytes_total,
        "goodput_mbps": r3(mbps(bytes, duration_s as f64)),
        "goodput_steady_mbps": steady_mbps(&bins, warmup_s, duration_s).map(r3),
        "steady_window_s": [warmup_s, duration_s.saturating_sub(1)],
        // Second in which the transfer first reached 90 % of its final
        // rate, and whether that was before the steady window began. When
        // it was not, `goodput_steady_mbps` still contains ramp-up.
        "ramp_s": ramp,
        "steady_converged": ramp.map(|r| r <= warmup_s),
        "goodput_tail_mbps": tail_mbps(&bins, warmup_s, duration_s).map(r3),
        "series_mbps": bins.iter().map(|b| r3(mbps(*b, 1.0))).collect::<Vec<_>>(),
        "setup_ms": results.first().and_then(|r| r.setup_ms).map(r3),
        "first_byte_ms": results.first().and_then(|r| r.first_byte_ms).map(r3),
        "client_bytes_written": written,
        "error": if errors.is_empty() { Value::Null } else { json!(errors.join("; ")) },
    });
    println!("{out}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steady_window() {
        // 10 s run, 3 s warm-up: bins 3..9 count (6 seconds).
        let bins = [0, 1, 2, 10, 10, 10, 10, 10, 10, 99, 99];
        let got = steady_mbps(&bins.map(|b| b * 125_000), 3, 10).unwrap();
        assert!((got - 10.0).abs() < 1e-9);
        // Missing bins count as zero.
        let got = steady_mbps(&[0, 0, 0, 125_000], 3, 6).unwrap();
        assert!((got - 0.5).abs() < 1e-9);
        assert_eq!(steady_mbps(&bins, 3, 4), None);
        assert_eq!(steady_mbps(&bins, 3, 0), None);
    }

    fn mbit_bins(series: &[f64]) -> Vec<u64> {
        series.iter().map(|m| (m * 125_000.0) as u64).collect()
    }

    #[test]
    fn slow_ramp_inside_the_window_is_detected() {
        // Recorded: kernel BBR, 100 Mbit/s, RTT 100 ms, 2 % loss, 20 s run
        // with a 5 s warm-up. It needs 8 s to reach the link rate.
        let bins = mbit_bins(&[
            5.5, 15.7, 24.7, 29.5, 40.2, 51.2, 67.7, 84.6, 92.2, 99.0, 76.9, 73.4, 93.0, 95.0,
            92.0, 96.7, 94.5, 94.4, 86.3, 97.2,
        ]);
        let ramp = ramp_s(&bins, 5, 20);
        assert_eq!(ramp, Some(8));
        assert!(
            ramp.is_some_and(|r| r > 5),
            "window must count as not converged"
        );
        let steady = steady_mbps(&bins, 5, 20).unwrap();
        assert!((steady - 85.49).abs() < 0.01, "steady {steady}");
        let tail = tail_mbps(&bins, 5, 20).unwrap();
        assert!((90.0..95.0).contains(&tail), "tail {tail}");
    }

    #[test]
    fn dips_after_convergence_are_not_ramp() {
        // Recorded: official Hysteria 2 BBR in the same scenario. It is at
        // rate in second 2; the later slow seconds (73.5, 80.3) are loss
        // recovery, not start-up.
        let bins = mbit_bins(&[
            5.2, 72.7, 106.5, 84.8, 96.7, 92.8, 104.3, 94.2, 95.4, 93.7, 73.5, 115.8, 95.3, 94.9,
            95.2, 94.4, 94.5, 94.5, 80.3, 86.7,
        ]);
        assert_eq!(ramp_s(&bins, 5, 20), Some(2));
        // A ramp that ends exactly where the window starts is converged.
        let edge = mbit_bins(&[
            6.0, 26.9, 43.0, 58.0, 72.2, 95.8, 93.0, 94.0, 93.5, 94.1, 93.9,
        ]);
        assert_eq!(ramp_s(&edge, 5, 11), Some(5));
    }

    #[test]
    fn collapsed_and_dead_flows_report_no_ramp() {
        // CUBIC under random loss: uniformly slow from the first second.
        let flat = mbit_bins(&[0.7; 20]);
        assert_eq!(ramp_s(&flat, 5, 20), Some(0));
        let tail = tail_mbps(&flat, 5, 20).unwrap();
        assert!((tail - 0.7).abs() < 1e-6);
        // Nothing received at all.
        assert_eq!(ramp_s(&[], 5, 20), Some(0));
        // No steady window, no figure.
        assert_eq!(ramp_s(&flat, 5, 6), None);
        assert_eq!(tail_mbps(&flat, 5, 6), None);
        // A short window: the last third is rounded up to one second.
        let short = mbit_bins(&[1.0, 2.0, 3.0, 4.0, 5.0]);
        assert!((tail_mbps(&short, 2, 5).unwrap() - 4.0).abs() < 1e-6);
    }

    #[test]
    fn bins_grow() {
        let mut bins = Vec::new();
        add_bin(&mut bins, Duration::from_millis(2500), 10);
        add_bin(&mut bins, Duration::from_millis(2999), 5);
        add_bin(&mut bins, Duration::from_millis(100), 1);
        assert_eq!(bins, vec![1, 0, 15]);
        assert!((mbps(1_250_000, 1.0) - 10.0).abs() < 1e-9);
    }
}
