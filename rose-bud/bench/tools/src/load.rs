//! `benchtool load`: timed TCP download or upload against the sink, directly
//! or through a SOCKS5 proxy.
//!
//! Goodput is always measured where the data is received: by this process
//! for downloads, by the sink (queried out of band over a direct connection)
//! for uploads. That keeps data parked in proxy buffers out of the result.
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
/// How long an upload keeps writing past the window: the sink's clock starts
/// only when the request reaches it, so without the margin its last second
/// would be starved by the connection set-up time.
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
    if let Err(e) = stream.write_all(&Request::Receive { id }.encode()) {
        res.error = Some(format!("send request: {e}"));
        return res;
    }
    // The sink's clock starts when the request header reaches it; keep
    // writing a little past the window so its last second stays fed.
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
    let sum: u64 = (warmup_s..end)
        .map(|i| bins.get(i).copied().unwrap_or(0))
        .sum();
    Some(mbps(sum, (end - warmup_s) as f64))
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
