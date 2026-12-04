//! `benchtool cold`: time to first payload byte of a tiny request/response
//! exchange, on a fresh connection and again on a second one.
//!
//! With a proxy whose client connects lazily, the first exchange after the
//! proxy client was started is a true cold start: it includes the proxy's
//! own handshake with its server. The second exchange reuses the proxy
//! session and shows the steady-state per-connection cost.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::proto::{self, Request};
use crate::util::{Args, mean, ms_since, percentile, r3};

/// Timings of one exchange, in milliseconds from the start of the connect.
#[derive(Debug, Clone, Copy)]
struct Exchange {
    /// TCP connect (plus SOCKS5 CONNECT reply when proxied) finished.
    setup_ms: f64,
    /// First response byte arrived.
    first_byte_ms: f64,
    /// Whole response arrived.
    total_ms: f64,
}

fn exchange(
    target: SocketAddr,
    socks: Option<SocketAddr>,
    bytes: u64,
    timeout: Duration,
) -> Result<Exchange, String> {
    let start = Instant::now();
    let mut stream = proto::connect(target, socks, timeout).map_err(|e| format!("connect: {e}"))?;
    let setup_ms = ms_since(start);
    stream
        .write_all(&Request::SendBytes(bytes).encode())
        .map_err(|e| format!("write: {e}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    let mut buf = [0u8; 4096];
    let mut got = 0u64;
    let mut first_byte_ms = None;
    while got < bytes {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if first_byte_ms.is_none() {
                    first_byte_ms = Some(ms_since(start));
                }
                got += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("read: {e}")),
        }
    }
    let total_ms = ms_since(start);
    if got < bytes {
        return Err(format!("short response: {got} of {bytes} bytes"));
    }
    Ok(Exchange {
        setup_ms,
        first_byte_ms: first_byte_ms.unwrap_or(total_ms),
        total_ms,
    })
}

fn summary(values: &[f64]) -> Value {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    json!({
        "n": sorted.len(),
        "median": percentile(&sorted, 0.5).map(r3),
        "p90": percentile(&sorted, 0.9).map(r3),
        "min": sorted.first().copied().map(r3),
        "max": sorted.last().copied().map(r3),
        "mean": mean(&sorted).map(r3),
    })
}

/// Entry point of `benchtool cold`.
pub fn run(args: Vec<String>) -> Result<(), String> {
    let args = Args::parse(
        args,
        &[
            "target",
            "socks",
            "bytes",
            "repeat",
            "interval-ms",
            "timeout-ms",
            "second",
        ],
    )?;
    let target = crate::util::resolve(args.req("target")?)?;
    let socks = args.addr("socks")?;
    let bytes: u64 = args.num("bytes", 64)?;
    let repeat: usize = args.num("repeat", 1)?;
    let interval = Duration::from_millis(args.num("interval-ms", 200)?);
    let timeout = Duration::from_millis(args.num("timeout-ms", 20_000)?);
    let second_exchange = match args.get("second").unwrap_or("true") {
        "true" => true,
        "false" => false,
        other => return Err(format!("--second must be true or false, got '{other}'")),
    };
    if bytes == 0 || repeat == 0 {
        return Err("--bytes and --repeat must be positive".to_owned());
    }

    let mut samples = Vec::new();
    let mut first = Vec::new();
    let mut second = Vec::new();
    let mut errors = Vec::new();
    for i in 0..repeat {
        if i > 0 {
            std::thread::sleep(interval);
        }
        let a = exchange(target, socks, bytes, timeout);
        let b = a
            .as_ref()
            .ok()
            .filter(|_| second_exchange)
            .map(|_| exchange(target, socks, bytes, timeout));
        let render = |e: &Result<Exchange, String>| match e {
            Ok(x) => json!({
                "setup_ms": r3(x.setup_ms),
                "first_byte_ms": r3(x.first_byte_ms),
                "total_ms": r3(x.total_ms),
            }),
            Err(msg) => json!({ "error": msg }),
        };
        samples.push(json!({
            "first": render(&a),
            "second": b.as_ref().map(render),
        }));
        match &a {
            Ok(x) => first.push(x.first_byte_ms),
            Err(e) => errors.push(e.clone()),
        }
        match &b {
            Some(Ok(x)) => second.push(x.first_byte_ms),
            Some(Err(e)) => errors.push(e.clone()),
            None => {}
        }
    }
    let out = json!({
        "tool": "cold",
        "target": target.to_string(),
        "socks": socks.map(|s| s.to_string()),
        "bytes": bytes,
        "repeat": repeat,
        "first_exchange_ms": summary(&first),
        "second_exchange_ms": summary(&second),
        "samples": samples,
        "error": if errors.is_empty() { Value::Null } else { json!(errors.join("; ")) },
    });
    println!("{out}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_of_samples() {
        let s = summary(&[30.0, 10.0, 20.0]);
        assert_eq!(s["n"], 3);
        assert_eq!(s["median"], 20.0);
        assert_eq!(s["min"], 10.0);
        assert_eq!(s["max"], 30.0);
        assert_eq!(s["p90"], 28.0);
        let empty = summary(&[]);
        assert_eq!(empty["n"], 0);
        assert!(empty["median"].is_null());
    }
}
