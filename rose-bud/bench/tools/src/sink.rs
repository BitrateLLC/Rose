//! `benchtool sink`: TCP sink/source server plus UDP echo server.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;

use crate::proto::{HEADER_LEN, Request};
use crate::util::{Args, UDP_RECV_BUFFER, set_recv_buffer};

/// Size of the read and write buffers.
const CHUNK: usize = 64 * 1024;
/// Completed upload reports are kept for this long.
const REPORT_TTL: Duration = Duration::from_secs(600);

/// Receiver-side record of one upload.
#[derive(Debug, Clone)]
struct Report {
    bytes: u64,
    /// Bytes received in each one-second bin. Bin 0 starts `offset` before
    /// the request header arrived, i.e. when the client started the transfer.
    bins: Vec<u64>,
    /// Time from the header to the last received byte.
    elapsed: Duration,
    done: bool,
    updated: Instant,
}

#[derive(Debug, Default)]
struct Reports {
    map: Mutex<HashMap<u64, Report>>,
    changed: Condvar,
}

impl Reports {
    fn put(&self, id: u64, report: Report) {
        let mut map = self.map.lock().expect("reports lock");
        map.retain(|_, r| r.updated.elapsed() < REPORT_TTL);
        let done = report.done;
        map.insert(id, report);
        if done {
            self.changed.notify_all();
        }
    }

    fn wait(&self, id: u64, wait: Duration) -> Option<Report> {
        let deadline = Instant::now() + wait;
        let mut map = self.map.lock().expect("reports lock");
        loop {
            if map.get(&id).is_some_and(|r| r.done) {
                return map.get(&id).cloned();
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return map.get(&id).cloned();
            }
            map = self
                .changed
                .wait_timeout(map, left)
                .expect("reports lock")
                .0;
        }
    }
}

/// Fills a buffer with incompressible bytes.
fn payload() -> Vec<u8> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut buf = Vec::with_capacity(CHUNK);
    while buf.len() < CHUNK {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        buf.extend_from_slice(&x.to_le_bytes());
    }
    buf
}

/// Half-closes and waits (bounded) for the peer to close, so the last bytes
/// are not cut off by a reset.
fn finish(mut stream: TcpStream) {
    let _ = stream.shutdown(Shutdown::Write);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut scratch = [0u8; 256];
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        match stream.read(&mut scratch) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

fn send(mut stream: TcpStream, data: &[u8], limit_bytes: Option<u64>, limit: Option<Duration>) {
    let start = Instant::now();
    let mut sent = 0u64;
    // A write timeout lets the loop notice the deadline while the socket is
    // blocked by a stalled path.
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    loop {
        if limit.is_some_and(|d| start.elapsed() >= d) {
            break;
        }
        let want = match limit_bytes {
            Some(n) if sent >= n => break,
            Some(n) => (n - sent).min(data.len() as u64) as usize,
            None => data.len(),
        };
        match stream.write(&data[..want]) {
            Ok(0) => return,
            Ok(n) => sent += n as u64,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
    finish(stream);
}

/// Index of the one-second bin for data received `since` after the request
/// header, when the client had spent `offset` on the transfer before
/// sending it.
fn bin_index(since: Duration, offset: Duration) -> usize {
    (since + offset).as_secs() as usize
}

fn receive(mut stream: TcpStream, id: u64, offset: Duration, reports: &Reports) {
    let start = Instant::now();
    let mut buf = vec![0u8; CHUNK];
    let mut report = Report {
        bytes: 0,
        bins: Vec::new(),
        elapsed: Duration::ZERO,
        done: false,
        updated: start,
    };
    reports.put(id, report.clone());
    let mut last_publish = start;
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let now = Instant::now();
                let since = now.duration_since(start);
                let bin = bin_index(since, offset);
                if report.bins.len() <= bin {
                    report.bins.resize(bin + 1, 0);
                }
                report.bins[bin] += n as u64;
                report.bytes += n as u64;
                report.elapsed = since;
                if now.duration_since(last_publish) >= Duration::from_secs(1) {
                    last_publish = now;
                    report.updated = now;
                    reports.put(id, report.clone());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    report.done = true;
    report.updated = Instant::now();
    reports.put(id, report);
}

fn query(mut stream: TcpStream, id: u64, wait_ms: u64, reports: &Reports) {
    let body = match reports.wait(id, Duration::from_millis(wait_ms)) {
        Some(r) => json!({
            "found": true,
            "done": r.done,
            "bytes": r.bytes,
            "elapsed_us": r.elapsed.as_micros() as u64,
            "bins": r.bins,
        }),
        None => json!({ "found": false }),
    };
    let _ = stream.write_all(format!("{body}\n").as_bytes());
    finish(stream);
}

fn handle(mut stream: TcpStream, data: &[u8], reports: &Reports) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let mut header = [0u8; HEADER_LEN];
    if stream.read_exact(&mut header).is_err() {
        return;
    }
    let _ = stream.set_read_timeout(None);
    match Request::decode(&header) {
        Ok(Request::SendBytes(n)) => send(stream, data, Some(n), None),
        Ok(Request::SendMillis(ms)) => send(stream, data, None, Some(Duration::from_millis(ms))),
        Ok(Request::Receive { id, offset_ms }) => {
            // An absurd offset would only allocate bins; cap it.
            let offset = Duration::from_millis(offset_ms.min(600_000));
            receive(stream, id, offset, reports);
        }
        Ok(Request::Query { id, wait_ms }) => query(stream, id, wait_ms, reports),
        Err(_) => {}
    }
}

fn udp_echo(socket: &UdpSocket) {
    let mut buf = vec![0u8; 65536];
    loop {
        match socket.recv_from(&mut buf) {
            Ok((n, peer)) => {
                let _ = socket.send_to(&buf[..n], peer);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                eprintln!("benchtool sink: udp receive failed: {e}");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// Entry point of `benchtool sink`.
pub fn run(args: Vec<String>) -> Result<(), String> {
    let args = Args::parse(args, &["tcp", "udp"])?;
    let tcp = args.get("tcp").unwrap_or("0.0.0.0:9000");
    let udp = args.get("udp").unwrap_or("0.0.0.0:9001");

    let listener = TcpListener::bind(tcp).map_err(|e| format!("bind tcp {tcp}: {e}"))?;
    let socket = UdpSocket::bind(udp).map_err(|e| format!("bind udp {udp}: {e}"))?;
    if let Err(e) = set_recv_buffer(&socket, UDP_RECV_BUFFER) {
        eprintln!("benchtool sink: cannot raise the UDP receive buffer: {e}");
    }
    std::thread::Builder::new()
        .name("udp-echo".to_owned())
        .spawn(move || udp_echo(&socket))
        .map_err(|e| e.to_string())?;

    let data: Arc<Vec<u8>> = Arc::new(payload());
    let reports = Arc::new(Reports::default());
    eprintln!("benchtool sink: tcp {tcp}, udp echo {udp}");
    for conn in listener.incoming() {
        let Ok(stream) = conn else { continue };
        let data = Arc::clone(&data);
        let reports = Arc::clone(&reports);
        let spawned = std::thread::Builder::new()
            .name("sink-conn".to_owned())
            .spawn(move || handle(stream, &data, &reports));
        if let Err(e) = spawned {
            eprintln!("benchtool sink: cannot spawn handler: {e}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_is_full_and_not_constant() {
        let p = payload();
        assert_eq!(p.len(), CHUNK);
        assert!(p.windows(8).take(100).any(|w| w != &p[..8]));
    }

    #[test]
    fn upload_bins_are_on_the_client_clock() {
        let ms = Duration::from_millis;
        // No set-up time: bins count from the header.
        assert_eq!(bin_index(ms(0), ms(0)), 0);
        assert_eq!(bin_index(ms(999), ms(0)), 0);
        assert_eq!(bin_index(ms(1000), ms(0)), 1);
        // 340 ms of connection set-up: the first bin is only 660 ms long
        // for the sink, exactly as the first second of a download holds
        // the set-up time.
        assert_eq!(bin_index(ms(0), ms(340)), 0);
        assert_eq!(bin_index(ms(659), ms(340)), 0);
        assert_eq!(bin_index(ms(660), ms(340)), 1);
        assert_eq!(bin_index(ms(2700), ms(340)), 3);
    }

    #[test]
    fn reports_wait_returns_when_done() {
        let reports = Arc::new(Reports::default());
        let r = Report {
            bytes: 5,
            bins: vec![5],
            elapsed: Duration::from_millis(3),
            done: false,
            updated: Instant::now(),
        };
        reports.put(1, r.clone());
        // Not done: returns the in-progress view after the timeout.
        let got = reports.wait(1, Duration::from_millis(20)).unwrap();
        assert!(!got.done);
        assert!(reports.wait(2, Duration::from_millis(1)).is_none());
        let r2 = Arc::clone(&reports);
        let t = std::thread::spawn(move || r2.wait(1, Duration::from_secs(5)));
        std::thread::sleep(Duration::from_millis(30));
        reports.put(1, Report { done: true, ..r });
        assert!(t.join().unwrap().unwrap().done);
    }
}
