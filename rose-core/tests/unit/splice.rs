use super::{SpliceEnd, SpliceSource, spliced_bytes_total};
use crate::policy::{MeteredTcpStream, TrafficHook};
use crate::tcp::{RelayTimeouts, relay_tcp_with_splice};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Waker;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (a, b) = tokio::join!(TcpStream::connect(addr), listener.accept());
    (a.unwrap(), b.unwrap().0)
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    let mut x = seed as u32 | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

#[derive(Default)]
struct CountingHook {
    up: AtomicU64,
    down: AtomicU64,
    closed: AtomicBool,
    revoked: AtomicBool,
    wakers: Mutex<Vec<Waker>>,
    /// Bytes per second for each direction; 0 means unlimited.
    rate: u64,
}

impl CountingHook {
    fn delay(&self, bytes: usize) -> Duration {
        if self.rate == 0 {
            return Duration::ZERO;
        }
        Duration::from_secs_f64(bytes as f64 / self.rate as f64)
    }

    fn revoke(&self) {
        self.revoked.store(true, Ordering::SeqCst);
        for waker in self.wakers.lock().unwrap().drain(..) {
            waker.wake();
        }
    }
}

impl TrafficHook for CountingHook {
    fn on_uplink(&self, bytes: u64) {
        self.up.fetch_add(bytes, Ordering::SeqCst);
    }
    fn on_downlink(&self, bytes: u64) {
        self.down.fetch_add(bytes, Ordering::SeqCst);
    }
    fn reserve_uplink(&self, bytes: usize) -> Duration {
        self.delay(bytes)
    }
    fn reserve_downlink(&self, bytes: usize) -> Duration {
        self.delay(bytes)
    }
    fn on_close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
    fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::SeqCst)
    }
    fn register_revoke_waker(&self, _read: bool, waker: &Waker) {
        self.wakers.lock().unwrap().push(waker.clone());
    }
}

/// client <-> [relay: client_side | target_side] <-> target
struct Rig {
    client: TcpStream,
    target: TcpStream,
    relay: tokio::task::JoinHandle<std::io::Result<()>>,
}

async fn rig(hook: Option<Arc<CountingHook>>) -> Rig {
    let (client, client_side) = tcp_pair().await;
    let (target_side, target) = tcp_pair().await;
    let (cr, cw) = client_side.into_split();
    let metered = MeteredTcpStream::new(target_side, hook.map(|h| h as Arc<dyn TrafficHook>));
    let (tr, tw) = metered.into_split();
    let relay = tokio::spawn(relay_tcp_with_splice(
        cr,
        cw,
        tr,
        tw,
        RelayTimeouts::default(),
    ));
    Rig {
        client,
        target,
        relay,
    }
}

/// Writes `data` into `w` while reading `expect.len()` bytes from `r`, then half-closes `w`.
async fn exchange(stream: TcpStream, data: Vec<u8>, expect_len: usize) -> Vec<u8> {
    let (mut r, mut w) = stream.into_split();
    let writer = tokio::spawn(async move {
        w.write_all(&data).await.unwrap();
        w.shutdown().await.unwrap();
    });
    let mut got = Vec::with_capacity(expect_len);
    r.read_to_end(&mut got).await.unwrap();
    writer.await.unwrap();
    got
}

#[tokio::test]
async fn splices_large_transfers_both_ways_intact() {
    const UP: usize = 24 << 20;
    const DOWN: usize = 40 << 20;
    let before = spliced_bytes_total();
    let hook = Arc::new(CountingHook::default());
    let Rig {
        client,
        target,
        relay,
    } = rig(Some(Arc::clone(&hook))).await;

    let up = pattern(UP, 7);
    let down = pattern(DOWN, 9);
    let (at_target, at_client) = tokio::join!(
        exchange(target, down.clone(), UP),
        exchange(client, up.clone(), DOWN),
    );
    relay.await.unwrap().unwrap();

    assert!(at_target == up, "uplink corrupted");
    assert!(at_client == down, "downlink corrupted");
    assert_eq!(hook.up.load(Ordering::SeqCst), UP as u64);
    assert_eq!(hook.down.load(Ordering::SeqCst), DOWN as u64);
    assert!(hook.closed.load(Ordering::SeqCst));
    if cfg!(any(target_os = "linux", target_os = "android")) {
        // Each direction copies its first bytes in user space.
        assert!(spliced_bytes_total() - before >= (UP + DOWN - (1 << 20)) as u64);
    }
}

#[tokio::test]
async fn keeps_relaying_the_open_direction_after_half_close() {
    let Rig {
        mut client,
        mut target,
        relay,
    } = rig(None).await;

    client.write_all(b"request").await.unwrap();
    client.shutdown().await.unwrap();
    let mut req = Vec::new();
    target.read_to_end(&mut req).await.unwrap();
    assert_eq!(req, b"request");

    // The target keeps answering after the client finished sending.
    for i in 0..20u8 {
        target.write_all(&[i; 4096]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    target.shutdown().await.unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    assert_eq!(resp.len(), 20 * 4096);
    assert!(
        resp.chunks(4096)
            .enumerate()
            .all(|(i, c)| c.iter().all(|&b| b == i as u8))
    );
    relay.await.unwrap().unwrap();
}

#[tokio::test]
async fn applies_the_rate_limit_while_splicing() {
    const LEN: usize = 3 << 20;
    const RATE: u64 = 8 << 20; // 8 MiB/s
    let hook = Arc::new(CountingHook {
        rate: RATE,
        ..Default::default()
    });
    let Rig {
        client,
        target,
        relay,
    } = rig(Some(Arc::clone(&hook))).await;

    let started = Instant::now();
    let (_, at_client) = tokio::join!(
        exchange(target, pattern(LEN, 3), 0),
        exchange(client, Vec::new(), LEN)
    );
    relay.await.unwrap().unwrap();
    let elapsed = started.elapsed();

    assert_eq!(at_client.len(), LEN);
    assert_eq!(hook.down.load(Ordering::SeqCst), LEN as u64);
    // 3 MiB at 8 MiB/s: the limiter must hold the transfer back to roughly 375 ms (the first
    // chunk passes before any delay is armed).
    assert!(
        elapsed >= Duration::from_millis(300),
        "not rate limited: {elapsed:?}"
    );
}

#[tokio::test]
async fn revocation_tears_down_an_idle_spliced_relay() {
    let hook = Arc::new(CountingHook::default());
    let Rig {
        mut client,
        mut target,
        relay,
    } = rig(Some(Arc::clone(&hook))).await;

    client.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    target.read_exact(&mut buf).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    hook.revoke();
    let err = tokio::time::timeout(Duration::from_secs(2), relay)
        .await
        .expect("relay must stop right after revocation")
        .unwrap()
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionAborted);
}

/// Passes bytes through user space until `raw_after` bytes were read, then hands over its
/// socket, like a Vision reader that reaches direct copy mid-stream.
struct LateRaw {
    inner: tokio::net::tcp::OwnedReadHalf,
    seen: usize,
    raw_after: usize,
}

impl tokio::io::AsyncRead for LateRaw {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        self.seen += buf.filled().len() - before;
        res
    }
}

impl SpliceSource for LateRaw {
    fn splice_source(&self) -> Option<SpliceEnd<'_>> {
        if self.seen < self.raw_after {
            return None;
        }
        self.inner.splice_source()
    }
}

/// A rate-limited target that has been copied to in user space (so its writer holds an armed
/// delay) must still switch to splice, and the limit must keep holding afterwards.
#[tokio::test]
async fn switches_to_splice_mid_stream_under_a_rate_limit() {
    const LEN: usize = 3 << 20;
    const RATE: u64 = 8 << 20;
    let hook = Arc::new(CountingHook {
        rate: RATE,
        ..Default::default()
    });
    let (client, client_side) = tcp_pair().await;
    let (target_side, target) = tcp_pair().await;
    let (cr, cw) = client_side.into_split();
    let cr = LateRaw {
        inner: cr,
        seen: 0,
        raw_after: 256 << 10,
    };
    let metered =
        MeteredTcpStream::new(target_side, Some(Arc::clone(&hook) as Arc<dyn TrafficHook>));
    let (tr, tw) = metered.into_split();
    let before = spliced_bytes_total();
    let relay = tokio::spawn(relay_tcp_with_splice(
        cr,
        cw,
        tr,
        tw,
        RelayTimeouts::default(),
    ));

    let data = pattern(LEN, 5);
    let started = Instant::now();
    let (at_target, _) = tokio::join!(
        exchange(target, Vec::new(), LEN),
        exchange(client, data.clone(), 0)
    );
    relay.await.unwrap().unwrap();
    let elapsed = started.elapsed();

    assert!(at_target == data, "uplink corrupted");
    assert_eq!(hook.up.load(Ordering::SeqCst), LEN as u64);
    assert!(
        elapsed >= Duration::from_millis(300),
        "not rate limited: {elapsed:?}"
    );
    if cfg!(any(target_os = "linux", target_os = "android")) {
        assert!(
            spliced_bytes_total() - before >= (LEN - (512 << 10)) as u64,
            "did not switch to splice"
        );
    }
}
