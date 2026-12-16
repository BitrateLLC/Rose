use crate::padding::PaddingScheme;
use crate::protocol::{
    encode_frame_into, encode_settings, is_unexpected_eof, parse_settings, read_frame, Frame,
    CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS,
    CMD_SETTINGS, CMD_SYN, CMD_SYNACK, CMD_UPDATE_PADDING_SCHEME, CMD_WASTE,
};
use crate::{Error, Result};
use bytes::{Buf, Bytes, BytesMut};
use rose_core::address::read_socks5_destination;
use rose_core::udp::PacketWriter;
use rose_core::{with_optional_timeout, Address, Dialer, Endpoint, SessionContext};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, watch, Notify};

const STREAM_CHANNEL_CAPACITY: usize = 128;
/// How long a stream's full queue may hold up the session without the destination taking
/// a single frame. AnyTLS has no per-stream flow control and sing-anytls blocks without
/// limit; its clients run one stream at a time per session, so waiting delays nobody else
/// until a client closes the stalled stream and reuses the session.
pub(crate) const STREAM_STALL_TIMEOUT: Duration = Duration::from_secs(60);
const OUTBOUND_DATA_CAPACITY: usize = 256;
const OUTBOUND_CTRL_CAPACITY: usize = 128;
const DOWNLOAD_CHUNK_SIZE: usize = 16 * 1024;
const WRITER_BATCH_MAX_BYTES: usize = 64 * 1024;
const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const WRITER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) struct SessionConfig<D> {
    pub dialer: Arc<D>,
    pub peer_addr: SocketAddr,
    pub user_name: Option<String>,
    pub padding_scheme: PaddingScheme,
    pub dial_timeout: Option<Duration>,
    pub idle_timeout: Option<Duration>,
    /// See [`STREAM_STALL_TIMEOUT`].
    pub stall_timeout: Duration,
    pub max_streams: usize,
}

/// Tracks the last time the writer task successfully flushed bytes to the client so
/// the session idle timeout measures inactivity in BOTH directions. Without this, a
/// long download-only stream (client sends no uplink frames) was torn down after
/// `idle_timeout` even though data was flowing to the client.
struct WriteActivity {
    base: Instant,
    last_write_ms: AtomicU64,
}

impl WriteActivity {
    fn new() -> Self {
        Self {
            base: Instant::now(),
            last_write_ms: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let ms = u64::try_from(self.base.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_write_ms.store(ms, Ordering::Relaxed);
    }

    fn last_write(&self) -> Instant {
        self.base + Duration::from_millis(self.last_write_ms.load(Ordering::Relaxed))
    }
}

enum ReadOutcome {
    Frame(Result<Option<Frame>>),
    WriterClosed,
    Idle,
}

/// Reads the next client frame while enforcing a bidirectional idle timeout.
///
/// The in-flight `read_frame` future is kept alive across idle re-checks (it is not
/// cancel-safe), so extending the deadline due to downlink activity never loses a
/// partially read frame.
async fn read_frame_with_idle<R: AsyncRead + Unpin>(
    reader: &mut R,
    ctrl_tx: &mpsc::Sender<Frame>,
    idle_timeout: Option<Duration>,
    activity: &WriteActivity,
) -> ReadOutcome {
    let read_fut = read_frame(reader);
    tokio::pin!(read_fut);
    let Some(idle) = idle_timeout else {
        return tokio::select! {
            biased;
            _ = ctrl_tx.closed() => ReadOutcome::WriterClosed,
            res = &mut read_fut => ReadOutcome::Frame(res),
        };
    };
    let read_started = Instant::now();
    loop {
        let deadline = read_started.max(activity.last_write()) + idle;
        if Instant::now() >= deadline {
            return ReadOutcome::Idle;
        }
        tokio::select! {
            biased;
            _ = ctrl_tx.closed() => return ReadOutcome::WriterClosed,
            res = &mut read_fut => return ReadOutcome::Frame(res),
            _ = tokio::time::sleep_until(deadline.into()) => {
                // Re-evaluate: the writer may have flushed downlink data meanwhile.
            }
        }
    }
}

struct StreamEntry {
    generation: u64,
    tx: Option<mpsc::Sender<Bytes>>,
    aborted: Arc<AtomicBool>,
    /// Wakes the stream task to tear down after a backpressure abort, even while its
    /// upload is blocked writing to a wedged destination (and so never reads again).
    stop: Arc<Notify>,
}

struct StreamReader {
    rx: mpsc::Receiver<Bytes>,
    pending: Bytes,
    aborted: Arc<AtomicBool>,
}

impl StreamReader {
    fn new(rx: mpsc::Receiver<Bytes>, aborted: Arc<AtomicBool>) -> Self {
        Self {
            rx,
            pending: Bytes::new(),
            aborted,
        }
    }
}

impl AsyncRead for StreamReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.aborted.load(Ordering::Acquire) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "anytls stream upload stalled under backpressure",
                )));
            }
            if !self.pending.is_empty() {
                let to_copy = self.pending.len().min(buf.remaining());
                buf.put_slice(&self.pending[..to_copy]);
                self.pending.advance(to_copy);
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => {
                    if !chunk.is_empty() {
                        self.pending = chunk;
                    }
                }
                Poll::Ready(None) => {
                    if self.aborted.load(Ordering::Acquire) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "anytls stream upload stalled under backpressure",
                        )));
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

pub(crate) async fn run_session<R, W, D>(
    mut reader: R,
    mut writer: W,
    config: SessionConfig<D>,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
    D: Dialer + 'static,
{
    let (data_tx, mut data_rx) = mpsc::channel::<Frame>(OUTBOUND_DATA_CAPACITY);
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Frame>(OUTBOUND_CTRL_CAPACITY);
    let (closed_tx, closed_rx) = watch::channel(false);
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<(u32, u64)>();

    // Dedicated writer task: prioritizes control frames (settings, heartbeats, SYNACK, FIN)
    // and coalesces header+payload (and batched frames) into a single write_all call so TLS
    // does not emit deterministic 29-byte frame-header records. Each flush is bounded by
    // `write_timeout` so a stalled peer receive window cannot pin the session indefinitely.
    let write_timeout = config.idle_timeout.unwrap_or(DEFAULT_WRITE_TIMEOUT);
    let activity = Arc::new(WriteActivity::new());
    let writer_activity = Arc::clone(&activity);
    let mut writer_handle = tokio::spawn(async move {
        let mut wire_buf = BytesMut::with_capacity(WRITER_BATCH_MAX_BYTES);
        let mut ctrl_open = true;
        let mut data_open = true;

        while ctrl_open || data_open {
            wire_buf.clear();
            let first = tokio::select! {
                biased;
                res = ctrl_rx.recv(), if ctrl_open => match res {
                    Some(f) => f,
                    None => {
                        ctrl_open = false;
                        continue;
                    }
                },
                res = data_rx.recv(), if data_open => match res {
                    Some(f) => f,
                    None => {
                        data_open = false;
                        continue;
                    }
                },
            };

            if encode_frame_into(&first, &mut wire_buf).is_err() {
                return;
            }
            while wire_buf.len() < WRITER_BATCH_MAX_BYTES {
                if let Ok(next) = ctrl_rx.try_recv() {
                    if encode_frame_into(&next, &mut wire_buf).is_err() {
                        return;
                    }
                } else if let Ok(next) = data_rx.try_recv() {
                    if encode_frame_into(&next, &mut wire_buf).is_err() {
                        return;
                    }
                } else {
                    break;
                }
            }

            let write_res = tokio::time::timeout(write_timeout, async {
                writer.write_all(&wire_buf).await?;
                writer.flush().await
            })
            .await;
            if !matches!(write_res, Ok(Ok(()))) {
                return;
            }
            writer_activity.touch();
        }
        let _ = tokio::time::timeout(WRITER_SHUTDOWN_TIMEOUT, writer.shutdown()).await;
    });

    let mut streams: HashMap<u32, StreamEntry> = HashMap::new();
    let mut next_generation: u64 = 1;
    let mut peer_version: u8 = 1;
    let mut session_result = Ok(());

    let reap_done = |streams: &mut HashMap<u32, StreamEntry>,
                     done_rx: &mut mpsc::UnboundedReceiver<(u32, u64)>| {
        while let Ok((finished_id, generation)) = done_rx.try_recv() {
            if let Some(entry) = streams.get(&finished_id)
                && entry.generation == generation
            {
                streams.remove(&finished_id);
            }
        }
    };

    loop {
        reap_done(&mut streams, &mut done_rx);
        if ctrl_tx.is_closed() {
            break;
        }

        let next_frame =
            match read_frame_with_idle(&mut reader, &ctrl_tx, config.idle_timeout, &activity)
                .await
            {
                ReadOutcome::Frame(res) => res,
                ReadOutcome::WriterClosed | ReadOutcome::Idle => break,
            };

        let frame = match next_frame {
            Ok(Some(frame)) => frame,
            Ok(None) => break,
            Err(Error::Io(ref err)) if is_unexpected_eof(err) => break,
            Err(err) => {
                session_result = Err(err);
                break;
            }
        };

        match frame.cmd {
            CMD_WASTE => {}
            CMD_SETTINGS => {
                let settings = parse_settings(&frame.data);
                if let Some(ver) = settings.get("v").and_then(|v| v.parse::<u8>().ok()) {
                    peer_version = ver;
                }
                if peer_version >= 2 {
                    let server_settings = encode_settings(&[("v", "2")]);
                    if ctrl_tx
                        .try_send(Frame::new(CMD_SERVER_SETTINGS, 0, server_settings))
                        .is_err()
                    {
                        break;
                    }
                }
                let client_md5 = settings.get("padding-md5").map(String::as_str);
                if client_md5 != Some(config.padding_scheme.md5_hex()) {
                    let payload = Bytes::copy_from_slice(config.padding_scheme.as_bytes());
                    if ctrl_tx
                        .try_send(Frame::new(CMD_UPDATE_PADDING_SCHEME, 0, payload))
                        .is_err()
                    {
                        break;
                    }
                }
            }
            CMD_HEART_REQUEST => {
                if ctrl_tx
                    .try_send(Frame::new(CMD_HEART_RESPONSE, frame.stream_id, Bytes::new()))
                    .is_err()
                {
                    break;
                }
            }
            CMD_HEART_RESPONSE => {}
            CMD_SYN => {
                reap_done(&mut streams, &mut done_rx);
                // Reject duplicate active stream_id (prevents bypassing max_streams)
                if streams.contains_key(&frame.stream_id) {
                    if peer_version >= 2 {
                        let _ = ctrl_tx.try_send(Frame::new(
                            CMD_SYNACK,
                            frame.stream_id,
                            Bytes::from_static(b"duplicate stream id"),
                        ));
                    }
                    let _ = ctrl_tx.try_send(Frame::new(CMD_FIN, frame.stream_id, Bytes::new()));
                    continue;
                }
                if streams.len() >= config.max_streams {
                    if peer_version >= 2 {
                        let _ = ctrl_tx.try_send(Frame::new(
                            CMD_SYNACK,
                            frame.stream_id,
                            Bytes::from_static(b"stream limit exceeded"),
                        ));
                    }
                    let _ = ctrl_tx.try_send(Frame::new(CMD_FIN, frame.stream_id, Bytes::new()));
                    continue;
                }

                let (stream_tx, stream_rx) = mpsc::channel::<Bytes>(STREAM_CHANNEL_CAPACITY);
                if !frame.data.is_empty() && stream_tx.try_send(frame.data).is_err() {
                    continue;
                }
                let aborted = Arc::new(AtomicBool::new(false));
                let stop = Arc::new(Notify::new());
                let generation = next_generation;
                next_generation = next_generation.wrapping_add(1);
                streams.insert(
                    frame.stream_id,
                    StreamEntry {
                        generation,
                        tx: Some(stream_tx),
                        aborted: Arc::clone(&aborted),
                        stop: Arc::clone(&stop),
                    },
                );

                let stream_id = frame.stream_id;
                let dialer = Arc::clone(&config.dialer);
                let peer_addr = config.peer_addr;
                let user_name = config.user_name.clone();
                let dial_timeout = config.dial_timeout;
                let out_data_tx = data_tx.clone();
                let out_ctrl_tx = ctrl_tx.clone();
                let stream_done_tx = done_tx.clone();
                let mut stream_closed_rx = closed_rx.clone();
                let send_synack = peer_version >= 2;

                tokio::spawn(async move {
                    handle_stream(
                        stream_id,
                        StreamReader::new(stream_rx, aborted),
                        stop,
                        dialer,
                        peer_addr,
                        user_name,
                        dial_timeout,
                        send_synack,
                        out_data_tx,
                        out_ctrl_tx,
                        &mut stream_closed_rx,
                    )
                    .await;
                    let _ = stream_done_tx.send((stream_id, generation));
                });
            }
            CMD_PSH => {
                // Fast-path non-blocking send; on channel full, stop reading so a slow
                // destination slows the client down. If it takes nothing at all for the
                // stall timeout, abort the stream instead of sending a clean TCP FIN.
                if let Some(entry) = streams.get_mut(&frame.stream_id)
                    && let Some(tx) = entry.tx.clone()
                {
                    match tx.try_send(frame.data) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            entry.tx = None;
                        }
                        Err(mpsc::error::TrySendError::Full(data)) => {
                            let wait_res = tokio::select! {
                                biased;
                                _ = ctrl_tx.closed() => break,
                                res = tokio::time::timeout(config.stall_timeout, tx.send(data)) => res,
                            };
                            match wait_res {
                                Ok(Ok(())) => {}
                                Ok(Err(_)) => {
                                    entry.tx = None;
                                }
                                Err(_) => {
                                    entry.aborted.store(true, Ordering::Release);
                                    entry.tx = None;
                                    entry.stop.notify_one();
                                }
                            }
                        }
                    }
                }
            }
            CMD_FIN => {
                // sing-anytls treats cmdFIN as a full close (`closeLocally`): the stream task
                // flushes the upload already queued, then stops (no download draining). The
                // stream_id slot stays occupied until handle_stream truly exits and reports
                // on done_rx (prevents SYN+FIN quota bypass).
                if let Some(entry) = streams.get_mut(&frame.stream_id)
                    && entry.tx.take().is_some()
                {
                    // Bound how long a stream may keep dialing or stay stuck writing its
                    // queued upload to an unresponsive destination after the client left.
                    let stop = Arc::clone(&entry.stop);
                    tokio::spawn(async move {
                        tokio::time::sleep(FIN_FLUSH_GRACE).await;
                        stop.notify_one();
                    });
                }
            }
            CMD_ALERT => {
                break;
            }
            _ => {}
        }
    }

    let _ = closed_tx.send(true);
    streams.clear();
    drop(ctrl_tx);
    drop(data_tx);
    if tokio::time::timeout(WRITER_SHUTDOWN_TIMEOUT, &mut writer_handle)
        .await
        .is_err()
    {
        writer_handle.abort();
    }

    session_result
}

/// Grace period after a client CMD_FIN before a still-dialing or write-stalled stream is
/// stopped.
const FIN_FLUSH_GRACE: Duration = Duration::from_secs(2);

/// Tells the client a stream failed before it was established: an error CMD_SYNACK
/// (protocol v2+) followed by CMD_FIN, so it never waits for a reply that never comes.
async fn reject_stream(ctrl_tx: &mpsc::Sender<Frame>, stream_id: u32, send_synack: bool, msg: &str) {
    if send_synack {
        let _ = ctrl_tx
            .send(Frame::new(CMD_SYNACK, stream_id, Bytes::from(msg.to_owned())))
            .await;
    }
    let _ = ctrl_tx
        .send(Frame::new(CMD_FIN, stream_id, Bytes::new()))
        .await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_stream<D: Dialer>(
    stream_id: u32,
    mut stream_reader: StreamReader,
    stop: Arc<Notify>,
    dialer: Arc<D>,
    peer_addr: SocketAddr,
    user_name: Option<String>,
    dial_timeout: Option<Duration>,
    send_synack: bool,
    data_tx: mpsc::Sender<Frame>,
    ctrl_tx: mpsc::Sender<Frame>,
    closed_rx: &mut watch::Receiver<bool>,
) {
    let dest = tokio::select! {
        res = with_optional_timeout(dial_timeout, read_socks5_destination(&mut stream_reader)) => match res {
            Ok(dest) => dest,
            Err(err) => {
                reject_stream(&ctrl_tx, stream_id, send_synack, &err.to_string()).await;
                return;
            }
        },
        _ = closed_rx.changed() => return,
        () = stop.notified() => {
            reject_stream(&ctrl_tx, stream_id, send_synack, "stream aborted").await;
            return;
        }
    };

    let ctx = SessionContext {
        peer: Some(peer_addr),
        user: user_name,
    };
    // AnyTLS has no UDP of its own: sing-box, mihomo and anytls-go clients send UDP
    // as UDP-over-TCP streams to a magic host.
    if let Address::Domain(host) = &dest.address
        && let Some(version) = rose_core::uot::version_for(host)
    {
        if send_synack
            && ctrl_tx
                .send(Frame::new(CMD_SYNACK, stream_id, Bytes::new()))
                .await
                .is_err()
        {
            return;
        }
        let writer = FramePacketWriter {
            stream_id,
            data_tx: data_tx.clone(),
        };
        tokio::select! {
            _ = rose_core::uot::serve(version, stream_reader, writer, &ctx, &*dialer) => {}
            () = stop.notified() => {}
            _ = closed_rx.changed() => return,
        }
        let _ = data_tx
            .send(Frame::new(CMD_FIN, stream_id, Bytes::new()))
            .await;
        return;
    }
    let endpoint = Endpoint::new(dest.address.to_string(), dest.port);
    let remote = tokio::select! {
        res = with_optional_timeout(dial_timeout, dialer.connect_tcp_metered(&ctx, &endpoint)) => match res {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                stream
            }
            Err(err) => {
                reject_stream(&ctrl_tx, stream_id, send_synack, &err.to_string()).await;
                return;
            }
        },
        _ = closed_rx.changed() => return,
        () = stop.notified() => {
            reject_stream(&ctrl_tx, stream_id, send_synack, "stream aborted").await;
            return;
        }
    };

    if send_synack
        && ctrl_tx
            .send(Frame::new(CMD_SYNACK, stream_id, Bytes::new()))
            .await
            .is_err()
    {
        return;
    }

    let (mut remote_read, mut remote_write) = remote.into_split();

    let upload = async {
        let mut buf = [0u8; DOWNLOAD_CHUNK_SIZE];
        loop {
            let n = match stream_reader.read(&mut buf).await {
                Ok(0) => {
                    let _ = remote_write.shutdown().await;
                    return false;
                }
                Ok(n) => n,
                Err(_) => return true,
            };
            if remote_write.write_all(&buf[..n]).await.is_err() {
                return true;
            }
        }
    };

    let download = async {
        let mut buf = vec![0u8; DOWNLOAD_CHUNK_SIZE];
        loop {
            let n = match remote_read.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };
            let chunk = Bytes::copy_from_slice(&buf[..n]);
            if data_tx
                .send(Frame::new(CMD_PSH, stream_id, chunk))
                .await
                .is_err()
            {
                return;
            }
        }
        // AnyTLS CMD_FIN is unidirectional: once the server sends CMD_FIN for remote EOF,
        // the client will NOT reply with CMD_FIN; tear down the stream immediately.
        let _ = data_tx
            .send(Frame::new(CMD_FIN, stream_id, Bytes::new()))
            .await;
    };

    tokio::pin!(upload);
    tokio::pin!(download);

    tokio::select! {
        _ = &mut download => {
            // Remote closed and CMD_FIN has been sent; cancel upload so task & quota release immediately.
        }
        aborted = &mut upload => {
            if aborted {
                // Explicit upload abort (stalled backpressure or remote write error):
                // drop remote immediately without clean FIN and notify client with CMD_FIN.
                let _ = data_tx
                    .send(Frame::new(CMD_FIN, stream_id, Bytes::new()))
                    .await;
            }
            // Otherwise the client sent CMD_FIN (full close per sing-anytls): its queued
            // upload has been written; the client no longer reads, so stop here.
        }
        () = stop.notified() => {
            // Backpressure abort while the upload is stuck writing to the destination.
            let _ = data_tx
                .send(Frame::new(CMD_FIN, stream_id, Bytes::new()))
                .await;
        }
        _ = closed_rx.changed() => {}
    }
}

/// Sends framed UDP-over-TCP replies to the client as stream data.
struct FramePacketWriter {
    stream_id: u32,
    data_tx: mpsc::Sender<Frame>,
}

impl PacketWriter for FramePacketWriter {
    async fn write_packet(&mut self, packet: &[u8]) -> rose_core::Result<()> {
        for chunk in packet.chunks(DOWNLOAD_CHUNK_SIZE) {
            self.data_tx
                .send(Frame::new(CMD_PSH, self.stream_id, Bytes::copy_from_slice(chunk)))
                .await
                .map_err(|_| rose_core::Error::Io(io::Error::from(io::ErrorKind::BrokenPipe)))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod idle_tests {
    use super::*;
    use rose_core::DefaultDialer;
    use tokio::net::TcpListener;

    /// A download-only stream (client never sends another frame after SYN) must keep
    /// running past `idle_timeout` while the server keeps flushing data downstream.
    #[tokio::test]
    async fn download_only_stream_survives_idle_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            for _ in 0..12 {
                sock.write_all(b"x").await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });

        let (client, server) = tokio::io::duplex(64 * 1024);
        let (server_r, server_w) = tokio::io::split(server);
        let config = SessionConfig {
            dialer: Arc::new(DefaultDialer::new(Some(Duration::from_secs(2)))),
            peer_addr: "127.0.0.1:1".parse().unwrap(),
            user_name: None,
            padding_scheme: PaddingScheme::default(),
            dial_timeout: Some(Duration::from_secs(2)),
            idle_timeout: Some(Duration::from_millis(300)),
            stall_timeout: Duration::from_secs(1),
            max_streams: 8,
        };
        let session = tokio::spawn(run_session(server_r, server_w, config));

        let (mut client_r, mut client_w) = tokio::io::split(client);
        let std::net::IpAddr::V4(ip) = target.ip() else {
            unreachable!()
        };
        let mut addr = vec![0x01];
        addr.extend_from_slice(&ip.octets());
        addr.extend_from_slice(&target.port().to_be_bytes());
        let mut wire = BytesMut::new();
        encode_frame_into(&Frame::new(CMD_SYN, 1, Bytes::from(addr)), &mut wire).unwrap();
        client_w.write_all(&wire).await.unwrap();

        let mut received = 0usize;
        let mut got_fin = false;
        let started = Instant::now();
        while let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_secs(5), read_frame(&mut client_r))
                .await
                .expect("session stalled")
        {
            match frame.cmd {
                CMD_PSH => received += frame.data.len(),
                CMD_FIN => {
                    got_fin = true;
                    break;
                }
                _ => {}
            }
        }
        assert!(started.elapsed() > Duration::from_millis(900));
        assert_eq!(received, 12, "download was cut off by the idle timeout");
        assert!(got_fin);
        drop(client_w);
        let _ = session.await;
    }

    /// A fully idle session (no traffic either way) is still closed after `idle_timeout`.
    #[tokio::test]
    async fn fully_idle_session_is_closed() {
        let (client, server) = tokio::io::duplex(1024);
        let (server_r, server_w) = tokio::io::split(server);
        let config = SessionConfig {
            dialer: Arc::new(DefaultDialer::new(None)),
            peer_addr: "127.0.0.1:1".parse().unwrap(),
            user_name: None,
            padding_scheme: PaddingScheme::default(),
            dial_timeout: None,
            idle_timeout: Some(Duration::from_millis(200)),
            stall_timeout: Duration::from_secs(1),
            max_streams: 8,
        };
        let res = tokio::time::timeout(
            Duration::from_secs(3),
            run_session(server_r, server_w, config),
        )
        .await;
        assert!(res.is_ok(), "idle session was not closed");
        drop(client);
    }

    /// A stream aborted by upload backpressure while still dialing must tell the client
    /// (CMD_FIN) instead of vanishing silently.
    #[tokio::test]
    async fn backpressure_abort_while_dialing_sends_fin() {
        struct HangDialer;
        impl Dialer for HangDialer {
            fn connect_tcp<'a>(
                &'a self,
                _context: &'a SessionContext,
                _destination: &'a Endpoint,
            ) -> rose_core::BoxFuture<'a, rose_core::Result<tokio::net::TcpStream>> {
                Box::pin(std::future::pending())
            }
        }

        let (client, server) = tokio::io::duplex(1024 * 1024);
        let (server_r, server_w) = tokio::io::split(server);
        let config = SessionConfig {
            dialer: Arc::new(HangDialer),
            peer_addr: "127.0.0.1:1".parse().unwrap(),
            user_name: None,
            padding_scheme: PaddingScheme::default(),
            dial_timeout: Some(Duration::from_secs(30)),
            idle_timeout: None,
            stall_timeout: Duration::from_secs(1),
            max_streams: 8,
        };
        let _session = tokio::spawn(run_session(server_r, server_w, config));
        let (mut client_r, mut client_w) = tokio::io::split(client);

        let addr = vec![0x01, 127, 0, 0, 1, 0, 80];
        let mut wire = BytesMut::new();
        encode_frame_into(&Frame::new(CMD_SYN, 1, Bytes::from(addr)), &mut wire).unwrap();
        for _ in 0..(STREAM_CHANNEL_CAPACITY + 8) {
            encode_frame_into(&Frame::new(CMD_PSH, 1, Bytes::from_static(b"data")), &mut wire)
                .unwrap();
        }
        client_w.write_all(&wire).await.unwrap();

        let got_fin = tokio::time::timeout(Duration::from_secs(6), async {
            while let Some(frame) = read_frame(&mut client_r).await.unwrap() {
                if frame.cmd == CMD_FIN && frame.stream_id == 1 {
                    return true;
                }
            }
            false
        })
        .await;
        assert_eq!(got_fin, Ok(true), "client never learned the stream was aborted");
    }

    /// A destination that pauses for longer than the old two-second limit slows the upload
    /// down; it must not cost the client its stream.
    #[tokio::test]
    async fn paused_destination_keeps_its_stream() {
        const FRAMES: usize = 400;
        const CHUNK: usize = 60 * 1024;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let target = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(3500)).await;
            let mut buf = vec![0u8; 64 * 1024];
            let mut total = 0;
            while total < FRAMES * CHUNK {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => total += n,
                }
            }
            total
        });

        let (client, server) = tokio::io::duplex(64 * 1024);
        let (server_r, server_w) = tokio::io::split(server);
        let config = SessionConfig {
            dialer: Arc::new(DefaultDialer::new(None)),
            peer_addr: "127.0.0.1:1".parse().unwrap(),
            user_name: None,
            padding_scheme: PaddingScheme::default(),
            dial_timeout: Some(Duration::from_secs(5)),
            idle_timeout: None,
            stall_timeout: STREAM_STALL_TIMEOUT,
            max_streams: 8,
        };
        let _session = tokio::spawn(run_session(server_r, server_w, config));
        let (_client_r, mut client_w) = tokio::io::split(client);

        let mut addr = vec![0x01, 127, 0, 0, 1];
        addr.extend_from_slice(&port.to_be_bytes());
        let mut wire = BytesMut::new();
        encode_frame_into(&Frame::new(CMD_SYN, 1, Bytes::from(addr)), &mut wire).unwrap();
        let chunk = Bytes::from(vec![0u8; CHUNK]);
        for _ in 0..FRAMES {
            encode_frame_into(&Frame::new(CMD_PSH, 1, chunk.clone()), &mut wire).unwrap();
        }
        client_w.write_all(&wire).await.unwrap();

        let total = tokio::time::timeout(Duration::from_secs(30), target).await.unwrap();
        assert_eq!(total.unwrap(), FRAMES * CHUNK);
    }

    /// Client CMD_FIN is a full close (sing-anytls `closeLocally`): the server must stop
    /// relaying the destination's data for that stream.
    #[tokio::test]
    async fn client_fin_stops_download() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            while sock.write_all(b"x").await.is_ok() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });

        let (client, server) = tokio::io::duplex(64 * 1024);
        let (server_r, server_w) = tokio::io::split(server);
        let config = SessionConfig {
            dialer: Arc::new(DefaultDialer::new(Some(Duration::from_secs(2)))),
            peer_addr: "127.0.0.1:1".parse().unwrap(),
            user_name: None,
            padding_scheme: PaddingScheme::default(),
            dial_timeout: Some(Duration::from_secs(2)),
            idle_timeout: None,
            stall_timeout: Duration::from_secs(1),
            max_streams: 8,
        };
        let _session = tokio::spawn(run_session(server_r, server_w, config));

        let (mut client_r, mut client_w) = tokio::io::split(client);
        let std::net::IpAddr::V4(ip) = target.ip() else {
            unreachable!()
        };
        let mut addr = vec![0x01];
        addr.extend_from_slice(&ip.octets());
        addr.extend_from_slice(&target.port().to_be_bytes());
        let mut wire = BytesMut::new();
        encode_frame_into(&Frame::new(CMD_SYN, 1, Bytes::from(addr)), &mut wire).unwrap();
        client_w.write_all(&wire).await.unwrap();

        loop {
            let frame = read_frame(&mut client_r).await.unwrap().unwrap();
            if frame.cmd == CMD_PSH {
                break;
            }
        }
        let mut wire = BytesMut::new();
        encode_frame_into(&Frame::new(CMD_FIN, 1, Bytes::new()), &mut wire).unwrap();
        client_w.write_all(&wire).await.unwrap();

        // Allow in-flight frames to drain, then expect silence.
        let settle = Instant::now() + Duration::from_millis(200);
        while let Ok(Ok(Some(_))) =
            tokio::time::timeout_at(settle.into(), read_frame(&mut client_r)).await
        {}
        let late = tokio::time::timeout(Duration::from_millis(300), read_frame(&mut client_r)).await;
        assert!(late.is_err(), "download kept running after client CMD_FIN: {late:?}");
    }
}
