use crate::codec::{decode_hunk_coalesced, encode_hunk_frame, encode_multi_hunk_frame};
use bytes::{Buf, Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

const CHANNEL_CAPACITY: usize = 32;
const MAX_OUTBOUND_CHUNK: usize = 64 * 1024;
const MAX_OUTBOUND_MULTI_BYTES: usize = 256 * 1024;
const MAX_CONSECUTIVE_EMPTY_FRAMES: usize = 64;

/// Transport framing mode negotiated by the HTTP/2 request path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrpcMode {
    /// Single `Hunk` per gRPC frame (`/{service}/Tun`).
    Gun,
    /// Repeated `MultiHunk` batching (`/{service}/TunMulti`).
    Multi,
}

/// Read half of a [`GrpcStream`].
pub struct GrpcReader {
    rx: mpsc::Receiver<io::Result<Bytes>>,
    pending: Bytes,
}

impl AsyncRead for GrpcReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.pending.is_empty() {
                let n = self.pending.len().min(buf.remaining());
                buf.put_slice(&self.pending[..n]);
                self.pending.advance(n);
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    if !chunk.is_empty() {
                        self.pending = chunk;
                    }
                }
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(err)),
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

type PendingPermit = Pin<
    Box<
        dyn Future<Output = std::result::Result<mpsc::OwnedPermit<Bytes>, mpsc::error::SendError<()>>>
            + Send,
    >,
>;

/// Write half of a [`GrpcStream`].
pub struct GrpcWriter {
    tx: Option<mpsc::Sender<Bytes>>,
    pending_permit: Option<PendingPermit>,
    max_chunk_size: usize,
}

impl AsyncWrite for GrpcWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(self.max_chunk_size);
        if let Some(fut) = self.pending_permit.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(permit)) => {
                    self.pending_permit = None;
                    permit.send(Bytes::copy_from_slice(&buf[..take]));
                    return Poll::Ready(Ok(take));
                }
                Poll::Ready(Err(_)) => {
                    self.pending_permit = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "grpc response stream closed",
                    )));
                }
            }
        }
        let Some(tx) = self.tx.clone() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "grpc response stream closed",
            )));
        };
        match tx.clone().try_reserve_owned() {
            Ok(permit) => {
                permit.send(Bytes::copy_from_slice(&buf[..take]));
                Poll::Ready(Ok(take))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "grpc response stream closed",
            ))),
            Err(mpsc::error::TrySendError::Full(_)) => {
                let mut fut = Box::pin(tx.reserve_owned());
                match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok(permit)) => {
                        permit.send(Bytes::copy_from_slice(&buf[..take]));
                        Poll::Ready(Ok(take))
                    }
                    Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "grpc response stream closed",
                    ))),
                    Poll::Pending => {
                        self.pending_permit = Some(fut);
                        Poll::Pending
                    }
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.pending_permit = None;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.pending_permit = None;
        self.tx.take();
        Poll::Ready(Ok(()))
    }
}

/// Bidirectional gRPC byte stream implementing `AsyncRead + AsyncWrite`.
pub struct GrpcStream {
    reader: GrpcReader,
    writer: GrpcWriter,
    mode: GrpcMode,
}

impl GrpcStream {
    pub fn mode(&self) -> GrpcMode {
        self.mode
    }

    /// Splits into lock-free `(GrpcReader, GrpcWriter)` halves compatible with `rose-vless`, `rose-vmess`, and `rose-trojan`.
    pub fn into_split(self) -> (GrpcReader, GrpcWriter) {
        (self.reader, self.writer)
    }
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

fn varint_encoded_len(mut value: usize) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

fn proto_field_wire_len(payload_len: usize) -> usize {
    if payload_len == 0 {
        0
    } else {
        1 + varint_encoded_len(payload_len) + payload_len
    }
}

/// HTTP/2 response body that emits gRPC frames and terminates with a `grpc-status` trailer.
pub enum GrpcResponseBody {
    Empty,
    Stream {
        rx: mpsc::Receiver<Bytes>,
        stashed: Option<Bytes>,
        mode: GrpcMode,
        max_batch_bytes: usize,
        grpc_status: Arc<AtomicU8>,
        trailers_sent: bool,
    },
}

impl Body for GrpcResponseBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        match &mut *self {
            GrpcResponseBody::Empty => Poll::Ready(None),
            GrpcResponseBody::Stream {
                rx,
                stashed,
                mode,
                max_batch_bytes,
                grpc_status,
                trailers_sent,
            } => {
                if *trailers_sent {
                    return Poll::Ready(None);
                }
                let first_opt = if let Some(chunk) = stashed.take() {
                    Some(chunk)
                } else {
                    match rx.poll_recv(cx) {
                        Poll::Ready(opt) => opt,
                        Poll::Pending => return Poll::Pending,
                    }
                };
                match first_opt {
                    Some(first) => {
                        let encoded = match mode {
                            GrpcMode::Gun => encode_hunk_frame(&first),
                            GrpcMode::Multi => {
                                let mut total = proto_field_wire_len(first.len());
                                let mut batch = vec![first];
                                while batch.len() < 16 && total < *max_batch_bytes {
                                    match rx.try_recv() {
                                        Ok(next) => {
                                            let next_wire = proto_field_wire_len(next.len());
                                            if total.saturating_add(next_wire) > *max_batch_bytes {
                                                *stashed = Some(next);
                                                break;
                                            }
                                            total += next_wire;
                                            batch.push(next);
                                        }
                                        Err(_) => break,
                                    }
                                }
                                encode_multi_hunk_frame(&batch)
                            }
                        };
                        Poll::Ready(Some(Ok(Frame::data(encoded))))
                    }
                    None => {
                        *trailers_sent = true;
                        let code = grpc_status.load(Ordering::Relaxed);
                        let code_val = HeaderValue::from_str(&code.to_string())
                            .unwrap_or_else(|_| HeaderValue::from_static("0"));
                        let mut trailers = HeaderMap::new();
                        trailers.insert(HeaderName::from_static("grpc-status"), code_val);
                        Poll::Ready(Some(Ok(Frame::trailers(trailers))))
                    }
                }
            }
        }
    }
}

pub(crate) fn spawn_grpc_stream(
    mut incoming: Incoming,
    mode: GrpcMode,
    max_message_size: usize,
) -> (GrpcStream, GrpcResponseBody) {
    let (in_tx, in_rx) = mpsc::channel::<io::Result<Bytes>>(CHANNEL_CAPACITY);
    let (out_tx, out_rx) = mpsc::channel::<Bytes>(CHANNEL_CAPACITY);
    let grpc_status = Arc::new(AtomicU8::new(0));
    let reader_status = Arc::clone(&grpc_status);

    tokio::spawn(async move {
        let mut buf = BytesMut::new();
        let mut empty_frames = 0usize;
        loop {
            let frame_res = tokio::select! {
                _ = in_tx.closed() => return,
                res = incoming.frame() => match res {
                    Some(r) => r,
                    None => {
                        // Trailing partial gRPC frame at stream EOF is a framing error, not clean EOF.
                        if !buf.is_empty() {
                            reader_status.store(13, Ordering::Relaxed);
                            let _ = in_tx
                                .send(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated gRPC frame at EOF",
                                )))
                                .await;
                        }
                        break;
                    }
                }
            };
            match frame_res {
                Ok(frame) => {
                    let Ok(data) = frame.into_data() else {
                        continue;
                    };
                    if data.is_empty() {
                        continue;
                    }
                    buf.extend_from_slice(&data);

                    while buf.len() >= 5 {
                        let compressed = buf[0];
                        if compressed != 0 {
                            reader_status.store(12, Ordering::Relaxed); // UNIMPLEMENTED
                            let _ = in_tx
                                .send(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "compressed gRPC frames are not supported",
                                )))
                                .await;
                            return;
                        }
                        let msg_len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
                        if msg_len > max_message_size {
                            reader_status.store(8, Ordering::Relaxed); // RESOURCE_EXHAUSTED
                            let _ = in_tx
                                .send(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "gRPC message exceeds max_message_size",
                                )))
                                .await;
                            return;
                        }
                        if buf.len() < 5 + msg_len {
                            break;
                        }
                        buf.advance(5);
                        let msg = buf.split_to(msg_len);
                        match decode_hunk_coalesced(&msg) {
                            Ok(chunk) => {
                                if chunk.is_empty() {
                                    empty_frames += 1;
                                    if empty_frames > MAX_CONSECUTIVE_EMPTY_FRAMES {
                                        reader_status.store(3, Ordering::Relaxed); // INVALID_ARGUMENT
                                        let _ = in_tx
                                            .send(Err(io::Error::new(
                                                io::ErrorKind::InvalidData,
                                                "too many consecutive empty gRPC frames",
                                            )))
                                            .await;
                                        return;
                                    }
                                    continue;
                                }
                                empty_frames = 0;
                                if in_tx.send(Ok(chunk)).await.is_err() {
                                    return;
                                }
                            }
                            Err(reason) => {
                                reader_status.store(3, Ordering::Relaxed); // INVALID_ARGUMENT
                                let _ = in_tx
                                    .send(Err(io::Error::new(io::ErrorKind::InvalidData, reason)))
                                    .await;
                                return;
                            }
                        }
                    }
                }
                Err(err) => {
                    reader_status.store(13, Ordering::Relaxed); // INTERNAL
                    let _ = in_tx
                        .send(Err(io::Error::new(io::ErrorKind::Other, err.to_string())))
                        .await;
                    return;
                }
            }
        }
    });

    // Reserve protobuf tag + varint headroom so outbound frames never exceed max_message_size.
    let max_chunk_size = max_message_size
        .saturating_sub(16)
        .min(MAX_OUTBOUND_CHUNK)
        .max(1);
    let max_batch_bytes = max_message_size.min(MAX_OUTBOUND_MULTI_BYTES).max(1);

    let stream = GrpcStream {
        reader: GrpcReader {
            rx: in_rx,
            pending: Bytes::new(),
        },
        writer: GrpcWriter {
            tx: Some(out_tx),
            pending_permit: None,
            max_chunk_size,
        },
        mode,
    };

    let body = GrpcResponseBody::Stream {
        rx: out_rx,
        stashed: None,
        mode,
        max_batch_bytes,
        grpc_status,
        trailers_sent: false,
    };

    (stream, body)
}
