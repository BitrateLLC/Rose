use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};

const DATA_CHANNEL_CAPACITY: usize = 16;
/// Most payload queued as one frame, which bounds what a slow client can hold in the channel.
const MAX_DATA_FRAME: usize = 32 * 1024;
const CTRL_CHANNEL_CAPACITY: usize = 8;
const STREAM_CHUNK_SIZE: usize = 16 * 1024;

enum DataMsg {
    Data(Bytes),
    Flush(oneshot::Sender<io::Result<()>>),
}

enum CtrlMsg {
    Pong(Bytes),
    Close,
}

/// Read half of a [`WsStream`].
pub struct WsReader {
    rx: mpsc::Receiver<io::Result<Bytes>>,
    pending: Bytes,
}

impl AsyncRead for WsReader {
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
        dyn Future<
                Output = std::result::Result<mpsc::OwnedPermit<DataMsg>, mpsc::error::SendError<()>>,
            > + Send,
    >,
>;

type PendingFlush = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

type PendingCloseSend =
    Pin<Box<dyn Future<Output = std::result::Result<(), mpsc::error::SendError<CtrlMsg>>> + Send>>;

/// Write half of a [`WsStream`].
pub struct WsWriter {
    data_tx: Option<mpsc::Sender<DataMsg>>,
    ctrl_tx: Option<mpsc::Sender<CtrlMsg>>,
    pending_permit: Option<PendingPermit>,
    pending_flush: Option<PendingFlush>,
    pending_close: Option<PendingCloseSend>,
}

impl AsyncWrite for WsWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.pending_flush = None;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let buf = &buf[..buf.len().min(MAX_DATA_FRAME)];
        if let Some(fut) = self.pending_permit.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(permit)) => {
                    self.pending_permit = None;
                    let chunk = Bytes::copy_from_slice(buf);
                    let len = chunk.len();
                    permit.send(DataMsg::Data(chunk));
                    return Poll::Ready(Ok(len));
                }
                Poll::Ready(Err(_)) => {
                    self.pending_permit = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "websocket writer closed",
                    )));
                }
            }
        }
        let Some(tx) = self.data_tx.clone() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "websocket writer closed",
            )));
        };
        match tx.clone().try_reserve_owned() {
            Ok(permit) => {
                let chunk = Bytes::copy_from_slice(buf);
                let len = chunk.len();
                permit.send(DataMsg::Data(chunk));
                Poll::Ready(Ok(len))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "websocket writer closed",
            ))),
            Err(mpsc::error::TrySendError::Full(_)) => {
                let mut fut = Box::pin(tx.reserve_owned());
                match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok(permit)) => {
                        let chunk = Bytes::copy_from_slice(buf);
                        let len = chunk.len();
                        permit.send(DataMsg::Data(chunk));
                        Poll::Ready(Ok(len))
                    }
                    Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "websocket writer closed",
                    ))),
                    Poll::Pending => {
                        self.pending_permit = Some(fut);
                        Poll::Pending
                    }
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.pending_permit = None;
        if self.pending_flush.is_none() {
            let Some(tx) = self.data_tx.clone() else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "websocket writer closed",
                )));
            };
            let (ack_tx, ack_rx) = oneshot::channel();
            self.pending_flush = Some(Box::pin(async move {
                tx.send(DataMsg::Flush(ack_tx)).await.map_err(|_| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "websocket writer closed")
                })?;
                ack_rx.await.map_err(|_| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "websocket writer closed")
                })?
            }));
        }
        if let Some(fut) = self.pending_flush.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(res) => {
                    self.pending_flush = None;
                    return Poll::Ready(res);
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.pending_permit = None;
        self.pending_flush = None;
        // Drop data_tx so writer drains remaining data frames before processing Close.
        self.data_tx.take();
        if self.pending_close.is_none()
            && let Some(ctrl) = self.ctrl_tx.take()
        {
            self.pending_close = Some(Box::pin(async move { ctrl.send(CtrlMsg::Close).await }));
        }
        if let Some(fut) = self.pending_close.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(_) => self.pending_close = None,
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// Bidirectional RFC 6455 WebSocket byte stream implementing `AsyncRead + AsyncWrite`.
pub struct WsStream {
    reader: WsReader,
    writer: WsWriter,
}

impl WsStream {
    pub(crate) fn spawn<IO>(
        io: IO,
        leftover_wire: Vec<u8>,
        early_data: Bytes,
        max_frame_size: usize,
    ) -> Self
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (io_read, mut io_write) = tokio::io::split(io);
        let (in_tx, in_rx) = mpsc::channel::<io::Result<Bytes>>(DATA_CHANNEL_CAPACITY);
        let (data_tx, mut data_rx) = mpsc::channel::<DataMsg>(DATA_CHANNEL_CAPACITY);
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<CtrlMsg>(CTRL_CHANNEL_CAPACITY);

        let reader_ctrl_tx = ctrl_tx.clone();
        tokio::spawn(async move {
            let mut reader = PrefixedReader::new(io_read, leftover_wire);
            let mut in_fragmented = false;
            loop {
                let header_res = tokio::select! {
                    _ = in_tx.closed() => {
                        // Do NOT send CtrlMsg::Close here: after into_split(), dropping WsReader
                        // must not break an active WsWriter performing half-closed writes.
                        break;
                    }
                    res = read_client_frame_header(&mut reader, max_frame_size) => res,
                };

                let header = match header_res {
                    Ok(None) => break,
                    Ok(Some(h)) => h,
                    Err(err) => {
                        let _ = in_tx.send(Err(err)).await;
                        break;
                    }
                };

                match header.opcode {
                    0x0..=0x2 => {
                        if header.opcode == 0x0 {
                            if !in_fragmented {
                                let _ = in_tx
                                    .send(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "unexpected websocket continuation frame",
                                    )))
                                    .await;
                                break;
                            }
                        } else if in_fragmented {
                            let _ = in_tx
                                .send(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "expected websocket continuation frame",
                                )))
                                .await;
                            break;
                        }
                        in_fragmented = !header.fin;

                        // Stream payload in bounded 16 KiB chunks (prevents 4 MiB OOM pre-allocation).
                        let mut remaining = header.payload_len;
                        let mut offset = 0usize;
                        let mut failed = false;
                        while remaining > 0 {
                            let take = remaining.min(STREAM_CHUNK_SIZE);
                            let mut chunk = BytesMut::zeroed(take);
                            let read_res = tokio::select! {
                                _ = in_tx.closed() => {
                                    failed = true;
                                    break;
                                }
                                res = reader.read_exact(&mut chunk) => res,
                            };
                            match read_res {
                                Ok(_) => {
                                    unmask(&mut chunk, header.mask, offset);
                                    offset += take;
                                    remaining -= take;
                                    if in_tx.send(Ok(chunk.freeze())).await.is_err() {
                                        failed = true;
                                        break;
                                    }
                                }
                                Err(err) => {
                                    let _ = in_tx.send(Err(err)).await;
                                    failed = true;
                                    break;
                                }
                            }
                        }
                        if failed {
                            break;
                        }
                    }
                    0x8..=0xa => {
                        // Control frames are guaranteed <= 125 bytes and fin == true.
                        let mut payload = BytesMut::zeroed(header.payload_len);
                        if header.payload_len > 0 {
                            let read_res = tokio::select! {
                                _ = in_tx.closed() => break,
                                res = reader.read_exact(&mut payload) => res,
                            };
                            if let Err(err) = read_res {
                                let _ = in_tx.send(Err(err)).await;
                                break;
                            }
                            unmask(&mut payload, header.mask, 0);
                        }
                        match header.opcode {
                            0x8 => {
                                let _ = reader_ctrl_tx.send(CtrlMsg::Close).await;
                                break;
                            }
                            0x9
                                if reader_ctrl_tx
                                    .send(CtrlMsg::Pong(payload.freeze()))
                                    .await
                                    .is_err()
                                => {
                                    break;
                                }
                            _ => {}
                        }
                    }
                    _ => {
                        let _ = in_tx
                            .send(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unsupported websocket opcode",
                            )))
                            .await;
                        break;
                    }
                }
            }
        });

        tokio::spawn(async move {
            let mut wire_buf = BytesMut::with_capacity(STREAM_CHUNK_SIZE + 16);
            let mut data_open = true;
            let mut ctrl_open = true;

            while data_open || ctrl_open {
                wire_buf.clear();
                let mut should_close = false;
                let mut flush_acks: Vec<oneshot::Sender<io::Result<()>>> = Vec::new();

                enum NextOut {
                    Ctrl(CtrlMsg),
                    Data(DataMsg),
                }

                let next = tokio::select! {
                    biased;
                    res = ctrl_rx.recv(), if ctrl_open => match res {
                        Some(msg) => NextOut::Ctrl(msg),
                        None => {
                            ctrl_open = false;
                            continue;
                        }
                    },
                    res = data_rx.recv(), if data_open => match res {
                        Some(msg) => NextOut::Data(msg),
                        None => {
                            data_open = false;
                            if !ctrl_open {
                                break;
                            }
                            // WsWriter dropped/shutdown: send Close frame once data finishes
                            should_close = true;
                            NextOut::Ctrl(CtrlMsg::Close)
                        }
                    },
                };

                match next {
                    NextOut::Data(DataMsg::Data(data)) => {
                        encode_server_frame_into(0x82, &data, &mut wire_buf)
                    }
                    NextOut::Data(DataMsg::Flush(ack)) => {
                        flush_acks.push(ack);
                    }
                    NextOut::Ctrl(CtrlMsg::Pong(data)) => {
                        encode_server_frame_into(0x8a, &data, &mut wire_buf)
                    }
                    NextOut::Ctrl(CtrlMsg::Close) => {
                        // Drain any remaining queued data frames before emitting Close
                        while let Ok(msg) = data_rx.try_recv() {
                            match msg {
                                DataMsg::Data(data) => {
                                    encode_server_frame_into(0x82, &data, &mut wire_buf)
                                }
                                DataMsg::Flush(ack) => flush_acks.push(ack),
                            }
                        }
                        encode_server_frame_into(0x88, &[], &mut wire_buf);
                        should_close = true;
                    }
                }

                if !should_close {
                    while wire_buf.len() < 64 * 1024 {
                        if let Ok(msg) = ctrl_rx.try_recv() {
                            match msg {
                                CtrlMsg::Pong(d) => {
                                    encode_server_frame_into(0x8a, &d, &mut wire_buf)
                                }
                                CtrlMsg::Close => {
                                    while let Ok(dmsg) = data_rx.try_recv() {
                                        match dmsg {
                                            DataMsg::Data(data) => {
                                                encode_server_frame_into(0x82, &data, &mut wire_buf)
                                            }
                                            DataMsg::Flush(ack) => flush_acks.push(ack),
                                        }
                                    }
                                    encode_server_frame_into(0x88, &[], &mut wire_buf);
                                    should_close = true;
                                    break;
                                }
                            }
                        } else if let Ok(dmsg) = data_rx.try_recv() {
                            match dmsg {
                                DataMsg::Data(data) => {
                                    encode_server_frame_into(0x82, &data, &mut wire_buf)
                                }
                                DataMsg::Flush(ack) => flush_acks.push(ack),
                            }
                        } else {
                            break;
                        }
                    }
                }

                let io_res = if !wire_buf.is_empty() {
                    match io_write.write_all(&wire_buf).await {
                        Ok(()) => io_write.flush().await,
                        Err(err) => Err(err),
                    }
                } else {
                    io_write.flush().await
                };

                match io_res {
                    Ok(()) => {
                        for ack in flush_acks {
                            let _ = ack.send(Ok(()));
                        }
                    }
                    Err(err) => {
                        let kind = err.kind();
                        let msg = err.to_string();
                        for ack in flush_acks {
                            let _ = ack.send(Err(io::Error::new(kind, msg.clone())));
                        }
                        while let Ok(dmsg) = data_rx.try_recv() {
                            if let DataMsg::Flush(ack) = dmsg {
                                let _ = ack.send(Err(io::Error::new(kind, msg.clone())));
                            }
                        }
                        return;
                    }
                }
                if should_close {
                    let _ = io_write.shutdown().await;
                    return;
                }
            }

            let mut close_buf = BytesMut::with_capacity(2);
            encode_server_frame_into(0x88, &[], &mut close_buf);
            let _ = io_write.write_all(&close_buf).await;
            let _ = io_write.flush().await;
            let _ = io_write.shutdown().await;
        });

        Self {
            reader: WsReader {
                rx: in_rx,
                pending: early_data,
            },
            writer: WsWriter {
                data_tx: Some(data_tx),
                ctrl_tx: Some(ctrl_tx),
                pending_permit: None,
                pending_flush: None,
                pending_close: None,
            },
        }
    }

    /// Splits into independent lock-free `(WsReader, WsWriter)` halves compatible with `rose-vless`, `rose-vmess`, and `rose-trojan`.
    pub fn into_split(self) -> (WsReader, WsWriter) {
        (self.reader, self.writer)
    }
}

impl AsyncRead for WsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for WsStream {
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

fn encode_server_frame_into(first_byte: u8, payload: &[u8], out: &mut BytesMut) {
    out.reserve(10 + payload.len());
    out.put_u8(first_byte);
    if payload.len() < 126 {
        out.put_u8(payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        out.put_u8(126);
        out.put_u16(payload.len() as u16);
    } else {
        out.put_u8(127);
        out.put_u64(payload.len() as u64);
    }
    if !payload.is_empty() {
        out.extend_from_slice(payload);
    }
}

/// Removes the mask from `data`, which begins `offset` bytes into its frame's payload.
/// Works on whole words, which the compiler turns into vector instructions.
pub(crate) fn unmask(data: &mut [u8], mut mask: [u8; 4], offset: usize) {
    mask.rotate_left(offset & 3);
    let word = u32::from_ne_bytes(mask);
    let mut words = data.chunks_exact_mut(4);
    for bytes in &mut words {
        let plain = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) ^ word;
        bytes.copy_from_slice(&plain.to_ne_bytes());
    }
    for (byte, mask) in words.into_remainder().iter_mut().zip(mask) {
        *byte ^= mask;
    }
}

struct ClientFrameHeader {
    fin: bool,
    opcode: u8,
    payload_len: usize,
    mask: [u8; 4],
}

async fn read_client_frame_header<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_frame_size: usize,
) -> io::Result<Option<ClientFrameHeader>> {
    let mut head = [0u8; 2];
    let n = reader.read(&mut head[..1]).await?;
    if n == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut head[1..2]).await?;

    let fin = (head[0] & 0x80) != 0;
    let rsv = head[0] & 0x70;
    let opcode = head[0] & 0x0f;
    let masked = (head[1] & 0x80) != 0;
    let len7 = head[1] & 0x7f;

    if rsv != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "non-zero websocket RSV bits without negotiated extension",
        ));
    }
    if !masked {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "client websocket frame must be masked",
        ));
    }

    let payload_len: usize = match len7 {
        0..=125 => len7 as usize,
        126 => {
            let mut ext = [0u8; 2];
            reader.read_exact(&mut ext).await?;
            u16::from_be_bytes(ext) as usize
        }
        127 => {
            let mut ext = [0u8; 8];
            reader.read_exact(&mut ext).await?;
            let len64 = u64::from_be_bytes(ext);
            if (len64 & (1u64 << 63)) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid 64-bit websocket frame length",
                ));
            }
            usize::try_from(len64).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "websocket frame too large")
            })?
        }
        _ => unreachable!(),
    };

    if opcode >= 0x8 && (!fin || payload_len > 125) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid websocket control frame",
        ));
    }
    if payload_len > max_frame_size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "websocket frame exceeds maximum size",
        ));
    }

    let mut mask = [0u8; 4];
    reader.read_exact(&mut mask).await?;

    Ok(Some(ClientFrameHeader {
        fin,
        opcode,
        payload_len,
        mask,
    }))
}

struct PrefixedReader<R> {
    inner: R,
    prefix: Vec<u8>,
    pos: usize,
}

impl<R> PrefixedReader<R> {
    fn new(inner: R, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            pos: 0,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for PrefixedReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            self.pos += n;
            if self.pos == self.prefix.len() {
                self.prefix = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

/// Pure-Rust RFC 3174 SHA-1 for `Sec-WebSocket-Accept`.
pub(crate) fn compute_ws_accept(ws_key: &str) -> String {
    let mut input = Vec::with_capacity(ws_key.len() + 36);
    input.extend_from_slice(ws_key.trim().as_bytes());
    input.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64_encode(&sha1(&input))
}

fn sha1(input: &[u8]) -> [u8; 20] {
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xefcdab89;
    let mut h2: u32 = 0x98badcfe;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xc3d2e1f0;

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdcu32),
                _ => (b ^ c ^ d, 0xca62c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Decodes Xray-compatible `Sec-WebSocket-Protocol` early data (normalizing `+`/`/`/`=` to raw URL base64).
pub(crate) fn decode_early_data(input: &str) -> Option<Bytes> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut vals = Vec::with_capacity(trimmed.len());
    for b in trimmed.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => continue,
            _ => return None,
        };
        vals.push(v);
    }
    if vals.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    for chunk in vals.chunks(4) {
        let a = chunk[0] as u32;
        let b = chunk[1] as u32;
        out.push(((a << 2) | (b >> 4)) as u8);
        if chunk.len() > 2 {
            let c = chunk[2] as u32;
            out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
            if chunk.len() > 3 {
                let d = chunk[3] as u32;
                out.push((((c & 0x03) << 6) | d) as u8);
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(Bytes::from(out))
    }
}
