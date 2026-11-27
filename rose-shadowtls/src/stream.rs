use crate::crypto::{constant_time_eq, v2_record_tag, HmacSha1};
use crate::protocol::{
    CONTENT_TYPE_APPLICATION_DATA, MAX_TLS_RECORD_LEN, TLS_RECORD_HEADER_LEN,
};
use bytes::{Buf, Bytes, BytesMut};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

const MAX_V2_CHUNK: usize = 16384 - 8;
const MAX_V3_CHUNK: usize = 16384 - 4;
const STREAM_CHANNEL_CAPACITY: usize = 64;

pub(crate) enum FrameMode {
    V1Raw,
    V2 { password: Vec<u8> },
    V3 { hmac_c: HmacSha1, hmac_s: HmacSha1 },
}

/// Authenticated ShadowTLS bidirectional byte stream carrying the inner proxy protocol.
pub struct ShadowTlsStream {
    reader: ShadowTlsReader,
    writer: ShadowTlsWriter,
    peer: Option<SocketAddr>,
    user: Option<String>,
    server_name: Option<String>,
}

pub struct ShadowTlsReader {
    rx: mpsc::Receiver<io::Result<Bytes>>,
    buf: Bytes,
    eof: bool,
}

pub struct ShadowTlsWriter {
    tx: mpsc::Sender<Bytes>,
    reserve: Option<
        Pin<
            Box<
                dyn Future<Output = std::result::Result<mpsc::OwnedPermit<Bytes>, mpsc::error::SendError<()>>>
                    + Send,
            >,
        >,
    >,
    shutdown_sent: bool,
}

impl ShadowTlsStream {
    pub(crate) fn new<IO>(
        io: IO,
        mode: FrameMode,
        initial_plaintext: Vec<u8>,
        peer: Option<SocketAddr>,
        user: Option<String>,
        server_name: Option<String>,
    ) -> Self
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut io_r, mut io_w) = tokio::io::split(io);
        let (in_tx, in_rx) = mpsc::channel::<io::Result<Bytes>>(STREAM_CHANNEL_CAPACITY);
        let (out_tx, mut out_rx) = mpsc::channel::<Bytes>(STREAM_CHANNEL_CAPACITY);

        let (read_mode, write_mode) = match mode {
            FrameMode::V1Raw => (ReadFrameMode::V1Raw, WriteFrameMode::V1Raw),
            FrameMode::V2 { password } => (
                ReadFrameMode::V2 {
                    password: password.clone(),
                },
                WriteFrameMode::V2 { password },
            ),
            FrameMode::V3 { hmac_c, hmac_s } => (
                ReadFrameMode::V3 { hmac_c },
                WriteFrameMode::V3 { hmac_s },
            ),
        };

        // Inbound reader task
        tokio::spawn(async move {
            match read_mode {
                ReadFrameMode::V1Raw => {
                    let mut buf = vec![0u8; 16 * 1024];
                    loop {
                        match io_r.read(&mut buf).await {
                            Ok(0) => break,
                            Ok(n) => {
                                if in_tx
                                    .send(Ok(Bytes::copy_from_slice(&buf[..n])))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Err(err) => {
                                let _ = in_tx.send(Err(err)).await;
                                break;
                            }
                        }
                    }
                }
                ReadFrameMode::V2 { password } => {
                    loop {
                        match read_appdata_record(&mut io_r).await {
                            Ok(None) => break,
                            Ok(Some(payload)) => {
                                if payload.len() < 8 {
                                    let _ = in_tx
                                        .send(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "shadowtls v2 record shorter than 8-byte HMAC",
                                        )))
                                        .await;
                                    break;
                                }
                                let expected = v2_record_tag(&password, &payload[8..]);
                                if !constant_time_eq(&expected, &payload[..8]) {
                                    let _ = in_tx
                                        .send(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "shadowtls v2 HMAC verification failed",
                                        )))
                                        .await;
                                    break;
                                }
                                if payload.len() > 8
                                    && in_tx
                                        .send(Ok(Bytes::copy_from_slice(&payload[8..])))
                                        .await
                                        .is_err()
                                {
                                    break;
                                }
                            }
                            Err(err) => {
                                let _ = in_tx.send(Err(err)).await;
                                break;
                            }
                        }
                    }
                }
                ReadFrameMode::V3 { mut hmac_c } => {
                    loop {
                        match read_appdata_record(&mut io_r).await {
                            Ok(None) => break,
                            Ok(Some(payload)) => {
                                if payload.len() < 4 {
                                    let _ = in_tx
                                        .send(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "shadowtls v3 record shorter than 4-byte HMAC",
                                        )))
                                        .await;
                                    break;
                                }
                                let tag = [payload[0], payload[1], payload[2], payload[3]];
                                if !hmac_c.verify_v3_frame(&tag, &payload[4..]) {
                                    let _ = in_tx
                                        .send(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "shadowtls v3 HMAC verification failed",
                                        )))
                                        .await;
                                    break;
                                }
                                if payload.len() > 4
                                    && in_tx
                                        .send(Ok(Bytes::copy_from_slice(&payload[4..])))
                                        .await
                                        .is_err()
                                {
                                    break;
                                }
                            }
                            Err(err) => {
                                let _ = in_tx.send(Err(err)).await;
                                break;
                            }
                        }
                    }
                }
            }
        });

        // Outbound writer task
        tokio::spawn(async move {
            match write_mode {
                WriteFrameMode::V1Raw => {
                    while let Some(chunk) = out_rx.recv().await {
                        if chunk.is_empty() {
                            let _ = io_w.shutdown().await;
                            break;
                        }
                        if io_w.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                }
                WriteFrameMode::V2 { password } => {
                    let mut frame = BytesMut::with_capacity(TLS_RECORD_HEADER_LEN + 8 + MAX_V2_CHUNK);
                    while let Some(chunk) = out_rx.recv().await {
                        if chunk.is_empty() {
                            let _ = io_w.shutdown().await;
                            break;
                        }
                        for slice in chunk.chunks(MAX_V2_CHUNK) {
                            let tag = v2_record_tag(&password, slice);
                            let total = (8 + slice.len()) as u16;
                            frame.clear();
                            frame.extend_from_slice(&[
                                CONTENT_TYPE_APPLICATION_DATA,
                                0x03,
                                0x03,
                                (total >> 8) as u8,
                                total as u8,
                            ]);
                            frame.extend_from_slice(&tag);
                            frame.extend_from_slice(slice);
                            if io_w.write_all(&frame).await.is_err() {
                                return;
                            }
                        }
                        let _ = io_w.flush().await;
                    }
                }
                WriteFrameMode::V3 { mut hmac_s } => {
                    let mut frame = BytesMut::with_capacity(TLS_RECORD_HEADER_LEN + 4 + MAX_V3_CHUNK);
                    while let Some(chunk) = out_rx.recv().await {
                        if chunk.is_empty() {
                            let _ = io_w.shutdown().await;
                            break;
                        }
                        for slice in chunk.chunks(MAX_V3_CHUNK) {
                            let tag = hmac_s.sign_v3_frame(slice);
                            let total = (4 + slice.len()) as u16;
                            frame.clear();
                            frame.extend_from_slice(&[
                                CONTENT_TYPE_APPLICATION_DATA,
                                0x03,
                                0x03,
                                (total >> 8) as u8,
                                total as u8,
                            ]);
                            frame.extend_from_slice(&tag);
                            frame.extend_from_slice(slice);
                            if io_w.write_all(&frame).await.is_err() {
                                return;
                            }
                        }
                        let _ = io_w.flush().await;
                    }
                }
            }
        });

        Self {
            reader: ShadowTlsReader {
                rx: in_rx,
                buf: Bytes::from(initial_plaintext),
                eof: false,
            },
            writer: ShadowTlsWriter {
                tx: out_tx,
                reserve: None,
                shutdown_sent: false,
            },
            peer,
            user,
            server_name,
        }
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer
    }

    pub fn user(&self) -> Option<&str> {
        self.user.as_deref()
    }

    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    pub fn into_split(self) -> (ShadowTlsReader, ShadowTlsWriter) {
        (self.reader, self.writer)
    }
}

enum ReadFrameMode {
    V1Raw,
    V2 { password: Vec<u8> },
    V3 { hmac_c: HmacSha1 },
}

enum WriteFrameMode {
    V1Raw,
    V2 { password: Vec<u8> },
    V3 { hmac_s: HmacSha1 },
}

async fn read_appdata_record<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    loop {
        let mut header = [0u8; TLS_RECORD_HEADER_LEN];
        match reader.read_exact(&mut header).await {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(err) => return Err(err),
        }
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if len > MAX_TLS_RECORD_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shadowtls record exceeds maximum TLS record length",
            ));
        }
        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload).await?;
        match header[0] {
            CONTENT_TYPE_APPLICATION_DATA => return Ok(Some(payload)),
            0x14 => continue, // ignore ChangeCipherSpec compatibility records
            0x15 => return Ok(None), // TLS alert -> clean EOF
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected TLS record type 0x{other:02x} in ShadowTLS data mode"),
                ));
            }
        }
    }
}

impl AsyncRead for ShadowTlsReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.buf.is_empty() {
            let take = self.buf.len().min(buf.remaining());
            buf.put_slice(&self.buf[..take]);
            self.buf.advance(take);
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(Err(err))) => {
                self.eof = true;
                Poll::Ready(Err(err))
            }
            Poll::Ready(Some(Ok(bytes))) => {
                let take = bytes.len().min(buf.remaining());
                buf.put_slice(&bytes[..take]);
                if take < bytes.len() {
                    self.buf = bytes.slice(take..);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for ShadowTlsWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.shutdown_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "shadowtls writer shut down",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(fut) = self.reserve.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(permit)) => {
                    self.reserve = None;
                    permit.send(Bytes::copy_from_slice(buf));
                    return Poll::Ready(Ok(buf.len()));
                }
                Poll::Ready(Err(_)) => {
                    self.reserve = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "shadowtls connection closed",
                    )));
                }
            }
        }
        match self.tx.clone().try_reserve_owned() {
            Ok(permit) => {
                permit.send(Bytes::copy_from_slice(buf));
                Poll::Ready(Ok(buf.len()))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "shadowtls connection closed",
            ))),
            Err(mpsc::error::TrySendError::Full(_)) => {
                let mut fut = Box::pin(self.tx.clone().reserve_owned());
                match fut.as_mut().poll(cx) {
                    Poll::Pending => {
                        self.reserve = Some(fut);
                        Poll::Pending
                    }
                    Poll::Ready(Ok(permit)) => {
                        permit.send(Bytes::copy_from_slice(buf));
                        Poll::Ready(Ok(buf.len()))
                    }
                    Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "shadowtls connection closed",
                    ))),
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shutdown_sent {
            return Poll::Ready(Ok(()));
        }
        if let Some(fut) = self.reserve.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(permit)) => {
                    self.reserve = None;
                    self.shutdown_sent = true;
                    permit.send(Bytes::new());
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(_)) => {
                    self.reserve = None;
                    self.shutdown_sent = true;
                    return Poll::Ready(Ok(()));
                }
            }
        }
        match self.tx.clone().try_reserve_owned() {
            Ok(permit) => {
                self.shutdown_sent = true;
                permit.send(Bytes::new());
                Poll::Ready(Ok(()))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.shutdown_sent = true;
                Poll::Ready(Ok(()))
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                let mut fut = Box::pin(self.tx.clone().reserve_owned());
                match fut.as_mut().poll(cx) {
                    Poll::Pending => {
                        self.reserve = Some(fut);
                        Poll::Pending
                    }
                    Poll::Ready(Ok(permit)) => {
                        self.shutdown_sent = true;
                        permit.send(Bytes::new());
                        Poll::Ready(Ok(()))
                    }
                    Poll::Ready(Err(_)) => {
                        self.shutdown_sent = true;
                        Poll::Ready(Ok(()))
                    }
                }
            }
        }
    }
}

impl AsyncRead for ShadowTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for ShadowTlsStream {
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
