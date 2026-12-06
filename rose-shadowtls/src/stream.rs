use crate::crypto::HmacSha1;
use crate::protocol::{
    CONTENT_TYPE_APPLICATION_DATA, CONTENT_TYPE_CHANGE_CIPHER_SPEC, MAX_TLS_RECORD_LEN,
    TLS_RECORD_HEADER_LEN,
};
use bytes::{Buf, BytesMut};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::TcpStream;

const MAX_V2_DATA_CHUNK: usize = 16384;
const MAX_V3_DATA_CHUNK: usize = 16384 - 4;
const MAX_CONSECUTIVE_CCS: usize = 4;

#[allow(clippy::large_enum_variant)] // one per connection; boxing would add a pointer chase on every frame
pub(crate) enum FrameMode {
    /// ShadowTLS v1: raw plaintext TCP passthrough after TLS 1.2 handshake completes.
    V1Raw,
    /// ShadowTLS v2: pure TLS ApplicationData record framing after initial 8B HMAC auth frame.
    V2PlainAppData,
    /// ShadowTLS v3: per-frame 4-byte chained HMAC-SHA1 (`hmac_c` inbound, `hmac_s` outbound).
    V3 { hmac_c: HmacSha1, hmac_s: HmacSha1 },
}

/// Authenticated ShadowTLS bidirectional byte stream implemented directly as an
/// inline poll state machine with ZERO detached background tasks.
///
/// Dropping `ShadowTlsStream` immediately releases the underlying TCP FD, and
/// `poll_flush` / `poll_shutdown` faithfully flush frames and propagate I/O errors.
pub struct ShadowTlsStream<IO = TcpStream> {
    reader: ShadowTlsReader<ReadHalf<IO>>,
    writer: ShadowTlsWriter<WriteHalf<IO>>,
    peer: Option<SocketAddr>,
    user: Option<String>,
    server_name: Option<String>,
}

enum ReadMode {
    V1Raw,
    V2PlainAppData,
    V3 { hmac_c: HmacSha1 },
}

enum WriteMode {
    V1Raw,
    V2PlainAppData,
    V3 { hmac_s: HmacSha1 },
}

pub struct ShadowTlsReader<R = ReadHalf<TcpStream>> {
    inner: R,
    mode: ReadMode,
    /// Raw unread wire bytes carried over from the cancel-safe handshake RecordBuffer.
    wire_buf: BytesMut,
    /// Decoded plaintext ready to return to callers.
    plain_buf: BytesMut,
    ccs_streak: usize,
    eof: bool,
}

pub struct ShadowTlsWriter<W = WriteHalf<TcpStream>> {
    inner: W,
    mode: WriteMode,
    write_buf: BytesMut,
    write_pos: usize,
}

impl<IO> ShadowTlsStream<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    pub(crate) fn new(
        io: IO,
        mode: FrameMode,
        initial_plaintext: Vec<u8>,
        leftover_wire: Vec<u8>,
        peer: Option<SocketAddr>,
        user: Option<String>,
        server_name: Option<String>,
    ) -> Self {
        let (r, w) = tokio::io::split(io);
        let (read_mode, write_mode) = match mode {
            FrameMode::V1Raw => (ReadMode::V1Raw, WriteMode::V1Raw),
            FrameMode::V2PlainAppData => (ReadMode::V2PlainAppData, WriteMode::V2PlainAppData),
            FrameMode::V3 { hmac_c, hmac_s } => {
                (ReadMode::V3 { hmac_c }, WriteMode::V3 { hmac_s })
            }
        };
        let mut plain_buf = BytesMut::from(initial_plaintext.as_slice());
        let mut wire_buf = BytesMut::from(leftover_wire.as_slice());
        if matches!(read_mode, ReadMode::V1Raw) && !wire_buf.is_empty() {
            plain_buf.extend_from_slice(&wire_buf);
            wire_buf.clear();
        }
        Self {
            reader: ShadowTlsReader {
                inner: r,
                mode: read_mode,
                wire_buf,
                plain_buf,
                ccs_streak: 0,
                eof: false,
            },
            writer: ShadowTlsWriter {
                inner: w,
                mode: write_mode,
                write_buf: BytesMut::new(),
                write_pos: 0,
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

    pub fn into_split(self) -> (ShadowTlsReader<ReadHalf<IO>>, ShadowTlsWriter<WriteHalf<IO>>) {
        (self.reader, self.writer)
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for ShadowTlsReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        loop {
            if !this.plain_buf.is_empty() {
                let take = this.plain_buf.len().min(buf.remaining());
                buf.put_slice(&this.plain_buf[..take]);
                this.plain_buf.advance(take);
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if matches!(this.mode, ReadMode::V1Raw) {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }

            // Try decoding a complete TLS ApplicationData record from `wire_buf`
            if this.wire_buf.len() >= TLS_RECORD_HEADER_LEN {
                let ctype = this.wire_buf[0];
                let ver_maj = this.wire_buf[1];
                let len = u16::from_be_bytes([this.wire_buf[3], this.wire_buf[4]]) as usize;
                if ver_maj != 0x03 || len > MAX_TLS_RECORD_LEN {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid TLS record header in ShadowTLS data stream",
                    )));
                }
                if this.wire_buf.len() >= TLS_RECORD_HEADER_LEN + len {
                    this.wire_buf.advance(TLS_RECORD_HEADER_LEN);
                    let payload = this.wire_buf.split_to(len);
                    match ctype {
                        CONTENT_TYPE_CHANGE_CIPHER_SPEC => {
                            this.ccs_streak += 1;
                            if this.ccs_streak > MAX_CONSECUTIVE_CCS {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "excessive ChangeCipherSpec records",
                                )));
                            }
                            continue;
                        }
                        CONTENT_TYPE_APPLICATION_DATA => {
                            this.ccs_streak = 0;
                            match &mut this.mode {
                                ReadMode::V1Raw => unreachable!(),
                                ReadMode::V2PlainAppData => {
                                    if !payload.is_empty() {
                                        this.plain_buf.extend_from_slice(&payload);
                                    }
                                    continue;
                                }
                                ReadMode::V3 { hmac_c } => {
                                    if payload.len() < 4 {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "shadowtls v3 record shorter than 4-byte HMAC",
                                        )));
                                    }
                                    let tag = [payload[0], payload[1], payload[2], payload[3]];
                                    if !hmac_c.verify_v3_frame(&tag, &payload[4..]) {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "shadowtls v3 HMAC verification failed",
                                        )));
                                    }
                                    if payload.len() > 4 {
                                        this.plain_buf.extend_from_slice(&payload[4..]);
                                    }
                                    continue;
                                }
                            }
                        }
                        // Unauthenticated plaintext Alert (0x15) or unexpected type MUST fail loudly
                        // so a MITM cannot silently truncate a ShadowTLS stream!
                        other => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unexpected TLS record type 0x{other:02x} in ShadowTLS data mode"),
                            )));
                        }
                    }
                }
            }

            // Need more wire bytes from `inner`
            let mut tmp = [0u8; 4096];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        if this.wire_buf.is_empty() {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated TLS record at EOF",
                        )));
                    }
                    this.wire_buf.extend_from_slice(rb.filled());
                }
            }
        }
    }
}

impl<W: AsyncWrite + Unpin> ShadowTlsWriter<W> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on ShadowTLS stream",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_pos += n;
                }
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for ShadowTlsWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.poll_drain(cx)?.is_pending() {
            return Poll::Pending;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match &mut this.mode {
            WriteMode::V1Raw => Pin::new(&mut this.inner).poll_write(cx, buf),
            WriteMode::V2PlainAppData => {
                let chunk_len = buf.len().min(MAX_V2_DATA_CHUNK);
                this.write_buf.clear();
                this.write_pos = 0;
                this.write_buf
                    .extend_from_slice(&[CONTENT_TYPE_APPLICATION_DATA, 0x03, 0x03]);
                this.write_buf
                    .extend_from_slice(&(chunk_len as u16).to_be_bytes());
                this.write_buf.extend_from_slice(&buf[..chunk_len]);
                let _ = this.poll_drain(cx)?;
                Poll::Ready(Ok(chunk_len))
            }
            WriteMode::V3 { hmac_s } => {
                let chunk_len = buf.len().min(MAX_V3_DATA_CHUNK);
                let slice = &buf[..chunk_len];
                let tag = hmac_s.sign_v3_frame(slice);
                let total = (4 + chunk_len) as u16;
                this.write_buf.clear();
                this.write_pos = 0;
                this.write_buf
                    .extend_from_slice(&[CONTENT_TYPE_APPLICATION_DATA, 0x03, 0x03]);
                this.write_buf.extend_from_slice(&total.to_be_bytes());
                this.write_buf.extend_from_slice(&tag);
                this.write_buf.extend_from_slice(slice);
                let _ = this.poll_drain(cx)?;
                Poll::Ready(Ok(chunk_len))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.poll_drain(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.poll_drain(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for ShadowTlsStream<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for ShadowTlsStream<IO> {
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
