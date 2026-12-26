use crate::crypto::HmacSha1;
use crate::protocol::{
    CONTENT_TYPE_APPLICATION_DATA, CONTENT_TYPE_CHANGE_CIPHER_SPEC, MAX_TLS_RECORD_LEN,
    TLS_RECORD_HEADER_LEN,
};
use bytes::BytesMut;
use std::io;
use std::net::SocketAddr;
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::TcpStream;

const MAX_V2_DATA_CHUNK: usize = 16384;
const MAX_V3_DATA_CHUNK: usize = 16384 - 4;
const MAX_CONSECUTIVE_CCS: usize = 4;
/// Holds one full record with room for most of the next.
const READ_BUF_SIZE: usize = 32 * 1024;
const _: () = assert!(READ_BUF_SIZE >= TLS_RECORD_HEADER_LEN + MAX_TLS_RECORD_LEN);
/// Most plaintext framed by one `poll_write`.
const MAX_WRITE: usize = 64 * 1024;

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
    /// Bytes read from the wire (`buf[start..end]` is not parsed yet); records are checked
    /// and handed out in place. Empty while the connection is idle.
    buf: Vec<u8>,
    start: usize,
    end: usize,
    /// Verified plaintext inside `buf` that callers have not taken yet.
    plain: Range<usize>,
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
        // What the handshake already read: plaintext first, then unparsed wire bytes. v1 has no
        // framing, so there everything is plaintext.
        let mut buf = initial_plaintext;
        let mut plain_len = buf.len();
        buf.extend_from_slice(&leftover_wire);
        let end = buf.len();
        if matches!(read_mode, ReadMode::V1Raw) {
            plain_len = end;
        }
        Self {
            reader: ShadowTlsReader {
                inner: r,
                mode: read_mode,
                buf,
                start: plain_len,
                end,
                plain: 0..plain_len,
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
            if !this.plain.is_empty() {
                let take = this.plain.len().min(buf.remaining());
                buf.put_slice(&this.buf[this.plain.start..this.plain.start + take]);
                this.plain.start += take;
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if matches!(this.mode, ReadMode::V1Raw) {
                this.buf = Vec::new();
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            if this.parse_record()? {
                continue;
            }

            // Need more wire bytes from `inner`
            if this.start > 0 {
                this.buf.copy_within(this.start..this.end, 0);
                this.end -= this.start;
                this.start = 0;
            }
            if this.buf.len() < READ_BUF_SIZE {
                this.buf.resize(READ_BUF_SIZE, 0);
            }
            let mut rb = ReadBuf::new(&mut this.buf[this.end..]);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => {
                    if this.end == 0 {
                        this.buf = Vec::new();
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        if this.end == 0 {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated TLS record at EOF",
                        )));
                    }
                    this.end += n;
                }
            }
        }
    }
}

impl<R> ShadowTlsReader<R> {
    /// Parses the record at the front of `buf`, leaving its payload in `plain`. Returns `false`
    /// when it has not arrived completely.
    fn parse_record(&mut self) -> io::Result<bool> {
        let wire = &self.buf[self.start..self.end];
        if wire.len() < TLS_RECORD_HEADER_LEN {
            return Ok(false);
        }
        let ctype = wire[0];
        let len = u16::from_be_bytes([wire[3], wire[4]]) as usize;
        if wire[1] != 0x03 || len > MAX_TLS_RECORD_LEN {
            return Err(invalid_data("invalid TLS record header in ShadowTLS data stream"));
        }
        if wire.len() < TLS_RECORD_HEADER_LEN + len {
            return Ok(false);
        }
        let body = self.start + TLS_RECORD_HEADER_LEN;
        self.start = body + len;
        match ctype {
            CONTENT_TYPE_CHANGE_CIPHER_SPEC => {
                self.ccs_streak += 1;
                if self.ccs_streak > MAX_CONSECUTIVE_CCS {
                    return Err(invalid_data("excessive ChangeCipherSpec records"));
                }
            }
            CONTENT_TYPE_APPLICATION_DATA => {
                self.ccs_streak = 0;
                self.plain = match &mut self.mode {
                    ReadMode::V1Raw => unreachable!("v1 has no records"),
                    ReadMode::V2PlainAppData => body..body + len,
                    ReadMode::V3 { hmac_c } => {
                        let Some((tag, data)) = self.buf[body..body + len].split_first_chunk()
                        else {
                            return Err(invalid_data("shadowtls v3 record shorter than 4-byte HMAC"));
                        };
                        if !hmac_c.verify_v3_frame(tag, data) {
                            return Err(invalid_data("shadowtls v3 HMAC verification failed"));
                        }
                        body + tag.len()..body + len
                    }
                };
            }
            // Unauthenticated plaintext Alert (0x15) or unexpected type MUST fail loudly
            // so a MITM cannot silently truncate a ShadowTLS stream!
            other => {
                return Err(invalid_data(format!(
                    "unexpected TLS record type 0x{other:02x} in ShadowTLS data mode"
                )));
            }
        }
        Ok(true)
    }
}

fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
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
            mode => {
                // `write_buf` is empty here. Several records go out in one write.
                let accepted = buf.len().min(MAX_WRITE);
                let max_chunk = match mode {
                    WriteMode::V3 { .. } => MAX_V3_DATA_CHUNK,
                    _ => MAX_V2_DATA_CHUNK,
                };
                for chunk in buf[..accepted].chunks(max_chunk) {
                    let tag = match mode {
                        WriteMode::V3 { hmac_s } => Some(hmac_s.sign_v3_frame(chunk)),
                        _ => None,
                    };
                    let tag = tag.as_ref().map_or(&[][..], |tag| &tag[..]);
                    this.write_buf
                        .extend_from_slice(&[CONTENT_TYPE_APPLICATION_DATA, 0x03, 0x03]);
                    this.write_buf
                        .extend_from_slice(&((tag.len() + chunk.len()) as u16).to_be_bytes());
                    this.write_buf.extend_from_slice(tag);
                    this.write_buf.extend_from_slice(chunk);
                }
                let _ = this.poll_drain(cx)?;
                Poll::Ready(Ok(accepted))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.poll_drain(cx)?.is_pending() {
            return Poll::Pending;
        }
        // A flush means there is nothing more to send for now.
        this.write_buf = BytesMut::new();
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

#[cfg(test)]
#[path = "../tests/unit/stream.rs"]
mod tests;
