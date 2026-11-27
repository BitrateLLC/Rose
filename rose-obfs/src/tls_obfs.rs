use crate::{Error, Result};
use bytes::BytesMut;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

const MAX_TLS_OBFS_RECORD: usize = 16384;
const MAX_CLIENT_HELLO_LEN: usize = MAX_TLS_OBFS_RECORD + 1024;

/// Server-side `simple-obfs` TLS transport handshake compatible with
/// `sing-box/transport/simple-obfs/tls.go`.
///
/// Implemented as an inline poll state machine directly over `IO` with zero
/// detached background tasks (so Drop immediately releases the TCP FD, and
/// `poll_flush` / `poll_shutdown` accurately propagate underlying I/O state).
pub(crate) async fn accept_tls_obfs<IO>(mut io: IO) -> Result<TlsObfsStream<IO>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let mut header = [0u8; 5];
    io.read_exact(&mut header).await?;
    if header[0] != 0x16 || header[1] != 0x03 {
        return Err(Error::InvalidHandshake(
            "expected TLS handshake record (0x16 0x03)".into(),
        ));
    }
    let rec_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if rec_len > MAX_CLIENT_HELLO_LEN {
        return Err(Error::InvalidHandshake("ClientHello record too large".into()));
    }
    let mut body = vec![0u8; rec_len];
    io.read_exact(&mut body).await?;

    let initial_payload = extract_session_ticket_payload(&body)
        .ok_or_else(|| Error::InvalidHandshake("missing TLS obfs session ticket extension".into()))?;

    Ok(TlsObfsStream {
        inner: io,
        read_state: ReadState::Initial {
            data: initial_payload,
            pos: 0,
        },
        first_response: true,
        write_buf: BytesMut::new(),
        write_pos: 0,
    })
}

enum ReadState {
    Initial { data: Vec<u8>, pos: usize },
    Header { buf: [u8; 5], filled: usize },
    Payload { remaining: usize },
    Eof,
}

pub(crate) struct TlsObfsStream<IO> {
    inner: IO,
    read_state: ReadState,
    first_response: bool,
    write_buf: BytesMut,
    write_pos: usize,
}

impl<IO: AsyncWrite + Unpin> TlsObfsStream<IO> {
    fn poll_drain_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on TLS obfs stream",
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

impl<IO: AsyncRead + Unpin> AsyncRead for TlsObfsStream<IO> {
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
            match &mut this.read_state {
                ReadState::Initial { data, pos } => {
                    if *pos < data.len() {
                        let take = (data.len() - *pos).min(buf.remaining());
                        buf.put_slice(&data[*pos..*pos + take]);
                        *pos += take;
                        if *pos == data.len() {
                            this.read_state = ReadState::Header {
                                buf: [0u8; 5],
                                filled: 0,
                            };
                        }
                        return Poll::Ready(Ok(()));
                    }
                    this.read_state = ReadState::Header {
                        buf: [0u8; 5],
                        filled: 0,
                    };
                }
                ReadState::Header {
                    buf: hdr_buf,
                    filled,
                } => {
                    while *filled < 5 {
                        let mut rb = ReadBuf::new(&mut hdr_buf[*filled..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    if *filled == 0 {
                                        this.read_state = ReadState::Eof;
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated TLS obfs record header",
                                    )));
                                }
                                *filled += n;
                            }
                        }
                    }
                    if hdr_buf[0] != 0x17 || hdr_buf[1] != 0x03 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected record type in TLS obfs stream",
                        )));
                    }
                    let rec_len = u16::from_be_bytes([hdr_buf[3], hdr_buf[4]]) as usize;
                    if rec_len > MAX_TLS_OBFS_RECORD {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "TLS obfs record exceeds 16 KiB limit",
                        )));
                    }
                    if rec_len == 0 {
                        *filled = 0;
                        continue;
                    }
                    this.read_state = ReadState::Payload { remaining: rec_len };
                }
                ReadState::Payload { remaining } => {
                    let want = (*remaining).min(buf.remaining());
                    let mut limited = buf.take(want);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut limited) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = limited.filled().len();
                            let init = limited.initialized().len();
                            drop(limited);
                            // SAFETY: `limited` initialized `init` additional bytes inside `buf`'s
                            // unfilled region, and filled the first `n` (`n <= init`) of them.
                            unsafe { buf.assume_init(init) };
                            buf.advance(n);
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated TLS obfs record payload",
                                )));
                            }
                            *remaining -= n;
                            if *remaining == 0 {
                                this.read_state = ReadState::Header {
                                    buf: [0u8; 5],
                                    filled: 0,
                                };
                            }
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
                ReadState::Eof => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for TlsObfsStream<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Poll::Pending = self.poll_drain_write_buf(cx)? {
            return Poll::Pending;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk_len = buf.len().min(MAX_TLS_OBFS_RECORD);
        self.write_buf.clear();
        self.write_pos = 0;
        if self.first_response {
            append_fake_server_hello_and_ccs(&mut self.write_buf)?;
            self.first_response = false;
        }
        self.write_buf.extend_from_slice(&[0x17, 0x03, 0x03]);
        self.write_buf
            .extend_from_slice(&(chunk_len as u16).to_be_bytes());
        self.write_buf.extend_from_slice(&buf[..chunk_len]);

        // Try draining immediately; any remainder is flushed on subsequent writes/poll_flush.
        let _ = self.poll_drain_write_buf(cx)?;
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Poll::Pending = self.poll_drain_write_buf(cx)? {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Poll::Pending = self.poll_drain_write_buf(cx)? {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn extract_session_ticket_payload(body: &[u8]) -> Option<Vec<u8>> {
    if body.len() < 4 + 2 + 32 + 1 || body[0] != 0x01 {
        return None;
    }
    let msg_len = ((body[1] as usize) << 16)
        | ((body[2] as usize) << 8)
        | (body[3] as usize);
    if 4 + msg_len > body.len() {
        return None;
    }
    let body = &body[..4 + msg_len];
    let mut pos = 4 + 2 + 32;
    if pos >= body.len() {
        return None;
    }
    let sid_len = body[pos] as usize;
    pos += 1;
    if pos + sid_len > body.len() {
        return None;
    }
    pos += sid_len;
    if pos + 2 > body.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + cs_len > body.len() {
        return None;
    }
    pos += cs_len;
    if pos + 1 > body.len() {
        return None;
    }
    let comp_len = body[pos] as usize;
    pos += 1;
    if pos + comp_len > body.len() {
        return None;
    }
    pos += comp_len;
    if pos + 2 > body.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + ext_total > body.len() {
        return None;
    }
    let end = pos + ext_total;
    while pos + 4 <= end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > end {
            return None;
        }
        if ext_type == 0x0023 {
            return Some(body[pos..pos + ext_len].to_vec());
        }
        pos += ext_len;
    }
    None
}

/// Appends exact 96-byte ServerHello record (5B header + 91B payload) +
/// 6-byte ChangeCipherSpec record (5B header + 1B payload) = 102 bytes.
fn append_fake_server_hello_and_ccs(out: &mut BytesMut) -> io::Result<()> {
    let mut rnd = [0u8; 32];
    let mut sid = [0u8; 32];
    getrandom::getrandom(&mut rnd)
        .map_err(|e| io::Error::other(format!("OS RNG failed for ServerHello random: {e}")))?;
    getrandom::getrandom(&mut sid)
        .map_err(|e| io::Error::other(format!("OS RNG failed for ServerHello session_id: {e}")))?;

    out.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x5b]);
    out.extend_from_slice(&[0x02, 0x00, 0x00, 0x57, 0x03, 0x03]);
    out.extend_from_slice(&rnd);
    out.extend_from_slice(&[32]);
    out.extend_from_slice(&sid);
    out.extend_from_slice(&[0xc0, 0x2f, 0x00]);
    out.extend_from_slice(&[
        0x00, 0x0f, // ext total len = 15
        0xff, 0x01, 0x00, 0x01, 0x00, // renegotiation_info (5)
        0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, // ec_point_formats (6)
        0x00, 0x23, 0x00, 0x00, // session_ticket (4)
    ]);
    out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    Ok(())
}
