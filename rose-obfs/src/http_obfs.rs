use crate::{Error, Result};
use base64ct::{Base64, Encoding};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

const MAX_HEADER_LEN: usize = 16 * 1024;
const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Server-side `simple-obfs` HTTP transport handshake.
///
/// Validates `GET ... HTTP/1.x` + `Upgrade: websocket` + `Sec-WebSocket-Key`,
/// extracts trailing payload bytes after `\r\n\r\n`, and defers emitting the
/// `101 Switching Protocols` response header until the first write so it is
/// coalesced with the first inner payload chunk (matching `sing-box` HTTPObfs).
pub(crate) async fn accept_http_obfs<IO>(mut io: IO) -> Result<HttpObfsStream<IO>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let mut scan_from = 0usize;
    let header_end = loop {
        let n = io.read(&mut tmp).await?;
        if n == 0 {
            return Err(Error::InvalidHandshake(
                "unexpected EOF in HTTP obfs header".into(),
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
        let search_limit = buf.len().min(MAX_HEADER_LEN + 4);
        if scan_from < search_limit {
            if let Some(rel) = find_crlf_crlf(&buf[scan_from..search_limit]) {
                let pos = scan_from + rel;
                if pos > MAX_HEADER_LEN {
                    return Err(Error::InvalidHandshake(
                        "HTTP obfs header exceeds 16 KiB".into(),
                    ));
                }
                break pos;
            }
            scan_from = search_limit.saturating_sub(3);
        }
        if buf.len() > MAX_HEADER_LEN {
            return Err(Error::InvalidHandshake(
                "HTTP obfs header exceeds 16 KiB".into(),
            ));
        }
    };

    let header_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| Error::InvalidHandshake("non-UTF-8 HTTP obfs header".into()))?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| Error::InvalidHandshake("empty HTTP obfs request".into()))?;
    if !req_line.starts_with("GET ") || !req_line.contains(" HTTP/1.") {
        return Err(Error::InvalidHandshake(
            "invalid HTTP obfs request line".into(),
        ));
    }

    let mut has_upgrade_ws = false;
    let mut ws_key: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("upgrade") {
                if val
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"))
                {
                    has_upgrade_ws = true;
                }
            } else if key.eq_ignore_ascii_case("sec-websocket-key") && !val.is_empty() {
                ws_key = Some(val.to_string());
            }
        }
    }

    if !has_upgrade_ws {
        return Err(Error::InvalidHandshake(
            "missing Upgrade: websocket header".into(),
        ));
    }
    let ws_key = ws_key
        .ok_or_else(|| Error::InvalidHandshake("missing Sec-WebSocket-Key header".into()))?;

    let accept_val = compute_ws_accept(&ws_key);
    let response_header = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Server: nginx/1.24.0\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Accept: {accept_val}\r\n\r\n"
    )
    .into_bytes();

    let initial = buf[header_end + 4..].to_vec();
    Ok(HttpObfsStream {
        inner: io,
        initial,
        initial_pos: 0,
        pending_header: Some(response_header),
        write_buf: Vec::new(),
        write_pos: 0,
    })
}

pub(crate) struct HttpObfsStream<IO> {
    inner: IO,
    initial: Vec<u8>,
    initial_pos: usize,
    pending_header: Option<Vec<u8>>,
    write_buf: Vec<u8>,
    write_pos: usize,
}

impl<IO: AsyncWrite + Unpin> HttpObfsStream<IO> {
    fn poll_drain_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on HTTP obfs stream",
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

impl<IO: AsyncRead + Unpin> AsyncRead for HttpObfsStream<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.initial_pos < self.initial.len() {
            let rem = &self.initial[self.initial_pos..];
            let take = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..take]);
            self.initial_pos += take;
            if self.initial_pos == self.initial.len() {
                self.initial.clear();
                self.initial_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for HttpObfsStream<IO> {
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
        if let Some(hdr) = self.pending_header.take() {
            // Coalesce 101 Switching Protocols header with the first inner payload chunk.
            let mut combined = Vec::with_capacity(hdr.len() + buf.len());
            combined.extend_from_slice(&hdr);
            combined.extend_from_slice(buf);
            self.write_buf = combined;
            self.write_pos = 0;
            // Start draining immediately; even if inner returns Pending after partial write,
            // we have committed the first chunk into `write_buf` and return Ok(buf.len()).
            let _ = self.poll_drain_write_buf(cx)?;
            return Poll::Ready(Ok(buf.len()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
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

fn find_crlf_crlf(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|w| w == b"\r\n\r\n")
}

fn compute_ws_accept(key: &str) -> String {
    let mut input = Vec::with_capacity(key.len() + WS_GUID.len());
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(WS_GUID);
    let digest = sha1(&input);
    Base64::encode_string(&digest)
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut state: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = state;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}
