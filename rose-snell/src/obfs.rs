// SPDX-License-Identifier: GPL-3.0-or-later
//
// Adapted from SagerNet/sing-snell, pinned at
// https://raw.githubusercontent.com/SagerNet/sing-snell/6dfe590430a8606dd314df961af87e715695eb91/obfs.go
// Copyright 2022 nekohasekai <contact-sagernet@sekai.icu>.
// The upstream implementation is GPL-3.0-or-later; this adaptation is
// distributed under the same license.

use std::io;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
#[cfg(test)]
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
#[cfg(test)]
use tokio::net::TcpStream;

const HTTP_HEADER_TERMINATOR: &[u8] = b"\r\n\r\n";
const MAX_HTTP_HEADER: usize = 64 * 1024;
const TLS_CLIENT_HELLO_PAYLOAD_OFFSET: usize = 0x8e;
const TLS_CLIENT_HELLO_NAME_HEADER_LEN: usize = 9;
const TLS_CLIENT_HELLO_TRAILER_LEN: usize = 0x42;
const TLS_SERVER_HELLO_PAYLOAD_OFFSET: usize = 0x6b;
const TLS_RECORD_PAYLOAD_LEN: usize = 0x4000;

static HTTP_SERVER_RESPONSE: OnceLock<Vec<u8>> = OnceLock::new();

pub(crate) fn http_server_response() -> &'static [u8] {
    HTTP_SERVER_RESPONSE.get_or_init(build_http_server_response)
}

fn build_http_server_response() -> Vec<u8> {
    let mut rand_bytes = [0u8; 18];
    let _ = getrandom::getrandom(&mut rand_bytes);
    let minor = rand_bytes[0] % 14;
    let patch = rand_bytes[1] % 12;
    let date = format_http_gmt_date(SystemTime::now());
    let accept = encode_base64(&rand_bytes[2..18]);
    format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Server: nginx/1.{minor}.{patch}\r\n\
         Date: {date}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\
         \r\n"
    )
    .into_bytes()
}

fn format_http_gmt_date(now: SystemTime) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = now
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;
    let wday = DAYS[(days.rem_euclid(7)) as usize];
    let (year, month, day) = civil_from_days(days);
    let month_name = MONTHS[(month - 1) as usize];
    format!("{wday}, {day:02} {month_name} {year:04} {hour:02}:{minute:02}:{second:02} GMT")
}

// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        output.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        output.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            output.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            output.push('=');
        }
    }
    output
}

/// The server-side transport obfuscation mode.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ObfsMode {
    /// Do not add or remove an obfuscation envelope.
    #[default]
    None,
    /// HTTP/WebSocket-shaped request and response headers.
    Http,
    /// TLS-shaped ClientHello/ServerHello and application-data records.
    Tls,
}

#[cfg(test)]
pub(crate) fn wrap(
    stream: TcpStream,
    mode: ObfsMode,
) -> (ObfsReader<OwnedReadHalf>, ObfsWriter<OwnedWriteHalf>) {
    let (reader, writer) = stream.into_split();
    wrap_halves(reader, writer, mode)
}

/// Wrap split async stream halves with server-side obfuscation.
///
/// Protocol parsing and output headers are deferred until the corresponding
/// half is first used.
pub(crate) fn wrap_halves<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: R,
    writer: W,
    mode: ObfsMode,
) -> (ObfsReader<R>, ObfsWriter<W>) {
    let reader = match mode {
        ObfsMode::None => ObfsReader::Plain(reader),
        ObfsMode::Http => ObfsReader::Http(HttpReader::new(reader)),
        ObfsMode::Tls => ObfsReader::Tls(TlsReader::new(reader)),
    };
    let writer = match mode {
        ObfsMode::None => ObfsWriter::Plain(writer),
        ObfsMode::Http => ObfsWriter::Http(HttpWriter::new(writer)),
        ObfsMode::Tls => ObfsWriter::Tls(TlsWriter::new(writer)),
    };
    (reader, writer)
}

pub(crate) enum ObfsReader<R> {
    Plain(R),
    Http(HttpReader<R>),
    Tls(TlsReader<R>),
}

impl<R: AsyncRead + Unpin> AsyncRead for ObfsReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Http(reader) => Pin::new(reader).poll_read(cx, buf),
            Self::Tls(reader) => Pin::new(reader).poll_read(cx, buf),
        }
    }
}

pub(crate) enum ObfsWriter<W> {
    Plain(W),
    Http(HttpWriter<W>),
    Tls(TlsWriter<W>),
}

impl<W: AsyncWrite + Unpin> AsyncWrite for ObfsWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Http(writer) => Pin::new(writer).poll_write(cx, buf),
            Self::Tls(writer) => Pin::new(writer).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Http(writer) => Pin::new(writer).poll_flush(cx),
            Self::Tls(writer) => Pin::new(writer).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Http(writer) => Pin::new(writer).poll_shutdown(cx),
            Self::Tls(writer) => Pin::new(writer).poll_shutdown(cx),
        }
    }
}

pub(crate) struct HttpReader<R> {
    inner: R,
    state: HttpReadState,
}

enum HttpReadState {
    Header { buf: Vec<u8> },
    Body { pending: Vec<u8>, offset: usize },
}

impl<R> HttpReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            state: HttpReadState::Header {
                buf: Vec::with_capacity(1024),
            },
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for HttpReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        loop {
            match &mut this.state {
                HttpReadState::Header { buf } => {
                    let mut chunk = [0u8; 4096];
                    let mut read_buf = ReadBuf::new(&mut chunk);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => {
                            return Poll::Ready(Err(contextual(error, "read HTTP obfs header")));
                        }
                        Poll::Ready(Ok(())) => {
                            let filled = read_buf.filled();
                            if filled.is_empty() {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "HTTP obfs header ended before CRLF-CRLF",
                                )));
                            }
                            buf.extend_from_slice(filled);
                            if let Some(end) = find_subslice(buf, HTTP_HEADER_TERMINATOR) {
                                let body_start = end + HTTP_HEADER_TERMINATOR.len();
                                if body_start > MAX_HTTP_HEADER {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "HTTP obfs header exceeds 64 KiB",
                                    )));
                                }
                                let pending = buf.split_off(body_start);
                                this.state = HttpReadState::Body { pending, offset: 0 };
                                continue;
                            }
                            if buf.len() >= MAX_HTTP_HEADER {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "HTTP obfs header exceeds 64 KiB",
                                )));
                            }
                        }
                    }
                }
                HttpReadState::Body { pending, offset } => {
                    if *offset < pending.len() {
                        let available = pending.len() - *offset;
                        let count = available.min(output.remaining());
                        output.put_slice(&pending[*offset..*offset + count]);
                        *offset += count;
                        if *offset == pending.len() {
                            pending.clear();
                            *offset = 0;
                        }
                        return Poll::Ready(Ok(()));
                    }
                    return match Pin::new(&mut this.inner).poll_read(cx, output) {
                        Poll::Ready(Err(error)) => {
                            Poll::Ready(Err(contextual(error, "read HTTP obfs payload")))
                        }
                        other => other,
                    };
                }
            }
        }
    }
}

pub(crate) struct HttpWriter<W> {
    inner: W,
    state: HttpWriteState,
}

enum HttpWriteState {
    NotSent,
    SendingFirst {
        buf: Vec<u8>,
        offset: usize,
        payload_len: usize,
    },
    Sent,
}

impl<W> HttpWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            state: HttpWriteState::NotSent,
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for HttpWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        loop {
            match &mut this.state {
                HttpWriteState::NotSent => {
                    if input.is_empty() {
                        return Poll::Ready(Ok(0));
                    }
                    let header = http_server_response();
                    let mut buf = Vec::with_capacity(header.len() + input.len());
                    buf.extend_from_slice(header);
                    buf.extend_from_slice(input);
                    this.state = HttpWriteState::SendingFirst {
                        buf,
                        offset: 0,
                        payload_len: input.len(),
                    };
                }
                HttpWriteState::SendingFirst {
                    buf,
                    offset,
                    payload_len,
                } => {
                    while *offset < buf.len() {
                        match Pin::new(&mut this.inner).poll_write(cx, &buf[*offset..]) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(error)) => {
                                return Poll::Ready(Err(contextual(
                                    error,
                                    "write HTTP obfs response",
                                )));
                            }
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "write HTTP obfs response: wrote zero bytes",
                                )));
                            }
                            Poll::Ready(Ok(n)) => *offset += n,
                        }
                    }
                    let reported = *payload_len;
                    this.state = HttpWriteState::Sent;
                    return Poll::Ready(Ok(reported));
                }
                HttpWriteState::Sent => {
                    if input.is_empty() {
                        return Poll::Ready(Ok(0));
                    }
                    return match Pin::new(&mut this.inner).poll_write(cx, input) {
                        Poll::Ready(Err(error)) => {
                            Poll::Ready(Err(contextual(error, "write HTTP obfs payload")))
                        }
                        other => other,
                    };
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) struct TlsReader<R> {
    inner: R,
    state: TlsReadState,
}

enum TlsReadState {
    ClientHelloSkip { remaining: usize },
    ClientHelloLen { buf: [u8; 2], pos: usize },
    ClientHelloPayload { remaining: usize },
    ServerNameSkip { remaining: usize },
    ServerNameLen { buf: [u8; 2], pos: usize },
    ServerNameDiscard { remaining: usize },
    RecordHeader { buf: [u8; 5], pos: usize },
    RecordPayload { remaining: usize },
}

impl<R> TlsReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            state: TlsReadState::ClientHelloSkip {
                remaining: TLS_CLIENT_HELLO_PAYLOAD_OFFSET - 2,
            },
        }
    }
}

fn poll_discard<R: AsyncRead + Unpin>(
    inner: &mut R,
    cx: &mut Context<'_>,
    remaining: &mut usize,
    context: &str,
) -> Poll<io::Result<()>> {
    let mut scratch = [0u8; 1024];
    while *remaining > 0 {
        let amount = (*remaining).min(scratch.len());
        let mut read_buf = ReadBuf::new(&mut scratch[..amount]);
        match Pin::new(&mut *inner).poll_read(cx, &mut read_buf) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(contextual(error, context))),
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("{context}: unexpected EOF"),
                    )));
                }
                *remaining -= n;
            }
        }
    }
    Poll::Ready(Ok(()))
}

fn poll_fill_fixed<R: AsyncRead + Unpin, const N: usize>(
    inner: &mut R,
    cx: &mut Context<'_>,
    buf: &mut [u8; N],
    pos: &mut usize,
    allow_eof_at_zero: bool,
    context: &str,
) -> Poll<io::Result<bool>> {
    while *pos < N {
        let mut read_buf = ReadBuf::new(&mut buf[*pos..]);
        match Pin::new(&mut *inner).poll_read(cx, &mut read_buf) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(contextual(error, context))),
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                if n == 0 {
                    if allow_eof_at_zero && *pos == 0 {
                        return Poll::Ready(Ok(false));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("{context}: unexpected EOF"),
                    )));
                }
                *pos += n;
            }
        }
    }
    Poll::Ready(Ok(true))
}

impl<R: AsyncRead + Unpin> AsyncRead for TlsReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        loop {
            match &mut this.state {
                TlsReadState::ClientHelloSkip { remaining } => {
                    match poll_discard(&mut this.inner, cx, remaining, "read TLS obfs ClientHello")
                    {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            this.state = TlsReadState::ClientHelloLen {
                                buf: [0; 2],
                                pos: 0,
                            };
                        }
                    }
                }
                TlsReadState::ClientHelloLen { buf, pos } => {
                    match poll_fill_fixed(
                        &mut this.inner,
                        cx,
                        buf,
                        pos,
                        false,
                        "read TLS obfs session ticket length",
                    ) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(_)) => {
                            let len = u16::from_be_bytes(*buf) as usize;
                            this.state = TlsReadState::ClientHelloPayload { remaining: len };
                        }
                    }
                }
                TlsReadState::ClientHelloPayload { remaining } => {
                    if *remaining == 0 {
                        this.state = TlsReadState::ServerNameSkip {
                            remaining: TLS_CLIENT_HELLO_NAME_HEADER_LEN - 2,
                        };
                        continue;
                    }
                    let count = (*remaining).min(output.remaining());
                    let mut sub = ReadBuf::new(&mut output.initialize_unfilled()[..count]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => {
                            return Poll::Ready(Err(contextual(e, "read TLS obfs payload")));
                        }
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "TLS obfs payload ended before its record length",
                                )));
                            }
                            output.advance(n);
                            *remaining -= n;
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
                TlsReadState::ServerNameSkip { remaining } => {
                    match poll_discard(
                        &mut this.inner,
                        cx,
                        remaining,
                        "read TLS obfs server-name extension",
                    ) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            this.state = TlsReadState::ServerNameLen {
                                buf: [0; 2],
                                pos: 0,
                            };
                        }
                    }
                }
                TlsReadState::ServerNameLen { buf, pos } => {
                    match poll_fill_fixed(
                        &mut this.inner,
                        cx,
                        buf,
                        pos,
                        false,
                        "read TLS obfs hostname length",
                    ) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(_)) => {
                            let host_len = u16::from_be_bytes(*buf) as usize;
                            this.state = TlsReadState::ServerNameDiscard {
                                remaining: host_len + TLS_CLIENT_HELLO_TRAILER_LEN,
                            };
                        }
                    }
                }
                TlsReadState::ServerNameDiscard { remaining } => {
                    match poll_discard(
                        &mut this.inner,
                        cx,
                        remaining,
                        "discard TLS obfs ClientHello extensions",
                    ) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            this.state = TlsReadState::RecordHeader {
                                buf: [0; 5],
                                pos: 0,
                            };
                        }
                    }
                }
                TlsReadState::RecordHeader { buf, pos } => {
                    match poll_fill_fixed(
                        &mut this.inner,
                        cx,
                        buf,
                        pos,
                        true,
                        "read TLS obfs record header",
                    ) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(false)) => return Poll::Ready(Ok(())),
                        Poll::Ready(Ok(true)) => {
                            let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                            if len == 0 {
                                *pos = 0;
                                continue;
                            }
                            this.state = TlsReadState::RecordPayload { remaining: len };
                        }
                    }
                }
                TlsReadState::RecordPayload { remaining } => {
                    if *remaining == 0 {
                        this.state = TlsReadState::RecordHeader {
                            buf: [0; 5],
                            pos: 0,
                        };
                        continue;
                    }
                    let count = (*remaining).min(output.remaining());
                    let mut sub = ReadBuf::new(&mut output.initialize_unfilled()[..count]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => {
                            return Poll::Ready(Err(contextual(e, "read TLS obfs payload")));
                        }
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "TLS obfs payload ended before its record length",
                                )));
                            }
                            output.advance(n);
                            *remaining -= n;
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
            }
        }
    }
}

pub(crate) struct TlsWriter<W> {
    inner: W,
    server_hello_sent: bool,
    pending: Vec<u8>,
    offset: usize,
    payload_len: usize,
}

impl<W> TlsWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            server_hello_sent: false,
            pending: Vec::new(),
            offset: 0,
            payload_len: 0,
        }
    }

    fn append_records(output: &mut Vec<u8>, mut payload: &[u8]) {
        while !payload.is_empty() {
            let count = payload.len().min(TLS_RECORD_PAYLOAD_LEN);
            output.extend_from_slice(&[0x17, 0x03, 0x03]);
            output.extend_from_slice(&(count as u16).to_be_bytes());
            output.extend_from_slice(&payload[..count]);
            payload = &payload[count..];
        }
    }

    fn first_response(buffer: &[u8]) -> io::Result<Vec<u8>> {
        let first_count = buffer.len().min(TLS_RECORD_PAYLOAD_LEN);
        let first = &buffer[..first_count];
        let mut random = [0u8; 28];
        let mut session_id = [0u8; 32];
        getrandom::getrandom(&mut random)
            .map_err(|_| io::Error::other("generate TLS obfs random"))?;
        getrandom::getrandom(&mut session_id)
            .map_err(|_| io::Error::other("generate TLS obfs session id"))?;
        let unix_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;

        let mut output = Vec::with_capacity(TLS_SERVER_HELLO_PAYLOAD_OFFSET + buffer.len() + 5);

        // Fake ServerHello matching SagerNet/sing-snell (obfs.go): timestamp,
        // 28-byte random, and 32-byte session ID are randomized per handshake.
        output.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x5b]);
        output.extend_from_slice(&[0x02, 0x00, 0x00, 0x57, 0x03, 0x03]);
        output.extend_from_slice(&unix_time.to_be_bytes());
        output.extend_from_slice(&random);
        output.push(0x20);
        output.extend_from_slice(&session_id);
        output.extend_from_slice(&[
            0xcc, 0xa8, 0x00, // cipher suite and compression method
            0x00, 0x00, // extensions length
            0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x02, 0x01,
            0x00, 0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x16, 0x03, 0x03,
        ]);
        output.extend_from_slice(&(first_count as u16).to_be_bytes());
        output.extend_from_slice(first);
        Self::append_records(&mut output, &buffer[first_count..]);
        Ok(output)
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for TlsWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.pending.is_empty() {
            if buffer.is_empty() {
                return Poll::Ready(Ok(0));
            }
            if !this.server_hello_sent {
                this.pending = match Self::first_response(buffer) {
                    Ok(response) => response,
                    Err(error) => return Poll::Ready(Err(error)),
                };
                this.server_hello_sent = true;
            } else {
                this.pending.reserve(buffer.len() + 5);
                Self::append_records(&mut this.pending, buffer);
            }
            this.offset = 0;
            this.payload_len = buffer.len();
        }
        while this.offset < this.pending.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.pending[this.offset..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(contextual(error, "write TLS obfs payload")));
                }
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write TLS obfs payload: wrote zero bytes",
                    )));
                }
                Poll::Ready(Ok(n)) => this.offset += n,
            }
        }
        this.pending.clear();
        this.offset = 0;
        Poll::Ready(Ok(this.payload_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn contextual(error: io::Error, context: &str) -> io::Error {
    io::Error::new(error.kind(), format!("{context}: {error}"))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
#[path = "../tests/unit/obfs.rs"]
mod tests;
