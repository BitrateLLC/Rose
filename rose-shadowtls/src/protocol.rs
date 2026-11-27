use crate::crypto::{constant_time_eq, HmacSha1};
use crate::{Error, Result};
use bytes::{Buf, BytesMut};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(crate) const CONTENT_TYPE_CHANGE_CIPHER_SPEC: u8 = 0x14;
pub(crate) const CONTENT_TYPE_ALERT: u8 = 0x15;
pub(crate) const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
pub(crate) const CONTENT_TYPE_APPLICATION_DATA: u8 = 0x17;

pub(crate) const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
pub(crate) const HANDSHAKE_SERVER_HELLO: u8 = 0x02;

pub(crate) const MAX_TLS_RECORD_LEN: usize = 16384 + 256;
pub(crate) const TLS_RECORD_HEADER_LEN: usize = 5;
pub(crate) const MAX_HANDSHAKE_MSG_LEN: usize = 64 * 1024;

/// RFC 8446 §4.1.3 HelloRetryRequest special `ServerHello.Random` sentinel.
pub(crate) const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[derive(Clone, Debug)]
pub(crate) struct TlsRecord {
    pub(crate) content_type: u8,
    pub(crate) version: [u8; 2],
    pub(crate) payload: Vec<u8>,
}

impl TlsRecord {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(TLS_RECORD_HEADER_LEN + self.payload.len());
        out.push(self.content_type);
        out.extend_from_slice(&self.version);
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }
}

/// Cancel-safe TLS record reader backed by a persistent [`BytesMut`].
///
/// Safe to use directly inside `tokio::select!`: if a branch is cancelled mid-record,
/// all previously read bytes remain buffered without loss or desynchronization.
pub(crate) struct RecordBuffer {
    pub(crate) buf: BytesMut,
}

impl RecordBuffer {
    pub(crate) fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(4096),
        }
    }

    pub(crate) fn try_take_record(&mut self) -> Result<Option<TlsRecord>> {
        if self.buf.len() < TLS_RECORD_HEADER_LEN {
            return Ok(None);
        }
        let content_type = self.buf[0];
        if !matches!(
            content_type,
            CONTENT_TYPE_CHANGE_CIPHER_SPEC
                | CONTENT_TYPE_ALERT
                | CONTENT_TYPE_HANDSHAKE
                | CONTENT_TYPE_APPLICATION_DATA
        ) {
            return Err(Error::InvalidTlsRecord(format!(
                "unexpected content type 0x{content_type:02x}"
            )));
        }
        let version = [self.buf[1], self.buf[2]];
        if version[0] != 0x03 || version[1] > 0x04 {
            return Err(Error::InvalidTlsRecord(format!(
                "unexpected TLS record version {:02x}{:02x}",
                version[0], version[1]
            )));
        }
        let len = u16::from_be_bytes([self.buf[3], self.buf[4]]) as usize;
        if len > MAX_TLS_RECORD_LEN {
            return Err(Error::InvalidTlsRecord(format!(
                "record length {len} exceeds maximum"
            )));
        }
        if self.buf.len() < TLS_RECORD_HEADER_LEN + len {
            return Ok(None);
        }
        self.buf.advance(TLS_RECORD_HEADER_LEN);
        let payload = self.buf.split_to(len).to_vec();
        Ok(Some(TlsRecord {
            content_type,
            version,
            payload,
        }))
    }

    /// Cancel-safe async read of one complete TLS record.
    pub(crate) async fn read_record<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<TlsRecord> {
        loop {
            if let Some(rec) = self.try_take_record()? {
                return Ok(rec);
            }
            let n = reader.read_buf(&mut self.buf).await?;
            if n == 0 {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF while reading TLS record",
                )));
            }
        }
    }

    pub(crate) fn take_remaining(&mut self) -> Vec<u8> {
        self.buf.split().to_vec()
    }
}

/// Reads one complete TLS Handshake message, reassembling across multiple
/// `CONTENT_TYPE_HANDSHAKE` records if fragmented (e.g. post-quantum ClientHello).
/// Returns `(raw_records_to_forward, assembled_handshake_bytes)`.
pub(crate) async fn read_handshake_records<R: AsyncRead + Unpin>(
    reader: &mut R,
    rb: &mut RecordBuffer,
) -> Result<(Vec<TlsRecord>, Vec<u8>)> {
    let first = rb.read_record(reader).await?;
    finish_handshake_records(reader, rb, first).await
}

/// Finishes reassembling a TLS Handshake message whose first record has already been read.
pub(crate) async fn finish_handshake_records<R: AsyncRead + Unpin>(
    reader: &mut R,
    rb: &mut RecordBuffer,
    first: TlsRecord,
) -> Result<(Vec<TlsRecord>, Vec<u8>)> {
    if first.content_type != CONTENT_TYPE_HANDSHAKE || first.payload.len() < 4 {
        let payload = first.payload.clone();
        return Ok((vec![first], payload));
    }
    let msg_len = ((first.payload[1] as usize) << 16)
        | ((first.payload[2] as usize) << 8)
        | (first.payload[3] as usize);
    let target_len = 4usize.saturating_add(msg_len);
    if target_len > MAX_HANDSHAKE_MSG_LEN {
        return Err(Error::InvalidTlsRecord(
            "handshake message exceeds 64 KiB limit".into(),
        ));
    }
    let mut assembled = first.payload.clone();
    let mut records = vec![first];
    while assembled.len() < target_len {
        let next = rb.read_record(reader).await?;
        if next.content_type != CONTENT_TYPE_HANDSHAKE {
            records.push(next);
            break;
        }
        assembled.extend_from_slice(&next.payload);
        records.push(next);
        if records.len() > 8 {
            return Err(Error::InvalidTlsRecord(
                "too many fragmented handshake records".into(),
            ));
        }
    }
    Ok((records, assembled))
}

pub(crate) async fn write_tls_record<W: AsyncWrite + Unpin>(
    writer: &mut W,
    record: &TlsRecord,
) -> Result<()> {
    let bytes = record.encode();
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

#[derive(Clone, Debug)]
pub(crate) struct ParsedClientHello {
    pub(crate) server_name: Option<String>,
    pub(crate) session_id: Option<[u8; 32]>,
    pub(crate) session_id_offset: Option<usize>,
}

/// Parses a (possibly reassembled) TLS `ClientHello` handshake payload.
pub(crate) fn parse_client_hello(payload: &[u8]) -> Option<ParsedClientHello> {
    if payload.len() < 4 + 2 + 32 + 1 || payload[0] != HANDSHAKE_CLIENT_HELLO {
        return None;
    }
    let msg_len = ((payload[1] as usize) << 16)
        | ((payload[2] as usize) << 8)
        | (payload[3] as usize);
    if 4 + msg_len > payload.len() {
        return None;
    }
    let body = &payload[..4 + msg_len];
    let mut pos = 4 + 2 + 32;
    if pos >= body.len() {
        return None;
    }
    let sid_len = body[pos] as usize;
    pos += 1;
    if pos + sid_len > body.len() {
        return None;
    }
    let (session_id, session_id_offset) = if sid_len == 32 {
        let mut sid = [0u8; 32];
        sid.copy_from_slice(&body[pos..pos + 32]);
        (Some(sid), Some(pos))
    } else {
        (None, None)
    };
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

    let mut server_name = None;
    if pos + 2 <= body.len() {
        let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let ext_end = (pos + ext_total).min(body.len());
        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_len > ext_end {
                break;
            }
            if ext_type == 0x0000 {
                server_name = parse_sni_extension(&body[pos..pos + ext_len]);
            }
            pos += ext_len;
        }
    }

    Some(ParsedClientHello {
        server_name,
        session_id,
        session_id_offset,
    })
}

fn parse_sni_extension(ext: &[u8]) -> Option<String> {
    if ext.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
    let mut pos = 2;
    let end = (2 + list_len).min(ext.len());
    while pos + 3 <= end {
        let name_type = ext[pos];
        let name_len = u16::from_be_bytes([ext[pos + 1], ext[pos + 2]]) as usize;
        pos += 3;
        if pos + name_len > end {
            return None;
        }
        if name_type == 0x00 {
            let s = std::str::from_utf8(&ext[pos..pos + name_len]).ok()?;
            return Some(s.to_string());
        }
        pos += name_len;
    }
    None
}

/// Verifies a ShadowTLS v3 ClientHello `SessionID[28..32]` HMAC-SHA1 tag.
pub(crate) fn verify_v3_client_hello(
    payload: &[u8],
    sid_offset: usize,
    password: &[u8],
) -> bool {
    if sid_offset + 32 > payload.len() {
        return false;
    }
    let expected = &payload[sid_offset + 28..sid_offset + 32];
    let mut mac = HmacSha1::new(password);
    mac.update(&payload[..sid_offset + 28]);
    mac.update(&[0u8; 4]);
    mac.update(&payload[sid_offset + 32..]);
    let computed = mac.digest4();
    constant_time_eq(&computed, expected)
}

#[derive(Clone, Debug)]
pub(crate) struct ParsedServerHello {
    pub(crate) server_random: [u8; 32],
    pub(crate) is_tls13: bool,
    pub(crate) is_hello_retry_request: bool,
}

/// Parses a (possibly reassembled) TLS `ServerHello` handshake payload.
pub(crate) fn parse_server_hello(payload: &[u8]) -> Option<ParsedServerHello> {
    if payload.len() < 4 + 2 + 32 + 1 || payload[0] != HANDSHAKE_SERVER_HELLO {
        return None;
    }
    let msg_len = ((payload[1] as usize) << 16)
        | ((payload[2] as usize) << 8)
        | (payload[3] as usize);
    if 4 + msg_len > payload.len() {
        return None;
    }
    let body = &payload[..4 + msg_len];
    let mut server_random = [0u8; 32];
    server_random.copy_from_slice(&body[6..38]);
    let is_hello_retry_request = server_random == HELLO_RETRY_REQUEST_RANDOM;

    let mut pos = 38;
    let sid_len = body[pos] as usize;
    pos += 1;
    if pos + sid_len + 3 > body.len() {
        return Some(ParsedServerHello {
            server_random,
            is_tls13: false,
            is_hello_retry_request,
        });
    }
    pos += sid_len + 2 + 1;

    let mut is_tls13 = false;
    if pos + 2 <= body.len() {
        let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let ext_end = (pos + ext_total).min(body.len());
        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_len > ext_end {
                break;
            }
            if ext_type == 0x002b && ext_len == 2 && body[pos] == 0x03 && body[pos + 1] == 0x04 {
                is_tls13 = true;
            }
            pos += ext_len;
        }
    }

    Some(ParsedServerHello {
        server_random,
        is_tls13,
        is_hello_retry_request,
    })
}

/// Validates a wildcard SNI domain name, rejecting IP literals (including
/// shorthand numeric forms like `127.1`), single-label intranet names, and
/// reserved local suffixes.
pub(crate) fn is_valid_sni_domain(sni: &str) -> bool {
    let lower = sni.to_ascii_lowercase();
    if lower.is_empty() || lower.len() > 253 || !lower.contains('.') {
        return false;
    }
    if lower.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    // Reject all-numeric TLDs (blocks OS-specific IPv4 shorthands like 127.1, 0x7f.1, etc.)
    if lower
        .rsplit('.')
        .next()
        .is_none_or(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    if lower.ends_with(".local")
        || lower.ends_with(".localhost")
        || lower.ends_with(".internal")
        || lower.ends_with(".arpa")
    {
        return false;
    }
    lower.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}
