//! Minimal RFC 9114 HTTP/3 + RFC 9204 QPACK + RFC 9220 Extended CONNECT + RFC 9297 Datagram codec.

use crate::{Error, Result};
use std::sync::OnceLock;
use tokio::io::{AsyncRead, AsyncReadExt};

pub(crate) const FRAME_DATA: u64 = 0x00;
pub(crate) const FRAME_HEADERS: u64 = 0x01;
pub(crate) const FRAME_SETTINGS: u64 = 0x04;

pub(crate) const UNI_CONTROL: u64 = 0x00;
pub(crate) const UNI_QPACK_ENCODER: u64 = 0x02;
pub(crate) const UNI_QPACK_DECODER: u64 = 0x03;

pub(crate) const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
pub(crate) const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x07;
pub(crate) const SETTINGS_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
pub(crate) const SETTINGS_H3_DATAGRAM: u64 = 0x33;

pub(crate) const MAX_HEADERS_FRAME_LEN: usize = 64 * 1024;
pub(crate) const MAX_SETTINGS_FRAME_LEN: usize = 16 * 1024;

pub(crate) fn is_grease(v: u64) -> bool {
    v >= 0x21 && (v - 0x21).is_multiple_of(0x1f)
}

pub(crate) fn encode_varint(val: u64, out: &mut Vec<u8>) -> Result<()> {
    if val >= (1u64 << 62) {
        return Err(Error::Http3(format!(
            "QUIC varint value {val} exceeds maximum 2^62 - 1"
        )));
    }
    if val < (1 << 6) {
        out.push(val as u8);
    } else if val < (1 << 14) {
        let v = (val as u16) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < (1 << 30) {
        let v = (val as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        let v = val | 0xC000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    }
    Ok(())
}

pub(crate) fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return None;
    }
    let mut val = (first & 0x3f) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | (b as u64);
    }
    Some((val, len))
}

pub(crate) async fn read_varint<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u64> {
    let mut b0 = [0u8; 1];
    reader.read_exact(&mut b0).await?;
    let prefix = b0[0] >> 6;
    let len = 1usize << prefix;
    let mut val = (b0[0] & 0x3f) as u64;
    if len > 1 {
        let mut rest = [0u8; 7];
        reader.read_exact(&mut rest[..len - 1]).await?;
        for &b in &rest[..len - 1] {
            val = (val << 8) | (b as u64);
        }
    }
    Ok(val)
}

/// Discards `len` bytes from `reader` using a small fixed stack buffer (zero heap alloc).
pub(crate) async fn discard_bytes<R: AsyncRead + Unpin>(reader: &mut R, mut len: usize) -> Result<()> {
    let mut scratch = [0u8; 512];
    while len > 0 {
        let take = len.min(scratch.len());
        reader.read_exact(&mut scratch[..take]).await?;
        len -= take;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PeerSettings {
    pub(crate) h3_datagram: bool,
}

/// Parses an RFC 9114 `SETTINGS` frame payload, validating duplicate IDs and RFC 9297 `SETTINGS_H3_DATAGRAM`.
pub(crate) fn parse_settings_frame(mut payload: &[u8]) -> Result<PeerSettings> {
    let mut out = PeerSettings::default();
    let mut seen_ids = Vec::new();
    while !payload.is_empty() {
        let (id, n1) = decode_varint(payload)
            .ok_or_else(|| Error::Http3("truncated SETTINGS identifier".into()))?;
        payload = &payload[n1..];
        let (val, n2) = decode_varint(payload)
            .ok_or_else(|| Error::Http3("truncated SETTINGS value".into()))?;
        payload = &payload[n2..];
        if seen_ids.contains(&id) {
            return Err(Error::Http3(format!("duplicate SETTINGS id 0x{id:x}")));
        }
        seen_ids.push(id);
        if id == SETTINGS_H3_DATAGRAM {
            match val {
                0 => out.h3_datagram = false,
                1 => out.h3_datagram = true,
                _ => return Err(Error::Http3("invalid SETTINGS_H3_DATAGRAM value".into())),
            }
        }
    }
    Ok(out)
}

pub(crate) fn encode_server_settings_stream() -> Vec<u8> {
    let mut payload = Vec::new();
    for (id, val) in [
        (SETTINGS_QPACK_MAX_TABLE_CAPACITY, 0u64),
        (SETTINGS_QPACK_BLOCKED_STREAMS, 0u64),
        (SETTINGS_ENABLE_CONNECT_PROTOCOL, 1u64),
        (SETTINGS_H3_DATAGRAM, 1u64),
    ] {
        encode_varint(id, &mut payload).expect("constant SETTINGS id < 2^62");
        encode_varint(val, &mut payload).expect("constant SETTINGS val < 2^62");
    }
    let mut out = Vec::with_capacity(16 + payload.len());
    encode_varint(UNI_CONTROL, &mut out).expect("constant UNI_CONTROL < 2^62");
    encode_varint(FRAME_SETTINGS, &mut out).expect("constant FRAME_SETTINGS < 2^62");
    encode_varint(payload.len() as u64, &mut out).expect("SETTINGS payload len < 2^62");
    out.extend_from_slice(&payload);
    out
}

pub(crate) fn encode_h3_frame(frame_type: u64, payload: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(16 + payload.len());
    encode_varint(frame_type, &mut out)?;
    encode_varint(payload.len() as u64, &mut out)?;
    out.extend_from_slice(payload);
    Ok(out)
}

pub(crate) fn encode_response_headers(status: u16, extra_headers: &[(&str, &str)]) -> Vec<u8> {
    let mut block = Vec::with_capacity(64);
    block.push(0x00);
    block.push(0x00);
    match status {
        200 => block.push(0xc0 | 25),
        404 => block.push(0xc0 | 27),
        _ => {
            let s = status.to_string();
            encode_qpack_literal(&mut block, ":status", &s);
        }
    }
    for &(name, value) in extra_headers {
        encode_qpack_literal(&mut block, name, value);
    }
    encode_h3_frame(FRAME_HEADERS, &block).expect("response HEADERS frame len < 2^62")
}

#[cfg(test)]
pub(crate) fn encode_request_headers(headers: &[(&str, &str)]) -> Vec<u8> {
    let mut block = Vec::with_capacity(128);
    block.push(0x00);
    block.push(0x00);
    for &(name, value) in headers {
        encode_qpack_literal(&mut block, name, value);
    }
    encode_h3_frame(FRAME_HEADERS, &block).expect("request HEADERS frame len < 2^62")
}

fn encode_qpack_literal(out: &mut Vec<u8>, name: &str, value: &str) {
    let nb = name.as_bytes();
    encode_prefixed_int(out, 0x20, 3, nb.len() as u64);
    out.extend_from_slice(nb);
    let vb = value.as_bytes();
    encode_prefixed_int(out, 0x00, 7, vb.len() as u64);
    out.extend_from_slice(vb);
}

fn encode_prefixed_int(out: &mut Vec<u8>, first_mask: u8, prefix_bits: u8, mut value: u64) {
    let max_prefix = (1u64 << prefix_bits) - 1;
    if value < max_prefix {
        out.push(first_mask | (value as u8));
    } else {
        out.push(first_mask | (max_prefix as u8));
        value -= max_prefix;
        while value >= 128 {
            out.push(((value & 0x7f) as u8) | 0x80);
            value >>= 7;
        }
        out.push(value as u8);
    }
}

pub(crate) fn decode_qpack_header_block(buf: &[u8]) -> Result<Vec<(String, String)>> {
    let mut pos = 0usize;
    let (ric, n1) = decode_prefixed_int(buf, 8)
        .ok_or_else(|| Error::Http3("truncated QPACK Required Insert Count".into()))?;
    pos = pos
        .checked_add(n1)
        .ok_or_else(|| Error::Http3("overflow".into()))?;
    if ric != 0 {
        return Err(Error::Http3("QPACK dynamic table not supported".into()));
    }
    let (_delta, n2) = decode_prefixed_int(&buf[pos..], 7)
        .ok_or_else(|| Error::Http3("truncated QPACK Delta Base".into()))?;
    pos = pos
        .checked_add(n2)
        .ok_or_else(|| Error::Http3("overflow".into()))?;

    let mut headers = Vec::new();
    while pos < buf.len() {
        let b = buf[pos];
        if (b & 0x80) != 0 {
            let is_static = (b & 0x40) != 0;
            let (idx, n) = decode_prefixed_int(&buf[pos..], 6)
                .ok_or_else(|| Error::Http3("invalid QPACK indexed field".into()))?;
            pos = pos
                .checked_add(n)
                .ok_or_else(|| Error::Http3("overflow".into()))?;
            if !is_static {
                return Err(Error::Http3("dynamic table index unsupported".into()));
            }
            let idx_usize = usize::try_from(idx)
                .map_err(|_| Error::Http3("static table index overflow".into()))?;
            let (name, val) = QPACK_STATIC
                .get(idx_usize)
                .ok_or_else(|| Error::Http3(format!("invalid static index {idx}")))?;
            headers.push(((*name).to_string(), (*val).to_string()));
        } else if (b & 0x40) != 0 {
            let is_static = (b & 0x10) != 0;
            let (idx, n) = decode_prefixed_int(&buf[pos..], 4)
                .ok_or_else(|| Error::Http3("invalid QPACK name ref".into()))?;
            pos = pos
                .checked_add(n)
                .ok_or_else(|| Error::Http3("overflow".into()))?;
            if !is_static {
                return Err(Error::Http3("dynamic table name ref unsupported".into()));
            }
            let idx_usize = usize::try_from(idx)
                .map_err(|_| Error::Http3("static table index overflow".into()))?;
            let (name, _) = QPACK_STATIC
                .get(idx_usize)
                .ok_or_else(|| Error::Http3(format!("invalid static index {idx}")))?;
            let (val, vn) = decode_qpack_string(&buf[pos..], 7)?;
            pos = pos
                .checked_add(vn)
                .ok_or_else(|| Error::Http3("overflow".into()))?;
            headers.push(((*name).to_string(), val));
        } else if (b & 0x20) != 0 {
            let (name, nn) = decode_qpack_string(&buf[pos..], 3)?;
            pos = pos
                .checked_add(nn)
                .ok_or_else(|| Error::Http3("overflow".into()))?;
            let (val, vn) = decode_qpack_string(&buf[pos..], 7)?;
            pos = pos
                .checked_add(vn)
                .ok_or_else(|| Error::Http3("overflow".into()))?;
            headers.push((name.to_ascii_lowercase(), val));
        } else {
            return Err(Error::Http3(format!("unsupported QPACK opcode 0x{b:02x}")));
        }
        if headers.len() > 128 {
            return Err(Error::Http3("too many HTTP/3 headers".into()));
        }
    }
    Ok(headers)
}

fn decode_prefixed_int(buf: &[u8], prefix_bits: u8) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let max_prefix = (1u64 << prefix_bits) - 1;
    let val = (first as u64) & max_prefix;
    if val < max_prefix {
        return Some((val, 1));
    }
    let mut acc = val;
    let mut shift = 0u32;
    for (i, &b) in buf[1..].iter().enumerate() {
        if shift >= 63 {
            return None;
        }
        acc = acc.checked_add(((b & 0x7f) as u64) << shift)?;
        shift += 7;
        if (b & 0x80) == 0 {
            return Some((acc, i + 2));
        }
    }
    None
}

fn decode_qpack_string(buf: &[u8], prefix_bits: u8) -> Result<(String, usize)> {
    let first = *buf
        .first()
        .ok_or_else(|| Error::Http3("truncated QPACK string".into()))?;
    let huffman = (first & (1u8 << prefix_bits)) != 0;
    let (len_u64, consumed) = decode_prefixed_int(buf, prefix_bits)
        .ok_or_else(|| Error::Http3("invalid QPACK string length".into()))?;
    let len = usize::try_from(len_u64)
        .map_err(|_| Error::Http3("QPACK string length overflow".into()))?;
    let end = consumed
        .checked_add(len)
        .ok_or_else(|| Error::Http3("QPACK string offset overflow".into()))?;
    if end > buf.len() {
        return Err(Error::Http3("truncated QPACK string bytes".into()));
    }
    let raw = &buf[consumed..end];
    let bytes = if huffman {
        huffman_decode_trie(raw)?
    } else {
        raw.to_vec()
    };
    let s = String::from_utf8(bytes)
        .map_err(|_| Error::Http3("non-UTF-8 QPACK header string".into()))?;
    Ok((s, end))
}

const QPACK_STATIC: &[(&str, &str)] = &[
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    ("strict-transport-security", "max-age=31536000; includesubdomains"),
    ("strict-transport-security", "max-age=31536000; includesubdomains; preload"),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

const HUFFMAN_TABLE: [(u32, u8); 256] = [
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28), (0xfffffe4, 28), (0xfffffe5, 28),
    (0xfffffe6, 28), (0xfffffe7, 28), (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28),
    (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28), (0xfffffed, 28), (0xfffffee, 28),
    (0xfffffef, 28), (0xffffff0, 28), (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
    (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28), (0xffffff8, 28), (0xffffff9, 28),
    (0xffffffa, 28), (0xffffffb, 28), (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12),
    (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11), (0x3fa, 10), (0x3fb, 10),
    (0xf9, 8), (0x7fb, 11), (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6),
    (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6), (0x1a, 6), (0x1b, 6),
    (0x1c, 6), (0x1d, 6), (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8),
    (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10), (0x1ffa, 13), (0x21, 6),
    (0x5d, 7), (0x5e, 7), (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7),
    (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7), (0x67, 7), (0x68, 7),
    (0x69, 7), (0x6a, 7), (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7),
    (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7), (0xfc, 8), (0x73, 7),
    (0xfd, 8), (0x1ffb, 13), (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
    (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5), (0x24, 6), (0x5, 5),
    (0x25, 6), (0x26, 6), (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7),
    (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5), (0x2b, 6), (0x76, 7),
    (0x2c, 6), (0x8, 5), (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
    (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15), (0x7fc, 11), (0x3ffd, 14),
    (0x1ffd, 13), (0xffffffc, 28), (0xfffe6, 20), (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20),
    (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23), (0x3fffd6, 22), (0x7fffda, 23),
    (0x7fffdb, 23), (0x7fffdc, 23), (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23),
    (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23), (0xffffee, 24), (0x7fffe1, 23),
    (0x7fffe2, 23), (0x7fffe3, 23), (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23),
    (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24), (0x3fffda, 22), (0x1fffdd, 21),
    (0xfffe9, 20), (0x3fffdb, 22), (0x3fffdc, 22), (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21),
    (0x7fffea, 23), (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24), (0x1fffdf, 21), (0x3fffdf, 22),
    (0x7fffeb, 23), (0x7fffec, 23), (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21),
    (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23), (0xfffea, 20), (0x3fffe2, 22),
    (0x3fffe3, 22), (0x3fffe4, 22), (0x7ffff0, 23), (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23),
    (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19), (0x3fffe7, 22), (0x7ffff2, 23),
    (0x3fffe8, 22), (0x1ffffec, 25), (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27),
    (0x7ffffdf, 27), (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25), (0x7fff2, 19), (0x1fffe3, 21),
    (0x3ffffe6, 26), (0x7ffffe0, 27), (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27), (0xfffff2, 24),
    (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26), (0xffffffd, 28), (0x7ffffe3, 27),
    (0x7ffffe4, 27), (0x7ffffe5, 27), (0xfffec, 20), (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21),
    (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23), (0x3fffea, 22), (0x3fffeb, 22),
    (0x1ffffee, 25), (0x1ffffef, 25), (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23),
    (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26), (0x7ffffe7, 27), (0x7ffffe8, 27),
    (0x7ffffe9, 27), (0x7ffffea, 27), (0x7ffffeb, 27), (0xffffffe, 28), (0x7ffffec, 27), (0x7ffffed, 27),
    (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26),
];

#[derive(Clone, Copy)]
struct HuffNode {
    children: [u16; 2],
    sym: Option<u8>,
}

fn huffman_trie() -> &'static [HuffNode] {
    static TRIE: OnceLock<Vec<HuffNode>> = OnceLock::new();
    TRIE.get_or_init(|| {
        let mut nodes = vec![HuffNode {
            children: [0, 0],
            sym: None,
        }];
        for (sym, &(code, len)) in HUFFMAN_TABLE.iter().enumerate() {
            let mut cur = 0usize;
            for bit_idx in (0..len).rev() {
                let bit = ((code >> bit_idx) & 1) as usize;
                let next = nodes[cur].children[bit] as usize;
                if next == 0 {
                    let new_idx = nodes.len() as u16;
                    nodes.push(HuffNode {
                        children: [0, 0],
                        sym: None,
                    });
                    nodes[cur].children[bit] = new_idx;
                    cur = new_idx as usize;
                } else {
                    cur = next;
                }
            }
            nodes[cur].sym = Some(sym as u8);
        }
        nodes
    })
}

/// O(bits) binary-trie Huffman decoder per RFC 7541 Appendix B.
fn huffman_decode_trie(input: &[u8]) -> Result<Vec<u8>> {
    let trie = huffman_trie();
    let mut out = Vec::with_capacity(input.len() * 2);
    let mut node = 0usize;
    let mut pending_bits: u8 = 0;
    let mut pending_all_ones = true;

    for &byte in input {
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) as usize;
            let next = trie[node].children[bit] as usize;
            if next == 0 {
                return Err(Error::Http3("invalid Huffman sequence".into()));
            }
            node = next;
            pending_bits += 1;
            if bit == 0 {
                pending_all_ones = false;
            }
            if let Some(sym) = trie[node].sym {
                out.push(sym);
                node = 0;
                pending_bits = 0;
                pending_all_ones = true;
            }
        }
    }

    if pending_bits > 7 || (pending_bits > 0 && !pending_all_ones) {
        return Err(Error::Http3("invalid Huffman padding".into()));
    }
    Ok(out)
}
