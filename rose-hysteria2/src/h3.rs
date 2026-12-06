//! Minimal pure-Rust RFC 9114 HTTP/3 + RFC 9204 QPACK header codec (with RFC 7541 Huffman decoder)
//! tailored for Hysteria 2 `/auth` negotiation and HTTP/3 masquerade responses.

use crate::protocol::{decode_varint, encode_varint};
use crate::{Error, Result};
use bytes::{BufMut, Bytes, BytesMut};
use std::sync::OnceLock;

pub const H3_STREAM_CONTROL: u64 = 0x00;
pub const H3_STREAM_QPACK_ENCODER: u64 = 0x02;
pub const H3_STREAM_QPACK_DECODER: u64 = 0x03;

pub const H3_FRAME_DATA: u64 = 0x00;
pub const H3_FRAME_HEADERS: u64 = 0x01;
pub const H3_FRAME_SETTINGS: u64 = 0x04;

const SETTING_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const SETTING_QPACK_BLOCKED_STREAMS: u64 = 0x07;
const SETTING_H3_DATAGRAM: u64 = 0x33;

/// Encodes the server's HTTP/3 control uni-stream (`0x00` + `SETTINGS` with QPACK table capacity 0 & H3_DATAGRAM=1).
pub fn encode_server_control_stream() -> Bytes {
    let mut settings_payload = BytesMut::new();
    encode_varint(SETTING_QPACK_MAX_TABLE_CAPACITY, &mut settings_payload);
    encode_varint(0, &mut settings_payload);
    encode_varint(SETTING_QPACK_BLOCKED_STREAMS, &mut settings_payload);
    encode_varint(0, &mut settings_payload);
    encode_varint(SETTING_H3_DATAGRAM, &mut settings_payload);
    encode_varint(1, &mut settings_payload);

    let mut out = BytesMut::with_capacity(16 + settings_payload.len());
    encode_varint(H3_STREAM_CONTROL, &mut out);
    encode_varint(H3_FRAME_SETTINGS, &mut out);
    encode_varint(settings_payload.len() as u64, &mut out);
    out.extend_from_slice(&settings_payload);
    out.freeze()
}

/// Encodes an HTTP/3 response (`HEADERS` frame + optional `DATA` frame) using literal QPACK field lines.
pub fn encode_h3_response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Bytes {
    let mut header_block = BytesMut::new();
    // QPACK prefix: Required Insert Count = 0, Delta Base = 0
    header_block.put_u8(0x00);
    header_block.put_u8(0x00);

    let status_str = status.to_string();
    encode_qpack_literal(":status", &status_str, &mut header_block);
    for (k, v) in headers {
        encode_qpack_literal(&k.to_ascii_lowercase(), v, &mut header_block);
    }

    let mut out = BytesMut::with_capacity(16 + header_block.len() + body.len());
    encode_varint(H3_FRAME_HEADERS, &mut out);
    encode_varint(header_block.len() as u64, &mut out);
    out.extend_from_slice(&header_block);

    if !body.is_empty() {
        encode_varint(H3_FRAME_DATA, &mut out);
        encode_varint(body.len() as u64, &mut out);
        out.extend_from_slice(body);
    }

    out.freeze()
}

/// Encodes an HTTP/3 request (`HEADERS` frame) using literal QPACK field lines (used in tests/clients).
pub fn encode_h3_request(
    method: &str,
    path: &str,
    authority: &str,
    headers: &[(&str, &str)],
) -> Bytes {
    let mut header_block = BytesMut::new();
    header_block.put_u8(0x00);
    header_block.put_u8(0x00);
    encode_qpack_literal(":method", method, &mut header_block);
    encode_qpack_literal(":scheme", "https", &mut header_block);
    encode_qpack_literal(":authority", authority, &mut header_block);
    encode_qpack_literal(":path", path, &mut header_block);
    for (k, v) in headers {
        encode_qpack_literal(&k.to_ascii_lowercase(), v, &mut header_block);
    }
    let mut out = BytesMut::with_capacity(16 + header_block.len());
    encode_varint(H3_FRAME_HEADERS, &mut out);
    encode_varint(header_block.len() as u64, &mut out);
    out.extend_from_slice(&header_block);
    out.freeze()
}

/// `(status, headers, body)` of a decoded HTTP/3 response.
pub type H3Response = (u16, Vec<(String, String)>, Vec<u8>);

/// Decodes an HTTP/3 response stream (`HEADERS` + optional `DATA`) for client/test verification.
pub fn decode_h3_response(mut buf: &[u8]) -> Result<H3Response> {
    let mut status = 0u16;
    let mut headers = Vec::new();
    let mut body = Vec::new();
    while !buf.is_empty() {
        let (frame_type, n1) = decode_varint(buf)?;
        buf = &buf[n1..];
        let (frame_len, n2) = decode_varint(buf)?;
        buf = &buf[n2..];
        let frame_len = usize::try_from(frame_len).map_err(|_| Error::InvalidHttp3Frame)?;
        if buf.len() < frame_len {
            return Err(Error::InvalidHttp3Frame);
        }
        let payload = &buf[..frame_len];
        buf = &buf[frame_len..];
        match frame_type {
            H3_FRAME_HEADERS => {
                let decoded = decode_qpack_headers(payload)?;
                for (k, v) in decoded {
                    if k == ":status" {
                        status = v.parse().map_err(|_| Error::InvalidHttp3Frame)?;
                    } else {
                        headers.push((k, v));
                    }
                }
            }
            H3_FRAME_DATA => body.extend_from_slice(payload),
            _ => {}
        }
    }
    Ok((status, headers, body))
}

fn encode_qpack_literal(name: &str, value: &str, out: &mut BytesMut) {
    // Literal Field Line with Literal Name: 001 N H NameLen(3+) ... H ValueLen(7+) ...
    // N = 0, H = 0 (uncompressed UTF-8/ASCII)
    encode_prefixed_int(0x20, 3, name.len() as u64, out);
    out.extend_from_slice(name.as_bytes());
    encode_prefixed_int(0x00, 7, value.len() as u64, out);
    out.extend_from_slice(value.as_bytes());
}

fn encode_prefixed_int(prefix_bits: u8, n: u8, mut val: u64, out: &mut BytesMut) {
    let mask = ((1u16 << n) - 1) as u64;
    if val < mask {
        out.put_u8(prefix_bits | (val as u8));
    } else {
        out.put_u8(prefix_bits | (mask as u8));
        val -= mask;
        while val >= 128 {
            out.put_u8(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        out.put_u8(val as u8);
    }
}

fn decode_prefixed_int(buf: &[u8], n: u8) -> Result<(u64, usize)> {
    if buf.is_empty() {
        return Err(Error::InvalidHttp3Frame);
    }
    let mask = ((1u16 << n) - 1) as u64;
    let first = (buf[0] as u64) & mask;
    if first < mask {
        return Ok((first, 1));
    }
    let mut val = first;
    let mut shift = 0u32;
    for (idx, &b) in buf[1..].iter().enumerate() {
        if shift >= 63 {
            return Err(Error::InvalidHttp3Frame);
        }
        val = val
            .checked_add(((b & 0x7f) as u64) << shift)
            .ok_or(Error::InvalidHttp3Frame)?;
        if (b & 0x80) == 0 {
            return Ok((val, idx + 2));
        }
        shift += 7;
    }
    Err(Error::InvalidHttp3Frame)
}

fn decode_qpack_string(buf: &[u8], prefix_bits: u8) -> Result<(String, usize)> {
    if buf.is_empty() {
        return Err(Error::InvalidHttp3Frame);
    }
    let huffman = (buf[0] & (1u8 << prefix_bits)) != 0;
    let (len, consumed) = decode_prefixed_int(buf, prefix_bits)?;
    let len = usize::try_from(len).map_err(|_| Error::InvalidHttp3Frame)?;
    let end = consumed.checked_add(len).ok_or(Error::InvalidHttp3Frame)?;
    if buf.len() < end {
        return Err(Error::InvalidHttp3Frame);
    }
    let raw = &buf[consumed..end];
    let bytes = if huffman {
        huffman_decode(raw)?
    } else {
        raw.to_vec()
    };
    let s = String::from_utf8(bytes).map_err(|_| Error::InvalidHttp3Frame)?;
    Ok((s, end))
}

/// Decodes a QPACK field section (RFC 9204) with static table + literal/Huffman fields.
pub fn decode_qpack_headers(buf: &[u8]) -> Result<Vec<(String, String)>> {
    if buf.len() < 2 {
        return Err(Error::InvalidHttp3Frame);
    }
    let (ric, n1) = decode_prefixed_int(buf, 8)?;
    if ric != 0 {
        return Err(Error::InvalidHttp3Frame);
    }
    let (_, n2) = decode_prefixed_int(&buf[n1..], 7)?;
    let mut pos = n1 + n2;
    let mut headers = Vec::new();

    while pos < buf.len() {
        let b = buf[pos];
        if (b & 0x80) != 0 {
            // Indexed Field Line: 1 T Index(6+)
            let is_static = (b & 0x40) != 0;
            let (idx, n) = decode_prefixed_int(&buf[pos..], 6)?;
            pos += n;
            if !is_static {
                return Err(Error::InvalidHttp3Frame);
            }
            let idx = usize::try_from(idx).map_err(|_| Error::InvalidHttp3Frame)?;
            let (k, v) = static_table_entry(idx).ok_or(Error::InvalidHttp3Frame)?;
            headers.push((k.to_string(), v.to_string()));
        } else if (b & 0x40) != 0 {
            // Literal Field Line With Name Reference: 01 N T NameIndex(4+)
            let is_static = (b & 0x10) != 0;
            let (idx, n) = decode_prefixed_int(&buf[pos..], 4)?;
            pos += n;
            if !is_static {
                return Err(Error::InvalidHttp3Frame);
            }
            let idx = usize::try_from(idx).map_err(|_| Error::InvalidHttp3Frame)?;
            let (k, _) = static_table_entry(idx).ok_or(Error::InvalidHttp3Frame)?;
            let (v, vn) = decode_qpack_string(&buf[pos..], 7)?;
            pos += vn;
            headers.push((k.to_string(), v));
        } else if (b & 0x20) != 0 {
            // Literal Field Line With Literal Name: 001 N H NameLen(3+)
            let (k, kn) = decode_qpack_string(&buf[pos..], 3)?;
            pos += kn;
            let (v, vn) = decode_qpack_string(&buf[pos..], 7)?;
            pos += vn;
            headers.push((k.to_ascii_lowercase(), v));
        } else {
            return Err(Error::InvalidHttp3Frame);
        }
    }

    Ok(headers)
}

/// Generates a random ASCII padding string for Hysteria 2 `Hysteria-Padding` header.
pub fn generate_hysteria_padding() -> String {
    let mut rnd = [0u8; 65];
    let _ = getrandom::fill(&mut rnd);
    let len = 32 + (rnd[0] as usize % 33);
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut out = String::with_capacity(len);
    for &b in &rnd[1..=len] {
        out.push(CHARS[(b as usize) % CHARS.len()] as char);
    }
    out
}

/// RFC 9204 Appendix A QPACK Static Table (indices 0..=98).
fn static_table_entry(idx: usize) -> Option<(&'static str, &'static str)> {
    const TABLE: &[(&str, &str)] = &[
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
    TABLE.get(idx).copied()
}

// ---------- RFC 7541 Appendix B Huffman Decoder ----------

struct HuffmanNode {
    left: usize,
    right: usize,
    sym: Option<u8>,
}

fn huffman_trie() -> &'static [HuffmanNode] {
    static TRIE: OnceLock<Vec<HuffmanNode>> = OnceLock::new();
    TRIE.get_or_init(|| {
        let mut nodes = vec![HuffmanNode {
            left: 0,
            right: 0,
            sym: None,
        }];
        for (sym, &(code, bits)) in HUFFMAN_TABLE.iter().enumerate() {
            let mut cur = 0usize;
            for shift in (0..bits).rev() {
                let bit = (code >> shift) & 1;
                let next = if bit == 0 {
                    if nodes[cur].left == 0 {
                        let idx = nodes.len();
                        nodes.push(HuffmanNode {
                            left: 0,
                            right: 0,
                            sym: None,
                        });
                        nodes[cur].left = idx;
                    }
                    nodes[cur].left
                } else {
                    if nodes[cur].right == 0 {
                        let idx = nodes.len();
                        nodes.push(HuffmanNode {
                            left: 0,
                            right: 0,
                            sym: None,
                        });
                        nodes[cur].right = idx;
                    }
                    nodes[cur].right
                };
                cur = next;
            }
            nodes[cur].sym = Some(sym as u8);
        }
        nodes
    })
}

fn huffman_decode(input: &[u8]) -> Result<Vec<u8>> {
    let trie = huffman_trie();
    let mut out = Vec::with_capacity(input.len() * 2);
    let mut cur = 0usize;
    let mut bits_in_cur = 0u8;
    let mut all_ones = true;

    for &byte in input {
        for shift in (0..8).rev() {
            let bit = (byte >> shift) & 1;
            if bit == 0 {
                all_ones = false;
            }
            let next = if bit == 0 {
                trie[cur].left
            } else {
                trie[cur].right
            };
            if next == 0 {
                return Err(Error::InvalidHttp3Frame);
            }
            cur = next;
            bits_in_cur += 1;
            if let Some(sym) = trie[cur].sym {
                out.push(sym);
                cur = 0;
                bits_in_cur = 0;
                all_ones = true;
            }
        }
    }
    if cur != 0 && (!all_ones || bits_in_cur > 7) {
        return Err(Error::InvalidHttp3Frame);
    }
    Ok(out)
}

#[rustfmt::skip]
const HUFFMAN_TABLE: [(u32, u8); 256] = [
    (0x1ff8,13),(0x7fffd8,23),(0xfffffe2,28),(0xfffffe3,28),(0xfffffe4,28),(0xfffffe5,28),(0xfffffe6,28),(0xfffffe7,28),
    (0xfffffe8,28),(0xffffea,24),(0x3ffffffc,30),(0xfffffe9,28),(0xfffffea,28),(0x3ffffffd,30),(0xfffffeb,28),(0xfffffec,28),
    (0xfffffed,28),(0xfffffee,28),(0xfffffef,28),(0xffffff0,28),(0xffffff1,28),(0xffffff2,28),(0x3ffffffe,30),(0xffffff3,28),
    (0xffffff4,28),(0xffffff5,28),(0xffffff6,28),(0xffffff7,28),(0xffffff8,28),(0xffffff9,28),(0xffffffa,28),(0xffffffb,28),
    (0x14,6),(0x3f8,10),(0x3f9,10),(0xffa,12),(0x1ff9,13),(0x15,6),(0xf8,8),(0x7fa,11),
    (0x3fa,10),(0x3fb,10),(0xf9,8),(0x7fb,11),(0xfa,8),(0x16,6),(0x17,6),(0x18,6),
    (0x0,5),(0x1,5),(0x2,5),(0x19,6),(0x1a,6),(0x1b,6),(0x1c,6),(0x1d,6),
    (0x1e,6),(0x1f,6),(0x5c,7),(0xfb,8),(0x7ffc,15),(0x20,6),(0xffb,12),(0x3fc,10),
    (0x1ffa,13),(0x21,6),(0x5d,7),(0x5e,7),(0x5f,7),(0x60,7),(0x61,7),(0x62,7),
    (0x63,7),(0x64,7),(0x65,7),(0x66,7),(0x67,7),(0x68,7),(0x69,7),(0x6a,7),
    (0x6b,7),(0x6c,7),(0x6d,7),(0x6e,7),(0x6f,7),(0x70,7),(0x71,7),(0x72,7),
    (0xfc,8),(0x73,7),(0xfd,8),(0x1ffb,13),(0x7fff0,19),(0x1ffc,13),(0x3ffc,14),(0x22,6),
    (0x7ffd,15),(0x3,5),(0x23,6),(0x4,5),(0x24,6),(0x5,5),(0x25,6),(0x26,6),
    (0x27,6),(0x6,5),(0x74,7),(0x75,7),(0x28,6),(0x29,6),(0x2a,6),(0x7,5),
    (0x2b,6),(0x76,7),(0x2c,6),(0x8,5),(0x9,5),(0x2d,6),(0x77,7),(0x78,7),
    (0x79,7),(0x7a,7),(0x7b,7),(0x7ffe,15),(0x7fc,11),(0x3ffd,14),(0x1ffd,13),(0xffffffc,28),
    (0xfffe6,20),(0x3fffd2,22),(0xfffe7,20),(0xfffe8,20),(0x3fffd3,22),(0x3fffd4,22),(0x3fffd5,22),(0x7fffd9,23),
    (0x3fffd6,22),(0x7fffda,23),(0x7fffdb,23),(0x7fffdc,23),(0x7fffdd,23),(0x7fffde,23),(0xffffeb,24),(0x7fffdf,23),
    (0xffffec,24),(0xffffed,24),(0x3fffd7,22),(0x7fffe0,23),(0xffffee,24),(0x7fffe1,23),(0x7fffe2,23),(0x7fffe3,23),
    (0x7fffe4,23),(0x1fffdc,21),(0x3fffd8,22),(0x7fffe5,23),(0x3fffd9,22),(0x7fffe6,23),(0x7fffe7,23),(0xffffef,24),
    (0x3fffda,22),(0x1fffdd,21),(0xfffe9,20),(0x3fffdb,22),(0x3fffdc,22),(0x7fffe8,23),(0x7fffe9,23),(0x1fffde,21),
    (0x7fffea,23),(0x3fffdd,22),(0x3fffde,22),(0xfffff0,24),(0x1fffdf,21),(0x3fffdf,22),(0x7fffeb,23),(0x7fffec,23),
    (0x1fffe0,21),(0x1fffe1,21),(0x3fffe0,22),(0x1fffe2,21),(0x7fffed,23),(0x3fffe1,22),(0x7fffee,23),(0x7fffef,23),
    (0xfffea,20),(0x3fffe2,22),(0x3fffe3,22),(0x3fffe4,22),(0x7ffff0,23),(0x3fffe5,22),(0x3fffe6,22),(0x7ffff1,23),
    (0x3ffffe0,26),(0x3ffffe1,26),(0xfffeb,20),(0x7fff1,19),(0x3fffe7,22),(0x7ffff2,23),(0x3fffe8,22),(0x1ffffec,25),
    (0x3ffffe2,26),(0x3ffffe3,26),(0x3ffffe4,26),(0x7ffffde,27),(0x7ffffdf,27),(0x3ffffe5,26),(0xfffff1,24),(0x1ffffed,25),
    (0x7fff2,19),(0x1fffe3,21),(0x3ffffe6,26),(0x7ffffe0,27),(0x7ffffe1,27),(0x3ffffe7,26),(0x7ffffe2,27),(0xfffff2,24),
    (0x1fffe4,21),(0x1fffe5,21),(0x3ffffe8,26),(0x3ffffe9,26),(0xffffffd,28),(0x7ffffe3,27),(0x7ffffe4,27),(0x7ffffe5,27),
    (0xfffec,20),(0xfffff3,24),(0xfffed,20),(0x1fffe6,21),(0x3fffe9,22),(0x1fffe7,21),(0x1fffe8,21),(0x7ffff3,23),
    (0x3fffea,22),(0x3fffeb,22),(0x1ffffee,25),(0x1ffffef,25),(0xfffff4,24),(0xfffff5,24),(0x3ffffea,26),(0x7ffff4,23),
    (0x3ffffeb,26),(0x7ffffe6,27),(0x3ffffec,26),(0x3ffffed,26),(0x7ffffe7,27),(0x7ffffe8,27),(0x7ffffe9,27),(0x7ffffea,27),
    (0x7ffffeb,27),(0xffffffe,28),(0x7ffffec,27),(0x7ffffed,27),(0x7ffffee,27),(0x7ffffef,27),(0x7fffff0,27),(0x3ffffee,26),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huffman_decodes_rfc7541_example() {
        // "www.example.com" in RFC 7541 Appendix C.4.1
        let encoded = [0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff];
        assert_eq!(huffman_decode(&encoded).unwrap(), b"www.example.com");
    }

    #[test]
    fn qpack_roundtrips_request_and_response() {
        let req = encode_h3_request("POST", "/auth", "hysteria", &[("hysteria-auth", "pw123")]);
        let (ft, n1) = decode_varint(&req).unwrap();
        assert_eq!(ft, H3_FRAME_HEADERS);
        let (fl, n2) = decode_varint(&req[n1..]).unwrap();
        let hdrs = decode_qpack_headers(&req[n1 + n2..n1 + n2 + fl as usize]).unwrap();
        assert!(hdrs.contains(&(":method".into(), "POST".into())));
        assert!(hdrs.contains(&(":path".into(), "/auth".into())));
        assert!(hdrs.contains(&("hysteria-auth".into(), "pw123".into())));
    }
}
