//! The part of HTTP/3 (RFC 9114) and QPACK (RFC 9204) the HTTP/3 appearance speaks:
//! frames, field sections without a dynamic table, requests and responses.
//!
//! Everything here works on bytes that are already in memory. What it reads comes
//! from somebody who has not authenticated, so every loop is bounded by a count or a
//! size that is checked before anything is allocated for it.

use crate::config::{get_varint, put_varint};
use std::sync::OnceLock;

pub(crate) const STREAM_CONTROL: u64 = 0x00;
pub(crate) const STREAM_PUSH: u64 = 0x01;
pub(crate) const STREAM_QPACK_ENCODER: u64 = 0x02;
pub(crate) const STREAM_QPACK_DECODER: u64 = 0x03;

pub(crate) const FRAME_DATA: u64 = 0x00;
pub(crate) const FRAME_HEADERS: u64 = 0x01;
pub(crate) const FRAME_CANCEL_PUSH: u64 = 0x03;
pub(crate) const FRAME_SETTINGS: u64 = 0x04;
pub(crate) const FRAME_PUSH_PROMISE: u64 = 0x05;
pub(crate) const FRAME_GOAWAY: u64 = 0x07;
pub(crate) const FRAME_MAX_PUSH_ID: u64 = 0x0d;

const SETTING_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const SETTING_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
const SETTING_QPACK_BLOCKED_STREAMS: u64 = 0x07;

pub(crate) const H3_NO_ERROR: u32 = 0x100;
pub(crate) const H3_GENERAL_PROTOCOL_ERROR: u32 = 0x101;
pub(crate) const H3_STREAM_CREATION_ERROR: u32 = 0x103;
pub(crate) const H3_CLOSED_CRITICAL_STREAM: u32 = 0x104;
pub(crate) const H3_FRAME_UNEXPECTED: u32 = 0x105;
pub(crate) const H3_FRAME_ERROR: u32 = 0x106;
pub(crate) const H3_EXCESSIVE_LOAD: u32 = 0x107;
pub(crate) const H3_SETTINGS_ERROR: u32 = 0x109;
pub(crate) const H3_MISSING_SETTINGS: u32 = 0x10a;
pub(crate) const H3_REQUEST_REJECTED: u32 = 0x10b;
pub(crate) const H3_REQUEST_INCOMPLETE: u32 = 0x10d;
pub(crate) const H3_MESSAGE_ERROR: u32 = 0x10e;
pub(crate) const QPACK_DECOMPRESSION_FAILED: u32 = 0x200;

/// The most field lines a field section may hold.
pub(crate) const MAX_FIELDS: usize = 64;

/// The most a field section may come to once decoded: the bytes of every name and
/// value. It is also the size of the largest HEADERS frame that is read, and what the
/// SETTINGS frame announces.
pub(crate) const MAX_FIELD_SECTION: usize = 16 << 10;

/// What went wrong with something a peer sent, by what RFC 9114 says is to be done
/// about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    /// The connection is closed with this error code.
    Connection(u32),
    /// The stream is reset with this error code; the connection goes on.
    Stream(u32),
}

/// The bytes that open a control stream: the stream type and a SETTINGS frame that
/// allows no dynamic table and no blocked streams, and names [`MAX_FIELD_SECTION`].
pub(crate) fn control_stream_preface() -> Vec<u8> {
    let mut settings = Vec::with_capacity(8);
    put_varint(&mut settings, SETTING_QPACK_MAX_TABLE_CAPACITY);
    put_varint(&mut settings, 0);
    put_varint(&mut settings, SETTING_MAX_FIELD_SECTION_SIZE);
    put_varint(&mut settings, MAX_FIELD_SECTION as u64);
    put_varint(&mut settings, SETTING_QPACK_BLOCKED_STREAMS);
    put_varint(&mut settings, 0);
    let mut out = Vec::with_capacity(4 + settings.len());
    put_varint(&mut out, STREAM_CONTROL);
    put_varint(&mut out, FRAME_SETTINGS);
    put_varint(&mut out, settings.len() as u64);
    out.extend_from_slice(&settings);
    out
}

/// A GOAWAY frame that names the first request stream the sender will not serve.
pub(crate) fn goaway_frame(stream_id: u64) -> Vec<u8> {
    let mut id = Vec::with_capacity(8);
    put_varint(&mut id, stream_id);
    let mut out = Vec::with_capacity(2 + id.len());
    put_varint(&mut out, FRAME_GOAWAY);
    put_varint(&mut out, id.len() as u64);
    out.extend_from_slice(&id);
    out
}

/// The header of a frame: its type and the length of its payload.
pub(crate) fn frame_header(frame_type: u64, len: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    put_varint(&mut out, frame_type);
    put_varint(&mut out, len);
    out
}

/// Whether a frame of this type may come on a request stream. The types HTTP/2 used
/// for things HTTP/3 has no frame for, and the frames of the control stream, may not
/// (RFC 9114 sections 7.2 and 7.2.8); an unknown type is skipped.
pub(crate) fn allowed_on_request_stream(frame_type: u64) -> bool {
    !matches!(
        frame_type,
        0x02 | 0x06
            | 0x08
            | 0x09
            | FRAME_CANCEL_PUSH
            | FRAME_SETTINGS
            | FRAME_PUSH_PROMISE
            | FRAME_GOAWAY
            | FRAME_MAX_PUSH_ID
    )
}

/// Checks the payload of a peer's SETTINGS frame: identifiers and values are
/// integers, none comes twice, and none is one HTTP/2 used (RFC 9114 section 7.2.4.1).
pub(crate) fn check_settings(mut payload: &[u8]) -> Result<(), Fault> {
    let mut seen: Vec<u64> = Vec::new();
    while !payload.is_empty() {
        let (id, used) = get_varint(payload).ok_or(Fault::Connection(H3_FRAME_ERROR))?;
        payload = &payload[used..];
        let (_, used) = get_varint(payload).ok_or(Fault::Connection(H3_FRAME_ERROR))?;
        payload = &payload[used..];
        if matches!(id, 0x00 | 0x02..=0x05) || seen.contains(&id) {
            return Err(Fault::Connection(H3_SETTINGS_ERROR));
        }
        // The payload is bounded by its reader, and with it this list.
        seen.push(id);
    }
    Ok(())
}

// ---------- QPACK ----------

/// One field line: a name and a value.
pub(crate) type Field = (String, String);

fn put_prefixed(out: &mut Vec<u8>, pattern: u8, prefix_bits: u8, mut value: u64) {
    let max = (1u64 << prefix_bits) - 1;
    if value < max {
        out.push(pattern | value as u8);
        return;
    }
    out.push(pattern | max as u8);
    value -= max;
    while value >= 128 {
        out.push((value & 0x7f) as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// An integer with a prefix of `prefix_bits` bits (RFC 7541 section 5.1), and how
/// many bytes it took. Integers above 2^32 are no length or index of anything here.
fn get_prefixed(buf: &[u8], prefix_bits: u8) -> Option<(u64, usize)> {
    let max = (1u64 << prefix_bits) - 1;
    let first = u64::from(*buf.first()?) & max;
    if first < max {
        return Some((first, 1));
    }
    let mut value = first;
    for (index, byte) in buf[1..].iter().enumerate() {
        if index >= 5 {
            return None;
        }
        value += u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            return (value <= u64::from(u32::MAX)).then_some((value, index + 2));
        }
    }
    None
}

/// What is left of the budget of a field section while it is decoded.
struct Budget {
    fields: usize,
    bytes: usize,
}

impl Budget {
    fn take(&mut self, bytes: usize) -> Result<(), Fault> {
        self.bytes = self
            .bytes
            .checked_sub(bytes)
            .ok_or(Fault::Stream(H3_EXCESSIVE_LOAD))?;
        Ok(())
    }
}

/// A string literal whose length has a prefix of `prefix_bits` bits and whose Huffman
/// flag is the bit above the prefix. The budget is charged before the string is
/// decoded or copied.
fn get_string(buf: &[u8], prefix_bits: u8, budget: &mut Budget) -> Result<(String, usize), Fault> {
    let failed = Fault::Connection(QPACK_DECOMPRESSION_FAILED);
    let huffman = buf.first().ok_or(failed)? & (1 << prefix_bits) != 0;
    let (len, used) = get_prefixed(buf, prefix_bits).ok_or(failed)?;
    let end = used.checked_add(len as usize).ok_or(failed)?;
    let raw = buf.get(used..end).ok_or(failed)?;
    let bytes = if huffman {
        huffman_decode(raw, budget)?
    } else {
        budget.take(raw.len())?;
        raw.to_vec()
    };
    // A field that is not text is no field of a request this server answers.
    let text = String::from_utf8(bytes).map_err(|_| Fault::Stream(H3_MESSAGE_ERROR))?;
    Ok((text, end))
}

/// Decodes a field section that uses the static table and literals only.
///
/// With no dynamic table the Required Insert Count is zero, and then the sign and the
/// Delta Base are zero as well (RFC 9204 section 4.5.1). At most [`MAX_FIELDS`] field
/// lines and [`MAX_FIELD_SECTION`] decoded bytes are taken, counted before they are
/// stored: an index into the static table is one byte that stands for seventy.
pub(crate) fn decode_field_section(buf: &[u8]) -> Result<Vec<Field>, Fault> {
    let failed = Fault::Connection(QPACK_DECOMPRESSION_FAILED);
    let (required_insert_count, used) = get_prefixed(buf, 8).ok_or(failed)?;
    let base = *buf.get(used).ok_or(failed)?;
    let (delta_base, base_len) = get_prefixed(&buf[used..], 7).ok_or(failed)?;
    if required_insert_count != 0 || base & 0x80 != 0 || delta_base != 0 {
        return Err(failed);
    }
    let mut rest = &buf[used + base_len..];
    let mut budget = Budget {
        fields: MAX_FIELDS,
        bytes: MAX_FIELD_SECTION,
    };
    let mut fields = Vec::new();
    while let Some(&first) = rest.first() {
        budget.fields = budget
            .fields
            .checked_sub(1)
            .ok_or(Fault::Stream(H3_EXCESSIVE_LOAD))?;
        let field = if first & 0x80 != 0 {
            // Indexed field line: 1 T index(6+).
            let (index, used) = get_prefixed(rest, 6).ok_or(failed)?;
            rest = &rest[used..];
            let (name, value) = static_entry(first & 0x40 != 0, index).ok_or(failed)?;
            budget.take(name.len() + value.len())?;
            (name.to_owned(), value.to_owned())
        } else if first & 0x40 != 0 {
            // Literal field line with name reference: 0 1 N T index(4+), value.
            let (index, used) = get_prefixed(rest, 4).ok_or(failed)?;
            rest = &rest[used..];
            let (name, _) = static_entry(first & 0x10 != 0, index).ok_or(failed)?;
            budget.take(name.len())?;
            let (value, used) = get_string(rest, 7, &mut budget)?;
            rest = &rest[used..];
            (name.to_owned(), value)
        } else if first & 0x20 != 0 {
            // Literal field line with literal name: 0 0 1 N H length(3+), name, value.
            let (name, used) = get_string(rest, 3, &mut budget)?;
            rest = &rest[used..];
            let (value, used) = get_string(rest, 7, &mut budget)?;
            rest = &rest[used..];
            (name, value)
        } else {
            // The two forms that count from the base refer to the dynamic table.
            return Err(failed);
        };
        fields.push(field);
    }
    Ok(fields)
}

fn static_entry(is_static: bool, index: u64) -> Option<(&'static str, &'static str)> {
    if !is_static {
        return None;
    }
    STATIC_TABLE.get(usize::try_from(index).ok()?).copied()
}

/// Encodes a field section: the two zero bytes of a section without dynamic table,
/// then each field as an index into the static table where name and value are there,
/// as a name reference where the name is, and as a literal otherwise. No Huffman
/// coding.
pub(crate) fn encode_field_section(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut out = vec![0, 0];
    for (name, value) in fields {
        let named = STATIC_TABLE
            .iter()
            .position(|(n, v)| n == name && v == value)
            .map(|index| (index, true))
            .or_else(|| {
                STATIC_TABLE
                    .iter()
                    .position(|(n, _)| n == name)
                    .map(|index| (index, false))
            });
        match named {
            Some((index, true)) => put_prefixed(&mut out, 0xc0, 6, index as u64),
            Some((index, false)) => {
                put_prefixed(&mut out, 0x50, 4, index as u64);
                put_prefixed(&mut out, 0x00, 7, value.len() as u64);
                out.extend_from_slice(value.as_bytes());
            }
            None => {
                put_prefixed(&mut out, 0x20, 3, name.len() as u64);
                out.extend_from_slice(name.as_bytes());
                put_prefixed(&mut out, 0x00, 7, value.len() as u64);
                out.extend_from_slice(value.as_bytes());
            }
        }
    }
    out
}

/// A HEADERS frame with `fields`.
pub(crate) fn headers_frame(fields: &[(&str, &str)]) -> Vec<u8> {
    let section = encode_field_section(fields);
    let mut out = frame_header(FRAME_HEADERS, section.len() as u64);
    out.extend_from_slice(&section);
    out
}

// ---------- requests and responses ----------

/// A request, as far as this server looks at one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Request {
    pub(crate) method: String,
    /// Empty for CONNECT, which has none.
    pub(crate) path: String,
    pub(crate) authority: Option<String>,
    pub(crate) content_length: Option<u64>,
}

fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// A field value has no NUL, carriage return or line feed (RFC 9114 section 4.2).
fn is_field_value(value: &str) -> bool {
    !value.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n'))
}

/// Makes a request of the fields of a HEADERS frame, or says that the message is
/// malformed (RFC 9114 sections 4.1.2, 4.2 and 4.3.1): the pseudo-header fields come
/// first, each at most once and no unknown one; a request other than CONNECT has
/// `:method`, `:scheme` and a `:path` that is not empty, CONNECT has `:method` and
/// `:authority` alone; names are lower-case tokens; no field of the kind that spoke
/// about an HTTP/1.1 connection; an authority where the scheme has one, and the same
/// one in `host`; one content length.
pub(crate) fn parse_request(fields: &[Field]) -> Result<Request, Fault> {
    let malformed = Fault::Stream(H3_MESSAGE_ERROR);
    let (mut method, mut scheme, mut path, mut authority) = (None, None, None, None);
    let (mut host, mut content_length) = (None, None);
    let mut regular = false;
    for (name, value) in fields {
        if !is_field_value(value) {
            return Err(malformed);
        }
        if let Some(pseudo) = name.strip_prefix(':') {
            let slot = match pseudo {
                "method" => &mut method,
                "scheme" => &mut scheme,
                "path" => &mut path,
                "authority" => &mut authority,
                _ => return Err(malformed),
            };
            if regular || slot.replace(value.as_str()).is_some() {
                return Err(malformed);
            }
            continue;
        }
        regular = true;
        if !is_token(name) {
            return Err(malformed);
        }
        match name.as_str() {
            "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade" => {
                return Err(malformed);
            }
            "te" if value != "trailers" => return Err(malformed),
            "host" => {
                if host.replace(value.as_str()).is_some() {
                    return Err(malformed);
                }
            }
            "content-length" => {
                let length = value
                    .bytes()
                    .all(|b| b.is_ascii_digit())
                    .then(|| value.parse::<u64>().ok())
                    .flatten()
                    .ok_or(malformed)?;
                if content_length.replace(length).is_some_and(|l| l != length) {
                    return Err(malformed);
                }
            }
            _ => {}
        }
    }
    let method = method.filter(|m| is_token_any_case(m)).ok_or(malformed)?;
    if method == "CONNECT" {
        if scheme.is_some() || path.is_some() || authority.is_none_or(str::is_empty) {
            return Err(malformed);
        }
    } else {
        let scheme = scheme.filter(|s| !s.is_empty()).ok_or(malformed)?;
        if path.is_none_or(str::is_empty) {
            return Err(malformed);
        }
        if matches!(scheme, "http" | "https") {
            match (authority, host) {
                (None, None) | (Some(""), _) | (_, Some("")) => return Err(malformed),
                (Some(authority), Some(host)) if authority != host => return Err(malformed),
                _ => {}
            }
        }
    }
    Ok(Request {
        method: method.to_owned(),
        path: path.unwrap_or("").to_owned(),
        authority: authority.or(host).map(str::to_owned),
        content_length,
    })
}

fn is_token_any_case(name: &str) -> bool {
    is_token(&name.to_ascii_lowercase())
}

/// The status of a response from the fields of its HEADERS frame.
pub(crate) fn parse_status(fields: &[Field]) -> Option<u16> {
    let (name, value) = fields.first()?;
    (name == ":status" && value.len() == 3)
        .then(|| value.parse().ok())
        .flatten()
}

// ---------- RFC 9204 appendix A: the static table ----------

const STATIC_TABLE: [(&str, &str); 99] = [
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
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains",
    ),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ),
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
    (
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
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

// ---------- RFC 7541 appendix B: the Huffman code ----------

/// One node of the code tree: where a zero and a one lead (zero for nowhere, the
/// root is never led to), and the byte a leaf stands for.
#[derive(Clone, Copy, Default)]
struct HuffmanNode {
    next: [u16; 2],
    symbol: Option<u8>,
}

fn huffman_tree() -> &'static [HuffmanNode] {
    static TREE: OnceLock<Vec<HuffmanNode>> = OnceLock::new();
    TREE.get_or_init(|| {
        let mut nodes = vec![HuffmanNode::default()];
        for (symbol, &(code, bits)) in HUFFMAN_TABLE.iter().enumerate() {
            let mut at = 0usize;
            for shift in (0..bits).rev() {
                let bit = (code >> shift & 1) as usize;
                if nodes[at].next[bit] == 0 {
                    nodes[at].next[bit] = nodes.len() as u16;
                    nodes.push(HuffmanNode::default());
                }
                at = usize::from(nodes[at].next[bit]);
            }
            nodes[at].symbol = Some(symbol as u8);
        }
        nodes
    })
}

/// Decodes a Huffman-coded string, charging the budget byte by byte as the output
/// grows. The padding is at most seven bits, all ones; the code of the end of the
/// string is in no string (RFC 7541 section 5.2).
fn huffman_decode(input: &[u8], budget: &mut Budget) -> Result<Vec<u8>, Fault> {
    let failed = Fault::Connection(QPACK_DECOMPRESSION_FAILED);
    let tree = huffman_tree();
    let mut out = Vec::new();
    let (mut at, mut pending_bits, mut pending_ones) = (0usize, 0u8, true);
    for byte in input {
        for shift in (0..8).rev() {
            let bit = usize::from(byte >> shift & 1);
            at = usize::from(tree[at].next[bit]);
            if at == 0 {
                return Err(failed);
            }
            pending_bits += 1;
            pending_ones &= bit == 1;
            if let Some(symbol) = tree[at].symbol {
                budget.take(1)?;
                out.push(symbol);
                (at, pending_bits, pending_ones) = (0, 0, true);
            }
        }
    }
    if at != 0 && (!pending_ones || pending_bits > 7) {
        return Err(failed);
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
#[path = "../../tests/unit/h3_codec.rs"]
mod tests;
