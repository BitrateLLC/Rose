// SPDX-License-Identifier: GPL-3.0-or-later
//
// XPadding generation and validation adapted from Xray-core
// (transport/internet/splithttp/xpadding.go).

use crate::config::{
    cookie_value, extract_query_from_url_str, header_str, query_param, Placement, RangeConfig,
    ServerConfig,
};
use crate::{Error, Result};
use http::{HeaderMap, HeaderName, HeaderValue, Request};

const CHARSET_BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const AVG_HUFFMAN_BYTES_PER_CHAR_BASE62: f64 = 0.8;
const VALIDATION_TOLERANCE: i32 = 2;

/// RFC 7541 Appendix B HPACK/QPACK static Huffman code bit lengths (0..=255).
const HUFFMAN_BIT_LEN: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

/// XPadding generation and length-validation method.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PaddingMethod {
    /// Repeats `'X'` (8-bit HPACK/QPACK Huffman code, invariant wire length).
    #[default]
    RepeatX,
    /// Random Base62 token adjusted to match target HPACK Huffman encoded byte length.
    Tokenish,
}

impl PaddingMethod {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "" | "repeat-x" => Ok(Self::RepeatX),
            "tokenish" => Ok(Self::Tokenish),
            other => Err(Error::InvalidConfig(format!(
                "unknown padding method: {other}"
            ))),
        }
    }
}

/// Computes the exact HPACK/QPACK Huffman encoded byte length (RFC 7541 Appendix B).
pub fn huffman_encode_len(s: &str) -> usize {
    let bits: usize = s
        .as_bytes()
        .iter()
        .map(|&b| usize::from(HUFFMAN_BIT_LEN[b as usize]))
        .sum();
    bits.div_ceil(8)
}

fn rand_string_from_base62(n: usize) -> Option<String> {
    if n == 0 {
        return Some(String::new());
    }
    let m = CHARSET_BASE62.len();
    let limit = (256 - (256 % m)) as u8;
    let mut result = Vec::with_capacity(n);
    let mut buf = [0u8; 256];
    while result.len() < n {
        getrandom::getrandom(&mut buf).ok()?;
        for &rb in &buf {
            if rb >= limit {
                continue;
            }
            result.push(CHARSET_BASE62[usize::from(rb) % m]);
            if result.len() == n {
                break;
            }
        }
    }
    String::from_utf8(result).ok()
}

pub fn generate_tokenish_padding_base62(target_huffman_bytes: usize) -> String {
    let initial = ((target_huffman_bytes as f64) / AVG_HUFFMAN_BYTES_PER_CHAR_BASE62)
        .ceil()
        .max(1.0) as usize;
    let Some(mut s) = rand_string_from_base62(initial) else {
        return String::new();
    };
    let target = target_huffman_bytes as i32;
    let mut adjust_char = 'X';
    for _ in 0..150 {
        let current = huffman_encode_len(&s) as i32;
        let diff = current - target;
        if diff.abs() <= VALIDATION_TOLERANCE {
            return s;
        }
        if diff < 0 {
            s.push(adjust_char);
            adjust_char = if adjust_char == 'X' { 'Z' } else { 'X' };
        } else {
            if s.len() <= 1 {
                return s;
            }
            s.pop();
        }
    }
    s
}

pub fn generate_padding(method: PaddingMethod, length: usize) -> String {
    if length == 0 {
        return String::new();
    }
    match method {
        PaddingMethod::RepeatX => "X".repeat(length),
        PaddingMethod::Tokenish => {
            let value = generate_tokenish_padding_base62(length);
            if value.is_empty() {
                "X".repeat(length)
            } else {
                value
            }
        }
    }
}

pub(crate) fn extract_x_padding<B>(req: &Request<B>, config: &ServerConfig) -> (String, &'static str) {
    if !config.x_padding_obfs_mode {
        if let Some(referer) = req
            .headers()
            .get(http::header::REFERER)
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.is_empty())
        {
            if let Some(value) = extract_query_from_url_str(referer, "x_padding") {
                return (value, "queryInHeader=Referer");
            }
            return (String::new(), "queryInHeader=Referer");
        }
        let value = query_param(req.uri(), "x_padding").unwrap_or_default();
        return (value, "query");
    }

    let key = &config.x_padding_key;
    let header = &config.x_padding_header;

    if !key.is_empty() {
        if let Some(value) = cookie_value(req.headers(), key).filter(|v| !v.is_empty()) {
            return (value, "cookie");
        }
    }

    if !header.is_empty() {
        if let Some(header_val) = header_str(req.headers(), header).filter(|v| !v.is_empty()) {
            if config.x_padding_placement == Placement::Header {
                return (header_val, "header");
            }
            if let Some(value) = extract_query_from_url_str(&header_val, key) {
                return (value, "queryInHeader");
            }
        }
    }

    if !key.is_empty() {
        if let Some(value) = query_param(req.uri(), key).filter(|v| !v.is_empty()) {
            return (value, "query");
        }
    }

    (String::new(), "none")
}

pub(crate) fn is_padding_valid(
    padding_value: &str,
    range: RangeConfig,
    method: PaddingMethod,
) -> bool {
    if padding_value.is_empty() {
        return false;
    }
    match method {
        PaddingMethod::RepeatX => {
            let n = padding_value.len() as i32;
            n >= range.from && n <= range.to
        }
        PaddingMethod::Tokenish => {
            let n = huffman_encode_len(padding_value) as i32;
            let from = (range.from - VALIDATION_TOLERANCE).max(0);
            let to = range.to + VALIDATION_TOLERANCE;
            n >= from && n <= to
        }
    }
}

pub(crate) fn apply_x_padding_to_response(headers: &mut HeaderMap, config: &ServerConfig) {
    let length = config.normalized_x_padding_bytes().rand().max(0) as usize;
    if length == 0 {
        return;
    }
    let (placement, header_name, key, method) = if config.x_padding_obfs_mode {
        (
            config.x_padding_placement,
            config.x_padding_header.as_str(),
            config.x_padding_key.as_str(),
            config.x_padding_method,
        )
    } else {
        (Placement::Header, "X-Padding", "x_padding", PaddingMethod::RepeatX)
    };
    let padding_value = generate_padding(method, length);
    if padding_value.is_empty() {
        return;
    }
    match placement {
        Placement::Header => {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(header_name.as_bytes()),
                HeaderValue::from_str(&padding_value),
            ) {
                headers.insert(name, val);
            }
        }
        Placement::QueryInHeader => {
            let formatted = format!("?{key}={padding_value}");
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(header_name.as_bytes()),
                HeaderValue::from_str(&formatted),
            ) {
                headers.insert(name, val);
            }
        }
        Placement::Cookie => {
            if !key.is_empty() {
                let cookie = format!("{key}={padding_value}; Path=/");
                if let Ok(val) = HeaderValue::from_str(&cookie) {
                    headers.append(http::header::SET_COOKIE, val);
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
#[path = "../tests/unit/xpadding.rs"]
mod tests;
