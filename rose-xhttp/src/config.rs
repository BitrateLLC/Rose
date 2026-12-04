// SPDX-License-Identifier: GPL-3.0-or-later
//
// Configuration and request metadata extraction adapted from Xray-core
// (transport/internet/splithttp/config.go).

use crate::xpadding::PaddingMethod;
use crate::{Error, Result};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Uri};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// Inclusive integer range `[from, to]`, matching Xray-core `RangeConfig`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RangeConfig {
    pub from: i32,
    pub to: i32,
}

impl RangeConfig {
    pub const fn new(from: i32, to: i32) -> Self {
        Self { from, to }
    }

    pub const fn fixed(value: i32) -> Self {
        Self {
            from: value,
            to: value,
        }
    }

    pub(crate) fn rand(&self) -> i32 {
        if self.to <= self.from {
            return self.from;
        }
        let span = (self.to as i64 - self.from as i64 + 1) as u64;
        let mut raw = [0u8; 8];
        let _ = getrandom::fill(&mut raw);
        let value = u64::from_le_bytes(raw) % span;
        (self.from as i64 + value as i64) as i32
    }
}

/// Server-allowed XHTTP mode.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum XhttpMode {
    /// Accepts `stream-one`, `stream-up`, and `packet-up`.
    #[default]
    Auto,
    /// Only allows `packet-up` (`GET` + sequenced uplink requests).
    PacketUp,
    /// Only allows `stream-up` (`GET` + unsequenced streaming uplink) and `stream-one`.
    StreamUp,
    /// Only allows `stream-one` (single full-duplex streaming request without session ID).
    StreamOne,
}

impl XhttpMode {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "" | "auto" => Ok(Self::Auto),
            "packet-up" => Ok(Self::PacketUp),
            "stream-up" => Ok(Self::StreamUp),
            "stream-one" => Ok(Self::StreamOne),
            other => Err(Error::InvalidConfig(format!("unknown mode: {other}"))),
        }
    }

    pub(crate) fn allows_stream_one(self) -> bool {
        matches!(self, Self::Auto | Self::StreamOne | Self::StreamUp)
    }

    pub(crate) fn allows_stream_up(self) -> bool {
        matches!(self, Self::Auto | Self::StreamUp)
    }

    pub(crate) fn allows_packet_up(self) -> bool {
        matches!(self, Self::Auto | Self::PacketUp)
    }
}

/// Wire placement for session ID, packet sequence, padding, or uplink payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Placement {
    Path,
    Query,
    Header,
    Cookie,
    QueryInHeader,
    Body,
    Auto,
}

impl Placement {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "path" => Ok(Self::Path),
            "query" => Ok(Self::Query),
            "header" => Ok(Self::Header),
            "cookie" => Ok(Self::Cookie),
            "queryInHeader" => Ok(Self::QueryInHeader),
            "body" => Ok(Self::Body),
            "auto" => Ok(Self::Auto),
            other => Err(Error::InvalidConfig(format!("unknown placement: {other}"))),
        }
    }
}

/// Configuration for [`crate::XhttpServer`].
#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// Bind address used by `XhttpServer::run()` (e.g. `"127.0.0.1:8080"`).
    pub listen: String,
    /// Expected `Host` header (optional; empty disables host validation).
    pub host: String,
    /// Request URL path prefix (defaults to `"/"`).
    pub path: String,
    /// Allowed XHTTP mode (`Auto`, `PacketUp`, `StreamUp`, `StreamOne`).
    pub mode: XhttpMode,
    /// Allowed/generated XPadding byte range (default `100..=1000`).
    pub x_padding_bytes: RangeConfig,
    /// Enables custom XPadding placement/key/header/method obfuscation mode.
    pub x_padding_obfs_mode: bool,
    /// Key used for cookie/query/queryInHeader padding when `x_padding_obfs_mode` is true.
    pub x_padding_key: String,
    /// Header name used for header/queryInHeader padding when `x_padding_obfs_mode` is true.
    pub x_padding_header: String,
    /// Placement used when `x_padding_obfs_mode` is true.
    pub x_padding_placement: Placement,
    /// Padding generator & validator method (`RepeatX` or `Tokenish`).
    pub x_padding_method: PaddingMethod,
    /// Suppresses `Content-Type: text/event-stream` on downstream responses.
    pub no_sse_header: bool,
    /// Maximum payload bytes allowed per `packet-up` request (default `1_000_000`).
    pub sc_max_each_post_bytes: RangeConfig,
    /// Maximum out-of-order packets buffered per session (default `30`).
    pub sc_max_buffered_posts: usize,
    /// Periodic keepalive `'X'` write interval (seconds) on `stream-up` responses (default `20..=80`; set `to = 0` to disable).
    pub sc_stream_up_server_secs: RangeConfig,
    /// Placement of `sessionId` (default `Placement::Path`).
    pub session_id_placement: Placement,
    /// Key for `sessionId` when not placed in path (defaults: `X-Session` / `x_session`).
    pub session_id_key: String,
    /// Placement of `seq` (default `Placement::Path`).
    pub seq_placement: Placement,
    /// Key for `seq` when not placed in path (defaults: `X-Seq` / `x_seq`).
    pub seq_key: String,
    /// Placement of `packet-up` uplink payload (default `Placement::Body`).
    pub uplink_data_placement: Placement,
    /// Prefix key for header (`<key>-0`) or cookie (`<key>_0`) uplink data chunks.
    pub uplink_data_key: String,
    /// Maximum HTTP request header bytes accepted by the server (default `8192`).
    pub server_max_header_bytes: usize,
    /// HTTP/1.1 header read timeout (default `4s`).
    pub read_header_timeout: Duration,
    /// Idle TTL for half-open sessions before `GET` arrives (default `30s`).
    pub session_ttl: Duration,
    /// Maximum concurrent pending/active sessions tracked in memory (default `4096`).
    pub max_sessions: usize,
    /// Maximum byte length allowed for `session_id` (default `128`).
    pub max_session_id_len: usize,
    /// Header names whose presence authorizes trusting `X-Forwarded-For` for peer IP.
    pub trusted_x_forwarded_for: Vec<String>,
    /// Optional trusted reverse-proxy CIDRs / IPs allowed to supply forwarding headers.
    pub trusted_proxies: Vec<String>,
    /// Optional concurrent TCP connection cap for `run` / `run_listener`.
    pub max_connections: Option<usize>,
    /// Optional built-in pure-Rust TLS 1.3 inbound termination (`rose_core::tls`).
    #[cfg(feature = "tls")]
    pub tls: Option<rose_core::TlsConfig>,
    /// Optional built-in XTLS/REALITY inbound termination (`rose_core::reality`).
    #[cfg(feature = "tls")]
    pub reality: Option<rose_core::RealityConfig>,
    /// Optional timeout applied to the built-in TLS 1.3 / REALITY server handshake (default: `10s`).
    #[cfg(feature = "tls")]
    pub handshake_timeout: Option<Duration>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self::new("127.0.0.1:8080")
    }
}

impl ServerConfig {
    pub fn new(listen: impl Into<String>) -> Self {
        Self {
            listen: listen.into(),
            host: String::new(),
            path: "/".to_owned(),
            mode: XhttpMode::Auto,
            x_padding_bytes: RangeConfig::new(100, 1000),
            x_padding_obfs_mode: false,
            x_padding_key: "x_padding".to_owned(),
            x_padding_header: "X-Padding".to_owned(),
            x_padding_placement: Placement::Header,
            x_padding_method: PaddingMethod::RepeatX,
            no_sse_header: false,
            sc_max_each_post_bytes: RangeConfig::fixed(1_000_000),
            sc_max_buffered_posts: 30,
            sc_stream_up_server_secs: RangeConfig::new(20, 80),
            session_id_placement: Placement::Path,
            session_id_key: String::new(),
            seq_placement: Placement::Path,
            seq_key: String::new(),
            uplink_data_placement: Placement::Body,
            uplink_data_key: String::new(),
            server_max_header_bytes: 8192,
            read_header_timeout: Duration::from_secs(4),
            session_ttl: Duration::from_secs(30),
            max_sessions: 4096,
            max_session_id_len: 128,
            trusted_x_forwarded_for: Vec::new(),
            trusted_proxies: Vec::new(),
            max_connections: None,
            #[cfg(feature = "tls")]
            tls: None,
            #[cfg(feature = "tls")]
            reality: None,
            #[cfg(feature = "tls")]
            handshake_timeout: Some(Duration::from_secs(10)),
        }
    }

    #[cfg(feature = "tls")]
    pub fn with_tls(mut self, tls: rose_core::TlsConfig) -> Self {
        self.tls = Some(tls);
        self.reality = None;
        self
    }

    #[cfg(feature = "tls")]
    pub fn with_reality(mut self, reality: rose_core::RealityConfig) -> Self {
        self.reality = Some(reality);
        self.tls = None;
        self
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.x_padding_bytes.from < 0 || self.x_padding_bytes.to < self.x_padding_bytes.from {
            return Err(Error::InvalidConfig(
                "invalid x_padding_bytes range".to_owned(),
            ));
        }
        if !matches!(
            self.session_id_placement,
            Placement::Path | Placement::Query | Placement::Header | Placement::Cookie
        ) {
            return Err(Error::InvalidConfig(
                "session_id_placement must be path, query, header, or cookie".to_owned(),
            ));
        }
        if !matches!(
            self.seq_placement,
            Placement::Path | Placement::Query | Placement::Header | Placement::Cookie
        ) {
            return Err(Error::InvalidConfig(
                "seq_placement must be path, query, header, or cookie".to_owned(),
            ));
        }
        if !matches!(
            self.uplink_data_placement,
            Placement::Body | Placement::Header | Placement::Cookie | Placement::Auto
        ) {
            return Err(Error::InvalidConfig(
                "uplink_data_placement must be body, header, cookie, or auto".to_owned(),
            ));
        }
        if self.x_padding_obfs_mode
            && !matches!(
                self.x_padding_placement,
                Placement::Header | Placement::QueryInHeader | Placement::Cookie | Placement::Query
            )
        {
            return Err(Error::InvalidConfig(
                "x_padding_placement must be header, queryInHeader, cookie, or query".to_owned(),
            ));
        }
        if self.max_connections == Some(0) {
            return Err(Error::InvalidConfig(
                "max_connections must be at least 1".to_owned(),
            ));
        }
        for proxy in &self.trusted_proxies {
            parse_proxy_cidr(proxy).map_err(Error::InvalidConfig)?;
        }
        #[cfg(feature = "tls")]
        {
            if self.tls.is_some() && self.reality.is_some() {
                return Err(Error::InvalidConfig(
                    "tls and reality cannot be enabled simultaneously".to_owned(),
                ));
            }
            if let Some(tls_cfg) = &self.tls {
                tls_cfg.validate()?;
            }
            if let Some(reality_cfg) = &self.reality {
                reality_cfg.validate()?;
            }
        }
        Ok(())
    }

    pub fn normalized_path(&self) -> String {
        let base = self.path.split('?').next().unwrap_or("");
        let mut path = if base.is_empty() || !base.starts_with('/') {
            format!("/{base}")
        } else {
            base.to_owned()
        };
        if (self.session_id_placement == Placement::Path || self.seq_placement == Placement::Path)
            && !path.ends_with('/')
        {
            path.push('/');
        }
        path
    }

    pub(crate) fn normalized_x_padding_bytes(&self) -> RangeConfig {
        if self.x_padding_bytes.to <= 0 {
            RangeConfig::new(100, 1000)
        } else {
            self.x_padding_bytes
        }
    }

    pub(crate) fn normalized_max_each_post_bytes(&self) -> usize {
        if self.sc_max_each_post_bytes.to <= 0 {
            1_000_000
        } else {
            self.sc_max_each_post_bytes.to as usize
        }
    }

    pub(crate) fn normalized_max_buffered_posts(&self) -> usize {
        if self.sc_max_buffered_posts == 0 {
            30
        } else {
            self.sc_max_buffered_posts
        }
    }

    pub(crate) fn normalized_server_max_header_bytes(&self) -> usize {
        if self.server_max_header_bytes == 0 {
            8192
        } else {
            self.server_max_header_bytes
        }
    }

    pub(crate) fn normalized_session_key(&self) -> &str {
        if !self.session_id_key.is_empty() {
            return &self.session_id_key;
        }
        match self.session_id_placement {
            Placement::Header => "X-Session",
            Placement::Cookie | Placement::Query => "x_session",
            _ => "",
        }
    }

    pub(crate) fn normalized_seq_key(&self) -> &str {
        if !self.seq_key.is_empty() {
            return &self.seq_key;
        }
        match self.seq_placement {
            Placement::Header => "X-Seq",
            Placement::Cookie | Placement::Query => "x_seq",
            _ => "",
        }
    }

    pub(crate) fn uses_cookie_placement(&self) -> bool {
        self.session_id_placement == Placement::Cookie
            || self.seq_placement == Placement::Cookie
            || (self.x_padding_obfs_mode && self.x_padding_placement == Placement::Cookie)
            || self.uplink_data_placement == Placement::Cookie
    }

    pub(crate) fn write_cors_headers(
        &self,
        response_headers: &mut HeaderMap,
        method: &Method,
        request_headers: &HeaderMap,
    ) {
        let origin = request_headers
            .get(http::header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.is_empty());
        let allow_origin = origin
            .and_then(|o| HeaderValue::from_str(o).ok())
            .unwrap_or_else(|| HeaderValue::from_static("*"));
        response_headers.insert(http::header::ACCESS_CONTROL_ALLOW_ORIGIN, allow_origin);

        if self.uses_cookie_placement() {
            response_headers.insert(
                http::header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        }

        if method == Method::OPTIONS {
            let allow_methods = request_headers
                .get(http::header::ACCESS_CONTROL_REQUEST_METHOD)
                .filter(|v| !v.is_empty())
                .cloned()
                .unwrap_or_else(|| HeaderValue::from_static("*"));
            response_headers.insert(http::header::ACCESS_CONTROL_ALLOW_METHODS, allow_methods);

            let allow_headers = request_headers
                .get(http::header::ACCESS_CONTROL_REQUEST_HEADERS)
                .filter(|v| !v.is_empty())
                .cloned()
                .unwrap_or_else(|| HeaderValue::from_static("*"));
            response_headers.insert(http::header::ACCESS_CONTROL_ALLOW_HEADERS, allow_headers);
        }
    }

    pub(crate) fn extract_meta<B>(&self, req: &Request<B>, normalized_path: &str) -> (String, String) {
        let mut subpath: Vec<&str> = Vec::new();
        let mut path_index = 0usize;
        if self.session_id_placement == Placement::Path || self.seq_placement == Placement::Path {
            let rest = &req.uri().path()[normalized_path.len()..];
            subpath = rest.split('/').collect();
        }

        let session_key = self.normalized_session_key();
        let session_id = match self.session_id_placement {
            Placement::Path => {
                let value = subpath.get(path_index).copied().unwrap_or("");
                if path_index < subpath.len() {
                    path_index += 1;
                }
                value.to_owned()
            }
            Placement::Query => query_param(req.uri(), session_key).unwrap_or_default(),
            Placement::Header => header_str(req.headers(), session_key).unwrap_or_default(),
            Placement::Cookie => cookie_value(req.headers(), session_key).unwrap_or_default(),
            _ => String::new(),
        };

        let seq_key = self.normalized_seq_key();
        let seq_str = match self.seq_placement {
            Placement::Path => subpath.get(path_index).copied().unwrap_or("").to_owned(),
            Placement::Query => query_param(req.uri(), seq_key).unwrap_or_default(),
            Placement::Header => header_str(req.headers(), seq_key).unwrap_or_default(),
            Placement::Cookie => cookie_value(req.headers(), seq_key).unwrap_or_default(),
            _ => String::new(),
        };

        (session_id, seq_str)
    }
}

pub(crate) fn request_host<B>(req: &Request<B>) -> String {
    if let Some(host) = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
    {
        return host.to_owned();
    }
    if let Some(authority) = req.uri().authority() {
        return authority.as_str().to_owned();
    }
    String::new()
}

/// Case-insensitive HTTP host check matching Xray-core `internet.IsValidHTTPHost`.
pub(crate) fn is_valid_http_host(request: &str, expected: &str) -> bool {
    let r = request.to_ascii_lowercase();
    let c = expected.to_ascii_lowercase();
    if let Some(stripped) = strip_host_port(&r) {
        stripped == c
    } else {
        r == c
    }
}

fn strip_host_port(host: &str) -> Option<&str> {
    if let Some(rest) = host.strip_prefix('[') {
        let end = rest.find(']')?;
        let inner = &rest[..end];
        let after = &rest[end + 1..];
        if after.is_empty() || after.starts_with(':') {
            return Some(inner);
        }
        return None;
    }
    let idx = host.rfind(':')?;
    if host[..idx].contains(':') {
        return None;
    }
    Some(&host[..idx])
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum ProxyCidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl ProxyCidr {
    fn matches(&self, ip: IpAddr) -> bool {
        let canonical = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        match (*self, canonical) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            _ => false,
        }
    }
}

pub(crate) fn parse_proxy_cidr(spec: &str) -> std::result::Result<ProxyCidr, String> {
    let trimmed = spec.trim();
    let (ip_str, prefix_opt) = match trimmed.split_once('/') {
        Some((a, b)) => (a.trim(), Some(b.trim())),
        None => (trimmed, None),
    };
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|_| format!("invalid trusted proxy IP/CIDR '{spec}'"))?;
    match ip {
        IpAddr::V4(v4) => {
            let prefix: u32 = match prefix_opt {
                Some(p) => p
                    .parse()
                    .map_err(|_| format!("invalid IPv4 prefix in '{spec}'"))?,
                None => 32,
            };
            if prefix > 32 {
                return Err(format!("IPv4 prefix > 32 in '{spec}'"));
            }
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            Ok(ProxyCidr::V4 {
                network: u32::from(v4) & mask,
                mask,
            })
        }
        IpAddr::V6(v6) => {
            let prefix: u32 = match prefix_opt {
                Some(p) => p
                    .parse()
                    .map_err(|_| format!("invalid IPv6 prefix in '{spec}'"))?,
                None => 128,
            };
            if prefix > 128 {
                return Err(format!("IPv6 prefix > 128 in '{spec}'"));
            }
            // Normalize IPv4-mapped IPv6 CIDRs (e.g. `::ffff:10.0.0.0/104` or bare `::ffff:127.0.0.1`)
            // to IPv4 so `matches()` aligns with IPv4 canonicalization.
            if let Some(mapped) = v6.to_ipv4_mapped()
                && prefix >= 96
            {
                let v4_prefix = prefix - 96;
                let mask = if v4_prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - v4_prefix)
                };
                return Ok(ProxyCidr::V4 {
                    network: u32::from(mapped) & mask,
                    mask,
                });
            }
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            Ok(ProxyCidr::V6 {
                network: u128::from(v6) & mask,
                mask,
            })
        }
    }
}

fn parse_ip_token(token: &str) -> Option<IpAddr> {
    let raw = token.trim().trim_matches('"');
    if raw.is_empty() {
        return None;
    }
    let cleaned = raw
        .strip_prefix('[')
        .and_then(|s| s.split(']').next())
        .unwrap_or(raw);
    if let Ok(ip) = cleaned.parse::<IpAddr>() {
        return Some(ip);
    }
    raw.parse::<SocketAddr>().ok().map(|sa| sa.ip())
}

fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.is_loopback() || v4.is_private() || v4.is_link_local()
            } else {
                v6.is_loopback()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
            }
        }
    }
}

fn extract_xff_values_right_to_left<'a, I>(
    values: I,
    trusted_proxies: &[ProxyCidr],
) -> Option<IpAddr>
where
    I: DoubleEndedIterator<Item = &'a str>,
{
    let mut fallback = None;
    for val in values.rev() {
        for candidate in val.rsplit(',') {
            let Some(ip) = parse_ip_token(candidate) else {
                continue;
            };
            if fallback.is_none() {
                fallback = Some(ip);
            }
            let is_proxy_hop = if trusted_proxies.is_empty() {
                is_private_or_loopback_ip(ip)
            } else {
                trusted_proxies.iter().any(|c| c.matches(ip))
            };
            if !is_proxy_hop {
                return Some(ip);
            }
        }
    }
    fallback
}

/// Unified trusted forwarding header extractor (matches `rose-core`'s
/// `extract_trusted_xff_multi` across all 5 HTTP transports).
pub(crate) fn apply_trusted_xff_with_proxies(
    headers: &HeaderMap,
    trusted: &[String],
    trusted_proxies: &[ProxyCidr],
    remote_addr: SocketAddr,
) -> SocketAddr {
    if trusted.is_empty() {
        return remote_addr;
    }
    if !trusted_proxies.is_empty()
        && !trusted_proxies.iter().any(|c| c.matches(remote_addr.ip()))
    {
        return remote_addr;
    }
    for name in trusted {
        let trimmed = name.trim();
        let Ok(hn) = HeaderName::from_bytes(trimmed.as_bytes()) else {
            continue;
        };
        let vals: Vec<&str> = headers
            .get_all(&hn)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        if vals.is_empty() {
            continue;
        }
        // First try extracting right-to-left across all lines of the configured header
        // (covers X-Forwarded-For, single-value CF-Connecting-IP/X-Real-IP, and custom multi-IP headers).
        if let Some(ip) = extract_xff_values_right_to_left(vals.iter().copied(), trusted_proxies) {
            return SocketAddr::new(ip, 0);
        }
        // If the configured header is a non-IP marker header (e.g. CF-Ray), fall back to X-Forwarded-For.
        if !trimmed.eq_ignore_ascii_case("x-forwarded-for") {
            let xff_vals: Vec<&str> = headers
                .get_all("x-forwarded-for")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect();
            if let Some(ip) =
                extract_xff_values_right_to_left(xff_vals.iter().copied(), trusted_proxies)
            {
                return SocketAddr::new(ip, 0);
            }
        }
    }
    remote_addr
}

#[cfg(test)]
pub(crate) fn apply_trusted_xff(
    headers: &HeaderMap,
    trusted: &[String],
    remote_addr: SocketAddr,
) -> SocketAddr {
    apply_trusted_xff_with_proxies(headers, trusted, &[], remote_addr)
}

pub(crate) fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    let hn = HeaderName::from_bytes(name.as_bytes()).ok()?;
    headers
        .get(&hn)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
}

pub(crate) fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for value in headers.get_all(http::header::COOKIE) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == name {
                    let v = v.trim();
                    let unquoted = v
                        .strip_prefix('"')
                        .and_then(|s| s.strip_suffix('"'))
                        .unwrap_or(v);
                    return Some(unquoted.to_owned());
                }
            }
        }
    }
    None
}

pub(crate) fn query_param(uri: &Uri, key: &str) -> Option<String> {
    let query = uri.query()?;
    query_param_from_str(query, key)
}

pub(crate) fn query_param_from_str(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode(k) == key {
            return Some(percent_decode(v));
        }
    }
    None
}

pub(crate) fn extract_query_from_url_str(raw_url: &str, key: &str) -> Option<String> {
    let without_fragment = raw_url.split('#').next().unwrap_or(raw_url);
    let (_, query) = without_fragment.split_once('?')?;
    query_param_from_str(query, key)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes unpadded URL-safe Base64 (RFC 4648 `base64.RawURLEncoding`).
pub(crate) fn decode_base64_raw_url(input: &str) -> std::result::Result<Vec<u8>, &'static str> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 == 1 {
        return Err("invalid base64 length");
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0;
    while i < bytes.len() {
        let rem = bytes.len() - i;
        let b0 = b64_url_val(bytes[i])?;
        let b1 = b64_url_val(bytes[i + 1])?;
        out.push((b0 << 2) | (b1 >> 4));
        if rem >= 3 {
            let b2 = b64_url_val(bytes[i + 2])?;
            out.push((b1 << 4) | (b2 >> 2));
            if rem >= 4 {
                let b3 = b64_url_val(bytes[i + 3])?;
                out.push((b2 << 6) | b3);
                i += 4;
            } else {
                break;
            }
        } else {
            break;
        }
    }
    Ok(out)
}

fn b64_url_val(byte: u8) -> std::result::Result<u8, &'static str> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err("invalid base64 character"),
    }
}

#[cfg(test)]
#[path = "../tests/unit/config.rs"]
mod tests;
