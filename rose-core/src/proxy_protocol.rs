//! Pure-Rust inbound PROXY protocol v1 & v2 parser and trusted
//! `X-Forwarded-For` IP extraction helper for reverse-proxied / CDN deployments.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

const V2_SIGNATURE: [u8; 12] = [
    0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
];
const MAX_V1_LINE: usize = 107;
const MAX_V2_ADDR_LEN: usize = 4096;

/// Parsed inbound PROXY protocol header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProxyHeader {
    pub source: Option<SocketAddr>,
    pub destination: Option<SocketAddr>,
}

/// Encodes a PROXY protocol v2 `PROXY` header for a TCP connection from
/// `source` to `destination`. Both addresses must share one family, so a mixed
/// pair is sent as IPv6 with the IPv4 side mapped (`::ffff:a.b.c.d`).
pub fn encode_proxy_v2(source: SocketAddr, destination: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + 36);
    out.extend_from_slice(&V2_SIGNATURE);
    out.push(0x21); // version 2, PROXY command
    match (source, destination) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            out.push(0x11); // AF_INET, STREAM
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&s.ip().octets());
            out.extend_from_slice(&d.ip().octets());
        }
        _ => {
            let v6 = |a: SocketAddr| match a.ip() {
                IpAddr::V4(ip) => ip.to_ipv6_mapped(),
                IpAddr::V6(ip) => ip,
            };
            out.push(0x21); // AF_INET6, STREAM
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&v6(source).octets());
            out.extend_from_slice(&v6(destination).octets());
        }
    }
    out.extend_from_slice(&source.port().to_be_bytes());
    out.extend_from_slice(&destination.port().to_be_bytes());
    out
}

/// Classifies the first bytes of a connection: `Some(true)` once they carry a
/// PROXY protocol preamble (v1 `PROXY ` or the v2 signature), `Some(false)` as
/// soon as they cannot, and `None` while too few bytes have arrived to tell. No
/// supported proxy protocol starts with `\r\n` or `PROXY `, so ordinary clients
/// are told apart within their first bytes.
pub fn proxy_header_prefix(bytes: &[u8]) -> Option<bool> {
    let check = |sig: &[u8]| {
        let n = bytes.len().min(sig.len());
        if bytes[..n] != sig[..n] {
            Some(false)
        } else if n == sig.len() {
            Some(true)
        } else {
            None
        }
    };
    match (check(b"PROXY "), check(&V2_SIGNATURE)) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ => None,
    }
}

/// Reads and parses a PROXY protocol v1 or v2 header from `io`.
///
/// Returns `(header, remaining_buffered_bytes)`. Fails with `InvalidData` if the
/// peer does not send a valid PROXY protocol v1 or v2 preamble.
pub async fn read_proxy_protocol<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<(ProxyHeader, Vec<u8>)> {
    let mut head = [0u8; 16];
    let mut filled = 0usize;

    // Read exactly 6 bytes to distinguish v1 ("PROXY ") vs v2 (12-byte sig)
    // without ever over-reading into the following TLS/application payload.
    while filled < 6 {
        let n = reader.read(&mut head[filled..6]).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF before PROXY protocol header",
            ));
        }
        filled += n;
    }

    if &head[..6] == b"PROXY " {
        // PROXY protocol v1: ASCII line terminated by \r\n, max 107 bytes total.
        let mut line = Vec::with_capacity(MAX_V1_LINE);
        line.extend_from_slice(&head[..filled]);
        loop {
            if let Some(pos) = find_crlf(&line) {
                let header_bytes = &line[..pos];
                let leftover = line[pos + 2..].to_vec();
                let header = parse_v1_line(header_bytes)?;
                return Ok((header, leftover));
            }
            if line.len() >= MAX_V1_LINE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PROXY v1 header exceeded 107 bytes without CRLF",
                ));
            }
            let mut b = [0u8; 1];
            let n = reader.read(&mut b).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated PROXY v1 header",
                ));
            }
            line.push(b[0]);
        }
    }

    // PROXY protocol v2: 12-byte signature + 4-byte fixed header = 16 bytes.
    while filled < 16 {
        let n = reader.read(&mut head[filled..16]).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated PROXY v2 header",
            ));
        }
        filled += n;
    }

    if head[..12] != V2_SIGNATURE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid PROXY protocol v1/v2 signature",
        ));
    }

    let ver_cmd = head[12];
    if (ver_cmd & 0xf0) != 0x20 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported PROXY v2 version",
        ));
    }
    let cmd = ver_cmd & 0x0f;
    let fam_proto = head[13];
    let addr_len = u16::from_be_bytes([head[14], head[15]]) as usize;
    if addr_len > MAX_V2_ADDR_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized PROXY v2 payload",
        ));
    }

    let mut payload = vec![0u8; addr_len];
    if addr_len > 0 {
        reader.read_exact(&mut payload).await?;
    }

    let header = match cmd {
        0x00 => ProxyHeader {
            source: None,
            destination: None,
        }, // LOCAL (health check)
        0x01 => parse_v2_addrs(fam_proto, &payload)?,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid PROXY v2 command",
            ));
        }
    };
    Ok((header, Vec::new()))
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn parse_v1_line(line: &[u8]) -> io::Result<ProxyHeader> {
    let text = std::str::from_utf8(line)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 PROXY v1 header"))?;
    let parts: Vec<&str> = text.split(' ').collect();
    if parts.len() < 2 || parts[0] != "PROXY" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed PROXY v1 header",
        ));
    }
    match parts[1] {
        "UNKNOWN" => Ok(ProxyHeader {
            source: None,
            destination: None,
        }),
        "TCP4" | "TCP6" => {
            if parts.len() != 6 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed PROXY v1 TCP header",
                ));
            }
            let expect_v4 = parts[1] == "TCP4";
            let src_ip: IpAddr = parts[2]
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY v1 src IP"))?;
            let dst_ip: IpAddr = parts[3]
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY v1 dst IP"))?;
            if src_ip.is_ipv4() != expect_v4 || dst_ip.is_ipv4() != expect_v4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PROXY v1 IP address family does not match TCP4/TCP6 label",
                ));
            }
            let src_port: u16 = parts[4].parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY v1 src port")
            })?;
            let dst_port: u16 = parts[5].parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY v1 dst port")
            })?;
            Ok(ProxyHeader {
                source: Some(SocketAddr::new(src_ip, src_port)),
                destination: Some(SocketAddr::new(dst_ip, dst_port)),
            })
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown PROXY v1 protocol",
        )),
    }
}

fn parse_v2_addrs(fam_proto: u8, payload: &[u8]) -> io::Result<ProxyHeader> {
    let family = fam_proto & 0xf0;
    match family {
        0x00 => Ok(ProxyHeader {
            source: None,
            destination: None,
        }),
        0x10 => {
            // AF_INET: 4 src + 4 dst + 2 src_port + 2 dst_port = 12 bytes
            if payload.len() < 12 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated PROXY v2 IPv4 addresses",
                ));
            }
            let src_ip = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
            let dst_ip = Ipv4Addr::new(payload[4], payload[5], payload[6], payload[7]);
            let src_port = u16::from_be_bytes([payload[8], payload[9]]);
            let dst_port = u16::from_be_bytes([payload[10], payload[11]]);
            Ok(ProxyHeader {
                source: Some(SocketAddr::new(IpAddr::V4(src_ip), src_port)),
                destination: Some(SocketAddr::new(IpAddr::V4(dst_ip), dst_port)),
            })
        }
        0x20 => {
            // AF_INET6: 16 src + 16 dst + 2 src_port + 2 dst_port = 36 bytes
            if payload.len() < 36 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated PROXY v2 IPv6 addresses",
                ));
            }
            let mut src_oct = [0u8; 16];
            let mut dst_oct = [0u8; 16];
            src_oct.copy_from_slice(&payload[..16]);
            dst_oct.copy_from_slice(&payload[16..32]);
            let src_port = u16::from_be_bytes([payload[32], payload[33]]);
            let dst_port = u16::from_be_bytes([payload[34], payload[35]]);
            Ok(ProxyHeader {
                source: Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(src_oct)), src_port)),
                destination: Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(dst_oct)), dst_port)),
            })
        }
        _ => Ok(ProxyHeader {
            source: None,
            destination: None,
        }),
    }
}

/// Async stream wrapper that replays `prefix` bytes before delegating reads to `inner`.
pub struct PrefixedStream<IO> {
    inner: IO,
    prefix: Vec<u8>,
    pos: usize,
}

impl<IO> PrefixedStream<IO> {
    pub fn new(inner: IO, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            pos: 0,
        }
    }

    pub fn into_inner(self) -> (IO, Vec<u8>) {
        (self.inner, self.prefix[self.pos..].to_vec())
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for PrefixedStream<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            buf.put_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            if self.pos == self.prefix.len() {
                self.prefix.clear();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Parsed IPv4/IPv6 CIDR network used to authenticate reverse proxies and
/// load balancers before trusting PROXY protocol headers or `X-Forwarded-For`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrustedProxyNet {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl TrustedProxyNet {
    /// Parses a CIDR (`"10.0.0.0/8"`, `"fd00::/8"`) or bare IP (`"127.0.0.1"`, `"::1"`).
    pub fn parse(spec: &str) -> std::result::Result<Self, String> {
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
                Ok(Self::V4 {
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
                    return Ok(Self::V4 {
                        network: u32::from(mapped) & mask,
                        mask,
                    });
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    pub fn matches(&self, ip: IpAddr) -> bool {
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

/// Parses a list of CIDR / IP strings into [`TrustedProxyNet`] entries.
pub fn parse_trusted_proxies(specs: &[String]) -> std::result::Result<Vec<TrustedProxyNet>, String> {
    specs.iter().map(|s| TrustedProxyNet::parse(s)).collect()
}

/// Returns `true` if `ip` matches any entry in `proxies`.
///
/// **An empty list trusts every peer** (Xray-compatible). Configure explicit
/// ranges in production: otherwise any client can spoof its source IP via PROXY
/// protocol / forwarding headers. Config loaders warn about this at startup.
pub fn is_trusted_proxy_ip(proxies: &[TrustedProxyNet], ip: IpAddr) -> bool {
    proxies.is_empty() || proxies.iter().any(|net| net.matches(ip))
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
                    || (v6.segments()[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                    || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
            }
        }
    }
}

/// Parses one or more header lines (in wire order) from RIGHT to LEFT, skipping
/// trusted proxy hops (or private/loopback internal hops when `trusted_proxies`
/// is empty), and returns the rightmost untrusted client IP (or the leftmost entry when
/// every hop is trusted).
fn extract_xff_values_right_to_left<'a, I>(
    values: I,
    trusted_proxies: &[TrustedProxyNet],
) -> Option<IpAddr>
where
    I: DoubleEndedIterator<Item = &'a str>,
{
    let mut fallback_ip = None;
    for val in values.rev() {
        for candidate in val.rsplit(',') {
            let Some(ip) = parse_ip_token(candidate) else {
                continue;
            };
            // If every hop turns out to be trusted, the leftmost entry is the origin
            // client (nginx `real_ip_recursive` semantics), not the nearest proxy.
            fallback_ip = Some(ip);
            let is_proxy_hop = if trusted_proxies.is_empty() {
                is_private_or_loopback_ip(ip)
            } else {
                trusted_proxies.iter().any(|net| net.matches(ip))
            };
            if !is_proxy_hop {
                return Some(ip);
            }
        }
    }
    fallback_ip
}

/// Multi-header-line client IP extractor shared across all HTTP-based transports
/// (`ws`, `httpupgrade`, `grpc`, `h2`, `xhttp`).
///
/// Handles RFC 9110 repeated header lines (e.g. Envoy / HAProxy / HTTP/2 proxies
/// appending a second `X-Forwarded-For` header line instead of comma-merging) by
/// walking all header values for a given name from right to left.
pub fn extract_trusted_xff_multi<'a, F>(
    peer_ip: IpAddr,
    trusted_headers: &[String],
    trusted_proxies: &[TrustedProxyNet],
    mut get_headers: F,
) -> Option<IpAddr>
where
    F: FnMut(&str) -> Vec<&'a str>,
{
    if trusted_headers.is_empty() || !is_trusted_proxy_ip(trusted_proxies, peer_ip) {
        return None;
    }
    for header_name in trusted_headers {
        let name = header_name.trim();
        if name.is_empty() {
            continue;
        }
        let vals = get_headers(name);
        if vals.is_empty() {
            continue;
        }
        // First try extracting right-to-left across all lines of the configured header
        // (covers X-Forwarded-For, single-value CF-Connecting-IP/X-Real-IP, and custom multi-IP headers).
        if let Some(ip) = extract_xff_values_right_to_left(vals.iter().copied(), trusted_proxies) {
            return Some(ip);
        }
        // Only if the configured header is a non-IP marker header (e.g. CF-Ray),
        // fall back to inspecting all `X-Forwarded-For` lines right-to-left.
        if !name.eq_ignore_ascii_case("x-forwarded-for") {
            let xff_vals = get_headers("x-forwarded-for");
            if let Some(ip) =
                extract_xff_values_right_to_left(xff_vals.iter().copied(), trusted_proxies)
            {
                return Some(ip);
            }
        }
    }
    None
}

/// Single-value convenience wrapper around [`extract_trusted_xff_multi`].
pub fn extract_trusted_xff_with_proxies<'a, F>(
    peer_ip: IpAddr,
    trusted_headers: &[String],
    trusted_proxies: &[TrustedProxyNet],
    mut get_header: F,
) -> Option<IpAddr>
where
    F: FnMut(&str) -> Option<&'a str>,
{
    extract_trusted_xff_multi(peer_ip, trusted_headers, trusted_proxies, |name| {
        get_header(name).into_iter().collect()
    })
}

/// Extracts the real client IP from trusted forwarding headers (without peer CIDR filtering).
/// Prefer [`extract_trusted_xff_multi`] when `trusted_proxies` and repeated headers are available.
pub fn extract_trusted_xff<'a, F>(trusted_headers: &[String], get_header: F) -> Option<IpAddr>
where
    F: FnMut(&str) -> Option<&'a str>,
{
    extract_trusted_xff_with_proxies(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        trusted_headers,
        &[],
        get_header,
    )
}

#[cfg(test)]
mod encode_tests {
    use super::*;

    #[tokio::test]
    async fn encoded_v2_headers_parse_back_exactly() {
        let cases: [(SocketAddr, SocketAddr); 3] = [
            ("203.0.113.7:51234".parse().unwrap(), "10.0.0.2:443".parse().unwrap()),
            ("[2001:db8::7]:51234".parse().unwrap(), "[2001:db8::2]:443".parse().unwrap()),
            ("203.0.113.7:51234".parse().unwrap(), "[2001:db8::2]:443".parse().unwrap()),
        ];
        for (src, dst) in cases {
            let mut wire = encode_proxy_v2(src, dst);
            wire.extend_from_slice(b"\x16\x03\x01payload");
            let mut reader = &wire[..];
            let (hdr, leftover) = read_proxy_protocol(&mut reader).await.unwrap();
            assert!(leftover.is_empty(), "v2 parsing must not over-read");
            assert_eq!(reader, b"\x16\x03\x01payload");
            let canon = |a: SocketAddr| SocketAddr::new(a.ip().to_canonical(), a.port());
            assert_eq!(hdr.source.map(canon), Some(src));
            assert_eq!(hdr.destination.map(canon), Some(dst));
        }
    }

    #[test]
    fn prefix_detection_needs_only_the_first_differing_byte() {
        let sig = encode_proxy_v2("1.2.3.4:1".parse().unwrap(), "5.6.7.8:2".parse().unwrap());
        assert_eq!(proxy_header_prefix(&sig), Some(true));
        assert_eq!(proxy_header_prefix(&sig[..5]), None);
        assert_eq!(proxy_header_prefix(&[]), None);
        assert_eq!(proxy_header_prefix(b"PROXY TCP4 1.2.3.4"), Some(true));
        assert_eq!(proxy_header_prefix(b"PROX"), None);
        assert_eq!(proxy_header_prefix(&[0x16, 0x03]), Some(false));
        assert_eq!(proxy_header_prefix(b"\r\n\r\nX"), Some(false));
        assert_eq!(proxy_header_prefix(b"PROXZ"), Some(false));
        assert_eq!(proxy_header_prefix(b"POST / HTTP/1.1"), Some(false));
    }
}

#[cfg(test)]
mod xff_tests {
    use super::*;

    #[test]
    fn xff_picks_rightmost_untrusted_or_leftmost_when_all_trusted() {
        let headers = vec!["x-forwarded-for".to_owned()];
        let peer: IpAddr = "10.0.0.1".parse().unwrap();
        let get = |v: &'static str| move |_: &str| vec![v];
        assert_eq!(
            extract_trusted_xff_multi(peer, &headers, &[], get("203.0.113.9, 198.51.100.4, 10.0.0.2")),
            Some("198.51.100.4".parse().unwrap())
        );
        // Every hop private (trusted): the origin is the leftmost entry.
        assert_eq!(
            extract_trusted_xff_multi(peer, &headers, &[], get("192.168.1.20, 10.0.0.7, 10.0.0.2")),
            Some("192.168.1.20".parse().unwrap())
        );
    }
}
