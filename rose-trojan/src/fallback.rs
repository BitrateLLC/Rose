use crate::{Endpoint, Error, Result};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

#[cfg(test)]
#[path = "../tests/unit/fallback.rs"]
mod tests;

/// Connection metadata used to select a matching [`Fallback`] route and
/// construct optional PROXY protocol headers.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FallbackMetadata {
    pub peer: Option<SocketAddr>,
    pub local: Option<SocketAddr>,
    pub server_name: Option<String>,
    pub alpn: Option<String>,
}

/// An Xray-compatible Trojan fallback rule matching by SNI (`name`), negotiated
/// ALPN (`alpn`), and HTTP request `path`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Fallback {
    /// Expected TLS SNI (`""` matches default / any unmatched SNI).
    pub name: String,
    /// Expected TLS ALPN (`""` matches default / any unmatched ALPN).
    pub alpn: String,
    /// Expected HTTP/1.x request path (`""` matches default / non-HTTP / unmatched path;
    /// non-empty paths must start with `'/'`).
    pub path: String,
    /// TCP destination to forward fallback traffic to.
    pub dest: Endpoint,
    /// PROXY protocol version to prepend (`0` = disabled, `1` = v1 text, `2` = v2 binary).
    pub xver: u8,
}

impl Fallback {
    pub fn new(dest: Endpoint) -> Self {
        Self {
            name: String::new(),
            alpn: String::new(),
            path: String::new(),
            dest,
            xver: 0,
        }
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    pub fn with_alpn(mut self, alpn: impl Into<String>) -> Self {
        self.alpn = alpn.into();
        self
    }

    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = path.into();
        self
    }

    pub fn with_xver(mut self, xver: u8) -> Self {
        self.xver = xver;
        self
    }
}

/// Three-level fallback routing table (`name -> alpn -> path -> Fallback`)
/// matching Xray-core's Trojan fallback semantics.
#[derive(Clone, Debug)]
pub(crate) struct FallbackTable {
    entries: HashMap<String, HashMap<String, HashMap<String, Fallback>>>,
}

impl FallbackTable {
    pub(crate) fn build(fallbacks: &[Fallback]) -> Result<Option<Self>> {
        if fallbacks.is_empty() {
            return Ok(None);
        }

        let mut entries: HashMap<String, HashMap<String, HashMap<String, Fallback>>> =
            HashMap::new();

        for fb in fallbacks {
            if fb.dest.host.is_empty() || fb.dest.port == 0 {
                return Err(Error::InvalidFallback(
                    "fallback dest host and port must be non-empty".to_owned(),
                ));
            }
            if !fb.path.is_empty() && !fb.path.starts_with('/') {
                return Err(Error::InvalidFallback(format!(
                    "fallback path must start with '/': {}",
                    fb.path
                )));
            }
            if fb.xver > 2 {
                return Err(Error::InvalidFallback(format!(
                    "unsupported PROXY protocol xver: {} (expected 0, 1, or 2)",
                    fb.xver
                )));
            }
            let name = fb.name.to_ascii_lowercase();
            let alpn = fb.alpn.to_ascii_lowercase();
            let path = fb.path.clone();
            entries
                .entry(name)
                .or_default()
                .entry(alpn)
                .or_default()
                .insert(path, fb.clone());
        }

        // Inherit default-name ALPN keys into named entries (matching Xray-core).
        if let Some(default_name_alpns) = entries.get("").cloned() {
            for (name, apfb) in &mut entries {
                if !name.is_empty() {
                    for alpn in default_name_alpns.keys() {
                        apfb.entry(alpn.clone()).or_default();
                    }
                }
            }
        }

        // Inherit default-ALPN path rules into specific ALPN entries.
        for apfb in entries.values_mut() {
            if let Some(default_alpn_paths) = apfb.get("").cloned() {
                for (alpn, pfb) in apfb.iter_mut() {
                    if !alpn.is_empty() {
                        for (path, fb) in &default_alpn_paths {
                            pfb.entry(path.clone()).or_insert_with(|| fb.clone());
                        }
                    }
                }
            }
        }

        // Inherit default-name rules into specific-name entries.
        if let Some(default_name_map) = entries.get("").cloned() {
            for (name, apfb) in &mut entries {
                if !name.is_empty() {
                    for (alpn, default_pfb) in &default_name_map {
                        let pfb = apfb.entry(alpn.clone()).or_default();
                        for (path, fb) in default_pfb {
                            pfb.entry(path.clone()).or_insert_with(|| fb.clone());
                        }
                    }
                }
            }
        }

        Ok(Some(Self { entries }))
    }

    pub(crate) fn resolve(
        &self,
        server_name: Option<&str>,
        alpn: Option<&str>,
        first_bytes: &[u8],
    ) -> Option<&Fallback> {
        let mut name = server_name.unwrap_or("").to_ascii_lowercase();
        let mut alpn = alpn.unwrap_or("").to_ascii_lowercase();

        if self.entries.len() > 1 || !self.entries.contains_key("") {
            if !name.is_empty() && !self.entries.contains_key(&name) {
                let mut best = "";
                for configured in self.entries.keys() {
                    if !configured.is_empty()
                        && is_domain_suffix_match(&name, configured)
                        && configured.len() > best.len()
                    {
                        best = configured.as_str();
                    }
                }
                name = best.to_owned();
            }
        }

        let apfb = self
            .entries
            .get(&name)
            .or_else(|| self.entries.get(""))?;

        if !apfb.contains_key(&alpn) {
            alpn.clear();
        }
        let pfb = apfb.get(&alpn)?;

        let mut matched_path = "";
        if pfb.len() > 1 || !pfb.contains_key("") {
            if let Some(extracted) = extract_http_path(first_bytes) {
                if pfb.contains_key(extracted) {
                    matched_path = extracted;
                }
            }
        }

        pfb.get(matched_path)
    }
}

fn is_domain_suffix_match(sni: &str, configured: &str) -> bool {
    let suffix = configured.trim_start_matches('.');
    if suffix.is_empty() {
        return false;
    }
    if sni == suffix {
        return true;
    }
    sni.strip_suffix(suffix)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Extracts the HTTP/1.x request path (without query string) from the first
/// received bytes, matching Xray-core's Trojan/VLESS fallback path scanner.
pub(crate) fn extract_http_path(first_bytes: &[u8]) -> Option<&str> {
    if first_bytes.len() < 18 || first_bytes[4] == b'*' {
        // Too short or HTTP/2 cleartext preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`).
        return None;
    }
    for i in 4..=8 {
        if i < first_bytes.len() && first_bytes[i] == b'/' && first_bytes[i - 1] == b' ' {
            let limit = first_bytes.len().min(64);
            for j in (i + 1)..limit {
                match first_bytes[j] {
                    b'\r' | b'\n' => return None,
                    b'?' | b' ' => return std::str::from_utf8(&first_bytes[i..j]).ok(),
                    _ => {}
                }
            }
            return None;
        }
    }
    None
}

/// Encodes a PROXY protocol v1 or v2 header for fallback forwarding.
pub(crate) fn encode_proxy_protocol(
    xver: u8,
    peer: Option<SocketAddr>,
    local: Option<SocketAddr>,
) -> Vec<u8> {
    match xver {
        1 => match (peer, local) {
            (Some(SocketAddr::V4(src)), Some(SocketAddr::V4(dst))) => format!(
                "PROXY TCP4 {} {} {} {}\r\n",
                src.ip(),
                dst.ip(),
                src.port(),
                dst.port()
            )
            .into_bytes(),
            (Some(SocketAddr::V6(src)), Some(SocketAddr::V6(dst))) => format!(
                "PROXY TCP6 {} {} {} {}\r\n",
                src.ip(),
                dst.ip(),
                src.port(),
                dst.port()
            )
            .into_bytes(),
            (Some(src), Some(dst)) => {
                let src_v6 = to_v6(src.ip());
                let dst_v6 = to_v6(dst.ip());
                format!(
                    "PROXY TCP6 {} {} {} {}\r\n",
                    src_v6,
                    dst_v6,
                    src.port(),
                    dst.port()
                )
                .into_bytes()
            }
            _ => b"PROXY UNKNOWN\r\n".to_vec(),
        },
        2 => {
            const SIG: [u8; 12] = [
                0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
            ];
            let mut out = Vec::with_capacity(52);
            out.extend_from_slice(&SIG);
            match (peer, local) {
                (Some(SocketAddr::V4(src)), Some(SocketAddr::V4(dst))) => {
                    out.extend_from_slice(&[0x21, 0x11, 0x00, 0x0c]);
                    out.extend_from_slice(&src.ip().octets());
                    out.extend_from_slice(&dst.ip().octets());
                    out.extend_from_slice(&src.port().to_be_bytes());
                    out.extend_from_slice(&dst.port().to_be_bytes());
                }
                (Some(src), Some(dst)) => {
                    out.extend_from_slice(&[0x21, 0x21, 0x00, 0x24]);
                    out.extend_from_slice(&to_v6(src.ip()).octets());
                    out.extend_from_slice(&to_v6(dst.ip()).octets());
                    out.extend_from_slice(&src.port().to_be_bytes());
                    out.extend_from_slice(&dst.port().to_be_bytes());
                }
                _ => {
                    out.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
                }
            }
            out
        }
        _ => Vec::new(),
    }
}

fn to_v6(ip: IpAddr) -> std::net::Ipv6Addr {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    }
}
