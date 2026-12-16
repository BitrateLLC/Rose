use crate::{Error, Result};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[cfg(test)]
#[path = "../tests/unit/address.rs"]
mod tests;

pub const ADDR_TYPE_IPV4: u8 = 0x01;
pub const ADDR_TYPE_DOMAIN: u8 = 0x02;
pub const ADDR_TYPE_IPV6: u8 = 0x03;

pub const SOCKS5_ATYP_IPV4: u8 = 0x01;
pub const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
pub const SOCKS5_ATYP_IPV6: u8 = 0x04;

/// A listen address or host/port pair.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }

    pub async fn resolve(&self) -> Result<SocketAddr> {
        tokio::net::lookup_host((self.host.as_str(), self.port))
            .await?
            .next()
            .ok_or_else(|| Error::InvalidEndpoint(self.to_string()))
    }
}

impl From<SocketAddr> for Endpoint {
    fn from(value: SocketAddr) -> Self {
        Self::new(value.ip().to_string(), value.port())
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.host.parse::<IpAddr>() {
            Ok(IpAddr::V6(_)) => write!(f, "[{}]:{}", self.host, self.port),
            _ => write!(f, "{}:{}", self.host, self.port),
        }
    }
}

/// An Xray/V2Ray target address.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum Address {
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Domain(String),
}

impl Address {
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::Ipv4(v4),
            IpAddr::V6(v6) => Self::Ipv6(v6),
        }
    }

    pub fn as_domain(&self) -> Option<&str> {
        match self {
            Self::Domain(domain) => Some(domain.as_str()),
            _ => None,
        }
    }
}

impl From<IpAddr> for Address {
    fn from(value: IpAddr) -> Self {
        Self::from_ip(value)
    }
}

impl From<Ipv4Addr> for Address {
    fn from(value: Ipv4Addr) -> Self {
        Self::Ipv4(value)
    }
}

impl From<Ipv6Addr> for Address {
    fn from(value: Ipv6Addr) -> Self {
        Self::Ipv6(value)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipv4(ip) => write!(f, "{ip}"),
            Self::Ipv6(ip) => write!(f, "{ip}"),
            Self::Domain(host) => write!(f, "{host}"),
        }
    }
}

/// Strips one pair of IPv6 literal brackets (`[::1]` -> `::1`). Unpaired brackets are
/// left alone, so `[::1` or `::1]` never parse as IP literals.
pub fn strip_ip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// Returns the address a host string stands for when the system resolver would
/// take it as a numeric literal rather than a name to look up.
///
/// Besides standard IP literals (bracketed or not) this covers what glibc's
/// `getaddrinfo` also accepts: the legacy `inet_aton` IPv4 forms (`127.1`,
/// `2130706433`, `0x7f.0.0.1`, `0177.0.0.1`) and IPv6 with a zone (`fe80::1%eth0`).
/// Routing must see these as the IP they connect to, or IP rules would miss them.
pub fn numeric_host_ip(host: &str) -> Option<IpAddr> {
    let host = strip_ip_brackets(host.trim());
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Some((addr, zone)) = host.split_once('%')
        && !zone.is_empty()
        && let Ok(v6) = addr.parse::<Ipv6Addr>()
    {
        return Some(IpAddr::V6(v6));
    }
    parse_inet_aton(host).map(IpAddr::V4)
}

/// `inet_aton`: one to four dot-separated parts, each decimal, octal (leading `0`)
/// or hex (`0x`); the last part fills all remaining bytes.
fn parse_inet_aton(host: &str) -> Option<Ipv4Addr> {
    let mut parts = [0u32; 4];
    let mut count = 0;
    for part in host.split('.') {
        if count == 4 {
            return None;
        }
        let (digits, radix) = if let Some(hex) = part
            .strip_prefix("0x")
            .or_else(|| part.strip_prefix("0X"))
        {
            (hex, 16)
        } else if part.len() > 1 && part.starts_with('0') {
            (&part[1..], 8)
        } else {
            (part, 10)
        };
        if part.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
            return None;
        }
        // "0x" alone is zero in glibc.
        parts[count] = if digits.is_empty() {
            0
        } else {
            u32::from_str_radix(digits, radix).ok()?
        };
        count += 1;
    }
    let value = match count {
        1 => parts[0],
        2 if parts[0] <= 0xff && parts[1] <= 0xff_ffff => (parts[0] << 24) | parts[1],
        3 if parts[0] <= 0xff && parts[1] <= 0xff && parts[2] <= 0xffff => {
            (parts[0] << 24) | (parts[1] << 16) | parts[2]
        }
        4 if parts.iter().all(|&p| p <= 0xff) => {
            (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(value))
}

/// An Xray/V2Ray destination consisting of an [`Address`] and a port.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Destination {
    pub address: Address,
    pub port: u16,
}

impl Destination {
    pub fn new(address: Address, port: u16) -> Self {
        Self { address, port }
    }

    pub fn domain(host: impl Into<String>, port: u16) -> Self {
        Self {
            address: Address::Domain(host.into()),
            port,
        }
    }

    pub async fn resolve_all(&self) -> Result<Vec<SocketAddr>> {
        match &self.address {
            Address::Ipv4(ip) => Ok(vec![SocketAddr::new(IpAddr::V4(*ip), self.port)]),
            Address::Ipv6(ip) => Ok(vec![SocketAddr::new(IpAddr::V6(*ip), self.port)]),
            Address::Domain(host) => {
                let addrs: Vec<SocketAddr> =
                    tokio::net::lookup_host((host.as_str(), self.port))
                        .await?
                        .collect();
                if addrs.is_empty() {
                    return Err(Error::InvalidEndpoint(self.to_string()));
                }
                Ok(addrs)
            }
        }
    }

    pub fn to_endpoint(&self) -> Endpoint {
        Endpoint::new(self.address.to_string(), self.port)
    }

    /// Returns the wire size in Xray/V2Ray `PortFirst` format (`Port + Type + Addr`).
    pub fn v2ray_encoded_len(&self) -> Result<usize> {
        let addr_len = match &self.address {
            Address::Ipv4(_) => 4,
            Address::Ipv6(_) => 16,
            Address::Domain(host) => {
                let len = host.len();
                if len == 0 || len > u8::MAX as usize {
                    return Err(Error::InvalidDomain);
                }
                1 + len
            }
        };
        Ok(2 + 1 + addr_len)
    }

    /// Returns the wire size in standard SOCKS5 format (`ATYP + Addr + Port`).
    pub fn socks5_encoded_len(&self) -> Result<usize> {
        let addr_len = match &self.address {
            Address::Ipv4(_) => 4,
            Address::Ipv6(_) => 16,
            Address::Domain(host) => {
                let len = host.len();
                if len == 0 || len > u8::MAX as usize {
                    return Err(Error::InvalidDomain);
                }
                1 + len
            }
        };
        Ok(1 + addr_len + 2)
    }
}

impl From<SocketAddr> for Destination {
    fn from(value: SocketAddr) -> Self {
        Self::new(Address::from_ip(value.ip()), value.port())
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.address {
            Address::Ipv6(ip) => write!(f, "[{ip}]:{}", self.port),
            Address::Ipv4(ip) => write!(f, "{ip}:{}", self.port),
            Address::Domain(host) => write!(f, "{host}:{}", self.port),
        }
    }
}

/// Asynchronously reads an Xray/V2Ray `PortFirst` destination
/// (`Port(2B BE) + AddrType + Addr`).
pub async fn read_v2ray_destination<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Destination> {
    let mut port_buf = [0u8; 2];
    reader.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);
    let address = read_v2ray_address(reader).await?;
    Ok(Destination { address, port })
}

/// Decodes an Xray/V2Ray `PortFirst` destination from a byte slice, returning
/// the decoded destination and remaining bytes.
pub fn decode_v2ray_destination(input: &[u8]) -> Result<(Destination, &[u8])> {
    if input.len() < 3 {
        return Err(Error::InvalidAddress);
    }
    let port = u16::from_be_bytes([input[0], input[1]]);
    let addr_type = input[2];
    let body = &input[3..];
    match addr_type {
        ADDR_TYPE_IPV4 => {
            if body.len() < 4 {
                return Err(Error::InvalidAddress);
            }
            let ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
            Ok((Destination::new(Address::Ipv4(ip), port), &body[4..]))
        }
        ADDR_TYPE_DOMAIN => {
            let (&len, rest) = body.split_first().ok_or(Error::InvalidAddress)?;
            if len == 0 || rest.len() < len as usize {
                return Err(Error::InvalidDomain);
            }
            let host = std::str::from_utf8(&rest[..len as usize])
                .map_err(|_| Error::InvalidDomain)?
                .to_owned();
            Ok((
                Destination::new(Address::Domain(host), port),
                &rest[len as usize..],
            ))
        }
        ADDR_TYPE_IPV6 => {
            if body.len() < 16 {
                return Err(Error::InvalidAddress);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&body[..16]);
            Ok((
                Destination::new(Address::Ipv6(Ipv6Addr::from(octets)), port),
                &body[16..],
            ))
        }
        other => Err(Error::InvalidAddressType(other)),
    }
}

/// Asynchronously writes an Xray/V2Ray `PortFirst` destination.
pub async fn write_v2ray_destination<W: AsyncWrite + Unpin>(
    writer: &mut W,
    destination: &Destination,
) -> Result<()> {
    let mut encoded = Vec::with_capacity(destination.v2ray_encoded_len()?);
    encode_v2ray_destination(destination, &mut encoded)?;
    writer.write_all(&encoded).await?;
    Ok(())
}

/// Appends an Xray/V2Ray `PortFirst` destination into `out`.
pub fn encode_v2ray_destination(destination: &Destination, out: &mut Vec<u8>) -> Result<()> {
    out.extend_from_slice(&destination.port.to_be_bytes());
    match &destination.address {
        Address::Ipv4(ip) => {
            out.push(ADDR_TYPE_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        Address::Domain(host) => {
            let bytes = host.as_bytes();
            if bytes.is_empty() || bytes.len() > u8::MAX as usize {
                return Err(Error::InvalidDomain);
            }
            out.push(ADDR_TYPE_DOMAIN);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
        Address::Ipv6(ip) => {
            out.push(ADDR_TYPE_IPV6);
            out.extend_from_slice(&ip.octets());
        }
    }
    Ok(())
}

async fn read_v2ray_address<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Address> {
    let mut addr_type = [0u8; 1];
    reader.read_exact(&mut addr_type).await?;
    match addr_type[0] {
        ADDR_TYPE_IPV4 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets).await?;
            Ok(Address::Ipv4(Ipv4Addr::from(octets)))
        }
        ADDR_TYPE_DOMAIN => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len).await?;
            if len[0] == 0 {
                return Err(Error::InvalidDomain);
            }
            let mut buf = vec![0u8; len[0] as usize];
            reader.read_exact(&mut buf).await?;
            let host = String::from_utf8(buf).map_err(|_| Error::InvalidDomain)?;
            Ok(Address::Domain(host))
        }
        ADDR_TYPE_IPV6 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets).await?;
            Ok(Address::Ipv6(Ipv6Addr::from(octets)))
        }
        other => Err(Error::InvalidAddressType(other)),
    }
}

/// Asynchronously reads a standard SOCKS5 (RFC 1928) destination
/// (`ATYP(1=IPv4, 3=Domain, 4=IPv6) + Addr + Port(2B BE)`), used by Trojan and
/// Shadowsocks.
pub async fn read_socks5_destination<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Destination> {
    let mut atyp = [0u8; 1];
    reader.read_exact(&mut atyp).await?;
    let address = match atyp[0] {
        SOCKS5_ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets).await?;
            Address::Ipv4(Ipv4Addr::from(octets))
        }
        SOCKS5_ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len).await?;
            if len[0] == 0 {
                return Err(Error::InvalidDomain);
            }
            let mut buf = vec![0u8; len[0] as usize];
            reader.read_exact(&mut buf).await?;
            let host = String::from_utf8(buf).map_err(|_| Error::InvalidDomain)?;
            Address::Domain(host)
        }
        SOCKS5_ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets).await?;
            Address::Ipv6(Ipv6Addr::from(octets))
        }
        other => return Err(Error::InvalidAddressType(other)),
    };
    let mut port_buf = [0u8; 2];
    reader.read_exact(&mut port_buf).await?;
    Ok(Destination {
        address,
        port: u16::from_be_bytes(port_buf),
    })
}

/// Decodes a standard SOCKS5 destination (`ATYP + Addr + Port(2B BE)`) from a
/// byte slice, returning the decoded destination and remaining bytes.
pub fn decode_socks5_destination(input: &[u8]) -> Result<(Destination, &[u8])> {
    let (&atyp, body) = input.split_first().ok_or(Error::InvalidAddress)?;
    let (address, rest) = match atyp {
        SOCKS5_ATYP_IPV4 => {
            if body.len() < 4 + 2 {
                return Err(Error::InvalidAddress);
            }
            let ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
            (Address::Ipv4(ip), &body[4..])
        }
        SOCKS5_ATYP_DOMAIN => {
            let (&len, rest) = body.split_first().ok_or(Error::InvalidAddress)?;
            let len = len as usize;
            if len == 0 || rest.len() < len + 2 {
                return Err(Error::InvalidDomain);
            }
            let host = std::str::from_utf8(&rest[..len])
                .map_err(|_| Error::InvalidDomain)?
                .to_owned();
            (Address::Domain(host), &rest[len..])
        }
        SOCKS5_ATYP_IPV6 => {
            if body.len() < 16 + 2 {
                return Err(Error::InvalidAddress);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&body[..16]);
            (Address::Ipv6(Ipv6Addr::from(octets)), &body[16..])
        }
        other => return Err(Error::InvalidAddressType(other)),
    };
    let port = u16::from_be_bytes([rest[0], rest[1]]);
    Ok((Destination { address, port }, &rest[2..]))
}

/// Appends a standard SOCKS5 destination (`ATYP + Addr + Port(2B BE)`) into `out`.
pub fn encode_socks5_destination(destination: &Destination, out: &mut Vec<u8>) -> Result<()> {
    match &destination.address {
        Address::Ipv4(ip) => {
            out.push(SOCKS5_ATYP_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        Address::Domain(host) => {
            let bytes = host.as_bytes();
            if bytes.is_empty() || bytes.len() > u8::MAX as usize {
                return Err(Error::InvalidDomain);
            }
            out.push(SOCKS5_ATYP_DOMAIN);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
        Address::Ipv6(ip) => {
            out.push(SOCKS5_ATYP_IPV6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&destination.port.to_be_bytes());
    Ok(())
}

/// Asynchronously writes a standard SOCKS5 destination (`ATYP + Addr + Port(2B BE)`).
pub async fn write_socks5_destination<W: AsyncWrite + Unpin>(
    writer: &mut W,
    destination: &Destination,
) -> Result<()> {
    let mut encoded = Vec::with_capacity(destination.socks5_encoded_len()?);
    encode_socks5_destination(destination, &mut encoded)?;
    writer.write_all(&encoded).await?;
    Ok(())
}
