//! Server side of sing-box UDP-over-TCP (UoT), the way sing-box, mihomo and
//! anytls-go clients carry UDP over protocols that only have TCP streams
//! (AnyTLS, NaiveProxy, Shadowsocks with `udp_over_tcp`).
//!
//! The client opens an ordinary stream to a magic domain:
//!
//! * `sp.v2.udp-over-tcp.arpa` (version 2) starts with a request,
//!   `is_connect(1) | address`. With `is_connect` set every packet is
//!   `length(2 BE) | payload` to and from that one address; otherwise every packet
//!   is `address | length(2 BE) | payload`.
//! * `sp.udp-over-tcp.arpa` (legacy version 1) has no request and always uses the
//!   per-packet address.
//!
//! An address is `family(1) | host | port(2 BE)`: family `0x00` is a 4-byte IPv4
//! address, `0x01` a 16-byte IPv6 address and `0x02` a domain with a 1-byte length.

use crate::packetaddr::relay_with;
use crate::policy::{Dialer, SessionContext};
use crate::udp::{canonical_address, PacketReader, PacketWriter};
use crate::{Endpoint, Error, Result};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[cfg(test)]
#[path = "../tests/unit/uot.rs"]
mod tests;

/// Destination host of a version 2 UoT stream.
pub const MAGIC_ADDRESS: &str = "sp.v2.udp-over-tcp.arpa";
/// Destination host of a legacy (version 1) UoT stream.
pub const LEGACY_MAGIC_ADDRESS: &str = "sp.udp-over-tcp.arpa";

const FAMILY_IPV4: u8 = 0x00;
const FAMILY_IPV6: u8 = 0x01;
const FAMILY_FQDN: u8 = 0x02;

/// Largest framed datagram: a domain address plus a 64 KiB payload.
const MAX_FRAMED_PACKET: usize = 1 + 1 + 255 + 2 + u16::MAX as usize;

/// UoT protocol version, chosen by the magic destination host.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Version {
    /// `sp.udp-over-tcp.arpa`: no request, an address on every packet.
    Legacy,
    /// `sp.v2.udp-over-tcp.arpa`: a request first, then connected or per-packet mode.
    V2,
}

/// The UoT version a stream to `host` asks for, or `None` for an ordinary host.
pub fn version_for(host: &str) -> Option<Version> {
    let host = host.trim_end_matches('.');
    if host.eq_ignore_ascii_case(MAGIC_ADDRESS) {
        Some(Version::V2)
    } else if host.eq_ignore_ascii_case(LEGACY_MAGIC_ADDRESS) {
        Some(Version::Legacy)
    } else {
        None
    }
}

/// Relays the UDP packets of one UoT stream until the client ends it or the UDP
/// session goes idle. `reader` is the client's byte stream after the destination;
/// replies are handed to `writer` already framed, ready to be written as bytes.
pub async fn serve<R, W>(
    version: Version,
    mut reader: R,
    writer: W,
    context: &SessionContext,
    dialer: &dyn Dialer,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send,
    W: PacketWriter,
{
    let connected_to = match version {
        Version::Legacy => None,
        Version::V2 => {
            let is_connect = reader.read_u8().await? != 0;
            let mut destination = Vec::new();
            read_address(&mut reader, &mut destination).await?;
            is_connect.then_some(destination)
        }
    };
    let encode: fn(SocketAddr, &[u8], &mut Vec<u8>) = if connected_to.is_some() {
        encode_connected
    } else {
        encode_with_address
    };
    let packets = UotPacketReader {
        reader,
        connected_to,
    };
    relay_with(
        MAX_FRAMED_PACKET,
        context,
        dialer,
        packets,
        writer,
        decode_datagram,
        encode,
    )
    .await
}

/// Writes framed replies straight to a byte stream.
pub struct StreamPacketWriter<W>(pub W);

impl<W: AsyncWrite + Unpin + Send> PacketWriter for StreamPacketWriter<W> {
    async fn write_packet(&mut self, packet: &[u8]) -> Result<()> {
        self.0.write_all(packet).await?;
        self.0.flush().await?;
        Ok(())
    }
}

/// Reads UoT packets as `address | payload` datagrams for [`decode_datagram`].
struct UotPacketReader<R> {
    reader: R,
    /// The encoded address of a connected (version 2 `is_connect`) stream.
    connected_to: Option<Vec<u8>>,
}

impl<R: AsyncRead + Unpin + Send> PacketReader for UotPacketReader<R> {
    async fn read_packet(&mut self) -> Result<Option<Vec<u8>>> {
        let mut datagram = Vec::new();
        match &self.connected_to {
            Some(address) => {
                // The length comes first; EOF before it is the end of the stream.
                let mut len = [0u8; 2];
                match self.reader.read(&mut len[..1]).await? {
                    0 => return Ok(None),
                    _ => self.reader.read_exact(&mut len[1..]).await?,
                };
                datagram.extend_from_slice(address);
                read_payload(&mut self.reader, u16::from_be_bytes(len), &mut datagram).await?;
            }
            None => {
                let mut family = [0u8; 1];
                if self.reader.read(&mut family).await? == 0 {
                    return Ok(None);
                }
                datagram.push(family[0]);
                read_address_body(&mut self.reader, family[0], &mut datagram).await?;
                let len = self.reader.read_u16().await?;
                read_payload(&mut self.reader, len, &mut datagram).await?;
            }
        }
        Ok(Some(datagram))
    }
}

async fn read_payload<R: AsyncRead + Unpin>(reader: &mut R, len: u16, out: &mut Vec<u8>) -> Result<()> {
    let start = out.len();
    out.resize(start + usize::from(len), 0);
    reader.read_exact(&mut out[start..]).await?;
    Ok(())
}

/// Reads one encoded address (family, host, port) and appends it to `out` as is.
async fn read_address<R: AsyncRead + Unpin>(reader: &mut R, out: &mut Vec<u8>) -> Result<()> {
    let family = reader.read_u8().await?;
    out.push(family);
    read_address_body(reader, family, out).await
}

async fn read_address_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    family: u8,
    out: &mut Vec<u8>,
) -> Result<()> {
    let host_len = match family {
        FAMILY_IPV4 => 4,
        FAMILY_IPV6 => 16,
        FAMILY_FQDN => {
            let len = reader.read_u8().await?;
            out.push(len);
            usize::from(len)
        }
        other => return Err(Error::InvalidAddressType(other)),
    };
    let start = out.len();
    out.resize(start + host_len + 2, 0);
    reader.read_exact(&mut out[start..]).await?;
    Ok(())
}

/// Splits an `address | payload` datagram.
fn decode_datagram(datagram: &[u8]) -> Result<(Endpoint, &[u8])> {
    let truncated = || Error::Io(io::Error::from(io::ErrorKind::UnexpectedEof));
    let (&family, rest) = datagram.split_first().ok_or_else(truncated)?;
    let (host, rest) = match family {
        FAMILY_IPV4 => {
            let octets: [u8; 4] = rest.get(..4).ok_or_else(truncated)?.try_into().expect("4 bytes");
            (Ipv4Addr::from(octets).to_string(), &rest[4..])
        }
        FAMILY_IPV6 => {
            let octets: [u8; 16] =
                rest.get(..16).ok_or_else(truncated)?.try_into().expect("16 bytes");
            (Ipv6Addr::from(octets).to_string(), &rest[16..])
        }
        FAMILY_FQDN => {
            let (&len, rest) = rest.split_first().ok_or_else(truncated)?;
            let name = rest.get(..usize::from(len)).ok_or_else(truncated)?;
            let name = std::str::from_utf8(name).map_err(|_| Error::InvalidDomain)?;
            if name.is_empty() {
                return Err(Error::InvalidDomain);
            }
            (name.to_owned(), &rest[usize::from(len)..])
        }
        other => return Err(Error::InvalidAddressType(other)),
    };
    let port = rest.get(..2).ok_or_else(truncated)?;
    let port = u16::from_be_bytes([port[0], port[1]]);
    Ok((Endpoint::new(host, port), &rest[2..]))
}

fn encode_address(address: SocketAddr, out: &mut Vec<u8>) {
    let address = canonical_address(address);
    match address.ip() {
        IpAddr::V4(ip) => {
            out.push(FAMILY_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(FAMILY_IPV6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&address.port().to_be_bytes());
}

/// Per-packet mode: `address | length | payload`.
fn encode_with_address(source: SocketAddr, payload: &[u8], out: &mut Vec<u8>) {
    encode_address(source, out);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

/// Connected mode: `length | payload`.
fn encode_connected(_source: SocketAddr, payload: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}
