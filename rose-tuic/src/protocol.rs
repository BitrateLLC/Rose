use crate::{Error, Result};
use bytes::{BufMut, Bytes, BytesMut};
use rose_core::{Address, Destination};
use std::net::{Ipv4Addr, Ipv6Addr};
use tokio::io::{AsyncRead, AsyncReadExt};

pub const TUIC_VERSION: u8 = 0x05;

pub const CMD_AUTHENTICATE: u8 = 0x00;
pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_PACKET: u8 = 0x02;
pub const CMD_DISSOCIATE: u8 = 0x03;
pub const CMD_HEARTBEAT: u8 = 0x04;

pub const ADDR_NONE: u8 = 0xff;
pub const ADDR_DOMAIN: u8 = 0x00;
pub const ADDR_IPV4: u8 = 0x01;
pub const ADDR_IPV6: u8 = 0x02;

const READ_CHUNK_SIZE: usize = 16 * 1024;

/// Parsed TUIC v5 UDP packet fragment.
#[derive(Debug, Clone)]
pub struct PacketFragment {
    pub assoc_id: u16,
    pub pkt_id: u16,
    pub frag_total: u8,
    pub frag_id: u8,
    pub destination: Option<Destination>,
    pub payload: Bytes,
}

pub fn encode_tuic_address(dest: Option<&Destination>, out: &mut BytesMut) -> Result<()> {
    let Some(dest) = dest else {
        out.put_u8(ADDR_NONE);
        return Ok(());
    };
    if dest.port == 0 {
        return Err(Error::InvalidAddress);
    }
    match &dest.address {
        Address::Domain(domain) => {
            let len = u8::try_from(domain.len()).map_err(|_| Error::InvalidAddress)?;
            if len == 0 {
                return Err(Error::InvalidAddress);
            }
            out.put_u8(ADDR_DOMAIN);
            out.put_u8(len);
            out.extend_from_slice(domain.as_bytes());
        }
        Address::Ipv4(ip) => {
            out.put_u8(ADDR_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        Address::Ipv6(ip) => {
            out.put_u8(ADDR_IPV6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.put_u16(dest.port);
    Ok(())
}

pub fn decode_tuic_address(buf: &[u8]) -> Result<(Option<Destination>, usize)> {
    if buf.is_empty() {
        return Err(Error::InvalidAddress);
    }
    match buf[0] {
        ADDR_NONE => Ok((None, 1)),
        ADDR_DOMAIN => {
            if buf.len() < 2 {
                return Err(Error::InvalidAddress);
            }
            let len = buf[1] as usize;
            if len == 0 || buf.len() < 2 + len + 2 {
                return Err(Error::InvalidAddress);
            }
            let domain = std::str::from_utf8(&buf[2..2 + len])
                .map_err(|_| Error::InvalidAddress)?
                .to_string();
            let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
            if port == 0 {
                return Err(Error::InvalidAddress);
            }
            Ok((Some(Destination::domain(domain, port)), 4 + len))
        }
        ADDR_IPV4 => {
            if buf.len() < 1 + 4 + 2 {
                return Err(Error::InvalidAddress);
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            if port == 0 {
                return Err(Error::InvalidAddress);
            }
            Ok((
                Some(Destination {
                    address: Address::Ipv4(ip),
                    port,
                }),
                7,
            ))
        }
        ADDR_IPV6 => {
            if buf.len() < 1 + 16 + 2 {
                return Err(Error::InvalidAddress);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            if port == 0 {
                return Err(Error::InvalidAddress);
            }
            Ok((
                Some(Destination {
                    address: Address::Ipv6(ip),
                    port,
                }),
                19,
            ))
        }
        _ => Err(Error::InvalidAddress),
    }
}

pub async fn read_tuic_address<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Destination>> {
    let mut atyp = [0u8; 1];
    reader.read_exact(&mut atyp).await?;
    match atyp[0] {
        ADDR_NONE => Ok(None),
        ADDR_DOMAIN => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len).await?;
            if len[0] == 0 {
                return Err(Error::InvalidAddress);
            }
            let mut domain = vec![0u8; len[0] as usize];
            reader.read_exact(&mut domain).await?;
            let domain = String::from_utf8(domain).map_err(|_| Error::InvalidAddress)?;
            let mut port = [0u8; 2];
            reader.read_exact(&mut port).await?;
            let port = u16::from_be_bytes(port);
            if port == 0 {
                return Err(Error::InvalidAddress);
            }
            Ok(Some(Destination::domain(domain, port)))
        }
        ADDR_IPV4 => {
            let mut buf = [0u8; 6];
            reader.read_exact(&mut buf).await?;
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            if port == 0 {
                return Err(Error::InvalidAddress);
            }
            Ok(Some(Destination {
                address: Address::Ipv4(Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3])),
                port,
            }))
        }
        ADDR_IPV6 => {
            let mut buf = [0u8; 18];
            reader.read_exact(&mut buf).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            if port == 0 {
                return Err(Error::InvalidAddress);
            }
            Ok(Some(Destination {
                address: Address::Ipv6(Ipv6Addr::from(octets)),
                port,
            }))
        }
        _ => Err(Error::InvalidAddress),
    }
}

/// Decodes a TUIC v5 `Packet` command from a raw byte slice (starting AFTER `VER` and `CMD_PACKET`).
pub fn decode_packet_body(buf: &[u8]) -> Result<PacketFragment> {
    if buf.len() < 8 {
        return Err(Error::InvalidPacket);
    }
    let assoc_id = u16::from_be_bytes([buf[0], buf[1]]);
    let pkt_id = u16::from_be_bytes([buf[2], buf[3]]);
    let frag_total = buf[4];
    let frag_id = buf[5];
    let size = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    if frag_total == 0 || frag_id >= frag_total {
        return Err(Error::InvalidPacket);
    }
    let (destination, addr_len) = decode_tuic_address(&buf[8..])?;
    let payload_start = 8 + addr_len;
    if buf.len() < payload_start + size {
        return Err(Error::InvalidPacket);
    }
    let payload = Bytes::copy_from_slice(&buf[payload_start..payload_start + size]);
    Ok(PacketFragment {
        assoc_id,
        pkt_id,
        frag_total,
        frag_id,
        destination,
        payload,
    })
}

/// Reads a TUIC v5 `Packet` command body incrementally (without pre-allocating 64 KiB upfront).
pub async fn read_packet_body<R: AsyncRead + Unpin>(reader: &mut R) -> Result<PacketFragment> {
    let mut head = [0u8; 8];
    reader.read_exact(&mut head).await?;
    let assoc_id = u16::from_be_bytes([head[0], head[1]]);
    let pkt_id = u16::from_be_bytes([head[2], head[3]]);
    let frag_total = head[4];
    let frag_id = head[5];
    let size = u16::from_be_bytes([head[6], head[7]]) as usize;
    if frag_total == 0 || frag_id >= frag_total {
        return Err(Error::InvalidPacket);
    }
    let destination = read_tuic_address(reader).await?;
    let mut data = BytesMut::with_capacity(size.min(READ_CHUNK_SIZE));
    let mut remaining = size;
    let mut scratch = [0u8; 4096];
    while remaining > 0 {
        let take = remaining.min(scratch.len());
        reader.read_exact(&mut scratch[..take]).await?;
        data.extend_from_slice(&scratch[..take]);
        remaining -= take;
    }
    Ok(PacketFragment {
        assoc_id,
        pkt_id,
        frag_total,
        frag_id,
        destination,
        payload: data.freeze(),
    })
}

/// Encodes a full TUIC v5 `Packet` frame (`VER + CMD_PACKET + header + ADDR + payload`).
pub fn encode_packet_frame(
    assoc_id: u16,
    pkt_id: u16,
    frag_total: u8,
    frag_id: u8,
    dest: Option<&Destination>,
    payload: &[u8],
) -> Result<Bytes> {
    let size = u16::try_from(payload.len()).map_err(|_| Error::InvalidPacket)?;
    let mut out = BytesMut::with_capacity(12 + 32 + payload.len());
    out.put_u8(TUIC_VERSION);
    out.put_u8(CMD_PACKET);
    out.put_u16(assoc_id);
    out.put_u16(pkt_id);
    out.put_u8(frag_total);
    out.put_u8(frag_id);
    out.put_u16(size);
    encode_tuic_address(dest, &mut out)?;
    out.extend_from_slice(payload);
    Ok(out.freeze())
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
