use crate::{Error, Result};
use bytes::{BufMut, Bytes, BytesMut};
use rose_core::{Address, Destination};
use std::net::IpAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const HYSTERIA_TCP_REQUEST_TYPE: u64 = 0x401;
pub const TCP_STATUS_OK: u8 = 0x00;
pub const TCP_STATUS_ERROR: u8 = 0x01;

const MAX_ADDR_LEN: usize = 2048;
const MAX_PADDING_LEN: usize = 4096;

/// Encodes an integer using RFC 9000 QUIC variable-length integer encoding.
pub fn encode_varint(value: u64, out: &mut BytesMut) {
    if value < (1 << 6) {
        out.put_u8(value as u8);
    } else if value < (1 << 14) {
        out.put_u16((value as u16) | 0x4000);
    } else if value < (1 << 30) {
        out.put_u32((value as u32) | 0x8000_0000);
    } else {
        out.put_u64((value & 0x3fff_ffff_ffff_ffff) | 0xc000_0000_0000_0000);
    }
}

/// Decodes a QUIC variable-length integer from `buf`, returning `(value, bytes_consumed)`.
pub fn decode_varint(buf: &[u8]) -> Result<(u64, usize)> {
    if buf.is_empty() {
        return Err(Error::InvalidVarint);
    }
    let first = buf[0];
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return Err(Error::InvalidVarint);
    }
    let mut val = (first & 0x3f) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | (b as u64);
    }
    Ok((val, len))
}

/// Reads a QUIC variable-length integer from an async reader.
pub async fn read_varint<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u64> {
    let mut first = [0u8; 1];
    reader.read_exact(&mut first).await?;
    let len = 1usize << (first[0] >> 6);
    let mut val = (first[0] & 0x3f) as u64;
    if len > 1 {
        let mut rest = [0u8; 7];
        reader.read_exact(&mut rest[..len - 1]).await?;
        for &b in &rest[..len - 1] {
            val = (val << 8) | (b as u64);
        }
    }
    Ok(val)
}

/// Reads the body of a Hysteria 2 TCP request (after `0x401` varint has been consumed).
pub async fn read_tcp_request<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Destination> {
    let addr_len = usize::try_from(read_varint(reader).await?).map_err(|_| Error::InvalidTcpRequest)?;
    if addr_len == 0 || addr_len > MAX_ADDR_LEN {
        return Err(Error::InvalidTcpRequest);
    }
    let mut addr_buf = vec![0u8; addr_len];
    reader.read_exact(&mut addr_buf).await?;
    let addr_str = std::str::from_utf8(&addr_buf).map_err(|_| Error::InvalidTcpRequest)?;
    let dest = parse_host_port(addr_str).ok_or(Error::InvalidTcpRequest)?;

    let padding_len =
        usize::try_from(read_varint(reader).await?).map_err(|_| Error::InvalidTcpRequest)?;
    if padding_len > MAX_PADDING_LEN {
        return Err(Error::InvalidTcpRequest);
    }
    let mut rem = padding_len;
    let mut skip = [0u8; 512];
    while rem > 0 {
        let take = rem.min(skip.len());
        reader.read_exact(&mut skip[..take]).await?;
        rem -= take;
    }

    Ok(dest)
}

/// Writes a Hysteria 2 TCP response header (`status + varint(msg_len) + msg + varint(pad_len) + pad`).
pub async fn write_tcp_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u8,
    message: &str,
) -> Result<()> {
    let mut rnd = [0u8; 1];
    let _ = getrandom::getrandom(&mut rnd);
    let pad_len = 64 + (rnd[0] as usize % 64);

    let mut out = BytesMut::with_capacity(1 + 4 + message.len() + 4 + pad_len);
    out.put_u8(status);
    encode_varint(message.len() as u64, &mut out);
    out.extend_from_slice(message.as_bytes());
    encode_varint(pad_len as u64, &mut out);
    out.put_bytes(0, pad_len);

    writer.write_all(&out).await?;
    Ok(())
}

/// Decoded Hysteria 2 QUIC Datagram UDP packet.
#[derive(Debug, Clone)]
pub struct UdpMessage {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub addr: String,
    pub payload: Bytes,
}

pub fn decode_udp_message(buf: &[u8]) -> Result<UdpMessage> {
    if buf.len() < 9 {
        return Err(Error::InvalidUdpMessage);
    }
    let session_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let packet_id = u16::from_be_bytes([buf[4], buf[5]]);
    let frag_id = buf[6];
    let frag_count = buf[7];
    if frag_count == 0 || frag_id >= frag_count {
        return Err(Error::InvalidUdpMessage);
    }
    let (addr_len, varint_len) = decode_varint(&buf[8..])?;
    let addr_len = usize::try_from(addr_len).map_err(|_| Error::InvalidUdpMessage)?;
    if addr_len > MAX_ADDR_LEN || buf.len() < 8 + varint_len + addr_len {
        return Err(Error::InvalidUdpMessage);
    }
    let addr_start = 8 + varint_len;
    let addr_end = addr_start + addr_len;
    let addr = std::str::from_utf8(&buf[addr_start..addr_end])
        .map_err(|_| Error::InvalidUdpMessage)?
        .to_string();
    let payload = Bytes::copy_from_slice(&buf[addr_end..]);
    Ok(UdpMessage {
        session_id,
        packet_id,
        frag_id,
        frag_count,
        addr,
        payload,
    })
}

pub fn encode_udp_message(msg: &UdpMessage) -> Bytes {
    let mut out = BytesMut::with_capacity(12 + msg.addr.len() + msg.payload.len());
    out.put_u32(msg.session_id);
    out.put_u16(msg.packet_id);
    out.put_u8(msg.frag_id);
    out.put_u8(msg.frag_count);
    encode_varint(msg.addr.len() as u64, &mut out);
    out.extend_from_slice(msg.addr.as_bytes());
    out.extend_from_slice(&msg.payload);
    out.freeze()
}

pub fn parse_host_port(input: &str) -> Option<Destination> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip_str, tail) = rest.split_once(']')?;
        let port_str = tail.strip_prefix(':')?;
        (ip_str, port_str)
    } else {
        trimmed.rsplit_once(':')?
    };
    let port: u16 = port_str.parse().ok()?;
    if port == 0 || host.is_empty() {
        return None;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        Some(Destination {
            address: match ip {
                IpAddr::V4(v4) => Address::Ipv4(v4),
                IpAddr::V6(v6) => Address::Ipv6(v6),
            },
            port,
        })
    } else {
        Some(Destination::domain(host.to_string(), port))
    }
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
