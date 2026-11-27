use crate::{Error, Result};
use rose_core::address::{
    decode_socks5_destination, encode_socks5_destination, read_socks5_destination,
};
use rose_core::{Address, Destination};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const VER_SOCKS4: u8 = 0x04;
pub const VER_SOCKS5: u8 = 0x05;

pub const AUTH_NONE: u8 = 0x00;
pub const AUTH_USERPASS: u8 = 0x02;
pub const AUTH_NO_ACCEPTABLE: u8 = 0xff;
pub const AUTH_USERPASS_VER: u8 = 0x01;

pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;

pub const REP_SUCCEEDED: u8 = 0x00;
pub const REP_GENERAL_FAILURE: u8 = 0x01;
pub const REP_NOT_ALLOWED: u8 = 0x02;
pub const REP_HOST_UNREACHABLE: u8 = 0x04;
pub const REP_CONNECTION_REFUSED: u8 = 0x05;
pub const REP_TTL_EXPIRED: u8 = 0x06;
pub const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
pub const REP_ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;

pub const SOCKS4_REP_GRANTED: u8 = 0x5a;
pub const SOCKS4_REP_REJECTED: u8 = 0x5b;

pub(crate) enum Socks5Command {
    Connect(Destination),
    UdpAssociate(Destination),
}

pub(crate) async fn read_socks5_methods<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut n = [0u8; 1];
    reader.read_exact(&mut n).await?;
    let mut methods = vec![0u8; n[0] as usize];
    reader.read_exact(&mut methods).await?;
    Ok(methods)
}

pub(crate) async fn read_socks5_userpass<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(String, String)> {
    let mut ver_ulen = [0u8; 2];
    reader.read_exact(&mut ver_ulen).await?;
    if ver_ulen[0] != AUTH_USERPASS_VER {
        return Err(Error::InvalidRequest);
    }
    let mut ubuf = vec![0u8; ver_ulen[1] as usize];
    reader.read_exact(&mut ubuf).await?;
    let mut plen = [0u8; 1];
    reader.read_exact(&mut plen).await?;
    let mut pbuf = vec![0u8; plen[0] as usize];
    reader.read_exact(&mut pbuf).await?;
    let user = String::from_utf8(ubuf).map_err(|_| Error::AuthenticationFailed)?;
    let pass = String::from_utf8(pbuf).map_err(|_| Error::AuthenticationFailed)?;
    Ok((user, pass))
}

pub(crate) async fn read_socks5_request<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Socks5Command> {
    let mut hdr = [0u8; 3];
    reader.read_exact(&mut hdr).await?;
    if hdr[0] != VER_SOCKS5 || hdr[2] != 0x00 {
        return Err(Error::InvalidRequest);
    }
    let dest = read_socks5_destination(reader).await?;
    match hdr[1] {
        CMD_CONNECT => Ok(Socks5Command::Connect(dest)),
        CMD_UDP_ASSOCIATE => Ok(Socks5Command::UdpAssociate(dest)),
        other => Err(Error::UnsupportedCommand(other)),
    }
}

pub(crate) async fn write_socks5_reply<W: AsyncWrite + Unpin>(
    writer: &mut W,
    rep: u8,
    bind: SocketAddr,
) -> Result<()> {
    let dest = Destination::from(bind);
    let mut out = Vec::with_capacity(3 + dest.socks5_encoded_len()?);
    out.extend_from_slice(&[VER_SOCKS5, rep, 0x00]);
    encode_socks5_destination(&dest, &mut out)?;
    writer.write_all(&out).await?;
    writer.flush().await?;
    Ok(())
}

pub(crate) fn map_error_to_socks5_rep(err: &rose_core::Error) -> u8 {
    match err {
        rose_core::Error::PolicyDenied(_) => REP_NOT_ALLOWED,
        rose_core::Error::InvalidAddressType(_) => REP_ADDRESS_TYPE_NOT_SUPPORTED,
        rose_core::Error::Io(io_err) => match io_err.kind() {
            io::ErrorKind::ConnectionRefused => REP_CONNECTION_REFUSED,
            io::ErrorKind::TimedOut => REP_TTL_EXPIRED,
            io::ErrorKind::PermissionDenied => REP_NOT_ALLOWED,
            io::ErrorKind::AddrNotAvailable => REP_HOST_UNREACHABLE,
            _ => REP_GENERAL_FAILURE,
        },
        _ => REP_GENERAL_FAILURE,
    }
}

/// Reads a SOCKS4 / SOCKS4a CONNECT request after the initial `0x04` version byte.
pub(crate) async fn read_socks4_request<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(Option<String>, Destination)> {
    let mut hdr = [0u8; 7]; // cmd(1) + port(2) + ip(4)
    reader.read_exact(&mut hdr).await?;
    if hdr[0] != CMD_CONNECT {
        return Err(Error::UnsupportedCommand(hdr[0]));
    }
    let port = u16::from_be_bytes([hdr[1], hdr[2]]);
    let ip = Ipv4Addr::new(hdr[3], hdr[4], hdr[5], hdr[6]);
    let userid = read_nul_terminated(reader, 256).await?;
    let user = if userid.is_empty() {
        None
    } else {
        Some(userid)
    };

    // SOCKS4a: 0.0.0.x (x != 0) followed by NUL-terminated domain
    let address = if hdr[3] == 0 && hdr[4] == 0 && hdr[5] == 0 && hdr[6] != 0 {
        let domain = read_nul_terminated(reader, 255).await?;
        if domain.is_empty() {
            return Err(Error::InvalidRequest);
        }
        Address::Domain(domain)
    } else {
        Address::Ipv4(ip)
    };
    Ok((user, Destination::new(address, port)))
}

async fn read_nul_terminated<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> Result<String> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    loop {
        reader.read_exact(&mut b).await?;
        if b[0] == 0 {
            return String::from_utf8(out).map_err(|_| Error::InvalidRequest);
        }
        if out.len() >= max_len {
            return Err(Error::InvalidRequest);
        }
        out.push(b[0]);
    }
}

pub(crate) async fn write_socks4_reply<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u8,
) -> Result<()> {
    writer
        .write_all(&[0x00, status, 0, 0, 0, 0, 0, 0])
        .await?;
    writer.flush().await?;
    Ok(())
}

/// Decodes a SOCKS5 UDP datagram (`RSV(2) + FRAG(1) + SOCKS5_Addr + Payload`).
pub(crate) fn decode_udp_datagram(packet: &[u8]) -> Result<(Destination, &[u8])> {
    if packet.len() < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
        return Err(Error::InvalidUdpPacket);
    }
    let (dest, payload) = decode_socks5_destination(&packet[3..])?;
    Ok((dest, payload))
}

/// Encodes a SOCKS5 UDP datagram (`0x00 0x00 0x00 + SOCKS5_Addr + Payload`).
pub(crate) fn encode_udp_datagram(source: &Destination, payload: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(3 + source.socks5_encoded_len()? + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    encode_socks5_destination(source, &mut out)?;
    out.extend_from_slice(payload);
    Ok(out)
}
