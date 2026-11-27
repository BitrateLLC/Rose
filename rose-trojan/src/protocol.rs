use crate::{Error, Result};
use rose_core::address::{encode_socks5_destination, read_socks5_destination};
use rose_core::Destination;
use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[cfg(test)]
#[path = "../tests/unit/protocol.rs"]
mod tests;

pub const PASSWORD_HASH_LEN: usize = 56;
pub const COMMAND_TCP: u8 = 0x01;
pub const COMMAND_UDP: u8 = 0x03;
pub const MAX_UDP_PAYLOAD: usize = u16::MAX as usize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Command {
    Tcp,
    Udp,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RequestHeader {
    pub command: Command,
    pub destination: Destination,
}

/// Computes the 56-byte lowercase ASCII hex SHA-224 digest of a Trojan password.
pub fn hash_password(password: &str) -> [u8; PASSWORD_HASH_LEN] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha224::digest(password.as_bytes());
    let mut out = [0u8; PASSWORD_HASH_LEN];
    for (i, byte) in digest.iter().enumerate() {
        out[i * 2] = HEX[(byte >> 4) as usize];
        out[i * 2 + 1] = HEX[(byte & 0x0f) as usize];
    }
    out
}

/// Parses `Command(1B) + SOCKS5_Destination + CRLF(2B)` after the 56-byte
/// password hash and its trailing `\r\n` have already been verified.
pub(crate) async fn read_request_after_hash<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<RequestHeader> {
    let mut cmd = [0u8; 1];
    reader.read_exact(&mut cmd).await?;
    let command = match cmd[0] {
        COMMAND_TCP => Command::Tcp,
        COMMAND_UDP => Command::Udp,
        other => return Err(Error::UnsupportedCommand(other)),
    };
    let destination = read_socks5_destination(reader).await?;
    let mut crlf = [0u8; 2];
    reader.read_exact(&mut crlf).await?;
    if crlf != *b"\r\n" {
        return Err(Error::InvalidHeader);
    }
    Ok(RequestHeader {
        command,
        destination,
    })
}

/// Reads one Trojan UDP packet (`SOCKS5_Addr + Length(2B BE) + CRLF + Payload`).
/// Returns `Ok(None)` on clean EOF before the next packet starts.
pub(crate) async fn read_udp_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<(Destination, Vec<u8>)>> {
    let mut first = [0u8; 1];
    let n = reader.read(&mut first).await?;
    if n == 0 {
        return Ok(None);
    }
    let mut chained = tokio::io::AsyncReadExt::chain(&first[..], reader);
    let destination = read_socks5_destination(&mut chained).await?;
    let mut len_crlf = [0u8; 4];
    chained.read_exact(&mut len_crlf).await?;
    let payload_len = u16::from_be_bytes([len_crlf[0], len_crlf[1]]) as usize;
    if payload_len > MAX_UDP_PAYLOAD || len_crlf[2..4] != *b"\r\n" {
        return Err(Error::InvalidPacket);
    }
    let mut payload = vec![0u8; payload_len];
    chained.read_exact(&mut payload).await?;
    Ok(Some((destination, payload)))
}

/// Writes one Trojan UDP packet (`SOCKS5_Addr + Length(2B BE) + CRLF + Payload`).
pub(crate) async fn write_udp_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    destination: &Destination,
    payload: &[u8],
) -> Result<()> {
    if payload.len() > MAX_UDP_PAYLOAD {
        return Err(Error::InvalidPacket);
    }
    let mut frame = Vec::with_capacity(32 + payload.len());
    encode_socks5_destination(destination, &mut frame)?;
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(b"\r\n");
    frame.extend_from_slice(payload);
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}
