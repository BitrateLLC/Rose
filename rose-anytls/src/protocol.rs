use crate::{Error, Result};
use bytes::{BufMut, Bytes, BytesMut};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const CMD_WASTE: u8 = 0;
pub const CMD_SYN: u8 = 1;
pub const CMD_PSH: u8 = 2;
pub const CMD_FIN: u8 = 3;
pub const CMD_SETTINGS: u8 = 4;
pub const CMD_ALERT: u8 = 5;
pub const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
pub const CMD_SYNACK: u8 = 7;
pub const CMD_HEART_REQUEST: u8 = 8;
pub const CMD_HEART_RESPONSE: u8 = 9;
pub const CMD_SERVER_SETTINGS: u8 = 10;

pub const FRAME_HEADER_LEN: usize = 7;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub cmd: u8,
    pub stream_id: u32,
    pub data: Bytes,
}

impl Frame {
    pub fn new(cmd: u8, stream_id: u32, data: impl Into<Bytes>) -> Self {
        Self {
            cmd,
            stream_id,
            data: data.into(),
        }
    }
}

pub fn hash_password(password: &str) -> [u8; 32] {
    let digest = Sha256::digest(password.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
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

/// Reads ONLY the 32-byte `sha256(password)` hash so auth can reject immediately without reading padding0.
pub(crate) async fn read_auth_hash<R: AsyncRead + Unpin>(reader: &mut R) -> Result<[u8; 32]> {
    let mut hash = [0u8; 32];
    reader.read_exact(&mut hash).await?;
    Ok(hash)
}

/// Reads and discards `padding0_len (u16 BE) + padding0` after authentication has succeeded.
pub(crate) async fn read_auth_padding0<R: AsyncRead + Unpin>(reader: &mut R) -> Result<()> {
    let mut len_buf = [0u8; 2];
    reader.read_exact(&mut len_buf).await?;
    let mut remaining = u16::from_be_bytes(len_buf) as usize;
    let mut discard = [0u8; 1024];
    while remaining > 0 {
        let to_read = remaining.min(discard.len());
        reader.read_exact(&mut discard[..to_read]).await?;
        remaining -= to_read;
    }
    Ok(())
}

/// Reads a single AnyTLS session frame. Returns `Ok(None)` on clean EOF at a frame boundary.
pub(crate) async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Frame>> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    let n = reader.read(&mut header[..1]).await?;
    if n == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut header[1..]).await?;

    let cmd = header[0];
    let stream_id = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let data_len = u16::from_be_bytes([header[5], header[6]]) as usize;

    let data = if data_len == 0 {
        Bytes::new()
    } else {
        let mut buf = BytesMut::zeroed(data_len);
        reader.read_exact(&mut buf).await?;
        buf.freeze()
    };

    Ok(Some(Frame {
        cmd,
        stream_id,
        data,
    }))
}

/// Encodes `frame` into `buf` so multiple frames or header+payload go out in a single `write_all`
/// (avoiding deterministic 29-byte TLS record fingerprints on the wire).
pub(crate) fn encode_frame_into(frame: &Frame, buf: &mut BytesMut) -> Result<()> {
    let data_len = u16::try_from(frame.data.len()).map_err(|_| Error::InvalidFrame)?;
    buf.reserve(FRAME_HEADER_LEN + frame.data.len());
    buf.put_u8(frame.cmd);
    buf.put_u32(frame.stream_id);
    buf.put_u16(data_len);
    if !frame.data.is_empty() {
        buf.extend_from_slice(&frame.data);
    }
    Ok(())
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &Frame,
) -> Result<()> {
    let mut buf = BytesMut::with_capacity(FRAME_HEADER_LEN + frame.data.len());
    encode_frame_into(frame, &mut buf)?;
    writer.write_all(&buf).await?;
    Ok(())
}

pub(crate) fn parse_settings(data: &[u8]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(text) = std::str::from_utf8(data) else {
        return map;
    };
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

pub(crate) fn encode_settings(entries: &[(&str, &str)]) -> Bytes {
    let mut out = String::new();
    for (idx, (k, v)) in entries.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    Bytes::from(out)
}

pub(crate) fn is_unexpected_eof(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
    )
}
