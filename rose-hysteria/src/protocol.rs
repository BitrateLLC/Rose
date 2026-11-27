use crate::{Error, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(crate) const HYSTERIA_V1_PROTOCOL_VERSION: u8 = 0x03;
pub(crate) const MAX_AUTH_LEN: usize = 4096;
pub(crate) const MAX_HOST_LEN: usize = 1024;
pub(crate) const MAX_UDP_DATA_LEN: usize = 65535;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ClientHello {
    pub(crate) send_bps: u64,
    pub(crate) recv_bps: u64,
    pub(crate) auth: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ServerHello {
    pub(crate) ok: bool,
    pub(crate) send_bps: u64,
    pub(crate) recv_bps: u64,
    pub(crate) message: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ClientRequest {
    pub(crate) udp: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ServerResponse {
    pub(crate) ok: bool,
    pub(crate) udp_session_id: u32,
    pub(crate) message: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct UdpMessage {
    pub(crate) session_id: u32,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) msg_id: u16,
    pub(crate) frag_id: u8,
    pub(crate) frag_count: u8,
    pub(crate) data: Vec<u8>,
}

/// Reads Hysteria v1 (protocol v3) `ClientHello`:
/// `[1B Version (0x03)][8B SendBPS][8B RecvBPS][2B AuthLen][Auth bytes]`.
pub(crate) async fn read_client_hello<R: AsyncRead + Unpin>(reader: &mut R) -> Result<ClientHello> {
    let mut fixed = [0u8; 19];
    reader.read_exact(&mut fixed).await?;
    if fixed[0] != HYSTERIA_V1_PROTOCOL_VERSION {
        return Err(Error::Protocol(format!(
            "unsupported Hysteria v1 protocol version: 0x{:02x} (expected 0x03)",
            fixed[0]
        )));
    }
    let send_bps = u64::from_be_bytes(fixed[1..9].try_into().unwrap());
    let recv_bps = u64::from_be_bytes(fixed[9..17].try_into().unwrap());
    let auth_len = u16::from_be_bytes([fixed[17], fixed[18]]) as usize;
    if auth_len > MAX_AUTH_LEN {
        return Err(Error::Protocol(
            "ClientHello auth exceeds maximum length".into(),
        ));
    }
    let mut auth = vec![0u8; auth_len];
    reader.read_exact(&mut auth).await?;
    Ok(ClientHello {
        send_bps,
        recv_bps,
        auth,
    })
}

pub(crate) async fn write_server_hello<W: AsyncWrite + Unpin>(
    writer: &mut W,
    hello: &ServerHello,
) -> Result<()> {
    let msg_bytes = hello.message.as_bytes();
    let msg_len = u16::try_from(msg_bytes.len())
        .map_err(|_| Error::Protocol("ServerHello message too long".into()))?;
    let mut out = Vec::with_capacity(19 + msg_bytes.len());
    out.push(u8::from(hello.ok));
    out.extend_from_slice(&hello.send_bps.to_be_bytes());
    out.extend_from_slice(&hello.recv_bps.to_be_bytes());
    out.extend_from_slice(&msg_len.to_be_bytes());
    out.extend_from_slice(msg_bytes);
    writer.write_all(&out).await?;
    writer.flush().await?;
    Ok(())
}

pub(crate) async fn read_client_request<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<ClientRequest> {
    let mut head = [0u8; 3];
    reader.read_exact(&mut head).await?;
    let udp = head[0] != 0;
    let host_len = u16::from_be_bytes([head[1], head[2]]) as usize;
    if host_len > MAX_HOST_LEN {
        return Err(Error::Protocol("ClientRequest host too long".into()));
    }
    let mut host_buf = vec![0u8; host_len];
    reader.read_exact(&mut host_buf).await?;
    let host = String::from_utf8(host_buf)
        .map_err(|_| Error::Protocol("ClientRequest host is not valid UTF-8".into()))?;
    let mut port_buf = [0u8; 2];
    reader.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);
    Ok(ClientRequest { udp, host, port })
}

pub(crate) async fn write_server_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &ServerResponse,
) -> Result<()> {
    let msg_bytes = resp.message.as_bytes();
    let msg_len = u16::try_from(msg_bytes.len())
        .map_err(|_| Error::Protocol("ServerResponse message too long".into()))?;
    let mut out = Vec::with_capacity(7 + msg_bytes.len());
    out.push(u8::from(resp.ok));
    out.extend_from_slice(&resp.udp_session_id.to_be_bytes());
    out.extend_from_slice(&msg_len.to_be_bytes());
    out.extend_from_slice(msg_bytes);
    writer.write_all(&out).await?;
    writer.flush().await?;
    Ok(())
}

pub(crate) fn decode_udp_message(raw: &[u8]) -> Option<UdpMessage> {
    if raw.len() < 6 {
        return None;
    }
    let session_id = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let host_len = u16::from_be_bytes([raw[4], raw[5]]) as usize;
    if host_len > MAX_HOST_LEN {
        return None;
    }
    let after_host = 6usize.checked_add(host_len)?;
    if raw.len() < after_host.checked_add(8)? {
        return None;
    }
    let host = std::str::from_utf8(&raw[6..after_host]).ok()?.to_string();
    let port = u16::from_be_bytes([raw[after_host], raw[after_host + 1]]);
    let msg_id = u16::from_be_bytes([raw[after_host + 2], raw[after_host + 3]]);
    let frag_id = raw[after_host + 4];
    let frag_count = raw[after_host + 5];
    let data_len = u16::from_be_bytes([raw[after_host + 6], raw[after_host + 7]]) as usize;
    let data_start = after_host + 8;
    let data_end = data_start.checked_add(data_len)?;
    if data_end > raw.len() || data_len > MAX_UDP_DATA_LEN {
        return None;
    }
    Some(UdpMessage {
        session_id,
        host,
        port,
        msg_id,
        frag_id,
        frag_count,
        data: raw[data_start..data_end].to_vec(),
    })
}

pub(crate) fn encode_udp_message(msg: &UdpMessage) -> Option<Vec<u8>> {
    let host_bytes = msg.host.as_bytes();
    let host_len = u16::try_from(host_bytes.len()).ok()?;
    let data_len = u16::try_from(msg.data.len()).ok()?;
    let mut out = Vec::with_capacity(14 + host_bytes.len() + msg.data.len());
    out.extend_from_slice(&msg.session_id.to_be_bytes());
    out.extend_from_slice(&host_len.to_be_bytes());
    out.extend_from_slice(host_bytes);
    out.extend_from_slice(&msg.port.to_be_bytes());
    out.extend_from_slice(&msg.msg_id.to_be_bytes());
    out.push(msg.frag_id);
    out.push(msg.frag_count);
    out.extend_from_slice(&data_len.to_be_bytes());
    out.extend_from_slice(&msg.data);
    Some(out)
}
