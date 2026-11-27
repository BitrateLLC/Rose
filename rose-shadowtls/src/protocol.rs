use crate::crypto::{constant_time_eq, HmacSha1};
use crate::{Error, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(crate) const CONTENT_TYPE_CHANGE_CIPHER_SPEC: u8 = 0x14;
pub(crate) const CONTENT_TYPE_ALERT: u8 = 0x15;
pub(crate) const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
pub(crate) const CONTENT_TYPE_APPLICATION_DATA: u8 = 0x17;

pub(crate) const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
pub(crate) const HANDSHAKE_SERVER_HELLO: u8 = 0x02;

pub(crate) const MAX_TLS_RECORD_LEN: usize = 16384 + 256;
pub(crate) const TLS_RECORD_HEADER_LEN: usize = 5;

#[derive(Clone, Debug)]
pub(crate) struct TlsRecord {
    pub(crate) content_type: u8,
    pub(crate) version: [u8; 2],
    pub(crate) payload: Vec<u8>,
}

impl TlsRecord {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(TLS_RECORD_HEADER_LEN + self.payload.len());
        out.push(self.content_type);
        out.extend_from_slice(&self.version);
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }
}

pub(crate) async fn read_tls_record<R: AsyncRead + Unpin>(reader: &mut R) -> Result<TlsRecord> {
    let mut header = [0u8; TLS_RECORD_HEADER_LEN];
    reader.read_exact(&mut header).await?;
    let content_type = header[0];
    if !matches!(
        content_type,
        CONTENT_TYPE_CHANGE_CIPHER_SPEC
            | CONTENT_TYPE_ALERT
            | CONTENT_TYPE_HANDSHAKE
            | CONTENT_TYPE_APPLICATION_DATA
    ) {
        return Err(Error::InvalidTlsRecord(format!(
            "unexpected content type 0x{content_type:02x}"
        )));
    }
    let version = [header[1], header[2]];
    if version[0] != 0x03 || version[1] > 0x04 {
        return Err(Error::InvalidTlsRecord(format!(
            "unexpected TLS record version {:02x}{:02x}",
            version[0], version[1]
        )));
    }
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > MAX_TLS_RECORD_LEN {
        return Err(Error::InvalidTlsRecord(format!(
            "record length {len} exceeds maximum"
        )));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(TlsRecord {
        content_type,
        version,
        payload,
    })
}

pub(crate) async fn write_tls_record<W: AsyncWrite + Unpin>(
    writer: &mut W,
    record: &TlsRecord,
) -> Result<()> {
    let bytes = record.encode();
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

#[derive(Clone, Debug)]
pub(crate) struct ParsedClientHello {
    pub(crate) server_name: Option<String>,
    /// Exact 32-byte session ID if present and 32 bytes long.
    pub(crate) session_id: Option<[u8; 32]>,
    /// Byte offset inside the TLS record payload where the 32-byte session ID begins.
    pub(crate) session_id_offset: Option<usize>,
}

/// Parses a TLS `ClientHello` handshake record payload to extract SNI and 32-byte SessionID.
pub(crate) fn parse_client_hello(payload: &[u8]) -> Option<ParsedClientHello> {
    if payload.len() < 4 + 2 + 32 + 1 {
        return None;
    }
    if payload[0] != HANDSHAKE_CLIENT_HELLO {
        return None;
    }
    let msg_len = ((payload[1] as usize) << 16)
        | ((payload[2] as usize) << 8)
        | (payload[3] as usize);
    if 4 + msg_len > payload.len() {
        return None;
    }
    let body = &payload[..4 + msg_len];
    let mut pos = 4 + 2 + 32; // handshake hdr(4) + legacy_version(2) + random(32)
    if pos >= body.len() {
        return None;
    }
    let sid_len = body[pos] as usize;
    pos += 1;
    if pos + sid_len > body.len() {
        return None;
    }
    let (session_id, session_id_offset) = if sid_len == 32 {
        let mut sid = [0u8; 32];
        sid.copy_from_slice(&body[pos..pos + 32]);
        (Some(sid), Some(pos))
    } else {
        (None, None)
    };
    pos += sid_len;

    // cipher_suites
    if pos + 2 > body.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + cs_len > body.len() {
        return None;
    }
    pos += cs_len;

    // compression_methods
    if pos + 1 > body.len() {
        return None;
    }
    let comp_len = body[pos] as usize;
    pos += 1;
    if pos + comp_len > body.len() {
        return None;
    }
    pos += comp_len;

    // extensions (optional)
    let mut server_name = None;
    if pos + 2 <= body.len() {
        let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let ext_end = (pos + ext_total).min(body.len());
        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_len > ext_end {
                break;
            }
            if ext_type == 0x0000 {
                server_name = parse_sni_extension(&body[pos..pos + ext_len]);
            }
            pos += ext_len;
        }
    }

    Some(ParsedClientHello {
        server_name,
        session_id,
        session_id_offset,
    })
}

fn parse_sni_extension(ext: &[u8]) -> Option<String> {
    if ext.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
    let mut pos = 2;
    let end = (2 + list_len).min(ext.len());
    while pos + 3 <= end {
        let name_type = ext[pos];
        let name_len = u16::from_be_bytes([ext[pos + 1], ext[pos + 2]]) as usize;
        pos += 3;
        if pos + name_len > end {
            return None;
        }
        if name_type == 0x00 {
            let s = std::str::from_utf8(&ext[pos..pos + name_len]).ok()?;
            return Some(s.to_string());
        }
        pos += name_len;
    }
    None
}

/// Verifies a ShadowTLS v3 ClientHello `SessionID[28..32]` HMAC-SHA1 tag.
pub(crate) fn verify_v3_client_hello(
    payload: &[u8],
    sid_offset: usize,
    password: &[u8],
) -> bool {
    if sid_offset + 32 > payload.len() {
        return false;
    }
    let expected = &payload[sid_offset + 28..sid_offset + 32];
    let mut mac = HmacSha1::new(password);
    mac.update(&payload[..sid_offset + 28]);
    mac.update(&[0u8; 4]);
    mac.update(&payload[sid_offset + 32..]);
    let computed = mac.digest4();
    constant_time_eq(&computed, expected)
}

#[derive(Clone, Debug)]
pub(crate) struct ParsedServerHello {
    pub(crate) server_random: [u8; 32],
    pub(crate) is_tls13: bool,
}

/// Parses a TLS `ServerHello` handshake record payload to extract `ServerRandom` and TLS 1.3 flag.
pub(crate) fn parse_server_hello(payload: &[u8]) -> Option<ParsedServerHello> {
    if payload.len() < 4 + 2 + 32 + 1 {
        return None;
    }
    if payload[0] != HANDSHAKE_SERVER_HELLO {
        return None;
    }
    let msg_len = ((payload[1] as usize) << 16)
        | ((payload[2] as usize) << 8)
        | (payload[3] as usize);
    if 4 + msg_len > payload.len() {
        return None;
    }
    let body = &payload[..4 + msg_len];
    let mut server_random = [0u8; 32];
    server_random.copy_from_slice(&body[6..38]);

    let mut pos = 38;
    let sid_len = body[pos] as usize;
    pos += 1;
    if pos + sid_len + 3 > body.len() {
        return Some(ParsedServerHello {
            server_random,
            is_tls13: false,
        });
    }
    pos += sid_len + 2 + 1; // sid + cipher_suite(2) + compression(1)

    let mut is_tls13 = false;
    if pos + 2 <= body.len() {
        let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let ext_end = (pos + ext_total).min(body.len());
        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_len > ext_end {
                break;
            }
            if ext_type == 0x002b && ext_len == 2 && body[pos] == 0x03 && body[pos + 1] == 0x04 {
                is_tls13 = true;
            }
            pos += ext_len;
        }
    }

    Some(ParsedServerHello {
        server_random,
        is_tls13,
    })
}

pub(crate) fn is_valid_sni_domain(sni: &str) -> bool {
    if sni.is_empty() || sni.len() > 253 {
        return false;
    }
    if sni.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    sni.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}
