use crate::crypto::{
    fnv1a_32, kdf12, kdf16, open_auth_id, KDF_SALT_HEADER_IV, KDF_SALT_HEADER_KEY,
    KDF_SALT_HEADER_LEN_IV, KDF_SALT_HEADER_LEN_KEY, KDF_SALT_RESP_IV, KDF_SALT_RESP_KEY,
    KDF_SALT_RESP_LEN_IV, KDF_SALT_RESP_LEN_KEY,
};
use crate::{Error, Result};
use rose_core::aes_gcm::aead::{Aead, KeyInit, Payload};
use rose_core::aes_gcm::{Aes128Gcm, Nonce};
use rose_core::address::decode_v2ray_destination;
use rose_core::{Destination, GenerationalReplayFilter, Uuid};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt};

#[cfg(test)]
#[path = "../tests/unit/protocol.rs"]
pub(crate) mod tests;

pub const HEADER_VERSION: u8 = 0x01;

pub const OPTION_CHUNK_STREAM: u8 = 0x01;
pub const OPTION_CHUNK_MASKING: u8 = 0x04;
pub const OPTION_GLOBAL_PADDING: u8 = 0x08;
pub const OPTION_AUTHENTICATED_LENGTH: u8 = 0x10;

pub const COMMAND_TCP: u8 = 0x01;
pub const COMMAND_UDP: u8 = 0x02;
pub const COMMAND_MUX: u8 = 0x03;

/// VMess payload encryption cipher negotiated in the request header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Security {
    Aes128Gcm,
    ChaCha20Poly1305,
    None,
    Zero,
}

impl Security {
    pub fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            0x03 => Ok(Self::Aes128Gcm),
            0x04 => Ok(Self::ChaCha20Poly1305),
            0x05 => Ok(Self::None),
            0x06 => Ok(Self::Zero),
            other => Err(Error::UnsupportedSecurity(other)),
        }
    }

    pub const fn as_byte(self) -> u8 {
        match self {
            Self::Aes128Gcm => 0x03,
            Self::ChaCha20Poly1305 => 0x04,
            Self::None => 0x05,
            Self::Zero => 0x06,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Command {
    Tcp,
    Udp,
    Mux,
}

impl Command {
    fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            COMMAND_TCP => Ok(Self::Tcp),
            COMMAND_UDP => Ok(Self::Udp),
            COMMAND_MUX => Ok(Self::Mux),
            other => Err(Error::UnsupportedCommand(other)),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct UserEntry {
    pub name: Option<String>,
    pub uuid: Uuid,
    pub cmd_key: [u8; 16],
    pub auth_id_key: [u8; 16],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RequestHeader {
    pub user_name: Option<String>,
    pub user_uuid: Uuid,
    pub body_iv: [u8; 16],
    pub body_key: [u8; 16],
    pub response_header: u8,
    pub options: u8,
    pub security: Security,
    pub command: Command,
    pub destination: Option<Destination>,
}

impl RequestHeader {
    pub fn derive_response_keys(&self) -> ([u8; 16], [u8; 16]) {
        let key_hash = Sha256::digest(self.body_key);
        let iv_hash = Sha256::digest(self.body_iv);
        let mut resp_key = [0u8; 16];
        let mut resp_iv = [0u8; 16];
        resp_key.copy_from_slice(&key_hash[..16]);
        resp_iv.copy_from_slice(&iv_hash[..16]);
        (resp_key, resp_iv)
    }
}

/// Tracks recently seen VMess AEAD `AuthID`s in O(1) amortized time and
/// bounded memory to prevent replay attacks within the timestamp window.
pub(crate) struct ReplayGuard {
    filter: GenerationalReplayFilter<[u8; 16]>,
}

const MAX_REPLAY_ENTRIES_PER_GEN: usize = 100_000;

impl ReplayGuard {
    pub fn new(max_time_diff: Duration) -> Self {
        // VMess accepts timestamps in [now - max_time_diff, now + max_time_diff]
        // (total span = 2 * max_time_diff). GenerationalReplayFilter retains an
        // entry for at least 1 generation interval; add +2s slack for second-level
        // timestamp truncation at the boundary.
        let generation_window = max_time_diff
            .saturating_mul(2)
            .saturating_add(Duration::from_secs(2))
            .max(Duration::from_secs(60));
        Self {
            filter: GenerationalReplayFilter::new(generation_window, MAX_REPLAY_ENTRIES_PER_GEN),
        }
    }

    pub fn check_and_insert(&self, auth_id: [u8; 16]) -> Result<()> {
        if self.filter.check_and_insert(auth_id) {
            Ok(())
        } else {
            Err(Error::ReplayDetected)
        }
    }
}

/// Asynchronously reads and authenticates a VMess AEAD request header.
pub(crate) async fn read_aead_request<R: AsyncRead + Unpin>(
    reader: &mut R,
    users: &[UserEntry],
    replay_guard: &ReplayGuard,
    max_time_diff: Duration,
) -> Result<RequestHeader> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    read_aead_request_at(reader, users, replay_guard, max_time_diff, now_unix).await
}

pub(crate) async fn read_aead_request_at<R: AsyncRead + Unpin>(
    reader: &mut R,
    users: &[UserEntry],
    replay_guard: &ReplayGuard,
    max_time_diff: Duration,
    now_unix: i64,
) -> Result<RequestHeader> {
    let mut prefix = [0u8; 16 + 18 + 8];
    reader.read_exact(&mut prefix).await?;

    let mut auth_id = [0u8; 16];
    auth_id.copy_from_slice(&prefix[0..16]);
    let enc_len = &prefix[16..34];
    let nonce = &prefix[34..42];

    let max_skew = max_time_diff.as_secs();
    let matched_user = users
        .iter()
        .find(|u| {
            open_auth_id(&u.auth_id_key, &auth_id)
                .is_some_and(|ts| now_unix.abs_diff(ts) <= max_skew)
        })
        .ok_or(Error::AuthenticationFailed)?;

    replay_guard.check_and_insert(auth_id)?;

    let len_key = kdf16(
        &matched_user.cmd_key,
        &[KDF_SALT_HEADER_LEN_KEY, &auth_id, nonce],
    );
    let len_iv = kdf12(
        &matched_user.cmd_key,
        &[KDF_SALT_HEADER_LEN_IV, &auth_id, nonce],
    );
    let len_cipher = Aes128Gcm::new_from_slice(&len_key).map_err(|_| Error::Crypto)?;
    let len_plain = len_cipher
        .decrypt(
            Nonce::from_slice(&len_iv),
            Payload {
                msg: enc_len,
                aad: &auth_id,
            },
        )
        .map_err(|_| Error::AuthenticationFailed)?;
    if len_plain.len() != 2 {
        return Err(Error::InvalidHeader);
    }
    let header_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    if !(42..=4096).contains(&header_len) {
        return Err(Error::InvalidHeader);
    }

    let mut enc_header = vec![0u8; header_len + 16];
    reader.read_exact(&mut enc_header).await?;

    let hdr_key = kdf16(
        &matched_user.cmd_key,
        &[KDF_SALT_HEADER_KEY, &auth_id, nonce],
    );
    let hdr_iv = kdf12(
        &matched_user.cmd_key,
        &[KDF_SALT_HEADER_IV, &auth_id, nonce],
    );
    let hdr_cipher = Aes128Gcm::new_from_slice(&hdr_key).map_err(|_| Error::Crypto)?;
    let plain = hdr_cipher
        .decrypt(
            Nonce::from_slice(&hdr_iv),
            Payload {
                msg: &enc_header,
                aad: &auth_id,
            },
        )
        .map_err(|_| Error::InvalidHeader)?;

    parse_request_plaintext(&plain, matched_user.uuid, matched_user.name.clone())
}

pub(crate) fn parse_request_plaintext(
    plain: &[u8],
    user_uuid: Uuid,
    user_name: Option<String>,
) -> Result<RequestHeader> {
    if plain.len() < 42 {
        return Err(Error::InvalidHeader);
    }
    let checksum_offset = plain.len() - 4;
    let expected_fnv = fnv1a_32(&plain[..checksum_offset]);
    let actual_fnv = u32::from_be_bytes([
        plain[checksum_offset],
        plain[checksum_offset + 1],
        plain[checksum_offset + 2],
        plain[checksum_offset + 3],
    ]);
    if expected_fnv != actual_fnv {
        return Err(Error::InvalidHeader);
    }

    let version = plain[0];
    if version != HEADER_VERSION {
        return Err(Error::BadVersion(version));
    }

    let mut body_iv = [0u8; 16];
    body_iv.copy_from_slice(&plain[1..17]);
    let mut body_key = [0u8; 16];
    body_key.copy_from_slice(&plain[17..33]);

    let response_header = plain[33];
    let options = plain[34];
    let p_and_sec = plain[35];
    let padding_len = (p_and_sec >> 4) as usize;
    let security = Security::from_byte(p_and_sec & 0x0f)?;
    let _reserved = plain[36];
    let command = Command::from_byte(plain[37])?;

    let body = &plain[38..checksum_offset];
    let (destination, rest) = match command {
        Command::Tcp | Command::Udp => {
            let (dest, tail) = decode_v2ray_destination(body)?;
            (Some(dest), tail)
        }
        Command::Mux => (None, body),
    };

    if rest.len() != padding_len {
        return Err(Error::InvalidHeader);
    }

    Ok(RequestHeader {
        user_name,
        user_uuid,
        body_iv,
        body_key,
        response_header,
        options,
        security,
        command,
        destination,
    })
}

pub(crate) fn encode_aead_response_header(
    resp_body_key: &[u8; 16],
    resp_body_iv: &[u8; 16],
    response_header: u8,
) -> Result<[u8; 38]> {
    let len_key = kdf16(resp_body_key, &[KDF_SALT_RESP_LEN_KEY]);
    let len_iv = kdf12(resp_body_iv, &[KDF_SALT_RESP_LEN_IV]);
    let len_cipher = Aes128Gcm::new_from_slice(&len_key).map_err(|_| Error::Crypto)?;
    let enc_len = len_cipher
        .encrypt(Nonce::from_slice(&len_iv), &[0x00u8, 0x04u8][..])
        .map_err(|_| Error::Crypto)?;

    let hdr_key = kdf16(resp_body_key, &[KDF_SALT_RESP_KEY]);
    let hdr_iv = kdf12(resp_body_iv, &[KDF_SALT_RESP_IV]);
    let hdr_cipher = Aes128Gcm::new_from_slice(&hdr_key).map_err(|_| Error::Crypto)?;
    let enc_hdr = hdr_cipher
        .encrypt(
            Nonce::from_slice(&hdr_iv),
            &[response_header, 0x00, 0x00, 0x00][..],
        )
        .map_err(|_| Error::Crypto)?;

    let mut out = [0u8; 38];
    out[..18].copy_from_slice(&enc_len);
    out[18..38].copy_from_slice(&enc_hdr);
    Ok(out)
}
