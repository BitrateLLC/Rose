use crate::{Error, Result};
use std::fmt;
use std::str::FromStr;

#[cfg(test)]
#[path = "../tests/unit/uuid.rs"]
mod tests;

/// A 16-byte V2Ray/VLESS user identifier.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Uuid([u8; 16]);

impl Uuid {
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl From<[u8; 16]> for Uuid {
    fn from(value: [u8; 16]) -> Self {
        Self(value)
    }
}

impl From<Uuid> for [u8; 16] {
    fn from(value: Uuid) -> Self {
        value.0
    }
}

impl FromStr for Uuid {
    type Err = Error;

    /// Parses either a standard hyphenated UUID (`8-4-4-4-12`) or a compact
    /// 32-character hexadecimal UUID (case-insensitive).
    fn from_str(input: &str) -> Result<Self> {
        let bytes = input.as_bytes();
        let mut hex = [0u8; 32];
        match bytes.len() {
            32 => hex.copy_from_slice(bytes),
            36 => {
                if bytes[8] != b'-' || bytes[13] != b'-' || bytes[18] != b'-' || bytes[23] != b'-' {
                    return Err(Error::InvalidUuid(input.to_owned()));
                }
                hex[0..8].copy_from_slice(&bytes[0..8]);
                hex[8..12].copy_from_slice(&bytes[9..13]);
                hex[12..16].copy_from_slice(&bytes[14..18]);
                hex[16..20].copy_from_slice(&bytes[19..23]);
                hex[20..32].copy_from_slice(&bytes[24..36]);
            }
            _ => return Err(Error::InvalidUuid(input.to_owned())),
        }

        let mut out = [0u8; 16];
        for (index, slot) in out.iter_mut().enumerate() {
            let high = hex_nibble(hex[index * 2])
                .ok_or_else(|| Error::InvalidUuid(input.to_owned()))?;
            let low = hex_nibble(hex[index * 2 + 1])
                .ok_or_else(|| Error::InvalidUuid(input.to_owned()))?;
            *slot = (high << 4) | low;
        }
        Ok(Self(out))
    }
}

impl TryFrom<&str> for Uuid {
    type Error = Error;

    fn try_from(value: &str) -> Result<Self> {
        value.parse()
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.0;
        write!(
            f,
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
        )
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
