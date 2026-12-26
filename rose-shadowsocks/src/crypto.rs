use crate::{Error, Result};
use aes_08::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes_08::{Aes128, Aes256};
use rose_core::aes_gcm::aead::AeadInPlace;
use rose_core::aes_gcm::{Aes128Gcm, Aes256Gcm};
use rose_core::chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};

#[cfg(test)]
#[path = "../tests/unit/crypto.rs"]
mod tests;

pub const AEAD_TAG_LEN: usize = 16;
pub const AES_BLOCK_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const XCHACHA_NONCE_LEN: usize = 24;

pub const SS2022_CONTEXT_SESSION_SUBKEY: &str = "shadowsocks 2022 session subkey";
pub const SS2022_CONTEXT_IDENTITY_SUBKEY: &str = "shadowsocks 2022 identity subkey";

/// Supported Shadowsocks cipher methods (SIP022 2022 + SIP004 classic AEAD).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    // Classic Shadowsocks AEAD (SIP004)
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20IetfPoly1305,
    // Shadowsocks 2022 (SIP022)
    Blake3Aes128Gcm,
    Blake3Aes256Gcm,
    Blake3ChaCha20Poly1305,
}

impl Method {
    pub fn parse(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::ChaCha20IetfPoly1305),
            "2022-blake3-aes-128-gcm" => Ok(Self::Blake3Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Blake3Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Blake3ChaCha20Poly1305),
            other => Err(Error::UnsupportedMethod(other.to_owned())),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20IetfPoly1305 => "chacha20-ietf-poly1305",
            Self::Blake3Aes128Gcm => "2022-blake3-aes-128-gcm",
            Self::Blake3Aes256Gcm => "2022-blake3-aes-256-gcm",
            Self::Blake3ChaCha20Poly1305 => "2022-blake3-chacha20-poly1305",
        }
    }

    pub fn is_2022(self) -> bool {
        matches!(
            self,
            Self::Blake3Aes128Gcm | Self::Blake3Aes256Gcm | Self::Blake3ChaCha20Poly1305
        )
    }

    pub fn is_chacha(self) -> bool {
        matches!(
            self,
            Self::ChaCha20IetfPoly1305 | Self::Blake3ChaCha20Poly1305
        )
    }

    pub fn supports_multi_user(self) -> bool {
        !matches!(self, Self::Blake3ChaCha20Poly1305)
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Blake3Aes128Gcm => 16,
            Self::Aes256Gcm
            | Self::ChaCha20IetfPoly1305
            | Self::Blake3Aes256Gcm
            | Self::Blake3ChaCha20Poly1305 => 32,
        }
    }

    pub fn salt_len(self) -> usize {
        self.key_len()
    }
}

/// Stream/UDP 12-byte-nonce AEAD cipher wrapper.
pub(crate) enum AeadCipher {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha20(Box<ChaCha20Poly1305>),
}

impl AeadCipher {
    pub(crate) fn new(method: Method, key: &[u8]) -> Result<Self> {
        match method {
            Method::Aes128Gcm | Method::Blake3Aes128Gcm => Ok(Self::Aes128(Box::new(
                Aes128Gcm::new_from_slice(key).map_err(|_| Error::Crypto)?,
            ))),
            Method::Aes256Gcm | Method::Blake3Aes256Gcm => Ok(Self::Aes256(Box::new(
                Aes256Gcm::new_from_slice(key).map_err(|_| Error::Crypto)?,
            ))),
            Method::ChaCha20IetfPoly1305 | Method::Blake3ChaCha20Poly1305 => {
                Ok(Self::ChaCha20(Box::new(
                    ChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Crypto)?,
                )))
            }
        }
    }

    pub(crate) fn encrypt_in_place(&self, nonce: &[u8; NONCE_LEN], buf: &mut Vec<u8>) -> Result<()> {
        let res = match self {
            Self::Aes128(c) => c.encrypt_in_place(nonce.into(), b"", buf),
            Self::Aes256(c) => c.encrypt_in_place(nonce.into(), b"", buf),
            Self::ChaCha20(c) => c.encrypt_in_place(nonce.into(), b"", buf),
        };
        res.map_err(|_| Error::Crypto)
    }

    /// Appends the sealed `plaintext` and its tag to `out`, where it is sent from.
    pub(crate) fn seal_into(
        &self,
        nonce: &[u8; NONCE_LEN],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let start = out.len();
        out.reserve(plaintext.len() + AEAD_TAG_LEN);
        out.extend_from_slice(plaintext);
        let body = &mut out[start..];
        let sealed = match self {
            Self::Aes128(c) => c.encrypt_in_place_detached(nonce.into(), b"", body),
            Self::Aes256(c) => c.encrypt_in_place_detached(nonce.into(), b"", body),
            Self::ChaCha20(c) => c.encrypt_in_place_detached(nonce.into(), b"", body),
        };
        let Ok(tag) = sealed else {
            // Never leave plaintext behind in the send buffer.
            out.truncate(start);
            return Err(Error::Crypto);
        };
        out.extend_from_slice(&tag);
        Ok(())
    }

    pub(crate) fn decrypt_in_place(&self, nonce: &[u8; NONCE_LEN], buf: &mut Vec<u8>) -> Result<()> {
        let res = match self {
            Self::Aes128(c) => c.decrypt_in_place(nonce.into(), b"", buf),
            Self::Aes256(c) => c.decrypt_in_place(nonce.into(), b"", buf),
            Self::ChaCha20(c) => c.decrypt_in_place(nonce.into(), b"", buf),
        };
        res.map_err(|_| Error::Crypto)
    }
}

/// AES-128 / AES-256 ECB single-block cipher for SS-2022 EIH and UDP headers.
#[derive(Clone)]
#[allow(clippy::large_enum_variant)] // one per key; boxing would add a pointer chase on every block
pub(crate) enum AesBlockCipher {
    Aes128(Aes128),
    Aes256(Aes256),
}

impl AesBlockCipher {
    pub(crate) fn new(key: &[u8]) -> Result<Self> {
        match key.len() {
            16 => Ok(Self::Aes128(
                Aes128::new_from_slice(key).map_err(|_| Error::Crypto)?,
            )),
            32 => Ok(Self::Aes256(
                Aes256::new_from_slice(key).map_err(|_| Error::Crypto)?,
            )),
            _ => Err(Error::Crypto),
        }
    }

    pub(crate) fn encrypt_block(&self, block: &mut [u8; AES_BLOCK_LEN]) {
        match self {
            Self::Aes128(c) => c.encrypt_block(block.into()),
            Self::Aes256(c) => c.encrypt_block(block.into()),
        }
    }

    pub(crate) fn decrypt_block(&self, block: &mut [u8; AES_BLOCK_LEN]) {
        match self {
            Self::Aes128(c) => c.decrypt_block(block.into()),
            Self::Aes256(c) => c.decrypt_block(block.into()),
        }
    }
}

pub(crate) fn xchacha_encrypt(
    key: &[u8],
    nonce: &[u8; XCHACHA_NONCE_LEN],
    buf: &mut Vec<u8>,
) -> Result<()> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Crypto)?;
    cipher
        .encrypt_in_place(nonce.into(), b"", buf)
        .map_err(|_| Error::Crypto)
}

pub(crate) fn xchacha_decrypt(
    key: &[u8],
    nonce: &[u8; XCHACHA_NONCE_LEN],
    buf: &mut Vec<u8>,
) -> Result<()> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Crypto)?;
    cipher
        .decrypt_in_place(nonce.into(), b"", buf)
        .map_err(|_| Error::Crypto)
}

/// Little-endian 96-bit nonce increment used by both SIP004 and SIP022.
pub(crate) fn increment_nonce_le(nonce: &mut [u8; NONCE_LEN]) {
    for byte in nonce.iter_mut() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            return;
        }
    }
}

/// Parses a Shadowsocks 2022 PSK (Base64 standard or exact-length raw string).
pub(crate) fn parse_ss2022_key(key: &str, expected_len: usize) -> Result<Vec<u8>> {
    if let Ok(decoded) = decode_base64_standard(key.trim())
        && decoded.len() == expected_len
    {
        return Ok(decoded);
    }
    if key.len() == expected_len {
        return Ok(key.as_bytes().to_vec());
    }
    Err(Error::InvalidKey(format!(
        "expected {expected_len}-byte base64 or raw PSK"
    )))
}

/// Standard Base64 decoder (RFC 4648) supporting optional trailing `=`.
pub(crate) fn decode_base64_standard(input: &str) -> Result<Vec<u8>> {
    let trimmed = input.trim_end_matches('=');
    let mut out = Vec::with_capacity((trimmed.len() * 3) / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for byte in trimmed.bytes() {
        let val = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(Error::InvalidKey("invalid base64 character".to_owned())),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    if bits >= 6 {
        return Err(Error::InvalidKey("truncated base64 input".to_owned()));
    }
    Ok(out)
}

/// Derives a classic Shadowsocks master key from `password` via OpenSSL
/// `EVP_BytesToKey` (MD5).
pub(crate) fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev: Option<[u8; 16]> = None;
    while key.len() < key_len {
        let mut input = Vec::with_capacity(password.len() + 16);
        if let Some(p) = prev {
            input.extend_from_slice(&p);
        }
        input.extend_from_slice(password);
        let digest = md5(&input);
        key.extend_from_slice(&digest);
        prev = Some(digest);
    }
    key.truncate(key_len);
    key
}

/// Derives a classic Shadowsocks AEAD (SIP004) session subkey using HKDF-SHA1.
pub(crate) fn derive_aead_subkey(master_key: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    hkdf_sha1(master_key, salt, b"ss-subkey", key_len)
}

/// Derives a Shadowsocks 2022 session subkey using BLAKE3 `derive_key`.
pub(crate) fn derive_ss2022_session_subkey(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let mut km = Vec::with_capacity(psk.len() + salt.len());
    km.extend_from_slice(psk);
    km.extend_from_slice(salt);
    blake3_derive_key(SS2022_CONTEXT_SESSION_SUBKEY, &km, key_len)
}

/// Derives a Shadowsocks 2022 identity subkey for EIH using BLAKE3 `derive_key`.
pub(crate) fn derive_ss2022_identity_subkey(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let mut km = Vec::with_capacity(psk.len() + salt.len());
    km.extend_from_slice(psk);
    km.extend_from_slice(salt);
    blake3_derive_key(SS2022_CONTEXT_IDENTITY_SUBKEY, &km, key_len)
}

/// Computes the 16-byte user PSK hash (`BLAKE3(user_psk)[..16]`) used for EIH.
pub(crate) fn derive_ss2022_user_psk_hash(user_psk: &[u8]) -> [u8; AES_BLOCK_LEN] {
    let digest = blake3_hash(user_psk);
    let mut out = [0u8; AES_BLOCK_LEN];
    out.copy_from_slice(&digest[..AES_BLOCK_LEN]);
    out
}

/// RFC 1321 MD5 hash.
pub(crate) fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0) =
        (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[g])
                    .rotate_left(S[i]),
            );
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

/// RFC 3174 SHA-1 hash.
pub(crate) fn sha1(data: &[u8]) -> [u8; 20] {
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let (mut h0, mut h1, mut h2, mut h3, mut h4) = (
        0x67452301u32,
        0xEFCDAB89u32,
        0x98BADCFEu32,
        0x10325476u32,
        0xC3D2E1F0u32,
    );

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// RFC 2104 HMAC-SHA1.
pub(crate) fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha1(key);
        key_block[..20].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    let mut outer = Vec::with_capacity(64 + 20);
    for b in key_block {
        inner.push(b ^ 0x36);
        outer.push(b ^ 0x5c);
    }
    inner.extend_from_slice(data);
    let inner_hash = sha1(&inner);
    outer.extend_from_slice(&inner_hash);
    sha1(&outer)
}

/// RFC 5869 HKDF-SHA1 (Extract + Expand).
pub(crate) fn hkdf_sha1(ikm: &[u8], salt: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    let actual_salt = if salt.is_empty() { &[0u8; 20][..] } else { salt };
    let prk = hmac_sha1(actual_salt, ikm);

    let mut okm = Vec::with_capacity(out_len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while okm.len() < out_len {
        let mut msg = Vec::with_capacity(prev.len() + info.len() + 1);
        msg.extend_from_slice(&prev);
        msg.extend_from_slice(info);
        msg.push(counter);
        let t = hmac_sha1(&prk, &msg);
        okm.extend_from_slice(&t);
        prev = t.to_vec();
        counter = counter.wrapping_add(1);
    }
    okm.truncate(out_len);
    okm
}

// ============================================================================
// Pure-Rust BLAKE3 reference implementation (hash + derive_key + XOF)
// ============================================================================

const BLAKE3_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const BLAKE3_MSG_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const BLAKE3_BLOCK_LEN: usize = 64;
const BLAKE3_CHUNK_LEN: usize = 1024;
const BLAKE3_CHUNK_START: u32 = 1 << 0;
const BLAKE3_CHUNK_END: u32 = 1 << 1;
const BLAKE3_PARENT: u32 = 1 << 2;
const BLAKE3_ROOT: u32 = 1 << 3;
const BLAKE3_DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const BLAKE3_DERIVE_KEY_MATERIAL: u32 = 1 << 6;

fn blake3_g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn blake3_round(state: &mut [u32; 16], m: &[u32; 16]) {
    blake3_g(state, 0, 4, 8, 12, m[0], m[1]);
    blake3_g(state, 1, 5, 9, 13, m[2], m[3]);
    blake3_g(state, 2, 6, 10, 14, m[4], m[5]);
    blake3_g(state, 3, 7, 11, 15, m[6], m[7]);
    blake3_g(state, 0, 5, 10, 15, m[8], m[9]);
    blake3_g(state, 1, 6, 11, 12, m[10], m[11]);
    blake3_g(state, 2, 7, 8, 13, m[12], m[13]);
    blake3_g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn blake3_compress(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        BLAKE3_IV[0],
        BLAKE3_IV[1],
        BLAKE3_IV[2],
        BLAKE3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut m = *block_words;
    for r in 0..7 {
        blake3_round(&mut state, &m);
        if r < 6 {
            let mut next = [0u32; 16];
            for i in 0..16 {
                next[i] = m[BLAKE3_MSG_PERM[i]];
            }
            m = next;
        }
    }
    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

fn words_from_le_bytes(block: &[u8]) -> [u32; 16] {
    let mut padded = [0u8; BLAKE3_BLOCK_LEN];
    padded[..block.len()].copy_from_slice(block);
    let mut words = [0u32; 16];
    for (i, w) in words.iter_mut().enumerate() {
        *w = u32::from_le_bytes([
            padded[i * 4],
            padded[i * 4 + 1],
            padded[i * 4 + 2],
            padded[i * 4 + 3],
        ]);
    }
    words
}

struct Blake3Output {
    input_cv: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Blake3Output {
    fn chaining_value(&self) -> [u32; 8] {
        let full = blake3_compress(
            &self.input_cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        );
        let mut cv = [0u32; 8];
        cv.copy_from_slice(&full[..8]);
        cv
    }

    fn root_output_bytes(&self, out_len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(out_len);
        let mut output_block_counter = 0u64;
        while out.len() < out_len {
            let words = blake3_compress(
                &self.input_cv,
                &self.block_words,
                output_block_counter,
                self.block_len,
                self.flags | BLAKE3_ROOT,
            );
            for w in words {
                let bytes = w.to_le_bytes();
                let take = (out_len - out.len()).min(4);
                out.extend_from_slice(&bytes[..take]);
                if out.len() == out_len {
                    break;
                }
            }
            output_block_counter += 1;
        }
        out
    }
}

fn blake3_chunk_output(
    key_words: &[u32; 8],
    chunk: &[u8],
    chunk_counter: u64,
    base_flags: u32,
) -> Blake3Output {
    let mut cv = *key_words;
    if chunk.is_empty() {
        return Blake3Output {
            input_cv: cv,
            block_words: [0u32; 16],
            counter: chunk_counter,
            block_len: 0,
            flags: base_flags | BLAKE3_CHUNK_START | BLAKE3_CHUNK_END,
        };
    }

    let num_blocks = chunk.len().div_ceil(BLAKE3_BLOCK_LEN);
    let mut last_words = [0u32; 16];
    let mut last_len = 0u32;
    let mut last_flags = 0u32;

    for (idx, block) in chunk.chunks(BLAKE3_BLOCK_LEN).enumerate() {
        let mut flags = base_flags;
        if idx == 0 {
            flags |= BLAKE3_CHUNK_START;
        }
        let words = words_from_le_bytes(block);
        if idx + 1 == num_blocks {
            flags |= BLAKE3_CHUNK_END;
            last_words = words;
            last_len = block.len() as u32;
            last_flags = flags;
        } else {
            let compressed = blake3_compress(&cv, &words, chunk_counter, block.len() as u32, flags);
            cv.copy_from_slice(&compressed[..8]);
        }
    }

    Blake3Output {
        input_cv: cv,
        block_words: last_words,
        counter: chunk_counter,
        block_len: last_len,
        flags: last_flags,
    }
}

fn blake3_parent_output(
    left_cv: [u32; 8],
    right_cv: [u32; 8],
    key_words: &[u32; 8],
    base_flags: u32,
) -> Blake3Output {
    let mut block_words = [0u32; 16];
    block_words[..8].copy_from_slice(&left_cv);
    block_words[8..].copy_from_slice(&right_cv);
    Blake3Output {
        input_cv: *key_words,
        block_words,
        counter: 0,
        block_len: BLAKE3_BLOCK_LEN as u32,
        flags: base_flags | BLAKE3_PARENT,
    }
}

fn blake3_hash_internal(
    key_words: &[u32; 8],
    input: &[u8],
    base_flags: u32,
    out_len: usize,
) -> Vec<u8> {
    if input.len() <= BLAKE3_CHUNK_LEN {
        return blake3_chunk_output(key_words, input, 0, base_flags).root_output_bytes(out_len);
    }

    let mut cv_stack: Vec<[u32; 8]> = Vec::new();
    let num_chunks = input.len().div_ceil(BLAKE3_CHUNK_LEN);
    for (idx, chunk) in input.chunks(BLAKE3_CHUNK_LEN).enumerate() {
        let out = blake3_chunk_output(key_words, chunk, idx as u64, base_flags);
        if idx + 1 == num_chunks {
            let mut root = out;
            while let Some(left) = cv_stack.pop() {
                root = blake3_parent_output(left, root.chaining_value(), key_words, base_flags);
            }
            return root.root_output_bytes(out_len);
        }
        let mut new_cv = out.chaining_value();
        let mut total = idx + 1;
        while total & 1 == 0 {
            let left = cv_stack.pop().expect("cv_stack non-empty");
            new_cv = blake3_parent_output(left, new_cv, key_words, base_flags).chaining_value();
            total >>= 1;
        }
        cv_stack.push(new_cv);
    }
    unreachable!()
}

/// Computes a 32-byte BLAKE3 hash.
pub(crate) fn blake3_hash(input: &[u8]) -> [u8; 32] {
    let bytes = blake3_hash_internal(&BLAKE3_IV, input, 0, 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

/// Computes BLAKE3 `derive_key(context, key_material)` of length `out_len`.
pub(crate) fn blake3_derive_key(context: &str, key_material: &[u8], out_len: usize) -> Vec<u8> {
    let ctx_bytes = blake3_hash_internal(&BLAKE3_IV, context.as_bytes(), BLAKE3_DERIVE_KEY_CONTEXT, 32);
    let mut ctx_words = [0u32; 8];
    for (i, w) in ctx_words.iter_mut().enumerate() {
        *w = u32::from_le_bytes([
            ctx_bytes[i * 4],
            ctx_bytes[i * 4 + 1],
            ctx_bytes[i * 4 + 2],
            ctx_bytes[i * 4 + 3],
        ]);
    }
    blake3_hash_internal(&ctx_words, key_material, BLAKE3_DERIVE_KEY_MATERIAL, out_len)
}
