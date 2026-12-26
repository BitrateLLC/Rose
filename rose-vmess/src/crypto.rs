#[cfg(test)]
use aes_08::cipher::BlockEncrypt;
use aes_08::cipher::{generic_array::GenericArray, BlockDecrypt, KeyInit};
use aes_08::Aes128;
use rose_core::Uuid;
use sha2::{Digest, Sha256};

#[cfg(test)]
#[path = "../tests/unit/crypto.rs"]
mod tests;

pub(crate) const VMESS_UUID_SALT: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
pub(crate) const KDF_SALT_ROOT: &[u8] = b"VMess AEAD KDF";
pub(crate) const KDF_SALT_AUTH_ID_KEY: &[u8] = b"AES Auth ID Encryption";
pub(crate) const KDF_SALT_HEADER_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
pub(crate) const KDF_SALT_HEADER_LEN_IV: &[u8] = b"VMess Header AEAD Nonce_Length";
pub(crate) const KDF_SALT_HEADER_KEY: &[u8] = b"VMess Header AEAD Key";
pub(crate) const KDF_SALT_HEADER_IV: &[u8] = b"VMess Header AEAD Nonce";
pub(crate) const KDF_SALT_RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
pub(crate) const KDF_SALT_RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
pub(crate) const KDF_SALT_RESP_KEY: &[u8] = b"AEAD Resp Header Key";
pub(crate) const KDF_SALT_RESP_IV: &[u8] = b"AEAD Resp Header IV";
pub(crate) const KDF_SALT_AUTH_LEN: &[u8] = b"auth_len";

/// Derives `CmdKey = MD5(uuid || "c48619fe-8f02-49e0-b9e9-edf763e17e21")`.
pub(crate) fn derive_cmd_key(uuid: Uuid) -> [u8; 16] {
    let mut input = Vec::with_capacity(16 + VMESS_UUID_SALT.len());
    input.extend_from_slice(uuid.as_bytes());
    input.extend_from_slice(VMESS_UUID_SALT);
    md5(&input)
}

/// Derives the 16-byte AES-128 key used to encrypt/decrypt VMess AEAD `AuthID`.
pub(crate) fn derive_auth_id_key(cmd_key: &[u8; 16]) -> [u8; 16] {
    kdf16(cmd_key, &[KDF_SALT_AUTH_ID_KEY])
}

/// Derives the 32-byte ChaCha20-Poly1305 key from a 16-byte VMess body key:
/// `MD5(body_key) || MD5(MD5(body_key))`.
pub(crate) fn derive_chacha20_key(body_key: &[u8; 16]) -> [u8; 32] {
    let first = md5(body_key);
    let second = md5(&first);
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}

/// Decrypts a 16-byte VMess AEAD `AuthID` block with AES-128-ECB and verifies
/// its trailing CRC32 checksum, returning the embedded Unix timestamp on match.
pub(crate) fn open_auth_id(auth_id_key: &[u8; 16], auth_id: &[u8; 16]) -> Option<i64> {
    let cipher = Aes128::new(GenericArray::from_slice(auth_id_key));
    let mut block = GenericArray::clone_from_slice(auth_id);
    cipher.decrypt_block(&mut block);
    let expected_crc = crc32_ieee(&block[..12]);
    let actual_crc = u32::from_be_bytes([block[12], block[13], block[14], block[15]]);
    if expected_crc != actual_crc {
        return None;
    }
    Some(i64::from_be_bytes([
        block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
    ]))
}

#[cfg(test)]
pub(crate) fn seal_auth_id(auth_id_key: &[u8; 16], timestamp: i64, rand_bytes: [u8; 4]) -> [u8; 16] {
    let mut plain = [0u8; 16];
    plain[..8].copy_from_slice(&timestamp.to_be_bytes());
    plain[8..12].copy_from_slice(&rand_bytes);
    let crc = crc32_ieee(&plain[..12]);
    plain[12..16].copy_from_slice(&crc.to_be_bytes());
    let cipher = Aes128::new(GenericArray::from_slice(auth_id_key));
    let mut block = GenericArray::clone_from_slice(&plain);
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; 16];
    out.copy_from_slice(&block);
    out
}

/// VMess AEAD recursive HMAC-SHA256 KDF (`KDF(key, path...)`), returning 32 bytes.
pub(crate) fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut keys = Vec::with_capacity(1 + path.len());
    keys.push(KDF_SALT_ROOT);
    keys.extend_from_slice(path);
    nested_hmac(&keys, key)
}

pub(crate) fn kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let full = kdf(key, path);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

pub(crate) fn kdf12(key: &[u8], path: &[&[u8]]) -> [u8; 12] {
    let full = kdf(key, path);
    let mut out = [0u8; 12];
    out.copy_from_slice(&full[..12]);
    out
}

/// Computes recursively nested HMAC using SHA-256 (block size 64, output 32),
/// matching `v2ray-core/proxy/vmess/aead/kdf.go`.
fn nested_hmac(keys: &[&[u8]], data: &[u8]) -> [u8; 32] {
    let Some((&outer_key, inner_keys)) = keys.split_last() else {
        let digest = Sha256::digest(data);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        return out;
    };

    let mut key_block = [0u8; 64];
    if outer_key.len() > 64 {
        let hashed = nested_hmac(inner_keys, outer_key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..outer_key.len()].copy_from_slice(outer_key);
    }

    let mut inner_input = Vec::with_capacity(64 + data.len());
    for byte in &key_block {
        inner_input.push(byte ^ 0x36);
    }
    inner_input.extend_from_slice(data);
    let inner_hash = nested_hmac(inner_keys, &inner_input);

    let mut outer_input = [0u8; 64 + 32];
    for (i, byte) in key_block.iter().enumerate() {
        outer_input[i] = byte ^ 0x5c;
    }
    outer_input[64..].copy_from_slice(&inner_hash);
    nested_hmac(inner_keys, &outer_input)
}

/// Standard FNV-1a 32-bit hash used for the VMess request header checksum.
pub(crate) fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in data {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Standard IEEE 802.3 CRC32 used to verify VMess AEAD `AuthID`.
pub(crate) fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Standard RFC 1321 MD5 digest (used by VMess `CmdKey` and ChaCha20 key derivation).
pub(crate) fn md5(input: &[u8]) -> [u8; 16] {
    const SHIFTS: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
        0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
        0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
        0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
        0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
        0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
        0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
        0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(input.len() + 72);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    for chunk in padded.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            m[i] = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a
                .wrapping_add(f)
                .wrapping_add(K[i])
                .wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(SHIFTS[i]));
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

/// FIPS 202 SHAKE-128 extendable-output function used by VMess
/// `ShakeSizeParser` for chunk length masking and global padding.
pub(crate) struct Shake128 {
    state: [u64; 25],
    buf: [u8; 168],
    pos: usize,
}

impl Shake128 {
    const RATE: usize = 168;

    pub fn new(seed: &[u8]) -> Self {
        let mut state = [0u64; 25];
        let mut pos = 0;

        for &byte in seed {
            state[pos / 8] ^= u64::from(byte) << ((pos % 8) * 8);
            pos += 1;
            if pos == Self::RATE {
                keccak_f1600(&mut state);
                pos = 0;
            }
        }

        // SHAKE-128 domain separation (0x1f) and pad10*1 final bit (0x80).
        state[pos / 8] ^= 0x1fu64 << ((pos % 8) * 8);
        state[(Self::RATE - 1) / 8] ^= 0x80u64 << (((Self::RATE - 1) % 8) * 8);
        keccak_f1600(&mut state);

        let mut buf = [0u8; Self::RATE];
        extract_rate(&state, &mut buf);
        Self { state, buf, pos: 0 }
    }

    pub fn squeeze(&mut self, out: &mut [u8]) {
        let mut offset = 0;
        while offset < out.len() {
            if self.pos == Self::RATE {
                keccak_f1600(&mut self.state);
                extract_rate(&self.state, &mut self.buf);
                self.pos = 0;
            }
            let take = (Self::RATE - self.pos).min(out.len() - offset);
            out[offset..offset + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            offset += take;
        }
    }

    pub fn next_u16(&mut self) -> u16 {
        let mut b = [0u8; 2];
        self.squeeze(&mut b);
        u16::from_be_bytes(b)
    }
}

fn extract_rate(state: &[u64; 25], buf: &mut [u8; 168]) {
    for (i, lane) in state[..21].iter().enumerate() {
        buf[i * 8..i * 8 + 8].copy_from_slice(&lane.to_le_bytes());
    }
}

fn keccak_f1600(a: &mut [u64; 25]) {
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808a, 0x8000_0000_8000_8000,
        0x0000_0000_0000_808b, 0x0000_0000_8000_0001, 0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
        0x0000_0000_0000_008a, 0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
        0x0000_0000_8000_808b, 0x8000_0000_0000_008b, 0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
        0x8000_0000_0000_8002, 0x8000_0000_0000_0080, 0x0000_0000_0000_800a, 0x8000_0000_8000_000a,
        0x8000_0000_8000_8081, 0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
    ];
    const RHO: [u32; 25] = [
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56,
        14,
    ];
    const PI: [usize; 25] = [
        0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
    ];

    for &rc in &RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] ^= d[x];
            }
        }
        let mut b = [0u64; 25];
        for i in 0..25 {
            b[PI[i]] = a[i].rotate_left(RHO[i]);
        }
        for y in 0..5 {
            let row = 5 * y;
            for x in 0..5 {
                a[row + x] = b[row + x] ^ ((!b[row + ((x + 1) % 5)]) & b[row + ((x + 2) % 5)]);
            }
        }
        a[0] ^= rc;
    }
}
