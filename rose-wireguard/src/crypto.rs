use blake2::digest::{FixedOutput, Mac as DigestMac, Update};
use blake2::{Blake2s256, Blake2sMac, Digest};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, XChaCha20Poly1305, XNonce};
#[cfg(test)]
use std::time::{SystemTime, UNIX_EPOCH};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

type Blake2sMac128 = Blake2sMac<blake2::digest::consts::U16>;

pub(crate) fn blake2s_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    h.finalize().into()
}

pub(crate) fn blake2s_mac_128(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac =
        <Blake2sMac128 as DigestMac>::new_from_slice(key).expect("valid BLAKE2s key <= 32 bytes");
    DigestMac::update(&mut mac, data);
    mac.finalize_fixed().into()
}

pub(crate) fn hmac_blake2s(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&blake2s_256(&[key]));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    key_block.zeroize();

    let mut inner = Blake2s256::new();
    Update::update(&mut inner, &ipad);
    for p in parts {
        Update::update(&mut inner, p);
    }
    let inner_hash: [u8; 32] = inner.finalize().into();

    let mut outer = Blake2s256::new();
    Update::update(&mut outer, &opad);
    Update::update(&mut outer, &inner_hash);
    outer.finalize().into()
}

pub(crate) fn kdf1(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let t0 = hmac_blake2s(key, &[input]);
    hmac_blake2s(&t0, &[&[0x01]])
}

pub(crate) fn kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let t0 = hmac_blake2s(key, &[input]);
    let t1 = hmac_blake2s(&t0, &[&[0x01]]);
    let t2 = hmac_blake2s(&t0, &[&t1, &[0x02]]);
    (t1, t2)
}

pub(crate) fn kdf3(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let t0 = hmac_blake2s(key, &[input]);
    let t1 = hmac_blake2s(&t0, &[&[0x01]]);
    let t2 = hmac_blake2s(&t0, &[&t1, &[0x02]]);
    let t3 = hmac_blake2s(&t0, &[&t2, &[0x03]]);
    (t1, t2, t3)
}

pub(crate) fn aead_encrypt(
    key: &[u8; 32],
    counter: u64,
    plaintext: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad })
        .ok()
}

pub(crate) fn aead_decrypt(
    key: &[u8; 32],
    counter: u64,
    ciphertext: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    cipher
        .decrypt(Nonce::from_slice(&nonce), Payload { msg: ciphertext, aad })
        .ok()
}

pub(crate) fn xaead_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    plaintext: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .encrypt(XNonce::from_slice(nonce), Payload { msg: plaintext, aad })
        .ok()
}

pub(crate) fn x25519_dh(secret: &[u8; 32], peer_public: &[u8; 32]) -> Option<[u8; 32]> {
    let sk = StaticSecret::from(*secret);
    let pk = PublicKey::from(*peer_public);
    let shared = sk.diffie_hellman(&pk).to_bytes();
    // Reject all-zero low-order point result per RFC 7748
    if shared.iter().all(|&b| b == 0) {
        return None;
    }
    Some(shared)
}

pub(crate) fn x25519_public(secret: &[u8; 32]) -> [u8; 32] {
    let sk = StaticSecret::from(*secret);
    PublicKey::from(&sk).to_bytes()
}

#[cfg(test)]
pub(crate) fn tai64n_now() -> [u8; 12] {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs().wrapping_add(0x4000_0000_0000_000a);
    let nanos = dur.subsec_nanos();
    let mut out = [0u8; 12];
    out[0..8].copy_from_slice(&secs.to_be_bytes());
    out[8..12].copy_from_slice(&nanos.to_be_bytes());
    out
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
