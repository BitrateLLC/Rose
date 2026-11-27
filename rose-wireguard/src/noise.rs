//! WireGuard `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` handshake & message codec.

use crate::crypto::{
    aead_decrypt, aead_encrypt, blake2s_256, blake2s_mac_128, constant_time_eq, kdf1, kdf2, kdf3,
    x25519_dh, x25519_public, xaead_encrypt,
};
use crate::{Error, Result};
use zeroize::Zeroize;

pub(crate) const MSG_HANDSHAKE_INIT: u8 = 1;
pub(crate) const MSG_HANDSHAKE_RESP: u8 = 2;
pub(crate) const MSG_COOKIE_REPLY: u8 = 3;
pub(crate) const MSG_TRANSPORT_DATA: u8 = 4;

pub(crate) const HANDSHAKE_INIT_LEN: usize = 148;
pub(crate) const HANDSHAKE_RESP_LEN: usize = 92;
pub(crate) const COOKIE_REPLY_LEN: usize = 64;
pub(crate) const TRANSPORT_HEADER_LEN: usize = 16;
pub(crate) const AEAD_TAG_LEN: usize = 16;

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";
const LABEL_COOKIE: &[u8] = b"cookie--";

pub(crate) fn initial_chaining_key() -> [u8; 32] {
    blake2s_256(&[CONSTRUCTION])
}

pub(crate) fn initial_hash(ck: &[u8; 32]) -> [u8; 32] {
    blake2s_256(&[ck, IDENTIFIER])
}

pub(crate) fn mac1_key(static_pub: &[u8; 32]) -> [u8; 32] {
    blake2s_256(&[LABEL_MAC1, static_pub])
}

pub(crate) fn cookie_key(static_pub: &[u8; 32]) -> [u8; 32] {
    blake2s_256(&[LABEL_COOKIE, static_pub])
}

/// Stage 1 verified Initiation (pre-response, lock-free X25519 + precomputed `dh_ss`).
pub(crate) struct VerifiedInitiation {
    pub(crate) peer_public: [u8; 32],
    pub(crate) peer_sender_index: u32,
    pub(crate) peer_ephemeral: [u8; 32],
    pub(crate) timestamp: [u8; 12],
    pub(crate) psk: [u8; 32],
    pub(crate) ck: [u8; 32],
    pub(crate) hash: [u8; 32],
}

impl Drop for VerifiedInitiation {
    fn drop(&mut self) {
        self.psk.zeroize();
        self.ck.zeroize();
    }
}

pub(crate) struct HandshakeResponse {
    pub(crate) response_bytes: [u8; HANDSHAKE_RESP_LEN],
    pub(crate) recv_key: [u8; 32],
    pub(crate) send_key: [u8; 32],
}

impl Drop for HandshakeResponse {
    fn drop(&mut self) {
        self.recv_key.zeroize();
        self.send_key.zeroize();
    }
}

/// Checks reserved bytes `[1..4] == [0, 0, 0]` and MAC1 on a Type 1 Initiation (`148` bytes).
pub(crate) fn verify_initiation_mac1(msg: &[u8], server_mac1_key: &[u8; 32]) -> bool {
    if msg.len() != HANDSHAKE_INIT_LEN || msg[0] != MSG_HANDSHAKE_INIT || msg[1..4] != [0, 0, 0] {
        return false;
    }
    let expected = blake2s_mac_128(server_mac1_key, &msg[..116]);
    constant_time_eq(&expected, &msg[116..132])
}

/// Verifies MAC2 on a Type 1 Initiation against the peer's current cookie.
pub(crate) fn verify_initiation_mac2(msg: &[u8], cookie: &[u8; 16]) -> bool {
    if msg.len() != HANDSHAKE_INIT_LEN {
        return false;
    }
    let expected = blake2s_mac_128(cookie, &msg[..132]);
    constant_time_eq(&expected, &msg[132..148])
}

/// Verifies Type 1 Handshake Initiation completely outside the device mutex.
///
/// `lookup_peer` returns `Some((psk, precomputed_dh_ss))` for authorized peers.
pub(crate) fn verify_initiation<F>(
    msg: &[u8],
    server_private: &[u8; 32],
    server_public: &[u8; 32],
    lookup_peer: F,
) -> Result<VerifiedInitiation>
where
    F: FnOnce(&[u8; 32]) -> Option<([u8; 32], [u8; 32])>,
{
    let peer_sender_index = u32::from_le_bytes(msg[4..8].try_into().unwrap());
    let peer_ephemeral: [u8; 32] = msg[8..40].try_into().unwrap();
    let encrypted_static = &msg[40..88];
    let encrypted_timestamp = &msg[88..116];

    let mut ck = initial_chaining_key();
    let mut hash = initial_hash(&ck);
    hash = blake2s_256(&[&hash, server_public]);

    // e
    hash = blake2s_256(&[&hash, &peer_ephemeral]);
    ck = kdf1(&ck, &peer_ephemeral);

    // es = DH(S_r, E_i)
    let mut dh_es = x25519_dh(server_private, &peer_ephemeral)
        .ok_or_else(|| Error::Handshake("invalid ephemeral key".into()))?;
    let (new_ck, mut k1) = kdf2(&ck, &dh_es);
    dh_es.zeroize();
    ck = new_ck;

    // s (decrypt initiator static public key)
    let static_plain = aead_decrypt(&k1, 0, encrypted_static, &hash)
        .ok_or_else(|| Error::Handshake("static key decryption failed".into()))?;
    k1.zeroize();
    if static_plain.len() != 32 {
        return Err(Error::Handshake("invalid static key length".into()));
    }
    let mut peer_public = [0u8; 32];
    peer_public.copy_from_slice(&static_plain);
    hash = blake2s_256(&[&hash, encrypted_static]);

    // Lookup peer and use precomputed dh_ss (eliminates per-handshake DH & timing oracle)
    let (psk, mut dh_ss) = lookup_peer(&peer_public)
        .ok_or_else(|| Error::Handshake("unknown WireGuard peer".into()))?;

    let (new_ck, mut k2) = kdf2(&ck, &dh_ss);
    dh_ss.zeroize();
    ck = new_ck;

    // decrypt TAI64N timestamp
    let ts_plain = aead_decrypt(&k2, 0, encrypted_timestamp, &hash)
        .ok_or_else(|| Error::Handshake("timestamp decryption failed".into()))?;
    k2.zeroize();
    if ts_plain.len() != 12 {
        return Err(Error::Handshake("invalid timestamp length".into()));
    }
    let mut timestamp = [0u8; 12];
    timestamp.copy_from_slice(&ts_plain);
    hash = blake2s_256(&[&hash, encrypted_timestamp]);

    Ok(VerifiedInitiation {
        peer_public,
        peer_sender_index,
        peer_ephemeral,
        timestamp,
        psk,
        ck,
        hash,
    })
}

/// Builds a Type 2 Handshake Response (`92` bytes) and derives transport keys (lock-free).
pub(crate) fn build_response(
    init: &VerifiedInitiation,
    local_sender_index: u32,
) -> Result<HandshakeResponse> {
    let mut ck = init.ck;
    let mut hash = init.hash;

    let mut eph_secret = [0u8; 32];
    getrandom::getrandom(&mut eph_secret)
        .map_err(|e| Error::Handshake(format!("rng failed: {e}")))?;
    let eph_public = x25519_public(&eph_secret);

    // e
    ck = kdf1(&ck, &eph_public);
    hash = blake2s_256(&[&hash, &eph_public]);

    // ee = DH(E_r, E_i)
    let mut dh_ee = x25519_dh(&eph_secret, &init.peer_ephemeral)
        .ok_or_else(|| Error::Handshake("ee DH failed".into()))?;
    ck = kdf1(&ck, &dh_ee);
    dh_ee.zeroize();

    // se = DH(E_r, S_i)
    let mut dh_se = x25519_dh(&eph_secret, &init.peer_public)
        .ok_or_else(|| Error::Handshake("se DH failed".into()))?;
    ck = kdf1(&ck, &dh_se);
    dh_se.zeroize();
    eph_secret.zeroize();

    // psk
    let (new_ck, tau, mut k3) = kdf3(&ck, &init.psk);
    ck = new_ck;
    hash = blake2s_256(&[&hash, &tau]);

    let enc_nothing = aead_encrypt(&k3, 0, &[], &hash)
        .ok_or_else(|| Error::Handshake("response AEAD encryption failed".into()))?;
    k3.zeroize();

    // For responder: recv_key = T1 (initiator -> responder), send_key = T2 (responder -> initiator)
    let (recv_key, send_key) = kdf2(&ck, &[]);
    ck.zeroize();

    let mut resp = [0u8; HANDSHAKE_RESP_LEN];
    resp[0] = MSG_HANDSHAKE_RESP;
    resp[4..8].copy_from_slice(&local_sender_index.to_le_bytes());
    resp[8..12].copy_from_slice(&init.peer_sender_index.to_le_bytes());
    resp[12..44].copy_from_slice(&eph_public);
    resp[44..60].copy_from_slice(&enc_nothing);

    let peer_mac1_k = mac1_key(&init.peer_public);
    let mac1 = blake2s_mac_128(&peer_mac1_k, &resp[..60]);
    resp[60..76].copy_from_slice(&mac1);

    Ok(HandshakeResponse {
        response_bytes: resp,
        recv_key,
        send_key,
    })
}

/// Builds a Type 3 Cookie Reply (`64` bytes) for high-load DoS protection.
pub(crate) fn build_cookie_reply(
    server_public: &[u8; 32],
    receiver_index: u32,
    init_mac1: &[u8; 16],
    cookie: &[u8; 16],
) -> Option<[u8; COOKIE_REPLY_LEN]> {
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut nonce).ok()?;
    let key = cookie_key(server_public);
    let ct = xaead_encrypt(&key, &nonce, cookie, init_mac1)?;
    let mut out = [0u8; COOKIE_REPLY_LEN];
    out[0] = MSG_COOKIE_REPLY;
    out[4..8].copy_from_slice(&receiver_index.to_le_bytes());
    out[8..32].copy_from_slice(&nonce);
    out[32..64].copy_from_slice(&ct);
    Some(out)
}

#[cfg(test)]
pub(crate) struct InitiatorState {
    pub(crate) sender_index: u32,
    eph_secret: [u8; 32],
    client_private: [u8; 32],
    psk: [u8; 32],
    ck: [u8; 32],
    hash: [u8; 32],
}

#[cfg(test)]
impl InitiatorState {
    pub(crate) fn create_initiation(
        client_private: [u8; 32],
        server_public: [u8; 32],
        psk: [u8; 32],
        sender_index: u32,
    ) -> (Self, [u8; HANDSHAKE_INIT_LEN]) {
        let client_public = x25519_public(&client_private);
        let mut eph_secret = [0u8; 32];
        getrandom::getrandom(&mut eph_secret).unwrap();
        let eph_public = x25519_public(&eph_secret);

        let mut ck = initial_chaining_key();
        let mut hash = initial_hash(&ck);
        hash = blake2s_256(&[&hash, &server_public]);

        hash = blake2s_256(&[&hash, &eph_public]);
        ck = kdf1(&ck, &eph_public);

        let dh_es = x25519_dh(&eph_secret, &server_public).unwrap();
        let (new_ck, k1) = kdf2(&ck, &dh_es);
        ck = new_ck;
        let enc_static = aead_encrypt(&k1, 0, &client_public, &hash).unwrap();
        hash = blake2s_256(&[&hash, &enc_static]);

        let dh_ss = x25519_dh(&client_private, &server_public).unwrap();
        let (new_ck, k2) = kdf2(&ck, &dh_ss);
        ck = new_ck;
        let ts = crate::crypto::tai64n_now();
        let enc_ts = aead_encrypt(&k2, 0, &ts, &hash).unwrap();
        hash = blake2s_256(&[&hash, &enc_ts]);

        let mut msg = [0u8; HANDSHAKE_INIT_LEN];
        msg[0] = MSG_HANDSHAKE_INIT;
        msg[4..8].copy_from_slice(&sender_index.to_le_bytes());
        msg[8..40].copy_from_slice(&eph_public);
        msg[40..88].copy_from_slice(&enc_static);
        msg[88..116].copy_from_slice(&enc_ts);
        let mac1_k = mac1_key(&server_public);
        let mac1 = blake2s_mac_128(&mac1_k, &msg[..116]);
        msg[116..132].copy_from_slice(&mac1);

        (
            Self {
                sender_index,
                eph_secret,
                client_private,
                psk,
                ck,
                hash,
            },
            msg,
        )
    }

    pub(crate) fn consume_response(mut self, resp: &[u8]) -> Result<(u32, [u8; 32], [u8; 32])> {
        if resp.len() != HANDSHAKE_RESP_LEN || resp[0] != MSG_HANDSHAKE_RESP {
            return Err(Error::Handshake("invalid response".into()));
        }
        let server_index = u32::from_le_bytes(resp[4..8].try_into().unwrap());
        let recv_index = u32::from_le_bytes(resp[8..12].try_into().unwrap());
        if recv_index != self.sender_index {
            return Err(Error::Handshake("mismatched receiver index".into()));
        }
        let server_eph: [u8; 32] = resp[12..44].try_into().unwrap();
        let enc_nothing = &resp[44..60];

        self.ck = kdf1(&self.ck, &server_eph);
        self.hash = blake2s_256(&[&self.hash, &server_eph]);

        let dh_ee = x25519_dh(&self.eph_secret, &server_eph).unwrap();
        self.ck = kdf1(&self.ck, &dh_ee);

        let dh_se = x25519_dh(&self.client_private, &server_eph).unwrap();
        self.ck = kdf1(&self.ck, &dh_se);

        let (new_ck, tau, k3) = kdf3(&self.ck, &self.psk);
        self.ck = new_ck;
        self.hash = blake2s_256(&[&self.hash, &tau]);

        let plain = aead_decrypt(&k3, 0, enc_nothing, &self.hash)
            .ok_or_else(|| Error::Handshake("response AEAD verify failed".into()))?;
        if !plain.is_empty() {
            return Err(Error::Handshake("expected empty response payload".into()));
        }
        let (send_key, recv_key) = kdf2(&self.ck, &[]);
        Ok((server_index, send_key, recv_key))
    }
}
