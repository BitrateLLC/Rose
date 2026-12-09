//! Long-term key material: the server's static X25519 key pair, per-user keys and the
//! deployment key derived from the server public key.

use crate::crypto::{self, HASH_LEN};
use crate::{Error, Result};
use base64ct::{Base64UrlUnpadded, Encoding};
use std::fmt;
use zeroize::Zeroize;

const LABEL_DEPLOY: &[u8] = b"bud deploy";
const LABEL_UID: &[u8] = b"bud uid";
const LABEL_USER_KEY: &[u8] = b"bud user key";
const LABEL_MASK: &[u8] = b"bud mask";
const LABEL_INITIAL: &[u8] = b"bud initial";
const LABEL_RETRY: &[u8] = b"bud retry";

/// Length of a user id on the wire.
pub const UID_LEN: usize = 8;

/// Fewest bytes of a secret string a user key may be derived from
/// ([`UserKey::from_secret`]): the length of a random 128-bit value.
pub const MIN_USER_SECRET_LEN: usize = 16;

fn decode_key(text: &str) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    let decoded =
        Base64UrlUnpadded::decode(text.trim(), &mut out).map_err(|_| Error::InvalidKey)?;
    if decoded.len() != 32 {
        return Err(Error::InvalidKey);
    }
    Ok(out)
}

fn encode_key(bytes: &[u8; 32]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

/// The server's static X25519 key pair (`S` in the protocol description).
///
/// Keys are encoded as URL-safe base64 without padding (43 characters).
#[derive(Clone)]
pub struct ServerKeys {
    secret: [u8; 32],
    public: [u8; 32],
}

impl ServerKeys {
    /// Generates a fresh key pair from the operating system random source.
    pub fn generate() -> Self {
        Self::from_secret_bytes(crypto::random_array())
    }

    /// Builds the key pair from a raw 32-byte X25519 secret.
    pub fn from_secret_bytes(secret: [u8; 32]) -> Self {
        let public = crypto::public_key(&secret);
        Self { secret, public }
    }

    /// Decodes the secret key from URL-safe unpadded base64.
    pub fn from_base64(secret: &str) -> Result<Self> {
        Ok(Self::from_secret_bytes(decode_key(secret)?))
    }

    /// Encodes the secret key as URL-safe unpadded base64.
    pub fn secret_base64(&self) -> String {
        encode_key(&self.secret)
    }

    /// The public half, which goes into every client configuration.
    pub fn public_key(&self) -> ServerPublicKey {
        ServerPublicKey(self.public)
    }

    pub(crate) fn secret_bytes(&self) -> &[u8; 32] {
        &self.secret
    }

    pub(crate) fn public_bytes(&self) -> &[u8; 32] {
        &self.public
    }
}

impl Drop for ServerKeys {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl fmt::Debug for ServerKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerKeys")
            .field("public", &encode_key(&self.public))
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// The server's static X25519 public key (`S_pub`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ServerPublicKey([u8; 32]);

impl ServerPublicKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Decodes the key from URL-safe unpadded base64.
    pub fn from_base64(text: &str) -> Result<Self> {
        Ok(Self(decode_key(text)?))
    }

    /// Encodes the key as URL-safe unpadded base64.
    pub fn to_base64(&self) -> String {
        encode_key(&self.0)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for ServerPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ServerPublicKey({})", self.to_base64())
    }
}

/// A per-user 32-byte key (`UK`), mixed into the handshake as a pre-shared key.
#[derive(Clone)]
pub struct UserKey([u8; 32]);

/// Compared in constant time: how far two keys agree is not for a clock to tell.
impl PartialEq for UserKey {
    fn eq(&self, other: &Self) -> bool {
        crypto::ct_eq(&self.0, &other.0)
    }
}

impl Eq for UserKey {}

impl UserKey {
    /// Generates a random user key.
    pub fn generate() -> Self {
        Self(crypto::random_array())
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Decodes the key from URL-safe unpadded base64.
    pub fn from_base64(text: &str) -> Result<Self> {
        Ok(Self(decode_key(text)?))
    }

    /// Encodes the key as URL-safe unpadded base64.
    pub fn to_base64(&self) -> String {
        encode_key(&self.0)
    }

    /// Derives a user key from a secret string: `BLAKE2s("bud user key" || 0x00 || secret)`.
    ///
    /// This is a plain hash, not a password hash, so the secret has to be high-entropy
    /// by itself: a UUID or a randomly generated text. A secret that can be guessed is
    /// found in two ways. Whoever holds the server private key tests guesses offline, at
    /// the speed of a hash, against any handshake that was recorded. Whoever holds the
    /// server public key tests them online: each guess is a first flight, and the
    /// server answers the right one and no other. A secret of fewer than
    /// [`MIN_USER_SECRET_LEN`] bytes is refused ([`Error::WeakSecret`]); the length
    /// says nothing about how the secret was chosen, which stays the caller's part.
    pub fn from_secret(secret: &str) -> Result<Self> {
        if secret.len() < MIN_USER_SECRET_LEN {
            return Err(Error::WeakSecret);
        }
        Ok(Self(crypto::hash(&[
            LABEL_USER_KEY,
            &[0u8],
            secret.as_bytes(),
        ])))
    }

    /// The 8-byte user id sent (encrypted) in the handshake: the first eight bytes of
    /// `BLAKE2s(UK || S_pub || "bud uid")`. It is bound to the server key, so the id of
    /// one key differs from deployment to deployment: ids do not link a user across
    /// servers, and a table of ids computed for one server says nothing about another.
    pub fn uid(&self, server_public: &ServerPublicKey) -> [u8; UID_LEN] {
        let digest = crypto::hash(&[&self.0, server_public.as_bytes(), LABEL_UID]);
        let mut uid = [0u8; UID_LEN];
        uid.copy_from_slice(&digest[..UID_LEN]);
        uid
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for UserKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for UserKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserKey(<redacted>)")
    }
}

/// Symmetric keys every holder of the server public key can compute (`DK` and its children).
#[derive(Clone)]
pub(crate) struct Deployment {
    key: [u8; HASH_LEN],
    mask_key: [u8; 16],
    retry_key: [u8; HASH_LEN],
}

impl Deployment {
    pub(crate) fn new(server_public: &ServerPublicKey) -> Self {
        let key = crypto::hash(&[server_public.as_bytes(), LABEL_DEPLOY]);
        let mask = crypto::kdf1(&key, &[LABEL_MASK]);
        let mut mask_key = [0u8; 16];
        mask_key.copy_from_slice(&mask[..16]);
        let retry_key = crypto::kdf1(&key, &[LABEL_RETRY]);
        Self {
            key,
            mask_key,
            retry_key,
        }
    }

    /// The AES-128 key of the datagram mask (`MK`).
    pub(crate) fn mask_key(&self) -> &[u8; 16] {
        &self.mask_key
    }

    /// The secret both Initial packet directions derive from for a given client-chosen
    /// destination connection id.
    pub(crate) fn initial_secret(&self, dst_cid: &[u8]) -> [u8; HASH_LEN] {
        crypto::kdf1(&self.key, &[LABEL_INITIAL, dst_cid])
    }

    /// Keyed integrity tag appended to a Retry packet.
    pub(crate) fn retry_tag(&self, orig_dst_cid: &[u8], packet: &[u8]) -> [u8; 16] {
        let mac = crypto::hmac(
            &self.retry_key,
            &[&[orig_dst_cid.len() as u8], orig_dst_cid, packet],
        );
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&mac[..16]);
        tag
    }
}

#[cfg(test)]
#[path = "../tests/unit/keys.rs"]
mod tests;
