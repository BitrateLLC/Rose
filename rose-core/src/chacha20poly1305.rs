//! ChaCha20-Poly1305 and XChaCha20-Poly1305 for every protocol crate.
//!
//! The types and paths mirror the `chacha20poly1305` 0.10 crate, so a call site only names
//! this module instead of that crate.
//!
//! RustCrypto needs over a microsecond to set up each message, which dominates for packets
//! and for the length fields of stream protocols. `graviola` is up to three times as fast
//! there, but slightly slower on long records, and it needs CPU instructions that not every
//! machine has (see [`crate::aes_gcm`]). The implementation is chosen per message.

use ::chacha20poly1305_010 as rustcrypto;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use graviola::aead as accelerated;
pub use rustcrypto::aead;
use rustcrypto::aead::{AeadCore, AeadInPlace, Error, KeyInit, KeySizeUser};
pub use rustcrypto::{Key, Nonce, Tag, XNonce};
use zeroize::Zeroizing;

#[cfg(test)]
#[path = "../tests/unit/chacha20poly1305.rs"]
mod tests;

/// Messages up to this length go to `graviola`; it stops being faster at about 8 KiB.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const ACCELERATED_MAX_LEN: usize = 4096;

macro_rules! chacha_cipher {
    ($(#[$doc:meta])* $name:ident, $nonce:ty, $nonce_len:expr) => {
        $(#[$doc])*
        #[derive(Clone)]
        pub struct $name {
            key: Zeroizing<[u8; 32]>,
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            accelerate: bool,
        }

        impl $name {
            fn portable(&self) -> rustcrypto::$name {
                rustcrypto::$name::new(Key::from_slice(&self.key[..]))
            }

            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            fn accelerated(&self, len: usize) -> Option<accelerated::$name> {
                (self.accelerate && len <= ACCELERATED_MAX_LEN)
                    .then(|| accelerated::$name::new(*self.key))
            }
        }

        impl KeySizeUser for $name {
            type KeySize = <rustcrypto::$name as KeySizeUser>::KeySize;
        }

        impl KeyInit for $name {
            fn new(key: &Key) -> Self {
                Self {
                    key: Zeroizing::new((*key).into()),
                    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                    accelerate: graviola::util::is_cpu_supported(),
                }
            }
        }

        impl AeadCore for $name {
            type NonceSize = <rustcrypto::$name as AeadCore>::NonceSize;
            type TagSize = <rustcrypto::$name as AeadCore>::TagSize;
            type CiphertextOverhead = <rustcrypto::$name as AeadCore>::CiphertextOverhead;
        }

        impl AeadInPlace for $name {
            fn encrypt_in_place_detached(
                &self,
                nonce: &$nonce,
                associated_data: &[u8],
                buffer: &mut [u8],
            ) -> Result<Tag, Error> {
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                if let Some(cipher) = self.accelerated(buffer.len()) {
                    let nonce: &[u8; $nonce_len] = nonce.as_ref();
                    let mut tag = [0u8; 16];
                    cipher.encrypt(nonce, associated_data, buffer, &mut tag);
                    return Ok(tag.into());
                }
                self.portable()
                    .encrypt_in_place_detached(nonce, associated_data, buffer)
            }

            fn decrypt_in_place_detached(
                &self,
                nonce: &$nonce,
                associated_data: &[u8],
                buffer: &mut [u8],
                tag: &Tag,
            ) -> Result<(), Error> {
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                if let Some(cipher) = self.accelerated(buffer.len()) {
                    let nonce: &[u8; $nonce_len] = nonce.as_ref();
                    return cipher
                        .decrypt(nonce, associated_data, buffer, tag)
                        .map_err(|_| Error);
                }
                self.portable()
                    .decrypt_in_place_detached(nonce, associated_data, buffer, tag)
            }
        }
    };
}

chacha_cipher!(
    /// ChaCha20-Poly1305 with a 96-bit nonce (RFC 8439).
    ChaCha20Poly1305,
    Nonce,
    12
);
chacha_cipher!(
    /// XChaCha20-Poly1305 with a 192-bit nonce.
    XChaCha20Poly1305,
    XNonce,
    24
);
