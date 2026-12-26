//! AES-GCM for every protocol crate, on the fastest pure-Rust implementation the CPU can run.
//!
//! The types and paths mirror the `aes-gcm` 0.10 crate, so a call site only names this module
//! instead of that crate.
//!
//! `graviola` interleaves AES-CTR with GHASH and is about three times as fast as `aes-gcm`
//! 0.10, but it panics on a CPU without the instructions it needs (on x86-64 that includes
//! ADX, so anything before Broadwell, and many virtual CPU models). [`Aes128Gcm`] and
//! [`Aes256Gcm`] therefore pick the implementation when a key is set up and fall back to
//! RustCrypto, which itself falls back to a constant-time software implementation.

use ::aead::consts::{U0, U12, U16, U32};
use ::aead::generic_array::GenericArray;
pub use ::aead::{self, AeadCore, AeadInPlace, Error, Key, KeyInit, KeySizeUser};
use aes_gcm::KeyInit as _;
use aes_gcm::aead::AeadInOut;

#[cfg(test)]
#[path = "../tests/unit/aes_gcm.rs"]
mod tests;

/// 96-bit AES-GCM nonce.
pub type Nonce<Size = U12> = GenericArray<u8, Size>;
/// 128-bit AES-GCM authentication tag.
pub type Tag<Size = U16> = GenericArray<u8, Size>;

/// The longest message one nonce may protect (NIST SP 800-38D: 2^39 - 256 bits). RustCrypto
/// enforces it itself; `graviola` leaves it to the caller.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const MAX_MESSAGE_LEN: u64 = (1 << 36) - 32;

// The implementation is chosen once per key; boxing it would add a pointer chase to every
// record, and callers that care about their own size already box the cipher.
#[allow(clippy::large_enum_variant)]
enum Backend<Portable> {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    Accelerated(graviola::aead::AesGcm),
    Portable(Portable),
}

impl<Portable: AeadInOut<NonceSize = NonceLen, TagSize = TagLen>> Backend<Portable> {
    /// `None` when this CPU lacks an instruction `graviola` needs.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn accelerated(key: &[u8]) -> Option<Self> {
        graviola::util::is_cpu_supported()
            .then(|| Self::Accelerated(graviola::aead::AesGcm::new(key)))
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    fn accelerated(_key: &[u8]) -> Option<Self> {
        None
    }

    fn seal(&self, nonce: &[u8; 12], aad: &[u8], buffer: &mut [u8]) -> Result<[u8; 16], Error> {
        match self {
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            Self::Accelerated(cipher) => {
                if buffer.len() as u64 > MAX_MESSAGE_LEN {
                    return Err(Error);
                }
                let mut tag = [0u8; 16];
                cipher.encrypt(nonce, aad, buffer, &mut tag);
                Ok(tag)
            }
            Self::Portable(cipher) => cipher
                .encrypt_inout_detached(nonce.into(), aad, buffer.into())
                .map(Into::into)
                .map_err(|_| Error),
        }
    }

    fn open(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), Error> {
        match self {
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            Self::Accelerated(cipher) => {
                if buffer.len() as u64 > MAX_MESSAGE_LEN {
                    return Err(Error);
                }
                cipher.decrypt(nonce, aad, buffer, tag).map_err(|_| Error)
            }
            Self::Portable(cipher) => cipher
                .decrypt_inout_detached(nonce.into(), aad, buffer.into(), tag.into())
                .map_err(|_| Error),
        }
    }
}

type NonceLen = aes_gcm::aead::consts::U12;
type TagLen = aes_gcm::aead::consts::U16;

macro_rules! aes_gcm_cipher {
    ($(#[$doc:meta])* $name:ident, $key_size:ty) => {
        $(#[$doc])*
        pub struct $name(Backend<aes_gcm::$name>);

        impl $name {
            fn portable(key: &Key<Self>) -> Self {
                let key: &[u8] = key;
                Self(Backend::Portable(
                    aes_gcm::$name::new_from_slice(key).expect("key length is fixed by its type"),
                ))
            }
        }

        impl KeySizeUser for $name {
            type KeySize = $key_size;
        }

        impl KeyInit for $name {
            fn new(key: &Key<Self>) -> Self {
                Backend::accelerated(key).map_or_else(|| Self::portable(key), Self)
            }
        }

        impl AeadCore for $name {
            type NonceSize = U12;
            type TagSize = U16;
            type CiphertextOverhead = U0;
        }

        impl AeadInPlace for $name {
            fn encrypt_in_place_detached(
                &self,
                nonce: &Nonce,
                associated_data: &[u8],
                buffer: &mut [u8],
            ) -> Result<Tag, Error> {
                self.0
                    .seal(nonce.as_ref(), associated_data, buffer)
                    .map(Into::into)
            }

            fn decrypt_in_place_detached(
                &self,
                nonce: &Nonce,
                associated_data: &[u8],
                buffer: &mut [u8],
                tag: &Tag,
            ) -> Result<(), Error> {
                self.0
                    .open(nonce.as_ref(), associated_data, buffer, tag.as_ref())
            }
        }
    };
}

aes_gcm_cipher!(
    /// AES-128-GCM with a 96-bit nonce and a 128-bit tag.
    Aes128Gcm,
    U16
);
aes_gcm_cipher!(
    /// AES-256-GCM with a 96-bit nonce and a 128-bit tag.
    Aes256Gcm,
    U32
);
