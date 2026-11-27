//! 100% pure-Rust async Tokio WireGuard (`Noise_IKpsk2`) inbound server library
//! (X25519 + BLAKE2s + ChaCha20-Poly1305 / XChaCha20-Poly1305 + RFC 6479 anti-replay).

mod crypto;
mod error;
mod noise;
mod replay;
mod server;

pub use error::{Error, Result};
pub use rose_core::Endpoint;
pub use server::{
    IpPrefix, PeerConfig, PeerInfo, ServerConfig, WireGuardHandle, WireGuardServer,
};
