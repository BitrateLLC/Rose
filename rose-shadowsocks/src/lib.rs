//! Async Tokio Shadowsocks server library (inbound) supporting both
//! **Shadowsocks 2022 (SIP022)** (`2022-blake3-aes-128-gcm`,
//! `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`, including AES
//! multi-user EIH) and **classic Shadowsocks AEAD (SIP004)** (`aes-128-gcm`,
//! `aes-256-gcm`, `chacha20-ietf-poly1305`) over TCP and native Full-Cone UDP.
//!
//! Built on top of [`rose_core`] with `default-features = false` (zero TLS
//! crypto dependency bloat).

mod aead;
mod crypto;
mod error;
mod replay;
mod server;
mod ss2022;

pub use crypto::Method;
pub use error::{Error, Result};
pub use rose_core::{Address, BoxFuture, Destination, Dialer, Endpoint, SessionContext};
pub use server::{ServerConfig, ShadowsocksServer, ShadowsocksUser};
