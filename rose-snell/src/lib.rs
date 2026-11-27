//! Async Tokio Snell v4/v5 and v6 TCP server library.
//!
//! Use [`SnellServer`] for v4/v5 TCP or [`SnellV6Server`] for v6 TCP. For v6,
//! configure the same [`V6Mode`] on both peers. Both servers support Full-Cone
//! UDP over TCP and sequential connection reuse. v4/v5 also support [`ObfsMode`].

mod address;
mod error;
mod obfs;
mod policy;
mod protocol;
mod record;
mod salt_cache;
mod server;
mod session;
mod udp;
mod v6;
mod v6_profile;

pub use error::{Error, Result};
pub use obfs::ObfsMode;
pub use policy::SnellUser;
pub use rose_core::{BoxFuture, Dialer, Endpoint, SessionContext};
pub use server::{ServerConfig, SnellServer};
pub use v6::{SnellV6Server, V6Mode, V6ServerConfig};
