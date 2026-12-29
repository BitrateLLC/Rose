//! Shared async Tokio core primitives for Rose proxy server crates
//! (`rose-vless`, `rose-vmess`, `rose-xhttp`, `rose-snell`, etc.).
//!
//! Includes address serialization, UUID parsing, async `Dialer` destination
//! policy hooks, pure-Rust RFC 8446 TLS 1.3 server termination, `packetaddr`
//! (V2Ray 5+), `XUDP` (`CommandMux = 0x03`), and event-driven Tokio UDP relay
//! helpers.

pub mod address;
#[cfg(feature = "aes-gcm")]
pub mod aes_gcm;
#[cfg(feature = "chacha20poly1305")]
pub mod chacha20poly1305;
pub mod dns;
pub mod drain;
pub mod error;
pub mod packetaddr;
pub mod policy;
pub mod proxy_protocol;
#[cfg(feature = "quic")]
pub mod quic;
#[cfg(feature = "tls")]
pub mod reality;
pub mod replay;
pub mod splice;
pub mod tcp;
#[cfg(feature = "tls")]
pub mod tls;
pub mod udp;
pub mod uot;
pub mod uuid;
pub mod xudp;

pub use address::{Address, Destination, Endpoint};
pub use dns::DnsCache;
pub use drain::BehaviorSeedDrainer;
pub use error::{Error, Result};
pub use policy::{
    wait_udp_rate_limit, with_optional_timeout, BoxFuture, DefaultDialer, Dialer, MeteredReadHalf,
    MeteredTcpStream, MeteredWriteHalf, SessionContext, TrafficHook,
};
pub use proxy_protocol::{
    encode_proxy_v2, extract_trusted_xff, extract_trusted_xff_multi,
    extract_trusted_xff_with_proxies, is_trusted_proxy_ip, parse_trusted_proxies, proxy_header_prefix,
    read_proxy_protocol, PrefixedStream, ProxyHeader, TrustedProxyNet,
};
#[cfg(feature = "tls")]
pub use reality::{parse_short_id, RealityConfig};
pub use replay::GenerationalReplayFilter;
pub use splice::{spliced_bytes_total, SpliceEnd, SpliceSink, SpliceSource, Unspliced};
pub use tcp::{
    bind_tcp_listener, configure_tcp_stream, connect_first, connect_tcp_host,
    relay_bidirectional_with_timeouts, relay_tcp_with_splice,
    relay_tcp_with_timeouts, set_zero_linger, FirstRequestDeadlineIo, RelayTimeouts,
    ACCEPT_ERROR_BACKOFF,
};
#[cfg(feature = "tls")]
pub use tls::{ServerSigningKey, TlsConfig};
pub use udp::{
    configure_std_udp_socket, configure_udp_socket, DEFAULT_UDP_SOCKET_BUFFER_SIZE,
};
pub use uuid::Uuid;
