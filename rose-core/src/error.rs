use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid endpoint: {0}")]
    InvalidEndpoint(String),
    #[error("invalid UUID: {0}")]
    InvalidUuid(String),
    #[error("invalid address type: 0x{0:02x}")]
    InvalidAddressType(u8),
    #[error("invalid address")]
    InvalidAddress,
    #[error("domain name is empty or exceeds 255 bytes")]
    InvalidDomain,
    #[error("unsupported packetaddr domain destination")]
    UnsupportedPacketAddrDomain,
    #[error("invalid packetaddr datagram")]
    InvalidPacketAddr,
    #[error("invalid XUDP frame")]
    InvalidXudpFrame,
    #[error("unsupported XUDP session status: 0x{0:02x}")]
    UnsupportedXudpStatus(u8),
    #[error("unsupported XUDP network: 0x{0:02x}")]
    UnsupportedXudpNetwork(u8),
    #[error("payload is too large: {0} bytes")]
    PayloadTooLarge(usize),
    #[error("target denied by policy: {0}")]
    PolicyDenied(String),
    #[error("invalid TLS configuration: {0}")]
    InvalidTlsConfig(String),
    #[error("invalid REALITY configuration: {0}")]
    InvalidRealityConfig(String),
    #[error("TLS handshake failed: {0}")]
    TlsHandshake(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
