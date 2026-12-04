//! Proxy-layer messages: the client hello and server settings carried by the handshake,
//! and the request and response that open a TCP relay stream.
//!
//! Everything here is specified byte for byte in `PROTOCOL.md`, sections 13 and 14.

use crate::config::{get_varint, put_varint};
use crate::quic::QuicPolicy;
use crate::{Error, Result};
use rose_core::Destination;
use rose_core::address::{encode_socks5_destination, read_socks5_destination};
use std::fmt;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Message type of [`Hello`] in the TLV message format.
pub const MSG_HELLO: u64 = 0x01;
/// Message type of [`Settings`] in the TLV message format.
pub const MSG_SETTINGS: u64 = 0x02;

/// Stream command: relay a TCP connection.
pub const CMD_TCP_CONNECT: u8 = 0x01;

/// Feature bit: the client wants to use the datagram UDP relay.
pub const FEATURE_UDP: u64 = 1 << 0;

/// Default number of flow identifiers an endpoint accepts in its receive table.
pub const DEFAULT_FLOW_TABLE_SIZE: u32 = 1024;
/// Largest flow table size an endpoint advertises or honours.
pub const MAX_FLOW_TABLE_SIZE: u32 = 1 << 16;

/// Largest padding accepted in a stream request or response.
pub const MAX_PADDING: u64 = 4096;

const HELLO_RX_RATE: u64 = 0x01;
const HELLO_FEATURES: u64 = 0x02;
const HELLO_FLOW_TABLE: u64 = 0x03;

const SETTINGS_UDP: u64 = 0x01;
const SETTINGS_RX_RATE: u64 = 0x02;
const SETTINGS_FLOW_TABLE: u64 = 0x03;
const SETTINGS_QUIC: u64 = 0x04;

/// What the client tells the server inside handshake message 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hello {
    /// The client's receive rate in bytes per second, used by the server as the target
    /// rate of the Brutal congestion controller. `0` means unknown.
    pub rx_rate: u64,
    /// Feature bits (`FEATURE_*`). Unknown bits are ignored.
    pub features: u64,
    /// Number of flow identifiers the client accepts from the server (its receive table).
    pub flow_table_size: u32,
}

impl Default for Hello {
    fn default() -> Self {
        Self {
            rx_rate: 0,
            features: FEATURE_UDP,
            flow_table_size: DEFAULT_FLOW_TABLE_SIZE,
        }
    }
}

/// What the server tells the client inside handshake message 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    /// Whether the server relays UDP.
    pub udp: bool,
    /// The server's receive rate in bytes per second; `0` means "auto" (no statement).
    pub rx_rate: u64,
    /// Number of flow identifiers the server accepts from the client (its receive table).
    pub flow_table_size: u32,
    /// The server's advice on how to treat QUIC flows inside the tunnel.
    pub quic: QuicPolicy,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            udp: true,
            rx_rate: 0,
            flow_table_size: DEFAULT_FLOW_TABLE_SIZE,
            quic: QuicPolicy::Auto,
        }
    }
}

fn put_tlv(out: &mut Vec<u8>, ty: u64, value: &[u8]) {
    put_varint(out, ty);
    put_varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

fn put_tlv_varint(out: &mut Vec<u8>, ty: u64, value: u64) {
    let mut encoded = Vec::with_capacity(8);
    put_varint(&mut encoded, value);
    put_tlv(out, ty, &encoded);
}

/// Iterates over `varint type | varint length | value` records. Stops with an error on a
/// truncated record.
struct Tlvs<'a>(&'a [u8]);

impl<'a> Iterator for Tlvs<'a> {
    type Item = Result<(u64, &'a [u8])>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let malformed = Err(Error::Protocol("truncated TLV"));
        let Some((ty, used)) = get_varint(self.0) else {
            self.0 = &[];
            return Some(malformed);
        };
        let rest = &self.0[used..];
        let Some((len, used)) = get_varint(rest) else {
            self.0 = &[];
            return Some(malformed);
        };
        let rest = &rest[used..];
        let Some(len) = usize::try_from(len).ok().filter(|len| *len <= rest.len()) else {
            self.0 = &[];
            return Some(malformed);
        };
        let (value, rest) = rest.split_at(len);
        self.0 = rest;
        Some(Ok((ty, value)))
    }
}

/// The value of a field that holds exactly one varint.
fn field_varint(value: &[u8]) -> Result<u64> {
    match get_varint(value) {
        Some((v, used)) if used == value.len() => Ok(v),
        _ => Err(Error::Protocol("malformed varint field")),
    }
}

fn field_byte(value: &[u8]) -> Result<u8> {
    match value {
        [byte] => Ok(*byte),
        _ => Err(Error::Protocol("malformed byte field")),
    }
}

fn clamp_table(size: u64) -> u32 {
    size.min(u64::from(MAX_FLOW_TABLE_SIZE)) as u32
}

/// Finds the first message of type `wanted` in a sequence of TLV messages.
fn find_message(bytes: &[u8], wanted: u64) -> Result<Option<&[u8]>> {
    for record in Tlvs(bytes) {
        let (ty, value) = record?;
        if ty == wanted {
            return Ok(Some(value));
        }
    }
    Ok(None)
}

impl Hello {
    /// Encodes the hello as one TLV message, ready to be used as the handshake's client
    /// hello bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut fields = Vec::with_capacity(24);
        put_tlv_varint(&mut fields, HELLO_RX_RATE, self.rx_rate);
        put_tlv_varint(&mut fields, HELLO_FEATURES, self.features);
        put_tlv_varint(
            &mut fields,
            HELLO_FLOW_TABLE,
            u64::from(self.flow_table_size),
        );
        let mut out = Vec::with_capacity(fields.len() + 4);
        put_tlv(&mut out, MSG_HELLO, &fields);
        out
    }

    /// Decodes the client hello bytes of a handshake. Unknown messages and unknown fields
    /// are skipped; a missing hello message or field keeps its default.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut hello = Self {
            // A client that says nothing about features gets the relay it asks for later.
            ..Self::default()
        };
        let Some(fields) = find_message(bytes, MSG_HELLO)? else {
            return Ok(hello);
        };
        for record in Tlvs(fields) {
            let (ty, value) = record?;
            match ty {
                HELLO_RX_RATE => hello.rx_rate = field_varint(value)?,
                HELLO_FEATURES => hello.features = field_varint(value)?,
                HELLO_FLOW_TABLE => hello.flow_table_size = clamp_table(field_varint(value)?),
                _ => {}
            }
        }
        Ok(hello)
    }
}

impl Settings {
    /// Encodes the settings as one TLV message, ready to be used as the handshake's
    /// server settings bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut fields = Vec::with_capacity(24);
        put_tlv(&mut fields, SETTINGS_UDP, &[u8::from(self.udp)]);
        put_tlv_varint(&mut fields, SETTINGS_RX_RATE, self.rx_rate);
        put_tlv_varint(
            &mut fields,
            SETTINGS_FLOW_TABLE,
            u64::from(self.flow_table_size),
        );
        put_tlv(&mut fields, SETTINGS_QUIC, &[self.quic.to_wire()]);
        let mut out = Vec::with_capacity(fields.len() + 4);
        put_tlv(&mut out, MSG_SETTINGS, &fields);
        out
    }

    /// Decodes the server settings bytes of a handshake. Unknown messages and unknown
    /// fields are skipped; a missing settings message or field keeps its default.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut settings = Self::default();
        let Some(fields) = find_message(bytes, MSG_SETTINGS)? else {
            return Ok(settings);
        };
        for record in Tlvs(fields) {
            let (ty, value) = record?;
            match ty {
                SETTINGS_UDP => settings.udp = field_byte(value)? != 0,
                SETTINGS_RX_RATE => settings.rx_rate = field_varint(value)?,
                SETTINGS_FLOW_TABLE => settings.flow_table_size = clamp_table(field_varint(value)?),
                // An advice this version does not know is treated as no advice.
                SETTINGS_QUIC => {
                    settings.quic = QuicPolicy::from_wire(field_byte(value)?).unwrap_or_default()
                }
                _ => {}
            }
        }
        Ok(settings)
    }
}

/// Result of a stream request, the first byte of the server's response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// The destination is connected; data follows.
    Ok,
    /// Unspecified failure.
    Failed,
    /// The destination refused the connection.
    Refused,
    /// The destination could not be resolved or reached.
    Unreachable,
    /// Connecting to the destination timed out.
    TimedOut,
    /// The server's policy does not allow this destination or this user.
    Denied,
    /// The request was malformed or used an unknown command.
    BadRequest,
    /// A code this version does not know.
    Other(u8),
}

impl Status {
    pub fn to_wire(self) -> u8 {
        match self {
            Self::Ok => 0x00,
            Self::Failed => 0x01,
            Self::Refused => 0x02,
            Self::Unreachable => 0x03,
            Self::TimedOut => 0x04,
            Self::Denied => 0x05,
            Self::BadRequest => 0x06,
            Self::Other(code) => code,
        }
    }

    pub fn from_wire(code: u8) -> Self {
        match code {
            0x00 => Self::Ok,
            0x01 => Self::Failed,
            0x02 => Self::Refused,
            0x03 => Self::Unreachable,
            0x04 => Self::TimedOut,
            0x05 => Self::Denied,
            0x06 => Self::BadRequest,
            other => Self::Other(other),
        }
    }

    /// The status that describes a failed outbound connection attempt.
    pub fn from_dial_error(error: &rose_core::Error) -> Self {
        match error {
            rose_core::Error::PolicyDenied(_) => Self::Denied,
            rose_core::Error::InvalidEndpoint(_) => Self::Unreachable,
            rose_core::Error::Io(error) => match error.kind() {
                io::ErrorKind::ConnectionRefused => Self::Refused,
                io::ErrorKind::TimedOut => Self::TimedOut,
                io::ErrorKind::HostUnreachable
                | io::ErrorKind::NetworkUnreachable
                | io::ErrorKind::AddrNotAvailable
                | io::ErrorKind::NotFound => Self::Unreachable,
                io::ErrorKind::PermissionDenied => Self::Denied,
                // Name resolution failures surface as uncategorised errors.
                _ if error.raw_os_error().is_none() => Self::Unreachable,
                _ => Self::Failed,
            },
            _ => Self::Failed,
        }
    }

    /// The I/O error kind a failed request is reported as on the client.
    pub fn io_error_kind(self) -> io::ErrorKind {
        match self {
            Self::Ok => io::ErrorKind::Other,
            Self::Refused => io::ErrorKind::ConnectionRefused,
            Self::Unreachable => io::ErrorKind::HostUnreachable,
            Self::TimedOut => io::ErrorKind::TimedOut,
            Self::Denied => io::ErrorKind::PermissionDenied,
            Self::BadRequest => io::ErrorKind::InvalidInput,
            Self::Failed | Self::Other(_) => io::ErrorKind::Other,
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok => f.write_str("ok"),
            Self::Failed => f.write_str("connection failed"),
            Self::Refused => f.write_str("connection refused"),
            Self::Unreachable => f.write_str("destination unreachable"),
            Self::TimedOut => f.write_str("connection timed out"),
            Self::Denied => f.write_str("denied by policy"),
            Self::BadRequest => f.write_str("bad request"),
            Self::Other(code) => write!(f, "status 0x{code:02x}"),
        }
    }
}

/// Appends a TCP stream request: `0x01 | address | varint padding length | padding`.
///
/// The address is `type(1) | address | port(2)` with the SOCKS5 type values (1 = IPv4,
/// 3 = domain name with a length byte, 4 = IPv6). The padding is zero bytes; it travels
/// encrypted and only its length matters.
pub fn encode_tcp_request(
    destination: &Destination,
    padding: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    if padding as u64 > MAX_PADDING {
        return Err(Error::Protocol("padding too long"));
    }
    out.push(CMD_TCP_CONNECT);
    encode_socks5_destination(destination, out)?;
    put_varint(out, padding as u64);
    out.resize(out.len() + padding, 0);
    Ok(())
}

/// Reads a varint from a stream.
async fn read_varint<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<u64> {
    let first = reader.read_u8().await?;
    let len = 1usize << (first >> 6);
    let mut value = u64::from(first & 0x3f);
    let mut rest = [0u8; 7];
    reader.read_exact(&mut rest[..len - 1]).await?;
    for byte in &rest[..len - 1] {
        value = (value << 8) | u64::from(*byte);
    }
    Ok(value)
}

/// Reads and discards `varint length | padding`.
async fn skip_padding<R: AsyncRead + Unpin>(reader: &mut R) -> Result<()> {
    let mut remaining = read_varint(reader).await?;
    if remaining > MAX_PADDING {
        return Err(Error::Protocol("padding too long"));
    }
    let mut scratch = [0u8; 256];
    while remaining > 0 {
        let take = remaining.min(scratch.len() as u64) as usize;
        reader.read_exact(&mut scratch[..take]).await?;
        remaining -= take as u64;
    }
    Ok(())
}

/// Reads a stream request up to and including its padding. What follows on the stream is
/// the relayed data.
pub async fn read_tcp_request<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Destination> {
    let command = reader.read_u8().await?;
    if command != CMD_TCP_CONNECT {
        return Err(Error::Protocol("unknown stream command"));
    }
    let destination = read_socks5_destination(reader).await?;
    skip_padding(reader).await?;
    Ok(destination)
}

/// Encodes a stream response: `status | varint padding length | padding`.
pub fn encode_tcp_response(status: Status, padding: usize) -> Vec<u8> {
    let padding = padding.min(MAX_PADDING as usize);
    let mut out = Vec::with_capacity(1 + 2 + padding);
    out.push(status.to_wire());
    put_varint(&mut out, padding as u64);
    out.resize(out.len() + padding, 0);
    out
}

/// Reads a stream response up to and including its padding and returns its status.
pub async fn read_tcp_response<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Status> {
    let status = Status::from_wire(reader.read_u8().await?);
    skip_padding(reader).await?;
    Ok(status)
}

/// A random padding length in `0..=min(max, MAX_PADDING)`.
pub(crate) fn random_padding(max: u16) -> usize {
    let max = u32::from(max).min(MAX_PADDING as u32);
    let random = u32::from_be_bytes(crate::crypto::random_array::<4>());
    (random % (max + 1)) as usize
}

#[cfg(test)]
#[path = "../tests/unit/protocol.rs"]
mod tests;
