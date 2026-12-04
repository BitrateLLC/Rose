//! Handling of QUIC traffic inside the tunnel: recognising a flow's first packet, the
//! client's `block | tunnel | auto` policy, and the loss-driven decision behind `auto`.

use crate::config::get_varint;
use std::fmt;
use std::str::FromStr;
use std::time::{Duration, Instant};

/// QUIC version 1 (RFC 9000).
pub const QUIC_V1: u32 = 0x0000_0001;
/// QUIC version 2 (RFC 9369).
pub const QUIC_V2: u32 = 0x6b33_43cf;

/// Smallest UDP payload that can be a client's first Initial datagram (RFC 9000 14.1).
pub const MIN_INITIAL_DATAGRAM: usize = 1200;

/// Destination port to which the `block` policy applies.
pub const QUIC_BLOCK_PORT: u16 = 443;

/// What a recognised Initial packet looks like.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuicInitial {
    /// The QUIC version, [`QUIC_V1`] or [`QUIC_V2`].
    pub version: u32,
    /// Length of the destination connection id.
    pub dcid_len: u8,
    /// Length of the source connection id.
    pub scid_len: u8,
    /// Length of the address validation token.
    pub token_len: usize,
    /// Value of the packet's Length field (packet number plus payload).
    pub length: usize,
}

/// Decides whether a UDP payload is the first datagram of a QUIC connection: at least
/// 1200 bytes, a long header, version 1 or 2, packet type Initial (type bits `00` in
/// version 1 and `01` in version 2), and connection id lengths, token and Length field
/// that parse and stay inside the datagram. Nothing is decrypted.
pub fn classify_quic_initial(datagram: &[u8]) -> Option<QuicInitial> {
    if datagram.len() < MIN_INITIAL_DATAGRAM {
        return None;
    }
    let first = datagram[0];
    // Header form 1 (long) and the fixed bit.
    if first & 0xc0 != 0xc0 {
        return None;
    }
    let version = u32::from_be_bytes([datagram[1], datagram[2], datagram[3], datagram[4]]);
    let initial_type = match version {
        QUIC_V1 => 0b00,
        QUIC_V2 => 0b01,
        _ => return None,
    };
    if (first >> 4) & 0b11 != initial_type {
        return None;
    }
    let mut rest = &datagram[5..];
    let take_cid = |rest: &mut &[u8]| -> Option<u8> {
        let (&len, tail) = rest.split_first()?;
        // RFC 9000 section 17.2: connection ids of these versions are at most 20 bytes.
        if len > 20 || tail.len() < usize::from(len) {
            return None;
        }
        *rest = &tail[usize::from(len)..];
        Some(len)
    };
    let dcid_len = take_cid(&mut rest)?;
    let scid_len = take_cid(&mut rest)?;
    let (token_len, used) = get_varint(rest)?;
    rest = &rest[used..];
    let token_len = usize::try_from(token_len).ok()?;
    if rest.len() < token_len {
        return None;
    }
    rest = &rest[token_len..];
    let (length, used) = get_varint(rest)?;
    rest = &rest[used..];
    let length = usize::try_from(length).ok()?;
    // A packet number (1 to 4 bytes), at least one frame byte and a 16-byte tag.
    if length < 1 + 1 + 16 || length > rest.len() {
        return None;
    }
    Some(QuicInitial {
        version,
        dcid_len,
        scid_len,
        token_len,
        length,
    })
}

/// Whether a QUIC packet starts with a long header.
pub(crate) fn is_long_header(datagram: &[u8]) -> bool {
    datagram.first().is_some_and(|first| first & 0x80 != 0)
}

/// How QUIC flows to port 443 are treated by the client, and the advice a server gives.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum QuicPolicy {
    /// `block` while the line is lossy, `tunnel` otherwise.
    #[default]
    Auto,
    /// Drop the flow so that the application falls back to TCP.
    Block,
    /// Relay the flow through the datagram tunnel.
    Tunnel,
}

impl QuicPolicy {
    pub(crate) fn to_wire(self) -> u8 {
        match self {
            Self::Auto => 0,
            Self::Block => 1,
            Self::Tunnel => 2,
        }
    }

    pub(crate) fn from_wire(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Auto),
            1 => Some(Self::Block),
            2 => Some(Self::Tunnel),
            _ => None,
        }
    }
}

impl fmt::Display for QuicPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Auto => "auto",
            Self::Block => "block",
            Self::Tunnel => "tunnel",
        })
    }
}

impl FromStr for QuicPolicy {
    type Err = crate::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "auto" => Ok(Self::Auto),
            "block" => Ok(Self::Block),
            "tunnel" => Ok(Self::Tunnel),
            _ => Err(crate::Error::Config(
                "quic policy must be auto, block or tunnel",
            )),
        }
    }
}

/// Loss rate at or above which `auto` starts blocking.
pub const AUTO_ENTER_LOSS: f64 = 0.02;
/// Loss rate at or below which `auto` stops blocking.
pub const AUTO_EXIT_LOSS: f64 = 0.005;
/// Shortest time `auto` keeps blocking once it started.
pub const AUTO_MIN_HOLD: Duration = Duration::from_secs(300);
/// Packets a loss measurement needs before it changes the decision.
pub const AUTO_MIN_SAMPLES: u64 = 50;

/// The decision behind [`QuicPolicy::Auto`]: block new QUIC flows while the measured
/// loss rate of the outer connection is high.
///
/// Measurements are accumulated until they cover at least [`AUTO_MIN_SAMPLES`] packets;
/// with fewer packets (an idle line) the previous decision stands. Blocking starts at
/// [`AUTO_ENTER_LOSS`], ends at [`AUTO_EXIT_LOSS`] and lasts at least [`AUTO_MIN_HOLD`],
/// so that the decision does not flap.
#[derive(Clone, Debug, Default)]
pub struct LossGate {
    blocking_since: Option<Instant>,
    sent: u64,
    lost: u64,
}

impl LossGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether new QUIC flows are blocked at the moment.
    pub fn blocking(&self) -> bool {
        self.blocking_since.is_some()
    }

    /// Feeds the packets sent and lost since the previous call and returns the decision.
    pub fn update(&mut self, sent: u64, lost: u64, now: Instant) -> bool {
        self.sent += sent;
        self.lost += lost;
        if self.sent < AUTO_MIN_SAMPLES {
            return self.blocking();
        }
        let rate = self.lost as f64 / self.sent as f64;
        self.sent = 0;
        self.lost = 0;
        match self.blocking_since {
            None if rate >= AUTO_ENTER_LOSS => self.blocking_since = Some(now),
            Some(since)
                if rate <= AUTO_EXIT_LOSS
                    && now.saturating_duration_since(since) >= AUTO_MIN_HOLD =>
            {
                self.blocking_since = None
            }
            _ => {}
        }
        self.blocking()
    }
}

#[cfg(test)]
#[path = "../tests/unit/quic.rs"]
mod tests;
