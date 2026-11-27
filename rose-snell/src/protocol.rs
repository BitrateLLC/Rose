use crate::address::read_connect_address;
use crate::{Endpoint, Error, Result};
use std::io;

pub const HEADER_VERSION: u8 = 0x04;
pub const HEADER_PLAIN_LEN: usize = 7;
pub const AEAD_TAG_LEN: usize = 16;
pub const HEADER_CIPHER_LEN: usize = HEADER_PLAIN_LEN + AEAD_TAG_LEN;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const MAX_PAYLOAD_LEN: usize = 0x3fff;
pub const REQUEST_VERSION: u8 = 0x01;
pub const COMMAND_CONNECT: u8 = 0x01;
pub const COMMAND_CONNECT_V2: u8 = 0x05;
pub const COMMAND_UDP: u8 = 0x06;
pub const COMMAND_PING: u8 = 0x00;
pub const REPLY_TUNNEL: u8 = 0x00;
pub const REPLY_PONG: u8 = 0x01;
pub const REPLY_ERROR: u8 = 0x02;

pub const WAITING_DISCARD_LIMIT: usize = 0x80001;
pub const REMOTE_EOF_CODE: u8 = 0x65;
pub const REMOTE_EOF_MESSAGE: &str = "Remote EOF";
pub const NON_REUSABLE_EOF_CODE: u8 = 0xff;
pub const NON_REUSABLE_EOF_MESSAGE: &str = "end of file";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProtocolVersion {
    V5,
    V6,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Request {
    pub command: u8,
    pub client_id: Vec<u8>,
    pub destination: Option<Endpoint>,
}

impl Request {
    pub fn decode_prefix(input: &[u8]) -> Result<(Self, &[u8])> {
        if input.len() < 3 {
            return Err(Error::InvalidRequest);
        }
        if input[0] != REQUEST_VERSION {
            return Err(Error::BadVersion(input[0]));
        }
        let command = input[1];
        // snell-server v5.0.1 / v6.0.0b4 handle COMMAND_PING immediately after
        // the 3-byte prefix without consuming input[2] client-id bytes.
        if command == COMMAND_PING {
            return Ok((
                Self {
                    command,
                    client_id: Vec::new(),
                    destination: None,
                },
                &input[3..],
            ));
        }
        let id_len = input[2] as usize;
        let mut offset = 3;
        if offset + id_len > input.len() {
            return Err(Error::InvalidRequest);
        }
        let client_id = input[offset..offset + id_len].to_vec();
        offset += id_len;
        let destination = match command {
            COMMAND_CONNECT | COMMAND_CONNECT_V2 => Some(read_connect_address(input, &mut offset)?),
            COMMAND_UDP => None,
            command => return Err(Error::UnsupportedCommand(command)),
        };
        Ok((
            Self {
                command,
                client_id,
                destination,
            },
            &input[offset..],
        ))
    }
}

pub(crate) fn nonce_increment(nonce: &mut [u8; NONCE_LEN]) {
    for byte in nonce.iter_mut() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
}

/// Maps connect errors to snell-server v5/v6 libuv reply error codes and messages.
pub(crate) fn error_reply(error: &Error) -> (u8, &'static str) {
    let Error::Io(io_err) = error else {
        return (0xff, "Unknown error");
    };
    if let Some(raw) = io_err.raw_os_error() {
        if let Some(mapped) = map_raw_os_error(raw) {
            return mapped;
        }
    }
    match io_err.kind() {
        io::ErrorKind::ConnectionReset => (0x04, "connection reset by peer"),
        io::ErrorKind::TimedOut => (0x05, "connection timed out"),
        io::ErrorKind::ConnectionRefused => (0x06, "connection refused"),
        _ => (0xff, "Unknown error"),
    }
}

fn map_raw_os_error(code: i32) -> Option<(u8, &'static str)> {
    #[cfg(windows)]
    {
        match code {
            10047 => Some((0x01, "address family not supported")),
            10050 => Some((0x02, "network is down")),
            10051 => Some((0x03, "network is unreachable")),
            10054 => Some((0x04, "connection reset by peer")),
            10060 => Some((0x05, "connection timed out")),
            10061 => Some((0x06, "connection refused")),
            10065 => Some((0x08, "host is unreachable")),
            _ => None,
        }
    }
    #[cfg(target_os = "linux")]
    {
        match code {
            97 => Some((0x01, "address family not supported")),
            100 => Some((0x02, "network is down")),
            101 => Some((0x03, "network is unreachable")),
            104 => Some((0x04, "connection reset by peer")),
            110 => Some((0x05, "connection timed out")),
            111 => Some((0x06, "connection refused")),
            113 => Some((0x08, "host is unreachable")),
            _ => None,
        }
    }
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    {
        match code {
            47 => Some((0x01, "address family not supported")),
            50 => Some((0x02, "network is down")),
            51 => Some((0x03, "network is unreachable")),
            54 => Some((0x04, "connection reset by peer")),
            60 => Some((0x05, "connection timed out")),
            61 => Some((0x06, "connection refused")),
            65 => Some((0x08, "host is unreachable")),
            _ => None,
        }
    }
    #[cfg(not(any(
        windows,
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    {
        let _ = code;
        None
    }
}

pub(crate) fn encode_error_reply(code: u8, message: &str) -> Vec<u8> {
    let bytes = message.as_bytes();
    let len = bytes.len().min(u8::MAX as usize);
    let mut reply = Vec::with_capacity(3 + len);
    reply.push(REPLY_ERROR);
    reply.push(code);
    reply.push(len as u8);
    reply.extend_from_slice(&bytes[..len]);
    reply
}
