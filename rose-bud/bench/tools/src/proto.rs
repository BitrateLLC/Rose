//! Wire formats: the sink request header and the client side of SOCKS5.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

/// Magic bytes opening every request to the sink.
pub const MAGIC: [u8; 4] = *b"BBT1";
/// Length of the request header.
pub const HEADER_LEN: usize = 24;

/// What the client asks the sink to do on this connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// Send exactly this many bytes, then close.
    SendBytes(u64),
    /// Send as fast as possible for this many milliseconds, then close.
    SendMillis(u64),
    /// Receive and discard until EOF; keep a report under `id`.
    Receive {
        /// Transfer identifier chosen by the client.
        id: u64,
        /// How long the client had already been working on the transfer
        /// (connection set-up) when it sent this request. The sink starts
        /// its per-second record at this offset, so that the record is on
        /// the client's clock and includes the set-up time, as a download
        /// measured by the client does.
        offset_ms: u64,
    },
    /// Return the JSON report of transfer `id`, waiting up to `wait_ms` for
    /// it to finish.
    Query {
        /// Transfer identifier.
        id: u64,
        /// Longest time to wait for completion.
        wait_ms: u64,
    },
}

impl Request {
    /// Serialises the request header.
    pub fn encode(self) -> [u8; HEADER_LEN] {
        let (mode, arg, id) = match self {
            Self::SendBytes(n) => (1u8, n, 0),
            Self::SendMillis(ms) => (2, ms, 0),
            Self::Receive { id, offset_ms } => (3, offset_ms, id),
            Self::Query { id, wait_ms } => (4, wait_ms, id),
        };
        let mut h = [0u8; HEADER_LEN];
        h[..4].copy_from_slice(&MAGIC);
        h[4] = mode;
        h[8..16].copy_from_slice(&arg.to_be_bytes());
        h[16..24].copy_from_slice(&id.to_be_bytes());
        h
    }

    /// Parses a request header.
    pub fn decode(h: &[u8; HEADER_LEN]) -> Result<Self, String> {
        if h[..4] != MAGIC {
            return Err("bad magic".to_owned());
        }
        let arg = u64::from_be_bytes(h[8..16].try_into().expect("8 bytes"));
        let id = u64::from_be_bytes(h[16..24].try_into().expect("8 bytes"));
        match h[4] {
            1 => Ok(Self::SendBytes(arg)),
            2 => Ok(Self::SendMillis(arg)),
            3 => Ok(Self::Receive { id, offset_ms: arg }),
            4 => Ok(Self::Query { id, wait_ms: arg }),
            m => Err(format!("unknown mode {m}")),
        }
    }
}

fn socks_err(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

fn write_addr(buf: &mut Vec<u8>, addr: SocketAddr) {
    match addr.ip() {
        IpAddr::V4(ip) => {
            buf.push(1);
            buf.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            buf.push(4);
            buf.extend_from_slice(&ip.octets());
        }
    }
    buf.extend_from_slice(&addr.port().to_be_bytes());
}

fn socks_request(stream: &mut TcpStream, cmd: u8, addr: SocketAddr) -> io::Result<SocketAddr> {
    stream.write_all(&[5, 1, 0])?;
    let mut method = [0u8; 2];
    stream.read_exact(&mut method)?;
    if method != [5, 0] {
        return Err(socks_err(format!("SOCKS5 method rejected: {method:?}")));
    }
    let mut req = vec![5, cmd, 0];
    write_addr(&mut req, addr);
    stream.write_all(&req)?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head)?;
    if head[0] != 5 {
        return Err(socks_err("not a SOCKS5 reply"));
    }
    if head[1] != 0 {
        return Err(socks_err(format!(
            "SOCKS5 request failed, reply code {}",
            head[1]
        )));
    }
    let ip = match head[3] {
        1 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b)?;
            IpAddr::from(b)
        }
        4 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b)?;
            IpAddr::from(b)
        }
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            let mut name = vec![0u8; usize::from(len[0])];
            stream.read_exact(&mut name)?;
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
        t => return Err(socks_err(format!("unknown SOCKS5 address type {t}"))),
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port)?;
    Ok(SocketAddr::new(ip, u16::from_be_bytes(port)))
}

/// Opens a TCP connection to `target`, through the SOCKS5 proxy when one is
/// given, otherwise directly. `TCP_NODELAY` is set on the local socket.
pub fn connect(
    target: SocketAddr,
    socks: Option<SocketAddr>,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect_timeout(&socks.unwrap_or(target), timeout)?;
    stream.set_nodelay(true)?;
    if socks.is_some() {
        stream.set_read_timeout(Some(timeout))?;
        socks_request(&mut stream, 1, target)?;
        stream.set_read_timeout(None)?;
    }
    Ok(stream)
}

/// A SOCKS5 UDP association: the control connection (which must stay open)
/// and the relay address datagrams have to be sent to.
#[derive(Debug)]
pub struct UdpAssociation {
    /// Control connection. Never read after the handshake, but it has to
    /// stay open: dropping it ends the association.
    _control: TcpStream,
    /// Proxy-side UDP relay address.
    pub relay: SocketAddr,
}

/// Requests a UDP association from the SOCKS5 proxy.
pub fn udp_associate(socks: SocketAddr, timeout: Duration) -> io::Result<UdpAssociation> {
    let mut control = TcpStream::connect_timeout(&socks, timeout)?;
    control.set_nodelay(true)?;
    control.set_read_timeout(Some(timeout))?;
    let unspecified = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let mut relay = socks_request(&mut control, 3, unspecified)?;
    control.set_read_timeout(None)?;
    if relay.ip().is_unspecified() {
        relay.set_ip(socks.ip());
    }
    Ok(UdpAssociation {
        _control: control,
        relay,
    })
}

/// Prepends the SOCKS5 UDP request header for `target` to `payload`.
pub fn wrap_udp(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 22);
    out.extend_from_slice(&[0, 0, 0]);
    write_addr(&mut out, target);
    out.extend_from_slice(payload);
    out
}

/// Strips the SOCKS5 UDP header and returns the payload.
pub fn unwrap_udp(datagram: &[u8]) -> Option<&[u8]> {
    if datagram.len() < 4 || datagram[2] != 0 {
        return None;
    }
    let skip = match datagram[3] {
        1 => 4 + 4 + 2,
        4 => 4 + 16 + 2,
        3 => 4 + 1 + usize::from(*datagram.get(4)?) + 2,
        _ => return None,
    };
    datagram.get(skip..)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        for req in [
            Request::SendBytes(64),
            Request::SendMillis(15_000),
            Request::Receive {
                id: 0xDEAD_BEEF,
                offset_ms: 0,
            },
            Request::Receive {
                id: 7,
                offset_ms: 1234,
            },
            Request::Query {
                id: 7,
                wait_ms: 5000,
            },
        ] {
            assert_eq!(Request::decode(&req.encode()).unwrap(), req);
        }
        let mut bad = Request::SendBytes(1).encode();
        bad[0] = b'X';
        assert!(Request::decode(&bad).is_err());
        let mut bad = Request::SendBytes(1).encode();
        bad[4] = 99;
        assert!(Request::decode(&bad).is_err());
    }

    #[test]
    fn udp_wrapping() {
        let target: SocketAddr = "10.77.0.2:9001".parse().unwrap();
        let w = wrap_udp(target, b"hello");
        assert_eq!(&w[..4], &[0, 0, 0, 1]);
        assert_eq!(w.len(), 10 + 5);
        assert_eq!(unwrap_udp(&w), Some(&b"hello"[..]));
        let v6: SocketAddr = "[::1]:53".parse().unwrap();
        assert_eq!(unwrap_udp(&wrap_udp(v6, b"x")), Some(&b"x"[..]));
        // Domain form, as some proxies answer with it.
        let d = [0, 0, 0, 3, 2, b'a', b'b', 0, 9, b'z'];
        assert_eq!(unwrap_udp(&d), Some(&b"z"[..]));
        assert_eq!(unwrap_udp(&[0, 0, 1, 1]), None);
        assert_eq!(unwrap_udp(&[0, 0]), None);
    }
}
