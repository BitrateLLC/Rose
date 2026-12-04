//! A local SOCKS5 server (RFC 1928) in front of a [`BudClient`]: `CONNECT` and
//! `UDP ASSOCIATE`, no authentication, IPv4, IPv6 and domain name addresses.
//!
//! This is what the `bud-client` binary runs.

use crate::client::BudClient;
use crate::protocol::Status;
use crate::{Error, Result};
use rose_core::address::{
    decode_socks5_destination, encode_socks5_destination, read_socks5_destination,
};
use rose_core::udp::canonical_address;
use rose_core::{Address, Destination};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const VERSION: u8 = 0x05;
const METHOD_NONE: u8 = 0x00;
const METHOD_UNACCEPTABLE: u8 = 0xff;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

const REPLY_OK: u8 = 0x00;
const REPLY_FAILURE: u8 = 0x01;
const REPLY_NOT_ALLOWED: u8 = 0x02;
const REPLY_HOST_UNREACHABLE: u8 = 0x04;
const REPLY_REFUSED: u8 = 0x05;
const REPLY_TTL_EXPIRED: u8 = 0x06;
const REPLY_COMMAND_UNSUPPORTED: u8 = 0x07;
const REPLY_ADDRESS_UNSUPPORTED: u8 = 0x08;

/// Options of the local SOCKS5 server.
#[derive(Clone, Copy, Debug, Default)]
pub struct Socks5Options {
    /// Answer `CONNECT` with success before the server reported on the destination.
    ///
    /// This saves the application one round trip per connection: its first bytes (a
    /// TLS ClientHello, an HTTP request) leave right behind the request, on a new
    /// tunnel even in the first datagram. The price is that a destination that cannot
    /// be reached shows as a closed connection instead of a SOCKS5 error reply.
    pub fast_open: bool,
}

fn reply_code(status: Status) -> u8 {
    match status {
        Status::Ok => REPLY_OK,
        Status::Refused => REPLY_REFUSED,
        Status::Unreachable => REPLY_HOST_UNREACHABLE,
        Status::TimedOut => REPLY_TTL_EXPIRED,
        Status::Denied => REPLY_NOT_ALLOWED,
        Status::Failed | Status::BadRequest | Status::Other(_) => REPLY_FAILURE,
    }
}

async fn reply(stream: &mut TcpStream, code: u8, bound: SocketAddr) -> io::Result<()> {
    let mut message = vec![VERSION, code, 0x00];
    encode_socks5_destination(&Destination::from(bound), &mut message)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    stream.write_all(&message).await
}

const UNSPECIFIED: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

/// Accepts SOCKS5 clients on `listener` forever and relays them through `client`.
pub async fn serve_socks5(
    client: BudClient,
    listener: TcpListener,
    options: Socks5Options,
) -> Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let client = client.clone();
        tokio::spawn(async move {
            let _ = serve_socks5_connection(client, stream, options).await;
        });
    }
}

/// Serves one SOCKS5 client connection.
pub async fn serve_socks5_connection(
    client: BudClient,
    mut stream: TcpStream,
    options: Socks5Options,
) -> Result<()> {
    let _ = stream.set_nodelay(true);

    // Method negotiation.
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != VERSION {
        return Err(Error::Protocol("not a SOCKS5 client"));
    }
    let mut methods = vec![0u8; usize::from(head[1])];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&METHOD_NONE) {
        stream.write_all(&[VERSION, METHOD_UNACCEPTABLE]).await?;
        return Err(Error::Protocol("no acceptable SOCKS5 method"));
    }
    stream.write_all(&[VERSION, METHOD_NONE]).await?;

    // Request.
    let mut request = [0u8; 3];
    stream.read_exact(&mut request).await?;
    if request[0] != VERSION {
        return Err(Error::Protocol("malformed SOCKS5 request"));
    }
    let destination = match read_socks5_destination(&mut stream).await {
        Ok(destination) => destination,
        Err(error) => {
            let _ = reply(&mut stream, REPLY_ADDRESS_UNSUPPORTED, UNSPECIFIED).await;
            return Err(Error::Core(error));
        }
    };
    match request[1] {
        CMD_CONNECT => connect(client, stream, destination, options).await,
        CMD_UDP_ASSOCIATE => associate(client, stream).await,
        _ => {
            reply(&mut stream, REPLY_COMMAND_UNSUPPORTED, UNSPECIFIED).await?;
            Err(Error::Protocol("unsupported SOCKS5 command"))
        }
    }
}

async fn connect(
    client: BudClient,
    mut stream: TcpStream,
    destination: Destination,
    options: Socks5Options,
) -> Result<()> {
    let mut tunnel = match client.connect_tcp(&destination).await {
        Ok(tunnel) => tunnel,
        Err(error) => {
            let _ = reply(&mut stream, REPLY_FAILURE, UNSPECIFIED).await;
            return Err(error);
        }
    };
    if !options.fast_open
        && let Err(error) = tunnel.established().await
    {
        let code = match &error {
            Error::Status(status) => reply_code(*status),
            _ => REPLY_FAILURE,
        };
        let _ = reply(&mut stream, code, UNSPECIFIED).await;
        return Err(error);
    }
    reply(&mut stream, REPLY_OK, UNSPECIFIED).await?;
    let (reader, writer) = stream.into_split();
    tunnel.relay(reader, writer).await
}

async fn associate(client: BudClient, mut control: TcpStream) -> Result<()> {
    // The relay socket lives on the address the client reached us on.
    let local_ip = control.local_addr()?.ip();
    let peer_ip = canonical_address(control.peer_addr()?).ip();
    let socket = Arc::new(UdpSocket::bind(SocketAddr::new(local_ip, 0)).await?);
    reply(&mut control, REPLY_OK, socket.local_addr()?).await?;

    let (sender, mut receiver) = client.udp_session().split();
    // The application's address is learnt from its first packet.
    let application = Arc::new(std::sync::Mutex::new(None::<SocketAddr>));

    let uplink = {
        let socket = socket.clone();
        let application = application.clone();
        async move {
            let mut buffer = vec![0u8; 65_535];
            loop {
                let (len, from) = socket.recv_from(&mut buffer).await?;
                if canonical_address(from).ip() != peer_ip {
                    continue;
                }
                // RSV(2) FRAG(1) ATYP ADDR PORT DATA; fragments are not supported.
                let packet = &buffer[..len];
                if packet.len() < 4 || packet[2] != 0 {
                    continue;
                }
                let Ok((destination, payload)) = decode_socks5_destination(&packet[3..]) else {
                    continue;
                };
                *application.lock().unwrap_or_else(|e| e.into_inner()) = Some(from);
                match sender.send_to(payload, &destination).await {
                    Ok(()) => {}
                    // The tunnel is down; the next packet opens a new one.
                    Err(Error::TunnelClosed) => {}
                    Err(error) => return Err::<(), Error>(error),
                }
            }
        }
    };
    let downlink = async {
        let mut packet = Vec::with_capacity(2048);
        while let Some((payload, source)) = receiver.recv_from().await {
            let Some(to) = *application.lock().unwrap_or_else(|e| e.into_inner()) else {
                continue;
            };
            packet.clear();
            packet.extend_from_slice(&[0, 0, 0]);
            let source = Destination::new(Address::from_ip(source.ip()), source.port());
            if encode_socks5_destination(&source, &mut packet).is_err() {
                continue;
            }
            packet.extend_from_slice(&payload);
            let _ = socket.send_to(&packet, to).await;
        }
        Ok::<(), Error>(())
    };
    // The association lasts as long as the control connection.
    let closed = async {
        let mut scratch = [0u8; 64];
        loop {
            match control.read(&mut scratch).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    };
    tokio::select! {
        result = uplink => result,
        result = downlink => result,
        () = closed => Ok(()),
    }
}
