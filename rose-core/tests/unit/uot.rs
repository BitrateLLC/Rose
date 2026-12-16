use super::*;
use crate::DefaultDialer;
use std::time::Duration;
use tokio::net::UdpSocket;

#[test]
fn recognizes_magic_hosts() {
    assert_eq!(version_for("sp.v2.udp-over-tcp.arpa"), Some(Version::V2));
    assert_eq!(version_for("SP.V2.UDP-OVER-TCP.ARPA."), Some(Version::V2));
    assert_eq!(version_for("sp.udp-over-tcp.arpa"), Some(Version::Legacy));
    assert_eq!(version_for("example.com"), None);
}

#[test]
fn decodes_every_address_family() {
    let (endpoint, payload) = decode_datagram(&[0x00, 1, 2, 3, 4, 0, 53, b'x']).unwrap();
    assert_eq!((endpoint.host.as_str(), endpoint.port, payload), ("1.2.3.4", 53, &b"x"[..]));

    let mut v6 = vec![0x01];
    v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
    v6.extend_from_slice(&[0x01, 0xbb]);
    let (endpoint, payload) = decode_datagram(&v6).unwrap();
    assert_eq!((endpoint.host.as_str(), endpoint.port, payload), ("::1", 443, &b""[..]));

    let mut fqdn = vec![0x02, 11];
    fqdn.extend_from_slice(b"example.com");
    fqdn.extend_from_slice(&[0, 80]);
    fqdn.extend_from_slice(b"hi");
    let (endpoint, payload) = decode_datagram(&fqdn).unwrap();
    assert_eq!((endpoint.host.as_str(), endpoint.port, payload), ("example.com", 80, &b"hi"[..]));

    assert!(decode_datagram(&[0x00, 1, 2]).is_err());
    assert!(decode_datagram(&[0x07, 0, 0]).is_err());
}

async fn echo_server() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], from).await;
        }
    });
    addr
}

fn context() -> SessionContext {
    SessionContext {
        peer: None,
        user: None,
    }
}

#[tokio::test]
async fn v2_per_packet_mode_echoes_with_source_address() {
    let echo = echo_server().await;
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let (server_r, server_w) = tokio::io::split(server);
    let task = tokio::spawn(async move {
        let dialer = DefaultDialer::new(Some(Duration::from_secs(2)));
        serve(Version::V2, server_r, StreamPacketWriter(server_w), &context(), &dialer).await
    });

    // Request: not connected, then any address (ignored in this mode).
    let mut out = vec![0u8];
    encode_address(echo, &mut out);
    // One packet: address | length | payload.
    encode_with_address(echo, b"ping", &mut out);
    client.write_all(&out).await.unwrap();

    let mut expected = Vec::new();
    encode_with_address(echo, b"ping", &mut expected);
    let mut reply = vec![0u8; expected.len()];
    tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, expected);
    task.abort();
}

#[tokio::test]
async fn v2_connected_mode_uses_bare_lengths() {
    let echo = echo_server().await;
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let (server_r, server_w) = tokio::io::split(server);
    let task = tokio::spawn(async move {
        let dialer = DefaultDialer::new(Some(Duration::from_secs(2)));
        serve(Version::V2, server_r, StreamPacketWriter(server_w), &context(), &dialer).await
    });

    let mut out = vec![1u8];
    encode_address(echo, &mut out);
    encode_connected(echo, b"one", &mut out);
    encode_connected(echo, b"two", &mut out);
    client.write_all(&out).await.unwrap();

    let mut reply = [0u8; 10];
    tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"\x00\x03one\x00\x03two");
    task.abort();
}

#[tokio::test]
async fn legacy_mode_has_no_request() {
    let echo = echo_server().await;
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let (server_r, server_w) = tokio::io::split(server);
    let task = tokio::spawn(async move {
        let dialer = DefaultDialer::new(Some(Duration::from_secs(2)));
        serve(Version::Legacy, server_r, StreamPacketWriter(server_w), &context(), &dialer).await
    });

    let mut out = Vec::new();
    encode_with_address(echo, b"legacy", &mut out);
    client.write_all(&out).await.unwrap();
    let mut reply = vec![0u8; out.len()];
    tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, out);
    task.abort();
}
