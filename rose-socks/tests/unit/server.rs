use super::*;
use rose_core::address::encode_socks5_destination;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn spawn_tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
    (client.unwrap(), server.unwrap().0)
}

#[tokio::test]
async fn socks5_connect_auth_update_users_and_error_codes() {
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut s, _) = echo_listener.accept().await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        s.write_all(b"socks5:").await.unwrap();
        s.write_all(&buf).await.unwrap();
    });

    let server = SocksServer::new(
        ServerConfig::new(Endpoint::new("127.0.0.1", 0))
            .with_users(vec![SocksUser::new("alice", "pass1")]),
    )
    .unwrap();

    // Wrong password rejected
    {
        let (mut client, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let h = tokio::spawn(async move { srv.serve_connection(peer).await });
        client.write_all(&[5, 1, 2]).await.unwrap();
        let mut m = [0u8; 2];
        client.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [5, 2]);
        client
            .write_all(&[1, 5, b'a', b'l', b'i', b'c', b'e', 3, b'b', b'a', b'd'])
            .await
            .unwrap();
        let mut r = [0u8; 2];
        client.read_exact(&mut r).await.unwrap();
        assert_eq!(r, [1, 1]);
        assert!(matches!(h.await.unwrap(), Err(Error::AuthenticationFailed)));
    }

    // Hot-reload user list to bob
    server
        .update_users(vec![SocksUser::new("bob", "pass2")])
        .unwrap();

    // Authenticated CONNECT succeeds
    {
        let (mut client, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let h = tokio::spawn(async move { srv.serve_connection(peer).await });
        client.write_all(&[5, 2, 0, 2]).await.unwrap();
        let mut m = [0u8; 2];
        client.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [5, 2]);
        client
            .write_all(&[1, 3, b'b', b'o', b'b', 5, b'p', b'a', b's', b's', b'2'])
            .await
            .unwrap();
        let mut ar = [0u8; 2];
        client.read_exact(&mut ar).await.unwrap();
        assert_eq!(ar, [1, 0]);

        let mut req = vec![5, 1, 0];
        encode_socks5_destination(&Destination::from(echo_addr), &mut req).unwrap();
        client.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(&rep[..3], &[5, 0, 0]);

        client.write_all(b"hello-socks").await.unwrap();
        client.shutdown().await.unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"socks5:hello-socks");
        echo.await.unwrap();
        h.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn socks5_udp_associate_and_socks4a_connect() {
    let server = SocksServer::new(ServerConfig::new(Endpoint::new("127.0.0.1", 0))).unwrap();

    // 1. SOCKS5 UDP ASSOCIATE
    {
        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_echo_addr = udp_echo.local_addr().unwrap();
        let udp_worker = tokio::spawn(async move {
            let mut b = [0u8; 1024];
            let (n, peer) = udp_echo.recv_from(&mut b).await.unwrap();
            let mut resp = b"u5:".to_vec();
            resp.extend_from_slice(&b[..n]);
            udp_echo.send_to(&resp, peer).await.unwrap();
        });

        let (mut ctrl, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let h = tokio::spawn(async move { srv.serve_connection(peer).await });
        ctrl.write_all(&[5, 1, 0]).await.unwrap();
        let mut m = [0u8; 2];
        ctrl.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [5, 0]);

        ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        ctrl.read_exact(&mut rep).await.unwrap();
        assert_eq!(&rep[..4], &[5, 0, 0, 1]);
        let bnd_ip = Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7]);
        let bnd_port = u16::from_be_bytes([rep[8], rep[9]]);
        let relay_addr = SocketAddr::new(IpAddr::V4(bnd_ip), bnd_port);

        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pkt = encode_udp_datagram(&Destination::from(udp_echo_addr), b"ping5").unwrap();
        client_udp.send_to(&pkt, relay_addr).await.unwrap();
        let mut rbuf = [0u8; 1024];
        let (n, _) = client_udp.recv_from(&mut rbuf).await.unwrap();
        let (src, data) = decode_udp_datagram(&rbuf[..n]).unwrap();
        assert_eq!(src, Destination::from(udp_echo_addr));
        assert_eq!(data, b"u5:ping5");

        // Closing TCP control socket immediately terminates UDP ASSOCIATE task
        drop(ctrl);
        udp_worker.await.unwrap();
        h.await.unwrap().unwrap();
    }

    // 2. SOCKS4a domain CONNECT
    {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let (mut s, _) = echo_listener.accept().await.unwrap();
            let mut d = Vec::new();
            s.read_to_end(&mut d).await.unwrap();
            s.write_all(b"s4a:").await.unwrap();
            s.write_all(&d).await.unwrap();
        });

        let (mut client, peer) = spawn_tcp_pair().await;
        let h = tokio::spawn(async move { server.serve_connection(peer).await });
        let mut req = vec![4, 1];
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        req.extend_from_slice(&[0, 0, 0, 1]); // SOCKS4a marker
        req.extend_from_slice(b"user\x00127.0.0.1\x00");
        client.write_all(&req).await.unwrap();

        let mut rep = [0u8; 8];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(&rep[..2], &[0x00, 0x5a]);

        client.write_all(b"works").await.unwrap();
        client.shutdown().await.unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"s4a:works");
        echo.await.unwrap();
        h.await.unwrap().unwrap();
    }
}

/// Long enough for the relay to change from copying to splicing on both directions.
#[tokio::test]
async fn long_transfers_arrive_unchanged_in_both_directions() {
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = echo_listener.accept().await.unwrap();
        let (mut reader, mut writer) = stream.into_split();
        tokio::io::copy(&mut reader, &mut writer).await.unwrap();
    });

    let server = SocksServer::new(ServerConfig::new(Endpoint::new("127.0.0.1", 0))).unwrap();
    let (client, peer) = spawn_tcp_pair().await;
    let relay = tokio::spawn(async move { server.serve_connection(peer).await });
    let (mut reader, mut writer) = client.into_split();
    writer.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    reader.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);

    // The payload starts right behind the request, before the reply.
    let mut request = vec![5, 1, 0];
    encode_socks5_destination(&Destination::from(echo_addr), &mut request).unwrap();
    let payload: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
    request.extend_from_slice(&payload);
    let send = tokio::spawn(async move {
        writer.write_all(&request).await.unwrap();
        writer.shutdown().await.unwrap();
    });
    let mut reply = [0u8; 10];
    reader.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..3], &[5, 0, 0]);
    let mut received = Vec::new();
    reader.read_to_end(&mut received).await.unwrap();
    assert!(received == payload);
    send.await.unwrap();
    relay.await.unwrap().unwrap();
}
