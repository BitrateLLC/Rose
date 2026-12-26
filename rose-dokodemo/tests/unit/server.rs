use super::*;
use std::net::Ipv4Addr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

#[tokio::test]
async fn dokodemo_forwards_tcp_fixed_target_and_port_map() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = target_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = conn.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = conn.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let mut port_map = HashMap::new();
    port_map.insert(
        proxy_addr.port(),
        Destination::new(Address::from_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), target_addr.port()),
    );
    let cfg = ServerConfig::new(Endpoint::new("127.0.0.1", proxy_addr.port()))
        .with_port_map(port_map);
    let server = DokodemoServer::new(cfg).unwrap();
    let task = tokio::spawn({
        let server = server.clone();
        async move {
            let _ = server.run_listener(listener).await;
        }
    });

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(b"dokodemo tcp").await.unwrap();
    let mut out = [0u8; 12];
    client.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"dokodemo tcp");

    // Long enough for the relay to change from copying to splicing on both directions.
    let payload: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
    let (mut reader, mut writer) = client.into_split();
    let mut received = vec![0u8; payload.len()];
    let (sent, read) =
        tokio::join!(writer.write_all(&payload), reader.read_exact(&mut received));
    sent.unwrap();
    read.unwrap();
    assert!(received == payload);

    task.abort();
}

#[tokio::test]
async fn dokodemo_forwards_udp_bidirectionally() {
    let echo_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let target_addr = echo_udp.local_addr().unwrap();
    let echo_task = tokio::spawn({
        let echo_udp = Arc::clone(&echo_udp);
        async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, src)) = echo_udp.recv_from(&mut buf).await {
                let _ = echo_udp.send_to(&buf[..n], src).await;
            }
        }
    });

    let proxy_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let proxy_addr = proxy_udp.local_addr().unwrap();
    let cfg = ServerConfig::new(Endpoint::new("127.0.0.1", proxy_addr.port())).with_target(
        Address::from_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        target_addr.port(),
    );
    let server = DokodemoServer::new(cfg).unwrap();
    let srv_task = tokio::spawn({
        let server = server.clone();
        async move {
            let _ = server.serve_udp_socket(proxy_udp).await;
        }
    });

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"dokodemo udp", proxy_addr).await.unwrap();
    let mut out = [0u8; 64];
    let (n, from) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from, proxy_addr);
    assert_eq!(&out[..n], b"dokodemo udp");

    srv_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn dokodemo_announces_the_client_with_proxy_protocol_v2() {
    // Target reads the PROXY header, then echoes the payload prefixed by the source it learned.
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut conn, _) = target_listener.accept().await.unwrap();
        let (hdr, leftover) = rose_core::read_proxy_protocol(&mut conn).await.unwrap();
        assert!(leftover.is_empty());
        let mut buf = [0u8; 5];
        conn.read_exact(&mut buf).await.unwrap();
        let reply = format!("{}|{}", hdr.source.unwrap(), String::from_utf8_lossy(&buf));
        conn.write_all(reply.as_bytes()).await.unwrap();
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let mut cfg = ServerConfig::new(Endpoint::new("127.0.0.1", proxy_addr.port()))
        .with_target(Address::from_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), target_addr.port());
    cfg.send_proxy_protocol = true;
    let server = DokodemoServer::new(cfg).unwrap();
    let task = tokio::spawn(async move {
        let _ = server.run_listener(listener).await;
    });

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let client_addr = client.local_addr().unwrap();
    client.write_all(b"hello").await.unwrap();
    let mut reply = String::new();
    client.read_to_string(&mut reply).await.unwrap();
    assert_eq!(reply, format!("{client_addr}|hello"));
    task.abort();
}
