use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn spawn_tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
    (client.unwrap(), server.unwrap().0)
}

#[tokio::test]
async fn http_connect_auth_and_plain_http_forward() {
    let server = HttpProxyServer::new(
        ServerConfig::new(Endpoint::new("127.0.0.1", 0))
            .with_users(vec![HttpUser::new("alice", "secret")]),
    )
    .unwrap();

    // 1. Unauthenticated CONNECT returns 407
    {
        let (mut client, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let _h = tokio::spawn(async move { srv.serve_connection(peer).await });
        client
            .write_all(b"CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: 127.0.0.1:80\r\n\r\n")
            .await
            .unwrap();
        let mut resp = vec![0u8; 512];
        let n = client.read(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp[..n]);
        assert!(text.starts_with("HTTP/1.1 407"));
    }

    // 2. Authenticated CONNECT tunnel ("alice:secret" -> "YWxpY2U6c2VjcmV0")
    {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let (mut s, _) = echo_listener.accept().await.unwrap();
            let mut d = Vec::new();
            s.read_to_end(&mut d).await.unwrap();
            s.write_all(b"connect:").await.unwrap();
            s.write_all(&d).await.unwrap();
        });

        let (mut client, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let _h = tokio::spawn(async move { srv.serve_connection(peer).await });
        let req = format!(
            "CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\nProxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut hdr = vec![0u8; 256];
        let n = client.read(&mut hdr).await.unwrap();
        assert!(String::from_utf8_lossy(&hdr[..n]).starts_with("HTTP/1.1 200"));

        client.write_all(b"tunnel-payload").await.unwrap();
        client.shutdown().await.unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"connect:tunnel-payload");
        echo.await.unwrap();
    }

    // 3. Plain HTTP forward proxy after hot-reloading to open mode
    server.update_users(vec![]).unwrap();
    {
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (mut s, _) = origin_listener.accept().await.unwrap();
            let mut req_buf = vec![0u8; 512];
            let n = s.read(&mut req_buf).await.unwrap();
            let text = String::from_utf8_lossy(&req_buf[..n]);
            assert!(text.starts_with("GET /ping?a=1 HTTP/1.1\r\n"));
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong")
                .await
                .unwrap();
        });

        let (mut client, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let _h = tokio::spawn(async move { srv.serve_connection(peer).await });
        let req = format!(
            "GET http://{origin_addr}/ping?a=1 HTTP/1.1\r\nHost: {origin_addr}\r\nConnection: close\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200 OK"));
        assert!(text.ends_with("pong"));
        origin.await.unwrap();
    }
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn https_proxy_connect_over_tls13() {
    let ed_key = ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]);
    let ed_pub = ed_key.verifying_key().to_bytes();
    let tls_cfg = rose_core::TlsConfig {
        certificate_chain: vec![rose_core::tls::build_test_ed25519_cert(&ed_key)],
        signing_key: rose_core::ServerSigningKey::Ed25519(ed_key),
        alpn: vec!["http/1.1".into()],
        server_names: vec!["proxy.example.com".into()],
    };

    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut s, _) = echo_listener.accept().await.unwrap();
        let mut d = Vec::new();
        s.read_to_end(&mut d).await.unwrap();
        s.write_all(b"https:").await.unwrap();
        s.write_all(&d).await.unwrap();
    });

    let server = HttpProxyServer::new(
        ServerConfig::new(Endpoint::new("127.0.0.1", 0)).with_tls(tls_cfg),
    )
    .unwrap();

    let (client_tcp, peer) = spawn_tcp_pair().await;
    let _h = tokio::spawn(async move { server.serve_connection(peer).await });

    let secret = x25519_dalek::StaticSecret::from([0x66; 32]);
    let pubkey = x25519_dalek::PublicKey::from(&secret).to_bytes();
    let ch = rose_core::tls::build_client_hello_handshake(
        &[0x11; 32],
        &[0x22; 32],
        &[0x1301],
        "proxy.example.com",
        &["http/1.1"],
        &pubkey,
    );
    let mut tls_client =
        rose_core::tls::client_handshake_for_test(client_tcp, &ch, &secret, Some(&ed_pub))
            .await
            .unwrap();

    let req = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n");
    tls_client.write_all(req.as_bytes()).await.unwrap();
    let mut hdr = vec![0u8; 256];
    let n = tls_client.read(&mut hdr).await.unwrap();
    assert!(String::from_utf8_lossy(&hdr[..n]).starts_with("HTTP/1.1 200"));

    tls_client.write_all(b"secure-connect").await.unwrap();
    tls_client.shutdown().await.unwrap();
    let mut out = Vec::new();
    tls_client.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, b"https:secure-connect");
    echo.await.unwrap();
}

/// Long enough for the relay to change from copying to splicing on both directions.
#[tokio::test]
async fn long_connect_transfers_arrive_unchanged_in_both_directions() {
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = echo_listener.accept().await.unwrap();
        let (mut reader, mut writer) = stream.into_split();
        tokio::io::copy(&mut reader, &mut writer).await.unwrap();
    });

    let server = HttpProxyServer::new(ServerConfig::new(Endpoint::new("127.0.0.1", 0))).unwrap();
    let (client, peer) = spawn_tcp_pair().await;
    tokio::spawn(async move { server.serve_connection(peer).await });
    let (mut reader, mut writer) = client.into_split();

    // The payload starts right behind the request, so the HTTP parser reads some of it.
    let mut request =
        format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n").into_bytes();
    let payload: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
    request.extend_from_slice(&payload);
    let send = tokio::spawn(async move {
        writer.write_all(&request).await.unwrap();
        writer.shutdown().await.unwrap();
    });
    let mut received = Vec::new();
    reader.read_to_end(&mut received).await.unwrap();
    let body = received.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert!(received.starts_with(b"HTTP/1.1 200"));
    assert!(received[body..] == payload);
    send.await.unwrap();
}
