use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn spawn_tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
    (client.unwrap(), server.unwrap().0)
}

#[tokio::test]
async fn httpupgrade_handshake_early_data_and_rejections() {
    let server = HttpUpgradeServer::new(
        ServerConfig::new(Endpoint::new("127.0.0.1", 0))
            .with_path("/upgrade")
            .with_host("example.com"),
    );

    // 1. Path mismatch returns 404
    {
        let (mut client, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let handle = tokio::spawn(async move { srv.accept_connection(peer).await });
        client
            .write_all(
                b"GET /wrong HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp = vec![0u8; 128];
        let n = client.read(&mut resp).await.unwrap();
        assert!(std::str::from_utf8(&resp[..n]).unwrap().starts_with("HTTP/1.1 404"));
        assert!(matches!(handle.await.unwrap(), Err(Error::PathMismatch)));
    }

    // 2. Host mismatch returns 404
    {
        let (mut client, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let handle = tokio::spawn(async move { srv.accept_connection(peer).await });
        client
            .write_all(
                b"GET /upgrade HTTP/1.1\r\nHost: evil.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
        assert!(matches!(handle.await.unwrap(), Err(Error::HostMismatch)));
    }

    // 3. Valid upgrade with pipelined early data & RFC 6455 Sec-WebSocket-Accept test vector
    {
        let (mut client, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let handle = tokio::spawn(async move {
            let (_peer, stream) = srv.accept_connection(peer).await.unwrap();
            let (mut r, mut w) = stream.into_split();
            let mut buf = [0u8; 64];
            let n = r.read(&mut buf).await.unwrap();
            w.write_all(b"ECHO:").await.unwrap();
            w.write_all(&buf[..n]).await.unwrap();
            w.shutdown().await.unwrap();
        });

        client
            .write_all(
                b"GET /upgrade HTTP/1.1\r\n\
                  Host: example.com:443\r\n\
                  Connection: keep-alive, Upgrade\r\n\
                  Upgrade: websocket\r\n\
                  Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                  \r\n\
                  early-payload",
            )
            .await
            .unwrap();
        client.shutdown().await.unwrap();

        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        let text = String::from_utf8(reply).unwrap();
        assert!(text.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
        assert!(text.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"));
        assert!(text.ends_with("\r\n\r\nECHO:early-payload"));
        handle.await.unwrap();
    }
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn httpupgrade_over_builtin_tls13() {
    use ed25519_dalek::SigningKey;
    use rose_core::tls::{self, ServerSigningKey};

    let signing_key = SigningKey::from_bytes(&[0x41; 32]);
    let ed_pub = signing_key.verifying_key().to_bytes();
    let tls_cfg = TlsConfig {
        certificate_chain: vec![rose_core::tls::build_test_ed25519_cert(&signing_key)],
        signing_key: ServerSigningKey::Ed25519(signing_key),
        alpn: vec!["http/1.1".into()],
        server_names: vec!["up.example.com".into()],
    };

    let server = HttpUpgradeServer::new(
        ServerConfig::new(Endpoint::new("127.0.0.1", 0))
            .with_path("/hu")
            .with_tls(tls_cfg),
    );

    let (client_tcp, peer) = spawn_tcp_pair().await;
    let srv_handle = tokio::spawn(async move {
        let (_peer, mut stream) = server.accept_connection(peer).await.unwrap();
        let mut buf = [0u8; 32];
        let n = stream.read(&mut buf).await.unwrap();
        stream.write_all(&buf[..n]).await.unwrap();
        stream.shutdown().await.unwrap();
    });

    let secret = x25519_dalek::StaticSecret::from([0x42; 32]);
    let pubkey = x25519_dalek::PublicKey::from(&secret).to_bytes();
    let ch = tls::build_client_hello_handshake(
        &[0x11; 32],
        &[0x22; 32],
        &[0x1301],
        "up.example.com",
        &["http/1.1"],
        &pubkey,
    );
    let mut tls_client = tls::client_handshake_for_test(client_tcp, &ch, &secret, Some(&ed_pub))
        .await
        .unwrap();

    tls_client
        .write_all(
            b"GET /hu HTTP/1.1\r\nHost: up.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nping-tls",
        )
        .await
        .unwrap();
    tls_client.shutdown().await.unwrap();

    let mut out = Vec::new();
    tls_client.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
    assert!(text.ends_with("\r\n\r\nping-tls"));
    srv_handle.await.unwrap();
}
