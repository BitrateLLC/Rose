use super::*;
use tokio::net::TcpListener;
use x25519_dalek::StaticSecret;

#[test]
fn base64url_and_pem_roundtrip() {
    let raw = [0xfb, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44];
    let enc = encode_base64_url_nopad(&raw);
    assert!(!enc.contains('='));
    assert_eq!(decode_base64_url(&enc).unwrap(), raw);

    let pem = "-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n";
    assert_eq!(parse_pem_certificates(pem).unwrap(), vec![vec![1, 2, 3, 4]]);
}

#[tokio::test]
async fn tls13_handshake_echo_and_sni_validation_across_suites() {
    let ed_key = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
    let ed_pub = ed_key.verifying_key().to_bytes();
    let cert_der = vec![0x30, 0x03, 0x01, 0x01, 0xff];

    for suite_id in [0x1301u16, 0x1302, 0x1303] {
        let tls_cfg = TlsConfig {
            certificate_chain: vec![cert_der.clone()],
            signing_key: ServerSigningKey::Ed25519(ed_key.clone()),
            alpn: vec!["h2".into(), "http/1.1".into()],
            server_names: vec!["node.example.com".into()],
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_cfg = tls_cfg.clone();
        let srv = tokio::spawn(async move {
            let (conn, _) = listener.accept().await.unwrap();
            let mut tls = server_handshake(conn, &srv_cfg).await.unwrap();
            assert_eq!(tls.negotiated_alpn(), Some("http/1.1"));
            assert_eq!(tls.server_name(), Some("node.example.com"));
            let mut buf = Vec::new();
            tls.read_to_end(&mut buf).await.unwrap();
            tls.write_all(b"echo:").await.unwrap();
            tls.write_all(&buf).await.unwrap();
            tls.shutdown().await.unwrap();
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let secret = StaticSecret::from([0x77; 32]);
        let client_pub = X25519PublicKey::from(&secret).to_bytes();
        let ch = build_client_hello_handshake(
            &[0x19; 32],
            &[0x55; 32],
            &[suite_id],
            "node.example.com",
            &["http/1.1"],
            &client_pub,
        );
        let mut client = client_handshake_for_test(tcp, &ch, &secret, Some(&ed_pub))
            .await
            .unwrap();
        assert_eq!(client.negotiated_alpn.as_deref(), Some("http/1.1"));

        client.writer.write_all(b"shared-tls13").await.unwrap();
        client.writer.shutdown().await.unwrap();
        let mut out = Vec::new();
        client.reader.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"echo:shared-tls13");
        srv.await.unwrap();
    }

    // Disallowed SNI rejected
    let tls_cfg = TlsConfig {
        certificate_chain: vec![cert_der],
        signing_key: ServerSigningKey::Ed25519(ed_key),
        alpn: Vec::new(),
        server_names: vec!["allowed.example.com".into()],
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (conn, _) = listener.accept().await.unwrap();
        server_handshake(conn, &tls_cfg).await
    });
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let secret = StaticSecret::from([0x11; 32]);
    let ch = build_client_hello_handshake(
        &[0x22; 32],
        &[0x33; 32],
        &[0x1301],
        "wrong.example.com",
        &[],
        &X25519PublicKey::from(&secret).to_bytes(),
    );
    write_plaintext_record(&mut tcp, RECORD_HANDSHAKE, &ch)
        .await
        .unwrap();
    drop(tcp);
    assert!(matches!(srv.await.unwrap(), Err(Error::TlsHandshake(_))));
}

#[test]
fn tls_stream_satisfies_unified_async_io_bounds() {
    fn assert_io<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>() {}
    assert_io::<TlsStream>();
}
