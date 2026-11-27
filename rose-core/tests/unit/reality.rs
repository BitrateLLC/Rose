use super::*;
use crate::tls::{client_handshake_for_test, encode_base64_url_nopad};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn parses_short_ids_and_base64url_keys() {
    assert_eq!(parse_short_id("").unwrap(), [0u8; 8]);
    assert_eq!(
        parse_short_id("abcd").unwrap(),
        [0xab, 0xcd, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(
        parse_short_id("0123456789abcdef").unwrap(),
        [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
    );
    assert!(parse_short_id("abc").is_err());
    assert!(parse_short_id("0123456789abcdef00").is_err());

    let cfg = RealityConfig::new([0x33; 32], Endpoint::new("127.0.0.1", 443));
    let key_b64 = encode_base64_url_nopad(&[0x33; 32]);
    let parsed =
        RealityConfig::from_base64url_key(&key_b64, Endpoint::new("127.0.0.1", 443)).unwrap();
    assert_eq!(parsed.public_key(), cfg.public_key());
    assert!(!parsed.public_key_base64url().contains('='));
}

#[test]
fn reality_cert_contains_valid_hmac_sha512_signature() {
    let ed_pub = [0x99u8; 32];
    let auth_key = [0x44u8; 32];
    let cert = build_reality_ed25519_cert(&ed_pub, &auth_key);
    let extracted = verify_reality_cert_hmac_for_test(&cert, &auth_key);
    assert_eq!(extracted, ed_pub);
}

#[tokio::test]
async fn reality_authenticates_client_and_falls_back_on_probe() {
    let fallback_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback_addr = fallback_listener.local_addr().unwrap();
    let fallback_worker = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut s, _) = fallback_listener.accept().await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            s.write_all(b"REAL-SITE:").await.unwrap();
            s.write_all(&buf).await.unwrap();
        }
    });

    let short_id = parse_short_id("deadbeef").unwrap();
    let reality = RealityConfig::new([0x21; 32], Endpoint::from(fallback_addr))
        .with_server_names(vec!["www.apple.com".into()])
        .with_short_ids(vec![short_id])
        .with_alpn(vec!["h2".into(), "http/1.1".into()])
        .with_max_time_diff(Duration::from_secs(60));
    let server_pub = reality.public_key();

    // 1. Authenticated REALITY client
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let cfg1 = reality.clone();
    let h1 = tokio::spawn(async move {
        let (conn, _) = listener.accept().await.unwrap();
        match server_handshake(conn, &cfg1).await.unwrap() {
            HandshakeOutcome::Authenticated(mut tls) => {
                assert_eq!(tls.server_name(), Some("www.apple.com"));
                assert_eq!(tls.negotiated_alpn(), Some("h2"));
                let mut data = Vec::new();
                tls.read_to_end(&mut data).await.unwrap();
                tls.write_all(b"reality:").await.unwrap();
                tls.write_all(&data).await.unwrap();
                tls.shutdown().await.unwrap();
            }
            HandshakeOutcome::FallbackHandled => panic!("expected authenticated REALITY"),
        }
    });

    let tcp = TcpStream::connect(srv_addr).await.unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let client_secret = StaticSecret::from([0x66; 32]);
    let (ch, auth_key) = build_reality_client_hello_for_test(
        &server_pub,
        &client_secret,
        "www.apple.com",
        short_id,
        now,
    );
    let mut tls_client = client_handshake_for_test(tcp, &ch, &client_secret, None)
        .await
        .unwrap();
    let cert_pub = verify_reality_cert_hmac_for_test(&tls_client.server_certs[0], &auth_key);
    assert_eq!(cert_pub.len(), 32);

    tls_client.write_all(b"hello-core-reality").await.unwrap();
    tls_client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    tls_client.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"reality:hello-core-reality");
    h1.await.unwrap();

    // 2. Non-TLS probe -> fallback
    let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe_addr = probe_listener.local_addr().unwrap();
    let cfg2 = reality.clone();
    let h2 = tokio::spawn(async move {
        let (conn, _) = probe_listener.accept().await.unwrap();
        assert!(matches!(
            server_handshake(conn, &cfg2).await.unwrap(),
            HandshakeOutcome::FallbackHandled
        ));
    });
    let mut probe = TcpStream::connect(probe_addr).await.unwrap();
    probe.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    probe.shutdown().await.unwrap();
    let mut probe_reply = Vec::new();
    probe.read_to_end(&mut probe_reply).await.unwrap();
    assert_eq!(probe_reply, b"REAL-SITE:GET / HTTP/1.1\r\n\r\n");
    h2.await.unwrap();

    // 3. Wrong ShortId -> fallback
    let bad_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_addr = bad_listener.local_addr().unwrap();
    let h3 = tokio::spawn(async move {
        let (conn, _) = bad_listener.accept().await.unwrap();
        assert!(matches!(
            server_handshake(conn, &reality).await.unwrap(),
            HandshakeOutcome::FallbackHandled
        ));
    });
    let mut bad_client = TcpStream::connect(bad_addr).await.unwrap();
    let wrong_sid = parse_short_id("00001111").unwrap();
    let bad_secret = StaticSecret::from([0x77; 32]);
    let (bad_ch, _) = build_reality_client_hello_for_test(
        &server_pub,
        &bad_secret,
        "www.apple.com",
        wrong_sid,
        now,
    );
    let mut bad_wire = Vec::new();
    bad_wire.push(0x16);
    bad_wire.extend_from_slice(&[0x03, 0x03]);
    bad_wire.extend_from_slice(&(bad_ch.len() as u16).to_be_bytes());
    bad_wire.extend_from_slice(&bad_ch);
    bad_client.write_all(&bad_wire).await.unwrap();
    bad_client.shutdown().await.unwrap();

    let mut bad_reply = Vec::new();
    bad_client.read_to_end(&mut bad_reply).await.unwrap();
    assert!(bad_reply.starts_with(b"REAL-SITE:"));
    assert_eq!(&bad_reply[b"REAL-SITE:".len()..], &bad_wire[..]);

    h3.await.unwrap();
    fallback_worker.await.unwrap();
}
