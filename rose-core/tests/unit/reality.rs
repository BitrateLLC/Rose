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
        .with_max_time_diff(Duration::from_secs(60))
        .with_imitate_dest(false);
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

#[tokio::test]
async fn reality_fallback_is_not_cut_off_by_handshake_timeout() {
    let fallback_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback_addr = fallback_listener.local_addr().unwrap();
    let fallback_worker = tokio::spawn(async move {
        let (mut s, _) = fallback_listener.accept().await.unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).await.unwrap();
        // Deliberately take longer than the REALITY handshake_timeout.
        tokio::time::sleep(Duration::from_millis(220)).await;
        s.write_all(b"SLOW-OK").await.unwrap();
    });

    let reality = RealityConfig::new([0x22; 32], Endpoint::from(fallback_addr))
        .with_server_names(vec!["www.apple.com".into()])
        .with_imitate_dest(false);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let (conn, _) = listener.accept().await.unwrap();
        let outcome =
            server_handshake_with_timeout(conn, &reality, Some(Duration::from_millis(100)))
                .await
                .unwrap();
        assert!(matches!(outcome, HandshakeOutcome::FallbackHandled));
    });

    let mut probe = TcpStream::connect(srv_addr).await.unwrap();
    probe.write_all(b"PING").await.unwrap();
    let mut reply = [0u8; 7];
    probe.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"SLOW-OK");

    server_task.await.unwrap();
    fallback_worker.await.unwrap();
}

#[test]
fn reality_validate_requires_server_names_and_parses_client_ver() {
    let cfg = RealityConfig::new([0x11; 32], Endpoint::new("127.0.0.1", 443));
    assert!(cfg.validate().is_err());

    let cfg = cfg.with_server_names(vec!["example.com".into()]);
    assert!(cfg.validate().is_ok());

    assert_eq!(parse_client_ver("1.8.0").unwrap(), [1, 8, 0]);
    assert_eq!(parse_client_ver("25.1").unwrap(), [25, 1, 0]);
    assert!(parse_client_ver("").is_err());
    assert!(parse_client_ver("1.2.3.4").is_err());
}

#[tokio::test]
async fn reality_imitate_dest_probes_real_tls_dest_without_leaking_auth_tag() {
    use crate::tls::{ServerSigningKey, TlsConfig, server_handshake as tls_server_handshake};

    // Start a real TLS 1.3 mock `dest` server with a synthetic Ed25519 cert.
    let dest_key = Ed25519SigningKey::from_bytes(&[0x55; 32]);
    let dest_pub = dest_key.verifying_key().to_bytes();
    let dest_cert = build_reality_ed25519_cert(&dest_pub, &[0xaa; 32]);
    let dest_tls = TlsConfig {
        certificate_chain: vec![dest_cert],
        signing_key: ServerSigningKey::Ed25519(dest_key),
        alpn: vec!["h2".into()],
        server_names: vec!["www.apple.com".into()],
    };
    let dest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest_addr = dest_listener.local_addr().unwrap();
    let dest_task = tokio::spawn(async move {
        let (conn, _) = dest_listener.accept().await.unwrap();
        // Complete server flight; client (probe) will close after observing records.
        let _ = tls_server_handshake(conn, &dest_tls).await;
    });

    let short_id = parse_short_id("cafebabe").unwrap();
    let reality = RealityConfig::new([0x29; 32], Endpoint::from(dest_addr))
        .with_server_names(vec!["www.apple.com".into()])
        .with_short_ids(vec![short_id])
        .with_max_time_diff(Duration::from_secs(60))
        .with_imitate_dest(true);
    let server_pub = reality.public_key();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let srv_task = tokio::spawn(async move {
        let (conn, _) = listener.accept().await.unwrap();
        match server_handshake_with_timeout(conn, &reality, Some(Duration::from_secs(5)))
            .await
            .unwrap()
        {
            HandshakeOutcome::Authenticated(mut tls) => {
                let mut buf = [0u8; 4];
                tls.read_exact(&mut buf).await.unwrap();
                tls.write_all(&buf).await.unwrap();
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
    let client_secret = StaticSecret::from([0x71; 32]);
    let (ch, _auth_key) = build_reality_client_hello_for_test(
        &server_pub,
        &client_secret,
        "www.apple.com",
        short_id,
        now,
    );
    let mut tls_client = client_handshake_for_test(tcp, &ch, &client_secret, None)
        .await
        .unwrap();
    tls_client.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 4];
    tls_client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ping");

    srv_task.await.unwrap();
    dest_task.await.unwrap();
}

#[tokio::test]
async fn dest_probe_learns_encrypted_record_count_and_skips_idle_wait() {
    fn record(ty: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![ty, 0x03, 0x03];
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }
    fn dest_flight(app_records: usize) -> Vec<u8> {
        // Minimal ServerHello: type, len(3), legacy_version, random, sid_len=0, cipher 0x1301, comp.
        let mut sh = vec![0x02, 0x00, 0x00, 42, 0x03, 0x03];
        sh.extend_from_slice(&[0x11; 32]);
        sh.extend_from_slice(&[0x00, 0x13, 0x01, 0x00, 0x00, 0x00]);
        let mut out = record(RECORD_HANDSHAKE, &sh);
        out.extend_from_slice(&record(RECORD_CHANGE_CIPHER_SPEC, &[0x01]));
        for i in 0..app_records {
            out.extend_from_slice(&record(RECORD_APPLICATION_DATA, &vec![0x42; 100 + i]));
        }
        out
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest = Endpoint::from(listener.local_addr().unwrap());
    let dest_task = tokio::spawn(async move {
        // 1st probe: 3 encrypted records, then silence (probe must learn "3" via idle gap).
        // 2nd probe: 4 records in one burst; a learned count stops reading after 3.
        for app_records in [3usize, 4] {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = conn.read(&mut buf).await.unwrap();
            conn.write_all(&dest_flight(app_records)).await.unwrap();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(2)).await;
                drop(conn);
            });
        }
    });

    // Sanitizable ClientHello: record header + handshake with a 32-byte session_id at offset 39.
    let session_id = vec![0x77u8; 32];
    let mut hs = vec![0x01, 0x00, 0x00, 0x00, 0x03, 0x03];
    hs.extend_from_slice(&[0x33; 32]);
    hs.push(32);
    hs.extend_from_slice(&session_id);
    hs.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    let body_len = hs.len() - 4;
    hs[3] = body_len as u8;
    let mut raw = vec![0x16, 0x03, 0x01];
    raw.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    raw.extend_from_slice(&hs);
    let client_hello = ParsedClientHello {
        raw_wire_bytes: raw,
        handshake_bytes: hs,
        random: [0x33; 32],
        session_id,
        session_id_offset: 39,
        cipher_suites: vec![0x1301],
        sni: Some("probe-cache.example".into()),
        alpn: vec!["h2".into()],
        signature_algorithms: vec![],
        supported_groups: vec![],
        supports_tls13: true,
        key_shares: vec![],
    };
    let key = dest_record_count_key(&dest, &client_hello);
    assert_eq!(cached_dest_record_count(&key), None);

    let first = probe_dest_handshake(&client_hello, &dest, Some(Duration::from_secs(5)))
        .await
        .unwrap();
    assert_eq!(first.encrypted_hs_record_lens, vec![100, 101, 102]);
    assert_eq!(first.send_ccs, Some(true));
    assert_eq!(cached_dest_record_count(&key), Some(3));

    let second = probe_dest_handshake(&client_hello, &dest, Some(Duration::from_secs(5)))
        .await
        .unwrap();
    assert_eq!(
        second.encrypted_hs_record_lens,
        vec![100, 101, 102],
        "learned count must end probing without waiting for an idle gap"
    );
    dest_task.await.unwrap();
}

#[test]
fn reads_the_key_share_group_of_a_server_hello() {
    let hello = |exts: &[u8]| [&(exts.len() as u16).to_be_bytes(), exts].concat();
    let versions = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
    let key_share = [0x00, 0x33, 0x00, 0x05, 0x11, 0xec, 0x00, 0x01, 0xaa];
    assert_eq!(
        server_hello_group(&hello(&[versions.as_slice(), &key_share].concat())),
        Some(crate::tls::GROUP_X25519_MLKEM768)
    );
    assert_eq!(server_hello_group(&hello(&versions)), None);
    // Truncated input must not panic.
    assert_eq!(server_hello_group(&hello(&key_share[..6])), None);
    assert_eq!(server_hello_group(&[0x00]), None);
}

/// A client whose only X25519 key is the one inside X25519MLKEM768 still authenticates,
/// and the handshake answers with the hybrid group `dest` chose.
#[tokio::test]
async fn reality_authenticates_with_the_hybrid_key_share_alone() {
    use crate::tls::tests::HybridClient;
    use crate::tls::{
        GROUP_X25519_MLKEM768, ServerSigningKey, TlsConfig, client_handshake_with_exchange,
        server_handshake as tls_server_handshake,
    };

    let dest_key = Ed25519SigningKey::from_bytes(&[0x55; 32]);
    let dest_cert = build_reality_ed25519_cert(&dest_key.verifying_key().to_bytes(), &[0xaa; 32]);
    let dest_tls = TlsConfig {
        certificate_chain: vec![dest_cert],
        signing_key: ServerSigningKey::Ed25519(dest_key),
        alpn: vec!["h2".into()],
        server_names: vec!["www.apple.com".into()],
    };
    let dest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest_addr = dest_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (conn, _) = dest_listener.accept().await.unwrap();
        let _ = tls_server_handshake(conn, &dest_tls).await;
    });

    let short_id = parse_short_id("cafebabe").unwrap();
    let reality = RealityConfig::new([0x29; 32], Endpoint::from(dest_addr))
        .with_server_names(vec!["www.apple.com".into()])
        .with_short_ids(vec![short_id])
        .with_imitate_dest(true);
    let server_pub = reality.public_key();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let srv_task = tokio::spawn(async move {
        let (conn, _) = listener.accept().await.unwrap();
        server_handshake_with_timeout(conn, &reality, Some(Duration::from_secs(5))).await
    });

    let secret = StaticSecret::from([0x71; 32]);
    let hybrid = HybridClient::new(&secret);
    let (ch, _auth_key) = build_reality_client_hello_with_shares(
        &server_pub,
        &secret,
        "www.apple.com",
        short_id,
        0,
        &[(GROUP_X25519_MLKEM768, &hybrid.share())],
    );
    let tcp = TcpStream::connect(srv_addr).await.unwrap();
    client_handshake_with_exchange(tcp, &ch, |group, share| hybrid.exchange(group, share), None)
        .await
        .unwrap();
    assert!(matches!(
        srv_task.await.unwrap().unwrap(),
        HandshakeOutcome::Authenticated(_)
    ));
}
