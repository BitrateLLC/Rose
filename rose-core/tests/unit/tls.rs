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
    let cert_der = build_test_ed25519_cert(&ed_key);

    for suite_id in [0x1301u16, 0x1302, 0x1303] {
        let tls_cfg = TlsConfig {
            certificate_chain: vec![cert_der.clone()],
            signing_key: ServerSigningKey::Ed25519(ed_key.clone()),
            alpn: vec!["h2".into(), "http/1.1".into()],
            server_names: vec![" Node.Example.COM ".into()],
        };
        tls_cfg.validate().unwrap();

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
fn tls_validate_rejects_mismatched_key_and_cert() {
    let key1 = ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]);
    let key2 = ed25519_dalek::SigningKey::from_bytes(&[0x22; 32]);
    let cert1 = build_test_ed25519_cert(&key1);

    let ok_cfg = TlsConfig {
        certificate_chain: vec![cert1.clone()],
        signing_key: ServerSigningKey::Ed25519(key1),
        alpn: Vec::new(),
        server_names: Vec::new(),
    };
    assert!(ok_cfg.validate().is_ok());

    let bad_cfg = TlsConfig {
        certificate_chain: vec![cert1],
        signing_key: ServerSigningKey::Ed25519(key2),
        alpn: Vec::new(),
        server_names: Vec::new(),
    };
    assert!(matches!(bad_cfg.validate(), Err(Error::InvalidTlsConfig(_))));
}

#[tokio::test]
async fn tls13_shutdown_sends_close_notify_and_key_update_rotates_tx() {
    let ed_key = ed25519_dalek::SigningKey::from_bytes(&[0x51; 32]);
    let ed_pub = ed_key.verifying_key().to_bytes();
    let cert_der = build_test_ed25519_cert(&ed_key);
    let tls_cfg = TlsConfig {
        certificate_chain: vec![cert_der],
        signing_key: ServerSigningKey::Ed25519(ed_key),
        alpn: Vec::new(),
        server_names: Vec::new(),
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (conn, _) = listener.accept().await.unwrap();
        let mut tls = server_handshake(conn, &tls_cfg).await.unwrap();
        let mut req = [0u8; 4];
        tls.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"ping");
        tls.write_all(b"pong").await.unwrap();
        tls.shutdown().await.unwrap();
        // Further writes after shutdown must fail cleanly.
        assert!(tls.write_all(b"late").await.is_err());
    });

    let tcp = TcpStream::connect(addr).await.unwrap();
    let secret = StaticSecret::from([0x63; 32]);
    let ch = build_client_hello_handshake(
        &[0x12; 32],
        &[0x34; 32],
        &[0x1301],
        "ku.example.com",
        &[],
        &X25519PublicKey::from(&secret).to_bytes(),
    );
    let mut client = client_handshake_for_test(tcp, &ch, &secret, Some(&ed_pub))
        .await
        .unwrap();

    // Send KeyUpdate(update_requested = 1) followed by application data under the rotated key.
    let mut ku_record = Vec::new();
    client
        .writer
        .cipher
        .encrypt_record(
            RECORD_HANDSHAKE,
            &[HANDSHAKE_KEY_UPDATE, 0x00, 0x00, 0x01, 0x01],
            &mut ku_record,
        )
        .unwrap();
    client.writer.inner.write_all(&ku_record).await.unwrap();
    client.writer.cipher.update_traffic_secret();
    client.writer.write_all(b"ping").await.unwrap();
    client.writer.flush().await.unwrap();

    // Read raw server records and verify server emitted:
    // 1) KeyUpdate(0) under old TX key -> rotates server TX key
    // 2) ApplicationData("pong") under rotated TX key
    // 3) Alert(warning=1, close_notify=0) under rotated TX key
    let mut seen_ku_resp = false;
    let mut seen_pong = false;
    let mut seen_close_notify = false;
    loop {
        let mut hdr = [0u8; 5];
        if client.reader.inner.read_exact(&mut hdr).await.is_err() {
            break;
        }
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; len];
        client.reader.inner.read_exact(&mut body).await.unwrap();
        let (inner_type, pt) = client.reader.cipher.decrypt_record(&hdr, body).unwrap();
        match inner_type {
            RECORD_HANDSHAKE => {
                assert_eq!(pt, vec![HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0]);
                client.reader.cipher.update_traffic_secret();
                seen_ku_resp = true;
            }
            RECORD_APPLICATION_DATA => {
                assert!(seen_ku_resp, "KeyUpdate response must precede app data");
                assert_eq!(pt, b"pong");
                seen_pong = true;
            }
            RECORD_ALERT => {
                assert_eq!(pt, vec![1, 0]);
                seen_close_notify = true;
            }
            other => panic!("unexpected inner record type {other}"),
        }
    }
    assert!(seen_ku_resp);
    assert!(seen_pong);
    assert!(seen_close_notify);
    srv.await.unwrap();
}

#[test]
fn tls_stream_satisfies_unified_async_io_bounds() {
    fn assert_io<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>() {}
    assert_io::<TlsStream>();
}

#[test]
fn rsa_pss_certificate_verify_signatures_verify_for_all_hashes() {
    use rsa::pss::VerifyingKey;
    use rsa::signature::Verifier;

    let key = rsa::RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let public = rsa::RsaPublicKey::from(&key);
    let signing = ServerSigningKey::Rsa(Arc::new(key));
    let transcript = [0x5au8; 48];
    let mut content = Vec::new();
    content.extend_from_slice(&[0x20u8; 64]);
    content.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
    content.extend_from_slice(&transcript);

    for scheme in [
        SIG_RSA_PSS_RSAE_SHA256,
        SIG_RSA_PSS_RSAE_SHA384,
        SIG_RSA_PSS_RSAE_SHA512,
    ] {
        let (chosen, sig) = signing.sign_tls13_verify(&[scheme], &transcript).unwrap();
        assert_eq!(chosen, scheme);
        let sig = rsa::pss::Signature::try_from(sig.as_slice()).unwrap();
        let ok = match scheme {
            SIG_RSA_PSS_RSAE_SHA256 => VerifyingKey::<Sha256>::new(public.clone()).verify(&content, &sig),
            SIG_RSA_PSS_RSAE_SHA384 => VerifyingKey::<Sha384>::new(public.clone()).verify(&content, &sig),
            _ => VerifyingKey::<Sha512>::new(public.clone()).verify(&content, &sig),
        };
        assert!(ok.is_ok(), "scheme 0x{scheme:04x} must verify with the standard PSS verifier");
    }
    assert!(signing.sign_tls13_verify(&[SIG_ED25519], &transcript).is_err());
}

#[tokio::test]
async fn client_hello2_after_hrr_is_parsed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ch2 = build_client_hello_handshake(
        &[0x42; 32],
        &[0x11; 32],
        &[0x1301],
        "example.com",
        &["h2"],
        &[0x09; 32],
    );
    let client = tokio::spawn(async move {
        let mut s = TcpStream::connect(addr).await.unwrap();
        // Middlebox-compat CCS, then ClientHello2 split across two handshake records.
        s.write_all(&[RECORD_CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1]).await.unwrap();
        let (a, b) = ch2.split_at(20);
        for part in [a, b] {
            let mut rec = vec![RECORD_HANDSHAKE, 3, 3];
            rec.extend_from_slice(&(part.len() as u16).to_be_bytes());
            rec.extend_from_slice(part);
            s.write_all(&rec).await.unwrap();
        }
        s
    });
    let (mut server, _) = listener.accept().await.unwrap();
    let parsed = read_client_hello_after_hrr(&mut server).await.unwrap();
    assert_eq!(parsed.sni.as_deref(), Some("example.com"));
    assert_eq!(parsed.session_id, vec![0x11; 32]);
    drop(client.await.unwrap());

    // Zero-length handshake fragments are rejected (RFC 8446 §5.1).
    let client = tokio::spawn(async move {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(&[RECORD_HANDSHAKE, 3, 3, 0, 0]).await.unwrap();
        s
    });
    let (mut server, _) = listener.accept().await.unwrap();
    assert!(read_client_hello_after_hrr(&mut server).await.is_err());
    drop(client.await.unwrap());
}

/// A handshake flight smaller than dest's must still be spread over the same number of
/// records as dest used, instead of collapsing into the first one.
#[test]
fn mimic_keeps_record_count_for_small_flight() {
    let mut cipher = TrafficCipher::new(CipherSuite::Aes128GcmSha256, vec![7u8; 32]);
    let flight = vec![0xAAu8; 600];
    let targets = [1_000usize, 2_000, 300, 80];
    let mut out = Vec::new();
    emit_mimic_handshake_records(&mut cipher, &flight, &targets, &mut out).unwrap();

    let mut lens = Vec::new();
    let mut pos = 0;
    while pos + 5 <= out.len() {
        let len = u16::from_be_bytes([out[pos + 3], out[pos + 4]]) as usize;
        lens.push(len);
        pos += 5 + len;
    }
    assert_eq!(pos, out.len());
    assert_eq!(lens.len(), targets.len(), "record count differs from dest: {lens:?}");
    assert_eq!(&lens[..3], &targets[..3]);
}

/// Client side of an X25519MLKEM768 exchange.
pub(crate) struct HybridClient {
    mlkem: ml_kem::DecapsulationKey768,
    x25519: StaticSecret,
}

impl HybridClient {
    pub(crate) fn new(x25519: &StaticSecret) -> Self {
        Self {
            mlkem: ml_kem::DecapsulationKey768::from_seed([0x5a; 64].into()),
            x25519: x25519.clone(),
        }
    }

    pub(crate) fn share(&self) -> Vec<u8> {
        use ml_kem::KeyExport;
        let mut share = self.mlkem.encapsulation_key().to_bytes().to_vec();
        share.extend_from_slice(X25519PublicKey::from(&self.x25519).as_bytes());
        share
    }

    /// Decapsulates the server's share, or `None` unless it picked the hybrid group.
    pub(crate) fn exchange(&self, group: u16, share: &[u8]) -> Option<Vec<u8>> {
        use ml_kem::Decapsulate;
        if group != GROUP_X25519_MLKEM768 || share.len() != MLKEM768_CIPHERTEXT_LEN + 32 {
            return None;
        }
        let (ciphertext, server_pub) = share.split_at(MLKEM768_CIPHERTEXT_LEN);
        let server_pub: [u8; 32] = server_pub.try_into().ok()?;
        let mut secret = self.mlkem.decapsulate(&ciphertext.try_into().ok()?).to_vec();
        let x25519 = self.x25519.diffie_hellman(&X25519PublicKey::from(server_pub));
        secret.extend_from_slice(x25519.as_bytes());
        Some(secret)
    }
}

/// Current Chrome, Firefox and Safari offer X25519MLKEM768 ahead of X25519; servers that
/// support it pick it.
#[tokio::test]
async fn hybrid_post_quantum_key_share_is_preferred() {
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
    let key_pub = key.verifying_key().to_bytes();
    let tls_cfg = TlsConfig {
        certificate_chain: vec![build_test_ed25519_cert(&key)],
        signing_key: ServerSigningKey::Ed25519(key),
        alpn: Vec::new(),
        server_names: Vec::new(),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (conn, _) = listener.accept().await.unwrap();
        let mut tls = server_handshake(conn, &tls_cfg).await.unwrap();
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.unwrap();
        tls.write_all(&buf).await.unwrap();
        tls.shutdown().await.unwrap();
    });

    let secret = StaticSecret::from([0x77; 32]);
    let hybrid = HybridClient::new(&secret);
    let (hybrid_share, plain_pub) = (hybrid.share(), X25519PublicKey::from(&secret));
    let shares = [
        (GROUP_X25519_MLKEM768, hybrid_share.as_slice()),
        (GROUP_X25519, plain_pub.as_bytes().as_slice()),
    ];
    let ch = build_client_hello_with_shares(
        &[0x19; 32],
        &[0x55; 32],
        &[0x1301],
        "node.example.com",
        &[],
        &shares,
        &[SIG_ED25519],
    );
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut client = client_handshake_with_exchange(
        tcp,
        &ch,
        |group, share| hybrid.exchange(group, share),
        Some(&key_pub),
    )
    .await
    .unwrap();
    client.writer.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 4];
    client.reader.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ping");
    srv.await.unwrap();

    // A REALITY dest that answers with X25519 is followed.
    let parsed = parse_client_hello_handshake(ch, Vec::new()).unwrap();
    let group = |preferred| negotiate_key_share(&parsed, preferred).unwrap().unwrap().0;
    assert_eq!(group(None), GROUP_X25519_MLKEM768);
    assert_eq!(group(Some(GROUP_X25519)), GROUP_X25519);
    // A group the client sent no share for is not.
    assert_eq!(group(Some(GROUP_SECP256R1)), GROUP_X25519_MLKEM768);
}

/// An encapsulation key with out-of-range coefficients must be refused (FIPS 203 §7.2).
#[test]
fn malformed_mlkem_key_share_is_rejected() {
    let share = [0xffu8; MLKEM768_ENCAPSULATION_KEY_LEN + 32];
    let ch = build_client_hello_with_shares(
        &[0x19; 32],
        &[],
        &[0x1301],
        "a.example",
        &[],
        &[(GROUP_X25519_MLKEM768, &share)],
        &[SIG_ED25519],
    );
    let parsed = parse_client_hello_handshake(ch, Vec::new()).unwrap();
    assert!(negotiate_key_share(&parsed, None).is_err());
}

/// A bulk write is sealed as several full records in one go; the peer must read back exactly
/// what was written, whatever the write sizes were.
#[tokio::test]
async fn large_writes_split_into_full_records_and_read_back() {
    for suite in [
        CipherSuite::Aes128GcmSha256,
        CipherSuite::Aes256GcmSha384,
        CipherSuite::ChaCha20Poly1305Sha256,
    ] {
        let secret = vec![7u8; suite.hash_alg().len()];
        let flag = || Arc::new(AtomicBool::new(false));
        let mut writer =
            TlsWriter::new(Vec::new(), TrafficCipher::new(suite, secret.clone()), flag(), flag());
        let data: Vec<u8> = (0..200_000u32).map(|i| (i * 31 >> 3) as u8).collect();

        assert_eq!(writer.write(&data).await.unwrap(), MAX_PLAINTEXT_PER_WRITE);
        let mut offset = MAX_PLAINTEXT_PER_WRITE;
        for len in [1, 16_384, 16_385, 32_769, 70_000] {
            writer.write_all(&data[offset..offset + len]).await.unwrap();
            offset += len;
        }

        writer.flush().await.unwrap();
        assert_eq!(writer.pending.capacity(), 0, "idle writer");

        let wire = std::mem::take(&mut writer.inner);
        let record_len = 5 + MAX_PLAINTEXT_RECORD + 17;
        let lens = [record_len, record_len, 5 + 1 + 17];
        let mut pos = 0;
        for len in lens {
            let body = u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
            assert_eq!(5 + body, len, "{suite:?}");
            pos += len;
        }

        let mut reader =
            TlsReader::new(wire.as_slice(), TrafficCipher::new(suite, secret), flag(), flag());
        let mut back = Vec::new();
        reader.read_to_end(&mut back).await.unwrap();
        assert!(back == data[..offset], "{suite:?}");
        assert_eq!(reader.plaintext.capacity(), 0, "idle reader");
    }
}
