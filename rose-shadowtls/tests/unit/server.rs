use super::*;
use crate::crypto::{apply_xor_mask, v3_xor_key, HmacSha1};
use crate::protocol::{
    write_tls_record, RecordBuffer, TlsRecord, CONTENT_TYPE_APPLICATION_DATA,
    CONTENT_TYPE_CHANGE_CIPHER_SPEC, CONTENT_TYPE_HANDSHAKE, HANDSHAKE_CLIENT_HELLO,
    HANDSHAKE_SERVER_HELLO,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn build_client_hello(sni: &str, v3_password: Option<&[u8]>, sid_seed: [u8; 28]) -> TlsRecord {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x11; 32]);
    body.push(32);
    let sid_pos = 4 + body.len();
    body.extend_from_slice(&sid_seed);
    body.extend_from_slice(&[0u8; 4]);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);

    let sni_bytes = sni.as_bytes();
    let mut ext = Vec::new();
    let list_len = (1 + 2 + sni_bytes.len()) as u16;
    let ext_len = 2 + list_len;
    ext.extend_from_slice(&0x0000u16.to_be_bytes());
    ext.extend_from_slice(&ext_len.to_be_bytes());
    ext.extend_from_slice(&list_len.to_be_bytes());
    ext.push(0x00);
    ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    ext.extend_from_slice(sni_bytes);

    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let len = body.len();
    let mut payload = vec![
        HANDSHAKE_CLIENT_HELLO,
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
    ];
    payload.extend_from_slice(&body);

    if let Some(pwd) = v3_password {
        let mut mac = HmacSha1::new(pwd);
        mac.update(&payload);
        let tag = mac.digest4();
        payload[sid_pos + 28..sid_pos + 32].copy_from_slice(&tag);
    }

    TlsRecord {
        content_type: CONTENT_TYPE_HANDSHAKE,
        version: [0x03, 0x01],
        payload,
    }
}

fn build_server_hello(server_random: [u8; 32], tls13: bool) -> TlsRecord {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&server_random);
    body.push(0);
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(0);
    if tls13 {
        body.extend_from_slice(&[0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    } else {
        body.extend_from_slice(&[0x00, 0x00]);
    }
    let len = body.len();
    let mut payload = vec![
        HANDSHAKE_SERVER_HELLO,
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
    ];
    payload.extend_from_slice(&body);
    TlsRecord {
        content_type: CONTENT_TYPE_HANDSHAKE,
        version: [0x03, 0x03],
        payload,
    }
}

async fn spawn_mock_handshake_server(server_random: [u8; 32], tls13: bool) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut rb = RecordBuffer::new();
                let _ = rb.read_record(&mut conn).await;
                let sh = build_server_hello(server_random, tls13);
                let _ = write_tls_record(&mut conn, &sh).await;
                let enc_hs = TlsRecord {
                    content_type: CONTENT_TYPE_APPLICATION_DATA,
                    version: [0x03, 0x03],
                    payload: b"fake-encrypted-cert-and-finished".to_vec(),
                };
                let _ = write_tls_record(&mut conn, &enc_hs).await;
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
    addr
}

#[tokio::test]
async fn shadowtls_v3_auth_data_exchange_and_probe_fallback() {
    let server_random = [0x42u8; 32];
    let hs_addr = spawn_mock_handshake_server(server_random, true).await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let cfg = ServerConfig::new(
        Endpoint::new("127.0.0.1", proxy_addr.port()),
        ShadowTlsVersion::V3,
        HandshakeTarget::new("127.0.0.1", hs_addr.port()),
    )
    .with_users(vec![ShadowTlsUser::new("alice", "hunter2")]);

    let server = ShadowTlsServer::new(cfg).unwrap();
    let srv_task = tokio::spawn({
        let server = server.clone();
        async move {
            while let Ok((conn, _)) = listener.accept().await {
                let server = server.clone();
                tokio::spawn(async move {
                    if let Ok(AcceptOutcome::Authenticated(mut stream)) =
                        server.accept_connection(conn).await
                    {
                        assert_eq!(stream.user(), Some("alice"));
                        assert_eq!(stream.server_name(), Some("example.com"));
                        let mut buf = [0u8; 64];
                        let n = stream.read(&mut buf).await.unwrap();
                        stream.write_all(&buf[..n]).await.unwrap();
                        stream.flush().await.unwrap();
                        stream.shutdown().await.unwrap();
                    }
                });
            }
        }
    });

    // 1. Authenticated v3 client
    {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let mut rb = RecordBuffer::new();
        let ch = build_client_hello("example.com", Some(b"hunter2"), [0xAA; 28]);
        write_tls_record(&mut client, &ch).await.unwrap();

        let sh = rb.read_record(&mut client).await.unwrap();
        assert_eq!(sh.content_type, CONTENT_TYPE_HANDSHAKE);

        let hs_app = rb.read_record(&mut client).await.unwrap();
        assert_eq!(hs_app.content_type, CONTENT_TYPE_APPLICATION_DATA);
        let mut hmac_sr = HmacSha1::new(b"hunter2");
        hmac_sr.update(&server_random);
        let sr_tag = [hs_app.payload[0], hs_app.payload[1], hs_app.payload[2], hs_app.payload[3]];
        hmac_sr.update(&hs_app.payload[4..]);
        assert_eq!(hmac_sr.digest4(), sr_tag);
        let mut plain_hs = hs_app.payload[4..].to_vec();
        apply_xor_mask(&mut plain_hs, &v3_xor_key(b"hunter2", &server_random));
        assert_eq!(&plain_hs, b"fake-encrypted-cert-and-finished");

        // A real server sends several encrypted records. The mock echoes the client's
        // Finished as a second one, whose tag covers both payloads but not the first tag.
        let finished = TlsRecord {
            content_type: CONTENT_TYPE_APPLICATION_DATA,
            version: [0x03, 0x03],
            payload: b"tls13-client-finished".to_vec(),
        };
        write_tls_record(&mut client, &finished).await.unwrap();
        let mut echoed = Vec::new();
        while echoed.len() < finished.encode().len() {
            let rec = rb.read_record(&mut client).await.unwrap();
            hmac_sr.update(&rec.payload[4..]);
            assert_eq!(hmac_sr.digest4(), rec.payload[..4]);
            let mut plain = rec.payload[4..].to_vec();
            apply_xor_mask(&mut plain, &v3_xor_key(b"hunter2", &server_random));
            echoed.extend_from_slice(&TlsRecord { payload: plain, ..rec }.encode());
        }
        assert_eq!(echoed, finished.encode());

        let mut hmac_c = HmacSha1::new(b"hunter2");
        hmac_c.update(&server_random);
        hmac_c.update(b"C");
        let mut hmac_s = HmacSha1::new(b"hunter2");
        hmac_s.update(&server_random);
        hmac_s.update(b"S");

        let msg = b"hello shadowtls v3";
        let tag = hmac_c.sign_v3_frame(msg);
        let mut payload = Vec::new();
        payload.extend_from_slice(&tag);
        payload.extend_from_slice(msg);
        write_tls_record(
            &mut client,
            &TlsRecord {
                content_type: CONTENT_TYPE_APPLICATION_DATA,
                version: [0x03, 0x03],
                payload,
            },
        )
        .await
        .unwrap();

        let reply = rb.read_record(&mut client).await.unwrap();
        let rtag = [reply.payload[0], reply.payload[1], reply.payload[2], reply.payload[3]];
        assert!(hmac_s.verify_v3_frame(&rtag, &reply.payload[4..]));
        assert_eq!(&reply.payload[4..], msg);
    }

    // 2. Unauthenticated probe falls back seamlessly to handshake server
    {
        let mut probe = TcpStream::connect(proxy_addr).await.unwrap();
        let mut rb = RecordBuffer::new();
        let ch = build_client_hello("example.com", Some(b"wrong-password"), [0xBB; 28]);
        write_tls_record(&mut probe, &ch).await.unwrap();
        let sh = rb.read_record(&mut probe).await.unwrap();
        assert_eq!(sh.content_type, CONTENT_TYPE_HANDSHAKE);
        let hs_app = rb.read_record(&mut probe).await.unwrap();
        assert_eq!(&hs_app.payload, b"fake-encrypted-cert-and-finished");
    }

    srv_task.abort();
}

#[tokio::test]
async fn shadowtls_v2_authenticates_using_server_handshake_transcript_and_tls13_finished() {
    // The client may sign before the newest 0, 1 or 2 relayed server records reached it
    // (e.g. several NewSessionTickets back to back).
    for records_behind in [0, 1, 2] {
        v2_auth_roundtrip(records_behind).await;
    }
}

async fn v2_auth_roundtrip(records_behind: usize) {
    let server_random = [0x33u8; 32];
    let hs_addr = spawn_mock_handshake_server(server_random, true).await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let cfg = ServerConfig::new(
        Endpoint::new("127.0.0.1", proxy_addr.port()),
        ShadowTlsVersion::V2,
        HandshakeTarget::new("127.0.0.1", hs_addr.port()),
    )
    .with_password("v2pass");
    let server = ShadowTlsServer::new(cfg).unwrap();

    let srv_task = tokio::spawn({
        let server = server.clone();
        async move {
            let (conn, _) = listener.accept().await.unwrap();
            if let Ok(AcceptOutcome::Authenticated(mut stream)) =
                server.accept_connection(conn).await
            {
                let mut buf = [0u8; 64];
                let n = stream.read(&mut buf).await.unwrap();
                stream.write_all(&buf[..n]).await.unwrap();
                stream.flush().await.unwrap();
            }
        }
    });

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let mut rb = RecordBuffer::new();
    let ch = build_client_hello("example.org", None, [0xCC; 28]);
    write_tls_record(&mut client, &ch).await.unwrap();

    // Hash every raw wire byte received from the handshake server (exact ShadowTLS v2 spec!)
    let mut transcript_hmac = HmacSha1::new(b"v2pass");
    let sh = rb.read_record(&mut client).await.unwrap();
    transcript_hmac.update(&sh.encode());
    let hs_app = rb.read_record(&mut client).await.unwrap();
    if records_behind < 2 {
        transcript_hmac.update(&hs_app.encode());
    }

    // First send a TLS 1.3 Finished ApplicationData record (NOT carrying the 8-byte tag!)
    // Server MUST forward it to hs_conn rather than dropping the connection!
    write_tls_record(
        &mut client,
        &TlsRecord {
            content_type: CONTENT_TYPE_APPLICATION_DATA,
            version: [0x03, 0x03],
            payload: b"tls13-client-finished".to_vec(),
        },
    )
    .await
    .unwrap();
    // Wait for mock hs_conn echo of that Finished record & hash it too!
    let echoed_fin = rb.read_record(&mut client).await.unwrap();
    if records_behind < 1 {
        transcript_hmac.update(&echoed_fin.encode());
    }

    // Now send authenticated v2 initial frame: [8B HMAC(password, server_bytes)][plaintext]
    let msg = b"hello real v2";
    let tag = transcript_hmac.digest8();
    let mut payload = Vec::new();
    payload.extend_from_slice(&tag);
    payload.extend_from_slice(msg);
    write_tls_record(
        &mut client,
        &TlsRecord {
            content_type: CONTENT_TYPE_APPLICATION_DATA,
            version: [0x03, 0x03],
            payload,
        },
    )
    .await
    .unwrap();

    // Server reply in v2 data mode is PURE ApplicationData (NO 8-byte HMAC prefix!)
    let reply = rb.read_record(&mut client).await.unwrap();
    assert_eq!(reply.content_type, CONTENT_TYPE_APPLICATION_DATA);
    assert_eq!(&reply.payload, msg);

    srv_task.abort();
}

#[tokio::test]
async fn shadowtls_v1_switches_to_raw_passthrough_after_ccs_and_finished() {
    let hs_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hs_addr = hs_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut conn, _)) = hs_listener.accept().await {
            let mut rb = RecordBuffer::new();
            let _ch = rb.read_record(&mut conn).await.unwrap();
            let _ = write_tls_record(&mut conn, &build_server_hello([0x55; 32], false)).await;
            let _client_ccs = rb.read_record(&mut conn).await.unwrap();
            let _client_fin = rb.read_record(&mut conn).await.unwrap();
            let _ = write_tls_record(
                &mut conn,
                &TlsRecord {
                    content_type: CONTENT_TYPE_CHANGE_CIPHER_SPEC,
                    version: [0x03, 0x03],
                    payload: vec![0x01],
                },
            )
            .await;
            let _ = write_tls_record(
                &mut conn,
                &TlsRecord {
                    content_type: CONTENT_TYPE_HANDSHAKE,
                    version: [0x03, 0x03],
                    payload: b"server-encrypted-finished".to_vec(),
                },
            )
            .await;
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let cfg = ServerConfig::new(
        Endpoint::new("127.0.0.1", proxy_addr.port()),
        ShadowTlsVersion::V1,
        HandshakeTarget::new("127.0.0.1", hs_addr.port()),
    );
    let server = ShadowTlsServer::new(cfg).unwrap();

    let srv_task = tokio::spawn({
        let server = server.clone();
        async move {
            let (conn, _) = listener.accept().await.unwrap();
            if let Ok(AcceptOutcome::Authenticated(mut stream)) =
                server.accept_connection(conn).await
            {
                let mut buf = [0u8; 64];
                let n = stream.read(&mut buf).await.unwrap();
                stream.write_all(&buf[..n]).await.unwrap();
                stream.flush().await.unwrap();
            }
        }
    });

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let mut rb = RecordBuffer::new();
    write_tls_record(&mut client, &build_client_hello("example.com", None, [0x01; 28]))
        .await
        .unwrap();
    let _sh = rb.read_record(&mut client).await.unwrap();
    write_tls_record(
        &mut client,
        &TlsRecord {
            content_type: CONTENT_TYPE_CHANGE_CIPHER_SPEC,
            version: [0x03, 0x03],
            payload: vec![0x01],
        },
    )
    .await
    .unwrap();
    write_tls_record(
        &mut client,
        &TlsRecord {
            content_type: CONTENT_TYPE_HANDSHAKE,
            version: [0x03, 0x03],
            payload: b"client-encrypted-finished".to_vec(),
        },
    )
    .await
    .unwrap();
    let _s_ccs = rb.read_record(&mut client).await.unwrap();
    let _s_fin = rb.read_record(&mut client).await.unwrap();

    // Immediately send RAW non-TLS inner proxy bytes!
    client.write_all(b"RAW_V1_INNER_STREAM").await.unwrap();
    let mut echoed = [0u8; 19];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"RAW_V1_INNER_STREAM");

    srv_task.abort();
}

#[tokio::test]
async fn shadowtls_v3_handles_hrr_middlebox_ccs_and_fragmented_retried_client_hello() {
    use crate::protocol::HELLO_RETRY_REQUEST_RANDOM;

    let real_random = [0x77u8; 32];
    let hs_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hs_addr = hs_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut conn, _)) = hs_listener.accept().await {
            let mut rb = RecordBuffer::new();
            let _ch1 = rb.read_record(&mut conn).await.unwrap();
            // Send HelloRetryRequest followed by TLS 1.3 middlebox ChangeCipherSpec(0x14)
            let hrr = build_server_hello(HELLO_RETRY_REQUEST_RANDOM, true);
            write_tls_record(&mut conn, &hrr).await.unwrap();
            write_tls_record(
                &mut conn,
                &TlsRecord {
                    content_type: CONTENT_TYPE_CHANGE_CIPHER_SPEC,
                    version: [0x03, 0x03],
                    payload: vec![0x01],
                },
            )
            .await
            .unwrap();
            // Receive client CCS + 2-fragment retried ClientHello
            let c_ccs = rb.read_record(&mut conn).await.unwrap();
            assert_eq!(c_ccs.content_type, CONTENT_TYPE_CHANGE_CIPHER_SPEC);
            let f1 = rb.read_record(&mut conn).await.unwrap();
            let f2 = rb.read_record(&mut conn).await.unwrap();
            assert_eq!(f1.content_type, CONTENT_TYPE_HANDSHAKE);
            assert_eq!(f2.content_type, CONTENT_TYPE_HANDSHAKE);

            // Now send real ServerHello + encrypted handshake record
            write_tls_record(&mut conn, &build_server_hello(real_random, true))
                .await
                .unwrap();
            write_tls_record(
                &mut conn,
                &TlsRecord {
                    content_type: CONTENT_TYPE_APPLICATION_DATA,
                    version: [0x03, 0x03],
                    payload: b"post-hrr-encrypted-hs".to_vec(),
                },
            )
            .await
            .unwrap();
            let mut drain = [0u8; 256];
            while let Ok(n) = conn.read(&mut drain).await {
                if n == 0 {
                    break;
                }
            }
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let cfg = ServerConfig::new(
        Endpoint::new("127.0.0.1", proxy_addr.port()),
        ShadowTlsVersion::V3,
        HandshakeTarget::new("127.0.0.1", hs_addr.port()),
    )
    .with_users(vec![ShadowTlsUser::new("alice", "hrrpass")]);
    let server = ShadowTlsServer::new(cfg).unwrap();

    let srv_task = tokio::spawn({
        let server = server.clone();
        async move {
            let (conn, _) = listener.accept().await.unwrap();
            if let Ok(AcceptOutcome::Authenticated(mut stream)) =
                server.accept_connection(conn).await
            {
                let mut buf = [0u8; 32];
                let n = stream.read(&mut buf).await.unwrap();
                stream.write_all(&buf[..n]).await.unwrap();
                stream.flush().await.unwrap();
            }
        }
    });

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let mut rb = RecordBuffer::new();
    let ch1 = build_client_hello("example.com", Some(b"hrrpass"), [0x21; 28]);
    write_tls_record(&mut client, &ch1).await.unwrap();

    // Receive HRR + middlebox CCS
    let got_hrr = rb.read_record(&mut client).await.unwrap();
    assert_eq!(got_hrr.content_type, CONTENT_TYPE_HANDSHAKE);
    let got_ccs = rb.read_record(&mut client).await.unwrap();
    assert_eq!(got_ccs.content_type, CONTENT_TYPE_CHANGE_CIPHER_SPEC);

    // Send client CCS + 2-record fragmented retried ClientHello
    write_tls_record(
        &mut client,
        &TlsRecord {
            content_type: CONTENT_TYPE_CHANGE_CIPHER_SPEC,
            version: [0x03, 0x03],
            payload: vec![0x01],
        },
    )
    .await
    .unwrap();
    let ch2 = build_client_hello("example.com", Some(b"hrrpass"), [0x22; 28]);
    let mid = ch2.payload.len() / 2;
    write_tls_record(
        &mut client,
        &TlsRecord {
            content_type: CONTENT_TYPE_HANDSHAKE,
            version: [0x03, 0x03],
            payload: ch2.payload[..mid].to_vec(),
        },
    )
    .await
    .unwrap();
    write_tls_record(
        &mut client,
        &TlsRecord {
            content_type: CONTENT_TYPE_HANDSHAKE,
            version: [0x03, 0x03],
            payload: ch2.payload[mid..].to_vec(),
        },
    )
    .await
    .unwrap();

    // Receive real ServerHello + XOR-masked encrypted handshake record using `real_random`!
    let real_sh = rb.read_record(&mut client).await.unwrap();
    assert_eq!(real_sh.content_type, CONTENT_TYPE_HANDSHAKE);
    let hs_app = rb.read_record(&mut client).await.unwrap();
    let mut hmac_sr = HmacSha1::new(b"hrrpass");
    hmac_sr.update(&real_random);
    let tag = [hs_app.payload[0], hs_app.payload[1], hs_app.payload[2], hs_app.payload[3]];
    assert!(hmac_sr.verify_v3_frame(&tag, &hs_app.payload[4..]));
    let mut plain_hs = hs_app.payload[4..].to_vec();
    apply_xor_mask(&mut plain_hs, &v3_xor_key(b"hrrpass", &real_random));
    assert_eq!(&plain_hs, b"post-hrr-encrypted-hs");

    // Exchange authenticated v3 app data
    let mut hmac_c = HmacSha1::new(b"hrrpass");
    hmac_c.update(&real_random);
    hmac_c.update(b"C");
    let mut hmac_s = HmacSha1::new(b"hrrpass");
    hmac_s.update(&real_random);
    hmac_s.update(b"S");
    let msg = b"hrr-ok";
    let ctag = hmac_c.sign_v3_frame(msg);
    let mut p = Vec::new();
    p.extend_from_slice(&ctag);
    p.extend_from_slice(msg);
    write_tls_record(
        &mut client,
        &TlsRecord {
            content_type: CONTENT_TYPE_APPLICATION_DATA,
            version: [0x03, 0x03],
            payload: p,
        },
    )
    .await
    .unwrap();
    let reply = rb.read_record(&mut client).await.unwrap();
    let rtag = [reply.payload[0], reply.payload[1], reply.payload[2], reply.payload[3]];
    assert!(hmac_s.verify_v3_frame(&rtag, &reply.payload[4..]));
    assert_eq!(&reply.payload[4..], msg);

    srv_task.abort();
}

/// Like sing-shadowtls (FastFail relay group), a handshake server that goes away before the
/// client's HMAC-tagged frame ends the handshake and closes the client as well, instead of
/// leaving it open until the handshake timeout (a difference a replayed ClientHello could see).
#[tokio::test]
async fn shadowtls_v3_handshake_server_close_before_auth_closes_client() {
    let server_random = [0x24u8; 32];
    let hs_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hs_addr = hs_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut conn, _) = hs_listener.accept().await.unwrap();
        let mut rb = RecordBuffer::new();
        let _ = rb.read_record(&mut conn).await;
        write_tls_record(&mut conn, &build_server_hello(server_random, true))
            .await
            .unwrap();
        let enc_hs = TlsRecord {
            content_type: CONTENT_TYPE_APPLICATION_DATA,
            version: [0x03, 0x03],
            payload: b"server-flight-then-close".to_vec(),
        };
        write_tls_record(&mut conn, &enc_hs).await.unwrap();
        conn.shutdown().await.unwrap();
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let cfg = ServerConfig::new(
        Endpoint::new("127.0.0.1", proxy_addr.port()),
        ShadowTlsVersion::V3,
        HandshakeTarget::new("127.0.0.1", hs_addr.port()),
    )
    .with_users(vec![ShadowTlsUser::new("alice", "hunter2")]);
    let server = ShadowTlsServer::new(cfg).unwrap();
    let accept_task = tokio::spawn(async move {
        let (conn, _) = listener.accept().await.unwrap();
        server.accept_connection(conn).await.map(|_| ())
    });

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let mut rb = RecordBuffer::new();
    let ch = build_client_hello("example.com", Some(b"hunter2"), [0xCC; 28]);
    write_tls_record(&mut client, &ch).await.unwrap();

    // Everything the handshake server sent before closing still reaches the client.
    let sh = rb.read_record(&mut client).await.unwrap();
    assert_eq!(sh.content_type, CONTENT_TYPE_HANDSHAKE);
    let hs_app = rb.read_record(&mut client).await.unwrap();
    assert_eq!(hs_app.content_type, CONTENT_TYPE_APPLICATION_DATA);
    let mut plain_hs = hs_app.payload[4..].to_vec();
    apply_xor_mask(&mut plain_hs, &v3_xor_key(b"hunter2", &server_random));
    assert_eq!(&plain_hs, b"server-flight-then-close");

    // Then the client is closed promptly, well before the handshake timeout.
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut rest)).await;
    assert!(
        matches!(read, Ok(Ok(0)) | Ok(Err(_))),
        "client must be closed, got {read:?} with {} bytes",
        rest.len()
    );
    let accepted = tokio::time::timeout(Duration::from_secs(2), accept_task)
        .await
        .expect("accept must finish")
        .unwrap();
    assert!(accepted.is_err(), "the handshake must fail");
}

#[test]
fn wildcard_sni_rejects_shorthand_and_private_ips() {
    assert!(!is_valid_sni_domain("127.1"));
    assert!(!is_valid_sni_domain("127.0.0.1"));
    assert!(!is_valid_sni_domain("localhost"));
    assert!(is_valid_sni_domain("example.com"));
    assert!(is_forbidden_wildcard_ip("127.0.0.1".parse().unwrap()));
    assert!(is_forbidden_wildcard_ip("169.254.169.254".parse().unwrap()));
    assert!(is_forbidden_wildcard_ip("10.0.0.1".parse().unwrap()));
    assert!(is_forbidden_wildcard_ip("::ffff:127.0.0.1".parse().unwrap()));
    assert!(!is_forbidden_wildcard_ip("1.1.1.1".parse().unwrap()));
}
