use super::*;
use crate::crypto::{apply_xor_mask, v2_record_tag, v3_xor_key, HmacSha1};
use crate::protocol::{
    read_tls_record, write_tls_record, TlsRecord, CONTENT_TYPE_APPLICATION_DATA,
    CONTENT_TYPE_HANDSHAKE, HANDSHAKE_CLIENT_HELLO, HANDSHAKE_SERVER_HELLO,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn build_client_hello(sni: &str, v3_password: Option<&[u8]>, sid_seed: [u8; 28]) -> TlsRecord {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(&[0x11; 32]); // client_random
    body.push(32); // session_id_len
    let sid_pos = 4 + body.len();
    body.extend_from_slice(&sid_seed);
    body.extend_from_slice(&[0u8; 4]); // placeholder for v3 HMAC
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
    body.extend_from_slice(&[0x01, 0x00]); // compression

    // SNI extension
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
    body.push(0); // session_id_len
    body.extend_from_slice(&[0x13, 0x01]); // cipher suite
    body.push(0); // compression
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
                let _ = read_tls_record(&mut conn).await;
                let sh = build_server_hello(server_random, tls13);
                let _ = write_tls_record(&mut conn, &sh).await;
                // Send one encrypted handshake AppData record
                let enc_hs = TlsRecord {
                    content_type: CONTENT_TYPE_APPLICATION_DATA,
                    version: [0x03, 0x03],
                    payload: b"fake-encrypted-cert-and-finished".to_vec(),
                };
                let _ = write_tls_record(&mut conn, &enc_hs).await;
                // Echo any fallback data back for probe verification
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
                        stream.shutdown().await.unwrap();
                    }
                });
            }
        }
    });

    // 1. Authenticated v3 client
    {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let ch = build_client_hello("example.com", Some(b"hunter2"), [0xAA; 28]);
        write_tls_record(&mut client, &ch).await.unwrap();

        let sh = read_tls_record(&mut client).await.unwrap();
        assert_eq!(sh.content_type, CONTENT_TYPE_HANDSHAKE);

        // Read handshake server's XOR'd + hmac_sr tagged ApplicationData
        let hs_app = read_tls_record(&mut client).await.unwrap();
        assert_eq!(hs_app.content_type, CONTENT_TYPE_APPLICATION_DATA);
        let mut hmac_sr = HmacSha1::new(b"hunter2");
        hmac_sr.update(&server_random);
        let sr_tag = [hs_app.payload[0], hs_app.payload[1], hs_app.payload[2], hs_app.payload[3]];
        assert!(hmac_sr.verify_v3_frame(&sr_tag, &hs_app.payload[4..]));
        let mut plain_hs = hs_app.payload[4..].to_vec();
        apply_xor_mask(&mut plain_hs, &v3_xor_key(b"hunter2", &server_random));
        assert_eq!(&plain_hs, b"fake-encrypted-cert-and-finished");

        // Send authenticated payload signed with hmac_c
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

        // Read echo back verified with hmac_s
        let reply = read_tls_record(&mut client).await.unwrap();
        let rtag = [reply.payload[0], reply.payload[1], reply.payload[2], reply.payload[3]];
        assert!(hmac_s.verify_v3_frame(&rtag, &reply.payload[4..]));
        assert_eq!(&reply.payload[4..], msg);
    }

    // 2. Unauthenticated probe falls back seamlessly to handshake server
    {
        let mut probe = TcpStream::connect(proxy_addr).await.unwrap();
        let ch = build_client_hello("example.com", Some(b"wrong-password"), [0xBB; 28]);
        write_tls_record(&mut probe, &ch).await.unwrap();
        let sh = read_tls_record(&mut probe).await.unwrap();
        assert_eq!(sh.content_type, CONTENT_TYPE_HANDSHAKE);
        let hs_app = read_tls_record(&mut probe).await.unwrap();
        // Handshake server's record is UNMODIFIED in fallback mode!
        assert_eq!(&hs_app.payload, b"fake-encrypted-cert-and-finished");
    }

    srv_task.abort();
}

#[tokio::test]
async fn shadowtls_v2_auth_and_echo() {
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
            if let Ok(AcceptOutcome::Authenticated(mut stream)) = server.accept_connection(conn).await
            {
                let mut buf = [0u8; 64];
                let n = stream.read(&mut buf).await.unwrap();
                stream.write_all(&buf[..n]).await.unwrap();
            }
        }
    });

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let ch = build_client_hello("example.org", None, [0xCC; 28]);
    write_tls_record(&mut client, &ch).await.unwrap();
    let _sh = read_tls_record(&mut client).await.unwrap();
    let _hs_app = read_tls_record(&mut client).await.unwrap();

    let msg = b"hello v2";
    let tag = v2_record_tag(b"v2pass", msg);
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

    let reply = read_tls_record(&mut client).await.unwrap();
    assert_eq!(&reply.payload[..8], &v2_record_tag(b"v2pass", msg));
    assert_eq!(&reply.payload[8..], msg);

    srv_task.abort();
}
