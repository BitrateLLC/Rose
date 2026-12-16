use super::*;
use crate::h3::{decode_varint, encode_request_headers, encode_varint, read_varint, FRAME_HEADERS};
use bytes::Bytes;
use tokio::net::UdpSocket;

struct EchoIpHandler;

impl IpTunnelHandler for EchoIpHandler {
    fn on_tunnel<'a>(
        &'a self,
        session: IpTunnelSession,
        mut rx: mpsc::Receiver<Vec<u8>>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            while let Some(pkt) = rx.recv().await {
                if session.send_ip_packet(&pkt).await.is_err() {
                    break;
                }
            }
        })
    }
}

#[tokio::test]
async fn masque_connect_udp_and_connect_ip_over_http3_quic() {
    // Echo UDP target for connect-udp
    let echo_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let target_addr = echo_udp.local_addr().unwrap();
    tokio::spawn({
        let echo_udp = Arc::clone(&echo_udp);
        async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, src)) = echo_udp.recv_from(&mut buf).await {
                let _ = echo_udp.send_to(&buf[..n], src).await;
            }
        }
    });

    let ed_key = ed25519_dalek::SigningKey::from_bytes(&[0xa3; 32]);
    let tls = TlsConfig {
        certificate_chain: vec![rose_core::tls::build_test_ed25519_cert(&ed_key)],
        signing_key: crate::ServerSigningKey::Ed25519(ed_key),
        alpn: vec!["h3".into()],
        server_names: vec!["localhost".into()],
    };
    let v4_pool = Arc::new(IpPool::new_v4(Ipv4Addr::new(10, 66, 0, 1), 24).unwrap());
    let cfg = ServerConfig::new(Endpoint::new("127.0.0.1", 0), tls)
        .with_users(vec![MasqueUser::new("bob", "masquepass")])
        .with_connect_ip(Some(v4_pool), None, Arc::new(EchoIpHandler));
    let server = MasqueServer::new(cfg).unwrap();
    let (endpoint, local_addr) = server.bind_endpoint().unwrap();

    let srv_task = tokio::spawn({
        let server = server.clone();
        async move {
            let _ = server.run_endpoint(endpoint).await;
        }
    });

    // Connect QUIC client with datagrams enabled
    let cli_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    cli_sock.set_nonblocking(true).unwrap();
    let mut cli_ep = quinn::Endpoint::new(
        quic::build_endpoint_config(),
        None,
        cli_sock,
        quinn::default_runtime().unwrap(),
    )
    .unwrap();
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(1024 * 1024));
    transport.datagram_send_buffer_size(1024 * 1024);
    let cli_cfg = quic::build_insecure_client_config_for_test(&["h3"], transport).unwrap();
    cli_ep.set_default_client_config(cli_cfg);

    let conn = cli_ep
        .connect(local_addr, "localhost")
        .unwrap()
        .await
        .unwrap();

    // Send client HTTP/3 Control Stream advertising SETTINGS_H3_DATAGRAM = 1 (RFC 9297 §2.1.1)
    let mut cli_ctrl = conn.open_uni().await.unwrap();
    cli_ctrl
        .write_all(&encode_server_settings_stream())
        .await
        .unwrap();
    // Brief yield so server processes client SETTINGS before datagram test
    tokio::time::sleep(Duration::from_millis(20)).await;

    let auth_hdr = format!("Basic {}", Base64::encode_string(b"bob:masquepass"));

    // 1. RFC 9298 connect-udp test
    {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let qsid = send.id().index();
        let path = format!("/.well-known/masque/udp/127.0.0.1/{}/", target_addr.port());
        let req = encode_request_headers(&[
            (":method", "CONNECT"),
            (":protocol", "connect-udp"),
            (":scheme", "https"),
            (":authority", "localhost"),
            (":path", &path),
            ("capsule-protocol", "?1"),
            ("proxy-authorization", &auth_hdr),
        ]);
        send.write_all(&req).await.unwrap();

        let ftype = read_varint(&mut recv).await.unwrap();
        assert_eq!(ftype, FRAME_HEADERS);
        let flen = read_varint(&mut recv).await.unwrap() as usize;
        let mut hbuf = vec![0u8; flen];
        recv.read_exact(&mut hbuf).await.unwrap();
        let resp_hdrs = decode_qpack_header_block(&hbuf).unwrap();
        assert_eq!(find_header(&resp_hdrs, ":status"), Some("200"));

        // Send HTTP/3 QUIC Datagram: [qsid][context_id=0][payload]
        let mut dg = Vec::new();
        encode_varint(qsid, &mut dg).unwrap();
        encode_varint(0, &mut dg).unwrap();
        dg.extend_from_slice(b"hello masque udp");
        conn.send_datagram(Bytes::from(dg)).unwrap();

        let reply = tokio::time::timeout(Duration::from_secs(2), conn.read_datagram())
            .await
            .unwrap()
            .unwrap();
        let (r_qsid, n1) = decode_varint(&reply).unwrap();
        let (r_ctx, n2) = decode_varint(&reply[n1..]).unwrap();
        assert_eq!(r_qsid, qsid);
        assert_eq!(r_ctx, 0);
        assert_eq!(&reply[n1 + n2..], b"hello masque udp");
        let _ = send.finish();
    }

    // 2. RFC 9484 connect-ip test
    {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let qsid = send.id().index();
        let req = encode_request_headers(&[
            (":method", "CONNECT"),
            (":protocol", "connect-ip"),
            (":scheme", "https"),
            (":authority", "localhost"),
            (":path", "/.well-known/masque/ip/"),
            ("capsule-protocol", "?1"),
            ("authorization", &auth_hdr),
        ]);
        send.write_all(&req).await.unwrap();

        // Response HEADERS -> 200
        let ftype = read_varint(&mut recv).await.unwrap();
        assert_eq!(ftype, FRAME_HEADERS);
        let flen = read_varint(&mut recv).await.unwrap() as usize;
        let mut hbuf = vec![0u8; flen];
        recv.read_exact(&mut hbuf).await.unwrap();
        let resp_hdrs = decode_qpack_header_block(&hbuf).unwrap();
        assert_eq!(find_header(&resp_hdrs, ":status"), Some("200"));

        // Read ADDRESS_ASSIGN capsule in first DATA frame
        let mut data = Vec::new();
        let mut data_left = 0u64;
        let cap = loop {
            let piece = read_next_data_frame(&mut recv, &mut data_left).await.unwrap().unwrap();
            data.extend_from_slice(&piece);
            if let Some((cap, _)) = Capsule::decode(&data).unwrap() {
                break cap;
            }
        };
        match cap {
            Capsule::AddressAssign(addrs) => {
                assert_eq!(addrs.len(), 1);
                assert_eq!(addrs[0].ip, IpAddr::V4(Ipv4Addr::new(10, 66, 0, 2)));
                assert_eq!(addrs[0].prefix_len, 32);
            }
            other => panic!("expected AddressAssign, got {other:?}"),
        }

        // Send a fake IPv4 packet over QUIC Datagram and verify echo back
        let fake_ip_pkt = b"\x45\x00\x00\x1cFAKE_IP_PACKET_DATA_12345678";
        let mut dg = Vec::new();
        encode_varint(qsid, &mut dg).unwrap();
        encode_varint(0, &mut dg).unwrap();
        dg.extend_from_slice(fake_ip_pkt);
        conn.send_datagram(Bytes::from(dg)).unwrap();

        let reply = tokio::time::timeout(Duration::from_secs(2), conn.read_datagram())
            .await
            .unwrap()
            .unwrap();
        let (r_qsid, n1) = decode_varint(&reply).unwrap();
        let (r_ctx, n2) = decode_varint(&reply[n1..]).unwrap();
        assert_eq!(r_qsid, qsid);
        assert_eq!(r_ctx, 0);
        assert_eq!(&reply[n1 + n2..], fake_ip_pkt);
        let _ = send.finish();
    }

    conn.close(0u32.into(), b"done");
    srv_task.abort();
}

#[test]
fn masque_auth_handles_multibyte_utf8_and_capsule_varint_overflow_returns_err() {
    let ed_key = ed25519_dalek::SigningKey::from_bytes(&[0xa4; 32]);
    let tls = TlsConfig {
        certificate_chain: vec![rose_core::tls::build_test_ed25519_cert(&ed_key)],
        signing_key: crate::ServerSigningKey::Ed25519(ed_key),
        alpn: vec!["h3".into()],
        server_names: vec!["localhost".into()],
    };
    let cfg = ServerConfig::new(Endpoint::new("127.0.0.1", 0), tls)
        .with_users(vec![MasqueUser::new("bob", "secret")]);
    let server = MasqueServer::new(cfg).unwrap();

    // Multibyte UTF-8 crossing byte index 6 ("aaaaaé" has 'é' at bytes 5..7) must NOT panic!
    let bad_headers = vec![
        ("authorization".to_string(), "aaaaaé".to_string()),
        (
            "proxy-authorization".to_string(),
            format!("Basic {}", Base64::encode_string(b"bob:secret")),
        ),
    ];
    assert_eq!(
        server.state.authenticate(&bad_headers),
        Ok(Some("bob".to_string()))
    );

    // Varint >= 2^62 in public Capsule::encode must return Err instead of panicking!
    let huge = Capsule::Unknown {
        capsule_type: 1u64 << 62,
        payload: vec![1, 2, 3],
    };
    assert!(huge.encode().is_err());
}

#[tokio::test]
async fn large_data_frame_yields_partial_capsules_without_waiting_for_chunk() {
    let ed_key = ed25519_dalek::SigningKey::from_bytes(&[0xa4; 32]);
    let tls = TlsConfig {
        certificate_chain: vec![rose_core::tls::build_test_ed25519_cert(&ed_key)],
        signing_key: crate::ServerSigningKey::Ed25519(ed_key),
        alpn: vec!["h3".into()],
        server_names: vec!["localhost".into()],
    };
    let srv_cfg =
        quic::build_server_config(&tls, None, quinn::TransportConfig::default()).unwrap();
    let new_ep = |server: Option<quinn::ServerConfig>| {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        quinn::Endpoint::new(
            quic::build_endpoint_config(),
            server,
            sock,
            quinn::default_runtime().unwrap(),
        )
        .unwrap()
    };
    let srv_ep = new_ep(Some(srv_cfg));
    let srv_addr = srv_ep.local_addr().unwrap();

    let mut cli_ep = new_ep(None);
    cli_ep.set_default_client_config(
        quic::build_insecure_client_config_for_test(&["h3"], quinn::TransportConfig::default())
            .unwrap(),
    );
    let accept = tokio::spawn(async move {
        let conn = srv_ep.accept().await.unwrap().await.unwrap();
        let (_send, recv) = conn.accept_bi().await.unwrap();
        (srv_ep, conn, recv)
    });
    let conn = cli_ep.connect(srv_addr, "localhost").unwrap().await.unwrap();
    let (mut send, _recv) = conn.open_bi().await.unwrap();

    // DATA frame announcing 64 KiB, but only a 20-byte capsule is written for now.
    let capsule = [0x42u8; 20];
    let mut frame = Vec::new();
    encode_varint(0x00, &mut frame).unwrap();
    encode_varint(65_536, &mut frame).unwrap();
    frame.extend_from_slice(&capsule);
    send.write_all(&frame).await.unwrap();

    let (_srv_ep, _srv_conn, mut recv) = accept.await.unwrap();
    let mut data_left = 0u64;
    let got = tokio::time::timeout(
        Duration::from_secs(2),
        read_next_data_frame(&mut recv, &mut data_left),
    )
    .await
    .expect("must not wait for a full chunk")
    .unwrap()
    .unwrap();
    assert_eq!(got, capsule);
    assert_eq!(data_left, 65_536 - 20);
}

/// RFC 9114 §4.1.2 / RFC 9297 §3.3: malformed requests are reset with H3_MESSAGE_ERROR,
/// never ended with a clean FIN, whichever way they are malformed.
#[tokio::test]
async fn malformed_requests_are_reset() {
    let ed_key = ed25519_dalek::SigningKey::from_bytes(&[0xa5; 32]);
    let tls = TlsConfig {
        certificate_chain: vec![rose_core::tls::build_test_ed25519_cert(&ed_key)],
        signing_key: crate::ServerSigningKey::Ed25519(ed_key),
        alpn: vec!["h3".into()],
        server_names: vec!["localhost".into()],
    };
    let cfg = ServerConfig::new(Endpoint::new("127.0.0.1", 0), tls)
        .with_users(vec![MasqueUser::new("bob", "masquepass")]);
    let server = MasqueServer::new(cfg).unwrap();
    let (endpoint, local_addr) = server.bind_endpoint().unwrap();
    tokio::spawn(async move {
        let _ = server.run_endpoint(endpoint).await;
    });

    let cli_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    cli_sock.set_nonblocking(true).unwrap();
    let mut cli_ep = quinn::Endpoint::new(
        quic::build_endpoint_config(),
        None,
        cli_sock,
        quinn::default_runtime().unwrap(),
    )
    .unwrap();
    cli_ep.set_default_client_config(
        quic::build_insecure_client_config_for_test(&["h3"], quinn::TransportConfig::default())
            .unwrap(),
    );
    let conn = cli_ep.connect(local_addr, "localhost").unwrap().await.unwrap();
    let mut ctrl = conn.open_uni().await.unwrap();
    ctrl.write_all(&encode_server_settings_stream()).await.unwrap();

    let auth = format!("Basic {}", Base64::encode_string(b"bob:masquepass"));
    let connect_udp = encode_request_headers(&[
        (":method", "CONNECT"),
        (":protocol", "connect-udp"),
        (":scheme", "https"),
        (":authority", "localhost"),
        (":path", "/.well-known/masque/udp/127.0.0.1/9/"),
        ("capsule-protocol", "?1"),
        ("proxy-authorization", &auth),
    ]);
    // A DATAGRAM capsule (type 0) announcing 10 bytes of which only 3 arrive.
    let half_capsule = encode_h3_frame(FRAME_DATA, &[0x00, 0x0a, 0x00, b'h', b'i']).unwrap();
    // An ADDRESS_REQUEST capsule (type 2) without the address it must carry. The client
    // then stays silent with the stream open, and must still be told to stop sending.
    let bad_capsule = encode_h3_frame(FRAME_DATA, &[0x02, 0x00]).unwrap();
    let bad_qpack = encode_h3_frame(FRAME_HEADERS, &[0xff, 0xff, 0xff]).unwrap();
    let cases = [
        ("undecodable headers", bad_qpack, false, H3_MESSAGE_ERROR),
        ("invalid capsule", [&connect_udp[..], &bad_capsule].concat(), false, H3_MESSAGE_ERROR),
        ("end inside the headers", vec![0x01, 0x20, 0x00], true, H3_REQUEST_INCOMPLETE),
        ("end inside a capsule", [&connect_udp[..], &half_capsule].concat(), true, H3_MESSAGE_ERROR),
        ("end inside a frame", [&connect_udp[..], &[0x00, 0x20, 0x00]].concat(), true, H3_MESSAGE_ERROR),
        ("end inside a frame type", [&connect_udp[..], &[0x40]].concat(), true, H3_MESSAGE_ERROR),
    ];
    for (name, request, finish, code) in cases {
        let code = quinn::VarInt::from_u32(code);
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&request).await.unwrap();
        if finish {
            send.finish().unwrap();
        }
        let response = tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(4096))
            .await
            .expect(name);
        assert!(
            matches!(
                &response,
                Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(got))) if *got == code
            ),
            "{name}: {response:?}"
        );
        if !finish {
            let stopped = tokio::time::timeout(Duration::from_secs(5), send.stopped())
                .await
                .expect(name);
            assert_eq!(stopped.unwrap(), Some(code), "{name}");
        }
    }
}
