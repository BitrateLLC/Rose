use super::*;
use crate::protocol::{decode_udp_message, encode_udp_message, UdpMessage};
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

#[test]
fn xplus_obfs_roundtrip_and_rejects_short() {
    let obfs = XPlusObfs::new(b"my-obfs-key");
    let raw = b"quic initial packet payload";
    let masked = obfs.obfuscate(raw);
    assert_eq!(masked.len(), 16 + raw.len());
    assert_eq!(obfs.deobfuscate(&masked).as_deref(), Some(raw.as_slice()));
    assert!(obfs.deobfuscate(&[0u8; 16]).is_none());
}

#[tokio::test]
async fn hysteria_v1_tcp_and_udp_relay_with_xplus_obfs() {
    // Echo TCP target
    let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = tcp_echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = c.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = c.write_all(&buf[..n]).await;
                }
            });
        }
    });

    // Echo UDP target
    let udp_echo = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let udp_addr = udp_echo.local_addr().unwrap();
    tokio::spawn({
        let udp_echo = Arc::clone(&udp_echo);
        async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, src)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], src).await;
            }
        }
    });

    let ed_key = ed25519_dalek::SigningKey::from_bytes(&[0xa2; 32]);
    let tls = TlsConfig {
        certificate_chain: vec![rose_core::tls::build_test_ed25519_cert(&ed_key)],
        signing_key: crate::ServerSigningKey::Ed25519(ed_key),
        alpn: vec!["hysteria".into()],
        server_names: vec!["localhost".into()],
    };
    let cfg = ServerConfig::new(Endpoint::new("127.0.0.1", 0), tls);
    // A default server must not slow clients down.
    assert_eq!((cfg.send_bps, cfg.recv_bps), (0, 0));
    let cfg = cfg
        .with_users(vec![HysteriaUser::new("alice", b"hy1-secret".to_vec())])
        .with_obfs("xplus-password");
    let server = HysteriaServer::new(cfg).unwrap();
    let (endpoint, local_addr) = server.bind_endpoint().await.unwrap();

    let srv_task = tokio::spawn({
        let server = server.clone();
        async move {
            let _ = server.run_endpoint(endpoint).await;
        }
    });

    // Client endpoint with XPlus obfuscation
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let wrapped_client = Arc::new(XPlusUdpSocket::new(client_udp, XPlusObfs::new("xplus-password")));
    let mut client_ep = quinn::Endpoint::new_with_abstract_socket(
        quic::build_endpoint_config(),
        None,
        wrapped_client,
        quinn::default_runtime().unwrap(),
    )
    .unwrap();
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(1024 * 1024));
    transport.datagram_send_buffer_size(1024 * 1024);
    let client_cfg = quic::build_insecure_client_config_for_test(&["hysteria"], transport).unwrap();
    client_ep.set_default_client_config(client_cfg);

    let conn = client_ep
        .connect(local_addr, "localhost")
        .unwrap()
        .await
        .unwrap();

    // 1. Control stream ClientHello (with 1B ProtocolVersion 0x03) -> ServerHello
    let (mut ctrl_s, mut ctrl_r) = conn.open_bi().await.unwrap();
    let mut hello = vec![0x03u8]; // ProtocolVersion v3
    hello.extend_from_slice(&1_000_000u64.to_be_bytes());
    hello.extend_from_slice(&1_000_000u64.to_be_bytes());
    hello.extend_from_slice(&(10u16).to_be_bytes());
    hello.extend_from_slice(b"hy1-secret");
    ctrl_s.write_all(&hello).await.unwrap();

    let mut sh_fixed = [0u8; 19];
    ctrl_r.read_exact(&mut sh_fixed).await.unwrap();
    assert_eq!(sh_fixed[0], 1); // OK

    // 2. TCP stream request
    {
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        let host = b"127.0.0.1";
        let mut req = vec![0u8]; // udp = false
        req.extend_from_slice(&(host.len() as u16).to_be_bytes());
        req.extend_from_slice(host);
        req.extend_from_slice(&tcp_addr.port().to_be_bytes());
        s.write_all(&req).await.unwrap();

        let mut resp = [0u8; 7];
        r.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp[0], 1);

        s.write_all(b"hello hy1 tcp").await.unwrap();
        s.finish().unwrap();
        let out = r.read_to_end(1024).await.unwrap();
        assert_eq!(&out, b"hello hy1 tcp");
    }

    // 3. UDP session + datagram echo
    {
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        let mut req = vec![1u8, 0, 0, 0, 0]; // udp = true, empty host, port 0
        s.write_all(&req).await.unwrap();
        let _ = &mut req;

        let mut resp = [0u8; 7];
        r.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp[0], 1);
        let session_id = u32::from_be_bytes([resp[1], resp[2], resp[3], resp[4]]);
        assert_ne!(session_id, 0);

        let dg = encode_udp_message(&UdpMessage {
            session_id,
            host: "127.0.0.1".into(),
            port: udp_addr.port(),
            msg_id: 1,
            frag_id: 0,
            frag_count: 1,
            data: b"hello hy1 udp".to_vec(),
        })
        .unwrap();
        conn.send_datagram(Bytes::from(dg)).unwrap();

        let reply_raw = tokio::time::timeout(Duration::from_secs(2), conn.read_datagram())
            .await
            .unwrap()
            .unwrap();
        let reply = decode_udp_message(&reply_raw).unwrap();
        assert_eq!(reply.session_id, session_id);
        assert_eq!(reply.data, b"hello hy1 udp");

        // Burst 128 UDP datagrams back-to-back (2x legacy 64-permit dispatch cap) with zero loss.
        const BURST: usize = 128;
        for seq in 0..BURST {
            let mut payload = vec![0x5Au8; 100];
            payload[..8].copy_from_slice(&(seq as u64).to_be_bytes());
            let dg = encode_udp_message(&UdpMessage {
                session_id,
                host: "127.0.0.1".into(),
                port: udp_addr.port(),
                msg_id: (seq + 2) as u16,
                frag_id: 0,
                frag_count: 1,
                data: payload,
            })
            .unwrap();
            conn.send_datagram(Bytes::from(dg)).unwrap();
        }
        let mut received = std::collections::HashSet::with_capacity(BURST);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while received.len() < BURST {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for hy1 burst replies: got {}/{BURST}",
                received.len()
            );
            let raw = tokio::time::timeout(remaining, conn.read_datagram())
                .await
                .unwrap()
                .unwrap();
            let msg = decode_udp_message(&raw).unwrap();
            assert_eq!(msg.session_id, session_id);
            let seq = u64::from_be_bytes(msg.data[..8].try_into().unwrap()) as usize;
            received.insert(seq);
        }
        assert_eq!(received.len(), BURST);
        let drops = server.udp_drop_stats();
        assert_eq!(drops.dispatch_dropped, 0);
        assert_eq!(drops.send_datagram_dropped, 0);
        let _ = s.finish();
    }

    conn.close(0u32.into(), b"done");
    srv_task.abort();
}

#[test]
fn an_unset_rate_leaves_the_other_side_in_charge() {
    assert_eq!(min_limited(0, 5_000), 5_000);
    assert_eq!(min_limited(5_000, 0), 5_000);
    assert_eq!(min_limited(3_000, 5_000), 3_000);
    assert_eq!(min_limited(0, 0), 0);
}
