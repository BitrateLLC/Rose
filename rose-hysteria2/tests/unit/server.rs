use super::*;
use crate::h3::{decode_h3_response, encode_h3_request};
use crate::protocol::{
    decode_udp_message, encode_udp_message, encode_varint, read_varint, UdpMessage,
    HYSTERIA_TCP_REQUEST_TYPE, TCP_STATUS_OK,
};
use bytes::{BufMut, BytesMut};
use rose_core::quic::build_insecure_client_config_for_test;
use rose_core::tls::ServerSigningKey;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, UdpSocket};

fn test_tls_config() -> TlsConfig {
    let ed_key = ed25519_dalek::SigningKey::from_bytes(&[0xb2; 32]);
    TlsConfig {
        certificate_chain: vec![rose_core::tls::build_test_ed25519_cert(&ed_key)],
        signing_key: ServerSigningKey::Ed25519(ed_key),
        alpn: vec!["h3".into()],
        server_names: vec!["hy2.example.com".into()],
    }
}

async fn new_client_endpoint(salamander_psk: Option<&str>) -> QuicEndpoint {
    let mut transport = TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(65536));
    let client_cfg = build_insecure_client_config_for_test(&["h3"], transport).unwrap();

    let mut ep = if let Some(psk) = salamander_psk {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let wrapped = Arc::new(SalamanderUdpSocket::new(
            sock,
            SalamanderObfs::new(psk.as_bytes()),
        ));
        QuicEndpoint::new_with_abstract_socket(
            build_endpoint_config(),
            None,
            wrapped,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap()
    } else {
        let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        std_sock.set_nonblocking(true).unwrap();
        QuicEndpoint::new(
            build_endpoint_config(),
            None,
            std_sock,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap()
    };
    ep.set_default_client_config(client_cfg);
    ep
}

#[test]
fn validates_hysteria2_config() {
    let listen = Endpoint::new("127.0.0.1", 0);
    assert!(matches!(
        Hysteria2Server::new(ServerConfig::new(listen.clone(), vec![], test_tls_config())),
        Err(Error::MissingUsers)
    ));
    assert!(matches!(
        Hysteria2Server::new(ServerConfig::new(
            listen.clone(),
            vec![Hysteria2User::new("")],
            test_tls_config()
        )),
        Err(Error::EmptyPassword)
    ));
    assert!(matches!(
        Hysteria2Server::new(ServerConfig::new(
            listen,
            vec![Hysteria2User::new("dup"), Hysteria2User::new("dup")],
            test_tls_config()
        )),
        Err(Error::DuplicateUser)
    ));
}

#[tokio::test]
async fn hysteria2_masquerade_auth_tcp_udp_and_salamander() {
    let server = Hysteria2Server::new(
        ServerConfig::new(
            Endpoint::new("127.0.0.1", 0),
            vec![Hysteria2User::new("hy2-pass").with_name("alice")],
            test_tls_config(),
        )
        .with_salamander("salamander-key")
        .with_masquerade(MasqueradeConfig {
            status: 200,
            headers: vec![("server".into(), "nginx".into())],
            body: Bytes::from_static(b"welcome-masquerade"),
        }),
    )
    .unwrap();

    let (ep, server_addr) = server.bind_endpoint().await.unwrap();
    let srv = server.clone();
    let srv_task = tokio::spawn(async move {
        let _ = srv.serve_endpoint(ep).await;
    });

    // Spawn local TCP echo
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_echo_addr = tcp_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = tcp_listener.accept().await {
            let mut data = Vec::new();
            s.read_to_end(&mut data).await.unwrap();
            s.write_all(b"HY2-TCP:").await.unwrap();
            s.write_all(&data).await.unwrap();
        }
    });

    // Spawn local UDP echo
    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_echo_addr = udp_sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let (n, peer) = udp_sock.recv_from(&mut buf).await.unwrap();
        let mut reply = b"HY2-UDP:".to_vec();
        reply.extend_from_slice(&buf[..n]);
        udp_sock.send_to(&reply, peer).await.unwrap();
    });

    // Connect over Salamander-obfuscated QUIC
    let client_ep = new_client_endpoint(Some("salamander-key")).await;
    let conn = client_ep
        .connect(server_addr, "hy2.example.com")
        .unwrap()
        .await
        .unwrap();

    // 1. Unauthenticated HTTP/3 GET / -> masquerade response (200 "welcome-masquerade")
    {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&encode_h3_request("GET", "/", "hy2.example.com", &[]))
            .await
            .unwrap();
        send.finish().unwrap();
        let raw = recv.read_to_end(4096).await.unwrap();
        let (status, headers, body) = decode_h3_response(&raw).unwrap();
        assert_eq!(status, 200);
        assert!(headers.contains(&("server".into(), "nginx".into())));
        assert_eq!(body, b"welcome-masquerade");
    }

    // 2. Wrong password POST /auth -> masquerade response (not 233)
    {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&encode_h3_request(
            "POST",
            "/auth",
            "hysteria",
            &[("hysteria-auth", "wrong")],
        ))
        .await
        .unwrap();
        send.finish().unwrap();
        let raw = recv.read_to_end(4096).await.unwrap();
        let (status, _, _) = decode_h3_response(&raw).unwrap();
        assert_eq!(status, 200);
    }

    // 3. Valid POST /auth -> status 233 + hysteria-udp: true
    {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&encode_h3_request(
            "POST",
            "/auth",
            "hysteria",
            &[("hysteria-auth", "hy2-pass"), ("hysteria-cc-rx", "0")],
        ))
        .await
        .unwrap();
        send.finish().unwrap();
        let raw = recv.read_to_end(4096).await.unwrap();
        let (status, headers, _) = decode_h3_response(&raw).unwrap();
        assert_eq!(status, 233);
        assert!(headers.contains(&("hysteria-udp".into(), "true".into())));
    }

    // 4. Hysteria 2 TCP proxy stream (0x401)
    {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let addr_str = tcp_echo_addr.to_string();
        let mut req = BytesMut::new();
        encode_varint(HYSTERIA_TCP_REQUEST_TYPE, &mut req);
        encode_varint(addr_str.len() as u64, &mut req);
        req.extend_from_slice(addr_str.as_bytes());
        encode_varint(16, &mut req);
        req.put_bytes(0xab, 16);
        req.extend_from_slice(b"hello-hy2");
        send.write_all(&req).await.unwrap();
        send.finish().unwrap();

        let mut status = [0u8; 1];
        recv.read_exact(&mut status).await.unwrap();
        assert_eq!(status[0], TCP_STATUS_OK);
        let msg_len = read_varint(&mut recv).await.unwrap() as usize;
        if msg_len > 0 {
            let mut m = vec![0u8; msg_len];
            recv.read_exact(&mut m).await.unwrap();
        }
        let pad_len = read_varint(&mut recv).await.unwrap() as usize;
        let mut pad = vec![0u8; pad_len];
        recv.read_exact(&mut pad).await.unwrap();

        let echoed = recv.read_to_end(1024).await.unwrap();
        assert_eq!(echoed, b"HY2-TCP:hello-hy2");
    }

    // 5. Hysteria 2 fragmented UDP datagram relay
    {
        let addr_str = udp_echo_addr.to_string();
        let frag0 = encode_udp_message(&UdpMessage {
            session_id: 77,
            packet_id: 1,
            frag_id: 0,
            frag_count: 2,
            addr: addr_str.clone(),
            payload: Bytes::from_static(b"frag0+"),
        });
        let frag1 = encode_udp_message(&UdpMessage {
            session_id: 77,
            packet_id: 1,
            frag_id: 1,
            frag_count: 2,
            addr: addr_str,
            payload: Bytes::from_static(b"frag1"),
        });
        conn.send_datagram(frag0).unwrap();
        conn.send_datagram(frag1).unwrap();

        let reply_raw = conn.read_datagram().await.unwrap();
        let reply = decode_udp_message(&reply_raw).unwrap();
        assert_eq!(reply.session_id, 77);
        assert_eq!(reply.payload.as_ref(), b"HY2-UDP:frag0+frag1");
    }

    conn.close(0u32.into(), b"done");
    srv_task.abort();
}

#[tokio::test]
async fn hysteria2_udp_burst_zero_loss_and_route_cache() {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingDialer {
        inner: DefaultDialer,
        resolve_calls: Arc<AtomicUsize>,
    }

    impl Dialer for CountingDialer {
        fn connect_tcp<'a>(
            &'a self,
            ctx: &'a SessionContext,
            dst: &'a Endpoint,
        ) -> rose_core::BoxFuture<'a, rose_core::Result<tokio::net::TcpStream>> {
            self.inner.connect_tcp(ctx, dst)
        }

        fn resolve_udp<'a>(
            &'a self,
            ctx: &'a SessionContext,
            dst: &'a Endpoint,
        ) -> rose_core::BoxFuture<'a, rose_core::Result<Vec<SocketAddr>>> {
            self.resolve_calls.fetch_add(1, Ordering::Relaxed);
            self.inner.resolve_udp(ctx, dst)
        }
    }

    let resolve_calls = Arc::new(AtomicUsize::new(0));
    let dialer = CountingDialer {
        inner: DefaultDialer::new(Some(Duration::from_secs(5))),
        resolve_calls: Arc::clone(&resolve_calls),
    };
    let server = Hysteria2Server::with_dialer(
        ServerConfig::new(
            Endpoint::new("127.0.0.1", 0),
            vec![Hysteria2User::new("burst-pass").with_name("alice")],
            test_tls_config(),
        ),
        dialer,
    )
    .unwrap();

    let (ep, server_addr) = server.bind_endpoint().await.unwrap();
    let srv = server.clone();
    let srv_task = tokio::spawn(async move {
        let _ = srv.serve_endpoint(ep).await;
    });

    // Multi-packet UDP echo target with raised socket buffer.
    let udp_echo = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    rose_core::configure_udp_socket(&udp_echo, rose_core::DEFAULT_UDP_SOCKET_BUFFER_SIZE);
    let udp_echo_addr = udp_echo.local_addr().unwrap();
    let echo_task = tokio::spawn({
        let udp_echo = Arc::clone(&udp_echo);
        async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], peer).await;
            }
        }
    });

    let mut transport = TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    transport.datagram_send_buffer_size(2 * 1024 * 1024);
    let client_cfg = build_insecure_client_config_for_test(&["h3"], transport).unwrap();
    let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    rose_core::configure_std_udp_socket(&std_sock, rose_core::DEFAULT_UDP_SOCKET_BUFFER_SIZE);
    std_sock.set_nonblocking(true).unwrap();
    let mut client_ep = QuicEndpoint::new(
        build_endpoint_config(),
        None,
        std_sock,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    client_ep.set_default_client_config(client_cfg);

    let conn = client_ep
        .connect(server_addr, "hy2.example.com")
        .unwrap()
        .await
        .unwrap();

    // Authenticate
    {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&encode_h3_request(
            "POST",
            "/auth",
            "hysteria",
            &[("hysteria-auth", "burst-pass"), ("hysteria-cc-rx", "0")],
        ))
        .await
        .unwrap();
        send.finish().unwrap();
        let raw = recv.read_to_end(4096).await.unwrap();
        let (status, _, _) = decode_h3_response(&raw).unwrap();
        assert_eq!(status, 233);
    }

    // Blast 128 packets back-to-back (4x the legacy 32-permit semaphore cap).
    const BURST: usize = 128;
    let addr_str = udp_echo_addr.to_string();
    for seq in 0..BURST {
        let mut payload = vec![0xA5u8; 100];
        payload[..8].copy_from_slice(&(seq as u64).to_be_bytes());
        let raw = encode_udp_message(&UdpMessage {
            session_id: 99,
            packet_id: (seq + 1) as u16,
            frag_id: 0,
            frag_count: 1,
            addr: addr_str.clone(),
            payload: Bytes::from(payload),
        });
        conn.send_datagram(raw).unwrap();
    }

    let mut received = HashSet::with_capacity(BURST);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while received.len() < BURST {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for burst replies: got {}/{BURST}",
            received.len()
        );
        let raw = tokio::time::timeout(remaining, conn.read_datagram())
            .await
            .expect("burst reply timeout")
            .expect("datagram read");
        let msg = decode_udp_message(&raw).unwrap();
        assert_eq!(msg.session_id, 99);
        assert_eq!(msg.payload.len(), 100);
        let seq = u64::from_be_bytes(msg.payload[..8].try_into().unwrap()) as usize;
        received.insert(seq);
    }

    assert_eq!(received.len(), BURST);
    assert_eq!(resolve_calls.load(Ordering::Relaxed), 1);
    let drops = server.udp_drop_stats();
    assert_eq!(drops.dispatch_dropped, 0);
    assert_eq!(drops.send_datagram_dropped, 0);

    conn.close(0u32.into(), b"done");
    echo_task.abort();
    srv_task.abort();
}

#[tokio::test]
async fn hysteria2_cold_start_domain_burst_coalesces_single_flight() {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct SlowDomainDialer {
        target: SocketAddr,
        resolve_calls: Arc<AtomicUsize>,
    }

    impl Dialer for SlowDomainDialer {
        fn connect_tcp<'a>(
            &'a self,
            _ctx: &'a SessionContext,
            _dst: &'a Endpoint,
        ) -> rose_core::BoxFuture<'a, rose_core::Result<tokio::net::TcpStream>> {
            Box::pin(async { Err(rose_core::Error::PolicyDenied("unused".into())) })
        }

        fn resolve_udp<'a>(
            &'a self,
            _ctx: &'a SessionContext,
            _dst: &'a Endpoint,
        ) -> rose_core::BoxFuture<'a, rose_core::Result<Vec<SocketAddr>>> {
            let calls = Arc::clone(&self.resolve_calls);
            let target = self.target;
            Box::pin(async move {
                calls.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(30)).await;
                Ok(vec![target])
            })
        }
    }

    let udp_echo = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    rose_core::configure_udp_socket(&udp_echo, rose_core::DEFAULT_UDP_SOCKET_BUFFER_SIZE);
    let udp_echo_addr = udp_echo.local_addr().unwrap();
    let echo_task = tokio::spawn({
        let udp_echo = Arc::clone(&udp_echo);
        async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], peer).await;
            }
        }
    });

    let resolve_calls = Arc::new(AtomicUsize::new(0));
    let server = Hysteria2Server::with_dialer(
        ServerConfig::new(
            Endpoint::new("127.0.0.1", 0),
            vec![Hysteria2User::new("sf-pass").with_name("alice")],
            test_tls_config(),
        ),
        SlowDomainDialer {
            target: udp_echo_addr,
            resolve_calls: Arc::clone(&resolve_calls),
        },
    )
    .unwrap();

    let (ep, server_addr) = server.bind_endpoint().await.unwrap();
    let srv = server.clone();
    let srv_task = tokio::spawn(async move {
        let _ = srv.serve_endpoint(ep).await;
    });

    let mut transport = TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    transport.datagram_send_buffer_size(2 * 1024 * 1024);
    let client_cfg = build_insecure_client_config_for_test(&["h3"], transport).unwrap();
    let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    rose_core::configure_std_udp_socket(&std_sock, rose_core::DEFAULT_UDP_SOCKET_BUFFER_SIZE);
    std_sock.set_nonblocking(true).unwrap();
    let mut client_ep = QuicEndpoint::new(
        build_endpoint_config(),
        None,
        std_sock,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    client_ep.set_default_client_config(client_cfg);

    let conn = client_ep
        .connect(server_addr, "hy2.example.com")
        .unwrap()
        .await
        .unwrap();

    // Authenticate
    {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&encode_h3_request(
            "POST",
            "/auth",
            "hysteria",
            &[("hysteria-auth", "sf-pass"), ("hysteria-cc-rx", "0")],
        ))
        .await
        .unwrap();
        send.finish().unwrap();
        let raw = recv.read_to_end(4096).await.unwrap();
        let (status, _, _) = decode_h3_response(&raw).unwrap();
        assert_eq!(status, 233);
    }

    // Send 96 packets (> 64 semaphore permits) to the same uncached domain while DNS takes 30ms.
    const BURST: usize = 96;
    let domain_addr = format!("slow-echo.test:{}", udp_echo_addr.port());
    for seq in 0..BURST {
        let mut payload = vec![0x3Cu8; 80];
        payload[..8].copy_from_slice(&(seq as u64).to_be_bytes());
        let raw = encode_udp_message(&UdpMessage {
            session_id: 101,
            packet_id: (seq + 1) as u16,
            frag_id: 0,
            frag_count: 1,
            addr: domain_addr.clone(),
            payload: Bytes::from(payload),
        });
        conn.send_datagram(raw).unwrap();
    }

    let mut received = HashSet::with_capacity(BURST);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while received.len() < BURST {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for single-flight replies: got {}/{BURST}",
            received.len()
        );
        let raw = tokio::time::timeout(remaining, conn.read_datagram())
            .await
            .expect("single-flight reply timeout")
            .expect("datagram read");
        let msg = decode_udp_message(&raw).unwrap();
        assert_eq!(msg.session_id, 101);
        let seq = u64::from_be_bytes(msg.payload[..8].try_into().unwrap()) as usize;
        received.insert(seq);
    }

    assert_eq!(received.len(), BURST);
    assert_eq!(resolve_calls.load(Ordering::Relaxed), 1);
    let drops = server.udp_drop_stats();
    assert_eq!(drops.dispatch_dropped, 0);
    assert_eq!(drops.send_datagram_dropped, 0);

    conn.close(0u32.into(), b"done");
    echo_task.abort();
    srv_task.abort();
}

#[test]
fn brutal_follows_the_client_rate_up_to_the_server_limit() {
    const MBPS: u64 = 125_000;
    // The client did not state its bandwidth: BBR.
    assert_eq!(brutal_send_bps(0, 0), None);
    assert_eq!(brutal_send_bps(100 * MBPS, 0), None);
    assert_eq!(brutal_send_bps(0, 50 * MBPS), Some(50 * MBPS));
    assert_eq!(brutal_send_bps(100 * MBPS, 50 * MBPS), Some(50 * MBPS));
    assert_eq!(brutal_send_bps(20 * MBPS, 50 * MBPS), Some(20 * MBPS));
    // An absurd announcement still paces at a sane rate.
    assert_eq!(brutal_send_bps(0, u64::MAX), Some(rose_core::quic::MAX_BRUTAL_BPS));
}
