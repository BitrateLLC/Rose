use super::*;
use crate::Address;
use std::io::Cursor;
use std::net::Ipv4Addr;

#[tokio::test]
async fn roundtrips_xudp_frames() {
    let frames = vec![
        Frame {
            session_id: 1,
            status: SessionStatus::New,
            option: OPTION_DATA,
            network: Some(Network::Udp),
            destination: Some(Destination::new(Address::Ipv4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
            global_id: Some([1, 2, 3, 4, 5, 6, 7, 8]),
            payload: b"query-1".to_vec(),
        },
        Frame {
            session_id: 1,
            status: SessionStatus::Keep,
            option: OPTION_DATA,
            network: Some(Network::Udp),
            destination: Some(Destination::domain("dns.google", 53)),
            global_id: None,
            payload: b"query-2".to_vec(),
        },
        Frame {
            session_id: 1,
            status: SessionStatus::Keep,
            option: OPTION_DATA,
            network: None,
            destination: None,
            global_id: None,
            payload: b"reuse-dest".to_vec(),
        },
        Frame {
            session_id: 0,
            status: SessionStatus::KeepAlive,
            option: 0,
            network: None,
            destination: None,
            global_id: None,
            payload: Vec::new(),
        },
        Frame {
            session_id: 1,
            status: SessionStatus::End,
            option: 0,
            network: None,
            destination: None,
            global_id: None,
            payload: Vec::new(),
        },
    ];

    let mut wire = Vec::new();
    for frame in &frames {
        write_frame(&mut wire, frame).await.unwrap();
    }

    let mut cursor = Cursor::new(wire);
    for expected in frames {
        let actual = read_frame(&mut cursor).await.unwrap().unwrap();
        assert_eq!(actual, expected);
    }
    assert_eq!(read_frame(&mut cursor).await.unwrap(), None);
}

#[tokio::test]
async fn rejects_invalid_xudp_frames() {
    let mut cursor = Cursor::new(vec![0x00, 0x03, 0, 1, 1]);
    assert!(matches!(
        read_frame(&mut cursor).await,
        Err(Error::InvalidXudpFrame)
    ));

    let mut cursor = Cursor::new(vec![0x00, 0x04, 0x00, 0x01, 0x09, 0x00]);
    assert!(matches!(
        read_frame(&mut cursor).await,
        Err(Error::UnsupportedXudpStatus(0x09))
    ));

    let mut cursor = Cursor::new(vec![0x00, 0x05, 0x00, 0x01, STATUS_NEW, 0x00, 0x09]);
    assert!(matches!(
        read_frame(&mut cursor).await,
        Err(Error::UnsupportedXudpNetwork(0x09))
    ));
}

/// Dialer whose connects to port 9 never complete (black-holed destination).
struct BlackholeDialer;

impl Dialer for BlackholeDialer {
    fn connect_tcp<'a>(
        &'a self,
        _context: &'a SessionContext,
        destination: &'a crate::Endpoint,
    ) -> crate::BoxFuture<'a, Result<tokio::net::TcpStream>> {
        Box::pin(async move {
            if destination.port == 9 {
                std::future::pending::<()>().await;
            }
            Ok(tokio::net::TcpStream::connect((destination.host.as_str(), destination.port)).await?)
        })
    }
}

fn tcp_new(sid: u16, port: u16, payload: &[u8]) -> Frame {
    Frame {
        session_id: sid,
        status: SessionStatus::New,
        option: if payload.is_empty() { 0 } else { OPTION_DATA },
        network: Some(Network::Tcp),
        destination: Some(Destination::new(Address::Ipv4(Ipv4Addr::LOCALHOST), port)),
        global_id: None,
        payload: payload.to_vec(),
    }
}

async fn spawn_echo_server() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut r, mut w) = sock.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    port
}

/// A black-holed TCP sub-stream dial must not stall sibling sub-streams, and a
/// sub-stream gracefully ended while still dialing must still be relayed.
#[tokio::test]
async fn slow_tcp_dial_does_not_block_sibling_substreams() {
    let echo_port = spawn_echo_server().await;
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (server_r, server_w) = tokio::io::split(server);
    let relay = tokio::spawn(async move {
        let ctx = SessionContext::default();
        relay_mux(&ctx, &BlackholeDialer, server_r, server_w, MuxOptions::default()).await
    });

    let (mut client_r, mut client_w) = tokio::io::split(client);
    write_frame(&mut client_w, &tcp_new(1, 9, b"")).await.unwrap();
    write_frame(&mut client_w, &tcp_new(2, echo_port, b"hello")).await.unwrap();
    write_frame(&mut client_w, &tcp_new(3, echo_port, b"ping")).await.unwrap();
    write_frame(
        &mut client_w,
        &Frame {
            session_id: 3,
            status: SessionStatus::End,
            option: 0,
            network: None,
            destination: None,
            global_id: None,
            payload: Vec::new(),
        },
    )
    .await
    .unwrap();

    let mut got_hello = false;
    let mut got_ping = false;
    let mut sid3_ended = false;
    while !(got_hello && got_ping && sid3_ended) {
        let frame = tokio::time::timeout(Duration::from_secs(3), read_frame(&mut client_r))
            .await
            .expect("sibling sub-streams stalled behind a black-holed dial")
            .unwrap()
            .unwrap();
        match (frame.session_id, frame.status) {
            (2, SessionStatus::Keep) => {
                assert_eq!(frame.payload, b"hello");
                got_hello = true;
            }
            (3, SessionStatus::Keep) => {
                assert_eq!(frame.payload, b"ping");
                got_ping = true;
            }
            (3, SessionStatus::End) => sid3_ended = true,
            (1, _) => panic!("black-holed sub-stream unexpectedly produced a frame"),
            _ => {}
        }
    }
    relay.abort();
}

fn udp_new(sid: u16, gid: [u8; GLOBAL_ID_LEN], port: u16, payload: &[u8]) -> Frame {
    Frame {
        session_id: sid,
        status: SessionStatus::New,
        option: OPTION_DATA,
        network: Some(Network::Udp),
        destination: Some(Destination::new(Address::Ipv4(Ipv4Addr::LOCALHOST), port)),
        global_id: Some(gid),
        payload: payload.to_vec(),
    }
}

fn binding_active(registry: &XudpRegistry, gid: [u8; GLOBAL_ID_LEN]) -> Option<bool> {
    let flows = registry.flows.lock().unwrap();
    flows
        .get(&(None, gid, false))
        .map(|flow| flow.binding.lock().unwrap().is_some())
}

/// Re-using a session id with a different GlobalID must release the old binding
/// immediately instead of pinning it until the whole mux connection closes.
#[tokio::test]
async fn reused_session_id_releases_old_global_id() {
    let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = echo.recv_from(&mut buf).await {
            let _ = echo.send_to(&buf[..n], from).await;
        }
    });

    let registry = Arc::new(XudpRegistry::new());
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (server_r, server_w) = tokio::io::split(server);
    let relay_registry = Arc::clone(&registry);
    let relay = tokio::spawn(async move {
        let ctx = SessionContext::default();
        let dialer = crate::DefaultDialer::new(None);
        relay_mux(
            &ctx,
            &dialer,
            server_r,
            server_w,
            MuxOptions {
                allow_tcp: true,
                registry: Some(relay_registry),
            },
        )
        .await
    });

    let (mut client_r, mut client_w) = tokio::io::split(client);
    let gid_a = [1u8; GLOBAL_ID_LEN];
    let gid_b = [2u8; GLOBAL_ID_LEN];
    for (gid, payload) in [(gid_a, b"a"), (gid_b, b"b")] {
        write_frame(&mut client_w, &udp_new(1, gid, echo_port, payload)).await.unwrap();
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(3), read_frame(&mut client_r))
                .await
                .expect("no UDP reply")
                .unwrap()
                .unwrap();
            if frame.status == SessionStatus::Keep && frame.payload == payload {
                break;
            }
        }
    }

    assert_eq!(binding_active(&registry, gid_a), Some(false), "old GlobalID still bound");
    assert_eq!(binding_active(&registry, gid_b), Some(true));
    relay.abort();
}

/// Xray only reads a GlobalID on `New` + Data UDP frames; bytes after the address of a
/// Keep frame are padding.
#[tokio::test]
async fn keep_frame_trailing_bytes_are_not_a_global_id() {
    let dest = Destination::new(Address::Ipv4(Ipv4Addr::new(1, 1, 1, 1)), 53);
    let keep = Frame {
        session_id: 7,
        status: SessionStatus::Keep,
        option: OPTION_DATA,
        network: Some(Network::Udp),
        destination: Some(dest.clone()),
        global_id: Some([9u8; GLOBAL_ID_LEN]),
        payload: b"x".to_vec(),
    };
    let new_no_data = Frame {
        status: SessionStatus::New,
        option: 0,
        payload: Vec::new(),
        ..keep.clone()
    };
    for frame in [keep, new_no_data] {
        let wire = encode_frame(&frame).unwrap();
        let parsed = read_frame(&mut Cursor::new(wire)).await.unwrap().unwrap();
        assert_eq!(parsed.destination, Some(dest.clone()));
        assert_eq!(parsed.global_id, None, "{:?}", frame.status);
    }
}

/// A sub-stream whose target closes first must be freed even though Xray clients never
/// answer the server's End; otherwise the mux runs out of TCP sub-stream slots.
#[tokio::test]
async fn target_closed_substreams_are_released_without_client_end() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = sock.write_all(b"bye").await;
            });
        }
    });

    let (client, server) = tokio::io::duplex(256 * 1024);
    let (server_r, server_w) = tokio::io::split(server);
    let relay = tokio::spawn(async move {
        let ctx = SessionContext::default();
        relay_mux(&ctx, &BlackholeDialer, server_r, server_w, MuxOptions::default()).await
    });
    let (mut client_r, mut client_w) = tokio::io::split(client);

    for sid in 1..=(MAX_TCP_SUBSTREAMS as u16 + 8) {
        write_frame(&mut client_w, &tcp_new(sid, port, b"")).await.unwrap();
        let mut got_data = false;
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(3), read_frame(&mut client_r))
                .await
                .expect("no frame from relay")
                .unwrap()
                .unwrap();
            assert_eq!(frame.session_id, sid);
            match frame.status {
                SessionStatus::Keep => got_data = true,
                SessionStatus::End => {
                    assert_eq!(frame.option & OPTION_ERROR, 0, "sub-stream {sid} rejected");
                    break;
                }
                _ => {}
            }
        }
        assert!(got_data, "sub-stream {sid} got no data");
    }
    relay.abort();
}

/// When two sessions on one mux share a GlobalID and the bound one ends, replies must be
/// routed to the surviving session rather than to the ended session id.
#[tokio::test]
async fn shared_global_id_rebinds_to_surviving_session() {
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_port = peer.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = peer.recv_from(&mut buf).await {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ = peer.send_to(&buf[..n], from).await;
        }
    });

    let registry = Arc::new(XudpRegistry::new());
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (server_r, server_w) = tokio::io::split(server);
    let relay_registry = Arc::clone(&registry);
    let relay = tokio::spawn(async move {
        let ctx = SessionContext::default();
        let dialer = crate::DefaultDialer::new(None);
        relay_mux(
            &ctx,
            &dialer,
            server_r,
            server_w,
            MuxOptions {
                allow_tcp: true,
                registry: Some(relay_registry),
            },
        )
        .await
    });
    let (mut client_r, mut client_w) = tokio::io::split(client);
    let gid = [3u8; GLOBAL_ID_LEN];
    write_frame(&mut client_w, &udp_new(1, gid, peer_port, b"first")).await.unwrap();
    write_frame(&mut client_w, &udp_new(2, gid, peer_port, b"late")).await.unwrap();
    write_frame(&mut client_w, &end_frame(2, 0)).await.unwrap();

    for _ in 0..2 {
        let frame = tokio::time::timeout(Duration::from_secs(3), read_frame(&mut client_r))
            .await
            .expect("delayed reply lost")
            .unwrap()
            .unwrap();
        assert_eq!(frame.session_id, 1, "reply {:?} routed to the ended session", frame.payload);
    }
    relay.abort();
}

/// A Keep frame racing with a target-side close must not produce an End(ERROR) for a
/// sub-stream that already ended normally.
#[tokio::test]
async fn keep_after_target_close_does_not_send_second_end() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock.write_all(b"bye").await;
        }
    });

    let (client, server) = tokio::io::duplex(64 * 1024);
    let (server_r, server_w) = tokio::io::split(server);
    let relay = tokio::spawn(async move {
        let ctx = SessionContext::default();
        relay_mux(&ctx, &BlackholeDialer, server_r, server_w, MuxOptions::default()).await
    });
    let (mut client_r, mut client_w) = tokio::io::split(client);

    write_frame(&mut client_w, &tcp_new(1, port, b"")).await.unwrap();
    loop {
        let frame = tokio::time::timeout(Duration::from_secs(3), read_frame(&mut client_r))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if frame.status == SessionStatus::End {
            assert_eq!(frame.option & OPTION_ERROR, 0);
            break;
        }
    }
    // Client data still in flight for the ended sub-stream.
    for _ in 0..4 {
        write_frame(
            &mut client_w,
            &Frame {
                session_id: 1,
                status: SessionStatus::Keep,
                option: OPTION_DATA,
                network: None,
                destination: None,
                global_id: None,
                payload: b"late".to_vec(),
            },
        )
        .await
        .unwrap();
    }
    // Xray answers a Keep for an unknown session with a plain End; an error End would
    // wrongly report a failure for a sub-stream that closed normally.
    while let Ok(Ok(Some(frame))) =
        tokio::time::timeout(Duration::from_millis(300), read_frame(&mut client_r)).await
    {
        assert_eq!(frame.status, SessionStatus::End);
        assert_eq!(frame.option & OPTION_ERROR, 0, "spurious End(ERROR) after close");
    }
    relay.abort();
}

/// Resolves every name to loopback, but slower than the UDP grace period.
struct SlowDnsDialer;

impl Dialer for SlowDnsDialer {
    fn connect_tcp<'a>(
        &'a self,
        _context: &'a SessionContext,
        _destination: &'a crate::Endpoint,
    ) -> crate::BoxFuture<'a, crate::Result<tokio::net::TcpStream>> {
        Box::pin(std::future::pending())
    }

    fn resolve_udp<'a>(
        &'a self,
        _context: &'a SessionContext,
        destination: &'a crate::Endpoint,
    ) -> crate::BoxFuture<'a, crate::Result<Vec<SocketAddr>>> {
        Box::pin(async move {
            tokio::time::sleep(crate::udp::UDP_DOWNLINK_GRACE + Duration::from_millis(300)).await;
            Ok(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, destination.port))])
        })
    }
}

/// Sends `frame`, half-closes, and collects everything the relay still answers.
async fn frames_after_half_close(dialer: impl Dialer + 'static, frame: Frame) -> Vec<Frame> {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (server_r, server_w) = tokio::io::split(server);
    tokio::spawn(async move {
        let ctx = SessionContext::default();
        relay_mux(&ctx, &dialer, server_r, server_w, MuxOptions::default()).await
    });
    let (mut client_r, mut client_w) = tokio::io::split(client);
    write_frame(&mut client_w, &frame).await.unwrap();
    client_w.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut frames = Vec::new();
        while let Ok(Some(frame)) = read_frame(&mut client_r).await {
            frames.push(frame);
        }
        frames
    })
    .await
    .expect("the relay never ended")
}

/// A datagram still waiting for DNS when the client half-closes is sent, not dropped.
#[tokio::test]
async fn half_close_keeps_datagrams_waiting_for_dns() {
    let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let (n, from) = echo.recv_from(&mut buf).await.unwrap();
        echo.send_to(&buf[..n], from).await.unwrap();
    });
    let mut frame = udp_new(1, [0; GLOBAL_ID_LEN], port, b"query");
    frame.destination = Some(Destination::domain("slow.example", port));

    let frames = frames_after_half_close(SlowDnsDialer, frame).await;
    assert!(frames.iter().any(|f| f.payload == b"query"), "{frames:?}");
}

/// A target that answers only once it has seen the end of the upload still gets its
/// reply through.
#[tokio::test]
async fn half_close_waits_for_the_tcp_reply() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        sock.read_to_end(&mut request).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        sock.write_all(&request).await.unwrap();
    });

    let dialer = crate::DefaultDialer::new(None);
    let frames = frames_after_half_close(dialer, tcp_new(1, port, b"upload")).await;
    assert!(frames.iter().any(|f| f.payload == b"upload"), "{frames:?}");
    assert_eq!(frames.last().map(|f| f.status), Some(SessionStatus::End));
}

/// Released and idle flows are freed by the sweep task, with no further XUDP traffic.
#[tokio::test(start_paused = true)]
async fn registry_frees_flows_without_new_traffic() {
    let registry = XudpRegistry::new();
    let (out_tx, _out_rx) = mpsc::channel(1);
    let (released, idle) = ([1u8; GLOBAL_ID_LEN], [2u8; GLOBAL_ID_LEN]);
    for gid in [released, idle] {
        registry.get_or_bind(None, gid, false, 1, 1, &out_tx).await.unwrap();
    }
    registry.release_binding(&None, released, 1, None);

    tokio::time::sleep(GLOBAL_UDP_IDLE_TTL + UDP_SWEEP_INTERVAL * 2).await;
    assert_eq!(binding_active(&registry, released), None, "released flow still open");
    assert_eq!(binding_active(&registry, idle), Some(true));

    tokio::time::sleep(crate::udp::UDP_SESSION_IDLE_TIMEOUT).await;
    assert_eq!(binding_active(&registry, idle), None, "idle flow still open");
}
