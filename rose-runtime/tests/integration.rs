use rose_runtime::{
    AllOfRule, AnyRule, BoxFuture, BoxedStream, CidrRule, ComposedInbound, DefaultDialer, Dialer,
    DomainSuffixRule, Endpoint, Error, ExactHostRule, HookedDialer, LayeredProtocol, PortRule,
    Registry, RouteAction, RouteRule, RouterDialer, Runtime, SessionContext, StreamMeta,
    StreamProtocol, StreamUpgrade, TcpTransport, UpgradeOutcome, UserRule,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct EchoProtocol;

impl StreamProtocol for EchoProtocol {
    fn protocol_name(&self) -> &'static str {
        "custom-echo"
    }

    fn serve_stream<'a>(
        &'a self,
        mut stream: BoxedStream,
        _meta: StreamMeta,
    ) -> BoxFuture<'a, rose_runtime::Result<()>> {
        Box::pin(async move {
            let mut buf = [0u8; 1024];
            loop {
                let n = stream.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                stream.write_all(&buf[..n]).await?;
            }
            Ok(())
        })
    }
}

/// Custom third-party `StreamUpgrade` that verifies a 4-byte magic prefix before forwarding.
struct MagicPrefixUpgrade {
    magic: [u8; 4],
}

impl StreamUpgrade for MagicPrefixUpgrade {
    fn upgrade_name(&self) -> &'static str {
        "magic-prefix"
    }

    fn upgrade<'a>(
        &'a self,
        mut stream: BoxedStream,
        meta: StreamMeta,
    ) -> BoxFuture<'a, rose_runtime::Result<UpgradeOutcome>> {
        let expected = self.magic;
        Box::pin(async move {
            let mut got = [0u8; 4];
            stream.read_exact(&mut got).await?;
            if got != expected {
                return Ok(UpgradeOutcome::Handled);
            }
            Ok(UpgradeOutcome::Stream(
                stream,
                meta.with_transport("magic-prefix"),
            ))
        })
    }
}

#[tokio::test]
async fn router_dialer_and_hooked_dialer_enforce_rules() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let (mut s, _) = echo.accept().await.unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
    });

    assert!(DomainSuffixRule::new("example.com.")
        .matches(&SessionContext::default(), &Endpoint::new("a.Example.COM.", 443)));
    assert!(!DomainSuffixRule::new("example.com")
        .matches(&SessionContext::default(), &Endpoint::new("badexample.com", 443)));
    assert!(ExactHostRule::new("127.0.0.1")
        .matches(&SessionContext::default(), &Endpoint::new("127.0.0.1", 80)));
    assert!(ExactHostRule::new("blocked.com")
        .matches(&SessionContext::default(), &Endpoint::new("BLOCKED.COM.", 443)));
    assert!(ExactHostRule::new("127.0.0.1")
        .matches(&SessionContext::default(), &Endpoint::new("[::ffff:127.0.0.1]", 80)));
    assert!(PortRule::range(8000, 8080)
        .matches(&SessionContext::default(), &Endpoint::new("host", 8042)));
    assert!(UserRule::new("alice").matches(
        &SessionContext {
            peer: None,
            user: Some("alice".into()),
        },
        &Endpoint::new("host", 80),
    ));
    let v4_cidr = CidrRule::parse("10.0.0.0/8").unwrap();
    assert!(v4_cidr.contains(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 1))));
    assert!(!v4_cidr.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
    // IPv4-mapped IPv6 and bracketed IPv6 must NOT bypass CIDR reject rules.
    let loopback_v4 = CidrRule::parse("127.0.0.0/8").unwrap();
    assert!(loopback_v4.matches(&SessionContext::default(), &Endpoint::new("::ffff:127.0.0.1", 80)));
    assert!(loopback_v4.matches(&SessionContext::default(), &Endpoint::new("[::ffff:127.0.0.1]", 80)));
    let loopback_v6 = CidrRule::parse("::1/128").unwrap();
    assert!(loopback_v6.matches(&SessionContext::default(), &Endpoint::new("[::1]", 80)));
    // Broad IPv6 prefixes like ::/0 must NOT match pure IPv4 targets, while explicit ::ffff:0:0/96+ rules do.
    let all_v6 = CidrRule::parse("::/0").unwrap();
    assert!(!all_v6.contains(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
    assert!(all_v6.contains(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap())));
    let mapped_v6 = CidrRule::parse("::ffff:127.0.0.0/104").unwrap();
    assert!(mapped_v6.contains(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    let v6_cidr = CidrRule::parse("fc00::/7").unwrap();
    assert!(v6_cidr.contains(IpAddr::V6("fd12::1".parse::<Ipv6Addr>().unwrap())));
    assert!(CidrRule::parse("127.0.0.1/33").is_err());
    assert!(AnyRule.matches(&SessionContext::default(), &Endpoint::new("any", 1)));

    let recorded = Arc::new(Mutex::new(Vec::<(String, &'static str)>::new()));
    let rec_clone = Arc::clone(&recorded);
    let direct: Arc<dyn Dialer> = Arc::new(HookedDialer::new(
        Arc::new(DefaultDialer::new(None)),
        move |_ctx, dst, kind| {
            rec_clone
                .lock()
                .unwrap()
                .push((dst.to_string(), kind));
        },
    ));

    let router = RouterDialer::new(Arc::clone(&direct))
        .with_rule(PortRule::exact(25), RouteAction::Reject)
        .reject(DomainSuffixRule::new("blocked.test"))
        .route(CidrRule::parse("127.0.0.0/8").unwrap(), Arc::clone(&direct));

    let ctx = SessionContext::default();
    let denied = router
        .connect_tcp(&ctx, &Endpoint::new("127.0.0.1", 25))
        .await
        .unwrap_err();
    assert!(matches!(denied, rose_core::Error::PolicyDenied(_)));

    let denied_domain = router
        .resolve_udp(&ctx, &Endpoint::new("sub.blocked.test", 53))
        .await
        .unwrap_err();
    assert!(matches!(denied_domain, rose_core::Error::PolicyDenied(_)));

    let mut conn = router
        .connect_tcp(&ctx, &Endpoint::from(echo_addr))
        .await
        .unwrap();
    conn.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 4];
    conn.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ping");
    echo_task.await.unwrap();

    let log = recorded.lock().unwrap();
    assert_eq!(log.as_slice(), &[(echo_addr.to_string(), "tcp")]);
}

#[tokio::test]
async fn registry_composes_custom_plugins_and_runtime_hot_plugs() {
    let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = listener1.local_addr().unwrap();

    let registry = Registry::new();
    registry
        .register_transport("tcp-1", Arc::new(TcpTransport::from_listener(listener1)))
        .unwrap();
    registry
        .register_upgrade(
            "magic",
            Arc::new(MagicPrefixUpgrade { magic: *b"ROSE" }),
        )
        .unwrap();
    registry
        .register_protocol("echo", Arc::new(EchoProtocol))
        .unwrap();

    // Duplicate registration is rejected; unknown lookup returns PluginNotFound.
    assert!(matches!(
        registry.register_protocol("echo", Arc::new(EchoProtocol)),
        Err(Error::DuplicatePlugin { .. })
    ));
    assert!(matches!(
        registry.protocol("missing"),
        Err(Error::PluginNotFound { .. })
    ));

    let inbound1 = registry
        .compose("in-1", "tcp-1", &["magic"], "echo")
        .unwrap();
    assert_eq!(inbound1.transport_name(), "tcp");
    assert_eq!(inbound1.protocol_name(), "custom-echo");

    let mut runtime = Runtime::new();
    runtime.add_inbound(inbound1).unwrap();
    let handle = runtime.start();

    // Valid magic prefix reaches custom EchoProtocol.
    let mut client = TcpStream::connect(addr1).await.unwrap();
    client.write_all(b"ROSEhello").await.unwrap();
    let mut buf = [0u8; 5];
    client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello");
    drop(client);

    // Invalid magic prefix returns UpgradeOutcome::Handled and closes without echoing.
    let mut bad = TcpStream::connect(addr1).await.unwrap();
    bad.write_all(b"NOPE").await.unwrap();
    let mut eof = [0u8; 4];
    assert!(matches!(bad.read(&mut eof).await, Ok(0) | Err(_)));

    // Hot-plug a second inbound at runtime without restarting the first.
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let inbound2 = ComposedInbound::new(
        "in-2",
        Arc::new(TcpTransport::from_listener(listener2)),
        Arc::new(LayeredProtocol::new(Arc::new(EchoProtocol))),
    );
    handle.spawn_inbound(inbound2).await.unwrap();

    let active = handle.active_inbounds().await;
    assert_eq!(active.len(), 2);

    let mut c2 = TcpStream::connect(addr2).await.unwrap();
    c2.write_all(b"hot").await.unwrap();
    let mut b2 = [0u8; 3];
    c2.read_exact(&mut b2).await.unwrap();
    assert_eq!(&b2, b"hot");
    drop(c2);

    // Hot-stop only in-2; in-1 continues serving.
    handle.stop_inbound("in-2").await.unwrap();
    assert_eq!(handle.active_inbounds().await.len(), 1);

    let mut c1 = TcpStream::connect(addr1).await.unwrap();
    c1.write_all(b"ROSEstill-up").await.unwrap();
    let mut b1 = [0u8; 8];
    c1.read_exact(&mut b1).await.unwrap();
    assert_eq!(&b1, b"still-up");
    drop(c1);

    // Graceful global shutdown.
    handle.shutdown().await.unwrap();
}

#[cfg(all(feature = "obfs", feature = "socks"))]
#[tokio::test]
async fn composed_tcp_obfs_upgrade_socks_with_router_dialer() {
    use rose_runtime::protocols::SocksProtocol;
    use rose_runtime::transports::ObfsUpgrade;

    // Target echo server.
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let (mut s, _) = echo.accept().await.unwrap();
        let mut data = [0u8; 11];
        s.read_exact(&mut data).await.unwrap();
        s.write_all(&data).await.unwrap();
    });

    // Shared RouterDialer rejecting port 9 but allowing echo_addr.
    let router: Arc<dyn Dialer> = Arc::new(RouterDialer::default().reject(PortRule::exact(9)));

    let obfs_server = rose_obfs::ObfsServer::new(rose_obfs::ServerConfig::new(
        Endpoint::new("127.0.0.1", 0),
        rose_obfs::ObfsMode::Http,
    ))
    .unwrap();

    let mut socks_cfg = rose_socks::ServerConfig::new(Endpoint::new("127.0.0.1", 0));
    socks_cfg.dialer = Some(router);
    let socks_server = rose_socks::SocksServer::new(socks_cfg).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = listener.local_addr().unwrap();

    let registry = Registry::new();
    registry
        .register_transport("tcp", Arc::new(TcpTransport::from_listener(listener)))
        .unwrap();
    registry
        .register_upgrade("obfs-http", Arc::new(ObfsUpgrade::new(obfs_server)))
        .unwrap();
    registry
        .register_protocol("socks", Arc::new(SocksProtocol::new(socks_server)))
        .unwrap();

    let inbound = registry
        .compose("obfs-socks", "tcp", &["obfs-http"], "socks")
        .unwrap();

    let handle = Runtime::new().with_inbound(inbound).unwrap().start();

    // Connect speaking HTTP-obfs + SOCKS5 CONNECT to echo_addr.
    let mut client = TcpStream::connect(listen_addr).await.unwrap();
    let mut first = b"GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n".to_vec();
    first.extend_from_slice(&[0x05, 0x01, 0x00]); // SOCKS5 greeting (no auth)
    client.write_all(&first).await.unwrap();

    // Read HTTP-obfs 101 response header.
    let mut resp = Vec::new();
    let mut byte = [0u8; 1];
    while !resp.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut byte).await.unwrap();
        resp.push(byte[0]);
    }
    assert!(resp.starts_with(b"HTTP/1.1 101 "));

    let mut method_sel = [0u8; 2];
    client.read_exact(&mut method_sel).await.unwrap();
    assert_eq!(method_sel, [0x05, 0x00]);

    // SOCKS5 CONNECT 127.0.0.1:echo_addr.port()
    let port_be = echo_addr.port().to_be_bytes();
    client
        .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, port_be[0], port_be[1]])
        .await
        .unwrap();
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..4], &[0x05, 0x00, 0x00, 0x01]);

    client.write_all(b"obfs+socks!").await.unwrap();
    let mut echoed = [0u8; 11];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"obfs+socks!");

    drop(client);
    echo_task.await.unwrap();
    handle.shutdown().await.unwrap();
}

#[cfg(all(feature = "ws", feature = "snell"))]
#[tokio::test]
async fn composed_ws_transport_and_snell_v6_serve_stream() {
    use rose_runtime::protocols::SnellV6Protocol;
    use rose_runtime::transports::WsTransport;

    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();

    let ws_server = rose_ws::WsServer::new(
        rose_ws::ServerConfig::new(Endpoint::new("127.0.0.1", 0)).with_path("/snell"),
    );

    let mut snell_cfg =
        rose_snell::V6ServerConfig::new(Endpoint::new("127.0.0.1", 0), b"runtime-test-psk");
    snell_cfg.mode = rose_snell::V6Mode::UnsafeRaw;
    let snell_server = rose_snell::SnellV6Server::new(snell_cfg).unwrap();

    let registry = Registry::new();
    registry
        .register_transport(
            "ws",
            Arc::new(WsTransport::from_listener(ws_server, ws_listener)),
        )
        .unwrap();
    registry
        .register_protocol("snell-v6", Arc::new(SnellV6Protocol::new(snell_server)))
        .unwrap();

    let inbound = registry.compose("ws-snell", "ws", &[], "snell-v6").unwrap();
    let handle = Runtime::new().with_inbound(inbound).unwrap().start();

    // Perform an RFC 6455 WebSocket upgrade and send a Snell v6 UnsafeRaw PING record.
    let mut client = TcpStream::connect(ws_addr).await.unwrap();
    client
        .write_all(
            b"GET /snell HTTP/1.1\r\n\
              Host: localhost\r\n\
              Upgrade: websocket\r\n\
              Connection: Upgrade\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
              Sec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();

    let mut resp = Vec::new();
    let mut b = [0u8; 1];
    while !resp.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut b).await.unwrap();
        resp.push(b[0]);
    }
    assert!(resp.starts_with(b"HTTP/1.1 101 "));

    // Snell v6 UnsafeRaw frame: [version=0x04, 0, 0, pad=0,0, len=0,3, REQUEST_VERSION=0x01, COMMAND_PING=0x00, id_len=0]
    let snell_ping = [0x04u8, 0, 0, 0, 0, 0, 3, 0x01, 0x00, 0x00];
    let mask = [0x11u8, 0x22, 0x33, 0x44];
    let mut ws_frame = Vec::with_capacity(6 + snell_ping.len());
    ws_frame.push(0x82); // FIN + Binary frame
    ws_frame.push(0x80 | (snell_ping.len() as u8)); // MASK + len
    ws_frame.extend_from_slice(&mask);
    for (i, byte) in snell_ping.iter().enumerate() {
        ws_frame.push(byte ^ mask[i % 4]);
    }
    client.write_all(&ws_frame).await.unwrap();

    // Read unmasked server WS binary frame containing Snell v6 UnsafeRaw REPLY_PONG (7-byte header + 1-byte payload 0x01).
    let mut ws_hdr = [0u8; 2];
    client.read_exact(&mut ws_hdr).await.unwrap();
    assert_eq!(ws_hdr[0], 0x82);
    let ws_len = (ws_hdr[1] & 0x7f) as usize;
    let mut payload = vec![0u8; ws_len];
    client.read_exact(&mut payload).await.unwrap();
    assert_eq!(payload, vec![0x04, 0, 0, 0, 0, 0, 1, 0x01]);

    drop(client);
    handle.shutdown().await.unwrap();
}

#[cfg(all(feature = "httpupgrade", feature = "dokodemo"))]
#[tokio::test]
async fn composed_tcp_httpupgrade_dokodemo_end_to_end() {
    use rose_runtime::protocols::DokodemoProtocol;
    use rose_runtime::transports::HttpUpgrade;

    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let (mut s, _) = echo.accept().await.unwrap();
        let mut data = [0u8; 9];
        s.read_exact(&mut data).await.unwrap();
        s.write_all(&data).await.unwrap();
    });

    let hu_server = rose_httpupgrade::HttpUpgradeServer::new(
        rose_httpupgrade::ServerConfig::new(Endpoint::new("127.0.0.1", 0)).with_path("/hu"),
    );
    let dk_cfg = rose_dokodemo::ServerConfig::new(Endpoint::new("127.0.0.1", 0))
        .with_target(rose_runtime::Address::from_ip(echo_addr.ip()), echo_addr.port());
    let dk_server = rose_dokodemo::DokodemoServer::new(dk_cfg).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let inbound = ComposedInbound::new(
        "hu-dokodemo",
        Arc::new(TcpTransport::from_listener(listener)),
        Arc::new(DokodemoProtocol::new(dk_server)),
    )
    .with_upgrade(Arc::new(HttpUpgrade::new(hu_server)));

    let handle = Runtime::new().with_inbound(inbound).unwrap().start();

    let mut client = TcpStream::connect(addr).await.unwrap();
    client
        .write_all(
            b"GET /hu HTTP/1.1\r\n\
              Host: localhost\r\n\
              Connection: Upgrade\r\n\
              Upgrade: websocket\r\n\r\n\
              plug-play",
        )
        .await
        .unwrap();

    let mut resp = Vec::new();
    let mut b = [0u8; 1];
    while !resp.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut b).await.unwrap();
        resp.push(b[0]);
    }
    assert!(resp.starts_with(b"HTTP/1.1 101 "));

    let mut echoed = [0u8; 9];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"plug-play");

    drop(client);
    echo_task.await.unwrap();
    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn composed_inbound_upgrade_order_shutdown_signal_and_reap_work() {
    use rose_runtime::{Inbound, ShutdownSignal, StreamTransport};

    // 1. ShutdownSignal::is_shutdown() returns true when sender is dropped.
    let (tx, sig) = ShutdownSignal::channel();
    assert!(!sig.is_shutdown());
    drop(tx);
    assert!(sig.is_shutdown());

    // 2. ComposedInbound::with_upgrade(A).with_upgrade(B) runs A -> B -> protocol.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let inbound = ComposedInbound::new(
        "ordered",
        Arc::new(TcpTransport::from_listener(listener)),
        Arc::new(EchoProtocol),
    )
    .with_upgrade(Arc::new(MagicPrefixUpgrade { magic: *b"AAAA" }))
    .with_upgrade(Arc::new(MagicPrefixUpgrade { magic: *b"BBBB" }));

    let handle = Runtime::new().with_inbound(inbound).unwrap().start();
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(b"AAAABBBBok").await.unwrap();
    let mut out = [0u8; 2];
    c.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"ok");
    drop(c);

    // 3. Early-exiting inbound is excluded from active_inbounds and its tag can be reused.
    struct OneShotInbound {
        tag: String,
    }
    impl Inbound for OneShotInbound {
        fn tag(&self) -> &str {
            &self.tag
        }
        fn kind(&self) -> &'static str {
            "oneshot"
        }
        fn run<'a>(&'a self, _shutdown: ShutdownSignal) -> BoxFuture<'a, rose_runtime::Result<()>> {
            Box::pin(async { Ok(()) })
        }
    }
    handle
        .spawn_inbound(OneShotInbound {
            tag: "ephemeral".into(),
        })
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert!(handle
        .active_inbounds()
        .await
        .iter()
        .all(|(t, _)| t != "ephemeral"));
    // Reusing the same tag succeeds now that the earlier task finished.
    handle
        .spawn_inbound(OneShotInbound {
            tag: "ephemeral".into(),
        })
        .await
        .unwrap();

    // 4. Reject spawning new inbounds after global shutdown is triggered.
    handle.trigger_shutdown();
    assert!(handle
        .spawn_inbound(OneShotInbound {
            tag: "after-shutdown".into(),
        })
        .await
        .is_err());

    // 5. TcpTransport rejects Some(0) max_connections and double-start of prebound listener.
    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    assert!(TcpTransport::from_listener(l2)
        .with_max_connections(Some(0))
        .is_err());
    let l3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let t = TcpTransport::from_listener(l3);
    let (tx1, sig1) = ShutdownSignal::channel();
    let _ = tx1.send(true);
    t.serve(Arc::new(EchoProtocol), sig1).await.unwrap();
    let (_tx2, sig2) = ShutdownSignal::channel();
    assert!(matches!(
        t.serve(Arc::new(EchoProtocol), sig2).await,
        Err(Error::ListenerConsumed)
    ));

    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn router_dialer_dns_aware_acl_blocks_localhost_bypass() {
    use rose_runtime::DomainStrategy;

    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = echo_listener.accept().await {
            let mut b = [0u8; 4];
            if s.read_exact(&mut b).await.is_ok() {
                let _ = s.write_all(&b).await;
            }
        }
    });

    let ctx = SessionContext::default();
    let localhost = Endpoint::new("localhost", echo_port);

    // Default IpIfNonMatch rejects "localhost" when 127.0.0.0/8 is blocked.
    let router_default = RouterDialer::default().reject(CidrRule::parse("127.0.0.0/8").unwrap());
    assert!(matches!(
        router_default.connect_tcp(&ctx, &localhost).await,
        Err(rose_core::Error::PolicyDenied(_))
    ));
    assert!(matches!(
        router_default.resolve_udp(&ctx, &localhost).await,
        Err(rose_core::Error::PolicyDenied(_))
    ));

    // IpOnDemand also rejects "localhost" against 127.0.0.0/8.
    let router_on_demand = RouterDialer::default()
        .with_domain_strategy(DomainStrategy::IpOnDemand)
        .reject(CidrRule::parse("127.0.0.0/8").unwrap());
    assert!(matches!(
        router_on_demand.connect_tcp(&ctx, &localhost).await,
        Err(rose_core::Error::PolicyDenied(_))
    ));

    // AsIs skips DNS resolution and allows "localhost" through to the echo listener.
    let router_as_is = RouterDialer::default()
        .with_domain_strategy(DomainStrategy::AsIs)
        .reject(CidrRule::parse("127.0.0.0/8").unwrap());
    let mut s = router_as_is.connect_tcp(&ctx, &localhost).await.unwrap();
    s.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 4];
    s.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ping");
    echo_task.await.unwrap();
}

#[tokio::test]
async fn as_is_routing_sees_numeric_hosts_as_their_ip() {
    use rose_runtime::DomainStrategy;
    let ctx = SessionContext::default();
    let router = RouterDialer::default()
        .with_domain_strategy(DomainStrategy::AsIs)
        .reject(CidrRule::parse("127.0.0.0/8").unwrap())
        .reject(CidrRule::parse("::1/128").unwrap());
    // getaddrinfo reads all of these as loopback addresses.
    for host in ["127.1", "2130706433", "0x7f000001", "0177.0.0.1", "::1%lo"] {
        let endpoint = Endpoint::new(host, 9);
        assert!(
            matches!(
                router.connect_tcp(&ctx, &endpoint).await,
                Err(rose_core::Error::PolicyDenied(_))
            ),
            "{host}"
        );
        assert!(
            matches!(
                router.resolve_udp(&ctx, &endpoint).await,
                Err(rose_core::Error::PolicyDenied(_))
            ),
            "{host}"
        );
    }
}

#[tokio::test]
async fn a_port_rule_does_not_reach_a_rejected_literal_ip() {
    let ctx = SessionContext::default();
    let direct: Arc<dyn Dialer> = Arc::new(DefaultDialer::new(None));
    let router = RouterDialer::new(Arc::clone(&direct))
        .route(PortRule::exact(9), direct)
        .reject(CidrRule::parse("127.0.0.0/8").unwrap());
    assert!(matches!(
        router.connect_tcp(&ctx, &Endpoint::new("127.0.0.1", 9)).await,
        Err(rose_core::Error::PolicyDenied(_))
    ));
}

#[tokio::test]
async fn tcp_transport_parses_proxy_protocol_v1_and_v2() {
    struct PeerEchoProtocol;
    impl StreamProtocol for PeerEchoProtocol {
        fn protocol_name(&self) -> &'static str {
            "peer-echo"
        }
        fn serve_stream<'a>(
            &'a self,
            mut stream: BoxedStream,
            meta: StreamMeta,
        ) -> BoxFuture<'a, rose_runtime::Result<()>> {
            Box::pin(async move {
                let mut payload = [0u8; 4];
                stream.read_exact(&mut payload).await?;
                let peer_str = meta
                    .peer_addr
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "none".into());
                let resp = format!("{peer_str}:{}", std::str::from_utf8(&payload).unwrap());
                stream.write_all(resp.as_bytes()).await?;
                stream.shutdown().await?;
                Ok(())
            })
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let transport = Arc::new(TcpTransport::from_listener(listener).with_accept_proxy_protocol(true));
    let inbound = ComposedInbound::new(
        "pp-test",
        transport,
        Arc::new(PeerEchoProtocol),
    );
    let handle = Runtime::new().with_inbound(inbound).unwrap().start();

    // 1. PROXY protocol v1
    let mut c1 = TcpStream::connect(addr).await.unwrap();
    c1.write_all(b"PROXY TCP4 203.0.113.5 198.51.100.1 54321 443\r\nPING")
        .await
        .unwrap();
    let mut r1 = String::new();
    c1.read_to_string(&mut r1).await.unwrap();
    assert_eq!(r1, "203.0.113.5:54321:PING");

    // 2. PROXY protocol v2 (IPv4 TCP)
    let mut c2 = TcpStream::connect(addr).await.unwrap();
    let mut v2 = Vec::new();
    v2.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
    v2.extend_from_slice(&[0x21, 0x11, 0x00, 0x0c]);
    v2.extend_from_slice(&[198, 51, 100, 77]); // src ip
    v2.extend_from_slice(&[127, 0, 0, 1]); // dst ip
    v2.extend_from_slice(&44444u16.to_be_bytes()); // src port
    v2.extend_from_slice(&443u16.to_be_bytes()); // dst port
    v2.extend_from_slice(b"PONG");
    c2.write_all(&v2).await.unwrap();
    let mut r2 = String::new();
    c2.read_to_string(&mut r2).await.unwrap();
    assert_eq!(r2, "198.51.100.77:44444:PONG");

    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn tcp_transport_detects_optional_proxy_headers_from_trusted_relays() {
    struct PeerEchoProtocol;
    impl StreamProtocol for PeerEchoProtocol {
        fn protocol_name(&self) -> &'static str {
            "peer-echo"
        }
        fn serve_stream<'a>(
            &'a self,
            mut stream: BoxedStream,
            meta: StreamMeta,
        ) -> BoxFuture<'a, rose_runtime::Result<()>> {
            Box::pin(async move {
                let mut payload = [0u8; 4];
                stream.read_exact(&mut payload).await?;
                let peer = meta.peer_addr.map(|p| p.ip().to_string()).unwrap_or_default();
                let resp = format!("{peer}:{}", std::str::from_utf8(&payload).unwrap());
                stream.write_all(resp.as_bytes()).await?;
                stream.shutdown().await?;
                Ok(())
            })
        }
    }

    async fn roundtrip(addr: std::net::SocketAddr, wire: &[u8]) -> String {
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(wire).await.unwrap();
        let mut r = String::new();
        c.read_to_string(&mut r).await.unwrap();
        r
    }

    let relayed = |payload: &[u8]| {
        let mut wire = rose_core::encode_proxy_v2(
            "198.51.100.77:44444".parse().unwrap(),
            "127.0.0.1:443".parse().unwrap(),
        );
        wire.extend_from_slice(payload);
        wire
    };

    // Trusted relay: the header is consumed and its source becomes the peer.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let trusted = rose_core::parse_trusted_proxies(&["127.0.0.1/32".to_owned()]).unwrap();
    let transport = TcpTransport::from_listener(listener)
        .with_detect_proxy_protocol(true)
        .with_trusted_proxies(trusted);
    let inbound = ComposedInbound::new("pp-detect", Arc::new(transport), Arc::new(PeerEchoProtocol));
    let handle = Runtime::new().with_inbound(inbound).unwrap().start();
    assert_eq!(roundtrip(addr, &relayed(b"PONG")).await, "198.51.100.77:PONG");
    // Third-party forwarders often send the text (v1) form.
    assert_eq!(
        roundtrip(addr, b"PROXY TCP4 203.0.113.5 127.0.0.1 54321 443\r\nPING").await,
        "203.0.113.5:PING"
    );
    // Direct client on the same port: served untouched, even when it starts with CR LF.
    assert_eq!(roundtrip(addr, b"PING").await, "127.0.0.1:PING");
    assert_eq!(roundtrip(addr, b"\r\nOK").await, "127.0.0.1:\r\nOK");
    handle.shutdown().await.unwrap();

    // Untrusted peer: the header is still stripped, but its source is ignored.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let elsewhere = rose_core::parse_trusted_proxies(&["203.0.113.0/24".to_owned()]).unwrap();
    let transport = TcpTransport::from_listener(listener)
        .with_detect_proxy_protocol(true)
        .with_trusted_proxies(elsewhere);
    let inbound = ComposedInbound::new("pp-detect-2", Arc::new(transport), Arc::new(PeerEchoProtocol));
    let handle = Runtime::new().with_inbound(inbound).unwrap().start();
    assert_eq!(roundtrip(addr, &relayed(b"PONG")).await, "127.0.0.1:PONG");
    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn all_of_rule_requires_every_matcher() {
    let ctx = SessionContext::default();
    let rule = AllOfRule::new()
        .with(CidrRule::parse("10.0.0.0/8").unwrap())
        .with(PortRule::exact(22));
    assert!(rule.matches(&ctx, &Endpoint::new("10.1.2.3", 22)));
    assert!(!rule.matches(&ctx, &Endpoint::new("10.1.2.3", 80)));
    assert!(!rule.matches(&ctx, &Endpoint::new("192.0.2.1", 22)));
    assert!(rule.needs_ip());
    assert!(!AllOfRule::new().matches(&ctx, &Endpoint::new("x", 1)));

    // Combined rule only rejects the intersection.
    let router = RouterDialer::new(Arc::new(DefaultDialer::new(None))).reject(rule);
    let denied = router
        .resolve_udp(&ctx, &Endpoint::new("10.1.2.3", 22))
        .await
        .unwrap_err();
    assert!(matches!(denied, rose_core::Error::PolicyDenied(_)));
    assert!(router.resolve_udp(&ctx, &Endpoint::new("10.1.2.3", 80)).await.is_ok());
    assert!(router.resolve_udp(&ctx, &Endpoint::new("192.0.2.1", 22)).await.is_ok());

    // Domain + port AND rule evaluated after DNS (localhost -> loopback).
    let router = RouterDialer::new(Arc::new(DefaultDialer::new(None)))
        .reject(
            AllOfRule::new()
                .with(CidrRule::parse("127.0.0.0/8").unwrap())
                .with(PortRule::exact(9)),
        )
        .reject(
            AllOfRule::new()
                .with(CidrRule::parse("::1/128").unwrap())
                .with(PortRule::exact(9)),
        );
    assert!(router.resolve_udp(&ctx, &Endpoint::new("localhost", 9)).await.is_err());
    assert!(router.resolve_udp(&ctx, &Endpoint::new("localhost", 10)).await.is_ok());
}

#[tokio::test]
async fn ip_reject_rules_cannot_be_bypassed_by_non_ip_dial_rule() {
    let direct: Arc<dyn Dialer> = Arc::new(DefaultDialer::new(None));
    let ctx = SessionContext {
        peer: None,
        user: Some("alice".into()),
    };
    // A user-based Dial rule placed before IP reject rules must not reach loopback.
    let router = RouterDialer::new(Arc::clone(&direct))
        .route(UserRule::new("alice"), Arc::clone(&direct))
        .reject(CidrRule::parse("127.0.0.0/8").unwrap())
        .reject(CidrRule::parse("::1/128").unwrap());
    let denied = router
        .resolve_udp(&ctx, &Endpoint::new("localhost", 53))
        .await
        .unwrap_err();
    assert!(matches!(denied, rose_core::Error::PolicyDenied(_)));
}

#[test]
fn nat64_and_mapped_ipv6_match_ipv4_cidr() {
    let rule = CidrRule::parse("127.0.0.0/8").unwrap();
    assert!(rule.contains("64:ff9b::7f00:1".parse::<IpAddr>().unwrap()));
    assert!(rule.contains("::ffff:127.0.0.1".parse::<IpAddr>().unwrap()));
    assert!(!rule.contains("64:ff9b::808:808".parse::<IpAddr>().unwrap()));
}

#[cfg(feature = "bud")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bud_inbound_uses_shared_dialer_and_tells_clients_about_shutdown() {
    use rose_bud::{
        BudClient, BudClientConfig, BudServer, BudServerConfig, BudUser, ServerKeys, UserKey,
    };
    use rose_runtime::inbounds::BudInbound;
    use rose_runtime::{Address, Destination};
    use std::time::Duration;

    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let (mut s, _) = echo.accept().await.unwrap();
        let mut data = [0u8; 9];
        s.read_exact(&mut data).await.unwrap();
        s.write_all(&data).await.unwrap();
    });

    // The adapter binds its own UDP socket, so a free port is looked up first.
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let listen = Endpoint::new("127.0.0.1", port);
    let keys = ServerKeys::generate();
    let (alice, mallory) = (UserKey::generate(), UserKey::generate());
    let users = vec![
        BudUser::new("alice", alice.clone()),
        BudUser::new("mallory", mallory.clone()),
    ];
    let dialer: Arc<dyn Dialer> = Arc::new(
        RouterDialer::new(Arc::new(DefaultDialer::new(None))).reject(UserRule::new("mallory")),
    );
    let server =
        BudServer::with_dialer(BudServerConfig::new(listen.clone(), keys.clone(), users), dialer)
            .unwrap();
    let inbound = BudInbound::new("bud-in", server);
    assert_eq!(rose_runtime::Inbound::kind(&inbound), "bud");
    let handle = Runtime::new().with_inbound(inbound).unwrap().start();

    let destination = Destination::new(Address::from_ip(echo_addr.ip()), echo_addr.port());
    let client =
        BudClient::new(BudClientConfig::new(listen.clone(), keys.public_key(), alice)).unwrap();
    let mut stream = client.connect_tcp(&destination).await.unwrap();
    stream.established().await.unwrap();
    let (mut send, mut recv) = stream.into_split();
    send.write_all(b"plug-play").await.unwrap();
    let mut echoed = [0u8; 9];
    AsyncReadExt::read_exact(&mut recv, &mut echoed).await.unwrap();
    assert_eq!(&echoed, b"plug-play");
    echo_task.await.unwrap();

    // The user name reaches the shared dialer: the router's user rule applies.
    let denied =
        BudClient::new(BudClientConfig::new(listen, keys.public_key(), mallory)).unwrap();
    let mut refused = denied.connect_tcp(&destination).await.unwrap();
    assert!(refused.established().await.is_err());

    // Shutdown closes the connection on the wire instead of leaving it to time out.
    let connection = client.connection().expect("an open outer connection");
    handle.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), connection.closed())
        .await
        .expect("the client must be told about the shutdown");
}
