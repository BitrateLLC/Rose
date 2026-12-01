use super::*;
use crate::protocol::{COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, PROTOCOL_VERSION};
use crate::ServerSigningKey;
use rose_core::address::encode_v2ray_destination;
use rose_core::{packetaddr, xudp, Destination};
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

fn test_uuid() -> Uuid {
    "bf000d23-0752-40b4-affe-68f7707a9661".parse().unwrap()
}

fn build_vless_header(
    uuid: Uuid,
    flow: &str,
    command: u8,
    destination: Option<&Destination>,
) -> Vec<u8> {
    let mut addons = Vec::new();
    if !flow.is_empty() {
        addons.push((1 << 3) | 2);
        addons.push(flow.len() as u8);
        addons.extend_from_slice(flow.as_bytes());
    }
    let mut out = Vec::new();
    out.push(PROTOCOL_VERSION);
    out.extend_from_slice(uuid.as_bytes());
    out.push(addons.len() as u8);
    out.extend_from_slice(&addons);
    out.push(command);
    if let Some(dest) = destination {
        encode_v2ray_destination(dest, &mut out).unwrap();
    }
    out
}

async fn spawn_tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
    (client.unwrap(), server.unwrap().0)
}

async fn spawn_udp_echo(prefix: &'static [u8]) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        if let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let mut reply = Vec::with_capacity(prefix.len() + len);
            reply.extend_from_slice(prefix);
            reply.extend_from_slice(&buf[..len]);
            let _ = socket.send_to(&reply, peer).await;
        }
    });
    (addr, handle)
}

#[test]
fn validates_server_config() {
    let listen = Endpoint::new("127.0.0.1", 0);
    assert!(matches!(
        VlessServer::new(ServerConfig::new(listen.clone(), vec![])),
        Err(Error::MissingUsers)
    ));

    let u1 = VlessUser::new(test_uuid());
    let u2 = VlessUser::new(test_uuid());
    assert!(matches!(
        VlessServer::new(ServerConfig::new(listen.clone(), vec![u1, u2])),
        Err(Error::DuplicateUser(_))
    ));

    let vision_no_tls = VlessUser::new(test_uuid()).with_flow(FLOW_VISION);
    assert!(matches!(
        VlessServer::new(ServerConfig::new(listen.clone(), vec![vision_no_tls])),
        Err(Error::VisionRequiresTls)
    ));

    let unknown_flow = VlessUser::new(test_uuid()).with_flow("xtls-rprx-direct");
    assert!(matches!(
        VlessServer::new(ServerConfig::new(listen, vec![unknown_flow])),
        Err(Error::UnsupportedFlow(_))
    ));
}

#[tokio::test]
async fn rejects_unknown_uuid_and_supports_update_users() {
    let server = VlessServer::new(ServerConfig::new(
        Endpoint::new("127.0.0.1", 0),
        vec![VlessUser::new(test_uuid())],
    ))
    .unwrap();

    // Unknown UUID rejected
    let (mut client, peer) = spawn_tcp_pair().await;
    let srv = server.clone();
    let handle = tokio::spawn(async move { srv.serve_connection(peer).await });
    let new_uuid = Uuid::from_bytes([0xaa; 16]);
    let header = build_vless_header(
        new_uuid,
        "",
        COMMAND_TCP,
        Some(&Destination::domain("127.0.0.1", 80)),
    );
    client.write_all(&header).await.unwrap();
    drop(client);
    assert!(matches!(
        handle.await.unwrap(),
        Err(Error::AuthenticationFailed)
    ));

    // Hot-reload user list to accept new_uuid
    server
        .update_users(vec![VlessUser::new(new_uuid).with_name("bob")])
        .unwrap();

    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut s, _) = echo_listener.accept().await.unwrap();
        let mut data = Vec::new();
        s.read_to_end(&mut data).await.unwrap();
        s.write_all(&data).await.unwrap();
    });

    let (mut client, peer) = spawn_tcp_pair().await;
    let srv = server.clone();
    let handle = tokio::spawn(async move { srv.serve_connection(peer).await });
    let mut req = build_vless_header(new_uuid, "", COMMAND_TCP, Some(&Destination::from(echo_addr)));
    req.extend_from_slice(b"reloaded");
    client.write_all(&req).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"\x00\x00reloaded");
    echo.await.unwrap();
    handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn relays_tcp_with_early_data_and_empty_response() {
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut stream, _) = echo_listener.accept().await.unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        stream.write_all(b"echo:").await.unwrap();
        stream.write_all(&received).await.unwrap();
        stream.shutdown().await.unwrap();
    });

    let server = VlessServer::new(ServerConfig::new(
        Endpoint::new("127.0.0.1", 0),
        vec![VlessUser::new(test_uuid()).with_name("alice")],
    ))
    .unwrap();

    let (mut client, peer) = spawn_tcp_pair().await;
    let srv = server.clone();
    let handle = tokio::spawn(async move { srv.serve_connection(peer).await });

    let mut req = build_vless_header(
        test_uuid(),
        "",
        COMMAND_TCP,
        Some(&Destination::from(echo_addr)),
    );
    req.extend_from_slice(b"early-payload");
    client.write_all(&req).await.unwrap();
    client.write_all(b"-more").await.unwrap();
    client.shutdown().await.unwrap();

    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"\x00\x00echo:early-payload-more");
    echo.await.unwrap();
    handle.await.unwrap().unwrap();

    // Empty TCP response still sends [0x00, 0x00]
    let empty_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let empty_addr = empty_listener.local_addr().unwrap();
    let empty_target = tokio::spawn(async move {
        let (s, _) = empty_listener.accept().await.unwrap();
        drop(s);
    });

    let (mut client, peer) = spawn_tcp_pair().await;
    let handle = tokio::spawn(async move { server.serve_connection(peer).await });
    let req = build_vless_header(
        test_uuid(),
        "",
        COMMAND_TCP,
        Some(&Destination::from(empty_addr)),
    );
    client.write_all(&req).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, vec![0x00, 0x00]);
    empty_target.await.unwrap();
    handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn relays_native_udp_and_packetaddr_and_xudp() {
    let server = VlessServer::new(ServerConfig::new(
        Endpoint::new("127.0.0.1", 0),
        vec![VlessUser::new(test_uuid())],
    ))
    .unwrap();

    // 1. Native UDP
    {
        let (udp_addr, udp_worker) = spawn_udp_echo(b"udp:").await;
        let (mut client, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let handle = tokio::spawn(async move { srv.serve_connection(peer).await });

        let mut req = build_vless_header(
            test_uuid(),
            "",
            COMMAND_UDP,
            Some(&Destination::from(udp_addr)),
        );
        req.extend_from_slice(&(8u16).to_be_bytes());
        req.extend_from_slice(b"ping-udp");
        client.write_all(&req).await.unwrap();

        let mut rh = [0u8; 2];
        client.read_exact(&mut rh).await.unwrap();
        assert_eq!(rh, [0x00, 0x00]);
        let mut lb = [0u8; 2];
        client.read_exact(&mut lb).await.unwrap();
        let mut reply = vec![0u8; u16::from_be_bytes(lb) as usize];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, b"udp:ping-udp");

        drop(client);
        udp_worker.await.unwrap();
        handle.await.unwrap().unwrap();
    }

    // 2. Multi-target packetaddr
    {
        let (udp_a, worker_a) = spawn_udp_echo(b"A:").await;
        let (udp_b, worker_b) = spawn_udp_echo(b"B:").await;
        let (mut client, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let handle = tokio::spawn(async move { srv.serve_connection(peer).await });

        let magic = Destination::domain(packetaddr::SEQ_PACKET_MAGIC_ADDRESS, 0);
        let mut req = build_vless_header(test_uuid(), "", COMMAND_UDP, Some(&magic));
        for (addr, msg) in [(udp_a, b"first".as_slice()), (udp_b, b"second".as_slice())] {
            let mut inner = Vec::new();
            packetaddr::encode_packet(addr, msg, &mut inner);
            req.extend_from_slice(&(inner.len() as u16).to_be_bytes());
            req.extend_from_slice(&inner);
        }
        client.write_all(&req).await.unwrap();

        let mut rh = [0u8; 2];
        client.read_exact(&mut rh).await.unwrap();
        assert_eq!(rh, [0x00, 0x00]);
        let mut received = Vec::new();
        for _ in 0..2 {
            let mut lb = [0u8; 2];
            client.read_exact(&mut lb).await.unwrap();
            let mut d = vec![0u8; u16::from_be_bytes(lb) as usize];
            client.read_exact(&mut d).await.unwrap();
            let (src, payload) = packetaddr::decode_packet(&d).unwrap();
            received.push((src, payload.to_vec()));
        }
        assert!(received.contains(&(udp_a, b"A:first".to_vec())));
        assert!(received.contains(&(udp_b, b"B:second".to_vec())));

        drop(client);
        worker_a.await.unwrap();
        worker_b.await.unwrap();
        handle.await.unwrap().unwrap();
    }

    // 3. Multi-target XUDP via serve_stream
    {
        let (udp_a, worker_a) = spawn_udp_echo(b"X1:").await;
        let (udp_b, worker_b) = spawn_udp_echo(b"X2:").await;
        let (mut client, peer) = spawn_tcp_pair().await;
        let (r, w) = peer.into_split();
        let srv = server.clone();
        let handle = tokio::spawn(async move { srv.serve_stream(None, r, w).await });

        let mut req = build_vless_header(test_uuid(), "", COMMAND_MUX, None);
        let gid = [1, 2, 3, 4, 5, 6, 7, 8];
        xudp::write_frame(
            &mut req,
            &xudp::Frame {
                session_id: 7,
                status: xudp::SessionStatus::New,
                option: xudp::OPTION_DATA,
                network: Some(xudp::Network::Udp),
                destination: Some(Destination::from(udp_a)),
                global_id: Some(gid),
                payload: b"hello-a".to_vec(),
            },
        )
        .await
        .unwrap();
        xudp::write_frame(
            &mut req,
            &xudp::Frame {
                session_id: 7,
                status: xudp::SessionStatus::Keep,
                option: xudp::OPTION_DATA,
                network: Some(xudp::Network::Udp),
                destination: Some(Destination::from(udp_b)),
                global_id: Some(gid),
                payload: b"hello-b".to_vec(),
            },
        )
        .await
        .unwrap();
        client.write_all(&req).await.unwrap();

        let mut rh = [0u8; 2];
        client.read_exact(&mut rh).await.unwrap();
        assert_eq!(rh, [0x00, 0x00]);

        let mut received = Vec::new();
        for _ in 0..2 {
            let frame = xudp::read_frame(&mut client).await.unwrap().unwrap();
            assert_eq!(frame.session_id, 7);
            received.push((frame.destination.unwrap(), frame.payload));
        }
        assert!(received.contains(&(Destination::from(udp_a), b"X1:hello-a".to_vec())));
        assert!(received.contains(&(Destination::from(udp_b), b"X2:hello-b".to_vec())));

        drop(client);
        worker_a.await.unwrap();
        worker_b.await.unwrap();
        handle.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn relays_tcp_over_tls13() {
    let ed_key = ed25519_dalek::SigningKey::from_bytes(&[0x51; 32]);
    let ed_pub = ed_key.verifying_key().to_bytes();
    let tls_cfg = TlsConfig {
        certificate_chain: vec![rose_core::tls::build_test_ed25519_cert(&ed_key)],
        signing_key: ServerSigningKey::Ed25519(ed_key),
        alpn: vec!["h2".into(), "http/1.1".into()],
        server_names: vec!["vless.example.com".into()],
    };

    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut s, _) = echo_listener.accept().await.unwrap();
        let mut data = Vec::new();
        s.read_to_end(&mut data).await.unwrap();
        s.write_all(b"tls-vless:").await.unwrap();
        s.write_all(&data).await.unwrap();
        s.shutdown().await.unwrap();
    });

    let server = VlessServer::new(
        ServerConfig::new(
            Endpoint::new("127.0.0.1", 0),
            vec![VlessUser::new(test_uuid()).with_name("alice")],
        )
        .with_tls(tls_cfg),
    )
    .unwrap();

    let (client_tcp, peer) = spawn_tcp_pair().await;
    let srv = server.clone();
    let handle = tokio::spawn(async move { srv.serve_connection(peer).await });

    let secret = x25519_dalek::StaticSecret::from([0x66; 32]);
    let client_pub = x25519_dalek::PublicKey::from(&secret).to_bytes();
    let ch = tls::build_client_hello_handshake(
        &[0x12; 32],
        &[0x34; 32],
        &[0x1301],
        "vless.example.com",
        &["http/1.1"],
        &client_pub,
    );
    let mut tls_client = tls::client_handshake_for_test(client_tcp, &ch, &secret, Some(&ed_pub))
        .await
        .unwrap();
    assert_eq!(tls_client.negotiated_alpn.as_deref(), Some("http/1.1"));

    let mut req = build_vless_header(
        test_uuid(),
        "",
        COMMAND_TCP,
        Some(&Destination::from(echo_addr)),
    );
    req.extend_from_slice(b"hello-over-tls");
    tls_client.writer.write_all(&req).await.unwrap();
    tls_client.writer.shutdown().await.unwrap();

    let mut reply = Vec::new();
    tls_client.reader.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"\x00\x00tls-vless:hello-over-tls");

    echo.await.unwrap();
    handle.await.unwrap().unwrap();
}
