use super::*;
use crate::protocol::{read_udp_packet, write_udp_packet, COMMAND_TCP, COMMAND_UDP};
use crate::{Destination, ServerSigningKey};
use rose_core::address::encode_socks5_destination;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

async fn spawn_tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
    (client.unwrap(), server.unwrap().0)
}

fn build_trojan_request(password: &str, cmd: u8, dest: &Destination, early: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&hash_password(password));
    out.extend_from_slice(b"\r\n");
    out.push(cmd);
    encode_socks5_destination(dest, &mut out).unwrap();
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(early);
    out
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
        TrojanServer::new(ServerConfig::new(listen.clone(), vec![])),
        Err(Error::MissingUsers)
    ));
    assert!(matches!(
        TrojanServer::new(ServerConfig::new(listen.clone(), vec![TrojanUser::new("")])),
        Err(Error::EmptyPassword)
    ));
    assert!(matches!(
        TrojanServer::new(ServerConfig::new(
            listen,
            vec![TrojanUser::new("dup"), TrojanUser::new("dup")]
        )),
        Err(Error::DuplicateUser)
    ));
}

#[tokio::test]
async fn relays_tcp_and_supports_update_users() {
    let server = TrojanServer::new(ServerConfig::new(
        Endpoint::new("127.0.0.1", 0),
        vec![TrojanUser::new("pass-1").with_name("alice")],
    ))
    .unwrap();

    // Unknown password rejected when no fallback is configured
    let (mut client, peer) = spawn_tcp_pair().await;
    let srv = server.clone();
    let handle = tokio::spawn(async move { srv.serve_connection(peer).await });
    let req = build_trojan_request("wrong", COMMAND_TCP, &Destination::domain("127.0.0.1", 80), b"");
    client.write_all(&req).await.unwrap();
    drop(client);
    assert!(matches!(
        handle.await.unwrap(),
        Err(Error::AuthenticationFailed)
    ));

    // Hot-reload user list
    server
        .update_users(vec![TrojanUser::new("pass-2").with_name("bob")])
        .unwrap();

    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut s, _) = echo_listener.accept().await.unwrap();
        let mut data = Vec::new();
        s.read_to_end(&mut data).await.unwrap();
        s.write_all(b"trojan:").await.unwrap();
        s.write_all(&data).await.unwrap();
        s.shutdown().await.unwrap();
    });

    let (mut client, peer) = spawn_tcp_pair().await;
    let srv = server.clone();
    let handle = tokio::spawn(async move { srv.serve_connection(peer).await });
    let req = build_trojan_request(
        "pass-2",
        COMMAND_TCP,
        &Destination::from(echo_addr),
        b"early-data",
    );
    client.write_all(&req).await.unwrap();
    client.write_all(b"-more").await.unwrap();
    client.shutdown().await.unwrap();

    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"trojan:early-data-more");
    echo.await.unwrap();
    handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn relays_full_cone_multi_target_udp() {
    let (udp_a, worker_a) = spawn_udp_echo(b"A:").await;
    let (udp_b, worker_b) = spawn_udp_echo(b"B:").await;

    let mut cfg = ServerConfig::new(
        Endpoint::new("127.0.0.1", 0),
        vec![TrojanUser::new("udp-secret")],
    );
    cfg.udp_idle_timeout = Duration::from_millis(120);
    let server = TrojanServer::new(cfg).unwrap();

    let (mut client, peer) = spawn_tcp_pair().await;
    let srv = server.clone();
    let handle = tokio::spawn(async move { srv.serve_connection(peer).await });

    let hdr = build_trojan_request("udp-secret", COMMAND_UDP, &Destination::from(udp_a), b"");
    client.write_all(&hdr).await.unwrap();
    write_udp_packet(&mut client, &Destination::from(udp_a), b"one")
        .await
        .unwrap();
    write_udp_packet(&mut client, &Destination::from(udp_b), b"two")
        .await
        .unwrap();
    // Half-close client write side immediately — server MUST still deliver both replies.
    client.shutdown().await.unwrap();

    let mut got = Vec::new();
    for _ in 0..2 {
        let (src, data) = read_udp_packet(&mut client).await.unwrap().unwrap();
        got.push((src, data));
    }
    assert!(got.contains(&(Destination::from(udp_a), b"A:one".to_vec())));
    assert!(got.contains(&(Destination::from(udp_b), b"B:two".to_vec())));

    worker_a.await.unwrap();
    worker_b.await.unwrap();
    // Idle timeout cleanly finishes the session without leaking sockets/tasks.
    handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn handles_fragmented_trojan_handshake_with_fallback_enabled() {
    let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fb_addr = fb_listener.local_addr().unwrap();
    let fb_task = tokio::spawn(async move {
        let (mut s, _) = fb_listener.accept().await.unwrap();
        let mut req = Vec::new();
        s.read_to_end(&mut req).await.unwrap();
        assert_eq!(req, b"GET / HTTP/1.0\r\n\r\n");
        s.write_all(b"HTTP/1.0 200 OK\r\n\r\nfb").await.unwrap();
    });

    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut s, _) = echo_listener.accept().await.unwrap();
        let mut data = Vec::new();
        s.read_to_end(&mut data).await.unwrap();
        s.write_all(b"frag:").await.unwrap();
        s.write_all(&data).await.unwrap();
    });

    let server = TrojanServer::new(
        ServerConfig::new(
            Endpoint::new("127.0.0.1", 0),
            vec![TrojanUser::new("frag-secret")],
        )
        .with_fallback(Fallback::new(Endpoint::from(fb_addr))),
    )
    .unwrap();

    // 1. Valid Trojan header dripped in 8-byte fragments succeeds even with fallback enabled
    let (mut client, peer) = spawn_tcp_pair().await;
    let srv = server.clone();
    let handle = tokio::spawn(async move { srv.serve_connection(peer).await });
    let req = build_trojan_request(
        "frag-secret",
        COMMAND_TCP,
        &Destination::from(echo_addr),
        b"ok-after-split",
    );
    for chunk in req.chunks(8) {
        client.write_all(chunk).await.unwrap();
        client.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"frag:ok-after-split");
    echo.await.unwrap();
    handle.await.unwrap().unwrap();

    // 2. Short 18-byte HTTP/1.0 request short-circuits immediately to fallback
    let (mut client2, peer2) = spawn_tcp_pair().await;
    let handle2 = tokio::spawn(async move { server.serve_connection(peer2).await });
    client2.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
    client2.shutdown().await.unwrap();
    let mut fb_reply = Vec::new();
    client2.read_to_end(&mut fb_reply).await.unwrap();
    assert_eq!(fb_reply, b"HTTP/1.0 200 OK\r\n\r\nfb");
    fb_task.await.unwrap();
    handle2.await.unwrap().unwrap();
}

#[tokio::test]
async fn relays_trojan_and_xray_fallback_over_tls13() {
    let ed_key = ed25519_dalek::SigningKey::from_bytes(&[0x54; 32]);
    let ed_pub = ed_key.verifying_key().to_bytes();
    let tls_cfg = TlsConfig {
        certificate_chain: vec![rose_core::tls::build_test_ed25519_cert(&ed_key)],
        signing_key: ServerSigningKey::Ed25519(ed_key),
        alpn: vec!["h2".into(), "http/1.1".into()],
        server_names: vec!["trojan.example.com".into()],
    };

    // Fallback backend 1: default web server (xver = 1)
    let default_fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let default_fb_addr = default_fb_listener.local_addr().unwrap();
    let default_fb_task = tokio::spawn(async move {
        let (mut s, _) = default_fb_listener.accept().await.unwrap();
        let mut req = Vec::new();
        s.read_to_end(&mut req).await.unwrap();
        assert!(req.starts_with(b"PROXY TCP4 "));
        assert!(req.windows(16).any(|w| w == b"GET / HTTP/1.1\r\n"));
        s.write_all(b"HTTP/1.1 200 OK\r\n\r\ndefault-site").await.unwrap();
    });

    // Fallback backend 2: /ws path backend
    let ws_fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_fb_addr = ws_fb_listener.local_addr().unwrap();
    let ws_fb_task = tokio::spawn(async move {
        let (mut s, _) = ws_fb_listener.accept().await.unwrap();
        let mut req = Vec::new();
        s.read_to_end(&mut req).await.unwrap();
        assert!(req.starts_with(b"GET /ws?id=1 HTTP/1.1\r\n"));
        s.write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\nws-backend")
            .await
            .unwrap();
    });

    // Fallback backend 3: h2 ALPN backend
    let h2_fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2_fb_addr = h2_fb_listener.local_addr().unwrap();
    let h2_fb_task = tokio::spawn(async move {
        let (mut s, _) = h2_fb_listener.accept().await.unwrap();
        let mut req = Vec::new();
        s.read_to_end(&mut req).await.unwrap();
        assert_eq!(req, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        s.write_all(b"h2-fallback-ok").await.unwrap();
    });

    let server = TrojanServer::new(
        ServerConfig::new(
            Endpoint::new("127.0.0.1", 0),
            vec![TrojanUser::new("tls-pass").with_name("alice")],
        )
        .with_tls(tls_cfg)
        .with_fallbacks(vec![
            Fallback::new(Endpoint::from(default_fb_addr)).with_xver(1),
            Fallback::new(Endpoint::from(ws_fb_addr)).with_path("/ws"),
            Fallback::new(Endpoint::from(h2_fb_addr)).with_alpn("h2"),
        ]),
    )
    .unwrap();

    // 1. Valid Trojan TCP over TLS 1.3
    {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let (mut s, _) = echo_listener.accept().await.unwrap();
            let mut d = Vec::new();
            s.read_to_end(&mut d).await.unwrap();
            s.write_all(b"ok:").await.unwrap();
            s.write_all(&d).await.unwrap();
        });

        let (client_tcp, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let handle = tokio::spawn(async move { srv.serve_connection(peer).await });

        let secret = x25519_dalek::StaticSecret::from([0x11; 32]);
        let pubkey = x25519_dalek::PublicKey::from(&secret).to_bytes();
        let ch = tls::build_client_hello_handshake(
            &[0x10; 32],
            &[0x20; 32],
            &[0x1301],
            "trojan.example.com",
            &["http/1.1"],
            &pubkey,
        );
        let mut tls_client = tls::client_handshake_for_test(client_tcp, &ch, &secret, Some(&ed_pub))
            .await
            .unwrap();
        let req = build_trojan_request(
            "tls-pass",
            COMMAND_TCP,
            &Destination::from(echo_addr),
            b"secret-payload",
        );
        tls_client.write_all(&req).await.unwrap();
        tls_client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        tls_client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"ok:secret-payload");
        echo.await.unwrap();
        handle.await.unwrap().unwrap();
    }

    // 2. HTTP /ws path fallback over TLS 1.3
    {
        let (client_tcp, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let handle = tokio::spawn(async move { srv.serve_connection(peer).await });
        let secret = x25519_dalek::StaticSecret::from([0x22; 32]);
        let pubkey = x25519_dalek::PublicKey::from(&secret).to_bytes();
        let ch = tls::build_client_hello_handshake(
            &[0x30; 32],
            &[0x40; 32],
            &[0x1301],
            "trojan.example.com",
            &["http/1.1"],
            &pubkey,
        );
        let mut tls_client = tls::client_handshake_for_test(client_tcp, &ch, &secret, Some(&ed_pub))
            .await
            .unwrap();
        tls_client
            .write_all(b"GET /ws?id=1 HTTP/1.1\r\nHost: trojan.example.com\r\n\r\n")
            .await
            .unwrap();
        tls_client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        tls_client.read_to_end(&mut reply).await.unwrap();
        assert!(reply.ends_with(b"ws-backend"));
        ws_fb_task.await.unwrap();
        handle.await.unwrap().unwrap();
    }

    // 3. Default HTTP / fallback with PROXY protocol v1
    {
        let (client_tcp, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let handle = tokio::spawn(async move { srv.serve_connection(peer).await });
        let secret = x25519_dalek::StaticSecret::from([0x33; 32]);
        let pubkey = x25519_dalek::PublicKey::from(&secret).to_bytes();
        let ch = tls::build_client_hello_handshake(
            &[0x50; 32],
            &[0x60; 32],
            &[0x1301],
            "trojan.example.com",
            &["http/1.1"],
            &pubkey,
        );
        let mut tls_client = tls::client_handshake_for_test(client_tcp, &ch, &secret, Some(&ed_pub))
            .await
            .unwrap();
        tls_client
            .write_all(b"GET / HTTP/1.1\r\nHost: trojan.example.com\r\n\r\n")
            .await
            .unwrap();
        tls_client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        tls_client.read_to_end(&mut reply).await.unwrap();
        assert!(reply.ends_with(b"default-site"));
        default_fb_task.await.unwrap();
        handle.await.unwrap().unwrap();
    }

    // 4. ALPN h2 fallback
    {
        let (client_tcp, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let handle = tokio::spawn(async move { srv.serve_connection(peer).await });
        let secret = x25519_dalek::StaticSecret::from([0x44; 32]);
        let pubkey = x25519_dalek::PublicKey::from(&secret).to_bytes();
        let ch = tls::build_client_hello_handshake(
            &[0x70; 32],
            &[0x80; 32],
            &[0x1301],
            "trojan.example.com",
            &["h2", "http/1.1"],
            &pubkey,
        );
        let mut tls_client = tls::client_handshake_for_test(client_tcp, &ch, &secret, Some(&ed_pub))
            .await
            .unwrap();
        assert_eq!(tls_client.negotiated_alpn.as_deref(), Some("h2"));
        tls_client
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();
        tls_client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        tls_client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"h2-fallback-ok");
        h2_fb_task.await.unwrap();
        handle.await.unwrap().unwrap();
    }
}
