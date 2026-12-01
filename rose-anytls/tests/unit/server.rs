use super::*;
use crate::protocol::{
    encode_settings, read_frame, write_frame, Frame, CMD_FIN, CMD_HEART_REQUEST,
    CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS, CMD_SETTINGS, CMD_SYN, CMD_SYNACK,
    CMD_UPDATE_PADDING_SCHEME, CMD_WASTE,
};
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use rose_core::address::{encode_socks5_destination, Destination};
use rose_core::tls::{self, ServerSigningKey, TlsConfig};
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn spawn_tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
    (client.unwrap(), server.unwrap().0)
}

async fn spawn_echo_server(prefix: &'static [u8]) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    let mut reply = Vec::with_capacity(prefix.len() + n);
                    reply.extend_from_slice(prefix);
                    reply.extend_from_slice(&buf[..n]);
                    if sock.write_all(&reply).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, handle)
}

fn build_auth_header(password: &str, padding0: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(34 + padding0.len());
    out.extend_from_slice(&hash_password(password));
    out.extend_from_slice(&(padding0.len() as u16).to_be_bytes());
    out.extend_from_slice(padding0);
    out
}

#[test]
fn validates_config_and_padding_scheme() {
    let listen = Endpoint::new("127.0.0.1", 0);
    assert!(matches!(
        AnyTlsServer::new(ServerConfig::new(listen.clone(), vec![])),
        Err(Error::MissingUsers)
    ));
    assert!(matches!(
        AnyTlsServer::new(ServerConfig::new(listen.clone(), vec![AnyTlsUser::new("")])),
        Err(Error::EmptyPassword)
    ));
    assert!(matches!(
        AnyTlsServer::new(ServerConfig::new(
            listen,
            vec![AnyTlsUser::new("dup"), AnyTlsUser::new("dup")]
        )),
        Err(Error::DuplicateUser)
    ));
    assert!(matches!(
        PaddingScheme::new("0=10-20"),
        Err(Error::InvalidPaddingScheme)
    ));
    let scheme = PaddingScheme::default();
    assert_eq!(scheme.md5_hex().len(), 32);
}

#[tokio::test]
async fn anytls_v2_multiplexed_streams_settings_heartbeat_and_update_users() {
    let custom_scheme = PaddingScheme::from_lines(&["stop=4", "0=20-40", "1=100-200"]).unwrap();
    let server = AnyTlsServer::new(
        ServerConfig::new(
            Endpoint::new("127.0.0.1", 0),
            vec![AnyTlsUser::new("pass-1").with_name("alice")],
        )
        .with_padding_scheme(custom_scheme.clone()),
    )
    .unwrap();

    // Wrong password rejected immediately
    {
        let (mut client, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let handle = tokio::spawn(async move { srv.serve_connection(peer).await });
        client
            .write_all(&build_auth_header("wrong-pass", &[0xaa; 16]))
            .await
            .unwrap();
        assert!(matches!(
            handle.await.unwrap(),
            Err(Error::AuthenticationFailed)
        ));
    }

    // Hot-reload user list
    server
        .update_users(vec![AnyTlsUser::new("pass-2").with_name("bob")])
        .unwrap();

    let (echo_a, _ea) = spawn_echo_server(b"A:").await;
    let (echo_b, _eb) = spawn_echo_server(b"B:").await;

    let (mut client, peer) = spawn_tcp_pair().await;
    let srv = server.clone();
    let srv_handle = tokio::spawn(async move { srv.serve_connection(peer).await });

    // 1. Auth with padding0
    client
        .write_all(&build_auth_header("pass-2", &[0x11; 37]))
        .await
        .unwrap();

    // 2. Send cmdSettings (v=2, mismatched padding-md5) + cmdWaste + cmdHeartRequest
    let settings = encode_settings(&[
        ("v", "2"),
        ("client", "rose-test"),
        ("padding-md5", "00000000000000000000000000000000"),
    ]);
    write_frame(&mut client, &Frame::new(CMD_SETTINGS, 0, settings))
        .await
        .unwrap();
    write_frame(
        &mut client,
        &Frame::new(CMD_WASTE, 0, Bytes::from_static(b"junk-padding")),
    )
    .await
    .unwrap();
    write_frame(&mut client, &Frame::new(CMD_HEART_REQUEST, 99, Bytes::new()))
        .await
        .unwrap();
    client.flush().await.unwrap();

    // Expect CMD_SERVER_SETTINGS, CMD_UPDATE_PADDING_SCHEME, CMD_HEART_RESPONSE
    let f1 = read_frame(&mut client).await.unwrap().unwrap();
    assert_eq!(f1.cmd, CMD_SERVER_SETTINGS);
    assert_eq!(f1.data.as_ref(), b"v=2");

    let f2 = read_frame(&mut client).await.unwrap().unwrap();
    assert_eq!(f2.cmd, CMD_UPDATE_PADDING_SCHEME);
    assert_eq!(f2.data.as_ref(), custom_scheme.as_bytes());

    let f3 = read_frame(&mut client).await.unwrap().unwrap();
    assert_eq!(f3.cmd, CMD_HEART_RESPONSE);
    assert_eq!(f3.stream_id, 99);

    // 3. Open two multiplexed streams concurrently (stream 1 -> echo_a, stream 2 -> echo_b)
    let mut dst_a = Vec::new();
    encode_socks5_destination(&Destination::from(echo_a), &mut dst_a).unwrap();
    dst_a.extend_from_slice(b"hello-one");

    let mut dst_b = Vec::new();
    encode_socks5_destination(&Destination::from(echo_b), &mut dst_b).unwrap();
    dst_b.extend_from_slice(b"hello-two");

    write_frame(&mut client, &Frame::new(CMD_SYN, 1, Bytes::new()))
        .await
        .unwrap();
    write_frame(&mut client, &Frame::new(CMD_PSH, 1, dst_a))
        .await
        .unwrap();
    write_frame(&mut client, &Frame::new(CMD_FIN, 1, Bytes::new()))
        .await
        .unwrap();

    write_frame(&mut client, &Frame::new(CMD_SYN, 2, Bytes::new()))
        .await
        .unwrap();
    write_frame(&mut client, &Frame::new(CMD_PSH, 2, dst_b))
        .await
        .unwrap();
    write_frame(&mut client, &Frame::new(CMD_FIN, 2, Bytes::new()))
        .await
        .unwrap();
    client.flush().await.unwrap();

    let mut synack_seen = [false; 3];
    let mut fin_seen = [false; 3];
    let mut data_1 = Vec::new();
    let mut data_2 = Vec::new();

    while !(fin_seen[1] && fin_seen[2]) {
        let frame = read_frame(&mut client).await.unwrap().unwrap();
        let id = frame.stream_id as usize;
        match frame.cmd {
            CMD_SYNACK => {
                assert!(frame.data.is_empty(), "expected empty SYNACK ok");
                synack_seen[id] = true;
            }
            CMD_PSH => {
                if id == 1 {
                    data_1.extend_from_slice(&frame.data);
                } else if id == 2 {
                    data_2.extend_from_slice(&frame.data);
                }
            }
            CMD_FIN => {
                fin_seen[id] = true;
            }
            other => panic!("unexpected cmd: {other}"),
        }
    }

    assert!(synack_seen[1] && synack_seen[2]);
    assert_eq!(data_1, b"A:hello-one");
    assert_eq!(data_2, b"B:hello-two");

    drop(client);
    srv_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn anytls_over_builtin_tls13() {
    let signing_key = SigningKey::from_bytes(&[0x55; 32]);
    let ed_pub = signing_key.verifying_key().to_bytes();
    let tls_cfg = TlsConfig {
        certificate_chain: vec![rose_core::tls::build_test_ed25519_cert(&signing_key)],
        signing_key: ServerSigningKey::Ed25519(signing_key),
        alpn: vec!["h2".into(), "http/1.1".into()],
        server_names: vec!["anytls.example.com".into()],
    };

    let server = AnyTlsServer::new(
        ServerConfig::new(
            Endpoint::new("127.0.0.1", 0),
            vec![AnyTlsUser::new("tls-secret")],
        )
        .with_tls(tls_cfg),
    )
    .unwrap();

    let (echo_addr, _echo) = spawn_echo_server(b"TLS:").await;
    let (client_tcp, peer) = spawn_tcp_pair().await;
    let srv_handle = tokio::spawn(async move { server.serve_connection(peer).await });

    let secret = x25519_dalek::StaticSecret::from([0x33; 32]);
    let pubkey = x25519_dalek::PublicKey::from(&secret).to_bytes();
    let ch = tls::build_client_hello_handshake(
        &[0x10; 32],
        &[0x20; 32],
        &[0x1301],
        "anytls.example.com",
        &["h2", "http/1.1"],
        &pubkey,
    );
    let mut tls_client = tls::client_handshake_for_test(client_tcp, &ch, &secret, Some(&ed_pub))
        .await
        .unwrap();

    tls_client
        .write_all(&build_auth_header("tls-secret", &[0x00; 12]))
        .await
        .unwrap();
    let mut payload = Vec::new();
    encode_socks5_destination(&Destination::from(echo_addr), &mut payload).unwrap();
    payload.extend_from_slice(b"ping-over-tls");

    write_frame(&mut tls_client, &Frame::new(CMD_SYN, 1, Bytes::new()))
        .await
        .unwrap();
    write_frame(&mut tls_client, &Frame::new(CMD_PSH, 1, payload))
        .await
        .unwrap();
    write_frame(&mut tls_client, &Frame::new(CMD_FIN, 1, Bytes::new()))
        .await
        .unwrap();
    tls_client.flush().await.unwrap();

    let mut received = Vec::new();
    loop {
        let frame = read_frame(&mut tls_client).await.unwrap().unwrap();
        match frame.cmd {
            CMD_PSH => received.extend_from_slice(&frame.data),
            CMD_FIN => break,
            _ => {}
        }
    }
    assert_eq!(received, b"TLS:ping-over-tls");

    drop(tls_client);
    srv_handle.await.unwrap().unwrap();
}
