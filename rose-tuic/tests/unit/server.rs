use super::*;
use crate::protocol::{
    decode_packet_body, encode_packet_frame, encode_tuic_address, CMD_AUTHENTICATE, CMD_CONNECT,
    CMD_DISSOCIATE, CMD_HEARTBEAT, CMD_PACKET, TUIC_VERSION,
};
use bytes::{BufMut, Bytes, BytesMut};
use rose_core::quic::build_insecure_client_config_for_test;
use rose_core::tls::ServerSigningKey;
use rose_core::Destination;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, UdpSocket};

fn test_tls_config() -> TlsConfig {
    let ed_key = ed25519_dalek::SigningKey::from_bytes(&[0xa1; 32]);
    TlsConfig {
        certificate_chain: vec![rose_core::tls::build_test_ed25519_cert(&ed_key)],
        signing_key: ServerSigningKey::Ed25519(ed_key),
        alpn: vec!["h3".into()],
        server_names: vec!["tuic.example.com".into()],
    }
}

fn new_client_endpoint() -> QuicEndpoint {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_nonblocking(true).unwrap();
    let mut ep = QuicEndpoint::new(
        build_endpoint_config(),
        None,
        sock,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    let mut transport = TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(65536));
    ep.set_default_client_config(
        build_insecure_client_config_for_test(&["h3"], transport).unwrap(),
    );
    ep
}

#[test]
fn validates_tuic_config() {
    let uuid: Uuid = "11111111-2222-3333-4444-555555555555".parse().unwrap();
    let listen = Endpoint::new("127.0.0.1", 0);
    assert!(matches!(
        TuicServer::new(ServerConfig::new(listen.clone(), vec![], test_tls_config())),
        Err(Error::MissingUsers)
    ));
    assert!(matches!(
        TuicServer::new(ServerConfig::new(
            listen,
            vec![TuicUser::new(uuid, "a"), TuicUser::new(uuid, "b")],
            test_tls_config()
        )),
        Err(Error::DuplicateUser)
    ));
}

#[tokio::test]
async fn tuic_v5_auth_tcp_connect_and_udp_datagram_and_unistream() {
    let uuid: Uuid = "12345678-1234-5678-1234-567812345678".parse().unwrap();
    let server = TuicServer::new(ServerConfig::new(
        Endpoint::new("127.0.0.1", 0),
        vec![TuicUser::new(uuid, "tuic-secret").with_name("alice")],
        test_tls_config(),
    ))
    .unwrap();

    let (ep, server_addr) = server.bind_endpoint().unwrap();
    let srv = server.clone();
    let srv_task = tokio::spawn(async move {
        let _ = srv.serve_endpoint(ep).await;
    });

    // Spawn local TCP echo
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_echo_addr = tcp_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = tcp_listener.accept().await {
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            s.write_all(b"TCP:").await.unwrap();
            s.write_all(&buf).await.unwrap();
        }
    });

    // Spawn local UDP echo
    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_echo_addr = udp_sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        for _ in 0..2 {
            let (n, peer) = udp_sock.recv_from(&mut buf).await.unwrap();
            let mut reply = b"UDP:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            udp_sock.send_to(&reply, peer).await.unwrap();
        }
    });

    let client_ep = new_client_endpoint();
    let conn = client_ep
        .connect(server_addr, "tuic.example.com")
        .unwrap()
        .await
        .unwrap();

    // 1. Authenticate using TLS exporter
    let mut token = [0u8; 32];
    conn.export_keying_material(&mut token, uuid.as_bytes(), b"tuic-secret")
        .unwrap();
    let mut auth_buf = BytesMut::with_capacity(50);
    auth_buf.put_u8(TUIC_VERSION);
    auth_buf.put_u8(CMD_AUTHENTICATE);
    auth_buf.extend_from_slice(uuid.as_bytes());
    auth_buf.extend_from_slice(&token);
    let mut auth_stream = conn.open_uni().await.unwrap();
    auth_stream.write_all(&auth_buf).await.unwrap();
    auth_stream.finish().unwrap();

    // Send Heartbeat
    conn.send_datagram(Bytes::from_static(&[TUIC_VERSION, CMD_HEARTBEAT]))
        .unwrap();

    // 2. TCP Connect (CMD_CONNECT = 0x01)
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let mut req = BytesMut::new();
    req.put_u8(TUIC_VERSION);
    req.put_u8(CMD_CONNECT);
    encode_tuic_address(Some(&Destination::from(tcp_echo_addr)), &mut req).unwrap();
    req.extend_from_slice(b"hello-tuic-tcp");
    send.write_all(&req).await.unwrap();
    send.finish().unwrap();
    let tcp_reply = recv.read_to_end(1024).await.unwrap();
    assert_eq!(tcp_reply, b"TCP:hello-tuic-tcp");

    // 3. UDP over native QUIC Datagram (fragmented into 2 parts!)
    let udp_dest = Destination::from(udp_echo_addr);
    let f0 = encode_packet_frame(10, 1, 2, 0, Some(&udp_dest), b"partA-").unwrap();
    let f1 = encode_packet_frame(10, 1, 2, 1, None, b"partB").unwrap();
    conn.send_datagram(f0).unwrap();
    conn.send_datagram(f1).unwrap();

    let dg_reply = conn.read_datagram().await.unwrap();
    assert_eq!(dg_reply[0], TUIC_VERSION);
    assert_eq!(dg_reply[1], CMD_PACKET);
    let parsed = decode_packet_body(&dg_reply[2..]).unwrap();
    assert_eq!(parsed.assoc_id, 10);
    assert_eq!(parsed.payload.as_ref(), b"UDP:partA-partB");

    // 4. UDP over QUIC UniStream mode
    let uni_pkt = encode_packet_frame(20, 2, 1, 0, Some(&udp_dest), b"uni-udp").unwrap();
    let mut uni_send = conn.open_uni().await.unwrap();
    uni_send.write_all(&uni_pkt).await.unwrap();
    uni_send.finish().unwrap();

    let mut uni_recv = conn.accept_uni().await.unwrap();
    let mut h = [0u8; 2];
    uni_recv.read_exact(&mut h).await.unwrap();
    assert_eq!(h, [TUIC_VERSION, CMD_PACKET]);
    let parsed_uni = read_packet_body(&mut uni_recv).await.unwrap();
    assert_eq!(parsed_uni.assoc_id, 20);
    assert_eq!(parsed_uni.payload.as_ref(), b"UDP:uni-udp");

    // 5. Dissociate session 10
    let mut dissoc = conn.open_uni().await.unwrap();
    dissoc
        .write_all(&[TUIC_VERSION, CMD_DISSOCIATE, 0, 10])
        .await
        .unwrap();
    dissoc.finish().unwrap();

    conn.close(0u32.into(), b"done");
    srv_task.abort();
}
