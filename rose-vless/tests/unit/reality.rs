use super::*;
use crate::protocol::{COMMAND_MUX, COMMAND_TCP, PROTOCOL_VERSION};
use crate::vision::{COMMAND_PADDING_CONTINUE, COMMAND_PADDING_DIRECT, FLOW_VISION};
use crate::{ServerConfig, VlessServer, VlessUser};
use rose_core::address::encode_v2ray_destination;
use rose_core::reality::{
    build_reality_client_hello_for_test as build_reality_client_hello, parse_short_id,
    verify_reality_cert_hmac_for_test as verify_reality_cert_hmac, RealityConfig,
};
use rose_core::tls::{client_handshake_for_test, DirectAsyncRead, DirectAsyncWrite};
use rose_core::{xudp, Destination, Uuid};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use x25519_dalek::StaticSecret;

#[tokio::test]
async fn reality_authenticates_vless_client_and_falls_back_on_probe() {
    let fallback_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback_addr = fallback_listener.local_addr().unwrap();
    let fallback_worker = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut s, _) = fallback_listener.accept().await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            s.write_all(b"REAL-SITE:").await.unwrap();
            s.write_all(&buf).await.unwrap();
        }
    });

    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_worker = tokio::spawn(async move {
        let (mut s, _) = echo_listener.accept().await.unwrap();
        let mut data = Vec::new();
        s.read_to_end(&mut data).await.unwrap();
        s.write_all(b"reality-echo:").await.unwrap();
        s.write_all(&data).await.unwrap();
    });

    let short_id = parse_short_id("deadbeef").unwrap();
    let reality = RealityConfig::new([0x21; 32], Endpoint::from(fallback_addr))
        .with_server_names(vec!["www.apple.com".into()])
        .with_short_ids(vec![short_id])
        .with_max_time_diff(Duration::from_secs(60))
        .with_imitate_dest(false);
    let server_pub = reality.public_key();

    let uuid: Uuid = "bf000d23-0752-40b4-affe-68f7707a9661".parse().unwrap();
    let server = VlessServer::new(
        ServerConfig::new(Endpoint::new("127.0.0.1", 0), vec![VlessUser::new(uuid)])
            .with_reality(reality),
    )
    .unwrap();

    // 1. Authenticated REALITY client
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let srv1 = server.clone();
    let h1 = tokio::spawn(async move {
        let (conn, _) = listener.accept().await.unwrap();
        srv1.serve_connection(conn).await
    });

    let tcp = TcpStream::connect(srv_addr).await.unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let client_secret = StaticSecret::from([0x66; 32]);
    let (ch, auth_key) =
        build_reality_client_hello(&server_pub, &client_secret, "www.apple.com", short_id, now);
    let mut tls_client = client_handshake_for_test(tcp, &ch, &client_secret, None)
        .await
        .unwrap();
    let cert_pub = verify_reality_cert_hmac(&tls_client.server_certs[0], &auth_key);
    assert_eq!(cert_pub.len(), 32);

    let mut req = vec![PROTOCOL_VERSION];
    req.extend_from_slice(uuid.as_bytes());
    req.push(0);
    req.push(COMMAND_TCP);
    encode_v2ray_destination(&Destination::from(echo_addr), &mut req).unwrap();
    req.extend_from_slice(b"hello-reality");
    tls_client.writer.write_all(&req).await.unwrap();
    tls_client.writer.flush().await.unwrap();
    tls_client.writer.shutdown().await.unwrap();

    let mut reply = Vec::new();
    tls_client.reader.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"\x00\x00reality-echo:hello-reality");
    echo_worker.await.unwrap();
    h1.await.unwrap().unwrap();

    // 2. Non-TLS probe -> fallback
    let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe_addr = probe_listener.local_addr().unwrap();
    let srv2 = server.clone();
    let h2 = tokio::spawn(async move {
        let (conn, _) = probe_listener.accept().await.unwrap();
        srv2.serve_connection(conn).await
    });

    let mut probe = TcpStream::connect(probe_addr).await.unwrap();
    probe.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    probe.shutdown().await.unwrap();
    let mut probe_reply = Vec::new();
    probe.read_to_end(&mut probe_reply).await.unwrap();
    assert_eq!(probe_reply, b"REAL-SITE:GET / HTTP/1.1\r\n\r\n");
    h2.await.unwrap().unwrap();

    // 3. Wrong ShortId ClientHello -> fallback
    let bad_sid_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_sid_addr = bad_sid_listener.local_addr().unwrap();
    let srv3 = server.clone();
    let h3 = tokio::spawn(async move {
        let (conn, _) = bad_sid_listener.accept().await.unwrap();
        srv3.serve_connection(conn).await
    });

    let mut bad_client = TcpStream::connect(bad_sid_addr).await.unwrap();
    let wrong_sid = parse_short_id("00001111").unwrap();
    let bad_secret = StaticSecret::from([0x77; 32]);
    let (bad_ch, _) =
        build_reality_client_hello(&server_pub, &bad_secret, "www.apple.com", wrong_sid, now);
    let mut bad_wire = Vec::new();
    bad_wire.push(0x16);
    bad_wire.extend_from_slice(&[0x03, 0x03]);
    bad_wire.extend_from_slice(&(bad_ch.len() as u16).to_be_bytes());
    bad_wire.extend_from_slice(&bad_ch);
    bad_client.write_all(&bad_wire).await.unwrap();
    bad_client.shutdown().await.unwrap();

    let mut bad_reply = Vec::new();
    bad_client.read_to_end(&mut bad_reply).await.unwrap();
    let mut expected_fallback = b"REAL-SITE:".to_vec();
    expected_fallback.extend_from_slice(&bad_wire);
    assert_eq!(bad_reply, expected_fallback);

    fallback_worker.await.unwrap();
    h3.await.unwrap().unwrap();
}

#[tokio::test]
async fn reality_with_vision_switches_to_direct_copy_and_allows_xudp() {
    let inner_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let inner_addr = inner_listener.local_addr().unwrap();
    let inner_server = tokio::spawn(async move {
        let (mut s, _) = inner_listener.accept().await.unwrap();

        let mut ch = [0u8; 16];
        s.read_exact(&mut ch).await.unwrap();
        assert_eq!(&ch[..3], &[0x16, 0x03, 0x01]);

        let sh = [
            0x16, 0x03, 0x03, 0x00, 0x0a, 0x02, 0x00, 0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03,
            0x04,
        ];
        s.write_all(&sh).await.unwrap();
        s.flush().await.unwrap();

        let mut client_app = [0u8; 13];
        s.read_exact(&mut client_app).await.unwrap();
        assert_eq!(&client_app, b"\x17\x03\x03inner-c2s!");

        s.write_all(b"\x17\x03\x03\x00\x09first-app").await.unwrap();
        s.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        s.write_all(b"\x17\x03\x03direct-raw").await.unwrap();
        s.flush().await.unwrap();
    });

    let short_id = parse_short_id("11223344").unwrap();
    let reality = RealityConfig::new([0x55; 32], Endpoint::new("127.0.0.1", 9))
        .with_server_names(vec!["vision.example.com".into()])
        .with_short_ids(vec![short_id])
        .with_imitate_dest(false);
    let server_pub = reality.public_key();

    let uuid: Uuid = "bf000d23-0752-40b4-affe-68f7707a9661".parse().unwrap();
    let server = VlessServer::new(
        ServerConfig::new(
            Endpoint::new("127.0.0.1", 0),
            vec![VlessUser::new(uuid).with_flow(FLOW_VISION)],
        )
        .with_reality(reality),
    )
    .unwrap();

    // Part A: REALITY + Vision TCP with Direct Copy
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let srv_tcp = server.clone();
    let h_tcp = tokio::spawn(async move {
        let (conn, _) = listener.accept().await.unwrap();
        srv_tcp.serve_connection(conn).await
    });

    let tcp = TcpStream::connect(srv_addr).await.unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let client_secret = StaticSecret::from([0x88; 32]);
    let (ch, _) = build_reality_client_hello(
        &server_pub,
        &client_secret,
        "vision.example.com",
        short_id,
        now,
    );
    let mut tls_client = client_handshake_for_test(tcp, &ch, &client_secret, None)
        .await
        .unwrap();

    let mut addons = vec![(1 << 3) | 2, FLOW_VISION.len() as u8];
    addons.extend_from_slice(FLOW_VISION.as_bytes());
    let mut req = vec![PROTOCOL_VERSION];
    req.extend_from_slice(uuid.as_bytes());
    req.push(addons.len() as u8);
    req.extend_from_slice(&addons);
    req.push(COMMAND_TCP);
    encode_v2ray_destination(&Destination::from(inner_addr), &mut req).unwrap();

    let inner_ch = [
        0x16, 0x03, 0x01, 0x00, 0x0b, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    req.extend_from_slice(uuid.as_bytes());
    req.push(COMMAND_PADDING_CONTINUE);
    req.extend_from_slice(&(inner_ch.len() as u16).to_be_bytes());
    req.extend_from_slice(&4u16.to_be_bytes());
    req.extend_from_slice(&inner_ch);
    req.extend_from_slice(&[0xaa; 4]);
    tls_client.writer.write_all(&req).await.unwrap();
    tls_client.writer.flush().await.unwrap();

    let mut vless_resp = [0u8; 2];
    tls_client.reader.read_exact(&mut vless_resp).await.unwrap();
    assert_eq!(vless_resp, [0x00, 0x00]);

    let mut resp_uuid = [0u8; 16];
    tls_client.reader.read_exact(&mut resp_uuid).await.unwrap();
    assert_eq!(&resp_uuid, uuid.as_bytes());

    let mut pad_hdr = [0u8; 5];
    tls_client.reader.read_exact(&mut pad_hdr).await.unwrap();
    assert_eq!(pad_hdr[0], COMMAND_PADDING_CONTINUE);
    let clen = u16::from_be_bytes([pad_hdr[1], pad_hdr[2]]) as usize;
    let plen = u16::from_be_bytes([pad_hdr[3], pad_hdr[4]]) as usize;
    let mut content = vec![0u8; clen];
    tls_client.reader.read_exact(&mut content).await.unwrap();
    let mut pad = vec![0u8; plen];
    tls_client.reader.read_exact(&mut pad).await.unwrap();
    assert_eq!(&content[..3], &[0x16, 0x03, 0x03]);

    let direct_block = [COMMAND_PADDING_DIRECT, 0, 0, 0, 2, 0xbb, 0xcc];
    tls_client.writer.write_all(&direct_block).await.unwrap();
    tls_client.writer.flush().await.unwrap();
    tls_client.writer.enable_direct_write();
    tls_client
        .writer
        .write_all(b"\x17\x03\x03inner-c2s!")
        .await
        .unwrap();
    tls_client.writer.flush().await.unwrap();

    tls_client.reader.read_exact(&mut pad_hdr).await.unwrap();
    assert_eq!(pad_hdr[0], COMMAND_PADDING_DIRECT);
    let clen = u16::from_be_bytes([pad_hdr[1], pad_hdr[2]]) as usize;
    let plen = u16::from_be_bytes([pad_hdr[3], pad_hdr[4]]) as usize;
    let mut app1 = vec![0u8; clen];
    tls_client.reader.read_exact(&mut app1).await.unwrap();
    let mut pad = vec![0u8; plen];
    tls_client.reader.read_exact(&mut pad).await.unwrap();
    assert_eq!(app1, b"\x17\x03\x03\x00\x09first-app");

    tls_client.reader.enable_direct_read();
    let mut app2 = [0u8; 13];
    tls_client.reader.read_exact(&mut app2).await.unwrap();
    assert_eq!(&app2, b"\x17\x03\x03direct-raw");

    drop(tls_client);
    inner_server.await.unwrap();
    h_tcp.await.unwrap().unwrap();

    // Part B: Same Vision user sends XUDP with empty flow header
    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp_sock.local_addr().unwrap();
    let udp_worker = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        let (n, peer) = udp_sock.recv_from(&mut buf).await.unwrap();
        let mut out = b"ok:".to_vec();
        out.extend_from_slice(&buf[..n]);
        udp_sock.send_to(&out, peer).await.unwrap();
    });

    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr2 = listener2.local_addr().unwrap();
    let h_udp = tokio::spawn(async move {
        let (conn, _) = listener2.accept().await.unwrap();
        server.serve_connection(conn).await
    });

    let tcp2 = TcpStream::connect(srv_addr2).await.unwrap();
    let client_secret2 = StaticSecret::from([0x99; 32]);
    let (ch2, _) = build_reality_client_hello(
        &server_pub,
        &client_secret2,
        "vision.example.com",
        short_id,
        now,
    );
    let mut tls_client2 = client_handshake_for_test(tcp2, &ch2, &client_secret2, None)
        .await
        .unwrap();

    let mut mux_req = vec![PROTOCOL_VERSION];
    mux_req.extend_from_slice(uuid.as_bytes());
    mux_req.push(0);
    mux_req.push(COMMAND_MUX);
    xudp::write_frame(
        &mut mux_req,
        &xudp::Frame {
            session_id: 1,
            status: xudp::SessionStatus::New,
            option: xudp::OPTION_DATA,
            network: Some(xudp::Network::Udp),
            destination: Some(Destination::from(udp_addr)),
            global_id: Some([1; 8]),
            payload: b"dns".to_vec(),
        },
    )
    .await
    .unwrap();
    tls_client2.writer.write_all(&mux_req).await.unwrap();
    tls_client2.writer.flush().await.unwrap();

    let mut rh = [0u8; 2];
    tls_client2.reader.read_exact(&mut rh).await.unwrap();
    assert_eq!(rh, [0x00, 0x00]);
    let reply_frame = xudp::read_frame(&mut tls_client2.reader)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply_frame.payload, b"ok:dns");

    drop(tls_client2);
    udp_worker.await.unwrap();
    h_udp.await.unwrap().unwrap();
}

#[tokio::test]
async fn reality_with_vision_mux_xudp_pads_and_unpads_both_directions() {
    use crate::vision::COMMAND_PADDING_END;

    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp_sock.local_addr().unwrap();
    let udp_worker = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        let (n, peer) = udp_sock.recv_from(&mut buf).await.unwrap();
        let mut out = b"vis-udp:".to_vec();
        out.extend_from_slice(&buf[..n]);
        udp_sock.send_to(&out, peer).await.unwrap();
    });

    let short_id = parse_short_id("22334455").unwrap();
    let reality = RealityConfig::new([0x59; 32], Endpoint::new("127.0.0.1", 9))
        .with_server_names(vec!["vision-udp.example.com".into()])
        .with_short_ids(vec![short_id])
        .with_imitate_dest(false);
    let server_pub = reality.public_key();

    let uuid: Uuid = "bf000d23-0752-40b4-affe-68f7707a9661".parse().unwrap();
    let server = VlessServer::new(
        ServerConfig::new(
            Endpoint::new("127.0.0.1", 0),
            vec![VlessUser::new(uuid).with_flow(FLOW_VISION)],
        )
        .with_reality(reality),
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let srv_task = tokio::spawn(async move {
        let (conn, _) = listener.accept().await.unwrap();
        server.serve_connection(conn).await
    });

    let tcp = TcpStream::connect(srv_addr).await.unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let client_secret = StaticSecret::from([0x7a; 32]);
    let (ch, _) = build_reality_client_hello(
        &server_pub,
        &client_secret,
        "vision-udp.example.com",
        short_id,
        now,
    );
    let mut tls_client = client_handshake_for_test(tcp, &ch, &client_secret, None)
        .await
        .unwrap();

    // Client sends VLESS COMMAND_MUX with addons.flow = "xtls-rprx-vision",
    // followed by Vision UUID + padded block carrying the XUDP frame!
    let mut addons = vec![(1 << 3) | 2, FLOW_VISION.len() as u8];
    addons.extend_from_slice(FLOW_VISION.as_bytes());
    let mut req = vec![PROTOCOL_VERSION];
    req.extend_from_slice(uuid.as_bytes());
    req.push(addons.len() as u8);
    req.extend_from_slice(&addons);
    req.push(COMMAND_MUX);

    let mut xudp_bytes = Vec::new();
    xudp::write_frame(
        &mut xudp_bytes,
        &xudp::Frame {
            session_id: 1,
            status: xudp::SessionStatus::New,
            option: xudp::OPTION_DATA,
            network: Some(xudp::Network::Udp),
            destination: Some(Destination::from(udp_addr)),
            global_id: Some([0x55; 8]),
            payload: b"quic-443".to_vec(),
        },
    )
    .await
    .unwrap();

    req.extend_from_slice(uuid.as_bytes());
    req.push(COMMAND_PADDING_END);
    req.extend_from_slice(&(xudp_bytes.len() as u16).to_be_bytes());
    req.extend_from_slice(&4u16.to_be_bytes());
    req.extend_from_slice(&xudp_bytes);
    req.extend_from_slice(&[0xdd; 4]);

    tls_client.writer.write_all(&req).await.unwrap();
    tls_client.writer.flush().await.unwrap();

    // Server replies with VLESS response header [0, 0] + Vision-padded XUDP frame.
    let mut rh = [0u8; 2];
    tls_client.reader.read_exact(&mut rh).await.unwrap();
    assert_eq!(rh, [0x00, 0x00]);

    let mut resp_reader =
        crate::vision::VisionReader::new_with_direct(tls_client.reader, crate::vision::VisionState::new(uuid), false);
    let reply_frame = xudp::read_frame(&mut resp_reader).await.unwrap().unwrap();
    assert_eq!(reply_frame.payload, b"vis-udp:quic-443");

    drop(tls_client.writer);
    drop(resp_reader);
    udp_worker.await.unwrap();
    srv_task.await.unwrap().unwrap();
}
