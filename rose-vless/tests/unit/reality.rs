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

        let sh = crate::vision::test_tls13_server_hello(0x1301);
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

/// Counts the bytes a metered outbound sees, like the panel agent's traffic hook.
#[derive(Default)]
struct CountingHook {
    up: std::sync::atomic::AtomicU64,
    down: std::sync::atomic::AtomicU64,
}

impl rose_core::TrafficHook for CountingHook {
    fn on_uplink(&self, bytes: u64) {
        self.up
            .fetch_add(bytes, std::sync::atomic::Ordering::SeqCst);
    }
    fn on_downlink(&self, bytes: u64) {
        self.down
            .fetch_add(bytes, std::sync::atomic::Ordering::SeqCst);
    }
}

struct CountingDialer(Arc<CountingHook>);

impl Dialer for CountingDialer {
    fn connect_tcp<'a>(
        &'a self,
        _context: &'a rose_core::SessionContext,
        destination: &'a Endpoint,
    ) -> rose_core::BoxFuture<'a, rose_core::Result<TcpStream>> {
        Box::pin(async move {
            Ok(TcpStream::connect((destination.host.as_str(), destination.port)).await?)
        })
    }

    fn open_session(
        &self,
        _context: &rose_core::SessionContext,
    ) -> rose_core::Result<Option<Arc<dyn rose_core::TrafficHook>>> {
        Ok(Some(Arc::clone(&self.0) as Arc<dyn rose_core::TrafficHook>))
    }
}

fn bulk(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

/// After both directions reach Vision direct copy the server relays them with splice(2):
/// bulk data arrives intact both ways and the metered outbound still counts every byte.
#[tokio::test]
async fn reality_vision_direct_copy_is_spliced_and_metered() {
    const UP: usize = 12 << 20;
    const DOWN: usize = 20 << 20;
    let up_data = bulk(UP, 11);
    let down_data = bulk(DOWN, 13);
    let sh = crate::vision::test_tls13_server_hello(0x1301);
    let sh_len = sh.len();

    let inner_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let inner_addr = inner_listener.local_addr().unwrap();
    let target_down = down_data.clone();
    let inner_server = tokio::spawn(async move {
        let (s, _) = inner_listener.accept().await.unwrap();
        let (mut r, mut w) = s.into_split();
        let mut ch = [0u8; 16];
        r.read_exact(&mut ch).await.unwrap();
        w.write_all(&sh).await.unwrap();
        let mut client_app = [0u8; 13];
        r.read_exact(&mut client_app).await.unwrap();
        assert_eq!(&client_app, b"\x17\x03\x03inner-c2s!");
        w.write_all(b"\x17\x03\x03\x00\x09first-app").await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let writer = tokio::spawn(async move {
            w.write_all(&target_down).await.unwrap();
            w.shutdown().await.unwrap();
        });
        let mut got = Vec::new();
        r.read_to_end(&mut got).await.unwrap();
        writer.await.unwrap();
        got
    });

    let short_id = parse_short_id("55667788").unwrap();
    let reality = RealityConfig::new([0x56; 32], Endpoint::new("127.0.0.1", 9))
        .with_server_names(vec!["vision.example.com".into()])
        .with_short_ids(vec![short_id])
        .with_imitate_dest(false);
    let server_pub = reality.public_key();
    let uuid: Uuid = "bf000d23-0752-40b4-affe-68f7707a9662".parse().unwrap();
    let hook = Arc::new(CountingHook::default());
    let mut config = ServerConfig::new(
        Endpoint::new("127.0.0.1", 0),
        vec![VlessUser::new(uuid).with_flow(FLOW_VISION)],
    )
    .with_reality(reality);
    config.dialer = Some(Arc::new(CountingDialer(Arc::clone(&hook))));
    let server = VlessServer::new(config).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (conn, _) = listener.accept().await.unwrap();
        server.serve_connection(conn).await
    });

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let client_secret = StaticSecret::from([0x8a; 32]);
    let (ch, _) = build_reality_client_hello(
        &server_pub,
        &client_secret,
        "vision.example.com",
        short_id,
        now,
    );
    let tcp = TcpStream::connect(srv_addr).await.unwrap();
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

    let mut head = [0u8; 2 + 16];
    tls_client.reader.read_exact(&mut head).await.unwrap();
    let mut pad_hdr = [0u8; 5];
    tls_client.reader.read_exact(&mut pad_hdr).await.unwrap();
    assert_eq!(pad_hdr[0], COMMAND_PADDING_CONTINUE);
    let skip = u16::from_be_bytes([pad_hdr[1], pad_hdr[2]]) as usize
        + u16::from_be_bytes([pad_hdr[3], pad_hdr[4]]) as usize;
    tls_client
        .reader
        .read_exact(&mut vec![0u8; skip])
        .await
        .unwrap();

    tls_client
        .writer
        .write_all(&[COMMAND_PADDING_DIRECT, 0, 0, 0, 2, 0xbb, 0xcc])
        .await
        .unwrap();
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
    let mut app1 = vec![0u8; clen + plen];
    tls_client.reader.read_exact(&mut app1).await.unwrap();
    assert_eq!(&app1[..clen], b"\x17\x03\x03\x00\x09first-app");
    tls_client.reader.enable_direct_read();

    let spliced_before = rose_core::spliced_bytes_total();
    let mut client_writer = tls_client.writer;
    let mut client_reader = tls_client.reader;
    let client_up = up_data.clone();
    let uploader = tokio::spawn(async move {
        client_writer.write_all(&client_up).await.unwrap();
        client_writer.shutdown().await.unwrap();
        client_writer
    });
    let mut at_client = Vec::new();
    client_reader.read_to_end(&mut at_client).await.unwrap();
    let _keep_open = uploader.await.unwrap();

    let at_target = inner_server.await.unwrap();
    srv.await.unwrap().unwrap();

    assert!(at_target == up_data, "uplink corrupted");
    assert!(at_client == down_data, "downlink corrupted");
    let up_total = (inner_ch.len() + 13 + UP) as u64;
    let down_total = (sh_len + 14 + DOWN) as u64;
    use std::sync::atomic::Ordering::SeqCst;
    assert_eq!(hook.up.load(SeqCst), up_total);
    assert_eq!(hook.down.load(SeqCst), down_total);
    if cfg!(any(target_os = "linux", target_os = "android")) {
        let spliced = rose_core::spliced_bytes_total() - spliced_before;
        assert!(
            spliced >= (UP + DOWN) as u64 * 9 / 10,
            "direct copy was not spliced: {spliced} bytes"
        );
    }
}
