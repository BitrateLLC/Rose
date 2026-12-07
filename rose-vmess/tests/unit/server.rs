use super::*;
use crate::chunk::{ChunkReader, ChunkWriter};
use crate::protocol::tests::{open_aead_response_header, seal_aead_request};
use crate::protocol::{
    COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, OPTION_AUTHENTICATED_LENGTH, OPTION_CHUNK_MASKING,
    OPTION_CHUNK_STREAM, OPTION_GLOBAL_PADDING,
};
use crate::{Security, ServerSigningKey};
use rose_core::{packetaddr, xudp, Destination};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

fn test_uuid() -> Uuid {
    "bf000d23-0752-40b4-affe-68f7707a9661".parse().unwrap()
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn derive_resp_keys(body_key: &[u8; 16], body_iv: &[u8; 16]) -> ([u8; 16], [u8; 16]) {
    let kh = Sha256::digest(body_key);
    let ih = Sha256::digest(body_iv);
    let mut rk = [0u8; 16];
    let mut ri = [0u8; 16];
    rk.copy_from_slice(&kh[..16]);
    ri.copy_from_slice(&ih[..16]);
    (rk, ri)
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

async fn encode_client_chunks(
    security: Security,
    options: u8,
    body_key: &[u8; 16],
    body_iv: [u8; 16],
    chunks: &[&[u8]],
    finish: bool,
) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut w =
            ChunkWriter::new(
                &mut buf, [0u8; 38], security, options, body_key, body_iv, (body_key, body_iv),
            ).unwrap();
        for c in chunks {
            w.write_chunk(c).await.unwrap();
        }
        if finish {
            w.finish().await.unwrap();
        }
    }
    buf[38..].to_vec()
}

#[test]
fn validates_server_config() {
    let listen = Endpoint::new("127.0.0.1", 0);
    assert!(matches!(
        VmessServer::new(ServerConfig::new(listen.clone(), vec![])),
        Err(Error::MissingUsers)
    ));
    let u1 = VmessUser::new(test_uuid());
    let u2 = VmessUser::new(test_uuid());
    assert!(matches!(
        VmessServer::new(ServerConfig::new(listen.clone(), vec![u1, u2])),
        Err(Error::DuplicateUser(_))
    ));

    let empty_cert_tls = TlsConfig {
        certificate_chain: vec![],
        signing_key: ServerSigningKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(&[0x11; 32])),
        alpn: vec![],
        server_names: vec![],
    };
    assert!(matches!(
        VmessServer::new(
            ServerConfig::new(listen, vec![VmessUser::new(test_uuid())]).with_tls(empty_cert_tls)
        ),
        Err(Error::Core(rose_core::Error::InvalidTlsConfig(_)))
    ));
}

#[tokio::test]
async fn relays_tcp_across_ciphers_and_options() {
    let cases = [
        (
            Security::Aes128Gcm,
            OPTION_CHUNK_STREAM | OPTION_CHUNK_MASKING | OPTION_GLOBAL_PADDING,
            [1u8, 0, 0, 1],
        ),
        (
            Security::ChaCha20Poly1305,
            OPTION_CHUNK_STREAM | OPTION_AUTHENTICATED_LENGTH,
            [2u8, 0, 0, 2],
        ),
        (Security::Zero, 0, [3u8, 0, 0, 3]),
    ];

    let server = VmessServer::new(ServerConfig::new(
        Endpoint::new("127.0.0.1", 0),
        vec![VmessUser::new(test_uuid()).with_name("alice")],
    ))
    .unwrap();

    for (sec, opt, rand4) in cases {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let (mut s, _) = echo_listener.accept().await.unwrap();
            let mut data = Vec::new();
            s.read_to_end(&mut data).await.unwrap();
            s.write_all(b"vmess:").await.unwrap();
            s.write_all(&data).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let (mut client, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let handle = tokio::spawn(async move { srv.serve_connection(peer).await });

        let body_key = [0x31; 16];
        let body_iv = [0x42; 16];
        let v_byte = 0x7c;
        let hdr = seal_aead_request(
            test_uuid(),
            now_unix(),
            rand4,
            [0x55; 8],
            body_iv,
            body_key,
            v_byte,
            opt,
            sec,
            COMMAND_TCP,
            Some(&Destination::from(echo_addr)),
        );
        let body = encode_client_chunks(
            sec,
            opt,
            &body_key,
            body_iv,
            &[b"hello-", b"world"],
            true,
        )
        .await;
        client.write_all(&hdr).await.unwrap();
        client.write_all(&body).await.unwrap();
        client.shutdown().await.unwrap();

        let (resp_key, resp_iv) = derive_resp_keys(&body_key, &body_iv);
        let mut resp_hdr_wire = [0u8; 38];
        client.read_exact(&mut resp_hdr_wire).await.unwrap();
        let resp_hdr = open_aead_response_header(&resp_key, &resp_iv, &resp_hdr_wire);
        assert_eq!(resp_hdr[0], v_byte);

        let mut reader = ChunkReader::with_length_key(
            &mut client, sec, opt, &resp_key, resp_iv, &body_key, body_iv,
        )
        .unwrap();
        let mut reply = Vec::new();
        reader.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"vmess:hello-world");

        echo.await.unwrap();
        handle.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn rejects_replayed_auth_id_and_supports_update_users() {
    let server = VmessServer::new(ServerConfig::new(
        Endpoint::new("127.0.0.1", 0),
        vec![VmessUser::new(test_uuid())],
    ))
    .unwrap();

    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (stream, _) = echo_listener.accept().await.unwrap();
        drop(stream);
    });

    let hdr = seal_aead_request(
        test_uuid(),
        now_unix(),
        [0xaa, 0xbb, 0xcc, 0xdd],
        [0x11; 8],
        [0x22; 16],
        [0x33; 16],
        0x01,
        OPTION_CHUNK_STREAM | OPTION_CHUNK_MASKING,
        Security::Aes128Gcm,
        COMMAND_TCP,
        Some(&Destination::from(echo_addr)),
    );

    let (mut c1, p1) = spawn_tcp_pair().await;
    let s1 = server.clone();
    let h1 = tokio::spawn(async move { s1.serve_connection(p1).await });
    c1.write_all(&hdr).await.unwrap();
    c1.shutdown().await.unwrap();
    let mut drain = Vec::new();
    c1.read_to_end(&mut drain).await.unwrap();
    echo.await.unwrap();
    h1.await.unwrap().unwrap();

    let (mut c2, p2) = spawn_tcp_pair().await;
    let s2 = server.clone();
    let h2 = tokio::spawn(async move { s2.serve_connection(p2).await });
    c2.write_all(&hdr).await.unwrap();
    drop(c2);
    assert!(matches!(h2.await.unwrap(), Err(Error::ReplayDetected)));

    // Hot-reload to a new UUID
    let new_uuid = Uuid::from_bytes([0xee; 16]);
    server
        .update_users(vec![VmessUser::new(new_uuid).with_name("bob")])
        .unwrap();
    let echo_listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr2 = echo_listener2.local_addr().unwrap();
    let echo2 = tokio::spawn(async move {
        let (mut s, _) = echo_listener2.accept().await.unwrap();
        let mut d = Vec::new();
        s.read_to_end(&mut d).await.unwrap();
        s.write_all(&d).await.unwrap();
    });
    let (mut c3, p3) = spawn_tcp_pair().await;
    let s3 = server.clone();
    let h3 = tokio::spawn(async move { s3.serve_connection(p3).await });
    let hdr3 = seal_aead_request(
        new_uuid,
        now_unix(),
        [0x12, 0x34, 0x56, 0x78],
        [0x22; 8],
        [0x44; 16],
        [0x55; 16],
        0x09,
        0,
        Security::Zero,
        COMMAND_TCP,
        Some(&Destination::from(echo_addr2)),
    );
    c3.write_all(&hdr3).await.unwrap();
    c3.write_all(b"hot-reload").await.unwrap();
    c3.shutdown().await.unwrap();
    let (rk, ri) = derive_resp_keys(&[0x55; 16], &[0x44; 16]);
    let mut rh = [0u8; 38];
    c3.read_exact(&mut rh).await.unwrap();
    assert_eq!(open_aead_response_header(&rk, &ri, &rh)[0], 0x09);
    let mut out = Vec::new();
    c3.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, b"hot-reload");
    echo2.await.unwrap();
    h3.await.unwrap().unwrap();
}

#[tokio::test]
async fn relays_native_udp_and_packetaddr_and_xudp() {
    let server = VmessServer::new(ServerConfig::new(
        Endpoint::new("127.0.0.1", 0),
        vec![VmessUser::new(test_uuid())],
    ))
    .unwrap();
    let opt = OPTION_CHUNK_STREAM | OPTION_CHUNK_MASKING;
    let sec = Security::Aes128Gcm;

    // 1. Native VMess UDP
    {
        let (udp_addr, udp_worker) = spawn_udp_echo(b"u:").await;
        let (mut client, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let handle = tokio::spawn(async move { srv.serve_connection(peer).await });

        let body_key = [0x11; 16];
        let body_iv = [0x22; 16];
        let hdr = seal_aead_request(
            test_uuid(),
            now_unix(),
            [1, 1, 1, 1],
            [1; 8],
            body_iv,
            body_key,
            0x10,
            opt,
            sec,
            COMMAND_UDP,
            Some(&Destination::from(udp_addr)),
        );
        let body = encode_client_chunks(sec, opt, &body_key, body_iv, &[b"ping"], false).await;
        client.write_all(&hdr).await.unwrap();
        client.write_all(&body).await.unwrap();

        let (rk, ri) = derive_resp_keys(&body_key, &body_iv);
        let mut resp_hdr_wire = [0u8; 38];
        client.read_exact(&mut resp_hdr_wire).await.unwrap();
        assert_eq!(open_aead_response_header(&rk, &ri, &resp_hdr_wire)[0], 0x10);

        let mut reader = ChunkReader::with_length_key(&mut client, sec, opt, &rk, ri, &body_key, body_iv).unwrap();
        assert_eq!(reader.read_chunk().await.unwrap().unwrap(), b"u:ping");

        drop(client);
        udp_worker.await.unwrap();
        handle.await.unwrap().unwrap();
    }

    // 2. Multi-target packetaddr
    {
        let (udp_a, worker_a) = spawn_udp_echo(b"PA:").await;
        let (udp_b, worker_b) = spawn_udp_echo(b"PB:").await;
        let (mut client, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let handle = tokio::spawn(async move { srv.serve_connection(peer).await });

        let body_key = [0x33; 16];
        let body_iv = [0x44; 16];
        let magic = Destination::domain(packetaddr::SEQ_PACKET_MAGIC_ADDRESS, 0);
        let hdr = seal_aead_request(
            test_uuid(),
            now_unix(),
            [2, 2, 2, 2],
            [2; 8],
            body_iv,
            body_key,
            0x20,
            opt,
            sec,
            COMMAND_UDP,
            Some(&magic),
        );
        let mut p1 = Vec::new();
        packetaddr::encode_packet(udp_a, b"one", &mut p1);
        let mut p2 = Vec::new();
        packetaddr::encode_packet(udp_b, b"two", &mut p2);
        let body = encode_client_chunks(sec, opt, &body_key, body_iv, &[&p1, &p2], false).await;
        client.write_all(&hdr).await.unwrap();
        client.write_all(&body).await.unwrap();

        let (rk, ri) = derive_resp_keys(&body_key, &body_iv);
        let mut resp_hdr_wire = [0u8; 38];
        client.read_exact(&mut resp_hdr_wire).await.unwrap();
        assert_eq!(open_aead_response_header(&rk, &ri, &resp_hdr_wire)[0], 0x20);

        let mut reader = ChunkReader::with_length_key(&mut client, sec, opt, &rk, ri, &body_key, body_iv).unwrap();
        let mut got = Vec::new();
        for _ in 0..2 {
            let chunk = reader.read_chunk().await.unwrap().unwrap();
            let (src, data) = packetaddr::decode_packet(&chunk).unwrap();
            got.push((src, data.to_vec()));
        }
        assert!(got.contains(&(udp_a, b"PA:one".to_vec())));
        assert!(got.contains(&(udp_b, b"PB:two".to_vec())));

        drop(client);
        worker_a.await.unwrap();
        worker_b.await.unwrap();
        handle.await.unwrap().unwrap();
    }

    // 3. Multi-target XUDP via serve_stream
    {
        let (udp_a, worker_a) = spawn_udp_echo(b"XA:").await;
        let (udp_b, worker_b) = spawn_udp_echo(b"XB:").await;
        let (mut client, peer) = spawn_tcp_pair().await;
        let (r, w) = peer.into_split();
        let srv = server.clone();
        let handle = tokio::spawn(async move { srv.serve_stream(None, r, w).await });

        let body_key = [0x55; 16];
        let body_iv = [0x66; 16];
        let hdr = seal_aead_request(
            test_uuid(),
            now_unix(),
            [3, 3, 3, 3],
            [3; 8],
            body_iv,
            body_key,
            0x30,
            opt,
            sec,
            COMMAND_MUX,
            None,
        );
        let mut xudp_bytes = Vec::new();
        let gid = [7u8; 8];
        xudp::write_frame(
            &mut xudp_bytes,
            &xudp::Frame {
                session_id: 4,
                status: xudp::SessionStatus::New,
                option: xudp::OPTION_DATA,
                network: Some(xudp::Network::Udp),
                destination: Some(Destination::from(udp_a)),
                global_id: Some(gid),
                payload: b"alpha".to_vec(),
            },
        )
        .await
        .unwrap();
        xudp::write_frame(
            &mut xudp_bytes,
            &xudp::Frame {
                session_id: 4,
                status: xudp::SessionStatus::Keep,
                option: xudp::OPTION_DATA,
                network: Some(xudp::Network::Udp),
                destination: Some(Destination::from(udp_b)),
                global_id: Some(gid),
                payload: b"beta".to_vec(),
            },
        )
        .await
        .unwrap();
        let body =
            encode_client_chunks(sec, opt, &body_key, body_iv, &[&xudp_bytes], false).await;
        client.write_all(&hdr).await.unwrap();
        client.write_all(&body).await.unwrap();

        let (rk, ri) = derive_resp_keys(&body_key, &body_iv);
        let mut resp_hdr_wire = [0u8; 38];
        client.read_exact(&mut resp_hdr_wire).await.unwrap();
        assert_eq!(open_aead_response_header(&rk, &ri, &resp_hdr_wire)[0], 0x30);

        let mut reader = ChunkReader::with_length_key(&mut client, sec, opt, &rk, ri, &body_key, body_iv).unwrap();
        let mut got = Vec::new();
        for _ in 0..2 {
            let f = xudp::read_frame(&mut reader).await.unwrap().unwrap();
            assert_eq!(f.session_id, 4);
            got.push((f.destination.unwrap(), f.payload));
        }
        assert!(got.contains(&(Destination::from(udp_a), b"XA:alpha".to_vec())));
        assert!(got.contains(&(Destination::from(udp_b), b"XB:beta".to_vec())));

        drop(client);
        worker_a.await.unwrap();
        worker_b.await.unwrap();
        handle.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn relays_vmess_over_tls13() {
    let ed_key = ed25519_dalek::SigningKey::from_bytes(&[0x52; 32]);
    let ed_pub = ed_key.verifying_key().to_bytes();
    let tls_cfg = TlsConfig {
        certificate_chain: vec![rose_core::tls::build_test_ed25519_cert(&ed_key)],
        signing_key: ServerSigningKey::Ed25519(ed_key),
        alpn: vec!["h2".into(), "http/1.1".into()],
        server_names: vec!["vmess.example.com".into()],
    };

    let server = VmessServer::new(
        ServerConfig::new(
            Endpoint::new("127.0.0.1", 0),
            vec![VmessUser::new(test_uuid()).with_name("alice")],
        )
        .with_tls(tls_cfg),
    )
    .unwrap();

    // Test both Security::Zero (typical under TLS) and Security::Aes128Gcm over TLS 1.3.
    let cases = [
        (Security::Zero, 0u8, [0x10u8, 0x20, 0x30, 0x40], 0x1301u16),
        (
            Security::Aes128Gcm,
            OPTION_CHUNK_STREAM | OPTION_CHUNK_MASKING,
            [0x50u8, 0x60, 0x70, 0x80],
            0x1303u16,
        ),
    ];

    for (sec, opt, rand4, suite_id) in cases {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let (mut s, _) = echo_listener.accept().await.unwrap();
            let mut data = Vec::new();
            s.read_to_end(&mut data).await.unwrap();
            s.write_all(b"tls-vmess:").await.unwrap();
            s.write_all(&data).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let (client_tcp, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let handle = tokio::spawn(async move { srv.serve_connection(peer).await });

        let secret = x25519_dalek::StaticSecret::from([0x77; 32]);
        let client_pub = x25519_dalek::PublicKey::from(&secret).to_bytes();
        let ch = tls::build_client_hello_handshake(
            &[0x21; 32],
            &[0x43; 32],
            &[suite_id],
            "vmess.example.com",
            &["http/1.1"],
            &client_pub,
        );
        let mut tls_client = tls::client_handshake_for_test(client_tcp, &ch, &secret, Some(&ed_pub))
            .await
            .unwrap();
        assert_eq!(tls_client.negotiated_alpn.as_deref(), Some("http/1.1"));

        let body_key = [0x61; 16];
        let body_iv = [0x72; 16];
        let v_byte = 0x5a;
        let hdr = seal_aead_request(
            test_uuid(),
            now_unix(),
            rand4,
            [0x88; 8],
            body_iv,
            body_key,
            v_byte,
            opt,
            sec,
            COMMAND_TCP,
            Some(&Destination::from(echo_addr)),
        );
        let body = encode_client_chunks(
            sec,
            opt,
            &body_key,
            body_iv,
            &[b"secure-", b"vmess"],
            true,
        )
        .await;
        tls_client.writer.write_all(&hdr).await.unwrap();
        tls_client.writer.write_all(&body).await.unwrap();
        tls_client.writer.shutdown().await.unwrap();

        let (resp_key, resp_iv) = derive_resp_keys(&body_key, &body_iv);
        let mut resp_hdr_wire = [0u8; 38];
        tls_client.reader.read_exact(&mut resp_hdr_wire).await.unwrap();
        let resp_hdr = open_aead_response_header(&resp_key, &resp_iv, &resp_hdr_wire);
        assert_eq!(resp_hdr[0], v_byte);

        let mut reader =
            ChunkReader::new(&mut tls_client.reader, sec, opt, &resp_key, resp_iv).unwrap();
        let mut reply = Vec::new();
        reader.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"tls-vmess:secure-vmess");

        echo.await.unwrap();
        handle.await.unwrap().unwrap();
    }
}
