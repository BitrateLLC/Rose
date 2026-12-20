use super::*;
use crate::crypto::{
    derive_aead_subkey, derive_ss2022_identity_subkey, derive_ss2022_session_subkey,
    derive_ss2022_user_psk_hash, evp_bytes_to_key, increment_nonce_le, xchacha_decrypt,
    xchacha_encrypt, AeadCipher, AesBlockCipher, AEAD_TAG_LEN, AES_BLOCK_LEN, NONCE_LEN,
    XCHACHA_NONCE_LEN,
};
use rose_core::address::{decode_socks5_destination, encode_socks5_destination};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn encode_base64_std(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

async fn spawn_tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
    (client.unwrap(), server.unwrap().0)
}

async fn spawn_tcp_echo(prefix: &'static [u8]) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut data = Vec::new();
        s.read_to_end(&mut data).await.unwrap();
        s.write_all(prefix).await.unwrap();
        s.write_all(&data).await.unwrap();
        s.shutdown().await.unwrap();
    });
    (addr, handle)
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

#[allow(clippy::too_many_arguments)]
fn build_ss2022_tcp_request(
    method: Method,
    master_psk: &[u8],
    user_psk: Option<&[u8]>,
    salt: &[u8],
    dest: &Destination,
    padding_len: usize,
    early_data: &[u8],
    extra_chunks: &[&[u8]],
) -> Vec<u8> {
    let mut wire = Vec::new();
    wire.extend_from_slice(salt);
    let active_psk = if let Some(upsk) = user_psk {
        let id_subkey = derive_ss2022_identity_subkey(master_psk, salt, method.key_len());
        let block = AesBlockCipher::new(&id_subkey).unwrap();
        let mut eih = derive_ss2022_user_psk_hash(upsk);
        block.encrypt_block(&mut eih);
        wire.extend_from_slice(&eih);
        upsk
    } else {
        master_psk
    };

    let subkey = derive_ss2022_session_subkey(active_psk, salt, method.key_len());
    let cipher = AeadCipher::new(method, &subkey).unwrap();
    let mut nonce = [0u8; NONCE_LEN];

    let mut var_plain = Vec::new();
    encode_socks5_destination(dest, &mut var_plain).unwrap();
    var_plain.extend_from_slice(&(padding_len as u16).to_be_bytes());
    var_plain.resize(var_plain.len() + padding_len, 0u8);
    var_plain.extend_from_slice(early_data);

    let mut fixed_plain = Vec::new();
    fixed_plain.push(0); // HeaderTypeClient
    fixed_plain.extend_from_slice(&now_secs().to_be_bytes());
    fixed_plain.extend_from_slice(&(var_plain.len() as u16).to_be_bytes());
    cipher.encrypt_in_place(&nonce, &mut fixed_plain).unwrap();
    increment_nonce_le(&mut nonce);
    wire.extend_from_slice(&fixed_plain);

    cipher.encrypt_in_place(&nonce, &mut var_plain).unwrap();
    increment_nonce_le(&mut nonce);
    wire.extend_from_slice(&var_plain);

    for chunk in extra_chunks {
        let mut len_buf = (chunk.len() as u16).to_be_bytes().to_vec();
        cipher.encrypt_in_place(&nonce, &mut len_buf).unwrap();
        increment_nonce_le(&mut nonce);
        let mut body = chunk.to_vec();
        cipher.encrypt_in_place(&nonce, &mut body).unwrap();
        increment_nonce_le(&mut nonce);
        wire.extend_from_slice(&len_buf);
        wire.extend_from_slice(&body);
    }
    wire
}

async fn read_ss2022_tcp_response(
    client: &mut TcpStream,
    method: Method,
    psk: &[u8],
    expected_client_salt: &[u8],
) -> Vec<u8> {
    let salt_len = method.salt_len();
    let mut server_salt = vec![0u8; salt_len];
    client.read_exact(&mut server_salt).await.unwrap();
    let subkey = derive_ss2022_session_subkey(psk, &server_salt, method.key_len());
    let cipher = AeadCipher::new(method, &subkey).unwrap();
    let mut nonce = [0u8; NONCE_LEN];

    let mut fixed = vec![0u8; 1 + 8 + salt_len + 2 + AEAD_TAG_LEN];
    client.read_exact(&mut fixed).await.unwrap();
    cipher.decrypt_in_place(&nonce, &mut fixed).unwrap();
    increment_nonce_le(&mut nonce);

    assert_eq!(fixed[0], 1); // HeaderTypeServer
    assert_eq!(&fixed[9..9 + salt_len], expected_client_salt);
    let init_len = u16::from_be_bytes([fixed[9 + salt_len], fixed[10 + salt_len]]) as usize;

    let mut out = Vec::new();
    if init_len > 0 {
        let mut init_buf = vec![0u8; init_len + AEAD_TAG_LEN];
        client.read_exact(&mut init_buf).await.unwrap();
        cipher.decrypt_in_place(&nonce, &mut init_buf).unwrap();
        increment_nonce_le(&mut nonce);
        out.extend_from_slice(&init_buf);
    }

    loop {
        let mut len_buf = vec![0u8; 2 + AEAD_TAG_LEN];
        match client.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => panic!("unexpected read error: {e}"),
        }
        cipher.decrypt_in_place(&nonce, &mut len_buf).unwrap();
        increment_nonce_le(&mut nonce);
        let clen = u16::from_be_bytes([len_buf[0], len_buf[1]]) as usize;
        let mut body = vec![0u8; clen + AEAD_TAG_LEN];
        client.read_exact(&mut body).await.unwrap();
        cipher.decrypt_in_place(&nonce, &mut body).unwrap();
        increment_nonce_le(&mut nonce);
        out.extend_from_slice(&body);
    }
    out
}

fn build_ss2022_client_udp_packet(
    method: Method,
    master_psk: &[u8],
    user_psk: Option<&[u8]>,
    session_id: u64,
    packet_id: u64,
    dest: &Destination,
    payload: &[u8],
) -> Vec<u8> {
    if method.is_chacha() {
        let nonce = [0x99u8; XCHACHA_NONCE_LEN];
        let mut plain = Vec::new();
        plain.extend_from_slice(&session_id.to_be_bytes());
        plain.extend_from_slice(&packet_id.to_be_bytes());
        plain.push(0);
        plain.extend_from_slice(&now_secs().to_be_bytes());
        plain.extend_from_slice(&0u16.to_be_bytes());
        encode_socks5_destination(dest, &mut plain).unwrap();
        plain.extend_from_slice(payload);
        xchacha_encrypt(master_psk, &nonce, &mut plain).unwrap();
        let mut out = nonce.to_vec();
        out.extend_from_slice(&plain);
        return out;
    }

    let mut raw_header = [0u8; AES_BLOCK_LEN];
    raw_header[..8].copy_from_slice(&session_id.to_be_bytes());
    raw_header[8..16].copy_from_slice(&packet_id.to_be_bytes());

    let master_block = AesBlockCipher::new(master_psk).unwrap();
    let mut enc_header = raw_header;
    master_block.encrypt_block(&mut enc_header);

    let mut out = enc_header.to_vec();
    let active_psk = if let Some(upsk) = user_psk {
        let mut eih = derive_ss2022_user_psk_hash(upsk);
        for i in 0..AES_BLOCK_LEN {
            eih[i] ^= raw_header[i];
        }
        master_block.encrypt_block(&mut eih);
        out.extend_from_slice(&eih);
        upsk
    } else {
        master_psk
    };

    let body_key = derive_ss2022_session_subkey(active_psk, &raw_header[..8], method.key_len());
    let body_aead = AeadCipher::new(method, &body_key).unwrap();
    let body_nonce: [u8; NONCE_LEN] = raw_header[4..16].try_into().unwrap();
    let mut body = Vec::new();
    body.push(0);
    body.extend_from_slice(&now_secs().to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    encode_socks5_destination(dest, &mut body).unwrap();
    body.extend_from_slice(payload);
    body_aead.encrypt_in_place(&body_nonce, &mut body).unwrap();
    out.extend_from_slice(&body);
    out
}

fn decode_ss2022_server_udp_packet(
    method: Method,
    user_psk: &[u8],
    expected_client_sid: u64,
    packet: &[u8],
) -> (Destination, Vec<u8>) {
    if method.is_chacha() {
        let nonce: [u8; XCHACHA_NONCE_LEN] = packet[..XCHACHA_NONCE_LEN].try_into().unwrap();
        let mut plain = packet[XCHACHA_NONCE_LEN..].to_vec();
        xchacha_decrypt(user_psk, &nonce, &mut plain).unwrap();
        assert_eq!(plain[16], 1);
        let client_sid = u64::from_be_bytes(plain[25..33].try_into().unwrap());
        assert_eq!(client_sid, expected_client_sid);
        let pad_len = u16::from_be_bytes([plain[33], plain[34]]) as usize;
        let (dest, rest) = decode_socks5_destination(&plain[35 + pad_len..]).unwrap();
        return (dest, rest.to_vec());
    }

    let block = AesBlockCipher::new(user_psk).unwrap();
    let mut raw_header = [0u8; AES_BLOCK_LEN];
    raw_header.copy_from_slice(&packet[..AES_BLOCK_LEN]);
    block.decrypt_block(&mut raw_header);

    let body_key = derive_ss2022_session_subkey(user_psk, &raw_header[..8], method.key_len());
    let body_aead = AeadCipher::new(method, &body_key).unwrap();
    let body_nonce: [u8; NONCE_LEN] = raw_header[4..16].try_into().unwrap();
    let mut body = packet[AES_BLOCK_LEN..].to_vec();
    body_aead.decrypt_in_place(&body_nonce, &mut body).unwrap();
    assert_eq!(body[0], 1);
    let client_sid = u64::from_be_bytes(body[9..17].try_into().unwrap());
    assert_eq!(client_sid, expected_client_sid);
    let pad_len = u16::from_be_bytes([body[17], body[18]]) as usize;
    let (dest, rest) = decode_socks5_destination(&body[19 + pad_len..]).unwrap();
    (dest, rest.to_vec())
}

#[test]
fn validates_server_config() {
    let listen = Endpoint::new("127.0.0.1", 0);
    assert!(matches!(
        ShadowsocksServer::new(ServerConfig::new(listen.clone(), Method::Aes128Gcm, "")),
        Err(Error::InvalidKey(_))
    ));
    assert!(matches!(
        ShadowsocksServer::new(ServerConfig::new(
            listen.clone(),
            Method::Blake3Aes128Gcm,
            "too-short"
        )),
        Err(Error::InvalidKey(_))
    ));
    assert!(matches!(
        ShadowsocksServer::new(
            ServerConfig::new(
                listen.clone(),
                Method::Blake3ChaCha20Poly1305,
                encode_base64_std(&[1u8; 32]),
            )
            .with_users(vec![ShadowsocksUser::new(encode_base64_std(&[2u8; 32]))])
        ),
        Err(Error::MultiUserNotSupported)
    ));
    assert!(matches!(
        ShadowsocksServer::new(
            ServerConfig::new(
                listen,
                Method::Blake3Aes128Gcm,
                encode_base64_std(&[1u8; 16]),
            )
            .with_users(vec![
                ShadowsocksUser::new(encode_base64_std(&[2u8; 16])),
                ShadowsocksUser::new(encode_base64_std(&[2u8; 16])),
            ])
        ),
        Err(Error::DuplicateUser)
    ));
}

#[tokio::test]
async fn relays_classic_aead_tcp_and_udp_across_all_methods() {
    for method in [
        Method::Aes128Gcm,
        Method::Aes256Gcm,
        Method::ChaCha20IetfPoly1305,
    ] {
        let password = "classic-ss-password";
        let master_key = evp_bytes_to_key(password.as_bytes(), method.key_len());
        let server = ShadowsocksServer::new(ServerConfig::new(
            Endpoint::new("127.0.0.1", 0),
            method,
            password,
        ))
        .unwrap();

        // 1. TCP relay + salt replay rejection
        let (echo_addr, echo) = spawn_tcp_echo(b"ss-aead:").await;
        let salt = vec![0x41u8; method.salt_len()];
        let subkey = derive_aead_subkey(&master_key, &salt, method.key_len());
        let cipher = AeadCipher::new(method, &subkey).unwrap();
        let mut nonce = [0u8; NONCE_LEN];

        let mut req_plain = Vec::new();
        encode_socks5_destination(&Destination::from(echo_addr), &mut req_plain).unwrap();
        req_plain.extend_from_slice(b"hello-classic");
        let mut len_buf = (req_plain.len() as u16).to_be_bytes().to_vec();
        cipher.encrypt_in_place(&nonce, &mut len_buf).unwrap();
        increment_nonce_le(&mut nonce);
        cipher.encrypt_in_place(&nonce, &mut req_plain).unwrap();
        let mut wire = salt.clone();
        wire.extend_from_slice(&len_buf);
        wire.extend_from_slice(&req_plain);

        let (mut client, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let handle = tokio::spawn(async move { srv.serve_tcp_connection(peer).await });
        client.write_all(&wire).await.unwrap();
        client.shutdown().await.unwrap();

        let mut resp_salt = vec![0u8; method.salt_len()];
        client.read_exact(&mut resp_salt).await.unwrap();
        let resp_subkey = derive_aead_subkey(&master_key, &resp_salt, method.key_len());
        let resp_cipher = AeadCipher::new(method, &resp_subkey).unwrap();
        let mut resp_reader = aead::AeadStreamReader::new(client, resp_cipher);
        let mut reply = Vec::new();
        resp_reader.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"ss-aead:hello-classic");
        echo.await.unwrap();
        handle.await.unwrap().unwrap();

        // Replaying the same salt is rejected
        let (mut c2, p2) = spawn_tcp_pair().await;
        let srv2 = server.clone();
        let h2 = tokio::spawn(async move { srv2.serve_tcp_connection(p2).await });
        c2.write_all(&wire).await.unwrap();
        drop(c2);
        assert!(matches!(h2.await.unwrap(), Err(Error::ReplayDetected)));

        // 2. Native UDP relay
        let (udp_echo_addr, udp_echo) = spawn_udp_echo(b"u-aead:").await;
        let ss_udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ss_udp_addr = ss_udp_sock.local_addr().unwrap();
        let srv_udp = server.clone();
        let udp_task = tokio::spawn(async move { srv_udp.serve_udp_socket(ss_udp_sock).await });

        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pkt = aead::encode_udp_packet(
            method,
            &master_key,
            &Destination::from(udp_echo_addr),
            b"ping-aead",
        )
        .unwrap();
        client_udp.send_to(&pkt, ss_udp_addr).await.unwrap();
        let mut rbuf = [0u8; 2048];
        let (n, _) = client_udp.recv_from(&mut rbuf).await.unwrap();
        let (src, payload) = aead::decode_udp_packet(method, &master_key, &rbuf[..n]).unwrap();
        assert_eq!(src, Destination::from(udp_echo_addr));
        assert_eq!(payload, b"u-aead:ping-aead");

        udp_echo.await.unwrap();
        udp_task.abort();
    }
}

#[tokio::test]
async fn relays_ss2022_tcp_and_udp_single_user_across_all_methods() {
    for method in [
        Method::Blake3Aes128Gcm,
        Method::Blake3Aes256Gcm,
        Method::Blake3ChaCha20Poly1305,
    ] {
        let psk = vec![0x37u8; method.key_len()];
        let server = ShadowsocksServer::new(ServerConfig::new(
            Endpoint::new("127.0.0.1", 0),
            method,
            encode_base64_std(&psk),
        ))
        .unwrap();

        // 1. TCP relay + salt replay rejection
        let (echo_addr, echo) = spawn_tcp_echo(b"ss2022:").await;
        let salt = vec![0x7au8; method.salt_len()];
        let wire = build_ss2022_tcp_request(
            method,
            &psk,
            None,
            &salt,
            &Destination::from(echo_addr),
            16,
            b"early-",
            &[b"chunk"],
        );

        let (mut client, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let handle = tokio::spawn(async move { srv.serve_tcp_connection(peer).await });
        client.write_all(&wire).await.unwrap();
        client.shutdown().await.unwrap();

        let reply = read_ss2022_tcp_response(&mut client, method, &psk, &salt).await;
        assert_eq!(reply, b"ss2022:early-chunk");
        echo.await.unwrap();
        handle.await.unwrap().unwrap();

        // Replayed salt rejected
        let (mut c2, p2) = spawn_tcp_pair().await;
        let srv2 = server.clone();
        let h2 = tokio::spawn(async move { srv2.serve_tcp_connection(p2).await });
        c2.write_all(&wire).await.unwrap();
        drop(c2);
        assert!(matches!(h2.await.unwrap(), Err(Error::ReplayDetected)));

        // 2. Native UDP relay + duplicate packet_id replay protection
        let (udp_echo_addr, udp_echo) = spawn_udp_echo(b"u2022:").await;
        let ss_udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ss_udp_addr = ss_udp_sock.local_addr().unwrap();
        let srv_udp = server.clone();
        let udp_task = tokio::spawn(async move { srv_udp.serve_udp_socket(ss_udp_sock).await });

        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sid = 0x1122_3344_5566_7788u64;
        let pkt = build_ss2022_client_udp_packet(
            method,
            &psk,
            None,
            sid,
            1,
            &Destination::from(udp_echo_addr),
            b"ping-2022",
        );
        client_udp.send_to(&pkt, ss_udp_addr).await.unwrap();
        let mut rbuf = [0u8; 2048];
        let (n, _) = client_udp.recv_from(&mut rbuf).await.unwrap();
        let (src, payload) = decode_ss2022_server_udp_packet(method, &psk, sid, &rbuf[..n]);
        assert_eq!(src, Destination::from(udp_echo_addr));
        assert_eq!(payload, b"u2022:ping-2022");

        // Replaying packet_id=1 must be dropped (timeout waiting for response)
        client_udp.send_to(&pkt, ss_udp_addr).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(80), client_udp.recv_from(&mut rbuf))
                .await
                .is_err()
        );

        udp_echo.await.unwrap();
        udp_task.abort();
    }
}

#[tokio::test]
async fn relays_ss2022_multi_user_eih_tcp_udp_and_update_users() {
    for method in [Method::Blake3Aes128Gcm, Method::Blake3Aes256Gcm] {
        let master_psk = vec![0x10u8; method.key_len()];
        let alice_psk = vec![0x20u8; method.key_len()];
        let bob_psk = vec![0x30u8; method.key_len()];

        let server = ShadowsocksServer::new(
            ServerConfig::new(
                Endpoint::new("127.0.0.1", 0),
                method,
                encode_base64_std(&master_psk),
            )
            .with_users(vec![
                ShadowsocksUser::new(encode_base64_std(&alice_psk)).with_name("alice"),
            ]),
        )
        .unwrap();

        // Unknown user bob is rejected before hot-reload
        let (mut c0, p0) = spawn_tcp_pair().await;
        let srv0 = server.clone();
        let h0 = tokio::spawn(async move { srv0.serve_tcp_connection(p0).await });
        let bob_wire = build_ss2022_tcp_request(
            method,
            &master_psk,
            Some(&bob_psk),
            &vec![0x01u8; method.salt_len()],
            &Destination::domain("127.0.0.1", 80),
            8,
            b"denied",
            &[],
        );
        c0.write_all(&bob_wire).await.unwrap();
        drop(c0);
        assert!(matches!(h0.await.unwrap(), Err(Error::AuthenticationFailed)));

        // Hot-reload to bob
        server
            .update_users(vec![
                ShadowsocksUser::new(encode_base64_std(&bob_psk)).with_name("bob"),
            ])
            .unwrap();

        // TCP with bob succeeds
        let (echo_addr, echo) = spawn_tcp_echo(b"eih:").await;
        let salt = vec![0x02u8; method.salt_len()];
        let wire = build_ss2022_tcp_request(
            method,
            &master_psk,
            Some(&bob_psk),
            &salt,
            &Destination::from(echo_addr),
            12,
            b"multi-user",
            &[],
        );
        let (mut client, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let handle = tokio::spawn(async move { srv.serve_tcp_connection(peer).await });
        client.write_all(&wire).await.unwrap();
        client.shutdown().await.unwrap();
        let reply = read_ss2022_tcp_response(&mut client, method, &bob_psk, &salt).await;
        assert_eq!(reply, b"eih:multi-user");
        echo.await.unwrap();
        handle.await.unwrap().unwrap();

        // UDP with bob EIH succeeds
        let (udp_echo_addr, udp_echo) = spawn_udp_echo(b"eih-u:").await;
        let ss_udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ss_udp_addr = ss_udp_sock.local_addr().unwrap();
        let srv_udp = server.clone();
        let udp_task = tokio::spawn(async move { srv_udp.serve_udp_socket(ss_udp_sock).await });

        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sid = 0xfeed_face_cafe_babeu64;
        let pkt = build_ss2022_client_udp_packet(
            method,
            &master_psk,
            Some(&bob_psk),
            sid,
            0,
            &Destination::from(udp_echo_addr),
            b"udp-bob",
        );
        client_udp.send_to(&pkt, ss_udp_addr).await.unwrap();
        let mut rbuf = [0u8; 2048];
        let (n, _) = client_udp.recv_from(&mut rbuf).await.unwrap();
        let (src, payload) = decode_ss2022_server_udp_packet(method, &bob_psk, sid, &rbuf[..n]);
        assert_eq!(src, Destination::from(udp_echo_addr));
        assert_eq!(payload, b"eih-u:udp-bob");

        udp_echo.await.unwrap();
        udp_task.abort();
    }
}

#[tokio::test]
async fn security_regressions_unauth_udp_dos_user_lock_salt_pollution_and_length_bits() {
    // 1. Classic AEAD: unauthenticated garbage must NOT pollute salt filter, and
    //    length > 0x3fff (high 2 bits set) must be rejected.
    {
        let method = Method::Aes128Gcm;
        let password = "aead-sec-password";
        let master_key = evp_bytes_to_key(password.as_bytes(), method.key_len());
        let server = ShadowsocksServer::new(ServerConfig::new(
            Endpoint::new("127.0.0.1", 0),
            method,
            password,
        ))
        .unwrap();

        let shared_salt = vec![0x99u8; 16];
        // Unauthenticated garbage with shared_salt fails AEAD and must NOT record salt
        let (mut c_bad, p_bad) = spawn_tcp_pair().await;
        let srv_bad = server.clone();
        let h_bad = tokio::spawn(async move { srv_bad.serve_tcp_connection(p_bad).await });
        let mut garbage = shared_salt.clone();
        garbage.extend_from_slice(&[0xffu8; 40]);
        c_bad.write_all(&garbage).await.unwrap();
        drop(c_bad);
        assert!(h_bad.await.unwrap().is_err());

        // Legitimate client using the same salt must STILL succeed (no pollution!)
        let (echo_addr, echo) = spawn_tcp_echo(b"clean:").await;
        let subkey = derive_aead_subkey(&master_key, &shared_salt, 16);
        let cipher = AeadCipher::new(method, &subkey).unwrap();
        let mut nonce = [0u8; NONCE_LEN];
        let mut req_plain = Vec::new();
        encode_socks5_destination(&Destination::from(echo_addr), &mut req_plain).unwrap();
        req_plain.extend_from_slice(b"ok");
        let mut len_buf = (req_plain.len() as u16).to_be_bytes().to_vec();
        cipher.encrypt_in_place(&nonce, &mut len_buf).unwrap();
        increment_nonce_le(&mut nonce);
        cipher.encrypt_in_place(&nonce, &mut req_plain).unwrap();
        let mut wire = shared_salt.clone();
        wire.extend_from_slice(&len_buf);
        wire.extend_from_slice(&req_plain);

        let (mut c_ok, p_ok) = spawn_tcp_pair().await;
        let srv_ok = server.clone();
        let h_ok = tokio::spawn(async move { srv_ok.serve_tcp_connection(p_ok).await });
        c_ok.write_all(&wire).await.unwrap();
        c_ok.shutdown().await.unwrap();
        let mut resp_salt = [0u8; 16];
        c_ok.read_exact(&mut resp_salt).await.unwrap();
        let resp_sub = derive_aead_subkey(&master_key, &resp_salt, 16);
        let mut reader =
            aead::AeadStreamReader::new(c_ok, AeadCipher::new(method, &resp_sub).unwrap());
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"clean:ok");
        echo.await.unwrap();
        h_ok.await.unwrap().unwrap();

        // High 2 bits set in chunk length (0x4005) must fail strictly
        let bad_salt = vec![0x88u8; 16];
        let bad_sub = derive_aead_subkey(&master_key, &bad_salt, 16);
        let bad_cipher = AeadCipher::new(method, &bad_sub).unwrap();
        let mut bad_len = 0x4005u16.to_be_bytes().to_vec();
        bad_cipher
            .encrypt_in_place(&[0u8; NONCE_LEN], &mut bad_len)
            .unwrap();
        let mut bad_wire = bad_salt;
        bad_wire.extend_from_slice(&bad_len);
        bad_wire.extend_from_slice(&[0u8; 21]);
        let (mut c_hi, p_hi) = spawn_tcp_pair().await;
        let h_hi = tokio::spawn(async move { server.serve_tcp_connection(p_hi).await });
        c_hi.write_all(&bad_wire).await.unwrap();
        drop(c_hi);
        assert!(h_hi.await.unwrap().is_err());
    }

    // 2. SS-2022 UDP: unauthenticated garbage must NOT create sessions (no OOM DoS),
    //    multi-user session locks user_psk, and idle reaper cleans up without new packets.
    {
        let method = Method::Blake3Aes128Gcm;
        let master_psk = vec![0x11u8; 16];
        let alice_psk = vec![0x22u8; 16];
        let bob_psk = vec![0x33u8; 16];
        let mut cfg = ServerConfig::new(
            Endpoint::new("127.0.0.1", 0),
            method,
            encode_base64_std(&master_psk),
        )
        .with_users(vec![
            ShadowsocksUser::new(encode_base64_std(&alice_psk)).with_name("alice"),
            ShadowsocksUser::new(encode_base64_std(&bob_psk)).with_name("bob"),
        ]);
        cfg.udp_session_timeout = Duration::from_millis(120);
        let server = ShadowsocksServer::new(cfg).unwrap();

        let sessions = Arc::new(Mutex::new(HashMap::new()));
        let ss_udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ss_udp_addr = ss_udp_sock.local_addr().unwrap();
        let srv_udp = server.clone();
        let sessions_ref = Arc::clone(&sessions);
        let udp_task = tokio::spawn(async move {
            srv_udp
                .serve_udp_socket_with_sessions(ss_udp_sock, sessions_ref)
                .await
        });

        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Send 64 distinct unauthenticated garbage UDP packets
        for i in 0u8..64 {
            let mut junk = vec![i; 80];
            junk[0] = i.wrapping_mul(7);
            client_udp.send_to(&junk, ss_udp_addr).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(sessions.lock().unwrap().len(), 0);

        // Authenticate alice on session_id = 42
        let (udp_echo_addr, udp_echo) = spawn_udp_echo(b"lock:").await;
        let sid = 42u64;
        let alice_pkt = build_ss2022_client_udp_packet(
            method,
            &master_psk,
            Some(&alice_psk),
            sid,
            1,
            &Destination::from(udp_echo_addr),
            b"hi-alice",
        );
        client_udp.send_to(&alice_pkt, ss_udp_addr).await.unwrap();
        let mut rbuf = [0u8; 2048];
        let (n, _) = client_udp.recv_from(&mut rbuf).await.unwrap();
        let (_, payload) = decode_ss2022_server_udp_packet(method, &alice_psk, sid, &rbuf[..n]);
        assert_eq!(payload, b"lock:hi-alice");
        assert_eq!(sessions.lock().unwrap().len(), 1);

        // Bob trying to reuse alice's session_id=42 with packet_id=2 must be rejected
        let bob_hijack = build_ss2022_client_udp_packet(
            method,
            &master_psk,
            Some(&bob_psk),
            sid,
            2,
            &Destination::from(udp_echo_addr),
            b"hijack",
        );
        client_udp.send_to(&bob_hijack, ss_udp_addr).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(60), client_udp.recv_from(&mut rbuf))
                .await
                .is_err()
        );

        // Without any new incoming traffic, periodic reaper reclaims the idle session
        tokio::time::sleep(Duration::from_millis(260)).await;
        assert_eq!(sessions.lock().unwrap().len(), 0);

        udp_echo.await.unwrap();
        udp_task.abort();
    }
}


#[tokio::test]
async fn classic_aead_multi_user_tcp_and_udp_and_update_users() {
    let method = Method::Aes256Gcm;
    let server = ShadowsocksServer::new(
        ServerConfig::new(Endpoint::new("127.0.0.1", 0), method, "").with_users(vec![
            ShadowsocksUser::new("alice-secret").with_name("alice"),
            ShadowsocksUser::new("bob-secret").with_name("bob"),
        ]),
    )
    .unwrap();

    // 1. Bob connects via TCP
    let (echo_addr, echo_task) = spawn_tcp_echo(b"ss-multi:").await;
    let (mut client, peer) = spawn_tcp_pair().await;
    let srv = server.clone();
    let h = tokio::spawn(async move { srv.serve_tcp_connection(peer).await });

    let bob_key = evp_bytes_to_key(b"bob-secret", method.key_len());
    let salt = [0x44u8; 32];
    let subkey = derive_aead_subkey(&bob_key, &salt, method.key_len());
    let cipher = AeadCipher::new(method, &subkey).unwrap();
    let mut nonce = [0u8; NONCE_LEN];
    let mut payload = Vec::new();
    encode_socks5_destination(&Destination::from(echo_addr), &mut payload).unwrap();
    payload.extend_from_slice(b"hello-bob");
    let mut len_block = (payload.len() as u16).to_be_bytes().to_vec();
    cipher.encrypt_in_place(&nonce, &mut len_block).unwrap();
    increment_nonce_le(&mut nonce);
    cipher.encrypt_in_place(&nonce, &mut payload).unwrap();

    client.write_all(&salt).await.unwrap();
    client.write_all(&len_block).await.unwrap();
    client.write_all(&payload).await.unwrap();
    client.shutdown().await.unwrap();

    // Read server response
    let mut srv_salt = [0u8; 32];
    client.read_exact(&mut srv_salt).await.unwrap();
    let rsub = derive_aead_subkey(&bob_key, &srv_salt, method.key_len());
    let rcipher = AeadCipher::new(method, &rsub).unwrap();
    let mut rnonce = [0u8; NONCE_LEN];
    let mut rlen = vec![0u8; 2 + AEAD_TAG_LEN];
    client.read_exact(&mut rlen).await.unwrap();
    rcipher.decrypt_in_place(&rnonce, &mut rlen).unwrap();
    increment_nonce_le(&mut rnonce);
    let n = u16::from_be_bytes([rlen[0], rlen[1]]) as usize;
    let mut rbody = vec![0u8; n + AEAD_TAG_LEN];
    client.read_exact(&mut rbody).await.unwrap();
    rcipher.decrypt_in_place(&rnonce, &mut rbody).unwrap();
    assert_eq!(rbody, b"ss-multi:hello-bob");
    echo_task.await.unwrap();
    h.await.unwrap().unwrap();

    // 2. Hot-reload users and verify Charlie via UDP
    server
        .update_users(vec![
            ShadowsocksUser::new("charlie-secret").with_name("charlie"),
        ])
        .unwrap();
    let charlie_key = evp_bytes_to_key(b"charlie-secret", method.key_len());
    let (udp_echo_addr, udp_echo) = spawn_udp_echo(b"u:").await;
    let ss_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ss_udp_addr = ss_udp.local_addr().unwrap();
    let srv_udp = server.clone();
    let udp_task = tokio::spawn(async move {
        let _ = srv_udp.serve_udp_socket(ss_udp).await;
    });

    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let req = aead::encode_udp_packet(
        method,
        &charlie_key,
        &Destination::from(udp_echo_addr),
        b"ping-charlie",
    )
    .unwrap();
    client_udp.send_to(&req, ss_udp_addr).await.unwrap();
    let mut rbuf = [0u8; 2048];
    let (rn, _) = client_udp.recv_from(&mut rbuf).await.unwrap();
    let (_, reply, _, _) = aead::decode_udp_packet_multi(
        method,
        &[crate::aead::ClassicAeadUser {
            name: Some("charlie".into()),
            master_key: charlie_key,
        }],
        None,
        &rbuf[..rn],
    )
    .unwrap();
    assert_eq!(reply, b"u:ping-charlie");

    udp_echo.await.unwrap();
    udp_task.abort();
}

/// Two users behind one relay can share a source address. A packet from one must not
/// end the other's session, or replies still on their way are lost.
#[tokio::test]
async fn classic_users_sharing_a_source_address_keep_their_own_udp_sessions() {
    let method = Method::Aes256Gcm;
    let server = ShadowsocksServer::new(
        ServerConfig::new(Endpoint::new("127.0.0.1", 0), method, "").with_users(vec![
            ShadowsocksUser::new("alice-secret").with_name("alice"),
            ShadowsocksUser::new("bob-secret").with_name("bob"),
        ]),
    )
    .unwrap();
    let ss_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ss_addr = ss_udp.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = server.serve_udp_socket(ss_udp).await;
    });

    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 2048];
    let mut sent = Vec::new();
    for (password, message) in [
        (&b"alice-secret"[..], &b"from alice"[..]),
        (&b"bob-secret"[..], &b"from bob"[..]),
    ] {
        let key = evp_bytes_to_key(password, method.key_len());
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = Destination::from(target.local_addr().unwrap());
        let packet = aead::encode_udp_packet(method, &key, &destination, message).unwrap();
        relay.send_to(&packet, ss_addr).await.unwrap();
        let (n, from) = target.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], message);
        sent.push((key, target, from, message));
    }

    // Both targets answer only now, after the other user's packet went through.
    for (key, target, from, message) in sent {
        target.send_to(message, from).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), relay.recv_from(&mut buf))
            .await
            .expect("the reply is delivered")
            .unwrap();
        let user = ClassicAeadUser {
            name: None,
            master_key: key,
        };
        let (_, reply, _, _) =
            aead::decode_udp_packet_multi(method, &[user], None, &buf[..n]).unwrap();
        assert_eq!(reply, message);
    }
    server_task.abort();
}
