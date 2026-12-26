use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn spawn_tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
    (client.unwrap(), server.unwrap().0)
}

fn build_masked_client_frame(opcode: u8, mask: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0x80 | opcode);
    if payload.len() < 126 {
        out.push(0x80 | (payload.len() as u8));
    } else {
        out.push(0x80 | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ mask[i & 3]);
    }
    out
}

async fn read_server_frame<R: AsyncRead + Unpin>(reader: &mut R) -> (u8, Vec<u8>) {
    let mut head = [0u8; 2];
    reader.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1] & 0x80, 0, "server frame must not be masked");
    let len = match head[1] & 0x7f {
        n @ 0..=125 => n as usize,
        126 => {
            let mut ext = [0u8; 2];
            reader.read_exact(&mut ext).await.unwrap();
            u16::from_be_bytes(ext) as usize
        }
        _ => panic!("unexpected 64-bit length in test"),
    };
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await.unwrap();
    (head[0] & 0x0f, body)
}

#[tokio::test]
async fn websocket_handshake_early_data_ping_pong_and_binary_relay() {
    let server = WsServer::new(
        ServerConfig::new(Endpoint::new("127.0.0.1", 0))
            .with_path("/ws")
            .with_host("ws.example.com"),
    );

    let (mut client, peer) = spawn_tcp_pair().await;
    let srv_handle = tokio::spawn(async move {
        let (_peer, ws) = server.accept_connection(peer).await.unwrap();
        let (mut r, mut w) = ws.into_split();
        let mut buf = [0u8; 128];
        let n1 = r.read(&mut buf).await.unwrap();
        w.write_all(&buf[..n1]).await.unwrap();
        let n2 = r.read(&mut buf).await.unwrap();
        w.write_all(b"DATA:").await.unwrap();
        w.write_all(&buf[..n2]).await.unwrap();
        w.shutdown().await.unwrap();
    });

    // "early!" in raw URL base64 is "ZWFybHkh"
    client
        .write_all(
            b"GET /ws?ed=2048 HTTP/1.1\r\n\
              Host: ws.example.com\r\n\
              Connection: Upgrade\r\n\
              Upgrade: websocket\r\n\
              Sec-WebSocket-Version: 13\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
              Sec-WebSocket-Protocol: ZWFybHkh\r\n\
              \r\n",
        )
        .await
        .unwrap();

    // Read HTTP 101 response headers
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
    }
    let head_str = String::from_utf8(head).unwrap();
    assert!(head_str.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
    assert!(head_str.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"));
    assert!(head_str.contains("Sec-WebSocket-Protocol: ZWFybHkh\r\n"));

    // 1. Server echoes early data immediately as a binary frame
    let (op, body) = read_server_frame(&mut client).await;
    assert_eq!(op, 0x2);
    assert_eq!(body, b"early!");

    // 2. Send Ping -> expect Pong
    client
        .write_all(&build_masked_client_frame(0x9, [1, 2, 3, 4], b"hi"))
        .await
        .unwrap();
    let (op, body) = read_server_frame(&mut client).await;
    assert_eq!(op, 0xa);
    assert_eq!(body, b"hi");

    // 3. Send masked binary frame -> expect DATA:hello-ws
    client
        .write_all(&build_masked_client_frame(0x2, [9, 8, 7, 6], b"hello-ws"))
        .await
        .unwrap();
    let mut received = Vec::new();
    loop {
        let (op, body) = read_server_frame(&mut client).await;
        if op == 0x2 {
            received.extend_from_slice(&body);
        } else if op == 0x8 {
            break;
        }
    }
    assert_eq!(received, b"DATA:hello-ws");
    srv_handle.await.unwrap();
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn websocket_over_builtin_tls13() {
    use ed25519_dalek::SigningKey;
    use rose_core::tls::{self, ServerSigningKey};

    let signing_key = SigningKey::from_bytes(&[0x31; 32]);
    let ed_pub = signing_key.verifying_key().to_bytes();
    let tls_cfg = TlsConfig {
        certificate_chain: vec![rose_core::tls::build_test_ed25519_cert(&signing_key)],
        signing_key: ServerSigningKey::Ed25519(signing_key),
        alpn: vec!["http/1.1".into()],
        server_names: vec!["wss.example.com".into()],
    };

    let server = WsServer::new(
        ServerConfig::new(Endpoint::new("127.0.0.1", 0))
            .with_path("/wss")
            .with_tls(tls_cfg),
    );

    let (client_tcp, peer) = spawn_tcp_pair().await;
    let srv_handle = tokio::spawn(async move {
        let (_peer, mut ws) = server.accept_connection(peer).await.unwrap();
        let mut buf = [0u8; 32];
        let n = ws.read(&mut buf).await.unwrap();
        ws.write_all(&buf[..n]).await.unwrap();
        ws.shutdown().await.unwrap();
    });

    let secret = x25519_dalek::StaticSecret::from([0x32; 32]);
    let pubkey = x25519_dalek::PublicKey::from(&secret).to_bytes();
    let ch = tls::build_client_hello_handshake(
        &[0x15; 32],
        &[0x25; 32],
        &[0x1301],
        "wss.example.com",
        &["http/1.1"],
        &pubkey,
    );
    let mut tls_client = tls::client_handshake_for_test(client_tcp, &ch, &secret, Some(&ed_pub))
        .await
        .unwrap();

    tls_client
        .write_all(
            b"GET /wss HTTP/1.1\r\n\
              Host: wss.example.com\r\n\
              Connection: Upgrade\r\n\
              Upgrade: websocket\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
              \r\n",
        )
        .await
        .unwrap();

    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        tls_client.read_exact(&mut b).await.unwrap();
        head.push(b[0]);
    }
    assert!(String::from_utf8(head)
        .unwrap()
        .starts_with("HTTP/1.1 101 Switching Protocols\r\n"));

    tls_client
        .write_all(&build_masked_client_frame(0x2, [5, 4, 3, 2], b"wss-ok"))
        .await
        .unwrap();
    let (op, body) = read_server_frame(&mut tls_client).await;
    assert_eq!(op, 0x2);
    assert_eq!(body, b"wss-ok");
    srv_handle.await.unwrap();
}

/// Upgrades with `path` against a server on `/` and returns the status line and the early
/// data the server got.
async fn upgrade_on_root(path: &str, path_early_data: bool) -> (String, Vec<u8>) {
    let server = WsServer::new(
        ServerConfig::new(Endpoint::new("127.0.0.1", 0))
            .with_path("/")
            .with_path_early_data(path_early_data),
    );
    let (mut client, peer) = spawn_tcp_pair().await;
    let srv = tokio::spawn(async move {
        let mut early = Vec::new();
        if let Ok((_peer, ws)) = server.accept_connection(peer).await {
            ws.into_split().0.read_to_end(&mut early).await.unwrap();
        }
        early
    });
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let mut status = Vec::new();
    while !status.ends_with(b"\r\n") {
        status.push(client.read_u8().await.unwrap());
    }
    client
        .write_all(&build_masked_client_frame(0x8, [1, 2, 3, 4], b""))
        .await
        .ok();
    (String::from_utf8(status).unwrap(), srv.await.unwrap())
}

/// On `/`, every base64url-like path would pass as early data, so that form is opt-in.
#[tokio::test]
async fn early_data_in_the_path_is_opt_in() {
    let (status, _) = upgrade_on_root("/ZWFybHkh", false).await;
    assert!(status.starts_with("HTTP/1.1 404"), "{status}");
    let (status, early) = upgrade_on_root("/ZWFybHkh", true).await;
    assert!(status.starts_with("HTTP/1.1 101"), "{status}");
    assert_eq!(early, b"early!");
}

#[test]
fn unmasking_matches_the_rfc_for_every_offset_and_length() {
    let mask = [0x37, 0xfa, 0x21, 0x3d];
    let masked: Vec<u8> = (0..40u8).map(|b| b.wrapping_mul(13)).collect();
    for offset in 0..9 {
        for len in 0..masked.len() {
            let mut data = masked[..len].to_vec();
            crate::stream::unmask(&mut data, mask, offset);
            // RFC 6455 section 5.3: octet i is XORed with mask octet i modulo 4.
            let expected: Vec<u8> = (0..len)
                .map(|i| masked[i] ^ mask[(offset + i) % 4])
                .collect();
            assert_eq!(data, expected, "offset {offset}, length {len}");
        }
    }
}
