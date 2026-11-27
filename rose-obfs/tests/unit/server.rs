use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn http_obfs_roundtrip() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = ObfsServer::new(ServerConfig::new(
        Endpoint::new("127.0.0.1", addr.port()),
        ObfsMode::Http,
    ));

    let srv_task = tokio::spawn({
        let server = server.clone();
        async move {
            let (conn, _) = listener.accept().await.unwrap();
            let mut obfs = server.accept_connection(conn).await.unwrap();
            let mut buf = [0u8; 64];
            let n = obfs.read(&mut buf).await.unwrap();
            obfs.write_all(&buf[..n]).await.unwrap();
        }
    });

    let mut client = TcpStream::connect(addr).await.unwrap();
    client
        .write_all(
            b"GET / HTTP/1.1\r\nHost: bing.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\nhello http obfs",
        )
        .await
        .unwrap();

    let mut resp = Vec::new();
    let mut tmp = [0u8; 256];
    loop {
        let n = client.read(&mut tmp).await.unwrap();
        resp.extend_from_slice(&tmp[..n]);
        if let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
            let hdr = std::str::from_utf8(&resp[..pos]).unwrap();
            assert!(hdr.starts_with("HTTP/1.1 101 Switching Protocols"));
            let mut body = resp[pos + 4..].to_vec();
            while body.len() < 15 {
                let m = client.read(&mut tmp).await.unwrap();
                body.extend_from_slice(&tmp[..m]);
            }
            assert_eq!(&body[..15], b"hello http obfs");
            break;
        }
    }
    srv_task.abort();
}

#[tokio::test]
async fn tls_obfs_roundtrip_matches_singbox_105_byte_prefix() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = ObfsServer::new(ServerConfig::new(
        Endpoint::new("127.0.0.1", addr.port()),
        ObfsMode::Tls,
    ));

    let srv_task = tokio::spawn({
        let server = server.clone();
        async move {
            let (conn, _) = listener.accept().await.unwrap();
            let mut obfs = server.accept_connection(conn).await.unwrap();
            let mut buf = [0u8; 64];
            let n = obfs.read(&mut buf).await.unwrap();
            obfs.write_all(&buf[..n]).await.unwrap();
        }
    });

    // Construct a minimal simple-obfs TLS ClientHello embedding payload in extension 0x0023
    let initial = b"hello tls obfs";
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    body.extend_from_slice(&[0x11; 32]); // random
    body.push(32);
    body.extend_from_slice(&[0x22; 32]); // sid
    body.extend_from_slice(&[0x00, 0x02, 0xc0, 0x2f]); // cipher suites
    body.extend_from_slice(&[0x01, 0x00]); // compression
    let ext_len = (4 + initial.len()) as u16;
    body.extend_from_slice(&ext_len.to_be_bytes());
    body.extend_from_slice(&0x0023u16.to_be_bytes());
    body.extend_from_slice(&(initial.len() as u16).to_be_bytes());
    body.extend_from_slice(initial);

    let mut hs = vec![0x01, 0x00];
    hs.extend_from_slice(&(body.len() as u16).to_be_bytes());
    hs.extend_from_slice(&body);

    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);

    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(&rec).await.unwrap();

    // sing-box TLSObfs discards exactly 105 bytes (96 ServerHello + 6 CCS + 3 AppData hdr)
    let mut prefix = [0u8; 105];
    client.read_exact(&mut prefix).await.unwrap();
    assert_eq!(prefix[0], 0x16);
    assert_eq!(prefix[96], 0x14);
    assert_eq!(&prefix[102..105], &[0x17, 0x03, 0x03]);

    let mut len_buf = [0u8; 2];
    client.read_exact(&mut len_buf).await.unwrap();
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut data = vec![0u8; len];
    client.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, initial);

    srv_task.abort();
}
