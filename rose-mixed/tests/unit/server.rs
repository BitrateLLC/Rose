use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn spawn_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = conn.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if conn.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn mixed_serves_socks5_socks4_and_http_on_same_port() {
    let echo_addr = spawn_echo_server().await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let server = MixedServer::new(ServerConfig::new(Endpoint::new("127.0.0.1", proxy_addr.port())))
        .unwrap();
    let task = tokio::spawn({
        let server = server.clone();
        async move {
            let _ = server.run_listener(listener).await;
        }
    });

    // 1. SOCKS5 CONNECT
    {
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut rep = [0u8; 2];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep, [0x05, 0x00]);

        let port = echo_addr.port().to_be_bytes();
        s.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, port[0], port[1]])
            .await
            .unwrap();
        let mut hdr = [0u8; 10];
        s.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[1], 0x00);

        s.write_all(b"hello socks5").await.unwrap();
        let mut out = [0u8; 12];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"hello socks5");
    }

    // 2. SOCKS4 CONNECT
    {
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        let port = echo_addr.port().to_be_bytes();
        s.write_all(&[0x04, 0x01, port[0], port[1], 127, 0, 0, 1, 0x00])
            .await
            .unwrap();
        let mut hdr = [0u8; 8];
        s.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[1], 0x5a);

        s.write_all(b"hello socks4").await.unwrap();
        let mut out = [0u8; 12];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"hello socks4");
    }

    // 3. HTTP CONNECT
    {
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            echo_addr.port(),
            echo_addr.port()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp_buf = vec![0u8; 128];
        let n = s.read(&mut resp_buf).await.unwrap();
        let text = std::str::from_utf8(&resp_buf[..n]).unwrap();
        assert!(text.starts_with("HTTP/1.1 200"), "unexpected resp: {text}");

        s.write_all(b"hello http").await.unwrap();
        let mut out = [0u8; 10];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"hello http");
    }

    task.abort();
}

#[tokio::test]
async fn mixed_shared_auth_enforces_credentials_on_both_protocols() {
    let echo_addr = spawn_echo_server().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();

    let cfg = ServerConfig::new(Endpoint::new("127.0.0.1", proxy_addr.port()))
        .with_users(vec![MixedUser::new("alice", "s3cr3t")]);
    let server = MixedServer::new(cfg).unwrap();
    let task = tokio::spawn({
        let server = server.clone();
        async move {
            let _ = server.run_listener(listener).await;
        }
    });

    // SOCKS5 with valid RFC 1929 auth succeeds
    {
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut rep = [0u8; 2];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep, [0x05, 0x02]);

        let mut auth = vec![0x01, 5];
        auth.extend_from_slice(b"alice");
        auth.push(6);
        auth.extend_from_slice(b"s3cr3t");
        s.write_all(&auth).await.unwrap();
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep, [0x01, 0x00]);
    }

    // HTTP CONNECT without auth gets 407
    {
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            echo_addr.port(),
            echo_addr.port()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp_buf = vec![0u8; 256];
        let n = s.read(&mut resp_buf).await.unwrap();
        let text = std::str::from_utf8(&resp_buf[..n]).unwrap();
        assert!(text.starts_with("HTTP/1.1 407"), "expected 407, got: {text}");
    }

    // Invalid credential update is rejected atomically
    assert!(server
        .update_users(vec![MixedUser::new("bad:user", "pass")])
        .is_err());

    task.abort();
}
