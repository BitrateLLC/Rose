use super::*;
use crate::padding::{NaivePaddingReader, NaivePaddingWriter, NAIVE_PADDING_COUNT};
use http_body_util::Empty;
use hyper::client::conn::http1;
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

#[test]
fn validates_config_and_padding_header() {
    let listen = Endpoint::new("127.0.0.1", 0);
    assert!(matches!(
        NaiveServer::new(ServerConfig::new(listen.clone(), vec![])),
        Err(Error::MissingUsers)
    ));
    assert!(matches!(
        NaiveServer::new(ServerConfig::new(
            listen.clone(),
            vec![NaiveUser::new("bad:user", "pass")]
        )),
        Err(Error::InvalidUsername)
    ));
    assert!(matches!(
        NaiveServer::new(ServerConfig::new(
            listen,
            vec![NaiveUser::new("alice", "1"), NaiveUser::new("alice", "2")]
        )),
        Err(Error::DuplicateUser)
    ));

    for _ in 0..16 {
        let pad = generate_padding_header();
        assert!((30..=61).contains(&pad.len()));
        assert!(pad.as_bytes()[16..].iter().all(|&b| b == b'~'));
    }
}

#[tokio::test]
async fn naive_http1_connect_eight_padded_frames_and_transition_to_raw() {
    let server = NaiveServer::new(ServerConfig::new(
        Endpoint::new("127.0.0.1", 0),
        vec![NaiveUser::new("alice", "secret")],
    ))
    .unwrap();

    let (echo_addr, _echo) = spawn_echo_server(b"E:").await;

    // 1. Auth failure returns probe-resistant 404 masquerade (no 407 Proxy-Authenticate leak)
    {
        let (client_tcp, peer) = spawn_tcp_pair().await;
        let srv = server.clone();
        let srv_handle = tokio::spawn(async move { srv.serve_connection(peer).await });
        let (mut sender, conn) = http1::handshake(TokioIo::new(client_tcp)).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });
        let req = Request::builder()
            .method(Method::CONNECT)
            .uri(echo_addr.to_string())
            .header(HOST, echo_addr.to_string())
            .header("padding", generate_padding_header())
            .header(
                PROXY_AUTHORIZATION,
                format!("Basic {}", base64_encode(b"alice:wrong")),
            )
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert!(resp.headers().get(PROXY_AUTHENTICATE).is_none());
        drop(sender);
        let _ = srv_handle.await;
    }

    // 2. Successful CONNECT with 10 frames (first 8 padded, last 2 raw)
    server
        .update_users(vec![NaiveUser::new("bob", "pw2")])
        .unwrap();

    let (client_tcp, peer) = spawn_tcp_pair().await;
    let srv = server.clone();
    let srv_handle = tokio::spawn(async move { srv.serve_connection(peer).await });
    let (mut sender, conn) = http1::handshake(TokioIo::new(client_tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    let req = Request::builder()
        .method(Method::CONNECT)
        .uri(echo_addr.to_string())
        .header(HOST, echo_addr.to_string())
        .header("padding", generate_padding_header())
        .header(
            PROXY_AUTHORIZATION,
            format!("Basic {}", base64_encode(b"bob:pw2")),
        )
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let resp_pad = resp.headers().get("padding").unwrap().to_str().unwrap();
    assert!((30..=61).contains(&resp_pad.len()));

    let upgraded = hyper::upgrade::on(resp).await.unwrap();
    let (cr, cw) = tokio::io::split(TokioIo::new(upgraded));
    let mut padded_r = NaivePaddingReader::new(cr, true);
    let mut padded_w = NaivePaddingWriter::new(cw, true);

    for i in 0..(NAIVE_PADDING_COUNT + 2) {
        let msg = format!("msg-{i}");
        padded_w.write_chunk(msg.as_bytes()).await.unwrap();
        let mut buf = [0u8; 128];
        let n = padded_r.read_chunk(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], format!("E:{msg}").as_bytes());
    }

    padded_w.shutdown().await.unwrap();
    drop(padded_r);
    drop(padded_w);
    drop(sender);
    let _ = srv_handle.await;
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn naive_http2_connect_over_builtin_tls13() {
    use ed25519_dalek::SigningKey;
    use hyper::client::conn::http2;
    use rose_core::tls::{self, ServerSigningKey};

    let signing_key = SigningKey::from_bytes(&[0x66; 32]);
    let ed_pub = signing_key.verifying_key().to_bytes();
    let tls_cfg = TlsConfig {
        certificate_chain: vec![rose_core::tls::build_test_ed25519_cert(&signing_key)],
        signing_key: ServerSigningKey::Ed25519(signing_key),
        alpn: vec!["h2".into(), "http/1.1".into()],
        server_names: vec!["naive.example.com".into()],
    };

    let server = NaiveServer::new(
        ServerConfig::new(
            Endpoint::new("127.0.0.1", 0),
            vec![NaiveUser::new("h2user", "h2pass")],
        )
        .with_tls(tls_cfg),
    )
    .unwrap();

    let (echo_addr, _echo) = spawn_echo_server(b"H2:").await;
    let (client_tcp, peer) = spawn_tcp_pair().await;
    let srv_handle = tokio::spawn(async move { server.serve_connection(peer).await });

    let secret = x25519_dalek::StaticSecret::from([0x77; 32]);
    let pubkey = x25519_dalek::PublicKey::from(&secret).to_bytes();
    let ch = tls::build_client_hello_handshake(
        &[0x12; 32],
        &[0x34; 32],
        &[0x1301],
        "naive.example.com",
        &["h2"],
        &pubkey,
    );
    let tls_client = tls::client_handshake_for_test(client_tcp, &ch, &secret, Some(&ed_pub))
        .await
        .unwrap();
    assert_eq!(tls_client.negotiated_alpn.as_deref(), Some("h2"));

    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls_client))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method(Method::CONNECT)
        .uri(echo_addr.to_string())
        .header("padding", generate_padding_header())
        .header(
            PROXY_AUTHORIZATION,
            format!("Basic {}", base64_encode(b"h2user:h2pass")),
        )
        .body(Empty::<Bytes>::new())
        .unwrap();

    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get("padding").is_some());

    let upgraded = hyper::upgrade::on(resp).await.unwrap();
    let (cr, cw) = tokio::io::split(TokioIo::new(upgraded));
    let mut padded_r = NaivePaddingReader::new(cr, true);
    let mut padded_w = NaivePaddingWriter::new(cw, true);

    for i in 0..10 {
        let msg = format!("h2-frame-{i}");
        padded_w.write_chunk(msg.as_bytes()).await.unwrap();
        let mut buf = [0u8; 128];
        let n = padded_r.read_chunk(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], format!("H2:{msg}").as_bytes());
    }

    padded_w.shutdown().await.unwrap();
    drop(padded_r);
    drop(padded_w);
    drop(sender);
    let _ = srv_handle.await;
}

/// Recent sing-box Naive clients (cronet-go) send a browser-like preamble (`GET /`, sub-resource
/// `GET`s and `HEAD`s) before `CONNECT` on the same HTTP/2 connection. Each preamble request
/// must get the masquerade page and leave the connection usable for the tunnel.
#[cfg(feature = "tls")]
#[tokio::test]
async fn naive_http2_preamble_requests_then_connect_on_same_connection() {
    use ed25519_dalek::SigningKey;
    use http_body_util::BodyExt;
    use hyper::client::conn::http2;
    use rose_core::tls::{self, ServerSigningKey};

    let signing_key = SigningKey::from_bytes(&[0x68; 32]);
    let ed_pub = signing_key.verifying_key().to_bytes();
    let tls_cfg = TlsConfig {
        certificate_chain: vec![rose_core::tls::build_test_ed25519_cert(&signing_key)],
        signing_key: ServerSigningKey::Ed25519(signing_key),
        alpn: vec!["h2".into(), "http/1.1".into()],
        server_names: vec!["naive.example.com".into()],
    };
    let server = NaiveServer::new(
        ServerConfig::new(
            Endpoint::new("127.0.0.1", 0),
            vec![NaiveUser::new("pre", "pass")],
        )
        .with_tls(tls_cfg),
    )
    .unwrap();

    let (echo_addr, _echo) = spawn_echo_server(b"P:").await;
    let (client_tcp, peer) = spawn_tcp_pair().await;
    let srv_handle = tokio::spawn(async move { server.serve_connection(peer).await });

    let secret = x25519_dalek::StaticSecret::from([0x79; 32]);
    let pubkey = x25519_dalek::PublicKey::from(&secret).to_bytes();
    let ch = tls::build_client_hello_handshake(
        &[0x13; 32],
        &[0x35; 32],
        &[0x1301],
        "naive.example.com",
        &["h2"],
        &pubkey,
    );
    let tls_client = tls::client_handshake_for_test(client_tcp, &ch, &secret, Some(&ed_pub))
        .await
        .unwrap();
    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls_client))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    for (method, path) in [
        (Method::GET, "/"),
        (Method::GET, "/style.css"),
        (Method::GET, "/app.js"),
        (Method::HEAD, "/logo.png"),
    ] {
        let req = Request::builder()
            .method(method.clone())
            .uri(format!("https://naive.example.com{path}"))
            .header("user-agent", "Mozilla/5.0")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{method} {path}");
        assert!(resp.headers().get(PROXY_AUTHENTICATE).is_none());
        let resp_len = resp
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .map(|v| v.to_str().unwrap().to_owned());
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        if method == Method::HEAD {
            assert!(body.is_empty());
            assert_eq!(resp_len.as_deref(), Some("19"));
        } else {
            assert_eq!(&body[..], b"404 page not found\n");
        }
    }

    let req = Request::builder()
        .method(Method::CONNECT)
        .uri(echo_addr.to_string())
        .header("padding", generate_padding_header())
        .header(
            PROXY_AUTHORIZATION,
            format!("Basic {}", base64_encode(b"pre:pass")),
        )
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let upgraded = hyper::upgrade::on(resp).await.unwrap();
    let (cr, cw) = tokio::io::split(TokioIo::new(upgraded));
    let mut padded_r = NaivePaddingReader::new(cr, true);
    let mut padded_w = NaivePaddingWriter::new(cw, true);
    padded_w.write_chunk(b"after-preamble").await.unwrap();
    let mut buf = [0u8; 128];
    let n = padded_r.read_chunk(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"P:after-preamble");

    padded_w.shutdown().await.unwrap();
    drop(padded_r);
    drop(padded_w);
    drop(sender);
    let _ = srv_handle.await;
}
