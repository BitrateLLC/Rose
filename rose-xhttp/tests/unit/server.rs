// Tests start from `ServerConfig::default()` and tweak only the fields under test.
#![allow(clippy::field_reassign_with_default)]

use super::*;
use crate::config::RangeConfig;
use crate::xpadding::{generate_padding, PaddingMethod};
use http_body_util::{Empty, Full};
use hyper::body::Frame;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct ChannelBody {
    rx: mpsc::Receiver<Bytes>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(bytes)) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
            Poll::Ready(None) => Poll::Ready(None),
        }
    }
}

async fn spawn_echo_server(mut config: ServerConfig) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    config.listen = "127.0.0.1:0".to_owned();
    let server = XhttpServer::new(config).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = server
            .run_listener(listener, |mut stream| async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = stream.shutdown().await;
            })
            .await;
    });
    (addr, handle)
}

async fn h1_send(
    addr: SocketAddr,
    req: Request<Full<Bytes>>,
) -> Response<Incoming> {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender.send_request(req).await.unwrap()
}

async fn h2c_connect<B>(
    addr: SocketAddr,
) -> hyper::client::conn::http2::SendRequest<B>
where
    B: Body + Send + Unpin + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let stream = TcpStream::connect(addr).await.unwrap();
    let (sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
}

fn pad(len: usize) -> String {
    generate_padding(PaddingMethod::RepeatX, len)
}

#[tokio::test]
async fn packet_up_http1_out_of_order_and_post_before_get() {
    let mut cfg = ServerConfig::default();
    cfg.path = "/xhttp".to_owned();
    let (addr, server_task) = spawn_echo_server(cfg).await;
    let padding = pad(120);

    // Send seq=1 BEFORE GET and BEFORE seq=0 to exercise upsert_session + min-heap reorder
    let req1 = Request::builder()
        .method(Method::POST)
        .uri(format!("/xhttp/sid-1/1?x_padding={padding}"))
        .header(http::header::HOST, "localhost")
        .body(Full::new(Bytes::from_static(b"WORLD")))
        .unwrap();
    let res1 = h1_send(addr, req1).await;
    assert_eq!(res1.status(), StatusCode::OK);
    assert!(res1.headers().get("x-padding").is_some());

    // Open downstream GET
    let get_req = Request::builder()
        .method(Method::GET)
        .uri(format!("/xhttp/sid-1?x_padding={padding}"))
        .header(http::header::HOST, "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let mut get_res = h1_send(addr, get_req).await;
    assert_eq!(get_res.status(), StatusCode::OK);
    assert_eq!(
        get_res.headers().get(http::header::CONTENT_TYPE).unwrap(),
        "text/event-stream"
    );

    // Now send seq=0
    let req0 = Request::builder()
        .method(Method::POST)
        .uri(format!("/xhttp/sid-1/0?x_padding={padding}"))
        .header(http::header::HOST, "localhost")
        .body(Full::new(Bytes::from_static(b"HELLO-")))
        .unwrap();
    let res0 = h1_send(addr, req0).await;
    assert_eq!(res0.status(), StatusCode::OK);

    // Collect echoed bytes in order
    let mut collected = Vec::new();
    while collected.len() < b"HELLO-WORLD".len() {
        let frame = get_res.body_mut().frame().await.unwrap().unwrap();
        if let Ok(data) = frame.into_data() {
            collected.extend_from_slice(&data);
        }
    }
    assert_eq!(&collected, b"HELLO-WORLD");
    server_task.abort();
}

#[tokio::test]
async fn packet_up_header_and_cookie_placements() {
    let mut cfg = ServerConfig::default();
    cfg.path = "/api/v1".to_owned();
    cfg.session_id_placement = Placement::Header;
    cfg.seq_placement = Placement::Cookie;
    cfg.uplink_data_placement = Placement::Auto;
    cfg.uplink_data_key = "X-Data".to_owned();
    let (addr, server_task) = spawn_echo_server(cfg).await;
    let padding = pad(120);

    // Open GET with session in header
    let get_req = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/v1?x_padding={padding}"))
        .header(http::header::HOST, "localhost")
        .header("X-Session", "s-hdr")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let mut get_res = h1_send(addr, get_req).await;
    assert_eq!(get_res.status(), StatusCode::OK);
    assert_eq!(
        get_res
            .headers()
            .get(http::header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
            .unwrap(),
        "true"
    );

    // Send seq=0 via OPTIONS (not CORS preflight) with payload split across header + cookie + body
    // "AB" -> "QUI", "CD" -> "Q0Q", body "EF"
    let up_req = Request::builder()
        .method(Method::OPTIONS)
        .uri(format!("/api/v1?x_padding={padding}"))
        .header(http::header::HOST, "localhost")
        .header("X-Session", "s-hdr")
        .header(http::header::COOKIE, "x_seq=0; X-Data_0=Q0Q")
        .header("X-Data-0", "QUI")
        .body(Full::new(Bytes::from_static(b"EF")))
        .unwrap();
    let up_res = h1_send(addr, up_req).await;
    assert_eq!(up_res.status(), StatusCode::OK);

    let mut collected = Vec::new();
    while collected.len() < 6 {
        let frame = get_res.body_mut().frame().await.unwrap().unwrap();
        if let Ok(data) = frame.into_data() {
            collected.extend_from_slice(&data);
        }
    }
    assert_eq!(&collected, b"ABCDEF");
    server_task.abort();
}

#[tokio::test]
async fn stream_up_over_h2c_echo_conflict_and_keepalive() {
    let mut cfg = ServerConfig::default();
    cfg.path = "/xhttp".to_owned();
    cfg.sc_stream_up_server_secs = RangeConfig::fixed(1);
    cfg.x_padding_bytes = RangeConfig::new(100, 120);
    let (addr, server_task) = spawn_echo_server(cfg).await;
    let padding = pad(110);

    let mut down_client = h2c_connect::<Empty<Bytes>>(addr).await;
    let get_req = Request::builder()
        .method(Method::GET)
        .uri(format!("http://localhost/xhttp/su-1?x_padding={padding}"))
        .body(Empty::new())
        .unwrap();
    let mut get_res = down_client.send_request(get_req).await.unwrap();
    assert_eq!(get_res.status(), StatusCode::OK);

    // Open streaming POST with Referer so keepalive ticks are enabled
    let mut up_client = h2c_connect::<ChannelBody>(addr).await;
    let (up_tx, up_rx) = mpsc::channel(8);
    let post_req = Request::builder()
        .method(Method::POST)
        .uri("http://localhost/xhttp/su-1")
        .header(
            http::header::REFERER,
            format!("https://example.com/xhttp/su-1?x_padding={padding}"),
        )
        .body(ChannelBody { rx: up_rx })
        .unwrap();
    let mut post_res = up_client.send_request(post_req).await.unwrap();
    assert_eq!(post_res.status(), StatusCode::OK);

    // Second stream-up for same session must return 409 Conflict
    let mut conflict_client = h2c_connect::<Empty<Bytes>>(addr).await;
    let conflict_req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://localhost/xhttp/su-1?x_padding={padding}"))
        .body(Empty::new())
        .unwrap();
    let conflict_res = conflict_client.send_request(conflict_req).await.unwrap();
    assert_eq!(conflict_res.status(), StatusCode::CONFLICT);

    // Stream two chunks and verify echo
    up_tx.send(Bytes::from_static(b"stream-")).await.unwrap();
    up_tx.send(Bytes::from_static(b"up-ok")).await.unwrap();

    let mut echoed = Vec::new();
    while echoed.len() < b"stream-up-ok".len() {
        let frame = get_res.body_mut().frame().await.unwrap().unwrap();
        if let Ok(data) = frame.into_data() {
            echoed.extend_from_slice(&data);
        }
    }
    assert_eq!(&echoed, b"stream-up-ok");

    // Wait for periodic keepalive 'X' frame on the stream-up response body
    let keepalive = tokio::time::timeout(Duration::from_secs(3), post_res.body_mut().frame())
        .await
        .expect("keepalive frame should arrive")
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert!(keepalive.len() >= 100 && keepalive.len() <= 120);
    assert!(keepalive.iter().all(|&b| b == b'X'));

    drop(up_tx);
    server_task.abort();
}

#[tokio::test]
async fn stream_one_over_h2c_full_duplex() {
    let mut cfg = ServerConfig::default();
    cfg.path = "/s1".to_owned();
    cfg.mode = XhttpMode::StreamOne;
    cfg.no_sse_header = true;
    let (addr, server_task) = spawn_echo_server(cfg).await;
    let padding = pad(150);

    let mut client = h2c_connect::<ChannelBody>(addr).await;
    let (tx, rx) = mpsc::channel(8);
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://localhost/s1/?x_padding={padding}"))
        .body(ChannelBody { rx })
        .unwrap();
    let mut res = client.send_request(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers().get(http::header::CONTENT_TYPE).is_none());

    tx.send(Bytes::from_static(b"ping-1")).await.unwrap();
    let first = res
        .body_mut()
        .frame()
        .await
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert_eq!(&first[..], b"ping-1");

    tx.send(Bytes::from_static(b"ping-2")).await.unwrap();
    drop(tx);
    let rest = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&rest[..], b"ping-2");

    server_task.abort();
}

#[tokio::test]
async fn serve_io_works_over_in_memory_duplex_stream() {
    let mut cfg = ServerConfig::default();
    cfg.path = "/tls".to_owned();
    cfg.trusted_x_forwarded_for = vec!["X-Real-Proxy".to_owned()];
    let server = XhttpServer::new(cfg).unwrap();

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let peer: SocketAddr = "10.0.0.2:40000".parse().unwrap();
    let local: SocketAddr = "10.0.0.1:443".parse().unwrap();

    let (addr_tx, mut addr_rx) = mpsc::channel(1);
    let server_task = tokio::spawn(async move {
        let _ = server
            .serve_io(server_io, peer, local, move |mut stream| {
                let addr_tx = addr_tx.clone();
                async move {
                    let _ = addr_tx.send((stream.remote_addr(), stream.mode())).await;
                    let mut buf = [0u8; 64];
                    if let Ok(n) = stream.read(&mut buf).await {
                        let _ = stream.write_all(&buf[..n]).await;
                    }
                    let _ = stream.shutdown().await;
                }
            })
            .await;
    });

    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client_io))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let padding = pad(120);
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://localhost/tls/?x_padding={padding}"))
        .header("X-Real-Proxy", "1")
        .header("X-Forwarded-For", "203.0.113.9, 10.0.0.2")
        .body(Full::new(Bytes::from_static(b"via-serve-io")))
        .unwrap();
    let res = sender.send_request(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"via-serve-io");

    let (observed_remote, observed_mode) = addr_rx.recv().await.unwrap();
    assert_eq!(observed_remote, "203.0.113.9:0".parse::<SocketAddr>().unwrap());
    assert_eq!(observed_mode, XhttpMode::StreamOne);

    drop(sender);
    let _ = server_task.await;
}

#[tokio::test]
async fn validation_host_path_padding_mode_cors_and_size_limit() {
    let mut cfg = ServerConfig::default();
    cfg.host = "xhttp.example.com".to_owned();
    cfg.path = "/secret".to_owned();
    cfg.mode = XhttpMode::PacketUp;
    cfg.sc_max_each_post_bytes = RangeConfig::fixed(4);
    cfg.x_padding_obfs_mode = true;
    cfg.x_padding_placement = Placement::Header;
    cfg.x_padding_header = "X-Obfs-Pad".to_owned();
    cfg.x_padding_method = PaddingMethod::Tokenish;
    cfg.x_padding_bytes = RangeConfig::new(50, 80);
    let (addr, server_task) = spawn_echo_server(cfg).await;

    let good_pad = generate_padding(PaddingMethod::Tokenish, 64);

    // Wrong host -> 404
    let r = h1_send(
        addr,
        Request::builder()
            .uri("/secret/s1/0")
            .header(http::header::HOST, "wrong.example.com")
            .header("X-Obfs-Pad", &good_pad)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // Wrong path -> 404
    let r = h1_send(
        addr,
        Request::builder()
            .uri("/other/s1/0")
            .header(http::header::HOST, "xhttp.example.com:443")
            .header("X-Obfs-Pad", &good_pad)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // CORS preflight OPTIONS (with Access-Control-Request-Method) -> 200 even without padding
    let r = h1_send(
        addr,
        Request::builder()
            .method(Method::OPTIONS)
            .uri("/secret/")
            .header(http::header::HOST, "xhttp.example.com")
            .header(http::header::ORIGIN, "https://web.example")
            .header(http::header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        r.headers()
            .get(http::header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "https://web.example"
    );

    // Missing/invalid padding -> 400
    let r = h1_send(
        addr,
        Request::builder()
            .method(Method::POST)
            .uri("/secret/s1/0")
            .header(http::header::HOST, "xhttp.example.com")
            .header("X-Obfs-Pad", "too-short")
            .body(Full::new(Bytes::from_static(b"ok")))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // stream-one rejected when mode is PacketUp -> 400
    let r = h1_send(
        addr,
        Request::builder()
            .method(Method::POST)
            .uri("/secret/")
            .header(http::header::HOST, "xhttp.example.com")
            .header("X-Obfs-Pad", &good_pad)
            .body(Full::new(Bytes::from_static(b"hi")))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // stream-up rejected when mode is PacketUp -> 400
    let r = h1_send(
        addr,
        Request::builder()
            .method(Method::POST)
            .uri("/secret/s1")
            .header(http::header::HOST, "xhttp.example.com")
            .header("X-Obfs-Pad", &good_pad)
            .body(Full::new(Bytes::from_static(b"hi")))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // Oversized packet-up payload (> 4 bytes) -> 413
    let r = h1_send(
        addr,
        Request::builder()
            .method(Method::POST)
            .uri("/secret/s1/0")
            .header(http::header::HOST, "xhttp.example.com")
            .header("X-Obfs-Pad", &good_pad)
            .body(Full::new(Bytes::from_static(b"12345")))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);

    server_task.abort();
}

#[tokio::test]
async fn orphan_session_reaped_after_ttl() {
    let mut cfg = ServerConfig::default();
    cfg.path = "/ttl".to_owned();
    cfg.session_ttl = Duration::from_millis(60);
    cfg.max_sessions = 2;
    cfg.max_session_id_len = 16;
    let server = XhttpServer::new(cfg).unwrap();
    let state = Arc::clone(&server.state);

    let session = state.upsert_session("orphan-1").unwrap();
    assert!(state.sessions.lock().unwrap().map.contains_key("orphan-1"));
    assert!(state.upsert_session("0123456789abcdef0").is_err());
    let _s2 = state.upsert_session("orphan-2").unwrap();
    assert!(state.upsert_session("orphan-3").is_err());

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(!state.sessions.lock().unwrap().map.contains_key("orphan-1"));
    assert_eq!(session.upload_queue.next_chunk().await.unwrap(), None);
}

#[tokio::test]
async fn xhttp_listener_accepts_stream() {
    let mut cfg = ServerConfig::new("127.0.0.1:0");
    cfg.path = "/listen".to_owned();
    let mut listener = XhttpListener::bind(cfg).await.unwrap();
    let addr = listener.local_addr();

    let accept_task = tokio::spawn(async move {
        let mut stream = listener.accept().await.unwrap();
        let mut buf = [0u8; 32];
        let n = stream.read(&mut buf).await.unwrap();
        stream.write_all(&buf[..n]).await.unwrap();
        stream.shutdown().await.unwrap();
    });

    let mut client = h2c_connect::<Full<Bytes>>(addr).await;
    let padding = pad(120);
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://localhost/listen/?x_padding={padding}"))
        .body(Full::new(Bytes::from_static(b"hello-listener")))
        .unwrap();
    let res = client.send_request(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"hello-listener");

    accept_task.await.unwrap();
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn xhttp_over_tls13_supports_http1_and_http2() {
    let ed_key = ed25519_dalek::SigningKey::from_bytes(&[0x53; 32]);
    let ed_pub = ed_key.verifying_key().to_bytes();
    let tls_cfg = rose_core::TlsConfig {
        certificate_chain: vec![rose_core::tls::build_test_ed25519_cert(&ed_key)],
        signing_key: rose_core::ServerSigningKey::Ed25519(ed_key),
        alpn: vec!["h2".into(), "http/1.1".into()],
        server_names: vec!["xhttp.example.com".into()],
    };

    let mut cfg = ServerConfig::new("127.0.0.1:0").with_tls(tls_cfg);
    cfg.path = "/tls".to_owned();
    let (addr, server_task) = spawn_echo_server(cfg).await;
    let padding = pad(120);

    // 1. HTTP/2 stream-one over built-in TLS 1.3
    {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let secret = x25519_dalek::StaticSecret::from([0x61; 32]);
        let client_pub = x25519_dalek::PublicKey::from(&secret).to_bytes();
        let ch = rose_core::tls::build_client_hello_handshake(
            &[0x11; 32],
            &[0x22; 32],
            &[0x1301],
            "xhttp.example.com",
            &["h2", "http/1.1"],
            &client_pub,
        );
        let tls_client =
            rose_core::tls::client_handshake_for_test(tcp, &ch, &secret, Some(&ed_pub))
                .await
                .unwrap();
        assert_eq!(tls_client.negotiated_alpn.as_deref(), Some("h2"));

        let (mut sender, conn) = hyper::client::conn::http2::handshake(
            TokioExecutor::new(),
            TokioIo::new(tls_client),
        )
        .await
        .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("https://xhttp.example.com/tls/?x_padding={padding}"))
            .body(Full::new(Bytes::from_static(b"hello-h2-tls13")))
            .unwrap();
        let res = sender.send_request(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"hello-h2-tls13");
    }

    // 2. HTTP/1.1 packet-up over built-in TLS 1.3
    {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let secret = x25519_dalek::StaticSecret::from([0x71; 32]);
        let client_pub = x25519_dalek::PublicKey::from(&secret).to_bytes();
        let ch = rose_core::tls::build_client_hello_handshake(
            &[0x33; 32],
            &[0x44; 32],
            &[0x1303],
            "xhttp.example.com",
            &["http/1.1"],
            &client_pub,
        );
        let tls_client =
            rose_core::tls::client_handshake_for_test(tcp, &ch, &secret, Some(&ed_pub))
                .await
                .unwrap();
        assert_eq!(tls_client.negotiated_alpn.as_deref(), Some("http/1.1"));

        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(tls_client))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let post = Request::builder()
            .method(Method::POST)
            .uri(format!("/tls/tls-sid/0?x_padding={padding}"))
            .header(http::header::HOST, "xhttp.example.com")
            .body(Full::new(Bytes::from_static(b"hello-h1-tls13")))
            .unwrap();
        let post_res = sender.send_request(post).await.unwrap();
        assert_eq!(post_res.status(), StatusCode::OK);
        let _ = post_res.into_body().collect().await.unwrap();

        let get = Request::builder()
            .method(Method::GET)
            .uri(format!("/tls/tls-sid?x_padding={padding}"))
            .header(http::header::HOST, "xhttp.example.com")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let mut get_res = sender.send_request(get).await.unwrap();
        assert_eq!(get_res.status(), StatusCode::OK);
        let frame = get_res.body_mut().frame().await.unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"hello-h1-tls13"));
    }

    server_task.abort();
}
