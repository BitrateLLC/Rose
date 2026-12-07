use super::*;
use crate::codec::{decode_hunk_payload, encode_hunk_frame, encode_multi_hunk_frame};
use bytes::{Buf, Bytes, BytesMut};
use http_body::Frame;
use http_body_util::BodyExt;
use hyper::client::conn::http2;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

async fn spawn_tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
    (client.unwrap(), server.unwrap().0)
}

struct ClientBody(mpsc::Receiver<Bytes>);

impl http_body::Body for ClientBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        match self.0.poll_recv(cx) {
            std::task::Poll::Ready(Some(data)) => std::task::Poll::Ready(Some(Ok(Frame::data(data)))),
            std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

async fn read_all_grpc_payloads(mut body: Incoming) -> (Vec<u8>, Option<String>) {
    let mut raw = BytesMut::new();
    let mut status = None;
    while let Some(Ok(frame)) = body.frame().await {
        if let Some(data) = frame.data_ref() {
            raw.extend_from_slice(data);
        }
        if let Some(trailers) = frame.trailers_ref()
            && let Some(v) = trailers.get("grpc-status").and_then(|v| v.to_str().ok())
        {
            status = Some(v.to_string());
        }
    }
    let mut out = Vec::new();
    while raw.len() >= 5 {
        assert_eq!(raw[0], 0);
        let len = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
        raw.advance(5);
        let msg = raw.split_to(len);
        for chunk in decode_hunk_payload(&msg).unwrap() {
            out.extend_from_slice(&chunk);
        }
    }
    (out, status)
}

#[tokio::test]
async fn grpc_gun_and_multi_modes_with_trailers() {
    let server = GrpcServer::new(
        ServerConfig::new(Endpoint::new("127.0.0.1", 0))
            .with_service_name("MyTunnel")
            .with_authority("grpc.example.com"),
    );
    assert_eq!(server.tun_path(), "/MyTunnel/Tun");
    assert_eq!(server.tun_multi_path(), "/MyTunnel/TunMulti");

    let (client_tcp, peer) = spawn_tcp_pair().await;
    let srv_handle = tokio::spawn(async move {
        let _ = server
            .serve_connection(peer, |_peer, stream| async move {
                let prefix: &'static [u8] = match stream.mode() {
                    GrpcMode::Gun => b"GUN:",
                    GrpcMode::Multi => b"MULTI:",
                };
                let (mut r, mut w) = stream.into_split();
                let mut data = Vec::new();
                r.read_to_end(&mut data).await.unwrap();
                w.write_all(prefix).await.unwrap();
                w.write_all(&data).await.unwrap();
                w.shutdown().await.unwrap();
            })
            .await;
    });

    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(client_tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // 1. Gun mode (/MyTunnel/Tun)
    {
        let (tx, rx) = mpsc::channel(8);
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://grpc.example.com/MyTunnel/Tun")
            .header(CONTENT_TYPE, "application/grpc")
            .body(ClientBody(rx))
            .unwrap();
        let resp_fut = sender.send_request(req);
        tx.send(encode_hunk_frame(b"hello-gun")).await.unwrap();
        drop(tx);

        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(CONTENT_TYPE).unwrap().to_str().unwrap(),
            "application/grpc"
        );
        let (out, status) = read_all_grpc_payloads(resp.into_body()).await;
        assert_eq!(out, b"GUN:hello-gun");
        assert_eq!(status.as_deref(), Some("0"));
    }

    // 2. Multi mode (/MyTunnel/TunMulti)
    {
        let (tx, rx) = mpsc::channel(8);
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://grpc.example.com/MyTunnel/TunMulti")
            .header(CONTENT_TYPE, "application/grpc")
            .body(ClientBody(rx))
            .unwrap();
        let resp_fut = sender.send_request(req);
        tx.send(encode_multi_hunk_frame(&[b"aa".as_slice(), b"bb".as_slice()]))
            .await
            .unwrap();
        drop(tx);

        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let (out, status) = read_all_grpc_payloads(resp.into_body()).await;
        assert_eq!(out, b"MULTI:aabb");
        assert_eq!(status.as_deref(), Some("0"));
    }

    // 3. Unknown path -> 404
    {
        let (_tx, rx) = mpsc::channel(1);
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://grpc.example.com/Other/Tun")
            .header(CONTENT_TYPE, "application/grpc")
            .body(ClientBody(rx))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    drop(sender);
    let _ = srv_handle.await;
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn grpc_over_builtin_tls13() {
    use ed25519_dalek::SigningKey;
    use rose_core::tls::{self, ServerSigningKey};

    let signing_key = SigningKey::from_bytes(&[0x81; 32]);
    let ed_pub = signing_key.verifying_key().to_bytes();
    let tls_cfg = TlsConfig {
        certificate_chain: vec![rose_core::tls::build_test_ed25519_cert(&signing_key)],
        signing_key: ServerSigningKey::Ed25519(signing_key),
        alpn: vec!["h2".into()],
        server_names: vec!["grpc.example.com".into()],
    };

    let server = GrpcServer::new(ServerConfig::new(Endpoint::new("127.0.0.1", 0)).with_tls(tls_cfg));

    let (client_tcp, peer) = spawn_tcp_pair().await;
    let srv_handle = tokio::spawn(async move {
        let _ = server
            .serve_connection(peer, |_peer, mut stream| async move {
                let mut data = Vec::new();
                stream.read_to_end(&mut data).await.unwrap();
                stream.write_all(&data).await.unwrap();
                stream.shutdown().await.unwrap();
            })
            .await;
    });

    let secret = x25519_dalek::StaticSecret::from([0x82; 32]);
    let pubkey = x25519_dalek::PublicKey::from(&secret).to_bytes();
    let ch = tls::build_client_hello_handshake(
        &[0x19; 32],
        &[0x29; 32],
        &[0x1301],
        "grpc.example.com",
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

    let (tx, rx) = mpsc::channel(4);
    let req = Request::builder()
        .method(Method::POST)
        .uri("https://grpc.example.com/GunService/Tun")
        .header(CONTENT_TYPE, "application/grpc")
        .body(ClientBody(rx))
        .unwrap();
    let resp_fut = sender.send_request(req);
    tx.send(encode_hunk_frame(b"grpc-tls-ok")).await.unwrap();
    drop(tx);

    let resp = resp_fut.await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let (out, status) = read_all_grpc_payloads(resp.into_body()).await;
    assert_eq!(out, b"grpc-tls-ok");
    assert_eq!(status.as_deref(), Some("0"));

    drop(sender);
    let _ = srv_handle.await;
}

#[test]
fn grpc_paths_follow_xray_custom_path_rules() {
    let r = |s: &str| resolve_grpc_paths(s, DEFAULT_TUN_NAME, DEFAULT_TUN_MULTI_NAME);
    assert_eq!(r("GunService"), ("/GunService/Tun".into(), "/GunService/TunMulti".into()));
    assert_eq!(r("a b"), ("/a%20b/Tun".into(), "/a%20b/TunMulti".into()));
    assert_eq!(r("a,b;c:d"), ("/a%2Cb%3Bc:d/Tun".into(), "/a%2Cb%3Bc:d/TunMulti".into()));
    assert_eq!(r("/a/b/c"), ("/a/b/c".into(), "/a/b/c".into()));
    assert_eq!(r("/a/b|c"), ("/a/b".into(), "/a/c".into()));
    assert_eq!(r("/x/y/t|m"), ("/x/y/t".into(), "/x/y/m".into()));
}
