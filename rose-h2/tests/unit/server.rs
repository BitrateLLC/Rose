use super::*;
use http::Method;
use http_body_util::StreamBody;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn h2c_transport_streams_bidirectionally_and_validates_path_and_host() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let cfg = ServerConfig::new(Endpoint::new("127.0.0.1", addr.port()))
        .with_path("/ray")
        .with_hosts(vec!["example.com".into()])
        .with_method("PUT");
    let server = H2TransportServer::new(cfg).unwrap();
    let srv_task = tokio::spawn({
        let server = server.clone();
        async move {
            let _ = server
                .run_listener(listener, |mut stream| async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = stream.read(&mut buf).await {
                        let _ = stream.write_all(&buf[..n]).await;
                        let _ = stream.shutdown().await;
                    }
                })
                .await;
        }
    });

    // Connect via HTTP/2 prior knowledge (h2c)
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::handshake(
        TokioExecutor::new(),
        TokioIo::new(tcp),
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Wrong path -> 404
    let bad_req = Request::builder()
        .method(Method::PUT)
        .uri("http://example.com/wrong")
        .body(Full::new(Bytes::new()).boxed())
        .unwrap();
    let bad_resp = sender.send_request(bad_req).await.unwrap();
    assert_eq!(bad_resp.status(), StatusCode::NOT_FOUND);

    // Valid PUT /ray with streaming request body
    let (body_tx, body_rx) = tokio::sync::mpsc::channel::<std::result::Result<http_body::Frame<Bytes>, Infallible>>(4);
    let stream_body = StreamBody::new(ReceiverStream(body_rx)).boxed();
    let req = Request::builder()
        .method(Method::PUT)
        .uri("http://example.com/ray")
        .body(stream_body)
        .unwrap();
    let resp_fut = sender.send_request(req);
    body_tx
        .send(Ok(http_body::Frame::data(Bytes::from_static(b"hello rose-h2"))))
        .await
        .unwrap();
    drop(body_tx);

    let mut resp = resp_fut.await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = resp.body_mut().collect().await.unwrap().to_bytes();
    assert_eq!(&body_bytes[..], b"hello rose-h2");

    srv_task.abort();
}

struct ReceiverStream<T>(tokio::sync::mpsc::Receiver<T>);

impl<T> futures_core_stream::Stream for ReceiverStream<T> {
    type Item = T;
    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

use futures_core as futures_core_stream;
