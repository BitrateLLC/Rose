use super::*;
use rose_core::tls::{ServerSigningKey, TlsConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn test_tls_config() -> TlsConfig {
    let ed_key = ed25519_dalek::SigningKey::from_bytes(&[0xa1; 32]);
    TlsConfig {
        certificate_chain: vec![rose_core::tls::build_test_ed25519_cert(&ed_key)],
        signing_key: ServerSigningKey::Ed25519(ed_key),
        alpn: vec!["h3".into()],
        server_names: vec!["localhost".into()],
    }
}

#[tokio::test]
async fn quic_transport_accepts_bidi_stream_and_echoes() {
    let tls = test_tls_config();
    let cfg = ServerConfig::new(Endpoint::new("127.0.0.1", 0), tls);
    let server = QuicTransportServer::new(cfg).unwrap();
    let (endpoint, local_addr) = server.bind_endpoint().unwrap();

    let srv_task = tokio::spawn({
        let server = server.clone();
        async move {
            let _ = server
                .run_endpoint(endpoint, |mut stream| async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = stream.read(&mut buf).await {
                        let _ = stream.write_all(&buf[..n]).await;
                        let _ = stream.shutdown().await;
                    }
                })
                .await;
        }
    });

    let client_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    client_sock.set_nonblocking(true).unwrap();
    let mut client_ep = quinn::Endpoint::new(
        quic::build_endpoint_config(),
        None,
        client_sock,
        quinn::default_runtime().unwrap(),
    )
    .unwrap();
    let client_cfg =
        quic::build_insecure_client_config_for_test(&["h3"], quinn::TransportConfig::default())
            .unwrap();
    client_ep.set_default_client_config(client_cfg);

    let conn = client_ep
        .connect(local_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"hello rose-quic").await.unwrap();
    send.finish().unwrap();

    let echoed = recv.read_to_end(1024).await.unwrap();
    assert_eq!(&echoed, b"hello rose-quic");

    conn.close(0u32.into(), b"done");

    // Verify tls.server_names whitelist is enforced on QUIC TLS 1.3 handshakes!
    let bad_sni = client_ep
        .connect(local_addr, "unauthorized.example")
        .unwrap()
        .await;
    assert!(
        bad_sni.is_err(),
        "QUIC server must reject SNI not listed in tls.server_names"
    );

    srv_task.abort();
}
