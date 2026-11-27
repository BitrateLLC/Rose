use super::*;
use crate::conn::{spawn_kcp_session, ConnParams};
use crate::crypto::PacketCipher;
use crate::header::HeaderCodec;
use crate::segment::parse_segments;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

#[test]
fn mkcp_ciphers_and_headers_roundtrip() {
    for sec in [
        MkcpSecurity::None,
        MkcpSecurity::Original,
        MkcpSecurity::Aes128Gcm {
            seed: "xray-seed-123".into(),
        },
    ] {
        let cipher = PacketCipher::from_security(&sec);
        let plain = b"test mkcp packet payload 0123456789";
        let sealed = cipher.seal(plain).unwrap();
        assert_eq!(cipher.open(&sealed).as_deref(), Some(plain.as_slice()));
    }

    for hdr in [
        MkcpHeader::None,
        MkcpHeader::Srtp,
        MkcpHeader::Utp,
        MkcpHeader::WechatVideo,
        MkcpHeader::Dtls,
        MkcpHeader::Wireguard,
        MkcpHeader::Dns {
            domain: "www.example.com".into(),
        },
    ] {
        let codec = HeaderCodec::from_config(&hdr).unwrap();
        let raw = b"payload";
        let wrapped = codec.prepend(raw);
        assert_eq!(codec.strip(&wrapped), Some(raw.as_slice()));
    }
}

#[tokio::test]
async fn mkcp_end_to_end_reliable_stream_over_udp_with_aes_gcm_and_srtp() {
    let srv_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let srv_addr = srv_sock.local_addr().unwrap();

    let security = MkcpSecurity::Aes128Gcm {
        seed: "super-secret".into(),
    };
    let header = MkcpHeader::Srtp;

    let cfg = MkcpConfig::new(Endpoint::new("127.0.0.1", srv_addr.port()))
        .with_security(security.clone())
        .with_header(header.clone());
    let server = MkcpServer::new(cfg).unwrap();

    let srv_task = tokio::spawn({
        let server = server.clone();
        async move {
            let _ = server
                .serve_socket(srv_sock, |mut stream| async move {
                    let mut buf = vec![0u8; 4096];
                    if let Ok(n) = stream.read(&mut buf).await {
                        let _ = stream.write_all(&buf[..n]).await;
                        let _ = stream.shutdown().await;
                    }
                })
                .await;
        }
    });

    // Spin up a client mKCP session over a local UDP socket
    let cli_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let cipher = Arc::new(PacketCipher::from_security(&security));
    let hdr_codec = Arc::new(HeaderCodec::from_config(&header).unwrap());

    let (out_tx, mut out_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(128);
    let (mut cli_stream, cli_seg_tx) = spawn_kcp_session(
        ConnParams {
            conv: 0x1234,
            peer: srv_addr,
            mtu: 1200,
            tti: Duration::from_millis(10),
            rcv_wnd: 64,
            snd_wnd: 64,
            idle_timeout: Duration::from_secs(5),
        },
        move |dst, payload| {
            let _ = out_tx.try_send((dst, payload));
        },
        || {},
    );

    let send_task = tokio::spawn({
        let cli_sock = Arc::clone(&cli_sock);
        let cipher = Arc::clone(&cipher);
        let hdr_codec = Arc::clone(&hdr_codec);
        async move {
            while let Some((dst, raw)) = out_rx.recv().await {
                if let Some(sealed) = cipher.seal(&raw) {
                    let wire = hdr_codec.prepend(&sealed);
                    let _ = cli_sock.send_to(&wire, dst).await;
                }
            }
        }
    });

    let recv_task = tokio::spawn({
        let cli_sock = Arc::clone(&cli_sock);
        let cipher = Arc::clone(&cipher);
        let hdr_codec = Arc::clone(&hdr_codec);
        async move {
            let mut buf = vec![0u8; 65_535];
            while let Ok((n, _)) = cli_sock.recv_from(&mut buf).await {
                if let Some(stripped) = hdr_codec.strip(&buf[..n]) {
                    if let Some(plain) = cipher.open(stripped) {
                        let segs = parse_segments(&plain);
                        if !segs.is_empty() {
                            let _ = cli_seg_tx.send(segs).await;
                        }
                    }
                }
            }
        }
    });

    let payload = b"hello rose-mkcp reliable stream over AES-128-GCM + SRTP!";
    cli_stream.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(3), cli_stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, payload);

    let _ = cli_stream.shutdown().await;
    send_task.abort();
    recv_task.abort();
    srv_task.abort();
}
