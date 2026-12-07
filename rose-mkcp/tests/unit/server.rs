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

    let send_sock = Arc::clone(&cli_sock);
    let send_cipher = Arc::clone(&cipher);
    let send_hdr = Arc::clone(&hdr_codec);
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
        move |dst, raw| {
            let s = Arc::clone(&send_sock);
            let c = Arc::clone(&send_cipher);
            let h = Arc::clone(&send_hdr);
            async move {
                if let Some(sealed) = c.seal(&raw) {
                    let wire = h.prepend(&sealed);
                    let _ = s.send_to(&wire, dst).await;
                }
            }
        },
        || {},
    );

    let recv_task = tokio::spawn({
        let cli_sock = Arc::clone(&cli_sock);
        let cipher = Arc::clone(&cipher);
        let hdr_codec = Arc::clone(&hdr_codec);
        async move {
            let mut buf = vec![0u8; 65_535];
            while let Ok((n, _)) = cli_sock.recv_from(&mut buf).await {
                if let Some(stripped) = hdr_codec.strip(&buf[..n])
                    && let Some(plain) = cipher.open(stripped)
                {
                    let segs = parse_segments(&plain, 1200);
                    if !segs.is_empty() {
                        let _ = cli_seg_tx.send(segs).await;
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
    recv_task.abort();
    srv_task.abort();
}

#[tokio::test]
async fn mkcp_zero_window_recovers_via_zwp_and_out_of_order_opt_close_preserves_data() {
    use crate::segment::{Segment, OPT_CLOSE};
    use bytes::Bytes;

    let dummy_peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();

    // 1. Out-of-order Ack(OPT_CLOSE) AND Xray-style Ping(OPT_CLOSE, sending_next = snd_una = 0)
    //    arriving BEFORE Data #0 must NOT close app_in_tx or drop Data #0; only Segment::Terminate emits EOF!
    {
        let (tx_out, _rx_out) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
        let (mut stream, seg_tx) = spawn_kcp_session(
            ConnParams {
                conv: 1,
                peer: dummy_peer,
                mtu: 1200,
                tti: Duration::from_millis(10),
                rcv_wnd: 16,
                snd_wnd: 16,
                idle_timeout: Duration::from_secs(2),
            },
            move |_dst, raw| {
                let tx = tx_out.clone();
                async move {
                    let _ = tx.send(raw).await;
                }
            },
            || {},
        );

        // Send both Ack(OPT_CLOSE) and Xray-core style Ping(OPT_CLOSE, sending_next=0) BEFORE Data #0 arrives
        seg_tx
            .send(vec![
                Segment::Ack {
                    conv: 1,
                    opt: OPT_CLOSE,
                    receiving_window: 16,
                    receiving_next: 0,
                    timestamp: 0,
                    numbers: vec![],
                },
                Segment::Ping {
                    conv: 1,
                    opt: OPT_CLOSE,
                    sending_next: 0,
                    receiving_next: 0,
                    peer_rto: 50,
                },
            ])
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Now deliver the late Data #0, followed by authoritative Segment::Terminate
        seg_tx
            .send(vec![Segment::Data {
                conv: 1,
                opt: OPT_CLOSE,
                timestamp: 10,
                number: 0,
                sending_next: 0,
                payload: Bytes::from_static(b"late-in-flight-data"),
            }])
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        seg_tx
            .send(vec![Segment::Terminate {
                conv: 1,
                opt: OPT_CLOSE,
                sending_next: 1,
                receiving_next: 0,
                peer_rto: 50,
            }])
            .await
            .unwrap();

        let mut all = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut all))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&all, b"late-in-flight-data");
    }

    // 2. Zero-window stall recovers via ZWP Ping -> receiver Ack, even if initial reopen Ack was dropped
    {
        let (tx_out, mut rx_out) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        let (mut stream, seg_tx) = spawn_kcp_session(
            ConnParams {
                conv: 2,
                peer: dummy_peer,
                mtu: 1200,
                tti: Duration::from_millis(10),
                rcv_wnd: 16,
                snd_wnd: 16,
                idle_timeout: Duration::from_secs(3),
            },
            move |_dst, raw| {
                let tx = tx_out.clone();
                async move {
                    let _ = tx.send(raw).await;
                }
            },
            || {},
        );

        // Peer advertises rcv_wnd = 0 (receiving_window = 0, receiving_next = 0)
        seg_tx
            .send(vec![Segment::Ack {
                conv: 2,
                opt: 0,
                receiving_window: 0,
                receiving_next: 0,
                timestamp: 0,
                numbers: vec![],
            }])
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        stream.write_all(b"blocked-by-zero-wnd").await.unwrap();

        // Wait for sender's ZWP Ping
        let got_ping = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(raw) = rx_out.recv().await {
                let segs = parse_segments(&raw, 1200);
                if segs.iter().any(|s| matches!(s, Segment::Ping { .. })) {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap();
        assert!(got_ping, "sender must emit Zero-Window Probe Ping when blocked by rmt_wnd == 0");

        // Reply with opened window Ack, followed by a STALE reordered zero-window Ack (must NOT revert!)
        seg_tx
            .send(vec![
                Segment::Ack {
                    conv: 2,
                    opt: 0,
                    receiving_window: 16,
                    receiving_next: 0,
                    timestamp: 0,
                    numbers: vec![],
                },
                Segment::Ack {
                    conv: 2,
                    opt: 0,
                    receiving_window: 0,
                    receiving_next: 0,
                    timestamp: 0,
                    numbers: vec![],
                },
            ])
            .await
            .unwrap();

        let got_data = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(raw) = rx_out.recv().await {
                let segs = parse_segments(&raw, 1200);
                if segs.iter().any(|s| {
                    matches!(s, Segment::Data { payload, .. } if payload.as_ref() == b"blocked-by-zero-wnd")
                }) {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap();
        assert!(got_data, "sender must transmit Data after ZWP reopens window despite stale Ack");
    }

    // 3. Dropping MkcpStream while snd_queue is full & malicious peer spams Ping without ACK exits cleanly!
    {
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<()>();
        let (mut stream, seg_tx) = spawn_kcp_session(
            ConnParams {
                conv: 3,
                peer: dummy_peer,
                mtu: 256,
                tti: Duration::from_millis(10),
                rcv_wnd: 8,
                snd_wnd: 8,
                idle_timeout: Duration::from_millis(200),
            },
            move |_dst, _raw| async {},
            move || {
                let _ = closed_tx.send(());
            },
        );

        // Fill snd_queue >= snd_wnd (8 segments of ~200 bytes)
        let big = vec![0xAB; 2400];
        stream.write_all(&big).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        // Drop the entire MkcpStream while snd_queue is full!
        drop(stream);

        // Malicious peer keeps sending Pings every 40ms without ACKing anything
        let spam_task = tokio::spawn(async move {
            loop {
                if seg_tx
                    .send(vec![Segment::Ping {
                        conv: 3,
                        opt: 0,
                        sending_next: 0,
                        receiving_next: 0,
                        peer_rto: 50,
                    }])
                    .await
                    .is_err()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        });

        tokio::time::timeout(Duration::from_secs(2), closed_rx)
            .await
            .expect("dropped MkcpStream session must exit even under peer Ping spam")
            .unwrap();
        spam_task.abort();
    }
}

#[test]
fn mkcp_cwnd_follows_xray_loss_rate_rules() {
    use crate::conn::adjust_cwnd_for_loss;
    // >=15% loss shrinks to 3/4, <=5% grows by 1/4, in between holds.
    assert_eq!(adjust_cwnd_for_loss(64, 20, 128), 48);
    assert_eq!(adjust_cwnd_for_loss(64, 0, 128), 80);
    assert_eq!(adjust_cwnd_for_loss(64, 10, 128), 64);
    // Never below 16 (no repeated halving collapse) and never above 2 * snd_wnd.
    assert_eq!(adjust_cwnd_for_loss(16, 100, 128), 16);
    assert_eq!(adjust_cwnd_for_loss(250, 0, 128), 256);
}
