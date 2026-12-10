//! UDP relay through a `BudServer` and the `BudClient` library, over loopback UDP.

mod common;

use bytes::Bytes;
use common::proxy::*;
use common::*;
use rose_bud::rose_core::Destination;
use rose_bud::{BudClient, BudUdpSession, Error};
use std::net::SocketAddr;
use std::time::Duration;

/// Sends one packet and waits for the next packet of the session.
async fn exchange(
    session: &mut BudUdpSession,
    destination: &Destination,
    payload: &[u8],
) -> (Bytes, SocketAddr) {
    session
        .send_to(payload, destination)
        .await
        .expect("send_to");
    within("udp answer", session.recv_from())
        .await
        .expect("session closed")
}

/// The next packet of the session, if one arrives within `wait`.
async fn receive_within(
    session: &mut BudUdpSession,
    wait: Duration,
) -> Option<(Bytes, SocketAddr)> {
    tokio::time::timeout(wait, session.recv_from())
        .await
        .ok()
        .flatten()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn echo_starts_in_full_form_and_settles_on_the_compact_form() {
    let server = ProxyServer::start().await;
    let echo = UdpEcho::start().await;
    let client = BudClient::new(server.client_config()).expect("client");
    let mut session = client.udp_session();

    // The first packet travels in the first flight, in full form.
    let (answer, source) = exchange(&mut session, &echo.destination(), b"first").await;
    assert_eq!(&answer[..], b"first");
    assert_eq!(source, echo.addr);
    let stats = client.udp_stats();
    assert_eq!((stats.tx_full, stats.tx_compact), (1, 0));
    let stats = server.server.udp_stats();
    assert_eq!((stats.rx_full, stats.rx_compact), (1, 0));
    assert_eq!((stats.tx_full, stats.tx_compact), (1, 0));
    assert!(stats.flow_acks_sent >= 1);

    // Both directions were acknowledged by now or will be within a round trip.
    for round in 0..40u32 {
        let payload = round.to_be_bytes();
        let (answer, source) = exchange(&mut session, &echo.destination(), &payload).await;
        assert_eq!(&answer[..], payload);
        assert_eq!(source, echo.addr);
    }
    let up = client.udp_stats();
    let down = server.server.udp_stats();
    assert!(up.flow_acks_received >= 1 && down.flow_acks_received >= 1);
    // A handful of packets may leave before the acknowledgement arrives, not more.
    assert!(up.tx_full <= 5, "{up:?}");
    assert!(down.tx_full <= 5, "{down:?}");
    assert_eq!(up.tx_full + up.tx_compact, 41);
    assert_eq!(down.tx_full + down.tx_compact, 41);
    assert_eq!(down.rx_full + down.rx_compact, 41);
    assert_eq!(up.rx_full + up.rx_compact, 41);
    assert_eq!((up.tx_fragmented, down.tx_fragmented), (0, 0));
    assert_eq!((up.flow_resets_received, down.flow_resets_sent), (0, 0));

    // One outer connection, one resolution of the destination, one outbound socket.
    assert_eq!(client.connections_opened(), 1);
    assert_eq!(
        server.dialer.udp_requests(),
        vec![("alice".to_string(), echo.addr.to_string())]
    );
    let sources = echo.sources();
    assert!(sources.iter().all(|source| *source == sources[0]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn payloads_larger_than_a_datagram_are_fragmented() {
    let server = ProxyServer::start().await;
    let echo = UdpEcho::start().await;
    let client = BudClient::new(server.client_config()).expect("client");
    let mut session = client.udp_session();

    // Before the flow is acknowledged (the fragments carry a full-form message)...
    let large = pattern(5000, 3);
    let (answer, _) = exchange(&mut session, &echo.destination(), &large).await;
    assert_eq!(hash(&answer), hash(&large));
    let up = client.udp_stats();
    assert_eq!((up.tx_fragmented, up.tx_full, up.tx_compact), (1, 1, 0));
    assert!(up.tx_fragments >= 4);
    assert_eq!(up.rx_reassembled, 1);

    // ...and afterwards (a compact message), up to the largest UDP payload there is.
    let (answer, _) = exchange(&mut session, &echo.destination(), b"small").await;
    assert_eq!(&answer[..], b"small");
    for (size, seed) in [(1500usize, 4u8), (20_000, 5), (65_507, 6)] {
        let large = pattern(size, seed);
        let (answer, _) = exchange(&mut session, &echo.destination(), &large).await;
        assert_eq!(answer.len(), size);
        assert_eq!(hash(&answer), hash(&large));
    }
    let up = client.udp_stats();
    let down = server.server.udp_stats();
    assert_eq!((up.tx_fragmented, down.tx_fragmented), (4, 4));
    assert_eq!((up.rx_reassembled, down.rx_reassembled), (4, 4));
    assert_eq!(up.tx_fragments, down.rx_fragments);
    assert_eq!(down.tx_fragments, up.rx_fragments);
    assert!(up.tx_compact >= 3, "{up:?}");
    assert_eq!((up.dropped_malformed, down.dropped_malformed), (0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_can_disable_udp() {
    let server = ProxyServer::start_with(|config| config.udp_enabled = false).await;
    let echo = UdpEcho::start().await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let client = BudClient::new(server.client_config()).expect("client");
    within("handshake", client.connect())
        .await
        .expect("handshake");
    assert!(!client.server_settings().expect("settings").udp);

    let mut session = client.udp_session();
    assert!(matches!(
        session.send_to(b"hello", &echo.destination()).await,
        Err(Error::UdpDisabled)
    ));
    assert!(
        receive_within(&mut session, Duration::from_millis(300))
            .await
            .is_none()
    );
    assert!(echo.sources().is_empty());

    // TCP is not affected.
    let stream = client
        .connect_tcp(&target.destination())
        .await
        .expect("connect_tcp");
    let (mut send, mut recv) = stream.into_split();
    send.write_all(b"still here").await.expect("write");
    send.finish().expect("finish");
    let mut back = Vec::new();
    within(
        "read",
        tokio::io::AsyncReadExt::read_to_end(&mut recv, &mut back),
    )
    .await
    .expect("read");
    assert_eq!(back, b"still here");
}
