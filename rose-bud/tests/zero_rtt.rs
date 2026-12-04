//! 0-RTT: the application's first request travels in the client's first datagram.

mod common;

use bytes::Bytes;
use common::*;
use rose_bud::{BudConnector, Error};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// A relay that, while `only_first` is set, lets through nothing from the client except
/// its very first datagram.
async fn first_datagram_relay(server: &EchoServer) -> (Relay, Arc<AtomicBool>) {
    let only_first = Arc::new(AtomicBool::new(true));
    let relay = Relay::start(server.addr, {
        let only_first = only_first.clone();
        move |dir, index, _| {
            dir == Dir::ToClient || index == 0 || !only_first.load(Ordering::SeqCst)
        }
    })
    .await;
    (relay, only_first)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stream_request_travels_in_the_first_datagram() {
    let server = EchoServer::start();
    let (relay, only_first) = first_datagram_relay(&server).await;

    let connecting = BudConnector::connect(server.client_config(relay.addr))
        .await
        .expect("connect");
    let request = pattern(600, 1);
    let (mut send, mut recv) = connecting.connection().open_bi().await.expect("open");
    send.write_all(&request).await.expect("write");
    send.finish().expect("finish");

    // Nothing leaves before the application releases the first flight.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(relay.seen().is_empty(), "the first flight left early");
    connecting.release();

    // The server answers a request it can only have learnt from the first datagram: every
    // later datagram of the client is dropped by the relay.
    let response = within("0-RTT response", recv.read_to_end(1 << 20))
        .await
        .expect("read");
    assert_eq!(response, request);

    let seen = relay.seen();
    let forwarded: Vec<_> = seen
        .iter()
        .filter(|s| s.dir == Dir::ToServer && s.forwarded)
        .collect();
    assert_eq!(forwarded.len(), 1);
    assert_eq!(forwarded[0].index, 0);
    assert!(forwarded[0].data.len() >= 1200);
    assert_eq!(server.listener.stats().datagrams_received, 1);
    assert_eq!(server.accepted().len(), 1);
    assert!(
        server.confirmed().is_empty(),
        "nothing confirmed the handshake yet"
    );

    // Once the path is open the handshake completes and reports 0-RTT as accepted.
    only_first.store(false, Ordering::SeqCst);
    let client = within("handshake", connecting.established())
        .await
        .expect("handshake");
    assert!(client.zero_rtt_accepted);
    assert_eq!(echo(&client.connection, b"after").await, b"after");
    assert_eq!(server.wait_confirmed(1).await, [true]);
    assert_eq!(server.accepted().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn datagram_travels_in_the_first_datagram() {
    let server = EchoServer::start();
    let (relay, only_first) = first_datagram_relay(&server).await;

    let connecting = BudConnector::connect(server.client_config(relay.addr))
        .await
        .expect("connect");
    let payload = Bytes::from(pattern(400, 2));
    connecting
        .connection()
        .send_datagram(payload.clone())
        .expect("send datagram");
    connecting.release();

    let back = within(
        "0-RTT datagram echo",
        connecting.connection().read_datagram(),
    )
    .await
    .expect("read datagram");
    assert_eq!(back, payload);
    assert_eq!(server.listener.stats().datagrams_received, 1);

    only_first.store(false, Ordering::SeqCst);
    let client = within("handshake", connecting.established())
        .await
        .expect("handshake");
    assert!(client.zero_rtt_accepted);
    drop(relay);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn several_requests_fit_the_first_flight() {
    let server = EchoServer::start();
    let relay = Relay::transparent(server.addr).await;
    let connecting = BudConnector::connect(server.client_config(relay.addr))
        .await
        .expect("connect");

    // More than one datagram of early data: 20 requests of 3 kB each.
    let mut streams = Vec::new();
    for i in 0..20u8 {
        let request = pattern(3000, i);
        let (mut send, recv) = connecting.connection().open_bi().await.expect("open");
        send.write_all(&request).await.expect("write");
        send.finish().expect("finish");
        streams.push((request, recv));
    }
    // `established` releases the first flight by itself.
    let client = within("handshake", connecting.established())
        .await
        .expect("handshake");
    assert!(client.zero_rtt_accepted);
    for (request, mut recv) in streams {
        let response = within("response", recv.read_to_end(1 << 20))
            .await
            .expect("read");
        assert_eq!(response, request);
    }
    // The first datagram carried the handshake message and early data, nothing else
    // preceded it, and it was full-sized.
    let first = &relay.datagrams(Dir::ToServer)[0];
    assert!(first.len() >= 1200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_can_refuse_zero_rtt() {
    let server = EchoServer::start_with(|config| config.accept_zero_rtt = false);
    let connecting = BudConnector::connect(server.client_config(server.addr))
        .await
        .expect("connect");
    let (mut send, mut recv) = connecting.connection().open_bi().await.expect("open");
    send.write_all(b"early").await.expect("write");
    let _ = send.finish();

    let client = within("handshake", connecting.established())
        .await
        .expect("handshake");
    assert!(!client.zero_rtt_accepted);
    // The early stream is gone on both sides...
    assert!(
        within("early stream", recv.read_to_end(1 << 20))
            .await
            .is_err()
    );
    // ...and the connection works normally from here on.
    assert_eq!(echo(&client.connection, b"again").await, b"again");
    // Read only now: the client can finish its handshake before the server's accept
    // loop has recorded the connection, but not get an echo before that.
    assert!(!server.accepted()[0].zero_rtt);
    assert_eq!(server.wait_confirmed(1).await, [true]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn abandoned_attempt_is_closed() {
    let server = EchoServer::start();
    // Dropping the attempt before releasing it must not leave a connection hanging on the
    // server, and must not panic or leak the driver task.
    let connecting = BudConnector::connect(server.client_config(server.addr))
        .await
        .expect("connect");
    drop(connecting);

    // A black-holed attempt ends with a timeout.
    let relay = Relay::start(server.addr, |_, _, _| false).await;
    let mut config = server.client_config(relay.addr);
    config.handshake_timeout = Duration::from_millis(800);
    let connecting = BudConnector::connect(config).await.expect("connect");
    assert!(matches!(
        connecting.established().await,
        Err(Error::HandshakeTimeout)
    ));

    // The server is still fine.
    let client = connect(server.client_config(server.addr)).await;
    assert_eq!(echo(&client.connection, b"ok").await, b"ok");
}
