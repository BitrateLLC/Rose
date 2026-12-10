//! TCP relay through a `BudServer` and the `BudClient` library, over loopback UDP.

mod common;

use common::proxy::*;
use common::*;
use rose_bud::rose_core::Destination;
use rose_bud::{BudClient, Error, Status};
use std::time::Duration;
use tokio::io::AsyncReadExt;

/// Sends `data`, closes the sending side and returns everything that comes back.
async fn round_trip(client: &BudClient, destination: &Destination, data: &[u8]) -> Vec<u8> {
    let stream = within("connect_tcp", client.connect_tcp(destination))
        .await
        .expect("connect_tcp");
    let (mut send, mut recv) = stream.into_split();
    let data = data.to_vec();
    // Write and read at the same time: an echo of megabytes does not fit any window.
    let writer = tokio::spawn(async move {
        send.write_all(&data).await.expect("write");
        send.finish().expect("finish");
    });
    let mut back = Vec::new();
    within("read to end", recv.read_to_end(&mut back))
        .await
        .expect("read");
    writer.await.expect("writer");
    back
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn small_echo() {
    let server = ProxyServer::start().await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let client = BudClient::new(server.client_config()).expect("client");

    assert_eq!(
        round_trip(&client, &target.destination(), b"hello bud").await,
        b"hello bud"
    );
    // A second request reuses the outer connection.
    assert_eq!(round_trip(&client, &target.destination(), b"x").await, b"x");
    assert_eq!(round_trip(&client, &target.destination(), b"").await, b"");
    assert_eq!(client.connections_opened(), 1);
    assert_eq!(server.connection_count(), 1);

    // The dialer was asked in the user's name, and its traffic hook saw the bytes.
    let requests = server.dialer.tcp_requests();
    assert_eq!(requests.len(), 3);
    assert!(
        requests
            .iter()
            .all(|(user, dest)| user == "alice" && *dest == target.addr.to_string())
    );
    let traffic = server
        .dialer
        .traffic_when("alice", |t| (t.tcp_up, t.tcp_down) == (10, 10))
        .await;
    assert_eq!((traffic.tcp_up, traffic.tcp_down), (10, 10));
    assert_eq!(traffic.tcp_sessions, 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn half_close_from_the_client() {
    let server = ProxyServer::start().await;
    let target = TcpTarget::start(TargetMode::AnswerAfterFin).await;
    let client = BudClient::new(server.client_config()).expect("client");

    let stream = client
        .connect_tcp(&target.destination())
        .await
        .expect("connect_tcp");
    let (mut send, mut recv) = stream.into_split();
    send.write_all(b"request body").await.expect("write");
    // Nothing comes back while the sending side is open: the target waits for the FIN.
    let mut byte = [0u8; 1];
    assert!(
        tokio::time::timeout(Duration::from_millis(300), recv.read(&mut byte))
            .await
            .is_err()
    );
    assert!(!target.connection(0).eof);

    // The FIN travels to the target, and the answer still travels back.
    send.finish().expect("finish");
    let seen = target.wait_for(0, |c| c.eof).await;
    assert_eq!(seen.received, b"request body");
    let mut answer = Vec::new();
    within("answer", recv.read_to_end(&mut answer))
        .await
        .expect("read");
    assert_eq!(answer, b"received 12 bytes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connection_refused_is_reported_as_a_status() {
    let server = ProxyServer::start().await;
    let client = BudClient::new(server.client_config()).expect("client");
    // A port nobody listens on.
    let free = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    };

    let mut stream = client
        .connect_tcp(&destination(free))
        .await
        .expect("connect_tcp");
    let error = within("status", stream.established())
        .await
        .expect_err("refused");
    assert!(matches!(error, Error::Status(Status::Refused)), "{error:?}");

    // Without asking for the status the failure shows on the first read.
    let stream = client
        .connect_tcp(&destination(free))
        .await
        .expect("connect_tcp");
    let (_send, mut recv) = stream.into_split();
    let error = within("read", recv.read_u8()).await.expect_err("refused");
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);

    // The outer connection is unharmed.
    let target = TcpTarget::start(TargetMode::Echo).await;
    assert_eq!(
        round_trip(&client, &target.destination(), b"ok").await,
        b"ok"
    );
    assert_eq!(client.connections_opened(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_denial_is_reported_as_a_status() {
    let server = ProxyServer::start().await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let client = BudClient::new(server.client_config()).expect("client");
    server.dialer.deny_user("alice");
    let mut stream = client
        .connect_tcp(&target.destination())
        .await
        .expect("connect_tcp");
    let error = within("status", stream.established())
        .await
        .expect_err("denied");
    assert!(matches!(error, Error::Status(Status::Denied)), "{error:?}");
    assert_eq!(target.accepted(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn domain_names_are_resolved_by_the_server() {
    let server = ProxyServer::start().await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let client = BudClient::new(server.client_config()).expect("client");
    let by_name = Destination::domain("localhost", target.addr.port());
    assert_eq!(round_trip(&client, &by_name, b"by name").await, b"by name");
    assert_eq!(
        server.dialer.tcp_requests(),
        [(
            "alice".to_string(),
            format!("localhost:{}", target.addr.port())
        )]
    );
}
