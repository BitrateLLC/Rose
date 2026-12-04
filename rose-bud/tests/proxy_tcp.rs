//! TCP relay through a `BudServer` and the `BudClient` library, over loopback UDP.

mod common;

use common::proxy::*;
use common::*;
use rose_bud::rose_core::Destination;
use rose_bud::{BudClient, Error, Status, UserKey};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
    let traffic = server.dialer.traffic("alice");
    assert_eq!((traffic.tcp_up, traffic.tcp_down), (10, 10));
    assert_eq!(traffic.tcp_sessions, 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_megabyte_echo_keeps_every_byte() {
    let server = ProxyServer::start().await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let client = BudClient::new(server.client_config()).expect("client");

    let data = Lcg(42).bytes(6 << 20);
    let back = round_trip(&client, &target.destination(), &data).await;
    assert_eq!(back.len(), data.len());
    assert_eq!(hash(&back), hash(&data));

    let traffic = server.dialer.traffic("alice");
    assert_eq!((traffic.tcp_up, traffic.tcp_down), (6 << 20, 6 << 20));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn download_and_upload_of_megabytes() {
    let server = ProxyServer::start().await;
    let client = BudClient::new(server.client_config()).expect("client");

    // Download: the target sends and closes; the client has nothing to say.
    let source = TcpTarget::start(TargetMode::Source(5 << 20)).await;
    let back = round_trip(&client, &source.destination(), b"").await;
    let expected: Vec<u8> = pattern(64 * 1024, 11)
        .into_iter()
        .cycle()
        .take(5 << 20)
        .collect();
    assert_eq!(hash(&back), hash(&expected));

    // Upload: the target reads until the FIN and reports how much arrived.
    let counter = TcpTarget::start(TargetMode::AnswerAfterFin).await;
    let data = Lcg(7).bytes(5 << 20);
    let answer = round_trip(&client, &counter.destination(), &data).await;
    assert_eq!(answer, format!("received {} bytes", 5 << 20).as_bytes());
    assert_eq!(hash(&counter.connection(0).received), hash(&data));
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
async fn half_close_from_the_target() {
    let server = ProxyServer::start().await;
    let target = TcpTarget::start(TargetMode::GreetAndHalfClose).await;
    let client = BudClient::new(server.client_config()).expect("client");

    let stream = client
        .connect_tcp(&target.destination())
        .await
        .expect("connect_tcp");
    let (mut send, mut recv) = stream.into_split();
    // The target's FIN arrives as the end of the receiving side...
    let mut greeting = Vec::new();
    within("greeting", recv.read_to_end(&mut greeting))
        .await
        .expect("read");
    assert_eq!(greeting, b"hello from target");
    assert!(!target.connection(0).eof);

    // ...while the other direction keeps working.
    send.write_all(b"still ").await.expect("write");
    tokio::time::sleep(Duration::from_millis(100)).await;
    send.write_all(b"talking").await.expect("write");
    let seen = target.wait_for(0, |c| c.received.len() == 13).await;
    assert_eq!(seen.received, b"still talking");
    assert!(!seen.eof);
    send.finish().expect("finish");
    target.wait_for(0, |c| c.eof).await;

    // Both directions ended: the session is closed on the server.
    within("session close", async {
        while server.dialer.traffic("alice").tcp_sessions_closed < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn abort_from_the_client_closes_the_target_connection() {
    let server = ProxyServer::start().await;
    let target = TcpTarget::start(TargetMode::Sink).await;
    let client = BudClient::new(server.client_config()).expect("client");

    let stream = client
        .connect_tcp(&target.destination())
        .await
        .expect("connect_tcp");
    let (mut send, mut recv) = stream.into_split();
    send.write_all(b"partial").await.expect("write");
    recv.status().await.expect("status");
    target.wait_for(0, |c| !c.received.is_empty()).await;
    // RESET_STREAM instead of a clean end: the server drops the target connection.
    send.reset();
    target.wait_for(0, |c| c.eof).await;
    // The receiving side is aborted by the server in turn.
    let mut rest = Vec::new();
    assert!(
        within("read after abort", recv.read_to_end(&mut rest))
            .await
            .is_err()
    );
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_concurrent_streams() {
    let server = ProxyServer::start().await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let client = BudClient::new(server.client_config()).expect("client");

    // More than the 64 streams 0-RTT allows, all started before the handshake is done.
    let mut tasks = Vec::new();
    for index in 0..200usize {
        let client = client.clone();
        let destination = target.destination();
        tasks.push(tokio::spawn(async move {
            let data = Lcg(index as u64).bytes(1000 + index * 97);
            let back = round_trip(&client, &destination, &data).await;
            assert_eq!(hash(&back), hash(&data), "stream {index}");
        }));
    }
    for task in tasks {
        task.await.expect("stream task");
    }
    assert_eq!(client.connections_opened(), 1);
    assert_eq!(target.accepted(), 200);
}

/// Waits until the server has not sent anything for a second and returns its count of
/// sent datagrams.
async fn settled_sent(server: &ProxyServer) -> u64 {
    let mut last = server.listener.stats().datagrams_sent;
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let now = server.listener.stats().datagrams_sent;
        if now == last {
            return now;
        }
        last = now;
    }
}

/// A relay that, while `only_first` is set, lets through nothing from the client except
/// its very first datagram.
async fn first_datagram_relay(server: &ProxyServer) -> (Relay, Arc<AtomicBool>) {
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
async fn first_request_rides_in_the_first_datagram() {
    let server = ProxyServer::start().await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let (relay, only_first) = first_datagram_relay(&server).await;
    let client = BudClient::new(server.client_config_via(relay.addr)).expect("client");

    // Nothing is sent before the first request.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(relay.seen().is_empty());

    let stream = client
        .connect_tcp_with(&target.destination(), b"early bytes")
        .await
        .expect("connect_tcp");
    let (mut send, mut recv) = stream.into_split();

    // The server dials the target on the strength of the first datagram alone: every
    // later datagram of the client is dropped by the relay.
    target.wait_accepted(1).await;
    assert_eq!(server.listener.stats().datagrams_received, 1);
    let forwarded: Vec<_> = relay
        .seen()
        .into_iter()
        .filter(|s| s.dir == Dir::ToServer && s.forwarded)
        .collect();
    assert_eq!(forwarded.len(), 1);
    assert!(forwarded[0].data.len() >= 1200);
    // The server already answered the request: the destination is connected.
    within("status", recv.status()).await.expect("status");

    // But the client's bytes are held back until it has proven that it is live: until
    // then the first flight could be a replay.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(target.connection(0).received.is_empty());
    assert_eq!(server.listener.stats().datagrams_received, 1);

    // Open the path: the handshake completes and the early bytes reach the target.
    only_first.store(false, Ordering::SeqCst);
    let seen = target.wait_for(0, |c| c.received.len() == 11).await;
    assert_eq!(seen.received, b"early bytes");
    let mut echo = [0u8; 11];
    within("echo", recv.read_exact(&mut echo))
        .await
        .expect("read");
    assert_eq!(&echo, b"early bytes");
    assert!(
        within("handshake", client.connect())
            .await
            .expect("handshake")
    );

    send.write_all(b" and later").await.expect("write");
    send.finish().expect("finish");
    let mut rest = Vec::new();
    within("rest", recv.read_to_end(&mut rest))
        .await
        .expect("read");
    assert_eq!(rest, b" and later");
    assert_eq!(client.connections_opened(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_zero_rtt_the_request_waits_for_the_handshake() {
    let server = ProxyServer::start().await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let (relay, only_first) = first_datagram_relay(&server).await;
    let client =
        BudClient::new(server.client_config_via(relay.addr).with_zero_rtt(false)).expect("client");

    let request = tokio::spawn({
        let (client, destination) = (client.clone(), target.destination());
        async move { round_trip(&client, &destination, b"patient").await }
    });
    // The first datagram reaches the server but carries no request.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(server.listener.stats().datagrams_received >= 1);
    assert_eq!(target.accepted(), 0);
    assert!(server.dialer.tcp_requests().is_empty());

    only_first.store(false, Ordering::SeqCst);
    assert_eq!(request.await.expect("request"), b"patient");
    assert_eq!(target.accepted(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_without_zero_rtt_serves_patient_clients() {
    let server = ProxyServer::start_with(|config| config.accept_zero_rtt = false).await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let client = BudClient::new(server.client_config().with_zero_rtt(false)).expect("client");
    assert_eq!(
        round_trip(&client, &target.destination(), b"1-RTT").await,
        b"1-RTT"
    );
    assert!(
        !client.connect().await.expect("handshake"),
        "0-RTT was not accepted"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconnects_after_the_connection_died() {
    let server = ProxyServer::start().await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let client = BudClient::new(server.client_config()).expect("client");
    assert_eq!(
        round_trip(&client, &target.destination(), b"one").await,
        b"one"
    );

    // The server closes the connection; the client notices and opens a new one for
    // the next request.
    server.connection(0).await.close(7u32.into(), b"go away");
    within("death notice", async {
        while client.connection().is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert_eq!(
        round_trip(&client, &target.destination(), b"two").await,
        b"two"
    );
    assert_eq!(client.connections_opened(), 2);
    assert_eq!(server.connection_count(), 2);

    // Closing from the client side works the same way.
    client.close();
    assert_eq!(
        round_trip(&client, &target.destination(), b"three").await,
        b"three"
    );
    assert_eq!(client.connections_opened(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn users_are_separated_and_strangers_rejected() {
    let bob_key = UserKey::generate();
    let server = ProxyServer::start_with(|config| {
        config
            .users
            .push(rose_bud::BudUser::new("bob", bob_key.clone()));
    })
    .await;
    let echo = TcpTarget::start(TargetMode::Echo).await;
    let sink = TcpTarget::start(TargetMode::AnswerAfterFin).await;

    let alice = BudClient::new(server.client_config()).expect("client");
    let bob =
        BudClient::new(server.client_config_for(server.addr, bob_key.clone())).expect("client");
    assert_eq!(
        round_trip(&alice, &echo.destination(), &[1u8; 3000])
            .await
            .len(),
        3000
    );
    round_trip(&bob, &sink.destination(), &[2u8; 500]).await;

    // Every request is attributed to its user.
    let requests = server.dialer.tcp_requests();
    assert!(requests.contains(&("alice".to_string(), echo.addr.to_string())));
    assert!(requests.contains(&("bob".to_string(), sink.addr.to_string())));
    assert_eq!(requests.len(), 2);
    let (a, b) = (server.dialer.traffic("alice"), server.dialer.traffic("bob"));
    assert_eq!((a.tcp_up, a.tcp_down), (3000, 3000));
    assert_eq!(
        (b.tcp_up, b.tcp_down),
        (500, "received 500 bytes".len() as u64)
    );

    // Somebody with the server's public key but no user key gets no answer at all.
    let mut config = server.client_config_for(server.addr, UserKey::generate());
    config.handshake_timeout = Duration::from_millis(700);
    let stranger = BudClient::new(config).expect("client");
    // Let Alice's and Bob's connections fall silent first (their keep-alives are many
    // seconds away), so that every datagram the server sends from here on would be an
    // answer to the stranger.
    let sent_before = settled_sent(&server).await;
    let mut stream = stranger
        .connect_tcp(&echo.destination())
        .await
        .expect("queued locally");
    assert!(within("status", stream.established()).await.is_err());
    assert!(matches!(
        within("handshake", stranger.connect()).await,
        Err(Error::HandshakeTimeout)
    ));
    assert_eq!(
        server.dialer.tcp_requests().len(),
        2,
        "nothing was dialled for the stranger"
    );
    assert!(server.listener.stats().flights_unauthenticated >= 1);
    assert_eq!(server.listener.stats().datagrams_sent, sent_before);

    // A user that is removed cannot come back; one that is added can connect.
    let carol_key = UserKey::generate();
    server
        .server
        .update_users(vec![
            rose_bud::BudUser::new("alice", server.user_key.clone()),
            rose_bud::BudUser::new("carol", carol_key.clone()),
        ])
        .expect("update users");
    let carol = BudClient::new(server.client_config_for(server.addr, carol_key)).expect("client");
    assert_eq!(round_trip(&carol, &echo.destination(), b"hi").await, b"hi");
    let mut config = server.client_config_for(server.addr, bob_key);
    config.handshake_timeout = Duration::from_millis(700);
    let bob_again = BudClient::new(config).expect("client");
    assert!(within("handshake", bob_again.connect()).await.is_err());
}

/// A stream opened in the first flight keeps the flow control credit the client assumed
/// until the server raises it; the server's window has to be in the range where it does
/// so in time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_flight_streams_get_their_window_raised() {
    // The largest window that is accepted: the upload passes the assumed credit.
    let server = ProxyServer::start_with(|config| {
        config.transport.stream_receive_window = 8 * rose_bud::ZERO_RTT_MAX_STREAM_DATA;
    })
    .await;
    let target = TcpTarget::start(TargetMode::AnswerAfterFin).await;
    let client = BudClient::new(server.client_config()).expect("client");
    let data = Lcg(5).bytes(3 * rose_bud::ZERO_RTT_MAX_STREAM_DATA as usize);
    let answer = round_trip(&client, &target.destination(), &data).await;
    assert_eq!(answer, format!("received {} bytes", data.len()).as_bytes());
    assert_eq!(hash(&target.connection(0).received), hash(&data));
    assert_eq!(client.connections_opened(), 1);

    // Windows outside the range are refused when the server binds.
    for window in [
        rose_bud::ZERO_RTT_MAX_STREAM_DATA - 1,
        8 * rose_bud::ZERO_RTT_MAX_STREAM_DATA + 8,
    ] {
        let mut config = rose_bud::BudServerConfig::new(
            rose_bud::rose_core::Endpoint::new("127.0.0.1", 0),
            rose_bud::ServerKeys::generate(),
            vec![rose_bud::BudUser::new("alice", UserKey::generate())],
        );
        config.transport.stream_receive_window = window;
        let server = rose_bud::BudServer::new(config).expect("server");
        assert!(
            matches!(server.bind().await, Err(Error::Config(_))),
            "window {window}"
        );
    }
}
