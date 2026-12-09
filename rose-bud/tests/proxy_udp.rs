//! UDP relay through a `BudServer` and the `BudClient` library, over loopback UDP.

mod common;

use bytes::Bytes;
use common::proxy::*;
use common::*;
use rose_bud::rose_core::{Address, Destination};
use rose_bud::{BudClient, BudUdpSession, BudUser, CongestionControl, Error, QuicPolicy, UserKey};
use std::net::{Ipv4Addr, SocketAddr};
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

/// Sends `payload` until an answer arrives; returns the answer and the number of sends.
async fn send_until_answered(
    session: &mut BudUdpSession,
    destination: &Destination,
    payload: &[u8],
) -> (Bytes, usize) {
    for attempt in 1..=50 {
        session
            .send_to(payload, destination)
            .await
            .expect("send_to");
        if let Some((answer, _)) = receive_within(session, Duration::from_millis(200)).await {
            return (answer, attempt);
        }
    }
    panic!("no answer after 50 packets");
}

/// A destination on port 443 of a documentation address; the test dialer redirects it.
fn port_443() -> Destination {
    Destination::new(Address::Ipv4(Ipv4Addr::new(203, 0, 113, 7)), 443)
}

/// The first datagram of a QUIC version 1 connection: a 1200-byte Initial packet with
/// an 8-byte destination connection id, no token and a Length field covering the rest.
fn quic_initial(seed: u8) -> Vec<u8> {
    quic_initial_of(1200, seed)
}

/// Like [`quic_initial`], with a datagram of `len` bytes.
fn quic_initial_of(len: usize, seed: u8) -> Vec<u8> {
    let mut packet = vec![0xc3, 0x00, 0x00, 0x00, 0x01, 0x08];
    packet.extend_from_slice(&[seed; 8]);
    packet.push(0x00); // source connection id length
    packet.push(0x00); // token length
    let rest = len - packet.len() - 2;
    packet.extend_from_slice(&(0x4000 | rest as u16).to_be_bytes());
    packet.extend(pattern(rest, seed));
    assert_eq!(packet.len(), len);
    packet
}

/// A QUIC short-header packet of `len` bytes.
fn quic_short(len: usize, seed: u8) -> Vec<u8> {
    let mut packet = pattern(len, seed);
    packet[0] = 0x40 | (packet[0] & 0x3f);
    packet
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
async fn one_session_reaches_many_destinations_from_one_port() {
    let server = ProxyServer::start().await;
    let (first, second) = (UdpEcho::start().await, UdpEcho::start().await);
    let client = BudClient::new(server.client_config()).expect("client");
    let mut session = client.udp_session();
    let mut other = client.udp_session();
    assert_ne!(session.id(), other.id());

    for round in 0..5u8 {
        let (answer, source) = exchange(&mut session, &first.destination(), &[1, round]).await;
        assert_eq!((&answer[..], source), (&[1, round][..], first.addr));
        let (answer, source) = exchange(&mut session, &second.destination(), &[2, round]).await;
        assert_eq!((&answer[..], source), (&[2, round][..], second.addr));
        let (answer, source) = exchange(&mut other, &first.destination(), &[3, round]).await;
        assert_eq!((&answer[..], source), (&[3, round][..], first.addr));
    }

    // One session is one outbound socket: both destinations saw the same source port.
    // The other session has its own.
    let seen_by_first = first.sources();
    let seen_by_second = second.sources();
    assert_eq!(seen_by_first.len(), 10);
    assert_eq!(seen_by_second.len(), 5);
    let session_port = seen_by_second[0].port();
    assert!(
        seen_by_second
            .iter()
            .all(|source| source.port() == session_port)
    );
    let ports: std::collections::HashSet<u16> =
        seen_by_first.iter().map(SocketAddr::port).collect();
    assert_eq!(ports.len(), 2);
    assert!(ports.contains(&session_port));

    // A domain name is resolved by the server; the answer names the address it came
    // from. (A name of the test's own: what `localhost` resolves to, and in which
    // order, is the machine's business.)
    server
        .dialer
        .resolve_udp_host("echo.test", vec![first.addr.ip()]);
    let by_name = Destination::new(Address::Domain("echo.test".into()), first.addr.port());
    let (answer, source) = exchange(&mut session, &by_name, b"by name").await;
    assert_eq!((&answer[..], source), (&b"by name"[..], first.addr));
    assert!(server.dialer.udp_requests().contains(&(
        "alice".to_string(),
        format!("echo.test:{}", first.addr.port())
    )));
    assert_eq!(client.connections_opened(), 1);
}

/// UDP gives no sign of an address that does not answer, so a name with several
/// addresses is relayed to the first one the relay has a socket for, and stays there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_with_several_addresses_is_relayed_to_the_first() {
    let server = ProxyServer::start().await;
    let echo = UdpEcho::start().await;
    let client = BudClient::new(server.client_config()).expect("client");
    let mut session = client.udp_session();
    // The same port on another loopback address: nobody listens there.
    let elsewhere: std::net::IpAddr = "127.0.0.2".parse().unwrap();
    let port = echo.addr.port();

    server
        .dialer
        .resolve_udp_host("first.test", vec![echo.addr.ip(), elsewhere]);
    let name = Destination::new(Address::Domain("first.test".into()), port);
    for round in 0..3u8 {
        let (answer, source) = exchange(&mut session, &name, &[round]).await;
        assert_eq!((&answer[..], source), (&[round][..], echo.addr));
    }
    // One resolution: the route is remembered.
    let resolutions = server
        .dialer
        .udp_requests()
        .iter()
        .filter(|(_, destination)| destination.starts_with("first.test:"))
        .count();
    assert_eq!(resolutions, 1);

    // The other way round the packets go where nobody answers; the relay does not
    // guess.
    server
        .dialer
        .resolve_udp_host("second.test", vec![elsewhere, echo.addr.ip()]);
    let name = Destination::new(Address::Domain("second.test".into()), port);
    let before = echo.sources().len();
    session.send_to(b"lost", &name).await.expect("send_to");
    assert!(
        receive_within(&mut session, Duration::from_millis(500))
            .await
            .is_none()
    );
    assert_eq!(echo.sources().len(), before);
}

/// A connection that closes while destinations are still being resolved used to leave
/// the sockets those resolutions went on to bind, and the tasks reading them, behind
/// for good: nothing was left that would ever close them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_connection_leaves_no_udp_sockets_behind() {
    let server = ProxyServer::start().await;
    let echo = UdpEcho::start().await;
    assert_eq!(server.server.live_udp_relays(), 0);

    // The control: a connection with sessions, closed in good order.
    let client = BudClient::new(server.client_config()).expect("client");
    let mut sessions: Vec<_> = (0..4).map(|_| client.udp_session()).collect();
    for session in &mut sessions {
        exchange(session, &echo.destination(), b"ping").await;
    }
    assert_eq!(server.server.live_udp_relays(), 1);
    assert_eq!(server.server.udp_sessions(), 4);
    client.close();
    within("relay gone", async {
        while server.server.live_udp_relays() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;

    // Now with resolutions in flight when the connection closes.
    server
        .dialer
        .resolve_udp_host("slow.test", vec![echo.addr.ip()]);
    let client = BudClient::new(server.client_config()).expect("client");
    within("handshake", client.connect())
        .await
        .expect("handshake");
    server.dialer.hold_udp();
    let sessions: Vec<_> = (0..8).map(|_| client.udp_session()).collect();
    let name = Destination::new(Address::Domain("slow.test".into()), echo.addr.port());
    for session in &sessions {
        session.send_to(b"ping", &name).await.expect("send_to");
    }
    // All eight are being resolved.
    within("resolutions", async {
        while server
            .dialer
            .udp_requests()
            .iter()
            .filter(|(_, destination)| destination.starts_with("slow.test:"))
            .count()
            < 8
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let before = echo.sources().len();
    client.close();
    within("server close", server.connection(1).await.closed()).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    server.dialer.release_udp();

    within("relay gone", async {
        while server.server.live_udp_relays() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert_eq!(server.server.udp_sessions(), 0);
    // And nothing was sent on behalf of a client that is gone.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(echo.sources().len(), before);
    drop(sessions);
}

/// One more session than a connection may have used to get no socket at all, until
/// one of the others had been idle for a minute. Now the one that was idle the longest
/// makes room.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_session_too_many_replaces_the_idlest() {
    let server = ProxyServer::start_with(|config| config.max_udp_sessions = 3).await;
    let echo = UdpEcho::start().await;
    let client = BudClient::new(server.client_config()).expect("client");
    let mut sessions: Vec<_> = (0..3).map(|_| client.udp_session()).collect();
    for (index, session) in sessions.iter_mut().enumerate() {
        exchange(session, &echo.destination(), &[index as u8]).await;
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let ports: Vec<u16> = echo.sources().iter().map(SocketAddr::port).collect();
    assert_eq!(server.server.udp_sessions(), 3);
    // The first session is used again: the second is now the idlest.
    exchange(&mut sessions[0], &echo.destination(), b"again").await;

    let mut fourth = client.udp_session();
    let (answer, _) = exchange(&mut fourth, &echo.destination(), b"fourth").await;
    assert_eq!(&answer[..], b"fourth");
    assert_eq!(server.server.udp_sessions(), 3);
    // The first and the third kept their sockets...
    for index in [0usize, 2] {
        exchange(&mut sessions[index], &echo.destination(), b"kept").await;
        assert_eq!(echo.sources().last().unwrap().port(), ports[index]);
    }
    // ...the second lost its own, and gets a new one when it speaks again.
    let (answer, _) = send_until_answered(&mut sessions[1], &echo.destination(), b"back").await;
    assert_eq!(&answer[..], b"back");
    assert_ne!(echo.sources().last().unwrap().port(), ports[1]);
    assert_eq!(server.server.udp_sessions(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forgotten_flow_is_reset_and_bound_again() {
    let server = ProxyServer::start().await;
    let echo = UdpEcho::start().await;
    let client = BudClient::new(server.client_config()).expect("client");
    let mut session = client.udp_session();

    let mut rounds = 0u32;
    while client.udp_stats().tx_compact < 3 {
        rounds += 1;
        assert!(rounds < 100, "the flow never became compact");
        let payload = rounds.to_be_bytes();
        let (answer, _) = exchange(&mut session, &echo.destination(), &payload).await;
        assert_eq!(&answer[..], payload);
    }
    let before = client.udp_stats();
    assert_eq!(before.flow_resets_received, 0);

    // The server loses its receive table (as after a restart of its flow state): the
    // next compact datagram names a flow it does not know.
    server.server.forget_udp_flows();
    let (answer, attempts) = send_until_answered(&mut session, &echo.destination(), b"again").await;
    assert_eq!(&answer[..], b"again");
    // The packet that hit the unknown flow is lost, like any UDP packet may be; the
    // reset makes the next one carry the binding again.
    assert!((2..=4).contains(&attempts), "{attempts} attempts");
    let after = client.udp_stats();
    let down = server.server.udp_stats();
    assert!(
        down.flow_resets_sent >= 1 && down.dropped_unknown_flow >= 1,
        "{down:?}"
    );
    assert!(after.flow_resets_received >= 1, "{after:?}");
    assert!(after.tx_full > before.tx_full, "{after:?}");

    // And the flow settles on the compact form again.
    let compact = after.tx_compact;
    for round in 0..10u8 {
        let (answer, _) = exchange(&mut session, &echo.destination(), &[round]).await;
        assert_eq!(&answer[..], [round]);
    }
    assert!(client.udp_stats().tx_compact > compact);
    assert_eq!(client.connections_opened(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn users_are_accounted_separately() {
    let bob = UserKey::generate();
    let server = ProxyServer::start_with({
        let bob = bob.clone();
        move |config| config.users.push(BudUser::new("bob", bob))
    })
    .await;
    let echo = UdpEcho::start().await;
    let alice = BudClient::new(server.client_config()).expect("client");
    let bob = BudClient::new(server.client_config_for(server.addr, bob)).expect("client");
    let mut alice_session = alice.udp_session();
    let mut bob_session = bob.udp_session();

    for _ in 0..3 {
        let (answer, _) = exchange(&mut alice_session, &echo.destination(), &[7; 100]).await;
        assert_eq!(answer.len(), 100);
    }
    for _ in 0..2 {
        let (answer, _) = exchange(&mut bob_session, &echo.destination(), &[8; 50]).await;
        assert_eq!(answer.len(), 50);
    }
    // Both clients use session id 1 on their own connection; they do not mix.
    assert_eq!(alice_session.id(), bob_session.id());
    let ports: std::collections::HashSet<u16> =
        echo.sources().iter().map(SocketAddr::port).collect();
    assert_eq!(ports.len(), 2);

    let traffic = server
        .dialer
        .traffic_when("alice", |t| (t.udp_up, t.udp_down) == (300, 300))
        .await;
    assert_eq!((traffic.udp_up, traffic.udp_down), (300, 300));
    let traffic = server
        .dialer
        .traffic_when("bob", |t| (t.udp_up, t.udp_down) == (100, 100))
        .await;
    assert_eq!((traffic.udp_up, traffic.udp_down), (100, 100));
    let requests = server.dialer.udp_requests();
    assert_eq!(requests.len(), 2);
    assert!(requests.contains(&("alice".to_string(), echo.addr.to_string())));
    assert!(requests.contains(&("bob".to_string(), echo.addr.to_string())));

    // A stranger's packets reach nothing.
    let stranger =
        BudClient::new(server.client_config_for(server.addr, UserKey::generate())).expect("client");
    let mut session = stranger.udp_session();
    session
        .send_to(b"anyone?", &echo.destination())
        .await
        .expect("the first flight is sent blindly");
    assert!(
        receive_within(&mut session, Duration::from_millis(500))
            .await
            .is_none()
    );
    assert_eq!(echo.sources().len(), 5);
    assert_eq!(server.connection_count(), 2);
}

/// A dialer that limits the speed of a user answers the count of a UDP packet with a
/// pause. The relay waits it out before the next packet of that direction: the packets
/// of a limited user come late, in order, and none is dropped for it. A connection
/// that closes in the middle of a pause does not wait for its end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pause_the_dialer_asks_for_holds_the_next_packet_back() {
    const PAUSE: Duration = Duration::from_millis(150);
    const PACKETS: u8 = 5;
    let none = Duration::ZERO;
    for (what, up, down) in [("up", PAUSE, none), ("down", none, PAUSE)] {
        let server = ProxyServer::start().await;
        let echo = UdpEcho::start().await;
        let client = BudClient::new(server.client_config()).expect("client");
        let mut session = client.udp_session();
        // The flow is bound before the limit begins.
        let (answer, _) = exchange(&mut session, &echo.destination(), &[0xff; 100]).await;
        assert_eq!(answer.len(), 100);

        server.dialer.pause_udp(up, down);
        let started = std::time::Instant::now();
        for seed in 0..PACKETS {
            session
                .send_to(&[seed; 100], &echo.destination())
                .await
                .expect("send_to");
        }
        for seed in 0..PACKETS {
            let (answer, _) = within("udp answer", session.recv_from())
                .await
                .expect("session closed");
            assert_eq!(answer[..], [seed; 100], "{what}: packet {seed}");
        }
        // A pause lies between every two of them.
        let took = started.elapsed();
        assert!(
            took >= PAUSE * (u32::from(PACKETS) - 1),
            "{what}: {PACKETS} packets passed in {took:?}"
        );
    }

    // A pause far longer than the test: the packet it follows has passed, and closing
    // ends the relay all the same.
    let server = ProxyServer::start().await;
    let echo = UdpEcho::start().await;
    let client = BudClient::new(server.client_config()).expect("client");
    let mut session = client.udp_session();
    server
        .dialer
        .pause_udp(Duration::from_secs(600), Duration::from_secs(600));
    let (answer, _) = exchange(&mut session, &echo.destination(), b"ping").await;
    assert_eq!(&answer[..], b"ping");
    assert_eq!(server.server.live_udp_relays(), 1);
    client.close();
    within("relay gone", async {
        while server.server.live_udp_relays() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert_eq!(server.server.udp_sessions(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_sessions_lose_their_socket() {
    let server = ProxyServer::start_with(|config| {
        config.udp_idle_timeout = Duration::from_millis(500);
    })
    .await;
    let echo = UdpEcho::start().await;
    let client = BudClient::new(server.client_config()).expect("client");
    let mut session = client.udp_session();

    for round in 0..3u8 {
        let (answer, _) = exchange(&mut session, &echo.destination(), &[round]).await;
        assert_eq!(&answer[..], [round]);
    }
    let first_port = echo.sources()[0].port();
    assert!(
        echo.sources()
            .iter()
            .all(|source| source.port() == first_port)
    );

    // Longer than the idle timeout plus one sweep interval.
    tokio::time::sleep(Duration::from_millis(1800)).await;
    let (answer, _) = send_until_answered(&mut session, &echo.destination(), b"back").await;
    assert_eq!(&answer[..], b"back");
    let last = *echo.sources().last().unwrap();
    assert_ne!(last.port(), first_port, "the session kept its socket");
    assert_eq!(client.connections_opened(), 1);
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_block_drops_quic_to_port_443_only() {
    let server = ProxyServer::start().await;
    let echo = UdpEcho::start().await;
    server.dialer.redirect_udp_port(443, echo.addr);
    let client =
        BudClient::new(server.client_config().with_quic(QuicPolicy::Block)).expect("client");
    assert!(client.blocking_quic());
    let mut session = client.udp_session();

    // A QUIC flow to port 443: the Initial and everything after it on that flow vanish.
    session
        .send_to(&quic_initial(1), &port_443())
        .await
        .expect("send_to");
    session
        .send_to(&quic_initial(1), &port_443())
        .await
        .expect("send_to");
    session
        .send_to(&quic_short(300, 2), &port_443())
        .await
        .expect("send_to");
    assert!(
        receive_within(&mut session, Duration::from_millis(500))
            .await
            .is_none()
    );
    assert!(echo.sources().is_empty());
    let stats = client.udp_stats();
    assert_eq!((stats.quic_flows, stats.dropped_blocked), (1, 3));
    assert_eq!(stats.tx_full + stats.tx_compact, 0);

    // The same Initial to another port is relayed.
    let initial = quic_initial(3);
    let (answer, source) = exchange(&mut session, &echo.destination(), &initial).await;
    assert_eq!((hash(&answer), source), (hash(&initial), echo.addr));

    // Port 443 traffic that is not QUIC is relayed: a near miss (1199 bytes) and DTLS.
    let mut other = client.udp_session();
    let near_miss = &quic_initial(4)[..1199];
    let (answer, _) = exchange(&mut other, &port_443(), near_miss).await;
    assert_eq!(hash(&answer), hash(near_miss));
    let (answer, _) = exchange(&mut other, &port_443(), b"\x16\xfe\xfd not quic").await;
    assert_eq!(&answer[..], b"\x16\xfe\xfd not quic");

    let stats = client.udp_stats();
    assert_eq!((stats.quic_flows, stats.dropped_blocked), (2, 3));
    assert_eq!(server.server.udp_stats().dropped_blocked, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_tunnel_relays_quic_and_respects_its_packet_sizes() {
    let server = ProxyServer::start().await;
    let echo = UdpEcho::start().await;
    server.dialer.redirect_udp_port(443, echo.addr);
    let client =
        BudClient::new(server.client_config().with_quic(QuicPolicy::Tunnel)).expect("client");
    assert!(!client.blocking_quic());
    let mut session = client.udp_session();

    // The Initial is larger than any tunnel datagram on this path and arrives whole,
    // and so do short-header packets up to its size.
    let initial = quic_initial_of(1500, 1);
    let (answer, source) = exchange(&mut session, &port_443(), &initial).await;
    assert_eq!((hash(&answer), source), (hash(&initial), echo.addr));
    let short = quic_short(1500, 2);
    let (answer, _) = exchange(&mut session, &port_443(), &short).await;
    assert_eq!(hash(&answer), hash(&short));
    let small = quic_short(60, 3);
    let (answer, _) = exchange(&mut session, &port_443(), &small).await;
    assert_eq!(hash(&answer), hash(&small));

    let up = client.udp_stats();
    let down = server.server.udp_stats();
    assert_eq!((up.quic_flows, down.quic_flows), (1, 1));
    assert_eq!((up.dropped_blocked, up.dropped_oversize), (0, 0));
    assert_eq!(
        (up.tx_fragmented, down.tx_fragmented),
        (2, 2),
        "{up:?} {down:?}"
    );

    // A short-header packet above the size of the flow's first datagram is a path MTU
    // probe of the inner connection: when it does not fit a tunnel datagram it is
    // dropped, not made to fit.
    session
        .send_to(&quic_short(2000, 4), &port_443())
        .await
        .expect("send_to");
    assert!(
        receive_within(&mut session, Duration::from_millis(400))
            .await
            .is_none()
    );
    assert_eq!(client.udp_stats().dropped_oversize, 1);
    // The flow itself keeps working.
    let (answer, _) = exchange(&mut session, &port_443(), &small).await;
    assert_eq!(hash(&answer), hash(&small));

    // A flow that is not QUIC has no such limit.
    let mut other = client.udp_session();
    let big = pattern(2000, 5);
    let (answer, _) = exchange(&mut other, &port_443(), &big).await;
    assert_eq!(hash(&answer), hash(&big));
    assert_eq!(client.udp_stats().dropped_oversize, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_server_advice_applies_unless_the_client_decides() {
    let server = ProxyServer::start_with(|config| config.quic_advice = QuicPolicy::Block).await;
    let echo = UdpEcho::start().await;
    server.dialer.redirect_udp_port(443, echo.addr);

    // No policy of its own: the client follows the advice once it knows it.
    let follower = BudClient::new(server.client_config()).expect("client");
    assert!(!follower.blocking_quic());
    within("handshake", follower.connect())
        .await
        .expect("handshake");
    assert_eq!(
        follower.server_settings().expect("settings").quic,
        QuicPolicy::Block
    );
    assert!(follower.blocking_quic());
    let mut session = follower.udp_session();
    session
        .send_to(&quic_initial(1), &port_443())
        .await
        .expect("send_to");
    assert!(
        receive_within(&mut session, Duration::from_millis(400))
            .await
            .is_none()
    );
    assert_eq!(follower.udp_stats().dropped_blocked, 1);

    // A client that was told `tunnel` does not follow it.
    let decided =
        BudClient::new(server.client_config().with_quic(QuicPolicy::Tunnel)).expect("client");
    within("handshake", decided.connect())
        .await
        .expect("handshake");
    assert!(!decided.blocking_quic());
    let mut session = decided.udp_session();
    let initial = quic_initial(2);
    let (answer, _) = exchange(&mut session, &port_443(), &initial).await;
    assert_eq!(hash(&answer), hash(&initial));

    // `auto` on a line without loss relays.
    let server = ProxyServer::start().await;
    server.dialer.redirect_udp_port(443, echo.addr);
    let auto = BudClient::new(server.client_config().with_quic(QuicPolicy::Auto)).expect("client");
    within("handshake", auto.connect())
        .await
        .expect("handshake");
    assert!(!auto.blocking_quic());
    let mut session = auto.udp_session();
    let (answer, _) = exchange(&mut session, &port_443(), &initial).await;
    assert_eq!(hash(&answer), hash(&initial));
}

/// What a small flow sees of the tunnel while another flow offers `flood` bytes per
/// second to a direction of the tunnel that sends `RATE` (the client's when `uplink`,
/// else the server's): the round-trip times of its packets, how many it sent, and how
/// many payloads the sending end of that direction refused to queue.
async fn probe_beside_a_flood(flood: u64, uplink: bool) -> (Vec<Duration>, usize, u64) {
    const RATE: u64 = 625_000;
    const PACKET: usize = 1000;
    const RUN: Duration = Duration::from_secs(4);
    let server = ProxyServer::start_with(|config| {
        if !uplink {
            config.congestion = CongestionControl::Brutal;
        }
    })
    .await;
    // A round trip of 50 ms.
    let relay = DelayRelay::start(server.addr, Duration::from_millis(25)).await;
    let echo = UdpEcho::start().await;
    // Takes the flood and answers nothing, so that only the uplink is loaded.
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind sink");
    let sink_destination = if uplink {
        destination(sink.local_addr().unwrap())
    } else {
        // Every packet comes back: the flood is the server's to send.
        echo.destination()
    };
    let drain = tokio::spawn(async move {
        let mut buffer = vec![0u8; 2048];
        while sink.recv_from(&mut buffer).await.is_ok() {}
    });
    let config = if uplink {
        server
            .client_config_via(relay.addr)
            .with_congestion(CongestionControl::Brutal)
            .with_rates(RATE, 0)
    } else {
        server.client_config_via(relay.addr).with_rates(0, RATE)
    };
    let client = BudClient::new(config).expect("client");
    within("handshake", client.connect())
        .await
        .expect("handshake");

    let started = tokio::time::Instant::now();
    let flooder = tokio::spawn({
        let (session, mut answers) = client.udp_session().split();
        // What comes back of the flood is of no interest.
        tokio::spawn(async move { while answers.recv_from().await.is_some() {} });
        async move {
            let payload = vec![9u8; PACKET];
            let mut sent = 0u64;
            while started.elapsed() < RUN {
                // As many packets as the offered rate asks for by now.
                let due = (started.elapsed().as_secs_f64() * flood as f64) as u64 / PACKET as u64;
                while sent < due {
                    session
                        .send_to(&payload, &sink_destination)
                        .await
                        .expect("send_to");
                    sent += 1;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
    });

    let (sender, mut receiver) = client.udp_session().split();
    let destination = echo.destination();
    let prober = tokio::spawn(async move {
        let mut sent = 0usize;
        // The first second is left to the flood to fill what queue there is.
        tokio::time::sleep(Duration::from_secs(1)).await;
        while started.elapsed() < RUN {
            let stamp = started.elapsed().as_micros() as u64;
            sender
                .send_to(&stamp.to_be_bytes(), &destination)
                .await
                .expect("send_to");
            sent += 1;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // The session lasts as long as its sending half.
        (sent, sender)
    });
    let mut times = Vec::new();
    // Answers are waited for until a second after the last packet left.
    while let Ok(Some((payload, _))) =
        tokio::time::timeout_at(started + RUN + Duration::from_secs(1), receiver.recv_from()).await
    {
        let stamp = u64::from_be_bytes(payload[..8].try_into().expect("stamp"));
        times.push(started.elapsed() - Duration::from_micros(stamp));
    }
    flooder.await.expect("flooder");
    let (sent, _sender) = prober.await.expect("prober");
    drain.abort();
    times.sort();
    let dropped = if uplink {
        client.udp_stats().dropped_congested
    } else {
        server.server.udp_stats().dropped_congested
    };
    (times, sent, dropped)
}

/// A flow that offers more than the tunnel sends does not build a queue of seconds in
/// front of every other flow: what waits is bounded in time, and the excess is dropped
/// where a UDP socket would drop it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_does_not_delay_the_other_flows() {
    for uplink in [true, false] {
        let (times, sent, dropped) = probe_beside_a_flood(940_000, uplink).await;
        assert!(
            dropped > 0,
            "the flood was queued in full (uplink: {uplink})"
        );
        // Small packets find room where a full one does not: most of them get through.
        assert!(
            times.len() * 2 > sent,
            "{} of {sent} packets came back (uplink: {uplink})",
            times.len()
        );
        // 50 ms of path and at most some 75 ms of queue; without the bound the queue
        // is more than a second long by now.
        let p90 = times[times.len() * 9 / 10];
        println!(
            "beside a flood (uplink: {uplink}): median {:?}, p90 {p90:?}",
            times[times.len() / 2]
        );
        assert!(
            p90 < Duration::from_millis(250),
            "p90 {p90:?} (uplink: {uplink})"
        );
    }
}

/// Below the rate of the tunnel nothing is dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flow_below_the_rate_of_the_tunnel_loses_nothing() {
    let (times, sent, dropped) = probe_beside_a_flood(440_000, true).await;
    assert_eq!(dropped, 0);
    assert_eq!(times.len(), sent);
    let p90 = times[times.len() * 9 / 10];
    println!(
        "beside a busy flow: median {:?}, p90 {p90:?}",
        times[times.len() / 2]
    );
    assert!(p90 < Duration::from_millis(150), "p90 {p90:?}");
}
