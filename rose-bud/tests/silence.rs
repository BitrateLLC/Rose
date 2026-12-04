//! The server answers nothing it cannot authenticate: replays, garbage, other QUIC
//! versions and forged packets of this protocol all vanish without a reply.

mod common;

use bytes::Bytes;
use common::*;
use rose_bud::{BudConnector, BudListener};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::net::UdpSocket;

/// A party that sends raw datagrams to the server and listens for any reply.
struct Prober {
    socket: UdpSocket,
    listener: Arc<BudListener>,
    /// The server's receive counter when the prober started.
    base: u64,
    sent: AtomicU64,
}

impl Prober {
    async fn new(server: &EchoServer) -> Self {
        Self {
            socket: UdpSocket::bind("127.0.0.1:0").await.expect("bind prober"),
            listener: server.listener.clone(),
            base: server.listener.stats().datagrams_received,
            sent: AtomicU64::new(0),
        }
    }

    async fn send(&self, datagram: &[u8]) {
        self.socket
            .send_to(datagram, self.listener.local_addr())
            .await
            .expect("send probe");
        // Do not outrun the server's socket buffer: every probe must really be looked at.
        if self.sent.fetch_add(1, Ordering::Relaxed) % 8 == 7 {
            self.delivered().await;
        }
    }

    /// Waits until the server has read every probe sent so far, and returns their number.
    async fn delivered(&self) -> u64 {
        let sent = self.sent.load(Ordering::Relaxed);
        within("probe delivery", async {
            while self.listener.stats().datagrams_received - self.base < sent {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
        sent
    }

    /// Panics if anything arrives within `wait`.
    async fn expect_nothing(&self, wait: Duration) {
        self.delivered().await;
        let mut buf = [0u8; 2048];
        if let Ok(received) = tokio::time::timeout(wait, self.socket.recv_from(&mut buf)).await {
            let (len, from) = received.expect("recv");
            panic!("the server answered a probe: {len} bytes from {from}");
        }
    }
}

/// Runs one complete session through a relay and returns the relay with its capture.
/// When `close` is set the session is closed and fully drained on both sides.
async fn captured_session(server: &EchoServer, close: bool) -> (Relay, rose_bud::BudConnection) {
    let relay = Relay::transparent(server.addr).await;
    let connecting = BudConnector::connect(server.client_config(relay.addr))
        .await
        .expect("connect");
    let (mut send, mut recv) = connecting.connection().open_bi().await.expect("open");
    send.write_all(b"early request").await.expect("write");
    send.finish().expect("finish");
    let client = within("handshake", connecting.established())
        .await
        .expect("handshake");
    assert_eq!(
        within("response", recv.read_to_end(1 << 20))
            .await
            .expect("read"),
        b"early request"
    );
    let data = pattern(30_000, 1);
    assert_eq!(echo(&client.connection, &data).await, data);
    let datagram = Bytes::from_static(b"datagram");
    client
        .connection
        .send_datagram(datagram.clone())
        .expect("send");
    assert_eq!(
        within("datagram", client.connection.read_datagram())
            .await
            .expect("read"),
        datagram
    );
    if close {
        let index = server.accepted().len() - 1;
        client.connection.close(0u32.into(), b"bye");
        within("client drain", client.endpoint().wait_idle()).await;
        within("server close", server.connection(index).closed()).await;
    }
    (relay, client)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replays_of_a_finished_session_get_no_answer() {
    let server = EchoServer::start();
    let (relay, client) = captured_session(&server, true).await;
    drop(client);
    let captured = relay.datagrams(Dir::ToServer);
    assert!(captured.len() >= 5);

    let before = server.settled_sent(Duration::from_millis(400)).await;
    let prober = Prober::new(&server).await;
    for datagram in &captured {
        prober.send(datagram).await;
        prober.send(datagram).await;
    }
    // The same with one bit flipped somewhere in each datagram, and with the tail cut.
    let mut rng = Lcg(7);
    for datagram in &captured {
        let mut flipped = datagram.clone();
        let bit = rng.next() as usize % (flipped.len() * 8);
        flipped[bit / 8] ^= 1 << (bit % 8);
        prober.send(&flipped).await;
        let cut = 1 + rng.next() as usize % (datagram.len() - 1);
        prober.send(&datagram[..cut]).await;
    }
    prober.expect_nothing(Duration::from_millis(700)).await;

    let stats = server.listener.stats();
    assert_eq!(prober.delivered().await, captured.len() as u64 * 4);
    assert_eq!(stats.datagrams_sent, before, "{stats:?}");
    assert!(stats.flights_replayed >= 2, "{stats:?}");
    assert_eq!(stats.flights_accepted, 1, "{stats:?}");
    // (`incoming_ignored` may be non-zero here: a replayed Initial packet addressed to
    // the old connection's id gets as far as quinn offering it as a new connection,
    // which the accept loop ignores without a reply.)
    assert_eq!(server.accepted().len(), 1);

    // The server still serves real clients.
    let client = connect(server.client_config(server.addr)).await;
    assert_eq!(echo(&client.connection, b"alive").await, b"alive");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replays_during_a_live_session_get_no_answer() {
    let server = EchoServer::start();
    let (relay, client) = captured_session(&server, false).await;
    let captured = relay.datagrams(Dir::ToServer);

    // The connection is idle now (the keep-alive interval is far away), so anything the
    // server sends from here on would be a reaction to the replays.
    let before = server.settled_sent(Duration::from_millis(400)).await;
    let prober = Prober::new(&server).await;
    // The first flight from another port, twice, then everything else.
    prober.send(&captured[0]).await;
    prober.send(&captured[0]).await;
    for datagram in &captured {
        prober.send(datagram).await;
        prober.send(datagram).await;
    }
    prober.expect_nothing(Duration::from_millis(700)).await;
    let stats = server.listener.stats();
    assert_eq!(stats.datagrams_sent, before, "{stats:?}");
    assert_eq!(stats.flights_accepted, 1, "{stats:?}");
    assert_eq!(server.accepted().len(), 1);

    // The real connection did not notice.
    assert!(client.connection.close_reason().is_none());
    let data = pattern(10_000, 2);
    assert_eq!(echo(&client.connection, &data).await, data);
    assert_eq!(
        server.accepted()[0].remote,
        relay_peer(&server),
        "the replays must not have moved the connection to the prober's address"
    );
}

/// The address the server currently has for its first connection.
fn relay_peer(server: &EchoServer) -> SocketAddr {
    server.connection(0).remote_address()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_flight_replayed_while_the_handshake_is_stuck() {
    // The server's replies never reach the client, so the handshake stays in progress
    // while the first flight is replayed from elsewhere.
    let server = EchoServer::start();
    let relay = Relay::start(server.addr, |dir, _, _| dir == Dir::ToServer).await;
    let mut config = server.client_config(relay.addr);
    config.handshake_timeout = Duration::from_millis(1200);
    let connecting = BudConnector::connect(config).await.expect("connect");
    connecting.release();
    within("first flight", async {
        while relay.datagrams(Dir::ToServer).is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    let first = relay.datagrams(Dir::ToServer)[0].clone();

    let prober = Prober::new(&server).await;
    for _ in 0..5 {
        prober.send(&first).await;
    }
    prober.expect_nothing(Duration::from_millis(700)).await;
    assert_eq!(server.accepted().len(), 1);
    assert_eq!(server.listener.stats().flights_accepted, 1);
    assert!(connecting.established().await.is_err());
}

fn varint2(value: usize) -> [u8; 2] {
    assert!(value < 1 << 14);
    [0x40 | (value >> 8) as u8, value as u8]
}

/// A long-header packet of `total` bytes with a random body.
fn long_packet(
    rng: &mut Lcg,
    packet_type: u8,
    version: u32,
    dcid: &[u8],
    scid: &[u8],
    token: Option<&[u8]>,
    total: usize,
) -> Vec<u8> {
    let mut out = vec![0xc0 | (packet_type << 4) | (rng.next() as u8 & 0x0f)];
    out.extend_from_slice(&version.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid);
    out.push(scid.len() as u8);
    out.extend_from_slice(scid);
    if packet_type == 0 {
        let token = token.unwrap_or(&[]);
        out.push(token.len() as u8);
        out.extend_from_slice(token);
    }
    let body = total - out.len() - 2;
    out.extend_from_slice(&varint2(body));
    out.extend_from_slice(&rng.bytes(body));
    assert_eq!(out.len(), total);
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probes_get_no_answer() {
    let server = EchoServer::start();
    let mask_key = spec::mask_key(server.public_key.as_bytes());
    let bud = rose_bud::BUD_VERSION;
    let prober = Prober::new(&server).await;
    let mut rng = Lcg(42);

    // Random bytes of every interesting length.
    for len in [
        1, 8, 15, 16, 17, 31, 32, 33, 47, 48, 49, 64, 300, 1199, 1200, 1201, 1252, 1472,
    ] {
        for _ in 0..4 {
            prober.send(&rng.bytes(len)).await;
        }
    }

    // What a scanner would send: plain QUIC long headers of various versions.
    let mut plain = Vec::new();
    for version in [
        1u32,
        0x6b33_43cf,
        0xff00_001d,
        0,
        0x0a0a_0a0a,
        0x1a2a_3a4a,
        bud,
    ] {
        let dcid = rng.bytes(8);
        let scid = rng.bytes(8);
        plain.push(long_packet(&mut rng, 0, version, &dcid, &scid, None, 1200));
        let dcid = rng.bytes(16);
        plain.push(long_packet(&mut rng, 0, version, &dcid, &[], None, 1200));
        let dcid = rng.bytes(20);
        plain.push(long_packet(&mut rng, 0, version, &dcid, &[], None, 1350));
    }
    // Forgeries by someone who knows this protocol but not this server.
    let mut forged = Vec::new();
    let cid = |rng: &mut Lcg, len: usize| rng.bytes(len);
    for dcid_len in [0usize, 4, 7, 8, 9, 15, 16, 17, 20] {
        for scid_len in [0usize, 8] {
            for total in [600usize, 1200, 1400] {
                let (dcid, scid) = (cid(&mut rng, dcid_len), cid(&mut rng, scid_len));
                // Initial, with and without a token.
                forged.push(long_packet(&mut rng, 0, bud, &dcid, &scid, None, total));
                forged.push(long_packet(
                    &mut rng,
                    0,
                    bud,
                    &dcid,
                    &scid,
                    Some(b"token"),
                    total,
                ));
                // 0-RTT, Handshake, Retry.
                for packet_type in 1..=3 {
                    forged.push(long_packet(
                        &mut rng,
                        packet_type,
                        bud,
                        &dcid,
                        &scid,
                        None,
                        total,
                    ));
                }
            }
        }
    }
    // Short headers with made-up connection ids.
    for len in [32usize, 33, 48, 100, 1200] {
        for _ in 0..8 {
            let mut packet = rng.bytes(len);
            packet[0] = 0x40 | (packet[0] & 0x3f);
            forged.push(packet);
        }
    }

    for packet in plain.iter().chain(&forged) {
        // Sent as they are...
        prober.send(packet).await;
        // ...and correctly masked, as someone holding the server's public key would.
        prober.send(&spec::mask(&mask_key, packet)).await;
    }
    prober.expect_nothing(Duration::from_millis(800)).await;

    let sent = prober.delivered().await;
    assert!(sent > 700);
    let stats = server.listener.stats();
    assert_eq!(stats.datagrams_received, sent, "{stats:?}");
    assert_eq!(stats.datagrams_dropped, sent, "{stats:?}");
    assert_eq!(stats.datagrams_sent, 0, "{stats:?}");
    assert_eq!(stats.flights_accepted, 0, "{stats:?}");
    assert_eq!(stats.incoming_ignored, 0, "{stats:?}");
    // Only the correctly masked Initial packets with a 16-byte destination id and no
    // source id were even considered as first flights (6 forgeries and one of the
    // scanner packets); all of them failed the size, token or decryption check.
    assert_eq!(stats.flights_malformed, 7, "{stats:?}");
    assert!(server.accepted().is_empty());

    // A real client still gets in afterwards.
    let client = connect(server.client_config(server.addr)).await;
    assert_eq!(echo(&client.connection, b"alive").await, b"alive");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closed_listener_stays_silent() {
    let server = EchoServer::start();
    let client = connect(server.client_config(server.addr)).await;
    assert_eq!(echo(&client.connection, b"before").await, b"before");

    // Closing tells the connected client, and nobody else ever again.
    server.listener.close(7u32.into(), b"shutting down");
    let reason = within("close notification", client.connection.closed()).await;
    assert!(
        matches!(&reason, quinn::ConnectionError::ApplicationClosed(close) if close.error_code == 7u32.into()),
        "{reason:?}"
    );
    let before = server.settled_sent(Duration::from_millis(400)).await;

    // A real client with valid keys now looks exactly like a stranger.
    let mut config = server.client_config(server.addr);
    config.handshake_timeout = Duration::from_millis(1500);
    let connecting = BudConnector::connect(config).await.expect("connect");
    assert!(connecting.established().await.is_err());
    let stats = server.listener.stats();
    assert_eq!(stats.datagrams_sent, before, "{stats:?}");
    assert_eq!(stats.flights_accepted, 1, "{stats:?}");
    assert_eq!(server.accepted().len(), 1);
}

/// Everything someone on the path could send to a client from the server's address:
/// what the server really sent (to this client and to another one), random bytes, and
/// well-formed packets of this protocol that only the deployment key is needed for.
fn datagrams_for_a_client(mask_key: &[u8; 16], recorded: &[&Relay], rng: &mut Lcg) -> Vec<Vec<u8>> {
    let bud = rose_bud::BUD_VERSION;
    let mut out = Vec::new();
    for relay in recorded {
        out.extend(relay.datagrams(Dir::ToClient).into_iter().take(12));
    }
    for len in [48, 200, 1200] {
        out.push(rng.bytes(len));
        out.push(spec::mask(mask_key, &rng.bytes(len)));
    }
    // Long headers addressed to the client's zero-length connection id, of every type.
    for packet_type in 0..4u8 {
        for len in [48, 200, 1200] {
            let scid = rng.bytes(8);
            let packet = long_packet(rng, packet_type, bud, &[], &scid, None, len);
            out.push(spec::mask(mask_key, &packet));
        }
    }
    // ... and to a connection id the client never had.
    let (dcid, scid) = (rng.bytes(8), rng.bytes(8));
    let packet = long_packet(rng, 0, bud, &dcid, &scid, None, 1200);
    out.push(spec::mask(mask_key, &packet));
    out
}

/// Sends `datagrams` to the client behind `relay` and returns how many datagrams the
/// client sent in return.
async fn answers_of_the_client(relay: &Relay, datagrams: &[Vec<u8>]) -> usize {
    // Let whatever the client still has to say (a close, acknowledgements) pass first.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let before = relay.datagrams(Dir::ToServer).len();
    for datagram in datagrams {
        relay.inject(datagram.clone());
        // Slower than any rate limit on stateless resets.
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    relay.datagrams(Dir::ToServer).len() - before
}

/// A client endpoint has no server configuration, and quinn answers an Initial packet
/// for a connection such an endpoint does not know with a stateless reset: a datagram
/// that anyone who knows the deployment key could draw from a client whose connection
/// is over, and that looks like nothing else the protocol sends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_whose_connection_ended_is_silent() {
    let server = EchoServer::start();
    let mask_key = spec::mask_key(server.public_key.as_bytes());
    let mut rng = Lcg(7);
    // Another client's session, as material.
    let (other, _other_client) = captured_session(&server, false).await;

    // The client closed its connection. Its endpoint, and with it the socket, lives on
    // for as long as the connection handle does.
    let (relay, client) = captured_session(&server, true).await;
    let probes = datagrams_for_a_client(&mask_key, &[&relay, &other], &mut rng);
    assert!(probes.len() > 30);
    assert_eq!(
        answers_of_the_client(&relay, &probes).await,
        0,
        "after a close by the client\n{}",
        relay.trace(&mask_key)
    );
    drop(client);

    // The server closed the connection.
    let (relay, client) = captured_session(&server, false).await;
    let index = server.accepted().len() - 1;
    server.connection(index).close(3u32.into(), b"go away");
    within("close notice", client.connection.closed()).await;
    within("client drain", client.endpoint().wait_idle()).await;
    let probes = datagrams_for_a_client(&mask_key, &[&relay, &other], &mut rng);
    assert_eq!(
        answers_of_the_client(&relay, &probes).await,
        0,
        "after a close by the server\n{}",
        relay.trace(&mask_key)
    );
    drop(client);

    // The path went dark and the connection timed out.
    let cut = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let relay = Relay::start(server.addr, {
        let cut = cut.clone();
        move |_, _, _| !cut.load(Ordering::SeqCst)
    })
    .await;
    let mut config = server.client_config(relay.addr);
    config.transport.max_idle_timeout = Duration::from_secs(1);
    config.transport.keep_alive_interval = None;
    let client = connect(config).await;
    let data = pattern(2000, 3);
    assert_eq!(echo(&client.connection, &data).await, data);
    cut.store(true, Ordering::SeqCst);
    let reason = within("idle timeout", client.connection.closed()).await;
    assert!(
        matches!(reason, quinn::ConnectionError::TimedOut),
        "{reason:?}"
    );
    within("client drain", client.endpoint().wait_idle()).await;
    let probes = datagrams_for_a_client(&mask_key, &[&relay, &other], &mut rng);
    assert_eq!(
        answers_of_the_client(&relay, &probes).await,
        0,
        "after an idle timeout\n{}",
        relay.trace(&mask_key)
    );
    drop(client);

    // A handshake that never got an answer.
    let relay = Relay::start(server.addr, |dir, _, _| dir == Dir::ToClient).await;
    let mut config = server.client_config(relay.addr);
    config.handshake_timeout = Duration::from_millis(300);
    let connecting = BudConnector::connect(config).await.expect("connect");
    let connection = connecting.connection().clone();
    assert!(connecting.established().await.is_err());
    let probes = datagrams_for_a_client(&mask_key, &[&other], &mut rng);
    assert_eq!(
        answers_of_the_client(&relay, &probes).await,
        0,
        "after a handshake timeout\n{}",
        relay.trace(&mask_key)
    );
    drop(connection);
}

/// The same for the proxy client, which keeps its dead tunnel until the next request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proxy_client_with_a_dead_tunnel_is_silent() {
    use common::proxy::ProxyServer;
    let server = ProxyServer::start().await;
    let mask_key = spec::mask_key(server.public_key.as_bytes());
    let mut rng = Lcg(11);

    let relay = Relay::transparent(server.addr).await;
    let client = rose_bud::BudClient::new(server.client_config_via(relay.addr)).expect("client");
    within("handshake", client.connect())
        .await
        .expect("handshake");
    // The server ends the connection; the client holds on to the dead tunnel.
    server.connection(0).await.close(1u32.into(), b"");
    within("death notice", async {
        while client.connection().is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let probes = datagrams_for_a_client(&mask_key, &[&relay], &mut rng);
    assert_eq!(
        answers_of_the_client(&relay, &probes).await,
        0,
        "{}",
        relay.trace(&mask_key)
    );

    // Closed by the client itself.
    let relay = Relay::transparent(server.addr).await;
    let client = rose_bud::BudClient::new(server.client_config_via(relay.addr)).expect("client");
    within("handshake", client.connect())
        .await
        .expect("handshake");
    client.close();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let probes = datagrams_for_a_client(&mask_key, &[&relay], &mut rng);
    assert_eq!(
        answers_of_the_client(&relay, &probes).await,
        0,
        "{}",
        relay.trace(&mask_key)
    );
}

/// On a live connection the same datagrams are ignored, Initial packets included, and
/// do no harm.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stray_datagrams_do_not_disturb_a_live_client() {
    let server = EchoServer::start();
    let mask_key = spec::mask_key(server.public_key.as_bytes());
    let mut rng = Lcg(13);
    let (other, _other_client) = captured_session(&server, false).await;
    let (relay, client) = captured_session(&server, false).await;
    let probes = datagrams_for_a_client(&mask_key, &[&relay, &other], &mut rng);
    for datagram in &probes {
        relay.inject(datagram.clone());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(client.connection.close_reason().is_none());
    let data = pattern(50_000, 9);
    assert_eq!(echo(&client.connection, &data).await, data);
    // What the client sent is what a client sends: nothing of it is a datagram that
    // does not unmask to packets of its connection.
    for datagram in relay.datagrams(Dir::ToServer) {
        assert!(spec::unmask(&mask_key, &datagram).is_some());
    }
}
