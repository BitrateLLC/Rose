//! Where a datagram arrived counts once one of its packets was authenticated and
//! new (sections 8.3 and 10 of `PROTOCOL.md`). Somebody who sends junk, who sends
//! recorded datagrams again, who holds a datagram back to send it on later, or who
//! has a user's key and writes another client's address on packets of his own,
//! moves neither the port a server answers a client from nor the judgement of a
//! client about its port.

mod common;

use common::hoprelay::*;
use common::proxy::*;
use common::*;
use rose_bud::{
    BudClient, BudConnector, BudRecvStream, BudSendStream, BudUser, HopConfig, UserKey,
};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::UdpSocket;

/// One-way delay of the relay.
const DELAY: Duration = Duration::from_millis(5);

fn millis(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

/// A hop configuration for the ports of `relay`: no schedule, `silence` as
/// threshold, beginning on the port with index `first` if one is given.
fn hop(relay: &HopRelay, silence: Duration, first: Option<usize>) -> HopConfig {
    let mut hop = HopConfig::new(relay.ports());
    hop.interval = None;
    hop.silence = Some(silence);
    hop.first_port = first.map(|index| relay.front[index]);
    hop
}

/// Whether a datagram as it is on the wire has a short header (a 1-RTT packet and
/// nothing else).
fn short(mask_key: &[u8; 16], datagram: &[u8]) -> bool {
    spec::unmask(mask_key, datagram).is_some_and(|(long, _)| !long)
}

/// What somebody sends to a client whose port he wants to keep alive in its eyes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Noise {
    /// Datagrams of random bytes, and datagrams made to pass as 1-RTT packets.
    Junk,
    /// The server's own datagrams of a moment ago, as they were.
    Recorded,
    /// A datagram of the server that he held back while later ones went through.
    HeldBack,
}

/// What `relay` saw since `since`, for the message of a failed test: for each
/// direction, port and outcome, how many datagrams and when the first and the
/// last, in milliseconds after `since`.
fn seen_since(relay: &HopRelay, since: Duration) -> String {
    struct Group {
        up: bool,
        port: usize,
        forwarded: bool,
        count: usize,
        first: u128,
        last: u128,
    }
    let mut groups: Vec<Group> = Vec::new();
    for seen in relay.log().iter().filter(|seen| seen.at >= since) {
        let (up, at) = (seen.way == Way::Up, (seen.at - since).as_millis());
        let group = groups.iter_mut().find(|group| {
            (group.up, group.port, group.forwarded) == (up, seen.port, seen.forwarded)
        });
        match group {
            Some(group) => (group.count, group.last) = (group.count + 1, at),
            None => groups.push(Group {
                up,
                port: seen.port,
                forwarded: seen.forwarded,
                count: 1,
                first: at,
                last: at,
            }),
        }
    }
    groups
        .iter()
        .map(|group| {
            format!(
                "[{} port {} {}: {}, {}..{} ms]",
                if group.up { "up" } else { "down" },
                group.port,
                if group.forwarded { "passed" } else { "dropped" },
                group.count,
                group.first,
                group.last,
            )
        })
        .collect()
}

/// The port in use stops carrying anything, and somebody sends the client `noise`
/// with the address of that port on it. The client leaves the port all the same,
/// by the datagram rule and in its time.
async fn a_dead_port_is_left_despite(noise: Noise) {
    let silence = Duration::from_secs(1);
    let server = EchoServer::start_ports(4, |_| {});
    let mask_key = spec::mask_key(server.public_key.as_bytes());
    let relay = Arc::new(HopRelay::start(server.ports.clone(), Nat::Plain, DELAY).await);
    let mut config = server.client_config(relay.addr);
    config.hop = Some(hop(&relay, silence, None));
    let client = connect(config).await;
    let data = pattern(2000, 3);

    relay.keep(true);
    for _ in 0..5 {
        assert_eq!(echo(&client.connection, &data).await, data);
    }
    if noise == Noise::HeldBack {
        // One datagram of the server never arrives, and those after it do.
        relay.hold(Way::Down, 1, move |datagram| short(&mask_key, datagram));
        for _ in 0..5 {
            assert_eq!(echo(&client.connection, &data).await, data);
        }
        assert_eq!(relay.held().len(), 1);
    }
    relay.keep(false);
    assert_eq!(client.hop_stats().unwrap().changes(), 0);
    let recorded: Vec<Vec<u8>> = relay
        .kept()
        .into_iter()
        .filter(|kept| kept.way == Way::Down && short(&mask_key, &kept.data))
        .map(|kept| kept.data)
        .collect();
    assert!(recorded.len() >= 5, "{noise:?}: {}", recorded.len());
    let held = relay.held();

    let dead = relay.block_current(Block::Both);
    let sender = tokio::spawn({
        let relay = relay.clone();
        async move {
            let mut rng = Lcg(7);
            let mut round = 0usize;
            loop {
                match noise {
                    Noise::Junk => {
                        for _ in 0..8 {
                            relay.inject_down(dead, &rng.bytes(32));
                            // Unmasked, this one is a 1-RTT packet with the fixed
                            // bit set: it passes a client's filter.
                            let len = 32 + (rng.next() % 1200) as usize;
                            let mut plain = rng.bytes(len);
                            plain[0] = 0x40 | (plain[0] & 0x3f);
                            relay.inject_down(dead, &spec::mask(&mask_key, &plain));
                        }
                    }
                    Noise::Recorded => {
                        for index in 0..4 {
                            relay
                                .inject_down(dead, &recorded[(round * 4 + index) % recorded.len()]);
                        }
                    }
                    Noise::HeldBack => relay.inject_down(dead, &held[0].data),
                }
                round += 1;
                tokio::time::sleep(millis(2)).await;
            }
        }
    });

    let started = Instant::now();
    let since = relay.elapsed();
    // Longer than this and the test has failed; what the two ends and the relay
    // saw is what tells why.
    let echoed = tokio::time::timeout(15 * silence, echo(&client.connection, &data)).await;
    let Ok(echoed) = echoed else {
        panic!(
            "{noise:?}: no echo; port {dead} is dead; client {:?}, {:?}, closed {:?}; \
             server {:?}; relay {}",
            client.hop_stats(),
            client.connection.stats(),
            client.connection.close_reason(),
            server.listener.stats(),
            seen_since(&relay, since),
        );
    };
    assert_eq!(echoed, data);
    let resumed = started.elapsed();
    assert!(resumed >= silence, "{noise:?}: resumed after {resumed:?}");
    assert!(
        resumed < 5 * silence,
        "{noise:?}: resumed after {resumed:?}"
    );
    let stats = client.hop_stats().unwrap();
    // The datagram rule, and not the acknowledgement rule after it: the port did
    // not count as answering.
    assert_eq!(
        (stats.silence, stats.unacked, stats.scheduled),
        (1, 0, 0),
        "{noise:?}: {stats:?}"
    );
    assert_ne!(relay.index_of(stats.current_port), dead, "{noise:?}");

    // The port the client went on to is healthy and stays the one in use, with
    // the noise going on.
    for _ in 0..20 {
        assert_eq!(echo(&client.connection, &data).await, data);
        tokio::time::sleep(millis(20)).await;
    }
    sender.abort();
    assert_eq!(client.hop_stats().unwrap().changes(), 1, "{noise:?}");
    assert_eq!(server.accepted().len(), 1);
    assert!(client.connection.close_reason().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn junk_from_the_port_in_use_is_no_answer() {
    a_dead_port_is_left_despite(Noise::Junk).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recorded_datagrams_of_the_server_are_no_answer() {
    a_dead_port_is_left_despite(Noise::Recorded).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_datagram_of_the_server_that_was_held_back_is_no_answer() {
    a_dead_port_is_left_despite(Noise::HeldBack).await;
}

/// A tunnel through `relay` with one TCP stream to an echoing destination.
struct Tunnel {
    client: BudClient,
    send: BudSendStream,
    recv: BudRecvStream,
    seed: u8,
}

impl Tunnel {
    async fn open(client: BudClient, target: &TcpTarget) -> Self {
        let stream = within("connect_tcp", client.connect_tcp(&target.destination()))
            .await
            .expect("connect_tcp");
        let (send, recv) = stream.into_split();
        let mut tunnel = Self {
            client,
            send,
            recv,
            seed: 0,
        };
        tunnel.round().await;
        tunnel
    }

    /// Sends a few kilobytes and reads them back; returns how long that took.
    async fn round(&mut self) -> Duration {
        self.seed = self.seed.wrapping_add(1);
        let data = pattern(3000, self.seed);
        let started = Instant::now();
        within("write", self.send.write_all(&data))
            .await
            .expect("write");
        let mut back = vec![0u8; data.len()];
        within("read", self.recv.read_exact(&mut back))
            .await
            .expect("read");
        assert_eq!(back, data);
        started.elapsed()
    }

    /// Probes the server sent: it sends one when the reply table kicked the
    /// connection, and nothing else as a QUIC datagram here.
    fn probes(&self) -> u64 {
        self.client
            .connection()
            .expect("tunnel")
            .stats()
            .frame_rx
            .datagram
    }
}

/// The ports the server's datagrams to the client of `relay` left from since
/// `since`, as indices.
fn reply_ports_since(relay: &HopRelay, since: Duration) -> Vec<usize> {
    let mut ports: Vec<usize> = relay
        .log()
        .iter()
        .filter(|seen| seen.way == Way::Down && seen.at >= since)
        .map(|seen| seen.port)
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// Somebody records a client's datagrams and sends them again: to other ports of
/// the server with the client's address on them, and from an address of his own.
/// The server goes on answering the client from the port it is on, kicks nobody
/// and makes no entry for the other address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recorded_datagrams_of_a_client_move_no_reply_port() {
    let server = ProxyServer::start_ports(4, |_| {}).await;
    let mask_key = spec::mask_key(server.public_key.as_bytes());
    let relay = HopRelay::start(server.ports.clone(), Nat::Plain, DELAY).await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let mut config = server.client_config_via(relay.addr);
    config.hop = Some(hop(&relay, Duration::from_secs(2), Some(0)));
    let mut tunnel = Tunnel::open(BudClient::new(config).expect("client"), &target).await;

    relay.keep(true);
    for _ in 0..10 {
        tunnel.round().await;
    }
    relay.keep(false);
    // A recording, and not a datagram that is still under way: every datagram that
    // was kept has arrived before it is sent again, and the server has opened
    // later ones. (A copy that comes before its datagram does is what somebody on
    // the path can do, and not this test.)
    tokio::time::sleep(4 * DELAY).await;
    tunnel.round().await;
    let recorded: Vec<Vec<u8>> = relay
        .kept()
        .into_iter()
        .filter(|kept| kept.way == Way::Up && short(&mask_key, &kept.data))
        .map(|kept| kept.data)
        .collect();
    assert!(recorded.len() >= 10, "{}", recorded.len());
    assert_eq!(server.listener.stats().reply_ports, 0);
    let received = server.listener.stats().datagrams_received;

    let since = relay.elapsed();
    let stranger = UdpSocket::bind("127.0.0.2:0").await.expect("bind");
    for round in 0..5 {
        for (index, datagram) in recorded.iter().enumerate() {
            // With the client's address, to the other ports in turn,
            relay.inject_up(1 + (index + round) % 3, datagram);
            // and from somewhere else, to every port.
            for port in &server.ports {
                stranger.send_to(datagram, port).await.expect("send");
            }
        }
        tunnel.round().await;
        tokio::time::sleep(millis(50)).await;
    }
    for _ in 0..5 {
        tunnel.round().await;
    }

    let stats = server.listener.stats();
    // They arrived and passed the filter: they carry a connection id of the server.
    assert!(
        stats.datagrams_received - received >= 25 * recorded.len() as u64,
        "{stats:?}"
    );
    assert_eq!(stats.datagrams_dropped, 0, "{stats:?}");
    assert_eq!(stats.reply_ports, 0, "{stats:?}");
    assert_eq!(reply_ports_since(&relay, since), [0]);
    assert_eq!(tunnel.probes(), 0, "nobody was kicked");
    assert_eq!(tunnel.client.hop_stats().unwrap().changes(), 0);
    assert_eq!(server.connection_count(), 1);
    // Nothing went back to the other address either.
    let mut buffer = [0u8; 2048];
    assert!(stranger.try_recv_from(&mut buffer).is_err());
}

/// Somebody on the path holds a datagram of the client back, lets the ones after
/// it through, and then sends the one he kept to another port of the server. It
/// is a packet the server never saw, and it opens; it is older than what the
/// server heard since, and says nothing about where the client is now.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_datagram_of_a_client_that_was_held_back_moves_no_reply_port() {
    let server = ProxyServer::start_ports(4, |_| {}).await;
    let mask_key = spec::mask_key(server.public_key.as_bytes());
    let relay = HopRelay::start(server.ports.clone(), Nat::Plain, DELAY).await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let mut config = server.client_config_via(relay.addr);
    config.hop = Some(hop(&relay, Duration::from_secs(2), Some(0)));
    let mut tunnel = Tunnel::open(BudClient::new(config).expect("client"), &target).await;
    for _ in 0..3 {
        tunnel.round().await;
    }

    relay.hold(Way::Up, 1, move |datagram| short(&mask_key, datagram));
    for _ in 0..5 {
        tunnel.round().await;
    }
    let held = relay.held_when(1).await;
    let since = relay.elapsed();
    for port in [2, 3, 1] {
        relay.inject_up(port, &held[0].data);
        tokio::time::sleep(millis(20)).await;
        tunnel.round().await;
    }
    for _ in 0..5 {
        tunnel.round().await;
    }

    let stats = server.listener.stats();
    assert_eq!(stats.datagrams_dropped, 0, "{stats:?}");
    assert_eq!(stats.reply_ports, 0, "{stats:?}");
    assert_eq!(reply_ports_since(&relay, since), [0]);
    assert_eq!(tunnel.probes(), 0, "nobody was kicked");
    assert_eq!(server.connection_count(), 1);
}

/// Two users of one server. The second writes the address of the first on fresh
/// packets of his own connection, which open under his keys, and on a first
/// flight of his own, which passes the checks of a first flight. The first user
/// is answered from the port she is on as before and is not kicked; only the
/// answer to that flight leaves from the port the flight came to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_user_does_not_move_the_reply_port_of_another() {
    let his_key = UserKey::generate();
    let server = ProxyServer::start_ports(4, {
        let his_key = his_key.clone();
        |config| config.users.push(BudUser::new("bob", his_key))
    })
    .await;
    let mask_key = spec::mask_key(server.public_key.as_bytes());
    let target = TcpTarget::start(TargetMode::Echo).await;
    let silence = Duration::from_secs(2);

    // She is on the second port,
    let her_relay = HopRelay::start(server.ports.clone(), Nat::Plain, DELAY).await;
    let mut config = server.client_config_via(her_relay.addr);
    config.hop = Some(hop(&her_relay, silence, Some(1)));
    let mut hers = Tunnel::open(BudClient::new(config).expect("client"), &target).await;
    for _ in 0..3 {
        hers.round().await;
    }
    assert_eq!(server.listener.stats().reply_ports, 1);
    // he on the third.
    let his_relay = Arc::new(HopRelay::start(server.ports.clone(), Nat::Plain, DELAY).await);
    let mut config = server.client_config_for(his_relay.addr, his_key.clone());
    config.hop = Some(hop(&his_relay, silence, Some(2)));
    let mut his = Tunnel::open(BudClient::new(config).expect("client"), &target).await;
    for _ in 0..3 {
        his.round().await;
    }
    assert_eq!(server.listener.stats().reply_ports, 2);
    assert_eq!((hers.probes(), his.probes()), (0, 0));

    // From here on every 1-RTT packet he sends arrives at his port with her
    // address on it, and none with his own: each of them is new to the server.
    //
    // quinn takes them for a change of address and tries her address for his
    // connection. Left alone, it gives the address up when nothing answers from
    // there, and quinn-proto 0.11.19 then runs into an assertion of its own that
    // is only compiled into debug builds (`Connection::pto_time_and_space`: the
    // timer of the packets it sent to the address it gave up fires while nothing
    // is in flight on the address it went back to). So in a debug build he is
    // also given what the server sends to her address, as somebody on her path
    // would have it: quinn's check of the address then succeeds. That makes him
    // stronger, not weaker. A release build runs the plain case.
    let overhears = cfg!(debug_assertions);
    her_relay.keep(true);
    let since = her_relay.elapsed();
    his_relay.hold(Way::Up, usize::MAX, move |datagram| {
        short(&mask_key, datagram)
    });
    let her_relay = Arc::new(her_relay);
    let forger = tokio::spawn({
        let (his_relay, her_relay) = (his_relay.clone(), her_relay.clone());
        async move {
            let (mut sent, mut heard) = (0, 0);
            loop {
                let held = his_relay.held();
                for kept in &held[sent..] {
                    her_relay.inject_up(2, &kept.data);
                }
                sent = held.len();
                if overhears {
                    let kept = her_relay.kept();
                    for kept in kept[heard..].iter().filter(|kept| kept.way == Way::Down) {
                        his_relay.inject_down(2, &kept.data);
                    }
                    heard = kept.len();
                }
                tokio::time::sleep(millis(1)).await;
            }
        }
    });
    // He has something to send for as long as that goes on.
    let data = pattern(3000, 77);
    within("write", his.send.write_all(&data))
        .await
        .expect("write");
    let attack = Instant::now();
    let mut slowest = Duration::ZERO;
    while attack.elapsed() < Duration::from_millis(2500) {
        slowest = slowest.max(hers.round().await);
        if overhears {
            his.seed = his.seed.wrapping_add(1);
            let data = pattern(3000, his.seed);
            within("write", his.send.write_all(&data))
                .await
                .expect("write");
        }
        tokio::time::sleep(millis(20)).await;
    }
    forger.abort();
    let forged = his_relay.held().len();
    assert!(forged >= 5, "only {forged} packets with her address");
    his_relay.hold(Way::Up, 0, |_| false);

    let stats = server.listener.stats();
    assert_eq!(stats.reply_ports, 2, "{stats:?}");
    assert_eq!(reply_ports_since(&her_relay, since), [1]);
    assert_eq!(hers.probes(), 0, "she was not kicked");
    assert!(slowest < Duration::from_secs(1), "{slowest:?}");
    assert_eq!(hers.client.hop_stats().unwrap().changes(), 0);

    // A first flight of his, with her address on it, to the fourth port. Nothing
    // of that connection reaches the server from an address of his own.
    let flights = stats.flights_accepted;
    let relay = Arc::new(HopRelay::start(server.ports.clone(), Nat::Plain, DELAY).await);
    relay.hold(Way::Up, usize::MAX, |_| true);
    let mut config = server.client_config_for(relay.addr, his_key);
    config.hop = Some(hop(&relay, silence, Some(3)));
    let impostor = BudClient::new(config).expect("client");
    let connecting = tokio::spawn({
        let impostor = impostor.clone();
        async move {
            let _ = impostor.connect().await;
        }
    });
    let flight = relay.held_when(1).await;
    assert!(!short(&mask_key, &flight[0].data));
    let since = her_relay.elapsed();
    her_relay.inject_up(3, &flight[0].data);
    within("the flight is accepted", async {
        while server.listener.stats().flights_accepted == flights {
            tokio::time::sleep(millis(2)).await;
        }
    })
    .await;
    for _ in 0..10 {
        assert!(hers.round().await < Duration::from_secs(1));
        tokio::time::sleep(millis(20)).await;
    }
    connecting.abort();

    // The answer to the flight went to her address from the port of the flight;
    // every packet of her connection left from her port.
    let down: Vec<Kept> = her_relay
        .kept()
        .into_iter()
        .filter(|kept| kept.way == Way::Down && kept.at >= since)
        .collect();
    let answers = down
        .iter()
        .filter(|kept| kept.port == 3 && !short(&mask_key, &kept.data))
        .count();
    assert!(answers >= 1, "no answer to the flight from its port");
    for kept in &down {
        if short(&mask_key, &kept.data) {
            assert_eq!(kept.port, 1, "a 1-RTT packet at {:?}", kept.at);
        }
    }
    let stats = server.listener.stats();
    assert_eq!(stats.flights_accepted, flights + 1, "{stats:?}");
    assert_eq!(stats.reply_ports, 2, "{stats:?}");
    assert_eq!(hers.probes(), 0, "she was not kicked");
    assert_eq!(hers.client.hop_stats().unwrap().changes(), 0);
    assert_eq!(hers.client.connections_opened(), 1);
}

/// After the 1-RTT keys of both sides changed, a healthy port still counts as
/// answering, a dead one is still left by the datagram rule, and the server still
/// follows the client to its next port.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ports_change_after_a_key_update_as_before() {
    let silence = Duration::from_secs(1);
    let server = EchoServer::start_ports(4, |_| {});
    let relay = HopRelay::start(server.ports.clone(), Nat::Plain, DELAY).await;
    let mut config = server.client_config(relay.addr);
    config.hop = Some(hop(&relay, silence, None));
    let client = connect(config).await;
    let server_side = server.connection(0);
    let data = pattern(100_000, 9);
    assert_eq!(echo(&client.connection, &data).await, data);

    // quinn ignores a forced update while the one before it settles.
    for round in 0..4 {
        tokio::time::sleep(millis(400)).await;
        if round % 2 == 0 {
            client.connection.force_key_update();
        } else {
            server_side.force_key_update();
        }
        assert_eq!(echo(&client.connection, &data).await, data);
    }

    // Three times the threshold of small requests: were the server's packets no
    // answers any more, the port would be left.
    let small = pattern(1500, 10);
    let started = Instant::now();
    while started.elapsed() < 3 * silence {
        assert_eq!(echo(&client.connection, &small).await, small);
        tokio::time::sleep(millis(40)).await;
    }
    assert_eq!(client.hop_stats().unwrap().changes(), 0);

    let dead = relay.block_current(Block::Both);
    let started = Instant::now();
    assert_eq!(echo(&client.connection, &small).await, small);
    let resumed = started.elapsed();
    assert!(resumed >= silence, "resumed after {resumed:?}");
    assert!(resumed < 5 * silence, "resumed after {resumed:?}");
    let stats = client.hop_stats().unwrap();
    assert_eq!(
        (stats.silence, stats.unacked, stats.scheduled),
        (1, 0, 0),
        "{stats:?}"
    );
    let now = relay.index_of(stats.current_port);
    assert_ne!(now, dead);

    // The server answers from the port the client went to, and from no other.
    let since = relay.elapsed();
    for _ in 0..20 {
        assert_eq!(echo(&client.connection, &small).await, small);
    }
    assert_eq!(reply_ports_since(&relay, since), [now]);
    assert_eq!(client.hop_stats().unwrap().changes(), 1);
    assert_eq!(server.listener.stats().reply_ports, u64::from(now != 0));
    assert_eq!(server.accepted().len(), 1);
}

/// 3000 bytes to an echoing destination and back, through a TCP stream of the
/// tunnel.
async fn round(send: &mut BudSendStream, recv: &mut BudRecvStream, seed: u8) {
    let data = pattern(3000, seed);
    send.write_all(&data).await.expect("write");
    let mut back = vec![0u8; data.len()];
    recv.read_exact(&mut back).await.expect("read");
    assert_eq!(back, data);
}

/// The port in use stops carrying anything in the moment the server changes its
/// 1-RTT keys, so the client hears nothing of the change and goes on to another
/// port with packets under the keys before. quinn-proto 0.11.19 has dropped those
/// keys on the server by then, with the 0-RTT keys and on their timer, and opens
/// none of the client's packets. The server hears the client at its new port all
/// the same, and its probe (section 15.2 of `PROTOCOL.md`), under the new keys,
/// is what the client changes its own keys on.
///
/// Through the proxy layer, which sends that probe: to quinn the client's packets
/// are lost, so a server that has nothing of its own in flight sends nothing by
/// itself. The pause before the port dies is for the client's acknowledgements to
/// arrive; it is shorter than the three probe timeouts after which the server
/// would drop its 0-RTT keys with nothing else, and keep the keys of before the
/// change as it should.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dead_port_is_left_while_the_server_changes_its_keys() {
    let silence = Duration::from_secs(1);
    let server = ProxyServer::start_ports(4, |_| {}).await;
    let relay = HopRelay::start(server.ports.clone(), Nat::Plain, DELAY).await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let mut config = server.client_config_via(relay.addr);
    config.hop = Some(hop(&relay, silence, None));
    let client = BudClient::new(config).expect("client");
    let stream = within("connect_tcp", client.connect_tcp(&target.destination()))
        .await
        .expect("connect_tcp");
    let (mut send, mut recv) = stream.into_split();
    for seed in 0..5 {
        within("round", round(&mut send, &mut recv, seed)).await;
    }
    let server_side = server.connection(0).await;
    tokio::time::sleep(millis(40)).await;
    assert_eq!(client.hop_stats().unwrap().changes(), 0);
    assert_eq!(server_side.stats().frame_tx.datagram, 0);

    let dead = relay.block_current(Block::Both);
    server_side.force_key_update();
    let (started, since) = (Instant::now(), relay.elapsed());
    let echoed = tokio::time::timeout(15 * silence, round(&mut send, &mut recv, 9)).await;
    if echoed.is_err() {
        panic!(
            "no echo; port {dead} is dead; client {:?}; server {:?}, {:?}; relay {}",
            client.hop_stats(),
            server.listener.stats(),
            server_side.stats().frame_tx,
            seen_since(&relay, since),
        );
    }
    let resumed = started.elapsed();
    assert!(resumed >= silence, "resumed after {resumed:?}");
    assert!(resumed < 5 * silence, "resumed after {resumed:?}");
    let stats = client.hop_stats().unwrap();
    // Left once, by whichever of the two rules was first; and the server sent its
    // probe, the one DATAGRAM frame of a connection that relays a TCP stream.
    assert_eq!(
        (stats.silence + stats.unacked, stats.scheduled),
        (1, 0),
        "{stats:?}"
    );
    assert_eq!(server_side.stats().frame_tx.datagram, 1);
    let now = relay.index_of(stats.current_port);
    assert_ne!(now, dead);

    // Both sides are under the new keys, and the server answers from the port
    // the client went to.
    let since = relay.elapsed();
    for seed in 10..30 {
        within("round", round(&mut send, &mut recv, seed)).await;
    }
    assert_eq!(reply_ports_since(&relay, since), [now]);
    assert_eq!(client.hop_stats().unwrap().changes(), 1);
    assert_eq!(server.connection_count(), 1);
}

/// As before, with two ports, and the port the client goes to carries nothing
/// towards the client at first: the server's probe is lost there, and what its
/// probe timer sends after it. The server sends a probe again for the client's
/// next packet under the old keys, although that one came to the port the client
/// is answered from already, and the client changes its keys on it. It has not
/// left the second port for that, which would have been back to the dead one.
///
/// One lost probe is not enough for this test: the probe asks for an
/// acknowledgement, so the library sends again one probe timeout later, 50 ms
/// here, and that packet does as well. The way down of the second port is
/// therefore dead until the client sends there a second time, a second or so
/// after the first. By then the server's probe timer has backed off to 800 ms,
/// and what answers that datagram at once is the probe or nothing.
///
/// A connection changes its keys by itself once, after 10 to 1000 packets of
/// either end, and the library refuses a forced change while it still holds the
/// keys of before that one. Then there is nothing to test: such an attempt is
/// known by a packet of the client that the library opened while the server's
/// packets could not reach the client, and the test begins again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_probe_that_was_lost_is_sent_again_while_the_server_changes_its_keys() {
    for _ in 0..4 {
        if a_lost_probe_is_sent_again().await {
            return;
        }
    }
    panic!("four connections had changed their keys before the server was told to");
}

/// One attempt of the test above. `false`: the server did not change its keys
/// when it was told to.
async fn a_lost_probe_is_sent_again() -> bool {
    let silence = Duration::from_secs(1);
    let server = ProxyServer::start_ports(2, |_| {}).await;
    let relay = HopRelay::start(server.ports.clone(), Nat::Plain, DELAY).await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let mut config = server.client_config_via(relay.addr);
    config.hop = Some(hop(&relay, silence, None));
    let client = BudClient::new(config).expect("client");
    let stream = within("connect_tcp", client.connect_tcp(&target.destination()))
        .await
        .expect("connect_tcp");
    let (mut send, mut recv) = stream.into_split();
    for seed in 0..5 {
        within("round", round(&mut send, &mut recv, seed)).await;
    }
    let server_side = server.connection(0).await;
    tokio::time::sleep(millis(40)).await;
    assert_eq!(client.hop_stats().unwrap().changes(), 0);
    assert_eq!(server_side.stats().frame_tx.datagram, 0);

    let dead = relay.block_current(Block::Both);
    let other = 1 - dead;
    // Longer than the 250 ms between two kicks of a connection.
    relay.mute(other, millis(300));
    server_side.force_key_update();
    let (started, since) = (Instant::now(), relay.elapsed());
    // What the library opened of the client's so far.
    tokio::time::sleep(4 * DELAY).await;
    let opened = format!("{:?}", server_side.stats().frame_rx);

    let echo = tokio::spawn(async move {
        round(&mut send, &mut recv, 9).await;
        (send, recv)
    });
    // The answer to the client's second datagram on the other port.
    let answered = |relay: &HopRelay| {
        relay.log().iter().any(|seen| {
            seen.at >= since && seen.way == Way::Down && seen.port == other && seen.forwarded
        })
    };
    let waited = tokio::time::timeout(5 * silence, async {
        while !answered(&relay) {
            tokio::time::sleep(millis(2)).await;
        }
    })
    .await;
    // Nothing of the client reaches the server since that datagram: time for the
    // server to have sent what it sends for it.
    tokio::time::sleep(10 * DELAY).await;
    let stats = server_side.stats();
    if format!("{:?}", stats.frame_rx) != opened {
        return false;
    }
    let seen = seen_since(&relay, since);
    assert!(waited.is_ok(), "no answer on port {other}: {seen}");
    // The first probe was lost with what followed it, and the second one was
    // sent for a packet that moved no reply port.
    let lost = relay
        .log()
        .iter()
        .filter(|seen| {
            seen.at >= since && seen.way == Way::Down && seen.port == other && !seen.forwarded
        })
        .count();
    assert!(lost >= 1, "{seen}");
    assert_eq!(stats.frame_tx.datagram, 2, "{seen}");
    assert_eq!(server.listener.stats().reply_ports, u64::from(other != 0));

    relay.unmute();
    let (mut send, mut recv) = within("the echo", echo).await.expect("echo");
    let resumed = started.elapsed();
    assert!(resumed >= silence, "resumed after {resumed:?}");
    assert!(resumed < 5 * silence, "resumed after {resumed:?}");
    // The client left the dead port and stayed where it went.
    let stats = client.hop_stats().unwrap();
    assert_eq!(
        (stats.silence + stats.unacked, stats.scheduled),
        (1, 0),
        "{stats:?}"
    );
    assert_eq!(relay.index_of(stats.current_port), other);

    let since = relay.elapsed();
    for seed in 10..30 {
        within("round", round(&mut send, &mut recv, seed)).await;
    }
    assert_eq!(reply_ports_since(&relay, since), [other]);
    assert_eq!(client.hop_stats().unwrap().changes(), 1);
    assert_eq!(server_side.stats().frame_tx.datagram, 2);
    assert_eq!(server.connection_count(), 1);
    true
}

/// The first port answers into nothing: the client's first flight arrives, and the
/// server's answer is lost. Somebody sends the first datagram of the flight again
/// to another port with the client's address on it. The answer goes on leaving
/// from the port the flight came to, until the client itself sends the flight
/// again, under a new packet number, to the port it went on to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recorded_first_flight_does_not_move_the_answer_of_a_handshake() {
    let server = EchoServer::start_ports(4, |_| {});
    let mask_key = spec::mask_key(server.public_key.as_bytes());
    let relay = Arc::new(HopRelay::start(server.ports.clone(), Nat::Plain, DELAY).await);
    relay.block(2, Block::Down);
    relay.keep(true);
    let mut config = server.client_config(relay.addr);
    config.hop = Some(hop(&relay, Duration::from_secs(2), Some(2)));

    let again = tokio::spawn({
        let relay = relay.clone();
        async move {
            loop {
                tokio::time::sleep(millis(30)).await;
                let now = relay.elapsed();
                // The first datagram the client sent, once it is sure to have
                // arrived: a copy that overtakes its original is not what this
                // is about.
                let first = relay
                    .kept()
                    .into_iter()
                    .find(|kept| kept.way == Way::Up && kept.at + millis(50) <= now);
                if let Some(first) = first {
                    assert_eq!(first.port, 2);
                    assert!(!short(&mask_key, &first.data));
                    relay.inject_up(3, &first.data);
                    relay.inject_up(0, &first.data);
                }
            }
        }
    });

    let started = Instant::now();
    let connecting = BudConnector::connect(config).await.expect("connect");
    let client = within("handshake", connecting.established())
        .await
        .expect("handshake");
    let took = started.elapsed();
    again.abort();
    assert!(took >= Duration::from_secs(2), "{took:?}");
    assert!(took < Duration::from_secs(8), "{took:?}");
    let stats = client.hop_stats().unwrap();
    assert_eq!((stats.silence, stats.scheduled), (1, 0), "{stats:?}");
    let now = relay.index_of(stats.current_port);
    assert_ne!(now, 2);

    // Until the client sent to another port, every datagram of the server left
    // from the port of the flight.
    let log = relay.log();
    let moved = log
        .iter()
        .find(|seen| seen.way == Way::Up && seen.port != 2)
        .expect("the client went on")
        .at;
    let before: Vec<&Hopped> = log
        .iter()
        .filter(|seen| seen.way == Way::Down && seen.at < moved)
        .collect();
    assert!(!before.is_empty(), "the server answered the flight");
    assert!(before.iter().all(|seen| seen.port == 2), "{before:?}");
    // After that from the port the client went to.
    let data = pattern(3000, 5);
    let since = relay.elapsed();
    for _ in 0..5 {
        assert_eq!(echo(&client.connection, &data).await, data);
    }
    assert_eq!(reply_ports_since(&relay, since), [now]);
    let stats = server.listener.stats();
    assert_eq!(stats.flights_accepted, 1, "{stats:?}");
    assert_eq!(server.accepted().len(), 1);
}
