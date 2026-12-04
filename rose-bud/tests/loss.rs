//! Handshake and data transfer under targeted and random datagram loss.

mod common;

use common::*;
use rose_bud::BudConnector;

/// Connects through a relay with the given drop policy, with a request written before the
/// first flight, and checks that request, handshake and later traffic all get through.
async fn survives(
    name: &str,
    policy: impl FnMut(Dir, usize, &[u8]) -> bool + Send + 'static,
    expected_drops: Option<usize>,
    bulk: usize,
) {
    let started = std::time::Instant::now();
    let server = EchoServer::start();
    let relay = Relay::start(server.addr, policy).await;

    let mut config = server.client_config(relay.addr);
    // The point is that the handshake survives, however many retransmissions it takes.
    config.handshake_timeout = STEP;
    let connecting = BudConnector::connect(config).await.expect("connect");
    let request = pattern(500, 11);
    let (mut send, mut recv) = connecting.connection().open_bi().await.expect("open");
    send.write_all(&request).await.expect("write");
    send.finish().expect("finish");

    let mask_key = spec::mask_key(server.public_key.as_bytes());
    let client = within(name, connecting.established())
        .await
        .unwrap_or_else(|e| panic!("{name}: handshake failed: {e}\n{}", relay.trace(&mask_key)));
    assert!(client.zero_rtt_accepted, "{name}");
    let response = within(name, recv.read_to_end(1 << 20))
        .await
        .unwrap_or_else(|e| panic!("{name}: early request failed: {e}"));
    assert_eq!(response, request, "{name}");

    let data = pattern(bulk, 12);
    assert_eq!(echo(&client.connection, &data).await, data, "{name}");

    assert_eq!(server.wait_confirmed(1).await, [true], "{name}");
    // Exactly one connection, whatever was retransmitted.
    assert_eq!(server.accepted().len(), 1, "{name}");
    let stats = server.listener.stats();
    assert_eq!(stats.flights_accepted, 1, "{name}: {stats:?}");
    assert_eq!(stats.incoming_ignored, 0, "{name}: {stats:?}");
    assert_eq!(stats.datagrams_unmaskable, 0, "{name}: {stats:?}");
    if let Some(expected) = expected_drops {
        assert_eq!(relay.dropped(), expected, "{name}");
    } else {
        assert!(relay.dropped() > 0, "{name}: the relay dropped nothing");
    }
    // Shown with `--nocapture`.
    println!(
        "{name}: {} of {} datagrams dropped, done in {:.1?}",
        relay.dropped(),
        relay.seen().len(),
        started.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_first_datagram_lost() {
    survives(
        "server's first datagram lost",
        |dir, index, _| !(dir == Dir::ToClient && index == 0),
        Some(1),
        300_000,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_second_datagram_lost() {
    survives(
        "client's second datagram lost",
        |dir, index, _| !(dir == Dir::ToServer && index == 1),
        Some(1),
        300_000,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_first_datagram_lost() {
    survives(
        "client's first datagram lost",
        |dir, index, _| !(dir == Dir::ToServer && index == 0),
        Some(1),
        300_000,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_datagram_lost_both_ways() {
    survives(
        "first datagram of both sides lost",
        |_, index, _| index != 0,
        Some(2),
        300_000,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_first_three_datagrams_lost() {
    survives(
        "server's first three datagrams lost",
        |dir, index, _| !(dir == Dir::ToClient && index < 3),
        Some(3),
        300_000,
    )
    .await;
}

/// Whether the datagram at `index` in direction `dir` is lost: a fixed pseudo-random
/// pattern per seed and direction, so that a run can be reproduced.
fn lost(seed: u64, dir: Dir, index: usize, percent: u64) -> bool {
    let direction = match dir {
        Dir::ToServer => 0x5555_5555_0000_0000,
        Dir::ToClient => 0xaaaa_aaaa_0000_0000,
    };
    Lcg(seed ^ direction ^ (index as u64).wrapping_mul(0x9e37_79b9)).chance(percent)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn random_loss_both_ways() {
    for seed in [1u64, 2, 3, 4] {
        survives(
            &format!("20% random loss, seed {seed}"),
            move |dir, index, _| !lost(seed, dir, index, 20),
            None,
            100_000,
        )
        .await;
    }
}
