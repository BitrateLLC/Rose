//! Congestion controller selection on both sides, and Brutal's rate on a path with a
//! round-trip time.

mod common;

use common::proxy::*;
use common::*;
use rose_bud::congestion::controller_kind;
use rose_bud::{Brutal, BudClient, BudClientConfig, BudUser, CongestionControl, Error, UserKey};
use std::time::{Duration, Instant};

/// The target rate of the Brutal controller of a connection, if it runs one.
fn brutal_target(connection: &quinn::Connection) -> Option<u64> {
    let state = connection.congestion_state().into_any();
    state.downcast_ref::<Brutal>().map(Brutal::target_rate)
}

async fn connected(config: BudClientConfig) -> BudClient {
    let client = BudClient::new(config).expect("client");
    within("handshake", client.connect())
        .await
        .expect("handshake");
    client
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cubic_and_bbr_are_selected_on_both_sides() {
    for control in [CongestionControl::Cubic, CongestionControl::Bbr] {
        let server = ProxyServer::start_with(|config| config.congestion = control).await;
        let client = connected(server.client_config().with_congestion(control)).await;
        let connection = client.connection().expect("connection");
        assert_eq!(controller_kind(&connection), Some(control));
        assert_eq!(controller_kind(&server.connection(0).await), Some(control));
        assert!(client.brutal().is_none());
    }

    // Without a choice both sides run BBR.
    let server = ProxyServer::start().await;
    let client = connected(server.client_config()).await;
    for connection in [
        client.connection().expect("connection"),
        server.connection(0).await,
    ] {
        assert_eq!(controller_kind(&connection), Some(CongestionControl::Bbr));
    }

    // The two sides choose independently, each for what it sends.
    let server =
        ProxyServer::start_with(|config| config.congestion = CongestionControl::Cubic).await;
    let client = connected(server.client_config()).await;
    assert_eq!(
        controller_kind(&client.connection().expect("connection")),
        Some(CongestionControl::Bbr)
    );
    assert_eq!(
        controller_kind(&server.connection(0).await),
        Some(CongestionControl::Cubic)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_server_sends_at_the_declared_rate_under_the_limits() {
    let bob = UserKey::generate();
    let server = ProxyServer::start_with({
        let bob = bob.clone();
        move |config| {
            config.congestion = CongestionControl::Brutal;
            config.max_send_rate = Some(3_000_000);
            config
                .users
                .push(BudUser::new("bob", bob).with_send_rate_limit(1_000_000));
        }
    })
    .await;

    // What the client asks for, when that is the lowest.
    let _alice = connected(server.client_config().with_rates(0, 2_000_000)).await;
    assert_eq!(
        controller_kind(&server.connection(0).await),
        Some(CongestionControl::Brutal)
    );
    assert_eq!(brutal_target(&server.connection(0).await), Some(2_000_000));
    // The server-wide limit.
    let _greedy = connected(server.client_config().with_rates(0, 50_000_000)).await;
    assert_eq!(brutal_target(&server.connection(1).await), Some(3_000_000));
    // The per-user limit.
    let bob_config = server
        .client_config_for(server.addr, bob.clone())
        .with_rates(0, 5_000_000);
    let _bob = connected(bob_config).await;
    assert_eq!(brutal_target(&server.connection(2).await), Some(1_000_000));

    // A client that declares nothing is not sent to at a limit: a limit is what a
    // connection may get, not what the path to its client carries. It runs BBR.
    let _silent = connected(server.client_config()).await;
    let connection = server.connection(3).await;
    assert_eq!(controller_kind(&connection), Some(CongestionControl::Bbr));
    assert_eq!(brutal_target(&connection), None);
    // The same for a user with a limit of its own.
    let _silent_bob = connected(server.client_config_for(server.addr, bob)).await;
    let connection = server.connection(4).await;
    assert_eq!(controller_kind(&connection), Some(CongestionControl::Bbr));
    assert_eq!(brutal_target(&connection), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn brutal_without_any_rate_falls_back_to_bbr() {
    let server =
        ProxyServer::start_with(|config| config.congestion = CongestionControl::Brutal).await;
    let _silent = connected(server.client_config()).await;
    assert_eq!(
        controller_kind(&server.connection(0).await),
        Some(CongestionControl::Bbr)
    );
    // With a declared rate the same server uses Brutal.
    let _declared = connected(server.client_config().with_rates(0, 750_000)).await;
    assert_eq!(brutal_target(&server.connection(1).await), Some(750_000));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_client_sends_at_its_upload_rate_capped_by_the_server() {
    // A client cannot run Brutal without knowing its upload rate.
    let server = ProxyServer::start().await;
    let config = server
        .client_config()
        .with_congestion(CongestionControl::Brutal);
    assert!(matches!(BudClient::new(config), Err(Error::Config(_))));

    // The server says nothing about what it can receive: the configured rate stands.
    let config = server
        .client_config()
        .with_congestion(CongestionControl::Brutal)
        .with_rates(4_000_000, 0);
    let client = connected(config).await;
    let connection = client.connection().expect("connection");
    assert_eq!(
        controller_kind(&connection),
        Some(CongestionControl::Brutal)
    );
    assert_eq!(brutal_target(&connection), Some(4_000_000));
    assert_eq!(client.brutal().expect("handle").rate(), 4_000_000);
    // The server's own controller is not affected by the client's choice.
    assert_eq!(
        controller_kind(&server.connection(0).await),
        Some(CongestionControl::Bbr)
    );

    // The server announces a lower receive rate: that one applies after the handshake.
    let server = ProxyServer::start_with(|config| config.recv_rate = 1_500_000).await;
    let config = server
        .client_config()
        .with_congestion(CongestionControl::Brutal)
        .with_rates(4_000_000, 0);
    let client = connected(config).await;
    assert_eq!(
        client.server_settings().expect("settings").rx_rate,
        1_500_000
    );
    assert_eq!(
        brutal_target(&client.connection().expect("connection")),
        Some(1_500_000)
    );
    // A higher one does not raise the client's rate.
    let config = server
        .client_config()
        .with_congestion(CongestionControl::Brutal)
        .with_rates(1_000_000, 0);
    let client = connected(config).await;
    assert_eq!(
        brutal_target(&client.connection().expect("connection")),
        Some(1_000_000)
    );
}

/// Downloads `total` bytes through `client` and returns the rate in bytes per second,
/// measured from the first byte to the last.
async fn download_rate(client: &BudClient, total: usize) -> f64 {
    let source = TcpTarget::start(TargetMode::Source(total)).await;
    let stream = client
        .connect_tcp(&source.destination())
        .await
        .expect("connect_tcp");
    let (mut send, mut recv) = stream.into_split();
    send.finish().expect("finish");
    let mut buffer = vec![0u8; 64 * 1024];
    let mut received = 0usize;
    let mut first = None;
    let mut counted = 0usize;
    loop {
        let read = tokio::time::timeout(Duration::from_secs(60), recv.read(&mut buffer))
            .await
            .expect("download stalled")
            .expect("read");
        let Some(len) = read else { break };
        received += len;
        match first {
            None => first = Some(Instant::now()),
            Some(_) => counted += len,
        }
    }
    assert_eq!(received, total);
    counted as f64 / first.expect("data").elapsed().as_secs_f64()
}

/// Uploads `total` bytes through `client` and returns the rate in bytes per second,
/// measured at the target from its first byte to its last.
async fn upload_rate(client: &BudClient, total: usize) -> f64 {
    let sink = TcpTarget::start(TargetMode::Sink).await;
    let stream = client
        .connect_tcp(&sink.destination())
        .await
        .expect("connect_tcp");
    let (mut send, _recv) = stream.into_split();
    let writer = tokio::spawn(async move {
        let chunk = pattern(64 * 1024, 5);
        let mut sent = 0;
        while sent < total {
            let take = chunk.len().min(total - sent);
            send.write_all(&chunk[..take]).await.expect("write");
            sent += take;
        }
        send.finish().expect("finish");
        send
    });
    sink.wait_accepted(1).await;
    let mut first: Option<(Instant, u64)> = None;
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let seen = sink.connection(0).total;
        if first.is_none() && seen > 0 {
            first = Some((Instant::now(), seen));
        }
        if seen == total as u64 {
            break;
        }
        assert!(Instant::now() < deadline, "upload stalled at {seen} bytes");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let _send = writer.await.expect("writer");
    let (start, already) = first.expect("data");
    (total as u64 - already) as f64 / start.elapsed().as_secs_f64()
}

/// One way delay of the relay in the rate tests: a 40 ms round trip.
const ONE_WAY: Duration = Duration::from_millis(20);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn brutal_download_holds_the_declared_rate() {
    let server =
        ProxyServer::start_with(|config| config.congestion = CongestionControl::Brutal).await;
    let relay = DelayRelay::start(server.addr, ONE_WAY).await;

    let mut measured = Vec::new();
    for (index, target) in [500_000u64, 1_500_000].into_iter().enumerate() {
        let client = connected(server.client_config_via(relay.addr).with_rates(0, target)).await;
        assert_eq!(brutal_target(&server.connection(index).await), Some(target));
        // Four seconds of data at the target rate.
        let rate = download_rate(&client, 4 * target as usize).await;
        let ratio = rate / target as f64;
        println!("brutal download: target {target} B/s, measured {rate:.0} B/s ({ratio:.2})");
        assert!(
            (0.6..=1.25).contains(&ratio),
            "target {target}, measured {rate:.0}"
        );
        measured.push(rate);
        client.close();
    }
    // Three times the target is clearly more than the smaller target.
    assert!(measured[1] > 1.5 * measured[0], "{measured:?}");

    // The same path without a rate limit is faster still: the limits above are Brutal's
    // doing, not the path's. How fast this machine is at the moment does not matter
    // for that, so the comparison is with what was measured a moment ago, not with a
    // number.
    let unlimited = ProxyServer::start().await;
    let relay = DelayRelay::start(unlimited.addr, ONE_WAY).await;
    let client = connected(unlimited.client_config_via(relay.addr)).await;
    // Long enough for the start of the connection not to weigh on the average.
    let rate = download_rate(&client, 16_000_000).await;
    println!("download on the same path without a rate: {rate:.0} B/s");
    assert!(
        rate > 1.3 * measured[1],
        "{rate:.0} B/s without a rate, {measured:?} with"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn brutal_upload_holds_the_configured_rate() {
    let server = ProxyServer::start().await;
    let relay = DelayRelay::start(server.addr, ONE_WAY).await;

    for target in [500_000u64, 1_500_000] {
        let config = server
            .client_config_via(relay.addr)
            .with_congestion(CongestionControl::Brutal)
            .with_rates(target, 0);
        let client = connected(config).await;
        assert_eq!(
            brutal_target(&client.connection().expect("connection")),
            Some(target)
        );
        let rate = upload_rate(&client, 4 * target as usize).await;
        let ratio = rate / target as f64;
        println!("brutal upload: target {target} B/s, measured {rate:.0} B/s ({ratio:.2})");
        assert!(
            (0.6..=1.25).contains(&ratio),
            "target {target}, measured {rate:.0}"
        );
        client.close();
    }
}

/// A line of 10 Mbit/s with a round trip of 100 ms and a queue of 100 ms. (The rate is
/// kept low because these tests run next to each other in an unoptimised build, where
/// the processor is the bottleneck before long.)
const LINE: Link = Link {
    rate: 1_250_000,
    one_way: Duration::from_millis(50),
    queue: Duration::from_millis(100),
    loss_permille: 0,
};
/// What is in flight on [`LINE`] when it is exactly full.
const LINE_BDP: u64 = 125_000;

/// What a download did to the server's connection while it ran.
struct Flight {
    /// Bytes per second that arrived at the client.
    goodput: f64,
    /// Fraction of the packets the server sent that it declared lost.
    loss: f64,
    /// The largest congestion window seen after the first two seconds.
    window: u64,
}

/// Downloads through `client` for `time` and watches the `index`-th connection of
/// `server`. The first `warm_up` of it is not counted: the search for the path's rate
/// is allowed to overshoot once.
async fn fly(
    server: &ProxyServer,
    index: usize,
    client: &BudClient,
    warm_up: Duration,
    time: Duration,
) -> Flight {
    let source = TcpTarget::start(TargetMode::Source(usize::MAX / 2)).await;
    let stream = client
        .connect_tcp(&source.destination())
        .await
        .expect("connect_tcp");
    let (mut send, mut recv) = stream.into_split();
    send.finish().expect("finish");
    let connection = server.connection(index).await;
    let reader = tokio::spawn(async move {
        let mut buffer = vec![0u8; 64 * 1024];
        let start = Instant::now();
        let (mut counted, mut counted_from) = (0u64, None);
        while start.elapsed() < warm_up + time {
            let Ok(Some(len)) = recv.read(&mut buffer).await else {
                break;
            };
            if start.elapsed() >= warm_up {
                counted_from.get_or_insert_with(Instant::now);
                counted += len as u64;
            }
        }
        recv.stop();
        counted as f64 / counted_from.expect("data").elapsed().as_secs_f64()
    });
    tokio::time::sleep(warm_up).await;
    let before = connection.stats().path;
    let mut window = 0;
    let end = Instant::now() + time;
    while Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(50)).await;
        window = window.max(connection.stats().path.cwnd);
    }
    let after = connection.stats().path;
    let goodput = reader.await.expect("reader");
    let sent = after.sent_packets - before.sent_packets;
    Flight {
        goodput,
        loss: (after.lost_packets - before.lost_packets) as f64 / sent.max(1) as f64,
        window,
    }
}

/// quinn's own BBR kept a window of two bandwidth-delay products, which quinn's pacer
/// turns into twice the rate of the path: on this line it lost half of what it sent,
/// for as long as there was data. The controller in `rose_bud::bbr` must fill the line
/// and no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bbr_fills_a_line_without_overdriving_it() {
    let server = ProxyServer::start_with(|config| config.congestion = CongestionControl::Bbr).await;
    let relay = LinkRelay::start(server.addr, LINE).await;
    let client = connected(server.client_config_via(relay.addr)).await;
    assert_eq!(
        controller_kind(&server.connection(0).await),
        Some(CongestionControl::Bbr)
    );
    let flight = fly(
        &server,
        0,
        &client,
        Duration::from_secs(2),
        Duration::from_secs(6),
    )
    .await;
    println!(
        "bbr on 1.25 MB/s: goodput {:.0} B/s, loss {:.3}, window {} B, link {:?}",
        flight.goodput,
        flight.loss,
        flight.window,
        relay.down()
    );
    assert!(flight.loss < 0.05, "loss {:.3}", flight.loss);
    assert!(
        flight.window <= 3 * LINE_BDP,
        "window {} for a bandwidth-delay product of {LINE_BDP}",
        flight.window
    );
    assert!(
        flight.goodput > 0.8 * LINE.rate as f64,
        "goodput {:.0} B/s",
        flight.goodput
    );
}

/// The same for a server that runs Brutal and a client that declared no rate: the
/// connection falls back to BBR, even when the server has a rate cap, and must not be
/// driven at the cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_brutal_server_does_not_overdrive_clients_that_declared_nothing() {
    let server = ProxyServer::start_with(|config| {
        config.congestion = CongestionControl::Brutal;
        // Four times what the line carries.
        config.max_send_rate = Some(5_000_000);
    })
    .await;
    let relay = LinkRelay::start(server.addr, LINE).await;
    let client = connected(server.client_config_via(relay.addr)).await;
    let flight = fly(
        &server,
        0,
        &client,
        Duration::from_secs(2),
        Duration::from_secs(5),
    )
    .await;
    println!(
        "brutal server, silent client: goodput {:.0} B/s, loss {:.3}, window {} B",
        flight.goodput, flight.loss, flight.window
    );
    assert!(flight.loss < 0.05, "loss {:.3}", flight.loss);
    assert!(flight.window <= 3 * LINE_BDP, "window {}", flight.window);
    assert!(
        flight.goodput > 0.8 * LINE.rate as f64,
        "goodput {:.0} B/s",
        flight.goodput
    );
}

/// A line that becomes four times slower: the estimate has to follow within about
/// fifteen round trips instead of holding on to the old rate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bbr_follows_a_line_that_got_slower() {
    let server = ProxyServer::start().await;
    let relay = LinkRelay::start(server.addr, LINE).await;
    let client = connected(server.client_config_via(relay.addr)).await;
    let source = TcpTarget::start(TargetMode::Source(usize::MAX / 2)).await;
    let stream = client
        .connect_tcp(&source.destination())
        .await
        .expect("connect_tcp");
    let (mut send, mut recv) = stream.into_split();
    send.finish().expect("finish");
    let reader = tokio::spawn(async move {
        let mut buffer = vec![0u8; 64 * 1024];
        while let Ok(Some(_)) = recv.read(&mut buffer).await {}
    });
    let connection = server.connection(0).await;
    tokio::time::sleep(Duration::from_secs(3)).await;

    let slow = LINE.rate / 4;
    relay.set_rate(slow);
    // Fifteen round trips to notice and to drain.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let before = connection.stats().path;
    let mut window = 0;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        window = window.max(connection.stats().path.cwnd);
    }
    let after = connection.stats().path;
    let sent = after.sent_packets - before.sent_packets;
    let loss = (after.lost_packets - before.lost_packets) as f64 / sent.max(1) as f64;
    println!("bbr after 1.25 -> 0.3125 MB/s: loss {loss:.3}, window {window} B, {sent} packets");
    assert!(loss < 0.1, "loss {loss:.3}");
    assert!(
        window <= 3 * LINE_BDP / 4,
        "window {window} for a bandwidth-delay product of {}",
        LINE_BDP / 4
    );
    // Still sending at about the rate that is left.
    assert!(
        sent as f64 * 1200.0 > 0.6 * 2.0 * slow as f64,
        "{sent} packets"
    );
    reader.abort();
}

/// Loss that is not congestion must not slow BBR down, which is the reason it is the
/// default of both ends: Cubic, the default before, delivers a few percent of this
/// line.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bbr_keeps_its_rate_on_a_lossy_line() {
    let server = ProxyServer::start().await;
    let lossy = Link {
        loss_permille: 20,
        ..LINE
    };
    let relay = LinkRelay::start(server.addr, lossy).await;
    let client = connected(server.client_config_via(relay.addr)).await;
    for connection in [
        client.connection().expect("connection"),
        server.connection(0).await,
    ] {
        assert_eq!(controller_kind(&connection), Some(CongestionControl::Bbr));
    }
    let flight = fly(
        &server,
        0,
        &client,
        Duration::from_secs(2),
        Duration::from_secs(5),
    )
    .await;
    println!(
        "defaults (bbr) on 1.25 MB/s with 2 % loss: goodput {:.0} B/s, loss {:.3}",
        flight.goodput, flight.loss
    );
    assert!(
        flight.goodput > 0.7 * LINE.rate as f64,
        "goodput {:.0} B/s",
        flight.goodput
    );
    assert!(flight.loss < 0.08, "loss {:.3}", flight.loss);
}
