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

    // The two sides choose independently, each for what it sends.
    let server = ProxyServer::start_with(|config| config.congestion = CongestionControl::Bbr).await;
    let client = connected(server.client_config()).await;
    assert_eq!(
        controller_kind(&client.connection().expect("connection")),
        Some(CongestionControl::Cubic)
    );
    assert_eq!(
        controller_kind(&server.connection(0).await),
        Some(CongestionControl::Bbr)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_server_sends_at_the_lowest_rate_anyone_allows() {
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
    // A client that declares nothing gets the server-wide limit too.
    let _silent = connected(server.client_config()).await;
    assert_eq!(brutal_target(&server.connection(2).await), Some(3_000_000));
    // The per-user limit.
    let bob_config = server
        .client_config_for(server.addr, bob)
        .with_rates(0, 5_000_000);
    let _bob = connected(bob_config).await;
    assert_eq!(brutal_target(&server.connection(3).await), Some(1_000_000));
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
        Some(CongestionControl::Cubic)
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
        client.close();
    }

    // The same path without a rate limit is several times faster: the limit above is
    // Brutal's doing, not the path's.
    let unlimited = ProxyServer::start().await;
    let relay = DelayRelay::start(unlimited.addr, ONE_WAY).await;
    let client = connected(unlimited.client_config_via(relay.addr)).await;
    let rate = download_rate(&client, 6_000_000).await;
    println!("cubic download on the same path: {rate:.0} B/s");
    assert!(rate > 2.0 * 1_500_000.0, "measured {rate:.0}");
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
