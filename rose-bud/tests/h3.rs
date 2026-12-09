//! The HTTP/3 appearance through a `BudServer` and the `BudClient` library, over
//! loopback UDP: the same tunnel as in the other appearance, behind standard QUIC,
//! a certificate and a web site.

#![cfg(feature = "h3")]

mod common;

use common::proxy::*;
use common::*;
use rose_bud::congestion::controller_kind;
use rose_bud::rose_core::quic::certificate_pin;
use rose_bud::rose_core::tls::TlsConfig;
use rose_bud::rose_core::{Destination, Endpoint};
use rose_bud::{
    Brutal, BudCipher, BudClient, BudClientConfig, BudConnector, BudConnectorConfig, BudListener,
    BudListenerConfig, BudServer, BudServerConfig, BudUser, ClientAppearance, CongestionControl,
    Error, H3ClientConfig, H3ServerConfig, H3Verify, HopConfig, PortSet, ServerAppearance,
    ServerKeys, UserKey,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;

const AUTH_PATH: &str = "/assets/upload";
const SERVER_NAME: &str = "bud.test";
const CA_FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/h3/ca.pem");

/// The directory of a small web site, removed when the test is over.
struct Site(PathBuf);

impl Site {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "bud-h3-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join("index.html"), b"<h1>it works</h1>").unwrap();
        Self(path)
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tls() -> TlsConfig {
    TlsConfig::from_pem(
        include_str!("common/h3/leaf.pem"),
        include_str!("common/h3/leaf.key"),
    )
    .unwrap()
}

fn pin() -> [u8; 32] {
    certificate_pin(&tls().certificate_chain[0])
}

/// What a client that pins the certificate of the tests is configured with.
fn pinned() -> ClientAppearance {
    client_side(SERVER_NAME, H3Verify::Pin(pin()), AUTH_PATH)
}

fn client_side(name: &str, verify: H3Verify, path: &str) -> ClientAppearance {
    ClientAppearance::H3(H3ClientConfig::new(name, verify, path))
}

/// A proxy server in the HTTP/3 appearance, and its site.
async fn start(adjust: impl FnOnce(&mut BudServerConfig)) -> (ProxyServer, Site) {
    let site = Site::new();
    let appearance = ServerAppearance::H3(H3ServerConfig::new(tls(), &site.0, AUTH_PATH));
    let server = ProxyServer::start_with(|config| {
        config.appearance = appearance;
        adjust(config);
    })
    .await;
    (server, site)
}

/// Sends `data`, closes the sending side and returns everything that comes back.
async fn round_trip(client: &BudClient, destination: &Destination, data: &[u8]) -> Vec<u8> {
    let stream = within("connect_tcp", client.connect_tcp(destination))
        .await
        .expect("connect_tcp");
    let (mut send, mut recv) = stream.into_split();
    let data = data.to_vec();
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

/// A connection made by hand, as `user_key`, with this appearance.
async fn connect_as(
    server: &ProxyServer,
    user_key: UserKey,
    appearance: ClientAppearance,
) -> Result<rose_bud::BudConnection, Error> {
    let mut config = BudConnectorConfig::new(server.addr, server.public_key, user_key);
    config.appearance = appearance;
    within("the connection", BudConnector::connect_h3(config)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_and_udp_through_a_server_that_looks_like_a_web_server() {
    let (server, _site) = start(|_| {}).await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let echo = UdpEcho::start().await;
    let client = BudClient::new(server.client_config().with_appearance(pinned())).expect("client");

    assert_eq!(
        round_trip(&client, &target.destination(), b"hello bud").await,
        b"hello bud"
    );
    let data = Lcg(7).bytes(3 << 20);
    let back = round_trip(&client, &target.destination(), &data).await;
    assert_eq!((back.len(), hash(&back)), (data.len(), hash(&data)));

    let mut session = client.udp_session();
    for round in 0..20u8 {
        let payload = [round; 900];
        session
            .send_to(&payload, &echo.destination())
            .await
            .expect("send_to");
        let (answer, from) = within("udp answer", session.recv_from())
            .await
            .expect("session open");
        assert_eq!((&answer[..], from), (&payload[..], echo.addr));
    }

    // One connection carried all of it, and the server knows whose it was.
    assert_eq!(client.connections_opened(), 1);
    assert_eq!(server.connection_count(), 1);
    assert!(
        server
            .dialer
            .tcp_requests()
            .iter()
            .all(|(user, _)| user == "alice")
    );
    let traffic = server
        .dialer
        .traffic_when("alice", |t| {
            (t.tcp_up, t.tcp_down) == (9 + (3 << 20), 9 + (3 << 20))
                && (t.udp_up, t.udp_down) == (18_000, 18_000)
        })
        .await;
    assert_eq!(traffic.tcp_sessions, 2);
    let stats = server.listener.stats();
    assert_eq!((stats.h3_authenticated, stats.h3_auth_failures), (1, 0));
    assert_eq!((stats.h3_unauthenticated, stats.h3_requests), (0, 1));
    // The key update of the other appearance is QUIC's own here, and nothing of the
    // other appearance's packets is counted.
    assert_eq!(stats.datagrams_unmaskable, 0);
}

/// What is on the wire is QUIC version 1 from the first datagram on: nothing masked,
/// nothing of the other appearance.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_wire_carries_quic_version_1() {
    let (server, _site) = start(|_| {}).await;
    let relay = Relay::transparent(server.addr).await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let client = BudClient::new(
        server
            .client_config_via(relay.addr)
            .with_appearance(pinned()),
    )
    .expect("client");
    assert_eq!(round_trip(&client, &target.destination(), b"x").await, b"x");

    let to_server = relay.datagrams(Dir::ToServer);
    let to_client = relay.datagrams(Dir::ToClient);
    // The first datagram of a client: an Initial packet, padded as QUIC pads it.
    let first = &to_server[0];
    assert_eq!(first[0] & 0xf0, 0xc0, "{:02x}", first[0]);
    assert_eq!(first[1..5], [0, 0, 0, 1]);
    assert!(first.len() >= 1200);
    let mut long_headers = 0;
    for datagram in to_server.iter().chain(&to_client) {
        // (The second bit says nothing: both ends take part in RFC 9287 and clear it
        // at random.)
        if datagram[0] & 0x80 != 0 {
            assert_eq!(datagram[1..5], [0, 0, 0, 1]);
            long_headers += 1;
        }
    }
    // Initial and Handshake packets travel together, so there are few of these.
    assert!(
        long_headers >= 2,
        "{long_headers} datagrams of the handshake"
    );
    assert_eq!(to_client[0][0] & 0x80, 0x80);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_certificate_is_checked_the_way_the_client_asks() {
    let (server, _site) = start(|_| {}).await;
    let alice = || server.user_key.clone();
    let connect = async |name: &str, verify: H3Verify| {
        connect_as(&server, alice(), client_side(name, verify, AUTH_PATH)).await
    };
    let ca = || H3Verify::CaFile(CA_FILE.into());

    // Against a CA: the chain and the name, as a browser checks them.
    connect("bud.test", ca())
        .await
        .expect("the name of the certificate");
    connect("localhost", ca())
        .await
        .expect("another of its names");
    let wrong_name = connect("other.test", ca())
        .await
        .map(|_| ())
        .expect_err("a wrong name");
    assert!(!matches!(wrong_name, Error::Refused(_)), "{wrong_name}");
    let missing = connect("bud.test", H3Verify::CaFile("/nonexistent/ca.pem".into())).await;
    assert!(missing.is_err());
    // Whoever signed the certificate is not among the roots of any system.
    let unknown = connect("bud.test", H3Verify::SystemRoots).await;
    assert!(!matches!(unknown, Ok(_) | Err(Error::Refused(_))));

    // Pinned: this certificate and no other, whatever name is asked for.
    connect("bud.test", H3Verify::Pin(pin()))
        .await
        .expect("the pinned certificate");
    connect("cdn.example", H3Verify::Pin(pin()))
        .await
        .expect("under any name");
    let mut other = pin();
    other[0] ^= 1;
    let wrong_pin = connect("bud.test", H3Verify::Pin(other))
        .await
        .map(|_| ())
        .expect_err("another pin");
    assert!(!matches!(wrong_pin, Error::Refused(_)), "{wrong_pin}");

    // Unchecked: the tunnel is as safe as before, by the keys of its own handshake.
    connect("bud.test", H3Verify::InsecureSkipVerify)
        .await
        .expect("unchecked");

    // Only what passed the check got as far as a request.
    let stats = server.listener.stats();
    assert_eq!((stats.h3_authenticated, stats.h3_requests), (5, 5));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_has_a_wrong_key_or_path_is_a_visitor() {
    let (server, _site) = start(|_| {}).await;
    let refused = |result: Result<rose_bud::BudConnection, Error>| {
        let error = result.map(|_| ()).expect_err("refused");
        assert!(matches!(error, Error::Refused(405)), "{error}");
    };
    // A user the server does not have.
    refused(connect_as(&server, UserKey::generate(), pinned()).await);
    // The right user at the wrong path.
    let elsewhere = client_side(SERVER_NAME, H3Verify::Pin(pin()), "/assets/uploads");
    refused(connect_as(&server, server.user_key.clone(), elsewhere).await);
    // The key of another server.
    let mut config = BudConnectorConfig::new(
        server.addr,
        ServerKeys::generate().public_key(),
        server.user_key.clone(),
    );
    config.appearance = pinned();
    refused(within("the connection", BudConnector::connect_h3(config)).await);
    let stats = server.listener.stats();
    assert_eq!((stats.h3_authenticated, stats.h3_auth_failures), (0, 3));

    // The proxy client says so at once, and does not wait for a timeout.
    let client = BudClient::new(
        server
            .client_config_for(server.addr, UserKey::generate())
            .with_appearance(pinned()),
    )
    .expect("client");
    let started = Instant::now();
    assert!(within("the refusal", client.connect()).await.is_err());
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(server.connection_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn users_are_replaced_on_a_running_server() {
    let (server, _site) = start(|_| {}).await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let alice = BudClient::new(server.client_config().with_appearance(pinned())).expect("client");
    assert_eq!(round_trip(&alice, &target.destination(), b"a").await, b"a");

    let bob_key = UserKey::generate();
    server
        .server
        .update_users(vec![BudUser::new("bob", bob_key.clone())])
        .expect("users");
    // The tunnel alice has is hers until it ends; she gets no new one.
    assert_eq!(round_trip(&alice, &target.destination(), b"b").await, b"b");
    let again = connect_as(&server, server.user_key.clone(), pinned()).await;
    assert!(matches!(again, Err(Error::Refused(405))));
    let bob = BudClient::new(
        server
            .client_config_for(server.addr, bob_key)
            .with_appearance(pinned()),
    )
    .expect("client");
    assert_eq!(round_trip(&bob, &target.destination(), b"c").await, b"c");
    assert!(
        server
            .dialer
            .tcp_requests()
            .iter()
            .any(|(user, _)| user == "bob")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tunnel_that_ends_is_opened_again() {
    let (server, _site) = start(|_| {}).await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let client = BudClient::new(server.client_config().with_appearance(pinned())).expect("client");
    assert_eq!(
        round_trip(&client, &target.destination(), b"one").await,
        b"one"
    );
    let first = client.connection().expect("a tunnel");
    server.connection(0).await.close(0u32.into(), b"");
    within("the end of the tunnel", first.closed()).await;
    assert_eq!(
        round_trip(&client, &target.destination(), b"two").await,
        b"two"
    );
    assert_eq!(client.connections_opened(), 2);
    assert_eq!(server.listener.stats().h3_authenticated, 2);
}

/// The rate a client declares is the rate of the server's Brutal controller, which
/// is chosen when the connection has long begun: it paces from the first packet of
/// the tunnel on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_declared_rate_is_held_by_a_paced_controller() {
    let (server, _site) = start(|config| config.congestion = CongestionControl::Brutal).await;
    let rate = 400_000u64;
    let client = BudClient::new(
        server
            .client_config()
            .with_appearance(pinned())
            .with_rates(0, rate),
    )
    .expect("client");
    within("the tunnel", client.connect())
        .await
        .expect("tunnel");
    let connection = server.connection(0).await;
    assert_eq!(
        controller_kind(&connection),
        Some(CongestionControl::Brutal)
    );
    let brutal = |connection: &quinn::Connection| {
        let state = connection.congestion_state().into_any();
        let brutal = state.downcast_ref::<Brutal>().expect("Brutal");
        (brutal.target_rate(), brutal.is_paced())
    };
    assert_eq!(brutal(&connection), (rate, true));

    let source = TcpTarget::start(TargetMode::Source(usize::MAX / 2)).await;
    let stream = client
        .connect_tcp(&source.destination())
        .await
        .expect("connect_tcp");
    let (mut send, mut recv) = stream.into_split();
    send.finish().expect("finish");
    let reader = tokio::spawn(async move {
        let mut buffer = vec![0u8; 64 << 10];
        while let Ok(Some(_)) = recv.read(&mut buffer).await {}
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (before, started) = (connection.stats().udp_tx.bytes, Instant::now());
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let sent = connection.stats().udp_tx.bytes - before;
    let ratio = sent as f64 / (rate as f64 * started.elapsed().as_secs_f64());
    // On loopback nothing but the pacer holds a sender back.
    assert!(
        (0.8..=1.1).contains(&ratio),
        "{ratio:.3} of the declared rate"
    );
    assert_eq!(brutal(&connection), (rate, true));
    reader.abort();

    // A client that declares nothing runs what the server runs without a rate.
    let plain = BudClient::new(server.client_config().with_appearance(pinned())).expect("client");
    within("the tunnel", plain.connect()).await.expect("tunnel");
    assert_eq!(
        controller_kind(&server.connection(1).await),
        Some(CongestionControl::Bbr)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_fallback_is_bound_with_the_listener() {
    let site = Site::new();
    let server = |tcp_fallback: bool, port: u16| {
        let mut h3 = H3ServerConfig::new(tls(), &site.0, AUTH_PATH);
        h3.tcp_fallback = tcp_fallback;
        let config = BudServerConfig::new(
            Endpoint::new("127.0.0.1", port),
            ServerKeys::generate(),
            vec![BudUser::new("alice", UserKey::generate())],
        )
        .with_appearance(ServerAppearance::H3(h3));
        BudServer::new(config).expect("server")
    };
    // The TCP port of the same number as the UDP port, whichever the system gave.
    let listener = within("bind", server(true, 0).bind()).await.expect("bound");
    let tcp = listener.tcp_local_addr().expect("a TCP port");
    assert_eq!(tcp, listener.local_addr());
    assert!(std::net::TcpStream::connect(tcp).is_ok());

    // Without the fallback there is none.
    let without = within("bind", server(false, 0).bind())
        .await
        .expect("bound");
    assert_eq!(without.tcp_local_addr(), None);
    assert!(std::net::TcpStream::connect(without.local_addr()).is_err());

    // A TCP port somebody else has: no listener, and a message that says what to do.
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let error = match within("bind", server(true, port).bind()).await {
        Err(error) => error.to_string(),
        Ok(_) => panic!("bound next to another server"),
    };
    assert!(error.contains(&format!("TCP port {port}")), "{error}");
    assert!(error.contains("tcp_fallback"), "{error}");
    // The UDP port was not kept either.
    within("bind", server(false, port).bind())
        .await
        .expect("bound");
    drop(taken);

    // A listener that is given its one port as a set of ports is the same listener:
    // the fallback is bound with it, and its absence is not passed over in silence.
    let listener_config = |tcp_fallback: bool| {
        let mut h3 = H3ServerConfig::new(tls(), &site.0, AUTH_PATH);
        h3.tcp_fallback = tcp_fallback;
        let mut config = BudListenerConfig::new(
            ServerKeys::generate(),
            vec![BudUser::new("alice", UserKey::generate())],
        );
        config.appearance = ServerAppearance::H3(h3);
        config
    };
    let ip = std::net::IpAddr::from([127, 0, 0, 1]);
    // A port that is free for UDP and TCP: the one a listener just had.
    let port = {
        let probe = BudListener::bind((ip, 0).into(), listener_config(true)).expect("bound");
        probe.local_addr().port()
    };
    let bound = within("a free port", async {
        loop {
            match BudListener::bind_ports(ip, &PortSet::single(port), listener_config(true)) {
                Ok(listener) => break listener,
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    })
    .await;
    assert_eq!(bound.tcp_local_addr(), Some((ip, port).into()));
    assert!(std::net::TcpStream::connect((ip, port)).is_ok());
    drop(bound);
    assert!(matches!(
        BudListener::bind_ports(
            ip,
            &PortSet::parse("4000-4001").unwrap(),
            listener_config(true)
        ),
        Err(Error::Config(_))
    ));
}

/// A client that begins with a datagram, as its first request to a new tunnel, has
/// to know by then what the server said when the tunnel was made: here that it
/// relays no UDP.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_request_knows_what_the_server_said() {
    let (server, _site) = start(|config| config.udp_enabled = false).await;
    let echo = UdpEcho::start().await;
    // The configuration as it comes: a first flight is asked for, and there is none
    // in this appearance.
    let config = server.client_config().with_appearance(pinned());
    assert!(config.zero_rtt);
    let client = BudClient::new(config).expect("client");
    let session = client.udp_session();
    let sent = within("send_to", session.send_to(b"first", &echo.destination())).await;
    assert!(matches!(sent, Err(Error::UdpDisabled)), "{sent:?}");
    let settings = client.server_settings().expect("the server's settings");
    assert!(!settings.udp);

    // The same for a client that begins with a stream.
    let target = TcpTarget::start(TargetMode::Echo).await;
    let client = BudClient::new(server.client_config().with_appearance(pinned())).expect("client");
    let stream = within("connect_tcp", client.connect_tcp(&target.destination()))
        .await
        .expect("connect_tcp");
    assert!(client.server_settings().is_some());
    drop(stream);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn configurations_that_mix_the_appearances_are_refused() {
    let site = Site::new();
    let h3 = || ServerAppearance::H3(H3ServerConfig::new(tls(), &site.0, AUTH_PATH));
    let server = |adjust: fn(BudServerConfig) -> BudServerConfig| {
        let config = BudServerConfig::new(
            Endpoint::new("127.0.0.1", 4433),
            ServerKeys::generate(),
            vec![BudUser::new("alice", UserKey::generate())],
        );
        BudServer::new(adjust(config.with_appearance(h3()))).map(|_| ())
    };
    server(|config| config).expect("a plain configuration");
    // One port: a web server does not hop.
    let hopping = server(|mut config| {
        config.hop_ports = Some(PortSet::parse("4434-4440").unwrap());
        config
    });
    assert!(matches!(hopping, Err(Error::Config(text)) if text.contains("hop_ports")));
    // A site without an index is no site.
    let empty = Site::new();
    std::fs::remove_file(empty.0.join("index.html")).unwrap();
    let appearance = ServerAppearance::H3(H3ServerConfig::new(tls(), &empty.0, AUTH_PATH));
    let config = BudServerConfig::new(
        Endpoint::new("127.0.0.1", 0),
        ServerKeys::generate(),
        vec![BudUser::new("alice", UserKey::generate())],
    )
    .with_appearance(appearance);
    let no_index = BudServer::new(config).expect("server").bind().await;
    assert!(no_index.is_err());
    // A path that is none.
    let bad_path = ServerAppearance::H3(H3ServerConfig::new(tls(), &site.0, "upload"));
    let config = BudServerConfig::new(
        Endpoint::new("127.0.0.1", 0),
        ServerKeys::generate(),
        vec![BudUser::new("alice", UserKey::generate())],
    )
    .with_appearance(bad_path);
    assert!(matches!(BudServer::new(config), Err(Error::Config(_))));

    // The client's side.
    let client = |adjust: fn(BudClientConfig) -> BudClientConfig| {
        let config = BudClientConfig::new(
            Endpoint::new("127.0.0.1", 4433),
            ServerKeys::generate().public_key(),
            UserKey::generate(),
        );
        BudClient::new(adjust(config)).map(|_| ())
    };
    client(|config| config.with_appearance(pinned())).expect("a plain configuration");
    let hopping = client(|mut config| {
        config.hop = Some(HopConfig::new(PortSet::parse("4433-4440").unwrap()));
        config.with_appearance(pinned())
    });
    assert!(matches!(hopping, Err(Error::Config(_))));
    // The cipher that only TLS can negotiate is no cipher of the other appearance.
    let cipher = client(|mut config| {
        config.cipher = BudCipher::Aes256Gcm;
        config
    });
    assert!(matches!(cipher, Err(Error::Config(_))));
    let no_name =
        client(|config| config.with_appearance(client_side("", H3Verify::Pin([0; 32]), AUTH_PATH)));
    assert!(matches!(no_name, Err(Error::Config(_))));
}
