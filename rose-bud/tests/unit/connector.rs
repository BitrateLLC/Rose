use super::*;

const SERVER: &str = "192.0.2.7:4433";

fn admission() -> ClientAdmission {
    ClientAdmission {
        server_addr: SERVER.parse().unwrap(),
        outcome: Arc::new(ClientOutcome::default()),
        closed: Arc::new(AtomicBool::new(false)),
    }
}

/// A long-header packet as a server sends it to a client: no destination id.
fn long(first: u8, version: u32, dcid: &[u8]) -> Vec<u8> {
    let mut out = vec![first];
    out.extend_from_slice(&version.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid);
    out.extend_from_slice(&[8, 1, 2, 3, 4, 5, 6, 7, 8]);
    if first & 0x30 == 0 {
        out.push(0);
    }
    out.extend_from_slice(&[0x40, 100]);
    out.extend_from_slice(&[0u8; 100]);
    out
}

fn admit(admission: &ClientAdmission, datagram: &[u8]) -> bool {
    let shape = if datagram[0] & 0x80 == 0 {
        Shape::Short
    } else {
        Shape::Long
    };
    admission.admit(shape, datagram, SERVER.parse().unwrap())
}

#[test]
fn only_the_server_is_heard_and_only_while_the_connection_lives() {
    let a = admission();
    let initial = long(0xc0, BUD_VERSION, &[]);
    let short = [0x40u8; 40];
    assert!(admit(&a, &initial));
    assert!(admit(&a, &short));
    for other in ["192.0.2.7:4434", "192.0.2.8:4433", "[2001:db8::7]:4433"] {
        assert!(!a.admit(Shape::Long, &initial, other.parse().unwrap()));
        assert!(!a.admit(Shape::Short, &short, other.parse().unwrap()));
    }
    // The server's IPv4 address as a dual-stack socket reports it.
    assert!(a.admit(
        Shape::Long,
        &initial,
        "[::ffff:192.0.2.7]:4433".parse().unwrap()
    ));

    // Initial packets end with the handshake; everything ends with the connection.
    a.outcome.peer_finished.store(true, Ordering::Release);
    assert!(!admit(&a, &initial));
    assert!(admit(&a, &long(0xe0, BUD_VERSION, &[])));
    assert!(admit(&a, &short));
    a.closed.store(true, Ordering::Release);
    assert!(!admit(&a, &long(0xe0, BUD_VERSION, &[])));
    assert!(!admit(&a, &short));
}

/// quinn hands every packet of a datagram to the connection, and a connection reacts
/// to packets a Bud server never sends.
#[test]
fn every_packet_of_a_datagram_is_checked() {
    let a = admission();
    let initial = long(0xc0, BUD_VERSION, &[]);
    let handshake = long(0xe0, BUD_VERSION, &[]);
    let joined = |tail: &[u8]| [initial.as_slice(), tail].concat();

    // What a server really coalesces.
    assert!(admit(&a, &joined(&handshake)));
    assert!(admit(
        &a,
        &joined(&[handshake.as_slice(), &[0x40u8; 40]].concat())
    ));

    // Alone or behind a good packet: Version Negotiation (version 0), another
    // version, 0-RTT, Retry, a destination id, no fixed bit, a cut off packet.
    let bad = [
        long(0x80, 0, &[]),
        long(0xc0, 0, &[]),
        long(0xc0, 1, &[]),
        long(0xd0, BUD_VERSION, &[]),
        long(0xf0, BUD_VERSION, &[]),
        long(0xe0, BUD_VERSION, &[1]),
        long(0xa0, BUD_VERSION, &[]),
        handshake[..handshake.len() - 1].to_vec(),
    ];
    for packet in &bad {
        assert!(!admit(&a, packet), "{packet:02x?}");
        assert!(!admit(&a, &joined(packet)), "{packet:02x?}");
        assert!(
            !admit(&a, &joined(&[handshake.as_slice(), packet].concat())),
            "{packet:02x?}"
        );
    }

    // A 1-RTT packet without the fixed bit, alone and behind a good packet.
    assert!(!admit(&a, &[0x00u8; 40]));
    assert!(!admit(&a, &[0x3fu8; 40]));
    assert!(!admit(&a, &joined(&[0x00u8; 40])));
    assert!(!admit(&a, &joined(&[0])));

    // An Initial packet behind a Handshake packet once the handshake is over.
    a.outcome.peer_finished.store(true, Ordering::Release);
    assert!(admit(&a, &handshake));
    assert!(!admit(&a, &[handshake.as_slice(), &initial].concat()));
}

/// Forwards between a client and `server`, every datagram `one_way` late, and nothing
/// to the client once `cut` is set, not what is under way either.
async fn late_relay(server: SocketAddr, one_way: Duration, cut: Arc<AtomicBool>) -> SocketAddr {
    use std::sync::Mutex;
    use tokio::net::UdpSocket;
    use tokio::sync::mpsc;

    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind"));
    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind"));
    let addr = front.local_addr().unwrap();
    let client = Arc::new(Mutex::new(None::<SocketAddr>));
    let (up, mut up_rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
    let (down, mut down_rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
    tokio::spawn({
        let (front, client) = (front.clone(), client.clone());
        async move {
            let mut buffer = vec![0u8; 65_535];
            while let Ok((len, from)) = front.recv_from(&mut buffer).await {
                *client.lock().unwrap() = Some(from);
                let _ = up.send((Instant::now() + one_way, buffer[..len].to_vec()));
            }
        }
    });
    tokio::spawn({
        let back = back.clone();
        async move {
            let mut buffer = vec![0u8; 65_535];
            while let Ok((len, from)) = back.recv_from(&mut buffer).await {
                if from == server {
                    let _ = down.send((Instant::now() + one_way, buffer[..len].to_vec()));
                }
            }
        }
    });
    tokio::spawn(async move {
        while let Some((at, data)) = up_rx.recv().await {
            tokio::time::sleep_until(at.into()).await;
            let _ = back.send_to(&data, server).await;
        }
    });
    tokio::spawn(async move {
        while let Some((at, data)) = down_rx.recv().await {
            tokio::time::sleep_until(at.into()).await;
            let to = *client.lock().unwrap();
            if let (Some(to), false) = (to, cut.load(Ordering::Relaxed)) {
                let _ = front.send_to(&data, to).await;
            }
        }
    });
    addr
}

/// What [`ClosePass::release`] is for, in the order in which a connection that quinn
/// closes by itself goes through it: the driver has found the window full and waits,
/// and only then is the pass opened. The close has to leave at once, which it does
/// because `release` wakes the driver. An open pass alone lets it out when the timer
/// that ends the connection runs out, three probe timeouts after the close; nothing
/// else wakes the driver of a connection that hears nothing.
///
/// The round trip is 400 ms, so that those two are far apart: the close arrives 200 ms
/// after the release, or more than a second after it (three probe timeouts are more
/// than three round trips, of which 300 ms have passed, and the way is 200 ms).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_released_close_leaves_at_once() {
    use crate::keys::ServerKeys;
    use crate::listener::{BudListener, BudListenerConfig, BudUser};

    const ONE_WAY: Duration = Duration::from_millis(200);
    const STEP: Duration = Duration::from_secs(20);

    let keys = ServerKeys::generate();
    let public_key = keys.public_key();
    let user_key = UserKey::generate();
    let listener = BudListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        BudListenerConfig::new(keys, vec![BudUser::new("alice", user_key.clone())]),
    )
    .expect("listener");
    let cut = Arc::new(AtomicBool::new(false));
    let relay = late_relay(listener.local_addr(), ONE_WAY, cut.clone()).await;
    let client = tokio::time::timeout(STEP, async {
        BudConnector::connect(BudConnectorConfig::new(relay, public_key, user_key))
            .await
            .expect("connect")
            .established()
            .await
            .expect("handshake")
    })
    .await
    .expect("a connection");
    let server = tokio::time::timeout(STEP, listener.accept())
        .await
        .expect("an accepted connection")
        .expect("listener")
        .connection;

    // A connection that lives is not let past its window.
    client.pass.release(&client.connection);
    assert_ne!(client.connection.stats().path.cwnd, u64::MAX);

    // An upload, until its window has grown a little; then nothing comes back.
    let (mut send, _recv) = client.connection.open_bi().await.expect("stream");
    tokio::spawn(async move {
        let block = vec![7u8; 16 * 1024];
        while send.write_all(&block).await.is_ok() {}
    });
    tokio::time::timeout(STEP, async {
        while client.connection.stats().udp_tx.bytes < 128 * 1024 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("a transfer under way");
    cut.store(true, Ordering::Relaxed);
    // It has stopped when no more than the probes of its timer leave: its window is
    // full, and far below what flow control gives a stream.
    tokio::time::timeout(STEP, async {
        loop {
            let (before, asked) = (client.connection.stats().udp_tx.datagrams, Instant::now());
            tokio::time::sleep(Duration::from_millis(250)).await;
            let sent = client.connection.stats().udp_tx.datagrams - before;
            if sent <= 4 && asked.elapsed() < Duration::from_millis(270) {
                break;
            }
        }
    })
    .await
    .expect("a full window");
    assert!(client.connection.stats().path.cwnd <= 1 << 20);

    // Closed without the pass, as quinn closes a connection by itself. The driver is
    // woken, finds the window full and waits; the server is not told.
    client.connection.close(3u32.into(), b"");
    tokio::time::sleep(ONE_WAY + Duration::from_millis(100)).await;
    assert_eq!(
        server.close_reason(),
        None,
        "the close left without the pass"
    );

    let released = Instant::now();
    client.pass.release(&client.connection);
    let reason = tokio::time::timeout(Duration::from_secs(5), server.closed())
        .await
        .expect("the close did not arrive");
    let took = released.elapsed();
    println!("a released close seen after {took:?}, over {ONE_WAY:?} one way");
    match reason {
        quinn::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(close.error_code, 3u32.into());
        }
        other => panic!("{other:?}"),
    }
    assert!(took < Duration::from_millis(700), "{took:?}");
    // The reason the connection has is the one it had.
    assert_eq!(
        client.connection.close_reason(),
        Some(quinn::ConnectionError::LocallyClosed)
    );
    assert_eq!(client.connection.stats().path.cwnd, u64::MAX);
}
