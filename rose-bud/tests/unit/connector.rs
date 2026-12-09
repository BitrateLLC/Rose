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
    long_from(first, version, dcid, &[1, 2, 3, 4, 5, 6, 7, 8], &[])
}

/// A long-header packet with the source id and, for an Initial packet, the token
/// given.
fn long_from(first: u8, version: u32, dcid: &[u8], scid: &[u8], token: &[u8]) -> Vec<u8> {
    let mut out = vec![first];
    out.extend_from_slice(&version.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid);
    out.push(scid.len() as u8);
    out.extend_from_slice(scid);
    if first & 0x30 == 0 {
        out.push(token.len() as u8);
        out.extend_from_slice(token);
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
    admission.passes(shape, datagram, SERVER.parse().unwrap())
}

#[test]
fn only_the_server_is_heard_and_only_while_the_connection_lives() {
    let a = admission();
    let initial = long(0xc0, BUD_VERSION, &[]);
    let short = [0x40u8; 40];
    assert!(admit(&a, &initial));
    assert!(admit(&a, &short));
    for other in ["192.0.2.7:4434", "192.0.2.8:4433", "[2001:db8::7]:4433"] {
        assert!(!a.passes(Shape::Long, &initial, other.parse().unwrap()));
        assert!(!a.passes(Shape::Short, &short, other.parse().unwrap()));
    }
    // The server's IPv4 address as a dual-stack socket reports it.
    assert!(a.passes(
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

/// A server puts the packets of a datagram in the order of their keys: Initial,
/// Handshake, 1-RTT. An Initial packet behind a Handshake packet was put there by
/// somebody who can make Initial packets (the server public key is enough) and
/// nothing else, to have its CRYPTO data taken for the handshake's.
#[test]
fn no_initial_packet_behind_a_handshake_packet() {
    let a = admission();
    let initial = long(0xc0, BUD_VERSION, &[]);
    let handshake = long(0xe0, BUD_VERSION, &[]);
    let short = [0x40u8; 40];
    let join = |packets: &[&[u8]]| packets.concat();

    // What a server sends.
    for good in [
        join(&[&initial]),
        join(&[&initial, &initial]),
        join(&[&initial, &handshake]),
        join(&[&initial, &handshake, &handshake]),
        join(&[&initial, &handshake, &short]),
        join(&[&handshake, &handshake, &short]),
    ] {
        assert!(admit(&a, &good), "{} bytes", good.len());
    }
    // What it does not.
    for bad in [
        join(&[&initial, &handshake, &initial]),
        join(&[&handshake, &initial]),
        join(&[&handshake, &initial, &short]),
        join(&[&handshake, &handshake, &initial]),
        join(&[&initial, &handshake, &initial, &handshake]),
    ] {
        assert!(!admit(&a, &bad), "{} bytes", bad.len());
    }
}

/// A server has no token to send, and its connection ids have one length.
#[test]
fn a_servers_packets_have_no_token_and_an_eight_byte_source_id() {
    let a = admission();
    let scid = [1u8, 2, 3, 4, 5, 6, 7, 8];
    assert!(admit(&a, &long_from(0xc0, BUD_VERSION, &[], &scid, &[])));
    assert!(admit(&a, &long_from(0xe0, BUD_VERSION, &[], &scid, &[])));

    // A token, alone and behind a good packet.
    let with_token = long_from(0xc0, BUD_VERSION, &[], &scid, &[7; 16]);
    assert!(!admit(&a, &with_token));
    let good = long(0xc0, BUD_VERSION, &[]);
    assert!(!admit(&a, &[good.as_slice(), &with_token].concat()));
    assert!(!admit(&a, &long_from(0xc0, BUD_VERSION, &[], &scid, &[0])));

    // Any other length of the source id, on both packet types.
    for len in [0usize, 1, 7, 9, 16, 20] {
        let other = vec![9u8; len];
        for first in [0xc0u8, 0xe0] {
            let packet = long_from(first, BUD_VERSION, &[], &other, &[]);
            assert!(!admit(&a, &packet), "{first:#x}, {len} bytes");
            assert!(
                !admit(&a, &[good.as_slice(), &packet].concat()),
                "{first:#x}, {len} bytes, behind a good packet"
            );
        }
    }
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
/// The round trip is 600 ms, so that those two are far apart: the close arrives 300 ms
/// after the release, or more than 1.7 s after it (three probe timeouts are more than
/// three round trips, of which 400 ms have passed, and the way is 300 ms). The bound
/// between them leaves 900 ms to a machine that does not run the test all the time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_released_close_leaves_at_once() {
    use crate::keys::ServerKeys;
    use crate::listener::{BudListener, BudListenerConfig, BudUser};

    const ONE_WAY: Duration = Duration::from_millis(300);
    const STEP: Duration = Duration::from_secs(20);

    let keys = ServerKeys::generate();
    let public_key = keys.public_key();
    let user_key = UserKey::generate();
    // The server hears the client and is not heard for the rest of the test. One
    // that takes 0-RTT lets go of the keys the client still uses three probe
    // timeouts into such a silence, if its one change of keys fell into it
    // (PROTOCOL.md, section 12), and then cannot read the close. That is far off
    // here, but a machine that stops for a second brings it near, so the server
    // takes no 0-RTT.
    let mut config = BudListenerConfig::new(keys, vec![BudUser::new("alice", user_key.clone())]);
    config.accept_zero_rtt = false;
    let listener = BudListener::bind("127.0.0.1:0".parse().unwrap(), config).expect("listener");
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
    assert!(took < Duration::from_millis(1200), "{took:?}");
    assert_eq!(client.connection.stats().path.cwnd, u64::MAX);
}

/// The session of this protocol, with a finish tag that is wrong: everything up to it
/// is what a client sends, and the Handshake packet that carries it authenticates.
struct WrongFinish(Box<dyn quinn::crypto::Session>);

impl quinn::crypto::Session for WrongFinish {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: quinn_proto::Side) -> quinn::crypto::Keys {
        self.0.initial_keys(dst_cid, side)
    }
    fn handshake_data(&self) -> Option<Box<dyn std::any::Any>> {
        self.0.handshake_data()
    }
    fn peer_identity(&self) -> Option<Box<dyn std::any::Any>> {
        self.0.peer_identity()
    }
    fn early_crypto(
        &self,
    ) -> Option<(
        Box<dyn quinn::crypto::HeaderKey>,
        Box<dyn quinn::crypto::PacketKey>,
    )> {
        self.0.early_crypto()
    }
    fn early_data_accepted(&self) -> Option<bool> {
        self.0.early_data_accepted()
    }
    fn is_handshaking(&self) -> bool {
        self.0.is_handshaking()
    }
    fn read_handshake(
        &mut self,
        buf: &[u8],
    ) -> std::result::Result<bool, quinn_proto::TransportError> {
        self.0.read_handshake(buf)
    }
    fn transport_parameters(
        &self,
    ) -> std::result::Result<
        Option<quinn_proto::transport_parameters::TransportParameters>,
        quinn_proto::TransportError,
    > {
        self.0.transport_parameters()
    }
    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<quinn::crypto::Keys> {
        let before = buf.len();
        let keys = self.0.write_handshake(buf);
        // Message 1 comes without keys; the tag comes with the 1-RTT keys.
        if keys.is_some() && buf.len() - before == crate::noise::FINISH_LEN {
            buf[before] ^= 0x01;
        }
        keys
    }
    fn next_1rtt_keys(
        &mut self,
    ) -> Option<quinn::crypto::KeyPair<Box<dyn quinn::crypto::PacketKey>>> {
        self.0.next_1rtt_keys()
    }
    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.0.is_valid_retry(orig_dst_cid, header, payload)
    }
    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> std::result::Result<(), quinn::crypto::ExportKeyingMaterialError> {
        self.0.export_keying_material(output, label, context)
    }
}

struct WrongFinishConfig(Arc<ClientCrypto>);

impl quinn::crypto::ClientConfig for WrongFinishConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &quinn_proto::transport_parameters::TransportParameters,
    ) -> std::result::Result<Box<dyn quinn::crypto::Session>, quinn::ConnectError> {
        let session = self.0.clone().start_session(version, server_name, params)?;
        Ok(Box::new(WrongFinish(session)))
    }
}

/// What [`BudIncoming::handshake_confirmed`](crate::BudIncoming::handshake_confirmed)
/// says of a client whose Handshake packet authenticated and whose handshake did not
/// complete. The packet proves the keys; it is not the end of the handshake, and a
/// connection that was lost before that end is not confirmed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handshake_that_was_not_finished_is_not_confirmed() {
    use crate::keys::ServerKeys;
    use crate::listener::{BudListener, BudListenerConfig, BudUser};

    const STEP: Duration = Duration::from_secs(20);

    let keys = ServerKeys::generate();
    let public_key = keys.public_key();
    let user_key = UserKey::generate();
    let listener = BudListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        BudListenerConfig::new(keys, vec![BudUser::new("alice", user_key.clone())]),
    )
    .expect("listener");
    let config = || BudConnectorConfig::new(listener.local_addr(), public_key, user_key.clone());
    let socket = || std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");

    // A client that does everything right but its finish tag.
    let attempt = BudConnector::connect_with_crypto(socket(), config(), Arc::default(), |crypto| {
        Arc::new(WrongFinishConfig(crypto))
    })
    .expect("connect");
    let client = tokio::spawn(attempt.established());
    let mut incoming = tokio::time::timeout(STEP, listener.accept())
        .await
        .expect("an accepted connection")
        .expect("listener");
    let confirmed = tokio::time::timeout(STEP, incoming.handshake_confirmed())
        .await
        .expect("the handshake ends");
    assert!(!confirmed, "a wrong finish tag confirmed the client");
    // The server ended the connection over the tag.
    match tokio::time::timeout(STEP, incoming.connection.closed())
        .await
        .expect("the connection ends")
    {
        quinn::ConnectionError::TransportError(error) => {
            assert_eq!(
                error.code,
                quinn_proto::TransportErrorCode::PROTOCOL_VIOLATION,
                "{error}"
            );
        }
        other => panic!("{other:?}"),
    }
    // The client had the server's tag and took its own handshake for complete; what
    // it is told afterwards is not this test's matter.
    let _ = client.await.expect("client task");

    // The same listener, a client that finishes: confirmed.
    let attempt =
        BudConnector::connect_with_crypto(socket(), config(), Arc::default(), |crypto| crypto)
            .expect("connect");
    let client = tokio::spawn(attempt.established());
    let mut incoming = tokio::time::timeout(STEP, listener.accept())
        .await
        .expect("an accepted connection")
        .expect("listener");
    assert!(
        tokio::time::timeout(STEP, incoming.handshake_confirmed())
            .await
            .expect("the handshake ends")
    );
    client.await.expect("client task").expect("handshake");
}
