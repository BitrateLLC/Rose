use super::*;
use crate::BudHandshakeData;
use crate::config::zero_rtt_parameters;
use crate::crypto;
use crate::flight::PENDING_LIFETIME;
use crate::noise::{ClientHandshake, FINISH_LEN};
use crate::packet::tests::client_initial;
use crate::session::{BudSession, ClientCrypto, ClientOutcome};
use bytes::BytesMut;
use quinn::crypto::{ClientConfig as _, PacketKey, ServerConfig as _, Session};
use quinn_proto::ConnectionId;

const REMOTE: &str = "192.0.2.7:4433";

struct Fixture {
    shared: Arc<ServerShared>,
    public: crate::keys::ServerPublicKey,
    user: UserKey,
}

fn fixture_with(capacity: usize, settings: ServerSettings, accept_zero_rtt: bool) -> Fixture {
    fixture_waiting(capacity, capacity, settings, accept_zero_rtt)
}

/// A fixture whose cache holds `capacity` entries, `waiting` of them not yet accepted.
fn fixture_waiting(
    capacity: usize,
    waiting: usize,
    settings: ServerSettings,
    accept_zero_rtt: bool,
) -> Fixture {
    let keys = ServerKeys::generate();
    let public = keys.public_key();
    let user = UserKey::generate();
    let shared = Arc::new(ServerShared {
        deployment: Deployment::new(&public),
        keys,
        cache: ReplayCache::new(capacity, waiting),
        accept_zero_rtt,
        users: RwLock::new(
            build_user_table(vec![BudUser::new("alice", user.clone())], &public).unwrap(),
        ),
        settings,
        cid: CidAuthenticator::random(),
        stand_in: Zeroizing::new(crypto::random_array()),
        replies: None,
        counters: FilterCounters::default(),
        closed: AtomicBool::new(false),
    });
    Fixture {
        shared,
        public,
        user,
    }
}

fn fixture() -> Fixture {
    fixture_with(1024, ServerSettings::Static(b"settings".to_vec()), true)
}

/// The clock, as the filter reads it.
fn clock() -> u32 {
    unix_now().expect("a clock set after 1970")
}

fn count(counter: &AtomicU64) -> u64 {
    counter.load(Ordering::Relaxed)
}

/// Transport parameters as a client sends them: some limits and the (empty) initial
/// source connection id.
fn client_parameters() -> Vec<u8> {
    let mut params = zero_rtt_parameters();
    params.extend_from_slice(&[0x0f, 0x00]);
    params
}

/// `u16 length || transport parameters || client hello`.
fn payload(hello: &[u8]) -> Vec<u8> {
    let params = client_parameters();
    let mut out = (params.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&params);
    out.extend_from_slice(hello);
    out
}

fn message1(f: &Fixture, user: &UserKey, timestamp: u32, flags: u16, payload: &[u8]) -> Vec<u8> {
    ClientHandshake::start(
        &f.public,
        user,
        flags,
        timestamp,
        payload,
        crypto::random_array(),
    )
    .unwrap()
    .1
}

fn crypto_frame(offset: u8, data: &[u8]) -> Vec<u8> {
    let mut frames = vec![0x06, offset];
    frames.extend_from_slice(&((data.len() as u16) | 0x4000).to_be_bytes());
    frames.extend_from_slice(data);
    frames
}

/// A 1200-byte datagram holding one client Initial packet with the given frames.
fn datagram(f: &Fixture, dcid: &[u8], number: u32, mut frames: Vec<u8>) -> Vec<u8> {
    let overhead = 1 + 4 + 1 + dcid.len() + 1 + 1 + 2 + 4 + 16;
    frames.resize(1200 - overhead, 0);
    let (packet, _) = client_initial(
        &f.shared.deployment,
        BUD_VERSION,
        dcid,
        &[],
        number,
        &frames,
    );
    assert_eq!(packet.len(), 1200);
    packet
}

fn first_flight(f: &Fixture, dcid: &[u8; 16], message: &[u8]) -> Vec<u8> {
    datagram(f, dcid, 0, crypto_frame(0, message))
}

/// A 0-RTT packet for the connection id of a first flight, as far as the filter
/// reads it: the header and a length.
fn early_packet(dcid: &[u8; 16]) -> Vec<u8> {
    let mut packet = vec![0xd0];
    packet.extend_from_slice(&BUD_VERSION.to_be_bytes());
    packet.push(16);
    packet.extend_from_slice(dcid);
    packet.extend_from_slice(&[0, 0x40, 60]);
    packet.extend_from_slice(&[0u8; 60]);
    packet
}

fn admit(f: &Fixture, datagram: &[u8]) -> bool {
    f.shared
        .admit(Shape::Long, datagram, REMOTE.parse().unwrap())
        .passes()
}

#[test]
fn a_valid_first_flight_is_admitted_once() {
    let f = fixture();
    let dcid = crypto::random_array();
    let message = message1(&f, &f.user, clock(), 1, &payload(b"hello"));
    let flight = first_flight(&f, &dcid, &message);

    assert!(admit(&f, &flight));
    assert_eq!(count(&f.shared.counters.accepted), 1);
    assert_eq!(f.shared.cache.len(), 1);

    // QUIC retransmitting the same message (new packet number, same connection id) goes
    // through to quinn without creating a second entry.
    assert!(admit(&f, &flight));
    assert!(admit(
        &f,
        &datagram(&f, &dcid, 1, crypto_frame(0, &message))
    ));
    assert_eq!(count(&f.shared.counters.accepted), 1);
    assert_eq!(f.shared.cache.len(), 1);

    // The accept loop gets exactly what was verified.
    let (ephemeral, verified_flight) = f.shared.cache.begin_accept(&dcid, Instant::now()).unwrap();
    assert_eq!(ephemeral[..], message[4..36]);
    assert_eq!(verified_flight.user.name, "alice");
    assert_eq!(verified_flight.client_hello, b"hello");
    assert_eq!(verified_flight.cipher, BudCipher::ChaCha20Poly1305);
    assert_eq!(verified_flight.remote, REMOTE.parse().unwrap());
    assert!(!verified_flight.is_confirmed());
    assert!(f.shared.cache.begin_accept(&dcid, Instant::now()).is_none());

    // 0-RTT packets for this connection id are let through while the handshake runs.
    let zero_rtt = early_packet(&dcid);
    assert!(admit(&f, &zero_rtt));

    // Once the handshake is over, both are replays.
    f.shared.cache.finish(&ephemeral);
    assert!(!admit(&f, &flight));
    assert!(!admit(&f, &zero_rtt));
    assert_eq!(count(&f.shared.counters.replayed), 1);
}

/// What a reply table takes for a client without a connection: the first flight
/// that was verified, from the address it was verified from, while its handshake
/// runs; and of the datagrams that carry it, each packet number once.
#[test]
fn a_verified_first_flight_is_heard_from_its_address_once_per_packet_number() {
    let f = fixture();
    let remote: SocketAddr = REMOTE.parse().unwrap();
    let other: SocketAddr = "203.0.113.77:9".parse().unwrap();
    let dcid = crypto::random_array();
    let message = message1(&f, &f.user, clock(), 1, &payload(b"hello"));
    let numbered = |number: u32| datagram(&f, &dcid, number, crypto_frame(0, &message));
    let admits = |datagram: &[u8], remote| f.shared.admit(Shape::Long, datagram, remote);
    let (fresh, copy) = (
        Admit::FirstFlight { fresh: true },
        Admit::FirstFlight { fresh: false },
    );

    assert_eq!(admits(&numbered(0), remote), fresh);
    // The same datagram again passes on to quinn, which drops it as a duplicate, and
    // says nothing new: anybody can send it again, to any port.
    assert_eq!(admits(&numbered(0), remote), copy);
    // QUIC sends the flight again under the next number, once.
    assert_eq!(admits(&numbered(1), remote), fresh);
    assert_eq!(admits(&numbered(1), remote), copy);
    assert_eq!(admits(&numbered(0), remote), copy);
    // Numbers may be left out, and what was left out stays a copy when it comes late.
    assert_eq!(admits(&numbered(5), remote), fresh);
    for late in [2, 3, 4, 5] {
        assert_eq!(admits(&numbered(late), remote), copy, "{late}");
    }
    assert_eq!(count(&f.shared.counters.accepted), 1);

    // A recorded datagram from elsewhere is not let through, whatever its number.
    assert_eq!(admits(&numbered(5), other), Admit::Drop);
    assert_eq!(admits(&numbered(6), other), Admit::Drop);
    assert_eq!(count(&f.shared.counters.replayed), 2);
    // That did not use the number up for the address of the flight.
    assert_eq!(admits(&numbered(6), remote), fresh);
    // Neither is the message under another connection id a first flight.
    let unknown = first_flight(&f, &crypto::random_array(), &message);
    assert_eq!(admits(&unknown, remote), Admit::Drop);
    // 0-RTT packets and everything else that passes is no first flight.
    assert_eq!(admits(&early_packet(&dcid), remote), Admit::Accept);

    // While the handshake runs the flight is still heard; not after it.
    let (ephemeral, _) = f.shared.cache.begin_accept(&dcid, Instant::now()).unwrap();
    assert_eq!(admits(&numbered(7), remote), fresh);
    f.shared.cache.finish(&ephemeral);
    assert_eq!(admits(&numbered(8), remote), Admit::Drop);
}

/// Until its handshake is over, a first flight is heard at the address it was
/// verified from and nowhere else. quinn discards what comes from another address
/// while a handshake runs, but would begin a connection at the address of a flight
/// sent again if it had dropped the first one; the filter leans on neither.
#[test]
fn nothing_of_a_first_flight_is_taken_from_another_address() {
    let f = fixture();
    let remote: SocketAddr = REMOTE.parse().unwrap();
    let other: SocketAddr = "203.0.113.77:9".parse().unwrap();
    let same_host: SocketAddr = "192.0.2.7:4434".parse().unwrap();
    let dcid = crypto::random_array();
    let message = message1(&f, &f.user, clock(), 1, &payload(b"hello"));
    let flight = first_flight(&f, &dcid, &message);
    let again = datagram(&f, &dcid, 1, crypto_frame(0, &message));
    let early = early_packet(&dcid);
    let admits = |datagram: &[u8], remote| f.shared.admit(Shape::Long, datagram, remote).passes();

    // A first flight with its 0-RTT packet behind it, in one datagram.
    let mut both = flight.clone();
    both.extend_from_slice(&early);
    assert!(admits(&both, remote));
    assert_eq!(count(&f.shared.counters.accepted), 1);

    for elsewhere in [other, same_host] {
        // The 0-RTT packet alone, the flight sent again, and the two together.
        assert!(!admits(&early, elsewhere));
        assert!(!admits(&again, elsewhere));
        let mut both = again.clone();
        both.extend_from_slice(&early);
        assert!(!admits(&both, elsewhere));
        // Two 0-RTT packets in one datagram: the second is judged like the first.
        let mut two = early.clone();
        two.extend_from_slice(&early);
        assert!(!admits(&two, elsewhere));
    }
    // A flight from elsewhere counts as a replay; a 0-RTT packet counts nowhere.
    assert_eq!(count(&f.shared.counters.replayed), 4);

    // From the address of the flight all of them pass, as often as they come.
    let mut both = again.clone();
    both.extend_from_slice(&early);
    let mut two = early.clone();
    two.extend_from_slice(&early);
    for datagram in [&early, &again, &both, &two] {
        assert!(admits(datagram, remote));
    }
    assert_eq!(count(&f.shared.counters.accepted), 1);
    assert_eq!(f.shared.cache.len(), 1);

    // After the handshake nothing of the flight passes from anywhere.
    let (ephemeral, _) = f.shared.cache.begin_accept(&dcid, Instant::now()).unwrap();
    f.shared.cache.finish(&ephemeral);
    for datagram in [&early, &again, &both, &two] {
        assert!(!admits(datagram, remote));
        assert!(!admits(datagram, other));
    }
}

/// The reply table knows a connection at the address that lasted and at the one
/// quinn has now: quinn changes to an address it has not verified and comes back
/// from it, and what it tried in between is not the client's.
#[tokio::test]
async fn a_connection_is_known_at_the_address_that_lasted_and_the_current_one() {
    let f = fixture();
    let sockets = (0..2)
        .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let socket = Arc::new(
        BudSocket::listening(
            sockets,
            Some(Arc::new(ReplyPorts::new(Duration::from_secs(60), 16))),
            Mask::new(f.shared.deployment.mask_key()),
            f.shared.clone(),
            Arc::new(SocketCounters::default()),
        )
        .unwrap(),
    );
    let replies = socket.replies().unwrap();
    let at = |port: u16| SocketAddr::from(([198, 51, 100, 7], port));
    let (first, second, third) = (at(4000), at(4001), at(4002));
    let forged = |port: u16| SocketAddr::from(([203, 0, 113, 77], port));
    let kick = Arc::new(PathKick::default());
    assert!(replies.claim(first, &kick));
    let mut watch = PathWatch {
        kick: kick.clone(),
        socket: socket.clone(),
        stable: first,
        current: first,
        known: true,
        settled: false,
    };
    let known = |addresses: [SocketAddr; 4]| addresses.map(|address| replies.knows(address));
    assert_eq!(watch.follow(first), Follow::Same);

    // Two addresses somebody wrote on datagrams of the client, one after the
    // other, and back: the client's own address is known all the time.
    assert_eq!(watch.follow(forged(1)), Follow::Moved);
    assert_eq!(
        known([first, forged(1), forged(2), second]),
        [true, true, false, false]
    );
    assert_eq!(watch.follow(forged(2)), Follow::Moved);
    assert_eq!(
        known([first, forged(1), forged(2), second]),
        [true, false, true, false]
    );
    assert_eq!(watch.follow(first), Follow::Moved);
    assert_eq!(
        known([first, forged(1), forged(2), second]),
        [true, false, false, false]
    );

    // The client moves: both addresses are known until the new one lasted.
    assert_eq!(watch.follow(second), Follow::Moved);
    assert_eq!(watch.follow(second), Follow::Same);
    assert_eq!(
        known([first, second, third, forged(1)]),
        [true, true, false, false]
    );
    watch.settle();
    assert_eq!(
        known([first, second, third, forged(1)]),
        [false, true, false, false]
    );

    // An address at which the table knows as many connections as it knows at one
    // address: nothing changes until one of them ended.
    let mut others: Vec<_> = (0..4).map(|_| Arc::new(PathKick::default())).collect();
    for other in &others {
        assert!(replies.claim(third, other));
    }
    assert_eq!(watch.follow(third), Follow::Held);
    assert_eq!(watch.follow(third), Follow::Held);
    assert_eq!(watch.follow(second), Follow::Same);
    others.pop();
    assert_eq!(watch.follow(third), Follow::Moved);
    assert_eq!(watch.follow(third), Follow::Same);
    // The others ended: the address is known for this connection alone.
    drop(others);
    assert_eq!(
        known([first, second, third, forged(1)]),
        [false, true, true, false]
    );

    // The table knows the connection for as long as its controllers live, which
    // hold the kick as well; not only for as long as somebody follows it.
    drop(watch);
    assert_eq!(
        known([first, second, third, forged(1)]),
        [false, true, true, false]
    );
    drop(kick);
    assert_eq!(known([first, second, third, forged(1)]), [false; 4]);
}

/// A connection can begin at an address at which the table knows as many others as
/// it knows at one address. It is told of the connection once there is room, and
/// follows the connection to another address in the meantime.
#[tokio::test]
async fn a_connection_the_table_could_not_be_told_of_is_told_later() {
    use crate::congestion::PathKick;
    use crate::socket::{BudSocket, ReplyPorts, SocketCounters};
    let f = fixture();
    let sockets = (0..2)
        .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let socket = Arc::new(
        BudSocket::listening(
            sockets,
            Some(Arc::new(ReplyPorts::new(Duration::from_secs(60), 16))),
            Mask::new(f.shared.deployment.mask_key()),
            f.shared.clone(),
            Arc::new(SocketCounters::default()),
        )
        .unwrap(),
    );
    let replies = socket.replies().unwrap();
    let at = |port: u16| SocketAddr::from(([198, 51, 100, 7], port));
    let (first, second) = (at(4000), at(4001));
    // Four connections that began at the address and completed their handshakes.
    let mut others: Vec<_> = (0..4).map(|_| Arc::new(PathKick::default())).collect();
    for other in &others {
        other.confirm();
        assert!(replies.claim_began(first, other));
    }
    let kick = Arc::new(PathKick::default());
    let known = replies.claim_began(first, &kick);
    assert!(!known);
    let mut watch = PathWatch {
        kick: kick.clone(),
        socket: socket.clone(),
        stable: first,
        current: first,
        known,
        settled: false,
    };
    assert_eq!(watch.follow(first), Follow::Held);
    // The address is theirs: a packet of this connection does not move its entry,
    // and one of theirs kicks nobody but its own connection.
    replies.heard_authenticated(first, 1, &kick, false);
    assert_eq!((replies.get(first), replies.withheld()), (0, 1));
    replies.heard_authenticated(first, 1, &others[0], false);
    assert_eq!(replies.get(first), 1);
    assert!(others[0].open() && !others[1].open() && !kick.open());

    // To another address and back, which is still not this connection's.
    assert_eq!(watch.follow(second), Follow::Moved);
    assert_eq!(watch.follow(second), Follow::Same);
    assert!(replies.knows(second));
    assert_eq!(watch.follow(first), Follow::Held);
    assert!(!replies.knows(second));

    // One of the others ended.
    others.pop();
    assert_eq!(watch.follow(first), Follow::Same);
    assert!(replies.knows(first));
    // It began here as well, so the address is as much its own as theirs.
    replies.heard_authenticated(first, 0, &kick, false);
    assert_eq!((replies.get(first), replies.withheld()), (0, 1));
    assert!(kick.open());
    drop(others);

    // An address that lasted is the connection's own in any case.
    let mut others: Vec<_> = (0..4).map(|_| Arc::new(PathKick::default())).collect();
    let third = at(4002);
    let late = Arc::new(PathKick::default());
    for other in &others {
        assert!(replies.claim(third, other));
    }
    let mut watch = PathWatch {
        kick: late.clone(),
        socket: socket.clone(),
        stable: third,
        current: third,
        known: replies.claim(third, &late),
        settled: false,
    };
    assert_eq!(watch.follow(second), Follow::Moved);
    watch.settle();
    others.clear();
    assert_eq!(watch.follow(second), Follow::Same);
    assert!(replies.knows(second) && !replies.knows(third));
}

/// At an address with all places taken, a connection whose handshake completed
/// takes the place of one whose handshake did not. The one that lost its place
/// hears of it, asks again, and has it back when its own handshake completed.
#[tokio::test]
async fn a_connection_that_lost_its_place_asks_again() {
    use crate::congestion::PathKick;
    use crate::socket::{BudSocket, ReplyPorts, SocketCounters};
    let f = fixture();
    let sockets = (0..2)
        .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let socket = Arc::new(
        BudSocket::listening(
            sockets,
            Some(Arc::new(ReplyPorts::new(Duration::from_secs(60), 16))),
            Mask::new(f.shared.deployment.mask_key()),
            f.shared.clone(),
            Arc::new(SocketCounters::default()),
        )
        .unwrap(),
    );
    let replies = socket.replies().unwrap();
    let (first, tried) = (
        SocketAddr::from(([198, 51, 100, 7], 4000)),
        SocketAddr::from(([198, 51, 100, 7], 4001)),
    );
    let watched = |confirmed: bool| {
        let kick = Arc::new(PathKick::default());
        if confirmed {
            kick.confirm();
        }
        let known = replies.claim(first, &kick);
        PathWatch {
            kick,
            socket: socket.clone(),
            stable: first,
            current: first,
            known,
            settled: false,
        }
    };
    // The client's connection, and three that somebody began with its address and
    // never completes.
    let mut client = watched(false);
    let mut begun: Vec<_> = (0..3).map(|_| watched(false)).collect();
    assert_eq!(client.follow(first), Follow::Same);
    // One more of those finds no place, whatever it asks for.
    let mut fourth = watched(false);
    assert_eq!(fourth.follow(first), Follow::Held);
    // A connection that quinn moved here takes nobody's place either.
    let mut elsewhere = PathWatch {
        kick: Arc::new(PathKick::default()),
        socket: socket.clone(),
        stable: tried,
        current: tried,
        known: false,
        settled: false,
    };
    elsewhere.kick.confirm();
    assert_eq!(elsewhere.follow(tried), Follow::Same);
    assert_eq!(elsewhere.follow(first), Follow::Held);

    // Another connection from this address completes its handshake first, and
    // takes the place of the one that came first: the client's.
    let mut other = watched(true);
    assert!(
        !other.known,
        "not before it asked for the address it has shown"
    );
    assert_eq!(other.follow(first), Follow::Same);
    assert_eq!(client.follow(first), Follow::Held);
    // The client's handshake completes: it has its place back, from one of the
    // connections that never will.
    client.kick.confirm();
    assert_eq!(client.follow(first), Follow::Same);
    let found: Vec<_> = begun.iter_mut().map(|watch| watch.follow(first)).collect();
    let held = found.iter().filter(|found| **found == Follow::Held).count();
    assert_eq!((held, found.len()), (1, 3), "{found:?}");
    assert_eq!(fourth.follow(first), Follow::Held);
    assert_eq!(other.follow(first), Follow::Same);
    assert_eq!(client.follow(first), Follow::Same);
}

/// A connection that nobody follows (taken from the listener directly) has its
/// place from the moment its handshake completed, also when it found none at its
/// first flight or lost it since.
#[tokio::test]
async fn a_completed_handshake_asks_for_its_place_by_itself() {
    use crate::congestion::PathKick;
    use crate::socket::{BudSocket, ReplyPorts, SocketCounters};
    let f = fixture();
    let sockets = (0..2)
        .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let socket = BudSocket::listening(
        sockets,
        Some(Arc::new(ReplyPorts::new(Duration::from_secs(60), 16))),
        Mask::new(f.shared.deployment.mask_key()),
        f.shared.clone(),
        Arc::new(SocketCounters::default()),
    )
    .unwrap();
    let replies = socket.replies().unwrap();
    let remote = SocketAddr::from(([198, 51, 100, 7], 4000));
    let begun: Vec<_> = (0..4).map(|_| Arc::new(PathKick::default())).collect();
    for kick in &begun {
        assert!(replies.claim(remote, kick));
    }
    let places = |kick: &Arc<PathKick>| {
        replies
            .paths_at(remote)
            .iter()
            .filter(|known| std::ptr::eq(known.as_ptr(), Arc::as_ptr(kick)))
            .count()
    };
    let client = Arc::new(PathKick::default());
    assert!(!replies.claim(remote, &client));
    assert_eq!(places(&client), 0);
    confirm_path(&client, &socket, remote);
    assert!(client.confirmed());
    assert_eq!(places(&client), 1);
    assert_eq!(begun.iter().map(places).sum::<usize>(), 3);
    replies.heard_authenticated(remote, 1, &client, false);
    assert_eq!(replies.get(remote), 1);
    assert!(client.open());
}

#[test]
fn replay_under_another_connection_id() {
    let f = fixture();
    let message = message1(&f, &f.user, clock(), 0, &payload(b""));
    let first: [u8; 16] = crypto::random_array();
    let second: [u8; 16] = crypto::random_array();
    assert!(admit(&f, &first_flight(&f, &first, &message)));
    // Anyone holding the server public key can re-wrap a recorded message 1 in a fresh
    // Initial packet; the ephemeral key gives it away.
    assert!(!admit(&f, &first_flight(&f, &second, &message)));
    assert_eq!(count(&f.shared.counters.replayed), 1);
    assert_eq!(count(&f.shared.counters.accepted), 1);
    assert!(
        f.shared
            .cache
            .begin_accept(&second, Instant::now())
            .is_none()
    );

    // A different message 1 under a connection id that is in use is turned away too.
    let other = message1(&f, &f.user, clock(), 0, &payload(b""));
    assert!(!admit(&f, &first_flight(&f, &first, &other)));
    assert_eq!(count(&f.shared.counters.overflow), 1);
    assert_eq!(f.shared.cache.len(), 1);
}

#[test]
fn stale_timestamps() {
    let f = fixture();
    let now = clock();
    let window = noise::TIMESTAMP_WINDOW_SECS;
    for stamp in [now - window - 5, now + window + 5, now - 86_400, 0] {
        let message = message1(&f, &f.user, stamp, 0, &payload(b""));
        assert!(!admit(
            &f,
            &first_flight(&f, &crypto::random_array(), &message)
        ));
    }
    assert_eq!(count(&f.shared.counters.stale), 4);
    assert_eq!(f.shared.cache.len(), 0);
    // A stale flight costs no X25519 operation: it is not even counted as unauthenticated
    // when the user is unknown.
    let message = message1(&f, &UserKey::generate(), now - 1000, 0, &payload(b""));
    assert!(!admit(
        &f,
        &first_flight(&f, &crypto::random_array(), &message)
    ));
    assert_eq!(count(&f.shared.counters.stale), 5);
    assert_eq!(count(&f.shared.counters.unauthenticated), 0);

    for stamp in [now - window + 5, now + window - 5] {
        let message = message1(&f, &f.user, stamp, 0, &payload(b""));
        assert!(admit(
            &f,
            &first_flight(&f, &crypto::random_array(), &message)
        ));
    }
    assert_eq!(count(&f.shared.counters.accepted), 2);
}

#[test]
fn unknown_users_and_bad_contents() {
    let f = fixture();
    let now = clock();

    let stranger = message1(&f, &UserKey::generate(), now, 0, &payload(b""));
    assert!(!admit(
        &f,
        &first_flight(&f, &crypto::random_array(), &stranger)
    ));
    assert_eq!(count(&f.shared.counters.unauthenticated), 1);

    // Authentic messages whose contents are unusable are dropped just as silently.
    let bad_cipher = message1(&f, &f.user, now, 2, &payload(b""));
    let no_params = message1(&f, &f.user, now, 0, b"");
    let short_params = message1(&f, &f.user, now, 0, &[0, 9, 1, 2, 3]);
    let junk_params = message1(&f, &f.user, now, 0, &[0, 3, 0xff, 0xff, 0xff]);
    // Transport parameters quinn would answer with an error: without the initial source
    // connection id, with a non-empty one, with a server-only parameter.
    let with_params = |params: &[u8]| {
        let mut payload = (params.len() as u16).to_be_bytes().to_vec();
        payload.extend_from_slice(params);
        message1(&f, &f.user, now, 0, &payload)
    };
    let no_scid = with_params(&zero_rtt_parameters());
    let long_scid = with_params(&[0x0f, 0x02, 0xaa, 0xbb]);
    let server_only = with_params(&[0x0f, 0x00, 0x00, 0x02, 0xaa, 0xbb]);
    let messages = [
        bad_cipher,
        no_params,
        short_params,
        junk_params,
        no_scid,
        long_scid,
        server_only,
    ];
    for message in &messages {
        assert!(!admit(
            &f,
            &first_flight(&f, &crypto::random_array(), message)
        ));
    }
    assert_eq!(count(&f.shared.counters.malformed), messages.len() as u64);
    assert_eq!(count(&f.shared.counters.accepted), 0);
    assert_eq!(f.shared.cache.len(), 0);

    // The smallest acceptable set is just the empty initial source connection id.
    let minimal = with_params(&[0x0f, 0x00]);
    assert!(admit(
        &f,
        &first_flight(&f, &crypto::random_array(), &minimal)
    ));
    assert_eq!(count(&f.shared.counters.accepted), 1);
}

#[test]
fn malformed_first_packets() {
    let f = fixture();
    let dcid: [u8; 16] = crypto::random_array();
    let message = message1(&f, &f.user, clock(), 0, &payload(b""));
    let deployment = &f.shared.deployment;
    let good = crypto_frame(0, &message);
    let padded = |mut frames: Vec<u8>, len: usize| {
        frames.resize(len, 0);
        frames
    };

    // Shorter than 1200 bytes.
    let (short, _) = client_initial(
        deployment,
        BUD_VERSION,
        &dcid,
        &[],
        0,
        &padded(good.clone(), 900),
    );
    assert!(short.len() < 1200);
    assert!(!admit(&f, &short));
    // With a token.
    let (token, _) = client_initial(
        deployment,
        BUD_VERSION,
        &dcid,
        b"tok",
        0,
        &padded(good.clone(), 1160),
    );
    assert!(token.len() >= 1200);
    assert!(!admit(&f, &token));
    // CRYPTO data that does not start at offset zero, or is cut short, or has trailing
    // bytes, or shares the packet with other frames.
    let mut with_ack = good.clone();
    with_ack.extend_from_slice(&[0x02, 0, 0, 0, 0]);
    let mut trailing = message.clone();
    trailing.push(0);
    for frames in [
        crypto_frame(1, &message),
        crypto_frame(0, &message[..message.len() - 1]),
        crypto_frame(0, &trailing),
        with_ack,
        Vec::new(),
    ] {
        assert!(!admit(&f, &datagram(&f, &dcid, 0, frames)));
    }
    // Protected under the keys of another connection id.
    let other: [u8; 16] = crypto::random_array();
    let mut wrong_keys = datagram(&f, &other, 0, good.clone());
    wrong_keys[6..22].copy_from_slice(&dcid);
    assert!(!admit(&f, &wrong_keys));
    // A flipped bit anywhere.
    let flight = datagram(&f, &dcid, 0, good.clone());
    for i in (30..1200).step_by(97) {
        let mut bad = flight.clone();
        bad[i] ^= 0x40;
        assert!(!admit(&f, &bad), "byte {i}");
    }

    assert_eq!(count(&f.shared.counters.accepted), 0);
    assert_eq!(f.shared.cache.len(), 0);
    assert!(count(&f.shared.counters.malformed) >= 9);
    // The untouched flight is still fine afterwards.
    assert!(admit(&f, &flight));
}

#[test]
fn full_cache_turns_new_flights_away() {
    let f = fixture_with(2, ServerSettings::Static(Vec::new()), true);
    let now = clock();
    for _ in 0..2 {
        let message = message1(&f, &f.user, now, 0, &payload(b""));
        assert!(admit(
            &f,
            &first_flight(&f, &crypto::random_array(), &message)
        ));
    }
    let message = message1(&f, &f.user, now, 0, &payload(b""));
    assert!(!admit(
        &f,
        &first_flight(&f, &crypto::random_array(), &message)
    ));
    assert_eq!(count(&f.shared.counters.overflow), 1);
    assert_eq!(f.shared.cache.len(), 2);
}

#[test]
fn settings_provider() {
    let provider: SettingsProvider = Arc::new(|user, hello| {
        if hello == b"too much" {
            return vec![0; MAX_SERVER_SETTINGS + 1];
        }
        [user.name.as_bytes(), b":", hello].concat()
    });
    let f = fixture_with(16, ServerSettings::Dynamic(provider), true);
    let now = clock();

    let dcid = crypto::random_array();
    let message = message1(&f, &f.user, now, 0, &payload(b"hi"));
    assert!(admit(&f, &first_flight(&f, &dcid, &message)));
    let (ephemeral, _) = f.shared.cache.begin_accept(&dcid, Instant::now()).unwrap();
    let (verified, _) = f.shared.cache.take_verified(&ephemeral).unwrap();
    assert_eq!(verified.settings, b"alice:hi");

    let message = message1(&f, &f.user, now, 0, &payload(b"too much"));
    assert!(!admit(
        &f,
        &first_flight(&f, &crypto::random_array(), &message)
    ));
    assert_eq!(count(&f.shared.counters.malformed), 1);
}

fn long_header(first: u8, version: u32, dcid: &[u8], scid: &[u8], token: bool) -> Vec<u8> {
    let mut out = vec![first];
    out.extend_from_slice(&version.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid);
    out.push(scid.len() as u8);
    out.extend_from_slice(scid);
    if first & 0x30 == 0 {
        out.push(u8::from(token));
        if token {
            out.push(0xee);
        }
    }
    out.extend_from_slice(&[0x40, 100]);
    out.extend_from_slice(&[0u8; 100]);
    out
}

#[test]
fn later_packets_need_an_issued_connection_id() {
    let f = fixture();
    let remote: SocketAddr = REMOTE.parse().unwrap();
    let issued = f.shared.cid.issue([1, 2, 3, 4]);
    let made_up = [9u8; 8];

    // Short headers: one byte, then the connection id.
    let mut short = vec![0x40];
    short.extend_from_slice(&issued);
    short.extend_from_slice(&[0u8; 40]);
    assert!(f.shared.admit(Shape::Short, &short, remote).passes());
    short[1..9].copy_from_slice(&made_up);
    assert!(!f.shared.admit(Shape::Short, &short, remote).passes());

    // Initial and Handshake packets after the first flight.
    for first in [0xc0u8, 0xe0] {
        assert!(admit(
            &f,
            &long_header(first, BUD_VERSION, &issued, &[], false)
        ));
        assert!(!admit(
            &f,
            &long_header(first, BUD_VERSION, &made_up, &[], false)
        ));
        // Another version (quinn would answer with Version Negotiation).
        assert!(!admit(&f, &long_header(first, 1, &issued, &[], false)));
        // A source connection id: clients have none.
        assert!(!admit(
            &f,
            &long_header(first, BUD_VERSION, &issued, &[1], false)
        ));
        // Ids of a length this server never issues (quinn would answer short ones).
        assert!(!admit(
            &f,
            &long_header(first, BUD_VERSION, &issued[..4], &[], false)
        ));
        assert!(!admit(
            &f,
            &long_header(first, BUD_VERSION, &[], &[], false)
        ));
    }
    // An Initial with a token (quinn would answer an invalid token).
    assert!(!admit(
        &f,
        &long_header(0xc0, BUD_VERSION, &issued, &[], true)
    ));
    // 0-RTT only for connection ids of verified first flights.
    assert!(!admit(
        &f,
        &long_header(0xd0, BUD_VERSION, &[7u8; 16], &[], false)
    ));
    assert!(!admit(
        &f,
        &long_header(0xd0, BUD_VERSION, &issued, &[], false)
    ));
    // Retry never comes from a client.
    assert!(!admit(
        &f,
        &long_header(0xf0, BUD_VERSION, &issued, &[], false)
    ));
    // Not a long header at all, or cut off.
    assert!(!admit(&f, &short));
    let cut = long_header(0xe0, BUD_VERSION, &issued, &[], false);
    assert!(!admit(&f, &cut[..cut.len() - 1]));
    assert_eq!(count(&f.shared.counters.accepted), 0);
}

/// quinn hands every packet of a datagram to the connection of the first one, so
/// the filter has to look at all of them.
#[test]
fn every_packet_of_a_datagram_is_checked() {
    let f = fixture();
    let issued = f.shared.cid.issue([1, 2, 3, 4]);
    let made_up = [9u8; 8];
    let handshake = long_header(0xe0, BUD_VERSION, &issued, &[], false);
    let joined = |tail: &[u8]| [handshake.as_slice(), tail].concat();
    let mut short = vec![0x40];
    short.extend_from_slice(&issued);
    short.extend_from_slice(&[0u8; 40]);

    // What a client really coalesces.
    assert!(admit(&f, &joined(&handshake)));
    assert!(admit(&f, &joined(&short)));
    assert!(admit(
        &f,
        &[
            long_header(0xc0, BUD_VERSION, &issued, &[], false),
            handshake.clone(),
            short.clone()
        ]
        .concat()
    ));

    // A packet of the Retry type behind a good one (quinn would end the handshake
    // with an error it answers).
    assert!(!admit(
        &f,
        &joined(&long_header(0xf0, BUD_VERSION, &issued, &[], false))
    ));
    // Another version, an id this server never issued, a source id, a token.
    assert!(!admit(
        &f,
        &joined(&long_header(0xe0, 1, &issued, &[], false))
    ));
    assert!(!admit(
        &f,
        &joined(&long_header(0xe0, 0, &issued, &[], false))
    ));
    assert!(!admit(
        &f,
        &joined(&long_header(0xe0, BUD_VERSION, &made_up, &[], false))
    ));
    assert!(!admit(
        &f,
        &joined(&long_header(0xe0, BUD_VERSION, &issued, &[1], false))
    ));
    assert!(!admit(
        &f,
        &joined(&long_header(0xc0, BUD_VERSION, &issued, &[], true))
    ));
    // 0-RTT without a verified first flight.
    assert!(!admit(
        &f,
        &joined(&long_header(0xd0, BUD_VERSION, &[7u8; 16], &[], false))
    ));
    // A 1-RTT packet for an id this server never issued.
    let mut foreign = short.clone();
    foreign[1..9].copy_from_slice(&made_up);
    assert!(!admit(&f, &joined(&foreign)));
    // A long header without the fixed bit, a cut off packet, stray bytes.
    assert!(!admit(
        &f,
        &joined(&long_header(0xa0, BUD_VERSION, &issued, &[], false))
    ));
    assert!(!admit(&f, &joined(&handshake[..handshake.len() - 1])));
    assert!(!admit(&f, &joined(&[0])));
    // A 1-RTT packet without the fixed bit, alone and behind a good packet.
    let mut unfixed = short.clone();
    unfixed[0] = 0x00;
    assert!(
        !f.shared
            .admit(Shape::Short, &unfixed, REMOTE.parse().unwrap())
            .passes()
    );
    assert!(!admit(&f, &joined(&unfixed)));
    // The same holds behind a 1-RTT packet's long-header company in third place.
    assert!(!admit(
        &f,
        &[
            handshake.clone(),
            handshake.clone(),
            long_header(0xf0, BUD_VERSION, &issued, &[], false)
        ]
        .concat()
    ));
}

/// A first flight brings its 0-RTT packets in the same datagram, before the flight is
/// on record; anything else behind it turns the whole datagram away, and the flight
/// is then not recorded.
#[test]
fn a_first_flight_with_company() {
    let f = fixture();
    let dcid: [u8; 16] = crypto::random_array();
    let message = message1(&f, &f.user, clock(), 1, &payload(b"hello"));
    let flight = first_flight(&f, &dcid, &message);
    let with = |tail: &[u8]| [flight.as_slice(), tail].concat();
    let issued = f.shared.cid.issue([1, 2, 3, 4]);

    let mut short = vec![0x40];
    short.extend_from_slice(&issued);
    short.extend_from_slice(&[0u8; 40]);

    // A packet of the Retry type, 0-RTT for another connection, another version, and
    // what would pass on its own but belongs to another connection: packets for an
    // id of the server's, with a long header or a short one, also behind the
    // flight's own 0-RTT packet.
    for tail in [
        long_header(0xf0, BUD_VERSION, &dcid, &[], false),
        long_header(0xd0, BUD_VERSION, &[7u8; 16], &[], false),
        long_header(0xd0, 1, &dcid, &[], false),
        long_header(0xd0, BUD_VERSION, &dcid, &[1], false),
        vec![0u8; 20],
        long_header(0xe0, BUD_VERSION, &issued, &[], false),
        long_header(0xc0, BUD_VERSION, &issued, &[], false),
        short.clone(),
        [
            long_header(0xd0, BUD_VERSION, &dcid, &[], false),
            short.clone(),
        ]
        .concat(),
    ] {
        assert!(!admit(&f, &with(&tail)));
    }
    assert_eq!(count(&f.shared.counters.accepted), 0);
    assert_eq!(f.shared.cache.len(), 0);

    // Its own 0-RTT packets, also two of them.
    let zero_rtt = long_header(0xd0, BUD_VERSION, &dcid, &[], false);
    assert!(admit(
        &f,
        &with(&[zero_rtt.clone(), zero_rtt.clone()].concat())
    ));
    assert_eq!(count(&f.shared.counters.accepted), 1);
    assert_eq!(f.shared.cache.len(), 1);
    // A retransmission in the same company, and now that the flight is on record
    // the 0-RTT packets also pass on their own and behind later packets.
    assert!(admit(&f, &with(&zero_rtt)));
    assert!(admit(&f, &zero_rtt));
    assert!(admit(
        &f,
        &[
            long_header(0xc0, BUD_VERSION, &issued, &[], false),
            zero_rtt.clone()
        ]
        .concat()
    ));
    assert_eq!(count(&f.shared.counters.accepted), 1);
}

#[test]
fn user_table() {
    let f = fixture();
    let key = UserKey::generate();
    assert!(matches!(
        build_user_table(Vec::new(), &f.public),
        Err(Error::MissingUsers)
    ));
    let twice = vec![
        BudUser::new("a", key.clone()),
        BudUser::new("b", key.clone()),
    ];
    assert!(matches!(
        build_user_table(twice, &f.public),
        Err(Error::DuplicateUser)
    ));
    let table = build_user_table(vec![BudUser::new("a", key.clone())], &f.public).unwrap();
    assert_eq!(table[&key.uid(&f.public)].name, "a");
    // The ids are those of this server's key: under another server's the same user
    // is not found.
    let elsewhere = ServerKeys::generate().public_key();
    assert!(!table.contains_key(&key.uid(&elsewhere)));

    assert_eq!(
        f.shared.lookup_user(&f.user.uid(&f.public)).unwrap().name,
        "alice"
    );
    assert!(f.shared.lookup_user(&key.uid(&f.public)).is_none());
    assert!(f.shared.lookup_user(&f.user.uid(&elsewhere)).is_none());
}

/// Sends one packet from `local` to `remote`, returning whether it authenticated.
fn packet(local: &dyn PacketKey, remote: &dyn PacketKey, number: u64) -> bool {
    let header = [0xe0u8, 1, 2, 3];
    let mut buf = header.to_vec();
    buf.extend_from_slice(b"frames");
    buf.extend_from_slice(&[0u8; 16]);
    local.encrypt(number, &mut buf, header.len());
    let mut body = BytesMut::from(&buf[header.len()..]);
    remote.decrypt(number, &header, &mut body).is_ok() && &body[..] == b"frames"
}

/// Transport parameters a client would send.
fn local_params() -> TransportParameters {
    TransportParameters::read(Side::Server, &mut client_parameters().as_slice()).unwrap()
}

/// Transport parameters a server would send: the 0-RTT set plus an idle timeout.
fn server_params() -> TransportParameters {
    let mut raw = zero_rtt_parameters();
    raw.extend_from_slice(&[0x01, 0x04, 0x80, 0x00, 0x75, 0x30]);
    TransportParameters::read(Side::Client, &mut raw.as_slice()).unwrap()
}

fn encoded(params: &TransportParameters) -> Vec<u8> {
    let mut out = Vec::new();
    params.write(&mut out);
    out
}

/// Drives a client session and a server session against each other through the whole
/// handshake, the way quinn does, and checks every step of the state machine.
#[test]
fn session_state_machine() {
    for cipher in [BudCipher::Aes128Gcm, BudCipher::ChaCha20Poly1305] {
        let f = fixture();
        let outcome = Arc::new(ClientOutcome::default());
        let client_config = Arc::new(ClientCrypto {
            server_public: f.public,
            deployment: f.shared.deployment.clone(),
            user_key: f.user.clone(),
            cipher,
            client_hello: b"client hello".to_vec(),
            timestamp: clock(),
            outcome: outcome.clone(),
            hop: None,
        });
        assert!(
            client_config
                .clone()
                .start_session(1, "bud", &local_params())
                .is_err()
        );
        let mut client = client_config
            .start_session(BUD_VERSION, "bud", &local_params())
            .unwrap();

        // Client: message 1, then nothing more; 0-RTT keys and assumed parameters exist.
        let mut message1 = Vec::new();
        assert!(client.write_handshake(&mut message1).is_none());
        assert!(!message1.is_empty());
        let mut nothing = Vec::new();
        assert!(client.write_handshake(&mut nothing).is_none());
        assert!(nothing.is_empty());
        assert!(client.is_handshaking());
        assert!(client.early_data_accepted().is_none());
        assert!(client.handshake_data().is_none());
        let (_, client_early) = client.early_crypto().expect("client 0-RTT keys");
        let assumed = client
            .transport_parameters()
            .unwrap()
            .expect("0-RTT parameters");
        let fixed =
            TransportParameters::read(Side::Client, &mut zero_rtt_parameters().as_slice()).unwrap();
        assert_eq!(encoded(&assumed), encoded(&fixed));

        // Server: the socket filter verifies the flight, the accept loop claims it.
        let dcid: [u8; 16] = crypto::random_array();
        assert!(admit(&f, &first_flight(&f, &dcid, &message1)));
        let (_, flight) = f.shared.cache.begin_accept(&dcid, Instant::now()).unwrap();
        let server_config = Arc::new(ServerCrypto {
            shared: f.shared.clone(),
        });
        assert!(
            server_config
                .initial_keys(1, &ConnectionId::new(&dcid))
                .is_err()
        );
        assert!(
            server_config
                .initial_keys(BUD_VERSION, &ConnectionId::new(&dcid))
                .is_ok()
        );
        let mut server = server_config.start_session(BUD_VERSION, &server_params());
        assert!(server.early_crypto().is_none());
        assert!(server.transport_parameters().unwrap().is_none());
        assert!(server.peer_identity().is_none());

        // Message 1 may arrive in pieces.
        assert!(!server.read_handshake(&message1[..50]).unwrap());
        assert!(server.read_handshake(&message1[50..]).unwrap());
        assert!(server.transport_parameters().unwrap().is_some());
        let (_, server_early) = server.early_crypto().expect("server 0-RTT keys");
        assert!(packet(&*client_early, &*server_early, 0));
        let identity = server
            .peer_identity()
            .unwrap()
            .downcast::<Arc<BudUser>>()
            .unwrap();
        assert_eq!(identity.name, "alice");
        let data = server
            .handshake_data()
            .unwrap()
            .downcast::<BudHandshakeData>()
            .unwrap();
        assert_eq!(data.peer_payload, b"client hello");
        assert_eq!(data.cipher, cipher);

        // Server: message 2 with the Handshake keys, then the finish tag with the 1-RTT
        // keys, all at once.
        let mut message2 = Vec::new();
        let server_handshake = server
            .write_handshake(&mut message2)
            .expect("handshake keys");
        assert!(!message2.is_empty());
        let mut server_finish = Vec::new();
        let server_data = server
            .write_handshake(&mut server_finish)
            .expect("1-RTT keys");
        assert_eq!(server_finish.len(), FINISH_LEN);
        assert!(server.write_handshake(&mut nothing).is_none());
        assert!(nothing.is_empty());
        assert!(server.is_handshaking());

        // Client: message 2 yields the Handshake keys, and nothing else yet.
        assert!(!client.read_handshake(&message2[..10]).unwrap());
        assert!(client.read_handshake(&message2[10..]).unwrap());
        assert_eq!(client.early_data_accepted(), Some(true));
        assert_eq!(outcome.settings.get().unwrap(), b"settings");
        assert_eq!(outcome.zero_rtt.get(), Some(&true));
        let client_handshake = client
            .write_handshake(&mut nothing)
            .expect("handshake keys");
        assert!(nothing.is_empty());
        assert!(client.write_handshake(&mut nothing).is_none());
        assert!(
            nothing.is_empty(),
            "the client must not finish before the server"
        );
        assert!(client.is_handshaking());

        // What arrives before any Handshake packet was authenticated can only be
        // Initial-level data, which anybody with the server public key makes: both
        // sides ignore it, the finish byte of earlier versions and the right tag alike.
        assert!(!client.read_handshake(&[0x01]).unwrap());
        assert!(!server.read_handshake(&[0x01]).unwrap());
        assert!(!client.read_handshake(&server_finish).unwrap());
        assert!(!server.read_handshake(b"anything at all").unwrap());
        assert!(client.is_handshaking());
        assert!(server.is_handshaking());
        assert!(client.write_handshake(&mut nothing).is_none());
        assert!(!flight.is_confirmed());

        // Server -> client Handshake packet with the finish tag.
        assert!(packet(
            &*server_handshake.packet.local,
            &*client_handshake.packet.remote,
            0
        ));
        assert!(!client.read_handshake(&server_finish).unwrap());
        assert!(!client.is_handshaking());
        let mut client_finish = Vec::new();
        let client_data = client
            .write_handshake(&mut client_finish)
            .expect("1-RTT keys");
        assert_eq!(client_finish.len(), FINISH_LEN);
        // Each side has a tag of its own: a server's sent back to it finishes nothing.
        assert_ne!(client_finish, server_finish);
        assert!(client.write_handshake(&mut nothing).is_none());

        // Client -> server Handshake packet: this is what confirms the client.
        assert!(!flight.is_confirmed());
        assert!(packet(
            &*client_handshake.packet.local,
            &*server_handshake.packet.remote,
            0
        ));
        assert!(flight.is_confirmed());
        assert!(server.is_handshaking());
        // A Handshake packet that authenticated is not the end of the handshake.
        assert!(!flight.is_complete());
        // The tag may arrive in pieces.
        assert!(!server.read_handshake(&client_finish[..5]).unwrap());
        assert!(server.is_handshaking());
        assert!(!flight.is_complete());
        assert!(!server.read_handshake(&client_finish[5..]).unwrap());
        assert!(!server.is_handshaking());
        assert!(flight.is_complete());
        // Anything further on the CRYPTO stream is a protocol violation.
        assert!(server.read_handshake(&client_finish).is_err());
        assert!(server.read_handshake(&[0]).is_err());
        assert!(client.read_handshake(&[0]).is_err());

        // 1-RTT keys fit in both directions, and so does every key update.
        assert!(packet(
            &*client_data.packet.local,
            &*server_data.packet.remote,
            1
        ));
        assert!(packet(
            &*server_data.packet.local,
            &*client_data.packet.remote,
            1
        ));
        assert!(!packet(
            &*client_handshake.packet.local,
            &*server_data.packet.remote,
            1
        ));
        let mut previous = client_data.packet;
        for generation in 0..4 {
            let ours = client.next_1rtt_keys().expect("next client keys");
            let theirs = server.next_1rtt_keys().expect("next server keys");
            assert!(packet(&*ours.local, &*theirs.remote, generation));
            assert!(packet(&*theirs.local, &*ours.remote, generation));
            assert!(!packet(&*previous.local, &*theirs.remote, generation));
            previous = ours;
        }

        // Exporters agree, and separate labels and contexts.
        let export = |session: &dyn Session, label: &[u8], context: &[u8], len: usize| {
            let mut out = vec![0u8; len];
            session
                .export_keying_material(&mut out, label, context)
                .unwrap();
            out
        };
        let a = export(&*client, b"label", b"context", 80);
        assert_eq!(a, export(&*server, b"label", b"context", 80));
        assert_eq!(a[..32], export(&*client, b"label", b"context", 32)[..]);
        assert_ne!(a, export(&*client, b"labem", b"context", 80));
        assert_ne!(a, export(&*client, b"label", b"contexu", 80));
        assert_ne!(a, export(&*client, b"labelc", b"ontext", 80));
        assert_ne!(a[..32], a[32..64]);
        let mut too_long = vec![0u8; 255 * 32 + 1];
        assert!(
            client
                .export_keying_material(&mut too_long, b"", b"")
                .is_err()
        );

        // The client now works from the server's real transport parameters.
        let real = client.transport_parameters().unwrap().unwrap();
        assert_eq!(encoded(&real), encoded(&server_params()));
        assert_ne!(encoded(&real), encoded(&fixed));
        let data = client
            .handshake_data()
            .unwrap()
            .downcast::<BudHandshakeData>()
            .unwrap();
        assert_eq!(data.peer_payload, b"settings");
        assert!(data.zero_rtt);
        // Retry is not part of the protocol.
        assert!(!client.is_valid_retry(&ConnectionId::new(&dcid), &[0xf0; 20], &[0; 16]));
    }
}

#[test]
fn session_without_zero_rtt() {
    let f = fixture_with(16, ServerSettings::Static(Vec::new()), false);
    let outcome = Arc::new(ClientOutcome::default());
    let mut client = Arc::new(ClientCrypto {
        server_public: f.public,
        deployment: f.shared.deployment.clone(),
        user_key: f.user.clone(),
        cipher: BudCipher::Aes128Gcm,
        client_hello: Vec::new(),
        timestamp: clock(),
        outcome: outcome.clone(),
        hop: None,
    })
    .start_session(BUD_VERSION, "bud", &local_params())
    .unwrap();
    let mut message1 = Vec::new();
    client.write_handshake(&mut message1);
    let dcid: [u8; 16] = crypto::random_array();
    assert!(admit(&f, &first_flight(&f, &dcid, &message1)));
    f.shared.cache.begin_accept(&dcid, Instant::now()).unwrap();
    let mut server = Arc::new(ServerCrypto {
        shared: f.shared.clone(),
    })
    .start_session(BUD_VERSION, &local_params());
    assert!(server.read_handshake(&message1).unwrap());
    // No 0-RTT keys on the server: early packets cannot be opened.
    assert!(server.early_crypto().is_none());
    let mut message2 = Vec::new();
    server.write_handshake(&mut message2).unwrap();
    assert!(client.read_handshake(&message2).unwrap());
    assert_eq!(client.early_data_accepted(), Some(false));
    assert_eq!(outcome.zero_rtt.get(), Some(&false));
}

#[test]
fn session_refuses_unverified_first_flights() {
    // A message 1 that did not come through the socket filter (which cannot happen on a
    // real endpoint) is not processed by the session.
    let f = fixture();
    let message = message1(&f, &f.user, clock(), 0, &payload(b""));
    let mut server = Arc::new(ServerCrypto {
        shared: f.shared.clone(),
    })
    .start_session(BUD_VERSION, &local_params());
    assert!(server.read_handshake(&message).is_err());

    // Verified but not claimed by the accept loop: also refused.
    let dcid: [u8; 16] = crypto::random_array();
    assert!(admit(&f, &first_flight(&f, &dcid, &message)));
    let mut server = Arc::new(ServerCrypto {
        shared: f.shared.clone(),
    })
    .start_session(BUD_VERSION, &local_params());
    assert!(server.read_handshake(&message).is_err());
}

/// A client session and a server session after both handshake messages: each has its
/// Handshake keys, and the server has written its finish tag and has its 1-RTT keys.
struct Handshaken {
    client: BudSession,
    server: BudSession,
    flight: Arc<Flight>,
    outcome: Arc<ClientOutcome>,
    client_handshake: quinn::crypto::Keys,
    server_handshake: quinn::crypto::Keys,
    server_finish: Vec<u8>,
    server_data: quinn::crypto::Keys,
}

impl Handshaken {
    fn new() -> Self {
        let f = fixture();
        let outcome = Arc::new(ClientOutcome::default());
        let mut client = Arc::new(ClientCrypto {
            server_public: f.public,
            deployment: f.shared.deployment.clone(),
            user_key: f.user.clone(),
            cipher: BudCipher::ChaCha20Poly1305,
            client_hello: b"client hello".to_vec(),
            timestamp: clock(),
            outcome: outcome.clone(),
            hop: None,
        })
        .session(BUD_VERSION, &local_params())
        .unwrap();
        let mut message1 = Vec::new();
        assert!(client.write_handshake(&mut message1).is_none());
        let dcid: [u8; 16] = crypto::random_array();
        assert!(admit(&f, &first_flight(&f, &dcid, &message1)));
        let (_, flight) = f.shared.cache.begin_accept(&dcid, Instant::now()).unwrap();
        let mut server = Arc::new(ServerCrypto {
            shared: f.shared.clone(),
        })
        .session(BUD_VERSION, &server_params());
        assert!(server.read_handshake(&message1).unwrap());
        let mut message2 = Vec::new();
        let server_handshake = server.write_handshake(&mut message2).expect("keys");
        let mut server_finish = Vec::new();
        let server_data = server.write_handshake(&mut server_finish).expect("keys");
        assert!(client.read_handshake(&message2).unwrap());
        let mut nothing = Vec::new();
        let client_handshake = client.write_handshake(&mut nothing).expect("keys");
        assert!(nothing.is_empty());
        Self {
            client,
            server,
            flight,
            outcome,
            client_handshake,
            server_handshake,
            server_finish,
            server_data,
        }
    }

    /// A Handshake packet of the server's reaches the client and authenticates.
    fn server_is_heard(&self) {
        assert!(packet(
            &*self.server_handshake.packet.local,
            &*self.client_handshake.packet.remote,
            0
        ));
    }

    /// A Handshake packet of the client's reaches the server and authenticates.
    fn client_is_heard(&self) {
        assert!(packet(
            &*self.client_handshake.packet.local,
            &*self.server_handshake.packet.remote,
            0
        ));
        assert!(self.flight.is_confirmed());
    }

    /// The client takes the server's finish tag and writes its own.
    fn client_finishes(&mut self) -> (Vec<u8>, quinn::crypto::Keys) {
        self.server_is_heard();
        let tag = self.server_finish.clone();
        assert!(!self.client.read_handshake(&tag).unwrap());
        assert!(!self.client.is_handshaking());
        let mut client_finish = Vec::new();
        let keys = self
            .client
            .write_handshake(&mut client_finish)
            .expect("keys");
        (client_finish, keys)
    }
}

fn exported(session: &dyn Session) -> Vec<u8> {
    let mut out = vec![0u8; 48];
    session
        .export_keying_material(&mut out, b"label", b"context")
        .unwrap();
    out
}

/// The secrets of the handshake are not kept past the last keys made from them: the
/// 1-RTT secrets of the first key phase would open everything that phase carried
/// long after a key update, and the Handshake and 0-RTT secrets what came before.
/// What stays is the secret the exporter works from, and the chain of key updates.
#[test]
fn the_handshake_secrets_end_with_the_handshake() {
    let mut h = Handshaken::new();

    // The server has handed over its last keys: nothing of the handshake is left
    // but the 0-RTT secret, which it needs until the client finished.
    assert!(!h.server.holds_handshake_secrets());
    assert!(h.server.holds_early_secret());
    assert!(h.server.early_crypto().is_some());
    // The client still has its 1-RTT keys to make.
    assert!(h.client.holds_handshake_secrets());
    let before = exported(&h.client);
    assert_eq!(before, exported(&h.server));

    let (client_finish, client_data) = h.client_finishes();
    assert!(!h.client.holds_handshake_secrets());
    assert!(h.client.early_crypto().is_none());

    h.client_is_heard();
    assert!(h.server.holds_early_secret());
    assert!(!h.server.read_handshake(&client_finish).unwrap());
    assert!(!h.server.is_handshaking());
    assert!(!h.server.holds_early_secret());
    assert!(h.server.early_crypto().is_none());

    // The exporter gives what it gave before, on both sides.
    assert_eq!(exported(&h.client), before);
    assert_eq!(exported(&h.server), before);
    // The 1-RTT keys that were handed out fit, and so does every key update.
    assert!(packet(
        &*client_data.packet.local,
        &*h.server_data.packet.remote,
        0
    ));
    assert!(packet(
        &*h.server_data.packet.local,
        &*client_data.packet.remote,
        0
    ));
    for generation in 0..3 {
        let ours = h.client.next_1rtt_keys().expect("next client keys");
        let theirs = h.server.next_1rtt_keys().expect("next server keys");
        assert!(packet(&*ours.local, &*theirs.remote, generation));
        assert!(packet(&*theirs.local, &*ours.remote, generation));
        assert!(!packet(
            &*client_data.packet.local,
            &*theirs.remote,
            generation
        ));
    }
    assert_eq!(exported(&h.client), before);
}

/// A server that takes no 0-RTT data never holds the secret for it.
#[test]
fn no_early_secret_without_zero_rtt() {
    let f = fixture_with(16, ServerSettings::Static(Vec::new()), false);
    let message = message1(&f, &f.user, clock(), 0, &payload(b""));
    let dcid: [u8; 16] = crypto::random_array();
    assert!(admit(&f, &first_flight(&f, &dcid, &message)));
    f.shared.cache.begin_accept(&dcid, Instant::now()).unwrap();
    let mut server = Arc::new(ServerCrypto {
        shared: f.shared.clone(),
    })
    .session(BUD_VERSION, &server_params());
    assert!(server.read_handshake(&message).unwrap());
    assert!(!server.holds_early_secret());
}

/// Once a Handshake packet of the peer was authenticated, the next sixteen bytes of
/// CRYPTO data are the peer's finish tag or the end of the connection. The finish
/// byte of earlier versions, which everybody knows, is neither.
#[test]
fn a_finish_tag_is_compared() {
    // The client, given something else than the server's tag.
    type Tag = Box<dyn Fn(&Handshaken) -> Vec<u8>>;
    let wrong_for_client: Vec<Tag> = vec![
        Box::new(|_| vec![0x01; FINISH_LEN]),
        Box::new(|_| vec![0x00; FINISH_LEN]),
        Box::new(|h| {
            let mut tag = h.server_finish.clone();
            tag[0] ^= 0x01;
            tag
        }),
        Box::new(|h| {
            let mut tag = h.server_finish.clone();
            tag[FINISH_LEN - 1] ^= 0x80;
            tag
        }),
        // The tag of another handshake with the same server and user.
        Box::new(|_| Handshaken::new().server_finish),
    ];
    for wrong in &wrong_for_client {
        let mut h = Handshaken::new();
        h.server_is_heard();
        let tag = wrong(&h);
        assert_ne!(tag, h.server_finish);
        assert!(h.client.read_handshake(&tag).is_err(), "{tag:02x?}");
        assert!(h.client.is_handshaking());
        assert!(!h.outcome.peer_finished.load(Ordering::Acquire));
        // Nothing mends it: not the right tag afterwards, and no keys are made.
        let right = h.server_finish.clone();
        assert!(h.client.read_handshake(&right).is_err());
        assert!(h.client.is_handshaking());
        assert!(h.client.write_handshake(&mut Vec::new()).is_none());
    }

    // One byte, the finish byte of earlier versions: not a tag. It is the first of
    // sixteen, and what follows it has to make up the tag.
    let mut h = Handshaken::new();
    h.server_is_heard();
    assert!(!h.client.read_handshake(&[0x01]).unwrap());
    assert!(h.client.is_handshaking());
    assert!(!h.outcome.peer_finished.load(Ordering::Acquire));
    assert!(h.client.write_handshake(&mut Vec::new()).is_none());
    let right = h.server_finish.clone();
    assert!(h.client.read_handshake(&right).is_err(), "seventeen bytes");
    assert!(h.client.is_handshaking());
    let mut h = Handshaken::new();
    h.server_is_heard();
    assert!(!h.client.read_handshake(&[0x01]).unwrap());
    let rest = h.server_finish[1..].to_vec();
    assert!(
        h.client.read_handshake(&rest).is_err(),
        "a wrong first byte"
    );
    assert!(h.client.is_handshaking());

    // More than a tag, in one piece or in two.
    let mut h = Handshaken::new();
    h.server_is_heard();
    let mut long = h.server_finish.clone();
    long.push(0);
    assert!(h.client.read_handshake(&long).is_err());
    assert!(h.client.is_handshaking());
    let mut h = Handshaken::new();
    h.server_is_heard();
    let tag = h.server_finish.clone();
    assert!(!h.client.read_handshake(&tag[..FINISH_LEN - 1]).unwrap());
    assert!(h.client.read_handshake(&[tag[FINISH_LEN - 1], 0]).is_err());
    assert!(h.client.is_handshaking());

    // The server, given something else than the client's tag: its own, the finish
    // byte sixteen times, the client's with a bit changed.
    for case in 0..3 {
        let mut h = Handshaken::new();
        let (client_finish, _) = h.client_finishes();
        h.client_is_heard();
        let tag = match case {
            0 => h.server_finish.clone(),
            1 => vec![0x01; FINISH_LEN],
            _ => {
                let mut tag = client_finish.clone();
                tag[7] ^= 0x10;
                tag
            }
        };
        assert!(h.server.read_handshake(&tag).is_err(), "case {case}");
        assert!(h.server.is_handshaking());
        // A Handshake packet was authenticated; the handshake did not complete.
        assert!(h.flight.is_confirmed());
        assert!(!h.flight.is_complete());
        assert!(h.server.read_handshake(&client_finish).is_err());
        assert!(!h.flight.is_complete());
    }
}

/// CRYPTO data arrives in whatever pieces the peer's packets carry it in.
#[test]
fn a_finish_tag_may_arrive_in_pieces() {
    for sizes in [
        vec![FINISH_LEN],
        vec![1, FINISH_LEN - 1],
        vec![FINISH_LEN - 1, 1],
        vec![8, 8],
        vec![5, 0, 5, 6],
        vec![1; FINISH_LEN],
    ] {
        let mut h = Handshaken::new();
        h.server_is_heard();
        let tag = h.server_finish.clone();
        let mut rest = tag.as_slice();
        for (index, size) in sizes.iter().enumerate() {
            assert!(h.client.is_handshaking(), "{sizes:?}, piece {index}");
            let (piece, tail) = rest.split_at(*size);
            assert!(!h.client.read_handshake(piece).unwrap(), "{sizes:?}");
            rest = tail;
        }
        assert!(rest.is_empty());
        assert!(!h.client.is_handshaking(), "{sizes:?}");
        assert!(h.outcome.peer_finished.load(Ordering::Acquire));

        // And the client's, at the server.
        let mut client_finish = Vec::new();
        h.client.write_handshake(&mut client_finish).expect("keys");
        h.client_is_heard();
        let mut rest = client_finish.as_slice();
        for size in &sizes {
            assert!(!h.flight.is_complete(), "{sizes:?}");
            let (piece, tail) = rest.split_at(*size);
            assert!(!h.server.read_handshake(piece).unwrap(), "{sizes:?}");
            rest = tail;
        }
        assert!(!h.server.is_handshaking(), "{sizes:?}");
        assert!(h.flight.is_complete());
        // Nothing may follow.
        assert!(h.server.read_handshake(&[0]).is_err());
        assert!(h.client.read_handshake(&[0]).is_err());
    }
}

/// Server settings longer than the protocol allows are not taken, however they got
/// into a message 2 that fits.
#[test]
fn a_client_refuses_settings_that_are_too_long() {
    let f = fixture();
    let reply = |settings_len: usize| {
        let outcome = Arc::new(ClientOutcome::default());
        let mut client = Arc::new(ClientCrypto {
            server_public: f.public,
            deployment: f.shared.deployment.clone(),
            user_key: f.user.clone(),
            cipher: BudCipher::Aes128Gcm,
            client_hello: Vec::new(),
            timestamp: clock(),
            outcome: outcome.clone(),
            hop: None,
        })
        .session(BUD_VERSION, &local_params())
        .unwrap();
        let mut message1 = Vec::new();
        client.write_handshake(&mut message1);
        // A server that does not hold itself to the bound.
        let parsed = Message1::parse(&message1).unwrap();
        let handshake = ServerHandshake::read(&f.shared.keys, &parsed, &f.shared.stand_in, |_| {
            Some(f.user.clone())
        })
        .unwrap();
        let params = encoded(&server_params());
        let mut payload2 = vec![0u8];
        payload2.extend_from_slice(&(params.len() as u16).to_be_bytes());
        payload2.extend_from_slice(&params);
        payload2.extend_from_slice(&vec![7u8; settings_len]);
        let (message2, _) = handshake
            .respond(&payload2, crypto::random_array())
            .unwrap();
        (client.read_handshake(&message2), outcome)
    };
    let (result, outcome) = reply(MAX_SERVER_SETTINGS);
    assert!(result.unwrap());
    assert_eq!(outcome.settings.get().unwrap().len(), MAX_SERVER_SETTINGS);
    let (result, outcome) = reply(MAX_SERVER_SETTINGS + 1);
    assert!(result.is_err());
    assert!(outcome.settings.get().is_none());
}

/// The largest settings fit in message 2 next to anything quinn writes as a server's
/// transport parameters, so a first flight that was let through is never answered
/// with an error over the size of the reply.
#[test]
fn message_two_has_room_for_the_largest_settings() {
    use crate::session::MAX_SERVER_PARAMETERS;
    assert_eq!(
        1 + 2 + MAX_SERVER_PARAMETERS + MAX_SERVER_SETTINGS,
        noise::MAX_PAYLOAD_LEN
    );
    // What a server of this crate really sends is far below the bound: a handshake
    // with the largest settings and client hello, through the sessions.
    let f = fixture_with(
        16,
        ServerSettings::Static(vec![9u8; MAX_SERVER_SETTINGS]),
        true,
    );
    let outcome = Arc::new(ClientOutcome::default());
    let mut client = Arc::new(ClientCrypto {
        server_public: f.public,
        deployment: f.shared.deployment.clone(),
        user_key: f.user.clone(),
        cipher: BudCipher::Aes128Gcm,
        client_hello: vec![3u8; MAX_CLIENT_HELLO],
        timestamp: clock(),
        outcome: outcome.clone(),
        hop: None,
    })
    .session(BUD_VERSION, &local_params())
    .unwrap();
    let mut message1 = Vec::new();
    client.write_handshake(&mut message1);
    let dcid: [u8; 16] = crypto::random_array();
    assert!(admit(&f, &first_flight(&f, &dcid, &message1)));
    f.shared.cache.begin_accept(&dcid, Instant::now()).unwrap();
    let mut server = Arc::new(ServerCrypto {
        shared: f.shared.clone(),
    })
    .session(BUD_VERSION, &server_params());
    assert!(server.read_handshake(&message1).unwrap());
    let mut message2 = Vec::new();
    server.write_handshake(&mut message2).expect("keys");
    assert!(client.read_handshake(&message2).unwrap());
    assert_eq!(outcome.settings.get().unwrap().len(), MAX_SERVER_SETTINGS);
}

/// A client hello longer than the protocol allows is dropped like anything else that
/// is wrong with a first flight, also from a user who is known.
#[test]
fn a_client_hello_that_is_too_long_is_dropped() {
    let f = fixture();
    let hello = vec![1u8; MAX_CLIENT_HELLO];
    let message = message1(&f, &f.user, clock(), 0, &payload(&hello));
    assert!(admit(
        &f,
        &first_flight(&f, &crypto::random_array(), &message)
    ));

    let hello = vec![1u8; MAX_CLIENT_HELLO + 1];
    let message = message1(&f, &f.user, clock(), 0, &payload(&hello));
    assert!(!admit(
        &f,
        &first_flight(&f, &crypto::random_array(), &message)
    ));
    assert_eq!(count(&f.shared.counters.malformed), 1);
    assert_eq!(count(&f.shared.counters.accepted), 1);
    assert_eq!(f.shared.cache.len(), 1);
}

fn admit_at(f: &Fixture, datagram: &[u8], now: Instant, wall: Option<u32>) -> bool {
    let header = LongHeader::parse(datagram).unwrap();
    f.shared
        .admit_first_flight_at(datagram, &header, REMOTE.parse().unwrap(), now, wall)
        .passes()
}

/// A clock that gives no time (it is set before 1970) lets nobody in: there is no
/// time to compare a timestamp with, and none is made up.
#[test]
fn nobody_is_let_in_without_a_clock() {
    use crate::session::unix_seconds;
    use std::time::{SystemTime, UNIX_EPOCH};
    assert_eq!(unix_seconds(UNIX_EPOCH), Some(0));
    assert_eq!(
        unix_seconds(UNIX_EPOCH + Duration::from_secs(1_800_000_000)),
        Some(1_800_000_000)
    );
    // Truncated to 32 bits, as the timestamp of message 1 is.
    assert_eq!(
        unix_seconds(UNIX_EPOCH + Duration::from_secs((1 << 32) + 5)),
        Some(5)
    );
    assert_eq!(unix_seconds(UNIX_EPOCH - Duration::from_secs(1)), None);
    assert_eq!(unix_seconds(UNIX_EPOCH - Duration::from_secs(86_400)), None);
    assert!(unix_seconds(SystemTime::now()).is_some());

    let f = fixture();
    let now = Instant::now();
    // Whatever the timestamp says, the one a clock at 1970 would have had included.
    for timestamp in [clock(), 0, 1, u32::MAX] {
        let message = message1(&f, &f.user, timestamp, 0, &payload(b""));
        let flight = first_flight(&f, &crypto::random_array(), &message);
        assert!(!admit_at(&f, &flight, now, None), "{timestamp}");
    }
    assert_eq!(count(&f.shared.counters.stale), 4);
    assert_eq!(f.shared.cache.len(), 0);
    // The same flight with a clock.
    let message = message1(&f, &f.user, 0, 0, &payload(b""));
    let flight = first_flight(&f, &crypto::random_array(), &message);
    assert!(admit_at(&f, &flight, now, Some(0)));
}

/// The clock that judges timestamps is set back while a first flight is on record:
/// the flight is in the window again when its record would have ended, and is still
/// a replay.
#[test]
fn a_replay_after_the_clock_was_set_back() {
    use crate::flight::ENTRY_LIFETIME;
    let f = fixture();
    let start = Instant::now();
    let wall = clock();
    let dcid: [u8; 16] = crypto::random_array();
    let message = message1(&f, &f.user, wall, 0, &payload(b""));
    let flight = first_flight(&f, &dcid, &message);
    assert!(admit_at(&f, &flight, start, Some(wall)));
    let (ephemeral, _) = f.shared.cache.begin_accept(&dcid, start).unwrap();
    f.shared.cache.finish(&ephemeral);

    // A lifetime later the clock reads 100 seconds after the timestamp: set back by
    // 200. Another flight is recorded, which is when entries are let go.
    let later = start + ENTRY_LIFETIME;
    let back = Some(wall + 100);
    let other = message1(&f, &f.user, wall + 100, 0, &payload(b""));
    assert!(admit_at(
        &f,
        &first_flight(&f, &crypto::random_array(), &other),
        later,
        back
    ));
    assert!(!admit_at(&f, &flight, later, back), "the replay was taken");
    // Under any connection id.
    let again = first_flight(&f, &crypto::random_array(), &message);
    assert!(!admit_at(&f, &again, later, back));
    assert_eq!(count(&f.shared.counters.replayed), 2);
    assert_eq!(count(&f.shared.counters.accepted), 2);

    // With a clock that ran forward the record ends, and the timestamp refuses the
    // flight by itself.
    let f = fixture();
    let message = message1(&f, &f.user, wall, 0, &payload(b""));
    let flight = first_flight(&f, &dcid, &message);
    assert!(admit_at(&f, &flight, start, Some(wall)));
    let forward = Some(wall + 300);
    let other = message1(&f, &f.user, wall + 300, 0, &payload(b""));
    assert!(admit_at(
        &f,
        &first_flight(&f, &crypto::random_array(), &other),
        later,
        forward
    ));
    assert_eq!(f.shared.cache.len(), 1);
    assert!(!admit_at(&f, &flight, later, forward));
    assert_eq!(count(&f.shared.counters.stale), 1);
    assert_eq!(count(&f.shared.counters.replayed), 0);
}

/// What passes as QUIC sending a first flight again is the same message 1. The
/// fields in front of it (the key, the connection id) are readable by whoever holds
/// the server public key, and so is the address.
#[test]
fn a_retransmission_with_another_message_is_dropped() {
    let f = fixture();
    let dcid: [u8; 16] = crypto::random_array();
    let message = message1(&f, &f.user, clock(), 0, &payload(b"hello"));
    assert!(admit(&f, &first_flight(&f, &dcid, &message)));
    assert!(admit(
        &f,
        &datagram(&f, &dcid, 1, crypto_frame(0, &message))
    ));

    // The same key, connection id and address, and something else behind the key:
    // the hint, the length or the sealed part changed.
    for index in [36, 50, 64, message.len() - 1] {
        let mut forged = message.clone();
        forged[index] ^= 0x01;
        assert!(
            !admit(&f, &datagram(&f, &dcid, 2, crypto_frame(0, &forged))),
            "byte {index}"
        );
    }
    // A message of another length under the same key.
    let mut longer = message.clone();
    let sealed = u16::from_be_bytes([message[62], message[63]]) + 1;
    longer[62..64].copy_from_slice(&sealed.to_be_bytes());
    longer.push(0);
    assert!(!admit(
        &f,
        &datagram(&f, &dcid, 3, crypto_frame(0, &longer))
    ));
    assert_eq!(count(&f.shared.counters.replayed), 5);
    assert_eq!(count(&f.shared.counters.accepted), 1);
    assert_eq!(count(&f.shared.counters.unauthenticated), 0);

    // The flight itself still passes, and its handshake is the one that was verified.
    assert!(admit(
        &f,
        &datagram(&f, &dcid, 4, crypto_frame(0, &message))
    ));
    let (_, flight) = f.shared.cache.begin_accept(&dcid, Instant::now()).unwrap();
    assert_eq!(flight.client_hello, b"hello");
}

/// A first flight whose connection is not made is over after a short while: nothing
/// is taken for it any more, its 0-RTT packets included, and it stays a replay.
#[test]
fn a_flight_nobody_accepted_is_over_after_a_while() {
    let f = fixture();
    let remote: SocketAddr = REMOTE.parse().unwrap();
    let start = Instant::now();
    let wall = Some(clock());
    let dcid: [u8; 16] = crypto::random_array();
    let message = message1(&f, &f.user, clock(), 0, &payload(b""));
    let flight = first_flight(&f, &dcid, &message);
    assert!(admit_at(&f, &flight, start, wall));
    assert_eq!(f.shared.cache.pending(), 1);

    let almost = start + PENDING_LIFETIME - Duration::from_millis(1);
    assert!(admit_at(&f, &flight, almost, wall), "a retransmission");
    assert!(f.shared.cache.begun_by(&dcid, remote, almost));

    let over = start + PENDING_LIFETIME;
    assert!(!admit_at(&f, &flight, over, wall));
    assert_eq!(count(&f.shared.counters.replayed), 1);
    assert!(!f.shared.cache.begun_by(&dcid, remote, over));
    assert!(f.shared.cache.begin_accept(&dcid, over).is_none());
    assert_eq!(f.shared.cache.pending(), 0);
    assert_eq!(f.shared.cache.len(), 1);
}

/// Only so many verified flights wait for their connection at one time. A user who
/// sends first flights faster than connections are made fills that, not the server.
#[test]
fn too_many_waiting_flights_turn_new_ones_away() {
    // Room for many entries, and for three that wait.
    let f = fixture_waiting(64, 3, ServerSettings::Static(Vec::new()), true);
    let start = Instant::now();
    let wall = Some(clock());
    let flight = |f: &Fixture| {
        let dcid: [u8; 16] = crypto::random_array();
        let message = message1(f, &f.user, clock(), 0, &payload(b""));
        (dcid, first_flight(f, &dcid, &message))
    };
    let waiting: Vec<_> = (0..3).map(|_| flight(&f)).collect();
    for (_, datagram) in &waiting {
        assert!(admit_at(&f, datagram, start, wall));
    }
    assert_eq!(f.shared.cache.pending(), 3);
    assert!(!admit_at(&f, &flight(&f).1, start, wall));
    assert_eq!(count(&f.shared.counters.overflow), 1);
    assert_eq!(f.shared.cache.len(), 3);
    // What waits is still heard: QUIC sends a flight again.
    assert!(admit_at(&f, &waiting[1].1, start, wall));

    // One is accepted, and there is room for exactly one more.
    f.shared.cache.begin_accept(&waiting[0].0, start).unwrap();
    assert_eq!(f.shared.cache.pending(), 2);
    assert!(admit_at(&f, &flight(&f).1, start, wall));
    assert!(!admit_at(&f, &flight(&f).1, start, wall));
    assert_eq!(count(&f.shared.counters.overflow), 2);
    assert_eq!(f.shared.cache.len(), 4);

    // The three that wait are given up after their time, and three more may come.
    let later = start + PENDING_LIFETIME;
    for _ in 0..3 {
        assert!(admit_at(&f, &flight(&f).1, later, wall));
    }
    assert!(!admit_at(&f, &flight(&f).1, later, wall));
    assert_eq!(f.shared.cache.pending(), 3);
    assert_eq!(f.shared.cache.len(), 7);
}

/// The key that stands in for an unknown user's is each listener's own, made when the
/// listener is: not a constant, and not what another listener has. With it in the
/// place of a user's key, a first flight sealed under the constant of earlier
/// versions (32 zero bytes) for an id nobody has is one more that fails to open.
#[tokio::test]
async fn every_listener_has_a_stand_in_key_of_its_own() {
    let bind = || {
        let config = BudListenerConfig::new(
            ServerKeys::generate(),
            vec![BudUser::new("a", UserKey::generate())],
        );
        BudListener::bind("127.0.0.1:0".parse().unwrap(), config).unwrap()
    };
    let (one, other) = (bind(), bind());
    assert_ne!(*one.stealth().stand_in, [0u8; 32]);
    assert_ne!(*other.stealth().stand_in, [0u8; 32]);
    assert_ne!(*one.stealth().stand_in, *other.stealth().stand_in);

    let f = fixture();
    let nobody = UserKey::from_bytes([0u8; 32]);
    let dcid: [u8; 16] = crypto::random_array();
    let message = message1(&f, &nobody, clock(), 0, &payload(b""));
    assert!(!admit(&f, &first_flight(&f, &dcid, &message)));
    assert_eq!(count(&f.shared.counters.unauthenticated), 1);
    assert_eq!(f.shared.cache.len(), 0);
}

/// The table of reply ports, and the table of arrivals in it, are those of a
/// listener on several ports: one port has neither, for its socket or its sessions.
#[tokio::test]
async fn a_listener_on_one_port_has_no_table_of_reply_ports() {
    let config = || {
        BudListenerConfig::new(
            ServerKeys::generate(),
            vec![BudUser::new("a", UserKey::generate())],
        )
    };
    let one = BudListener::bind("127.0.0.1:0".parse().unwrap(), config()).unwrap();
    assert!(one.stealth().replies.is_none() && one.socket.replies().is_none());

    // Two ports that are free now.
    let probes = [0; 2].map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap());
    let ports = probes.each_ref().map(|s| s.local_addr().unwrap().port());
    drop(probes);
    let set = PortSet::parse(&format!("{},{}", ports[0], ports[1])).unwrap();
    let several = BudListener::bind_ports("127.0.0.1".parse().unwrap(), &set, config()).unwrap();
    let shared = several.stealth().replies.as_ref().unwrap();
    assert!(std::ptr::eq(
        Arc::as_ptr(shared),
        several.socket.replies().unwrap()
    ));
}

/// A listener lets twice its backlog of verified flights wait.
#[tokio::test]
async fn a_listener_bounds_the_waiting_flights_by_its_backlog() {
    let mut config = BudListenerConfig::new(
        ServerKeys::generate(),
        vec![BudUser::new("a", UserKey::generate())],
    );
    assert_eq!(config.accept_backlog, 1024);
    config.accept_backlog = 5;
    let listener = BudListener::bind("127.0.0.1:0".parse().unwrap(), config).unwrap();
    assert_eq!(listener.stealth().cache.pending_capacity(), 10);
}

#[test]
fn a_closed_listener_admits_no_initial_packets() {
    let f = fixture();
    let remote: SocketAddr = REMOTE.parse().unwrap();
    let dcid: [u8; 16] = crypto::random_array();
    let message = message1(&f, &f.user, clock(), 0, &payload(b""));
    let flight = first_flight(&f, &dcid, &message);
    assert!(admit(&f, &flight));
    let issued = f.shared.cid.issue([1, 2, 3, 4]);
    let mut short = vec![0x40];
    short.extend_from_slice(&issued);
    short.extend_from_slice(&[0u8; 40]);

    f.shared.closed.store(true, Ordering::Release);
    // Neither a retransmitted nor a new first flight, nor an Initial for an issued id:
    // a closed quinn endpoint would refuse them with a packet.
    assert!(!admit(&f, &flight));
    let other = message1(&f, &f.user, clock(), 0, &payload(b""));
    assert!(!admit(
        &f,
        &first_flight(&f, &crypto::random_array(), &other)
    ));
    assert!(!admit(
        &f,
        &long_header(0xc0, BUD_VERSION, &issued, &[], false)
    ));
    assert_eq!(count(&f.shared.counters.accepted), 1);
    // Connections that are closing down still get their packets.
    assert!(admit(
        &f,
        &long_header(0xe0, BUD_VERSION, &issued, &[], false)
    ));
    assert!(f.shared.admit(Shape::Short, &short, remote).passes());
}
