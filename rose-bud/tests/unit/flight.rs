use super::*;
use crate::config::zero_rtt_parameters;
use crate::crypto::random_array;
use crate::keys::{ServerKeys, UserKey};
use crate::noise::{ClientHandshake, Message1, TIMESTAMP_WINDOW_SECS};
use quinn_proto::Side;

/// The `ts` of every sample, and what the clock says when a test begins.
const TS: u32 = 1_800_000_000;

struct Sample {
    ephemeral: [u8; 32],
    dcid: [u8; INITIAL_DCID_LEN],
    message: Vec<u8>,
    flight: Arc<Flight>,
}

/// A verified first flight and the state that goes with it.
fn sample() -> (Sample, Box<Verified>) {
    let server = ServerKeys::generate();
    let user = UserKey::generate();
    let (_, message) = ClientHandshake::start(
        &server.public_key(),
        &user,
        0,
        TS,
        b"payload",
        random_array(),
    )
    .unwrap();
    let parsed = Message1::parse(&message).unwrap();
    let handshake =
        ServerHandshake::read(&server, &parsed, &[7u8; 32], |_| Some(user.clone())).unwrap();
    let ephemeral = parsed.ephemeral;
    let flight = Arc::new(Flight::new(
        Arc::new(BudUser::new("user", user)),
        b"hello".to_vec(),
        BudCipher::Aes128Gcm,
        "127.0.0.1:1000".parse().unwrap(),
    ));
    let transport_parameters =
        TransportParameters::read(Side::Server, &mut zero_rtt_parameters().as_slice()).unwrap();
    let verified = Box::new(Verified {
        handshake,
        transport_parameters,
        settings: b"settings".to_vec(),
    });
    (
        Sample {
            ephemeral,
            dcid: random_array(),
            message,
            flight,
        },
        verified,
    )
}

fn record<'a>(sample: &'a Sample, verified: Box<Verified>) -> Record<'a> {
    Record {
        ephemeral: sample.ephemeral,
        dcid: sample.dcid,
        message: &sample.message,
        timestamp: TS,
        number: 0,
        flight: sample.flight.clone(),
        verified,
    }
}

/// Records a new flight at `now`, with `wall` on the clock that judges timestamps.
fn insert_at(cache: &ReplayCache, now: Instant, wall: Option<u32>) -> Option<Sample> {
    let (sample, verified) = sample();
    cache
        .insert(record(&sample, verified), now, wall)
        .then_some(sample)
}

/// Records a new flight at `now`, on a clock that ran forward with it since `start`.
fn insert(cache: &ReplayCache, start: Instant, now: Instant) -> Option<Sample> {
    let wall = TS.wrapping_add(now.duration_since(start).as_secs() as u32);
    insert_at(cache, now, Some(wall))
}

/// What the cache says to the flight of `sample` when it comes again under the
/// packet number it was recorded under.
fn check(cache: &ReplayCache, sample: &Sample, now: Instant) -> Seen {
    check_numbered(cache, sample, 0, now)
}

/// The same under packet number `number`.
fn check_numbered(cache: &ReplayCache, sample: &Sample, number: u64, now: Instant) -> Seen {
    cache.check(
        &sample.ephemeral,
        &sample.dcid,
        sample.flight.remote,
        &sample.message,
        number,
        now,
    )
}

/// A flight that comes again under the number it came under before: a copy.
const AGAIN: Seen = Seen::Retransmission { fresh: false };

#[test]
fn life_of_an_entry() {
    let cache = ReplayCache::new(16, 16);
    let now = Instant::now();
    let (s, verified) = sample();
    let other_dcid = random_array();

    let remote = s.flight.remote;
    let elsewhere: SocketAddr = "127.0.0.1:1001".parse().unwrap();
    assert_eq!(check(&cache, &s, now), Seen::New);
    assert!(!cache.begun_by(&s.dcid, remote, now));
    assert!(cache.begin_accept(&s.dcid, now).is_none());
    assert!(cache.take_verified(&s.ephemeral).is_none());

    assert!(cache.insert(record(&s, verified), now, Some(TS)));
    assert_eq!(cache.len(), 1);
    assert_eq!(cache.pending(), 1);
    // Pending: QUIC's own retransmissions pass, the same handshake message under another
    // connection id or from another address is a replay.
    assert_eq!(check(&cache, &s, now), AGAIN);
    let seen = |dcid, remote| cache.check(&s.ephemeral, dcid, remote, &s.message, 0, now);
    assert_eq!(seen(&other_dcid, remote), Seen::Replay);
    assert_eq!(seen(&s.dcid, elsewhere), Seen::Replay);
    assert!(cache.begun_by(&s.dcid, remote, now));
    assert!(!cache.begun_by(&s.dcid, elsewhere, now));
    assert!(!cache.begun_by(&other_dcid, remote, now));
    // The session cannot take the state before the accept loop claimed the connection.
    assert!(cache.take_verified(&s.ephemeral).is_none());

    // Accepting works once, and only with the full 16-byte id.
    assert!(cache.begin_accept(&s.dcid[..8], now).is_none());
    assert!(cache.begin_accept(&other_dcid, now).is_none());
    let (ephemeral, flight) = cache.begin_accept(&s.dcid, now).unwrap();
    assert_eq!(ephemeral, s.ephemeral);
    assert!(Arc::ptr_eq(&flight, &s.flight));
    drop(flight);
    assert_eq!(cache.pending(), 0);
    assert!(cache.begin_accept(&s.dcid, now).is_none());
    assert_eq!(check(&cache, &s, now), AGAIN);
    assert_eq!(seen(&s.dcid, elsewhere), Seen::Replay);
    assert!(cache.begun_by(&s.dcid, remote, now));
    // A handshake that runs is not held to the time a flight may wait.
    let later = now + PENDING_LIFETIME * 4;
    assert_eq!(check(&cache, &s, later), AGAIN);
    assert!(cache.begun_by(&s.dcid, remote, later));

    // The verified state is handed out once.
    let (verified, flight) = cache.take_verified(&s.ephemeral).unwrap();
    assert_eq!(verified.settings, b"settings");
    assert!(Arc::ptr_eq(&flight, &s.flight));
    assert!(cache.take_verified(&s.ephemeral).is_none());
    drop((verified, flight));

    // Finished: everything is a replay now, but the entry stays, without the flight.
    assert_eq!(Arc::strong_count(&s.flight), 2);
    cache.finish(&s.ephemeral);
    assert_eq!(Arc::strong_count(&s.flight), 1);
    assert_eq!(check(&cache, &s, now), Seen::Replay);
    assert_eq!(seen(&other_dcid, remote), Seen::Replay);
    assert!(!cache.begun_by(&s.dcid, remote, now));
    assert!(cache.begin_accept(&s.dcid, now).is_none());
    assert_eq!(cache.len(), 1);
    // Finishing something unknown, or twice, is harmless.
    cache.finish(&s.ephemeral);
    cache.finish(&[0u8; 32]);
    assert_eq!(cache.pending(), 0);
}

#[test]
fn finishing_before_the_session_started_drops_the_state() {
    let cache = ReplayCache::new(16, 16);
    let now = Instant::now();
    let s = insert(&cache, now, now).unwrap();
    assert!(cache.begin_accept(&s.dcid, now).is_some());
    cache.finish(&s.ephemeral);
    assert!(cache.take_verified(&s.ephemeral).is_none());

    // And before the accept loop saw it: the place among the waiting is free again.
    let s = insert(&cache, now, now).unwrap();
    assert_eq!(cache.pending(), 1);
    cache.finish(&s.ephemeral);
    assert_eq!(cache.pending(), 0);
    assert!(cache.begin_accept(&s.dcid, now).is_none());
    assert_eq!(check(&cache, &s, now), Seen::Replay);
}

#[test]
fn duplicates_are_refused() {
    let cache = ReplayCache::new(16, 16);
    let now = Instant::now();
    let (a, verified_a) = sample();
    let (b, verified_b) = sample();
    let (c, verified_c) = sample();
    assert!(cache.insert(record(&a, verified_a), now, Some(TS)));
    // Same ephemeral key under another connection id.
    let mut again = record(&b, verified_b);
    again.ephemeral = a.ephemeral;
    assert!(!cache.insert(again, now, Some(TS)));
    // Another ephemeral key under a connection id that is taken.
    let mut taken = record(&c, verified_c);
    taken.dcid = a.dcid;
    assert!(!cache.insert(taken, now, Some(TS)));
    assert_eq!(cache.len(), 1);
    assert_eq!(cache.pending(), 1);
    assert_eq!(
        cache.check(&c.ephemeral, &a.dcid, c.flight.remote, &c.message, 0, now),
        Seen::New
    );
    assert!(!cache.begun_by(&b.dcid, b.flight.remote, now));
}

/// What QUIC sends again is the same message. The key, the connection id and the
/// address in front of another one are a replay of those three.
#[test]
fn a_retransmission_carries_the_same_message() {
    let cache = ReplayCache::new(16, 16);
    let now = Instant::now();
    let s = insert(&cache, now, now).unwrap();
    assert_eq!(check(&cache, &s, now), AGAIN);

    let seen =
        |message: &[u8]| cache.check(&s.ephemeral, &s.dcid, s.flight.remote, message, 0, now);
    let mut changed = s.message.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert_eq!(seen(&changed), Seen::Replay);
    let mut changed = s.message.clone();
    changed[40] ^= 0x80;
    assert_eq!(seen(&changed), Seen::Replay);
    assert_eq!(seen(&s.message[..s.message.len() - 1]), Seen::Replay);
    assert_eq!(seen(&[]), Seen::Replay);
    assert_eq!(seen(&s.message), AGAIN);
}

#[test]
fn capacity_and_expiry() {
    let cache = ReplayCache::new(3, 3);
    let start = Instant::now();
    let at = |secs| start + Duration::from_secs(secs);
    let first = insert(&cache, start, start).unwrap();
    cache.begin_accept(&first.dcid, start).unwrap();
    let second = insert(&cache, start, at(100)).unwrap();
    cache.begin_accept(&second.dcid, at(100)).unwrap();
    let third = insert(&cache, start, at(200)).unwrap();
    assert_eq!(cache.len(), 3);
    // Full: nothing is evicted early, new flights are turned away.
    assert!(insert(&cache, start, at(250)).is_none());
    assert_eq!(cache.len(), 3);
    assert_eq!(check(&cache, &first, at(250)), AGAIN);

    // Just before the first entry's lifetime ends it still counts.
    let almost = start + ENTRY_LIFETIME - Duration::from_millis(1);
    assert!(insert(&cache, start, almost).is_none());
    // At the end of its lifetime it makes room.
    let end = start + ENTRY_LIFETIME;
    let fourth = insert(&cache, start, end).unwrap();
    assert_eq!(cache.len(), 3);
    assert_eq!(check(&cache, &first, end), Seen::New);
    assert!(!cache.begun_by(&first.dcid, first.flight.remote, end));
    assert_eq!(check(&cache, &second, end), AGAIN);

    // Much later everything old is gone at once, and the freed connection ids with it.
    let later = start + ENTRY_LIFETIME * 3;
    let fifth = insert(&cache, start, later).unwrap();
    assert_eq!(cache.len(), 1);
    assert_eq!(cache.pending(), 1);
    for old in [&second, &third, &fourth] {
        assert_eq!(check(&cache, old, later), Seen::New);
        assert!(cache.begin_accept(&old.dcid, later).is_none());
    }
    assert!(cache.begun_by(&fifth.dcid, fifth.flight.remote, later));

    // The entry lifetime covers the whole timestamp window on both sides, and a
    // flight does not wait for as long as an entry lives.
    assert!(ENTRY_LIFETIME.as_secs() > 2 * u64::from(TIMESTAMP_WINDOW_SECS));
    assert!(PENDING_LIFETIME < ENTRY_LIFETIME);
}

/// A flight whose connection is not made (quinn dropped the packet, the accept loop
/// is behind) is over after a short while: its handshake state is gone and nothing is
/// taken for it any more, but it cannot be accepted again either.
#[test]
fn a_flight_that_is_not_accepted_in_time_is_over() {
    let cache = ReplayCache::new(16, 16);
    let start = Instant::now();
    let s = insert(&cache, start, start).unwrap();
    let remote = s.flight.remote;
    assert_eq!(Arc::strong_count(&s.flight), 2);

    let almost = start + PENDING_LIFETIME - Duration::from_millis(1);
    assert_eq!(check(&cache, &s, almost), AGAIN);
    assert!(cache.begun_by(&s.dcid, remote, almost));
    assert_eq!(cache.pending(), 1);

    // Whatever looks first finds it over; nothing has to be recorded for that.
    let end = start + PENDING_LIFETIME;
    assert!(!cache.begun_by(&s.dcid, remote, end));
    assert_eq!(cache.pending(), 0);
    assert_eq!(Arc::strong_count(&s.flight), 1, "the flight is let go");
    assert_eq!(check(&cache, &s, end), Seen::Replay);
    assert!(cache.begin_accept(&s.dcid, end).is_none());
    assert!(cache.take_verified(&s.ephemeral).is_none());
    // The record stays for the lifetime of an entry.
    assert_eq!(cache.len(), 1);
    assert_eq!(
        check(&cache, &s, start + PENDING_LIFETIME * 3),
        Seen::Replay
    );
    cache.finish(&s.ephemeral);
    assert_eq!(cache.pending(), 0);

    // Each of the three looks does it by itself.
    let s = insert(&cache, start, end).unwrap();
    let over = end + PENDING_LIFETIME;
    assert_eq!(check(&cache, &s, over), Seen::Replay);
    let s = insert(&cache, start, over).unwrap();
    assert!(
        cache
            .begin_accept(&s.dcid, over + PENDING_LIFETIME)
            .is_none()
    );
    assert_eq!(cache.pending(), 0);
    assert_eq!(cache.len(), 3);

    // One that was accepted in time is not touched, wherever it stands in the order.
    let begun = over + PENDING_LIFETIME;
    let accepted = insert(&cache, start, begun).unwrap();
    let waiting = insert(&cache, start, begun + Duration::from_secs(1)).unwrap();
    cache
        .begin_accept(&accepted.dcid, begun + Duration::from_secs(2))
        .unwrap();
    let late = begun + PENDING_LIFETIME + Duration::from_secs(1);
    assert_eq!(check(&cache, &waiting, late), Seen::Replay);
    assert_eq!(check(&cache, &accepted, late), AGAIN);
    assert!(cache.take_verified(&accepted.ephemeral).is_some());
}

/// Only so many flights wait at one time, whatever the size of the cache.
#[test]
fn no_more_flights_wait_than_the_bound() {
    let cache = ReplayCache::new(100, 2);
    let start = Instant::now();
    let a = insert(&cache, start, start).unwrap();
    let b = insert(&cache, start, start).unwrap();
    assert!(insert(&cache, start, start).is_none());
    assert_eq!((cache.len(), cache.pending()), (2, 2));

    // A place is free when a flight is accepted, when it is finished, and when it
    // waited too long.
    cache.begin_accept(&a.dcid, start).unwrap();
    let c = insert(&cache, start, start).unwrap();
    assert!(insert(&cache, start, start).is_none());
    cache.finish(&b.ephemeral);
    let d = insert(&cache, start, start).unwrap();
    assert!(insert(&cache, start, start).is_none());
    assert_eq!((cache.len(), cache.pending()), (4, 2));

    let almost = start + PENDING_LIFETIME - Duration::from_millis(1);
    assert!(insert(&cache, start, almost).is_none());
    let end = start + PENDING_LIFETIME;
    let e = insert(&cache, start, end).unwrap();
    let f = insert(&cache, start, end).unwrap();
    assert!(insert(&cache, start, end).is_none());
    assert_eq!((cache.len(), cache.pending()), (6, 2));
    for over in [&c, &d] {
        assert_eq!(check(&cache, over, end), Seen::Replay);
    }
    for waiting in [&e, &f] {
        assert_eq!(check(&cache, waiting, end), AGAIN);
    }
    // The handshake that was accepted is still the one it was.
    assert_eq!(check(&cache, &a, end), AGAIN);

    // A cache without a place for a waiting flight records nothing.
    let none = ReplayCache::new(100, 0);
    assert!(insert(&none, start, start).is_none());
    assert_eq!(none.len(), 0);
}

/// The lifetime of an entry is counted on a clock that only runs forward, timestamps
/// are judged on one that can be set. After a step back a recorded message is in the
/// window again, and its entry has to be there still.
#[test]
fn an_entry_outlives_a_clock_that_was_set_back() {
    let start = Instant::now();
    let at = |secs| start + Duration::from_secs(secs);
    let wall = |secs: i64| Some((i64::from(TS) + secs) as u32);

    // The clock is set back by 200 seconds while the entry lives: at the end of its
    // lifetime the clock reads 100 seconds after the timestamp, inside the window.
    let cache = ReplayCache::new(16, 16);
    let s = insert_at(&cache, start, wall(0)).unwrap();
    cache.finish(&s.ephemeral);
    let other = insert_at(&cache, at(300), wall(100)).unwrap();
    assert_eq!(cache.len(), 2, "the entry is kept");
    assert_eq!(check(&cache, &s, at(300)), Seen::Replay);
    // It is looked at again a lifetime later, not before: by then the clock has left
    // the window behind (400 seconds after the timestamp), and so has the second
    // entry's.
    insert_at(&cache, at(599), wall(399)).unwrap();
    assert_eq!(cache.len(), 3);
    insert_at(&cache, at(600), wall(400)).unwrap();
    assert_eq!(cache.len(), 2);
    assert_eq!(check(&cache, &s, at(600)), Seen::New);
    assert_eq!(check(&cache, &other, at(600)), Seen::New);

    // Set back by far more than the window: the timestamp is ahead of the clock, its
    // time in the window is still to come, and the entry waits for it, lifetime after
    // lifetime.
    let cache = ReplayCache::new(16, 16);
    let s = insert_at(&cache, start, wall(0)).unwrap();
    cache.finish(&s.ephemeral);
    for (secs, clock) in [
        (300, -3000),
        (600, -2700),
        (3000, -300),
        (3300, 0),
        (3600, 119),
    ] {
        insert_at(&cache, at(secs), wall(clock)).unwrap();
        assert_eq!(check(&cache, &s, at(secs)), Seen::Replay, "{secs} s");
    }
    // One second past the window (the entry is looked at when its lifetime, counted
    // from the last look, has passed).
    insert_at(&cache, at(3900), wall(121)).unwrap();
    assert_eq!(check(&cache, &s, at(3900)), Seen::New);
    // What was recorded on the way bore the same timestamp, and goes with it.
    assert_eq!(cache.len(), 1);

    // A clock that gives no time lets no entry go.
    let cache = ReplayCache::new(16, 16);
    let s = insert_at(&cache, start, wall(0)).unwrap();
    cache.finish(&s.ephemeral);
    insert_at(&cache, at(300), None).unwrap();
    insert_at(&cache, at(900), None).unwrap();
    assert_eq!(check(&cache, &s, at(900)), Seen::Replay);
    assert_eq!(cache.len(), 3);
    insert_at(&cache, at(1200), wall(1200)).unwrap();
    assert_eq!(check(&cache, &s, at(1200)), Seen::New);

    // With a clock that runs forward no entry is ever kept, also not the one with
    // the latest timestamp a server takes: one window ahead when it is recorded.
    let cache = ReplayCache::new(16, 16);
    let ahead = Some(TS - TIMESTAMP_WINDOW_SECS);
    let s = insert_at(&cache, start, ahead).unwrap();
    insert_at(
        &cache,
        at(300),
        wall(300 - i64::from(TIMESTAMP_WINDOW_SECS)),
    )
    .unwrap();
    assert_eq!(check(&cache, &s, at(300)), Seen::New);
    assert_eq!(cache.len(), 1);
}

#[test]
fn confirmation_and_completion_flags() {
    let (s, _) = sample();
    assert!(!s.flight.is_confirmed());
    assert!(!s.flight.is_complete());
    s.flight.confirmed_flag().store(true, Ordering::Release);
    assert!(s.flight.is_confirmed());
    // A Handshake packet that authenticated is not a handshake that completed.
    assert!(!s.flight.is_complete());
    s.flight.complete();
    assert!(s.flight.is_complete());
}
