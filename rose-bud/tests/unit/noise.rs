use super::*;

const NOW: u32 = 1_800_000_000;

struct Fixture {
    server: ServerKeys,
    user: UserKey,
}

impl Fixture {
    fn new() -> Self {
        Self {
            server: ServerKeys::generate(),
            user: UserKey::generate(),
        }
    }

    fn start(&self, flags: u16, payload: &[u8]) -> (ClientHandshake, Vec<u8>) {
        ClientHandshake::start(
            self.server.public_bytes(),
            &self.user,
            flags,
            NOW,
            payload,
            crypto::random_array(),
        )
        .unwrap()
    }

    fn read(&self, message: &[u8]) -> Result<ServerHandshake> {
        let parsed = Message1::parse(message)?;
        ServerHandshake::read(&self.server, &parsed, |uid| {
            (*uid == self.user.uid()).then(|| self.user.clone())
        })
    }
}

fn same(a: &TrafficSecrets, b: &TrafficSecrets) -> bool {
    a.handshake_client == b.handshake_client
        && a.handshake_server == b.handshake_server
        && a.app_client == b.app_client
        && a.app_server == b.app_server
        && a.exporter == b.exporter
}

#[test]
fn full_handshake() {
    let fixture = Fixture::new();
    let (client, message1) = fixture.start(1, b"client payload");
    assert_eq!(message1.len(), MSG1_FIXED_LEN + 14 + TAG_LEN);
    assert_eq!(message1_len(&message1).unwrap(), Some(message1.len()));
    assert_eq!(&message1[..4], &NOW.to_be_bytes());

    let server = fixture.read(&message1).unwrap();
    assert_eq!(server.flags, 1);
    assert_eq!(server.payload, b"client payload");
    assert_eq!(server.client_ephemeral(), &message1[4..36]);
    assert_eq!(server.early_secret(), client.early_secret());
    let early = *client.early_secret();

    let (message2, server_secrets) = server
        .respond(b"server payload", crypto::random_array())
        .unwrap();
    assert_eq!(message2.len(), MSG2_FIXED_LEN + 14 + TAG_LEN);
    assert_eq!(message2_len(&message2).unwrap(), Some(message2.len()));
    let (payload, client_secrets) = client.finish(&message2).unwrap();
    assert_eq!(payload, b"server payload");
    assert!(same(&client_secrets, &server_secrets));

    // All derived secrets are distinct.
    let all = [
        early,
        client_secrets.handshake_client,
        client_secrets.handshake_server,
        client_secrets.app_client,
        client_secrets.app_server,
        client_secrets.exporter,
    ];
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            assert_ne!(a, b);
        }
    }
}

#[test]
fn every_handshake_has_fresh_secrets() {
    let fixture = Fixture::new();
    let run = || {
        let (client, message1) = fixture.start(0, b"");
        let early = *client.early_secret();
        let server = fixture.read(&message1).unwrap();
        let (message2, _) = server.respond(b"", crypto::random_array()).unwrap();
        let (_, secrets) = client.finish(&message2).unwrap();
        (early, secrets, message1, message2)
    };
    let (early_a, a, m1a, m2a) = run();
    let (early_b, b, m1b, m2b) = run();
    assert_ne!(early_a, early_b);
    assert!(!same(&a, &b));
    assert_ne!(m1a[4..], m1b[4..]);
    assert_ne!(m2a, m2b);
}

#[test]
fn forward_secrecy_inputs() {
    // Two servers answering the same message 1 with different ephemeral keys end up with
    // different traffic secrets but the same 0-RTT secret: only the latter is replayable.
    let fixture = Fixture::new();
    let (_, message1) = fixture.start(0, b"hello");
    let first = fixture.read(&message1).unwrap();
    let second = fixture.read(&message1).unwrap();
    assert_eq!(first.early_secret(), second.early_secret());
    let (_, a) = first.respond(b"", crypto::random_array()).unwrap();
    let (_, b) = second.respond(b"", crypto::random_array()).unwrap();
    assert!(!same(&a, &b));
}

#[test]
fn message_one_tampering_is_detected() {
    let fixture = Fixture::new();
    let (_, message1) = fixture.start(0, b"some client payload");
    assert!(fixture.read(&message1).is_ok());
    for i in 0..message1.len() {
        let mut bad = message1.clone();
        bad[i] ^= 0x01;
        assert!(fixture.read(&bad).is_err(), "byte {i}");
    }
    for len in 0..message1.len() {
        assert!(fixture.read(&message1[..len]).is_err(), "length {len}");
    }
    let mut longer = message1.clone();
    longer.push(0);
    assert!(fixture.read(&longer).is_err());
}

#[test]
fn timestamp_is_bound_to_the_transcript() {
    let fixture = Fixture::new();
    let (_, message1) = fixture.start(0, b"payload");
    // Re-stamping a recorded message, however slightly, breaks its authentication: the
    // timestamp cannot be refreshed to push a replay back into the accepted window.
    for delta in [1u32, 60, 3600, u32::MAX] {
        let mut restamped = message1.clone();
        let stamp = NOW.wrapping_add(delta);
        restamped[..4].copy_from_slice(&stamp.to_be_bytes());
        let parsed = Message1::parse(&restamped).unwrap();
        assert_eq!(parsed.timestamp, stamp);
        assert!(matches!(
            fixture.read(&restamped),
            Err(Error::HandshakeAuth)
        ));
    }
    // The same inputs with another timestamp give unrelated secrets.
    let secret = crypto::random_array();
    let start = |timestamp| {
        ClientHandshake::start(
            fixture.server.public_bytes(),
            &fixture.user,
            0,
            timestamp,
            b"",
            secret,
        )
        .unwrap()
    };
    let (a, _) = start(NOW);
    let (b, _) = start(NOW + 1);
    assert_ne!(a.early_secret(), b.early_secret());
}

#[test]
fn message_two_tampering_is_detected() {
    let fixture = Fixture::new();
    let secret = crypto::random_array();
    let start = || {
        ClientHandshake::start(
            fixture.server.public_bytes(),
            &fixture.user,
            0,
            NOW,
            b"",
            secret,
        )
        .unwrap()
    };
    let (_, message1) = start();
    let (message2, _) = fixture
        .read(&message1)
        .unwrap()
        .respond(b"server settings", crypto::random_array())
        .unwrap();
    assert!(start().0.finish(&message2).is_ok());
    for i in 0..message2.len() {
        let mut bad = message2.clone();
        bad[i] ^= 0x80;
        assert!(start().0.finish(&bad).is_err(), "byte {i}");
    }
    for len in 0..message2.len() {
        assert!(start().0.finish(&message2[..len]).is_err(), "length {len}");
    }

    // A reply produced for another client's message 1 does not fit.
    let (other_client, other1) = fixture.start(0, b"");
    let (other2, _) = fixture
        .read(&other1)
        .unwrap()
        .respond(b"server settings", crypto::random_array())
        .unwrap();
    assert!(matches!(
        start().0.finish(&other2),
        Err(Error::HandshakeAuth)
    ));
    assert!(other_client.finish(&message2).is_err());
}

#[test]
fn wrong_keys_fail() {
    let fixture = Fixture::new();
    let (_, message1) = fixture.start(0, b"payload");
    let parsed = Message1::parse(&message1).unwrap();

    // Unknown user id.
    let unknown = ServerHandshake::read(&fixture.server, &parsed, |_| None);
    assert!(matches!(unknown, Err(Error::UnknownUser)));
    // Known id, wrong key.
    let wrong_key = ServerHandshake::read(&fixture.server, &parsed, |_| Some(UserKey::generate()));
    assert!(matches!(wrong_key, Err(Error::HandshakeAuth)));
    // The server sees the right id before it looks anything up.
    let mut seen = None;
    let _ = ServerHandshake::read(&fixture.server, &parsed, |uid| {
        seen = Some(*uid);
        None
    });
    assert_eq!(seen, Some(fixture.user.uid()));

    // Another server cannot even open the hint, and never calls the lookup.
    let other_server = ServerKeys::generate();
    let mut called = false;
    let result = ServerHandshake::read(&other_server, &parsed, |_| {
        called = true;
        Some(fixture.user.clone())
    });
    assert!(matches!(result, Err(Error::HandshakeAuth)));
    assert!(!called);

    // A client talking to the wrong server key gets a reply it rejects... if it gets one
    // at all: here the "server" is handed the user key directly.
    let (client, to_other) = ClientHandshake::start(
        other_server.public_bytes(),
        &fixture.user,
        0,
        NOW,
        b"",
        crypto::random_array(),
    )
    .unwrap();
    assert!(fixture.read(&to_other).is_err());
    let _ = client;
}

#[test]
fn identity_is_not_visible() {
    let fixture = Fixture::new();
    let (_, message1) = fixture.start(0, b"");
    let uid = fixture.user.uid();
    assert!(!message1.windows(UID_LEN).any(|w| w == uid));
    // The same user produces unrelated hints each time.
    let (_, again) = fixture.start(0, b"");
    assert_ne!(message1[36..36 + HINT_LEN], again[36..36 + HINT_LEN]);
}

#[test]
fn low_order_ephemeral_keys_are_rejected() {
    let fixture = Fixture::new();
    let (_, mut message1) = fixture.start(0, b"");
    message1[4..36].fill(0);
    assert!(matches!(fixture.read(&message1), Err(Error::HandshakeAuth)));

    let low_order_server = [0u8; 32];
    let result = ClientHandshake::start(
        &low_order_server,
        &fixture.user,
        0,
        NOW,
        b"",
        crypto::random_array(),
    );
    assert!(matches!(result, Err(Error::InvalidKey)));
}

#[test]
fn framing() {
    let fixture = Fixture::new();
    let (_, message1) = fixture.start(0, &[7u8; 100]);
    for len in 0..MSG1_FIXED_LEN {
        assert_eq!(message1_len(&message1[..len]).unwrap(), None);
    }
    for len in MSG1_FIXED_LEN..=message1.len() {
        assert_eq!(
            message1_len(&message1[..len]).unwrap(),
            Some(message1.len())
        );
    }
    // A sealed part shorter than a tag, or longer than the limit, is malformed.
    for bad_len in [0u16, 15, (MAX_PAYLOAD_LEN + TAG_LEN + 1) as u16, u16::MAX] {
        let mut bad = message1.clone();
        bad[MSG1_FIXED_LEN - 2..MSG1_FIXED_LEN].copy_from_slice(&bad_len.to_be_bytes());
        assert!(matches!(message1_len(&bad), Err(Error::MalformedHandshake)));
        assert!(matches!(
            Message1::parse(&bad),
            Err(Error::MalformedHandshake)
        ));
    }
    assert_eq!(message2_len(&[0u8; MSG2_FIXED_LEN - 1]).unwrap(), None);
    let mut prefix = [0u8; MSG2_FIXED_LEN];
    prefix[32..].copy_from_slice(&16u16.to_be_bytes());
    assert_eq!(message2_len(&prefix).unwrap(), Some(MSG2_FIXED_LEN + 16));

    // Payload size limits.
    let largest = vec![1u8; MAX_PAYLOAD_LEN];
    let (client, message1) = fixture.start(0, &largest);
    let server = fixture.read(&message1).unwrap();
    assert_eq!(server.payload, largest);
    let too_large = vec![1u8; MAX_PAYLOAD_LEN + 1];
    let result = ClientHandshake::start(
        fixture.server.public_bytes(),
        &fixture.user,
        0,
        NOW,
        &too_large,
        crypto::random_array(),
    );
    assert!(matches!(result, Err(Error::PayloadTooLarge)));
    let server_again = fixture.read(&message1).unwrap();
    assert!(matches!(
        server_again.respond(&too_large, crypto::random_array()),
        Err(Error::PayloadTooLarge)
    ));
    let (message2, _) = server.respond(&largest, crypto::random_array()).unwrap();
    assert_eq!(client.finish(&message2).unwrap().0, largest);
}

#[test]
fn timestamp_window() {
    let w = TIMESTAMP_WINDOW_SECS;
    assert!(timestamp_fresh(NOW, NOW));
    assert!(timestamp_fresh(NOW - w, NOW));
    assert!(timestamp_fresh(NOW + w, NOW));
    assert!(!timestamp_fresh(NOW - w - 1, NOW));
    assert!(!timestamp_fresh(NOW + w + 1, NOW));
    assert!(!timestamp_fresh(0, NOW));
    assert!(!timestamp_fresh(NOW.wrapping_add(1 << 31), NOW));
    // The 32-bit counter wraps in 2106; the comparison keeps working across the wrap.
    assert!(timestamp_fresh(u32::MAX - 10, 5));
    assert!(timestamp_fresh(5, u32::MAX - 10));
    assert!(!timestamp_fresh(u32::MAX - w, 5));
}
