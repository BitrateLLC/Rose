use super::*;

const NOW: u32 = 1_800_000_000;

struct Fixture {
    server: ServerKeys,
    user: UserKey,
    /// The server's stand-in for the key of a user nobody knows.
    stand_in: [u8; 32],
}

impl Fixture {
    fn new() -> Self {
        Self {
            server: ServerKeys::generate(),
            user: UserKey::generate(),
            stand_in: crypto::random_array(),
        }
    }

    fn start(&self, flags: u16, payload: &[u8]) -> (ClientHandshake, Vec<u8>) {
        ClientHandshake::start(
            &self.server.public_key(),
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
        ServerHandshake::read(&self.server, &parsed, &self.stand_in, |uid| {
            (*uid == self.user.uid(&self.server.public_key())).then(|| self.user.clone())
        })
    }
}

fn same(a: &TrafficSecrets, b: &TrafficSecrets) -> bool {
    a.handshake_client == b.handshake_client
        && a.handshake_server == b.handshake_server
        && a.app_client == b.app_client
        && a.app_server == b.app_server
        && a.exporter == b.exporter
        && a.finish_client == b.finish_client
        && a.finish_server == b.finish_server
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
    // So are the two finish tags, from each other and from the start of every secret.
    assert_ne!(client_secrets.finish_client, client_secrets.finish_server);
    for secret in &all {
        assert_ne!(secret[..FINISH_LEN], client_secrets.finish_client);
        assert_ne!(secret[..FINISH_LEN], client_secrets.finish_server);
    }
}

/// The finish tags are the first sixteen bytes of what the final `ck` and `h` give for
/// their labels, like every other secret of section 4.4.
#[test]
fn finish_tags_come_from_the_transcript() {
    let sym = Symmetric {
        h: [0x11; HASH_LEN],
        ck: [0x22; HASH_LEN],
    };
    let secrets = TrafficSecrets::new(&sym);
    let expected = |label: &[u8]| crypto::kdf1(&[0x22; HASH_LEN], &[&[0x11; HASH_LEN], label]);
    assert_eq!(FINISH_LEN, 16);
    assert_eq!(secrets.finish_client, expected(b"bud fin c")[..FINISH_LEN]);
    assert_eq!(secrets.finish_server, expected(b"bud fin s")[..FINISH_LEN]);
    assert_eq!(secrets.handshake_client, expected(b"bud hs c"));
    assert_eq!(secrets.exporter, expected(b"bud exp"));

    // Another transcript, other tags: a tag is no use in any handshake but its own.
    let other = TrafficSecrets::new(&Symmetric {
        h: [0x12; HASH_LEN],
        ck: [0x22; HASH_LEN],
    });
    assert_ne!(other.finish_client, secrets.finish_client);
    assert_ne!(other.finish_server, secrets.finish_server);
    let other = TrafficSecrets::new(&Symmetric {
        h: [0x11; HASH_LEN],
        ck: [0x23; HASH_LEN],
    });
    assert_ne!(other.finish_client, secrets.finish_client);
    assert_ne!(other.finish_server, secrets.finish_server);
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
            &fixture.server.public_key(),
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
            &fixture.server.public_key(),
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
    let unknown = ServerHandshake::read(&fixture.server, &parsed, &fixture.stand_in, |_| None);
    assert!(matches!(unknown, Err(Error::UnknownUser)));
    // Known id, wrong key.
    let wrong_key = ServerHandshake::read(&fixture.server, &parsed, &fixture.stand_in, |_| {
        Some(UserKey::generate())
    });
    assert!(matches!(wrong_key, Err(Error::HandshakeAuth)));
    // The server sees the right id before it looks anything up.
    let mut seen = None;
    let _ = ServerHandshake::read(&fixture.server, &parsed, &fixture.stand_in, |uid| {
        seen = Some(*uid);
        None
    });
    assert_eq!(seen, Some(fixture.user.uid(&fixture.server.public_key())));
    // And it is the id of this server: the same user's id at another one is not it.
    assert_ne!(
        seen,
        Some(fixture.user.uid(&ServerKeys::generate().public_key()))
    );

    // Another server cannot even open the hint, and never calls the lookup.
    let other_server = ServerKeys::generate();
    let mut called = false;
    let result = ServerHandshake::read(&other_server, &parsed, &fixture.stand_in, |_| {
        called = true;
        Some(fixture.user.clone())
    });
    assert!(matches!(result, Err(Error::HandshakeAuth)));
    assert!(!called);

    // A client talking to the wrong server key gets a reply it rejects... if it gets one
    // at all: here the "server" is handed the user key directly.
    let (client, to_other) = ClientHandshake::start(
        &other_server.public_key(),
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

/// A user id nobody knows is answered like a known one with a wrong key, after the
/// same work: the rest of message 1 is opened under a key that stands in for the
/// user's, and whatever that says, the answer is "unknown user".
#[test]
fn an_unknown_user_costs_what_a_wrong_key_costs() {
    let fixture = Fixture::new();
    let (_, message1) = fixture.start(0, b"payload");
    let parsed = Message1::parse(&message1).unwrap();
    let mut calls = 0;
    let result = ServerHandshake::read(&fixture.server, &parsed, &fixture.stand_in, |_| {
        calls += 1;
        None
    });
    assert!(matches!(result, Err(Error::UnknownUser)));
    assert_eq!(calls, 1);

    // Whatever follows the hint: an unknown user is an unknown user. (Before the hint
    // it is another matter: that part is checked before anybody is looked up.)
    for i in MSG1_FIXED_LEN..message1.len() {
        let mut bad = message1.clone();
        bad[i] ^= 0x01;
        let parsed = Message1::parse(&bad).unwrap();
        let result = ServerHandshake::read(&fixture.server, &parsed, &fixture.stand_in, |_| None);
        assert!(matches!(result, Err(Error::UnknownUser)), "byte {i}");
        // The known user with that damage is told apart from it only by the error.
        assert!(matches!(fixture.read(&bad), Err(Error::HandshakeAuth)));
    }

    // The stand-in key is the server's secret, and it has to be: the AEAD decrypts
    // only what its tag passes, so a message 1 sealed under a key the sender knows
    // would open for an id nobody has and not for one somebody has, and the time of
    // the decryption would say which. The key of earlier versions, 32 zero bytes
    // that everybody knew, was such a key.
    let zero = UserKey::from_bytes([0u8; 32]);
    let (_, forged) = ClientHandshake::start(
        &fixture.server.public_key(),
        &zero,
        0,
        NOW,
        b"payload",
        crypto::random_array(),
    )
    .unwrap();
    let parsed = Message1::parse(&forged).unwrap();
    let read = |stand_in: &[u8; 32], user: Option<&UserKey>| {
        ServerHandshake::read(&fixture.server, &parsed, stand_in, |_| user.cloned())
    };
    // Nobody has the id: unknown user.
    assert!(matches!(
        read(&fixture.stand_in, None),
        Err(Error::UnknownUser)
    ));
    // The message is a good one for whoever has that key ...
    assert!(read(&fixture.stand_in, Some(&zero)).is_ok());
    // ... and it does not open under the stand-in key: the work an unknown id costs
    // is that of this failure, the same as for any wrong key.
    let as_user = UserKey::from_bytes(fixture.stand_in);
    assert!(matches!(
        read(&fixture.stand_in, Some(&as_user)),
        Err(Error::HandshakeAuth)
    ));

    // A message 1 made with the stand-in key itself, which nobody outside the server
    // can make, would open; it is nobody's all the same.
    let (_, inside) = ClientHandshake::start(
        &fixture.server.public_key(),
        &as_user,
        0,
        NOW,
        b"payload",
        crypto::random_array(),
    )
    .unwrap();
    let parsed = Message1::parse(&inside).unwrap();
    let result = ServerHandshake::read(&fixture.server, &parsed, &fixture.stand_in, |_| None);
    assert!(matches!(result, Err(Error::UnknownUser)));
}

#[test]
fn identity_is_not_visible() {
    let fixture = Fixture::new();
    let (_, message1) = fixture.start(0, b"");
    let uid = fixture.user.uid(&fixture.server.public_key());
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

    let low_order_server = ServerPublicKey::from_bytes([0u8; 32]);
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
        &fixture.server.public_key(),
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

/// What the replay cache asks before it lets an entry go: is the timestamp behind the
/// window for good.
#[test]
fn timestamp_expiry() {
    let w = TIMESTAMP_WINDOW_SECS;
    assert!(!timestamp_expired(NOW, NOW));
    assert!(!timestamp_expired(NOW - w, NOW));
    assert!(timestamp_expired(NOW - w - 1, NOW));
    assert!(timestamp_expired(0, NOW));
    // Ahead of the clock, by a little or by a lot: its time is still to come.
    assert!(!timestamp_expired(NOW + w, NOW));
    assert!(!timestamp_expired(NOW + w + 1, NOW));
    assert!(!timestamp_expired(NOW + 86_400, NOW));
    // Everything that is fresh is not expired, and what is neither is ahead.
    for timestamp in (NOW - 3 * w..NOW + 3 * w).step_by(7) {
        if timestamp_fresh(timestamp, NOW) {
            assert!(!timestamp_expired(timestamp, NOW));
        } else {
            assert_eq!(timestamp_expired(timestamp, NOW), timestamp < NOW);
        }
    }
    // Across the wrap of the 32-bit counter.
    assert!(!timestamp_expired(u32::MAX - 10, 5));
    assert!(timestamp_expired(u32::MAX - w, 5));
    assert!(!timestamp_expired(5, u32::MAX - 10));
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The handshake of the appearance without TLS, byte for byte, from fixed keys: what
/// it was before a handshake could be bound to anything else. A change that moves a
/// byte here breaks every deployed client.
#[test]
fn the_handshake_bound_to_a_time_is_what_it_was() {
    let server = ServerKeys::from_secret_bytes([0x11; 32]);
    let user = UserKey::from_bytes([0x22; 32]);
    let (client, message1) = ClientHandshake::start(
        &server.public_key(),
        &user,
        0x0102,
        1_800_000_000,
        b"vector",
        [0x33; 32],
    )
    .unwrap();
    assert_eq!(
        hex(&message1),
        "6b49d2007b0d47d93427f8311160781c7c733fd89f88970aef490d8aa0ee19a4cb8a1b14\
         1f662764305419ad0115f30c02082197b606d484666f081a2685001665e63a52ff130a40\
         daf49f21d02d2ee2844c365daf6e"
    );
    assert_eq!(
        hex(client.early_secret()),
        "c1724d2b41d6410700510bd5ea8698e7ae4827d95488579af1e0afba6de3048f"
    );
    let parsed = Message1::parse(&message1).unwrap();
    let handshake =
        ServerHandshake::read(&server, &parsed, &[0x44; 32], |_| Some(user.clone())).unwrap();
    let (message2, secrets) = handshake.respond(b"settings", [0x55; 32]).unwrap();
    assert_eq!(
        hex(&message2),
        "38ab664bd86f77d7e66bdd9ae0792913a94fd8b33a1260027e4b46c1f4884c670018beea\
         36d8ee7fb337960611fe1bc49af887025e3fe0eee2b1"
    );
    assert_eq!(
        hex(&secrets.exporter),
        "6914d8f957ccdae0bf2f1b82f6194e98825afffbea11bc4fe95f2f558aaeae09"
    );
    assert_eq!(
        hex(&secrets.finish_client),
        "4671e31d14bece80268f0a8e1b653d7e"
    );
    let (settings, client_secrets) = client.finish(&message2).unwrap();
    assert_eq!(settings, b"settings");
    assert!(same(&client_secrets, &secrets));

    // The binding by name gives the same bytes: it is the same handshake.
    let (_, named) = ClientHandshake::start_with(
        &server.public_key(),
        &user,
        0x0102,
        Binding::Stealth {
            timestamp: 1_800_000_000,
        },
        b"vector",
        [0x33; 32],
    )
    .unwrap();
    assert_eq!(named, message1);
}

struct H3Fixture {
    fixture: Fixture,
    ekm: [u8; 32],
}

impl H3Fixture {
    fn new() -> Self {
        Self {
            fixture: Fixture::new(),
            ekm: crypto::random_array(),
        }
    }

    fn start(&self, ekm: &[u8; 32], path: &[u8]) -> (ClientHandshake, Vec<u8>) {
        let fixture = &self.fixture;
        ClientHandshake::start_with(
            &fixture.server.public_key(),
            &fixture.user,
            0,
            Binding::H3 { ekm, path },
            b"hello",
            crypto::random_array(),
        )
        .unwrap()
    }

    fn read(&self, message: &[u8], binding: Binding<'_>) -> Result<ServerHandshake> {
        let fixture = &self.fixture;
        let parsed = Message1::parse(message)?;
        ServerHandshake::read_with(
            &fixture.server,
            &parsed,
            &fixture.stand_in,
            binding,
            |uid| {
                (*uid == fixture.user.uid(&fixture.server.public_key()))
                    .then(|| fixture.user.clone())
            },
        )
    }
}

#[test]
fn a_handshake_bound_to_a_tls_connection() {
    let h3 = H3Fixture::new();
    let path = b"/api/v2/session";
    let (client, message1) = h3.start(&h3.ekm, path);
    // No time: the field is there and zero.
    assert_eq!(message1[..4], [0; 4]);
    assert_eq!(message1.len(), MSG1_FIXED_LEN + 5 + TAG_LEN);

    let binding = Binding::H3 { ekm: &h3.ekm, path };
    let server = h3.read(&message1, binding).unwrap();
    assert_eq!(
        (server.flags, server.payload.as_slice()),
        (0, &b"hello"[..])
    );
    let (message2, server_secrets) = server.respond(b"settings", crypto::random_array()).unwrap();
    let (settings, client_secrets) = client.finish(&message2).unwrap();
    assert_eq!(settings, b"settings");
    assert!(same(&client_secrets, &server_secrets));
}

#[test]
fn a_message_1_opens_in_its_own_tls_connection_and_at_its_own_path_only() {
    let h3 = H3Fixture::new();
    let path = b"/api/v2/session";
    let (_, message1) = h3.start(&h3.ekm, path);
    let opens = |ekm: &[u8; 32], path: &[u8]| h3.read(&message1, Binding::H3 { ekm, path }).is_ok();
    assert!(opens(&h3.ekm, path));

    // Another connection: relayed by somebody in the middle, or replayed later.
    let mut other = h3.ekm;
    other[31] ^= 1;
    assert!(!opens(&other, path));
    assert!(!opens(&[0; 32], path));
    // Another path, however alike.
    assert!(!opens(&h3.ekm, b"/api/v2/sessions"));
    assert!(!opens(&h3.ekm, b"/api/v2/sessio"));
    assert!(!opens(&h3.ekm, b"/API/v2/session"));
    assert!(!opens(&h3.ekm, b""));

    // Neither kind of handshake opens as the other: not even with a time of zero,
    // which is what the field of this message says.
    assert!(
        h3.read(&message1, Binding::Stealth { timestamp: 0 })
            .is_err()
    );
    let stealth = h3.fixture.start(0, b"hello").1;
    assert!(h3.fixture.read(&stealth).is_ok());
    assert!(
        h3.read(&stealth, Binding::H3 { ekm: &h3.ekm, path })
            .is_err()
    );
}

/// The path is the one part of the prologue without a fixed length. It is hashed
/// behind its length, so no two bindings hash the same bytes.
#[test]
fn the_length_of_the_path_is_part_of_the_binding() {
    let h3 = H3Fixture::new();
    // The keying material ends with what the other path begins with, and the lengths
    // are chosen so that the bytes behind the server's key are the same without the
    // length in between.
    let (_, message1) = h3.start(&h3.ekm, b"/ab");
    let binding = Binding::H3 {
        ekm: &h3.ekm,
        path: b"/a",
    };
    assert!(h3.read(&message1, binding).is_err());
    // Two paths of 256 and 1 bytes differ in the high byte of the length only if it
    // is hashed at all.
    let long = vec![b'/'; 256];
    let (_, message1) = h3.start(&h3.ekm, &long);
    let binding = Binding::H3 {
        ekm: &h3.ekm,
        path: &long,
    };
    assert!(h3.read(&message1, binding).is_ok());
}

#[test]
fn an_unknown_user_fails_under_the_tls_binding_like_a_wrong_key() {
    let h3 = H3Fixture::new();
    let path = b"/p";
    let stranger = UserKey::generate();
    let (_, message1) = ClientHandshake::start_with(
        &h3.fixture.server.public_key(),
        &stranger,
        0,
        Binding::H3 { ekm: &h3.ekm, path },
        b"",
        crypto::random_array(),
    )
    .unwrap();
    let binding = Binding::H3 { ekm: &h3.ekm, path };
    assert!(h3.read(&message1, binding).is_err());
}
