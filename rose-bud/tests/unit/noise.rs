use super::*;

const NOW: u32 = 1_800_000_000;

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
