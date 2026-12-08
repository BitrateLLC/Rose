use super::*;
use std::sync::Arc;

fn tag(n: u32) -> [u8; TAG_LEN] {
    let mut tag = [0u8; TAG_LEN];
    tag[..4].copy_from_slice(&n.to_be_bytes());
    tag[12..].copy_from_slice(&(!n).to_le_bytes());
    tag
}

#[test]
fn a_note_is_left_once_and_read_once() {
    let table = ArrivalTable::new(4, 16, 0u16);
    assert_eq!((table.pending(), table.take(&tag(1))), (0, None));
    table.insert(&tag(1), 4001, 0);
    table.insert(&tag(2), 4002, 0);
    assert_eq!(table.pending(), 2);
    assert_eq!(table.take(&tag(3)), None);
    assert_eq!(table.take(&tag(1)), Some(4001));
    assert_eq!(table.take(&tag(1)), None, "read once");
    assert_eq!(table.pending(), 1);
    assert_eq!(table.take(&tag(2)), Some(4002));
    assert_eq!(table.pending(), 0);
    // The slot is free for the same tag again.
    table.insert(&tag(1), 4003, 0);
    assert_eq!((table.pending(), table.take(&tag(1))), (1, Some(4003)));
}

/// A copy of a datagram that comes before its packet was decrypted, to another
/// port, does not put that port in place of the one the packet arrived on first.
#[test]
fn the_first_arrival_of_a_tag_is_the_one_that_counts() {
    let table = ArrivalTable::new(4, 16, 0u16);
    table.insert(&tag(7), 4001, 0);
    for port in 5000..5100 {
        table.insert(&tag(7), port, 1);
    }
    assert_eq!(table.pending(), 1);
    assert_eq!(table.take(&tag(7)), Some(4001));
    assert_eq!((table.pending(), table.take(&tag(7))), (0, None));
    // Once the packet was decrypted, a copy leaves a note like any datagram: what
    // keeps it from counting is the packet number (`crate::packet`).
    table.insert(&tag(7), 5000, 2);
    assert_eq!(table.take(&tag(7)), Some(5000));
}

#[test]
fn a_full_bucket_gives_up_the_note_left_longest_ago() {
    // One bucket: every tag meets every other.
    let table = ArrivalTable::new(1, 1, 0u16);
    for n in 0..WAYS as u32 {
        table.insert(&tag(n), n as u16, 0);
    }
    assert_eq!(table.pending(), WAYS);
    // Two more: the first two go, and the count stays what it is.
    table.insert(&tag(100), 100, 0);
    table.insert(&tag(101), 101, 0);
    assert_eq!(table.pending(), WAYS);
    assert_eq!((table.take(&tag(0)), table.take(&tag(1))), (None, None));
    assert_eq!(
        (table.take(&tag(2)), table.take(&tag(3))),
        (Some(2), Some(3))
    );
    assert_eq!(table.take(&tag(100)), Some(100));
    assert_eq!(table.take(&tag(101)), Some(101));
    assert_eq!(table.pending(), 0);
    // A slot that was read is filled before anything goes.
    for n in 0..WAYS as u32 {
        table.insert(&tag(200 + n), n as u16, 0);
    }
    assert_eq!(table.take(&tag(201)), Some(1));
    table.insert(&tag(300), 300, 0);
    assert_eq!(table.pending(), WAYS);
    for n in [200, 202, 203, 300] {
        assert!(table.take(&tag(n)).is_some(), "{n}");
    }
    assert_eq!(table.pending(), 0);
}

/// Where a note lies depends on the table's own key: two tables do not put the
/// same tags into the same buckets, so that nobody outside can make tags that
/// meet in one.
#[test]
fn every_table_places_tags_by_a_key_of_its_own() {
    let (one, other) = (
        ArrivalTable::new(64, 64, 0u16),
        ArrivalTable::new(64, 64, 0u16),
    );
    let same = (0..256)
        .filter(|n| {
            let (a, b) = (one.place(&tag(*n)), other.place(&tag(*n)));
            (a.1, a.2) == (b.1, b.2)
        })
        .count();
    // 256 tags and 4096 places: a few by chance at most.
    assert!(same < 8, "{same}");
    // The fingerprint is never the mark of an empty slot.
    assert!((0..256).all(|n| one.place(&tag(n)).0 != 0));
    // Shard and bucket stay within the table.
    let small = ArrivalTable::new(2, 4, 0u16);
    assert!((0..256).all(|n| {
        let (_, shard, bucket) = small.place(&tag(n));
        shard < 2 && bucket < 4
    }));
}

#[test]
fn threads_leave_and_read_notes_side_by_side() {
    let table = Arc::new(ArrivalTable::new(64, 64, (0u16, 0u32)));
    let threads: Vec<_> = (0..8u32)
        .map(|thread| {
            let table = table.clone();
            std::thread::spawn(move || {
                // One note at a time, then a few at once.
                for round in 0..4000u32 {
                    let n = thread << 24 | round;
                    table.insert(&tag(n), (thread as u16, round), 0);
                    assert_eq!(table.take(&tag(n)), Some((thread as u16, round)));
                }
                for round in 0..200u32 {
                    let base = thread << 24 | 0x10_0000 | round << 4;
                    for n in base..base + 16 {
                        table.insert(&tag(n), (thread as u16, n), 0);
                    }
                    for n in base..base + 16 {
                        assert_eq!(table.take(&tag(n)), Some((thread as u16, n)));
                    }
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(table.pending(), 0);
}

#[test]
fn notes_nobody_read_lapse() {
    let table = ArrivalTable::new(4, 16, 0u16);
    table.insert(&tag(1), 1, 10);
    table.insert(&tag(2), 2, 11);
    table.insert(&tag(3), 3, 12);
    assert_eq!(table.expire(12, 2), 1);
    assert_eq!((table.pending(), table.take(&tag(1))), (2, None));
    assert_eq!(table.expire(12, 2), 0);
    assert_eq!(table.expire(13, 2), 1);
    assert_eq!(table.take(&tag(3)), Some(3));
    assert_eq!(table.pending(), 0);
    // The stamp is a counter of sixteen bits and goes around.
    table.insert(&tag(4), 4, u16::MAX);
    assert_eq!(table.expire(0, 2), 0);
    assert_eq!(table.expire(1, 2), 1);
    assert_eq!(table.pending(), 0);
}

/// A long-header packet of `len` bytes behind its length field, filled with
/// `fill`. `first`: 0xc0 Initial, 0xd0 0-RTT, 0xe0 Handshake.
fn long(first: u8, len: usize, fill: u8) -> Vec<u8> {
    let mut out = vec![first, 0, 0, 0, 1, 8];
    out.extend_from_slice(&[0x11; 8]);
    out.extend_from_slice(&[4, 1, 2, 3, 4]);
    if first & 0x30 == 0 {
        out.push(0);
    }
    out.extend_from_slice(&[0x40 | (len >> 8) as u8, len as u8]);
    out.extend((0..len).map(|i| fill ^ i as u8));
    out
}

fn short(len: usize, fill: u8) -> Vec<u8> {
    let mut out = vec![0x40];
    out.extend((1..len).map(|i| fill ^ i as u8));
    out
}

fn tags(datagram: &[u8]) -> Vec<[u8; TAG_LEN]> {
    let mut tags = Vec::new();
    each_tag(datagram, |tag| tags.push(*tag));
    tags
}

fn end(packet: &[u8]) -> [u8; TAG_LEN] {
    *packet.last_chunk::<TAG_LEN>().unwrap()
}

#[test]
fn the_tags_of_handshake_and_one_rtt_packets_are_noted_and_no_others() {
    // A 1-RTT packet alone: the end of the datagram.
    let one_rtt = short(60, 0x21);
    assert_eq!(tags(&one_rtt), [end(&one_rtt)]);
    // Too short to end in a tag.
    assert!(tags(&short(15, 0x21)).is_empty());
    // Without the fixed bit it is no packet, alone or behind another.
    let mut unfixed = one_rtt.clone();
    unfixed[0] = 0x00;
    assert!(tags(&unfixed).is_empty());
    let handshake = long(0xe0, 70, 0x51);
    assert_eq!(
        tags(&[&handshake[..], &[0u8; 40]].concat()),
        [end(&handshake)]
    );
    assert!(tags(&[]).is_empty());

    let initial = long(0xc0, 120, 0x31);
    let zero_rtt = long(0xd0, 90, 0x41);
    // An Initial packet (anybody with the server's public key makes one) and a
    // 0-RTT packet (the same again when its flight is sent again): nothing.
    assert!(tags(&initial).is_empty());
    assert!(tags(&zero_rtt).is_empty());
    assert!(tags(&[&initial[..], &zero_rtt].concat()).is_empty());
    // A Handshake packet: its own end, not that of the datagram.
    assert_eq!(tags(&handshake), [end(&handshake)]);
    assert_eq!(
        tags(&[&initial[..], &handshake].concat()),
        [end(&handshake)]
    );
}

#[test]
fn every_packet_of_a_datagram_is_looked_at() {
    let initial = long(0xc0, 120, 0x31);
    let zero_rtt = long(0xd0, 90, 0x41);
    let handshake = long(0xe0, 70, 0x51);
    let later = long(0xe0, 40, 0x61);
    let one_rtt = short(50, 0x71);

    let datagram = [&initial[..], &handshake, &one_rtt].concat();
    assert_eq!(tags(&datagram), [end(&handshake), end(&one_rtt)]);
    let datagram = [&handshake[..], &later, &zero_rtt, &one_rtt].concat();
    assert_eq!(
        tags(&datagram),
        [end(&handshake), end(&later), end(&one_rtt)]
    );
    // The packet behind a Handshake packet ends where the datagram ends.
    let datagram = [&handshake[..], &one_rtt, &[0xaa; 20]].concat();
    assert_eq!(tags(&datagram), [end(&handshake), [0xaa; TAG_LEN]]);

    // A Handshake packet without room for a packet number and a tag: nothing of
    // it, and the walk goes on.
    let stub = long(0xe0, 12, 0x81);
    assert_eq!(tags(&[&stub[..], &one_rtt].concat()), [end(&one_rtt)]);
    // A packet whose length runs past the datagram ends the walk,
    let mut cut = handshake.clone();
    cut.truncate(cut.len() - 1);
    assert!(tags(&cut).is_empty());
    assert_eq!(tags(&[&later[..], &cut].concat()), [end(&later)]);
    // as does a Retry packet, which has no length,
    let mut retry = vec![0xf0, 0, 0, 0, 1, 0, 0];
    retry.extend_from_slice(&[0x77; 40]);
    assert!(tags(&retry).is_empty());
    assert!(tags(&[&retry[..], &one_rtt].concat()).is_empty());
    // and a long header without the fixed bit.
    let mut unfixed = handshake.clone();
    unfixed[0] = 0xa0;
    assert!(tags(&[&unfixed[..], &one_rtt].concat()).is_empty());
}
