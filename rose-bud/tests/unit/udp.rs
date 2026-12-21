use super::*;
use std::net::SocketAddr;

fn assert_ledger(reassembler: &Reassembler) {
    let summed: usize = reassembler.partial.values().map(|p| p.bytes).sum();
    assert_eq!(
        reassembler.bytes, summed,
        "retained byte ledger must equal the sum of all active entries"
    );
    assert!(
        reassembler.partial.len() <= reassembler.max_slots,
        "slot count {} exceeded max_slots {}",
        reassembler.partial.len(),
        reassembler.max_slots
    );
    assert!(
        reassembler.bytes <= reassembler.max_bytes,
        "retained bytes {} exceeded max_bytes {}",
        reassembler.bytes,
        reassembler.max_bytes
    );
}

fn dest(addr: &str) -> Destination {
    addr.parse::<SocketAddr>().unwrap().into()
}

fn full_datagram(session: u64, bind: u64, dest: &Destination, payload: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(32 + payload.len());
    put_varint(&mut out, session << 2 | FORM_FULL);
    put_varint(&mut out, bind);
    encode_socks5_destination(dest, &mut out).unwrap();
    out.extend_from_slice(payload);
    Bytes::from(out)
}

fn compact_datagram(flow_id: u64, payload: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(9 + payload.len());
    put_varint(&mut out, flow_id << 2 | FORM_COMPACT);
    out.extend_from_slice(payload);
    Bytes::from(out)
}

fn fragment_datagrams(flow_id: u64, packet_id: u16, whole: &[u8], piece_len: usize) -> Vec<Bytes> {
    let chunks: Vec<&[u8]> = whole.chunks(piece_len).collect();
    let count = u8::try_from(chunks.len()).expect("fragment count fits u8");
    assert!(count >= 2);
    chunks
        .into_iter()
        .enumerate()
        .map(|(index, chunk)| {
            let mut out = Vec::with_capacity(14 + chunk.len());
            put_varint(&mut out, flow_id << 2 | FORM_FRAGMENT);
            out.extend_from_slice(&packet_id.to_be_bytes());
            out.push(index as u8);
            out.push(count);
            out.extend_from_slice(chunk);
            Bytes::from(out)
        })
        .collect()
}

#[test]
fn out_of_order_reassembly_and_live_duplicate_preserves_bytes_and_ttl() {
    let mut r = Reassembler::default();
    let t0 = Instant::now();
    let key = (1, 7);

    // Invalid fragment shapes are ignored without touching state.
    assert!(r.add(key, 0, 1, Bytes::from_static(b"a"), t0).is_none());
    assert!(r.add(key, 2, 2, Bytes::from_static(b"a"), t0).is_none());
    assert!(r.add(key, 0, 2, Bytes::new(), t0).is_none());
    assert!(r.partial.is_empty());
    assert_ledger(&r);

    // Out-of-order fragments: index 2, then index 0.
    assert!(r.add(key, 2, 3, Bytes::from_static(b"CCC"), t0).is_none());
    assert!(
        r.add(
            key,
            0,
            3,
            Bytes::from_static(b"AA"),
            t0 + Duration::from_secs(1)
        )
        .is_none()
    );
    assert_eq!(r.partial[&key].created, t0);
    assert_eq!(r.bytes, 5);
    assert_ledger(&r);

    // Identical duplicate before TTL changes neither `bytes` nor `created`.
    assert!(
        r.add(
            key,
            0,
            3,
            Bytes::from_static(b"AA"),
            t0 + Duration::from_secs(3)
        )
        .is_none()
    );
    assert_eq!(r.partial[&key].created, t0);
    assert_eq!(r.partial[&key].bytes, 5);
    assert_eq!(r.bytes, 5);
    assert_ledger(&r);

    // Final missing fragment completes the packet in index order.
    let whole = r
        .add(
            key,
            1,
            3,
            Bytes::from_static(b"BB"),
            t0 + Duration::from_secs(4),
        )
        .expect("complete packet");
    assert_eq!(whole.as_ref(), b"AABBCCC");
    assert!(r.partial.is_empty());
    assert_eq!(r.bytes, 0);
    assert_ledger(&r);
}

#[test]
fn ttl_exact_boundary_deduplicates_before_and_restarts_at_ttl() {
    let mut r = Reassembler::default();
    let t0 = Instant::now();
    let key = (2, 11);
    let piece0 = Bytes::from_static(b"hello-");
    let piece1 = Bytes::from_static(b"world");

    assert!(r.add(key, 0, 2, piece0.clone(), t0).is_none());
    assert_eq!(r.partial[&key].created, t0);
    assert_eq!(r.bytes, piece0.len());
    assert_ledger(&r);

    // Strictly below REASSEMBLY_TTL: identical piece 0 is still deduplicated and
    // does not refresh `created` or double-charge `bytes`.
    let just_before = t0 + REASSEMBLY_TTL - Duration::from_nanos(1);
    assert!(r.add(key, 0, 2, piece0.clone(), just_before).is_none());
    assert_eq!(r.partial[&key].created, t0);
    assert_eq!(r.partial[&key].bytes, piece0.len());
    assert_eq!(r.bytes, piece0.len());
    assert_ledger(&r);

    // At exactly REASSEMBLY_TTL: expired slot is dropped first, then the identical
    // piece 0 starts a brand-new slot with refreshed `created`.
    let at_ttl = t0 + REASSEMBLY_TTL;
    assert!(r.add(key, 0, 2, piece0.clone(), at_ttl).is_none());
    assert_eq!(r.partial[&key].created, at_ttl);
    assert_eq!(r.partial[&key].bytes, piece0.len());
    assert_eq!(r.bytes, piece0.len());
    assert_ledger(&r);

    // Piece 1 arriving within REASSEMBLY_TTL of `at_ttl` completes the fresh packet.
    let whole = r
        .add(key, 1, 2, piece1, at_ttl + Duration::from_secs(4))
        .expect("fresh packet completes after TTL restart");
    assert_eq!(whole.as_ref(), b"hello-world");
    assert!(r.partial.is_empty());
    assert_eq!(r.bytes, 0);
    assert_ledger(&r);
}

#[test]
fn new_slot_evicts_oldest_at_slot_limit_while_existing_slot_append_evicts_none() {
    let mut r = Reassembler::default();
    let t0 = Instant::now();

    // Fill all REASSEMBLY_SLOTS (64) entries with small first fragments.
    for i in 0..REASSEMBLY_SLOTS {
        let key = (0, i as u16);
        let at = t0 + Duration::from_millis(i as u64);
        assert!(
            r.add(key, 0, 3, Bytes::from_static(b"0123456789"), at)
                .is_none()
        );
    }
    assert_eq!(r.partial.len(), REASSEMBLY_SLOTS);
    assert_eq!(r.bytes, REASSEMBLY_SLOTS * 10);
    assert_ledger(&r);

    // Appending a non-first fragment to an existing slot when all 64 slots are full
    // (and byte budget has room) must not evict any healthy slot.
    let target = (0, 0);
    let append_at = t0 + Duration::from_millis(100);
    assert!(
        r.add(target, 1, 3, Bytes::from_static(b"abcdefghij"), append_at)
            .is_none()
    );
    assert_eq!(r.partial.len(), REASSEMBLY_SLOTS);
    for i in 0..REASSEMBLY_SLOTS {
        assert!(
            r.partial.contains_key(&(0, i as u16)),
            "healthy slot {i} was unexpectedly evicted"
        );
    }
    assert_ledger(&r);

    // Inserting a brand-new 65th slot evicts only the oldest entry `(0, 0)`.
    let extra = (0, REASSEMBLY_SLOTS as u16);
    assert!(
        r.add(
            extra,
            0,
            2,
            Bytes::from_static(b"new-slot"),
            t0 + Duration::from_millis(200)
        )
        .is_none()
    );
    assert_eq!(r.partial.len(), REASSEMBLY_SLOTS);
    assert!(!r.partial.contains_key(&(0, 0)));
    assert!(r.partial.contains_key(&extra));
    for i in 1..REASSEMBLY_SLOTS {
        assert!(r.partial.contains_key(&(0, i as u16)));
    }
    assert_ledger(&r);
}

#[test]
fn non_first_fragment_at_byte_budget_evicts_oldest_other_slot_never_self() {
    let mut r = Reassembler::default();
    let t0 = Instant::now();

    // Create the target slot first so it is the oldest entry in the table.
    let target = (1, 0);
    assert!(
        r.add(target, 0, 3, Bytes::from(vec![b'T'; 36_000]), t0)
            .is_none()
    );

    // Fill the remaining 63 slots with 66,000 B each:
    // 36_000 + 63 * 66_000 = 4_194_000 <= 4_194_304 (4 MiB), leaving 304 B free.
    for i in 1..REASSEMBLY_SLOTS {
        let at = t0 + Duration::from_millis(i as u64);
        assert!(
            r.add((1, i as u16), 0, 2, Bytes::from(vec![b'X'; 66_000]), at)
                .is_none()
        );
    }
    assert_eq!(r.partial.len(), REASSEMBLY_SLOTS);
    assert_eq!(r.bytes, 4_194_000);
    assert_ledger(&r);

    // Appending 400 B to `target` exceeds 4 MiB by 96 B. Even though `target` has
    // the oldest timestamp, `make_room_except` must keep `target` and evict the
    // oldest *other* slot `(1, 1)` instead.
    assert!(
        r.add(
            target,
            1,
            3,
            Bytes::from(vec![b'U'; 400]),
            t0 + Duration::from_millis(200)
        )
        .is_none()
    );
    assert!(r.partial.contains_key(&target));
    assert!(!r.partial.contains_key(&(1, 1)));
    assert!(r.partial.contains_key(&(1, 2)));
    assert_eq!(r.partial.len(), REASSEMBLY_SLOTS - 1);
    assert_eq!(r.bytes, 36_400 + 62 * 66_000);
    assert_ledger(&r);

    // Completing `target` releases its bytes cleanly.
    let whole = r
        .add(
            target,
            2,
            3,
            Bytes::from(vec![b'V'; 100]),
            t0 + Duration::from_millis(250),
        )
        .expect("target packet completes");
    assert_eq!(whole.len(), 36_500);
    assert!(!r.partial.contains_key(&target));
    assert_eq!(r.partial.len(), REASSEMBLY_SLOTS - 2);
    assert_eq!(r.bytes, 62 * 66_000);
    assert_ledger(&r);
}

#[test]
fn first_fragment_at_byte_budget_evicts_oldest_until_it_fits() {
    let mut r = Reassembler::default();
    let t0 = Instant::now();

    // 63 slots * 66_000 B = 4_158_000 B (36_304 B left in 4 MiB, 1 slot still free).
    for i in 0..63u16 {
        let at = t0 + Duration::from_millis(u64::from(i));
        assert!(
            r.add((9, i), 0, 2, Bytes::from(vec![b'A'; 66_000]), at)
                .is_none()
        );
    }
    assert_eq!(r.partial.len(), 63);
    assert_eq!(r.bytes, 63 * 66_000);
    assert_ledger(&r);

    // A new 40,000 B first fragment fits the slot limit (63 < 64) but exceeds the
    // 4 MiB byte limit, so the oldest slot `(9, 0)` is evicted.
    assert!(
        r.add(
            (9, 100),
            0,
            2,
            Bytes::from(vec![b'B'; 40_000]),
            t0 + Duration::from_millis(200)
        )
        .is_none()
    );
    assert!(!r.partial.contains_key(&(9, 0)));
    assert!(r.partial.contains_key(&(9, 1)));
    assert!(r.partial.contains_key(&(9, 100)));
    assert_eq!(r.partial.len(), 63);
    assert_eq!(r.bytes, 62 * 66_000 + 40_000);
    assert_ledger(&r);
}

#[test]
fn unresolvable_budget_rejects_cleanly_without_self_eviction_or_ledger_drift() {
    let t0 = Instant::now();

    // Existing slot alone exceeds a tight byte budget on append: must not loop,
    // must not self-evict, and must leave the ledger exact (and zero after expiry).
    let mut r = Reassembler::with_limits(4, 100);
    let key = (3, 1);
    assert!(r.add(key, 0, 2, Bytes::from(vec![b'a'; 60]), t0).is_none());
    assert_eq!(r.bytes, 60);
    assert_ledger(&r);

    assert!(
        r.add(
            key,
            1,
            2,
            Bytes::from(vec![b'b'; 50]),
            t0 + Duration::from_secs(1)
        )
        .is_none()
    );
    assert!(r.partial.contains_key(&key));
    assert_eq!(r.partial.len(), 1);
    assert_eq!(r.bytes, 60);
    assert_ledger(&r);

    r.expire(t0 + REASSEMBLY_TTL);
    assert!(r.partial.is_empty());
    assert_eq!(r.bytes, 0);
    assert_ledger(&r);

    // New slot rejected cleanly when zero slots or insufficient byte budget exist.
    let mut zero_slots = Reassembler::with_limits(0, 100);
    assert!(
        zero_slots
            .add((4, 1), 0, 2, Bytes::from_static(b"abc"), t0)
            .is_none()
    );
    assert!(zero_slots.partial.is_empty());
    assert_eq!(zero_slots.bytes, 0);
    assert_ledger(&zero_slots);

    let mut tiny_bytes = Reassembler::with_limits(4, 30);
    assert!(
        tiny_bytes
            .add((4, 2), 0, 2, Bytes::from(vec![b'z'; 50]), t0)
            .is_none()
    );
    assert!(tiny_bytes.partial.is_empty());
    assert_eq!(tiny_bytes.bytes, 0);
    assert_ledger(&tiny_bytes);
}

#[test]
fn oversize_single_packet_does_not_evict_healthy_slots() {
    let mut r = Reassembler::default();
    let t0 = Instant::now();

    // Fill all 64 slots with healthy entries.
    for i in 0..REASSEMBLY_SLOTS {
        let at = t0 + Duration::from_millis(i as u64);
        assert!(
            r.add((5, i as u16), 0, 2, Bytes::from(vec![b'H'; 40_000]), at)
                .is_none()
        );
    }
    assert_eq!(r.partial.len(), REASSEMBLY_SLOTS);
    assert_eq!(r.bytes, REASSEMBLY_SLOTS * 40_000);
    assert_ledger(&r);

    // 1) A brand-new first fragment larger than MAX_REASSEMBLY_MESSAGE is rejected
    //    before eviction: all 64 healthy slots remain intact.
    assert!(
        r.add(
            (5, 999),
            0,
            2,
            Bytes::from(vec![b'O'; MAX_REASSEMBLY_MESSAGE + 1]),
            t0 + Duration::from_millis(100)
        )
        .is_none()
    );
    assert_eq!(r.partial.len(), REASSEMBLY_SLOTS);
    assert_eq!(r.bytes, REASSEMBLY_SLOTS * 40_000);
    for i in 0..REASSEMBLY_SLOTS {
        assert!(r.partial.contains_key(&(5, i as u16)));
    }
    assert_ledger(&r);

    // 2) A second fragment that pushes existing slot `(5, 0)` past
    //    MAX_REASSEMBLY_MESSAGE discards `(5, 0)`, returns its bytes, and evicts
    //    none of the other 63 healthy slots.
    let overflow_piece = MAX_REASSEMBLY_MESSAGE - 40_000 + 1;
    assert!(
        r.add(
            (5, 0),
            1,
            2,
            Bytes::from(vec![b'P'; overflow_piece]),
            t0 + Duration::from_millis(200)
        )
        .is_none()
    );
    assert!(!r.partial.contains_key(&(5, 0)));
    assert_eq!(r.partial.len(), REASSEMBLY_SLOTS - 1);
    assert_eq!(r.bytes, (REASSEMBLY_SLOTS - 1) * 40_000);
    for i in 1..REASSEMBLY_SLOTS {
        assert!(r.partial.contains_key(&(5, i as u16)));
    }
    assert_ledger(&r);
}

#[test]
fn form_full_payload_boundary_checks_before_side_effects() {
    let counters = Arc::new(UdpCounters::default());
    let mut mux = Mux::new(16, 16, counters.clone());
    let t0 = Instant::now();
    let d1 = dest("192.0.2.1:5353");
    let d2 = dest("192.0.2.2:5353");
    let mut replies = Vec::new();

    // Direct 65,536 B (MAX_UDP_PAYLOAD + 1) on unbound flow 1: rejected without
    // creating an rx binding or emitting FlowAck.
    let over_full = full_datagram(10, 1, &d1, &vec![0xAB; MAX_UDP_PAYLOAD + 1]);
    assert!(mux.receive(over_full, t0, &mut replies).is_none());
    assert!(!mux.rx.contains_key(&1));
    assert!(replies.is_empty());
    let s = counters.snapshot();
    assert_eq!(s.dropped_malformed, 1);
    assert_eq!(s.rx_full, 0);
    assert_eq!(s.flow_acks_sent, 0);

    // Direct 65,535 B (exact MAX_UDP_PAYLOAD) on flow 1: accepted, bound, and acked.
    let exact_full = full_datagram(10, 1, &d1, &vec![0xCD; MAX_UDP_PAYLOAD]);
    let received = mux
        .receive(exact_full, t0, &mut replies)
        .expect("65535 B FORM_FULL must succeed");
    assert_eq!(received.session, 10);
    assert_eq!(received.dest, d1);
    assert_eq!(received.payload.len(), MAX_UDP_PAYLOAD);
    assert_eq!(replies.len(), 1);
    assert_eq!(mux.rx[&1].dest, d1);
    assert_eq!(mux.rx[&1].last_ack, t0);
    let s = counters.snapshot();
    assert_eq!(s.rx_full, 1);
    assert_eq!(s.flow_acks_sent, 1);
    replies.clear();

    // Direct 65,536 B on ALREADY-BOUND flow 1 after REACK_INTERVAL (both same dest
    // and different dest): rejected without updating `last_ack`, replacing `dest`,
    // or sending FlowAck.
    let later = t0 + REACK_INTERVAL + Duration::from_secs(1);
    let over_same = full_datagram(10, 1, &d1, &vec![0xEF; MAX_UDP_PAYLOAD + 1]);
    assert!(mux.receive(over_same, later, &mut replies).is_none());
    assert!(replies.is_empty());
    assert_eq!(mux.rx[&1].dest, d1);
    assert_eq!(mux.rx[&1].last_ack, t0);

    let over_other = full_datagram(10, 1, &d2, &vec![0xEF; MAX_UDP_PAYLOAD + 1]);
    assert!(mux.receive(over_other, later, &mut replies).is_none());
    assert!(replies.is_empty());
    assert_eq!(mux.rx[&1].dest, d1);
    assert_eq!(mux.rx[&1].last_ack, t0);
    let s = counters.snapshot();
    assert_eq!(s.dropped_malformed, 3);
    assert_eq!(s.rx_full, 1);
    assert_eq!(s.flow_acks_sent, 1);

    // Fragmented-reassembled FORM_FULL: 65,536 B on unbound flow 2 rejected without
    // binding or FlowAck; 65,535 B on flow 2 accepted, bound, and acked.
    let frag_over = full_datagram(10, 2, &d2, &vec![0x11; MAX_UDP_PAYLOAD + 1]);
    let frags = fragment_datagrams(0, 1, &frag_over, 1_200);
    for frag in frags {
        assert!(mux.receive(frag, later, &mut replies).is_none());
    }
    assert!(!mux.rx.contains_key(&2));
    assert!(replies.is_empty());
    let s = counters.snapshot();
    assert_eq!(s.dropped_malformed, 4);
    assert_eq!(s.flow_acks_sent, 1);

    let frag_exact = full_datagram(10, 2, &d2, &vec![0x22; MAX_UDP_PAYLOAD]);
    let frags = fragment_datagrams(0, 2, &frag_exact, 1_200);
    let mut delivered = None;
    for frag in frags {
        if let Some(pkt) = mux.receive(frag, later, &mut replies) {
            delivered = Some(pkt);
        }
    }
    let received = delivered.expect("65535 B fragmented FORM_FULL must succeed");
    assert_eq!(received.payload.len(), MAX_UDP_PAYLOAD);
    assert_eq!(mux.rx[&2].dest, d2);
    assert_eq!(replies.len(), 1);
    let s = counters.snapshot();
    assert_eq!(s.rx_full, 2);
    assert_eq!(s.flow_acks_sent, 2);
}

#[test]
fn form_compact_payload_boundary_checks_before_rx_lookup_and_flow_reset() {
    let counters = Arc::new(UdpCounters::default());
    let mut mux = Mux::new(16, 16, counters.clone());
    let t0 = Instant::now();
    let d1 = dest("192.0.2.10:8080");
    let mut replies = Vec::new();

    // Direct 65,536 B on UNKNOWN flow 7: counted as malformed only, must NOT bump
    // `dropped_unknown_flow`, emit `FlowReset`, or spend a reset token.
    let over_unknown = compact_datagram(7, &vec![0xAA; MAX_UDP_PAYLOAD + 1]);
    assert!(mux.receive(over_unknown, t0, &mut replies).is_none());
    assert!(replies.is_empty());
    assert_eq!(mux.reset_tokens, RESET_BURST);
    let s = counters.snapshot();
    assert_eq!(s.dropped_malformed, 1);
    assert_eq!(s.dropped_unknown_flow, 0);
    assert_eq!(s.flow_resets_sent, 0);

    // Fragmented-reassembled 65,536 B FORM_COMPACT on UNKNOWN flow 8: same guarantee.
    let frag_over_unknown = compact_datagram(8, &vec![0xBB; MAX_UDP_PAYLOAD + 1]);
    for frag in fragment_datagrams(8, 1, &frag_over_unknown, 1_200) {
        assert!(mux.receive(frag, t0, &mut replies).is_none());
    }
    assert!(replies.is_empty());
    assert_eq!(mux.reset_tokens, RESET_BURST);
    let s = counters.snapshot();
    assert_eq!(s.dropped_malformed, 2);
    assert_eq!(s.dropped_unknown_flow, 0);
    assert_eq!(s.flow_resets_sent, 0);

    // Bind flow 1 via a valid FORM_FULL packet.
    let bind_pkt = full_datagram(42, 1, &d1, b"init");
    assert!(mux.receive(bind_pkt, t0, &mut replies).is_some());
    replies.clear();

    // Direct 65,536 B on KNOWN flow 1: rejected as malformed, no rx_compact, no reset.
    let over_known = compact_datagram(1, &vec![0xCC; MAX_UDP_PAYLOAD + 1]);
    assert!(mux.receive(over_known, t0, &mut replies).is_none());
    assert!(replies.is_empty());
    let s = counters.snapshot();
    assert_eq!(s.dropped_malformed, 3);
    assert_eq!(s.rx_compact, 0);
    assert_eq!(s.flow_resets_sent, 0);

    // Direct 65,535 B on KNOWN flow 1: accepted.
    let exact_known = compact_datagram(1, &vec![0xDD; MAX_UDP_PAYLOAD]);
    let received = mux
        .receive(exact_known, t0, &mut replies)
        .expect("65535 B FORM_COMPACT must succeed");
    assert_eq!(received.session, 42);
    assert_eq!(received.dest, d1);
    assert_eq!(received.payload.len(), MAX_UDP_PAYLOAD);
    assert!(replies.is_empty());
    assert_eq!(counters.snapshot().rx_compact, 1);

    // Fragmented-reassembled 65,535 B on KNOWN flow 1: accepted.
    let frag_exact = compact_datagram(1, &vec![0xEE; MAX_UDP_PAYLOAD]);
    let mut delivered = None;
    for frag in fragment_datagrams(1, 2, &frag_exact, 1_200) {
        if let Some(pkt) = mux.receive(frag, t0, &mut replies) {
            delivered = Some(pkt);
        }
    }
    let received = delivered.expect("65535 B fragmented FORM_COMPACT must succeed");
    assert_eq!(received.payload.len(), MAX_UDP_PAYLOAD);
    assert!(replies.is_empty());
    assert_eq!(counters.snapshot().rx_compact, 2);
}
