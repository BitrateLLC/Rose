use super::*;

/// The header of the client Initial packet of RFC 9001 Appendix A.2 as it appears on the
/// wire (after header protection): QUIC v1, 8-byte destination connection id, no source
/// connection id, no token, Length 1182, then the protected packet number. The rest of
/// the 1200-byte datagram is the encrypted payload, which classification never looks at
/// and which is filled with a pattern here.
const V1_INITIAL_HEAD: [u8; 22] = [
    0xc0, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc7, 0xd1, 0xf8, 0xbe, 0x44, 0x7a, 0x00, 0x00,
    0x44, 0x9e, 0x7b, 0x9a, 0xec, 0x34,
];

/// The same for the client Initial packet of RFC 9369 Appendix A.2 (QUIC v2), whose
/// Initial type bits are `01`.
const V2_INITIAL_HEAD: [u8; 22] = [
    0xd7, 0x6b, 0x33, 0x43, 0xcf, 0x08, 0x83, 0x94, 0xc7, 0xd1, 0xf8, 0xbe, 0x44, 0x7a, 0x00, 0x00,
    0x44, 0x9e, 0xa0, 0xc9, 0x5e, 0x82,
];

fn datagram(head: &[u8], len: usize) -> Vec<u8> {
    let mut out = head.to_vec();
    out.extend((out.len()..len).map(|i| (i as u8).wrapping_mul(13).wrapping_add(5)));
    out
}

#[test]
fn recognises_the_rfc_initial_packets() {
    let v1 = classify_quic_initial(&datagram(&V1_INITIAL_HEAD, 1200)).expect("v1 Initial");
    assert_eq!(
        v1,
        QuicInitial {
            version: QUIC_V1,
            dcid_len: 8,
            scid_len: 0,
            token_len: 0,
            length: 1182,
        }
    );
    let v2 = classify_quic_initial(&datagram(&V2_INITIAL_HEAD, 1200)).expect("v2 Initial");
    assert_eq!(v2.version, QUIC_V2);
    assert_eq!(
        (v2.dcid_len, v2.scid_len, v2.token_len, v2.length),
        (8, 0, 0, 1182)
    );
}

/// An Initial header built field by field.
fn initial(
    first: u8,
    version: u32,
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    length: u16,
) -> Vec<u8> {
    let mut out = vec![first];
    out.extend_from_slice(&version.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid);
    out.push(scid.len() as u8);
    out.extend_from_slice(scid);
    out.push(token.len() as u8);
    out.extend_from_slice(token);
    out.extend_from_slice(&(length | 0x4000).to_be_bytes());
    out
}

#[test]
fn recognises_other_valid_shapes() {
    // What a browser sends: 1250 bytes, a source connection id, the packet followed by
    // padding outside of it.
    let head = initial(0xc3, QUIC_V1, &[7; 8], &[9; 8], &[], 1000);
    let seen = classify_quic_initial(&datagram(&head, 1250)).expect("Initial");
    assert_eq!((seen.dcid_len, seen.scid_len, seen.length), (8, 8, 1000));
    // A retried Initial carries a token.
    let head = initial(0xc1, QUIC_V1, &[1; 20], &[], &[0x55; 40], 1100);
    assert_eq!(
        classify_quic_initial(&datagram(&head, 1200))
            .expect("Initial")
            .token_len,
        40
    );
    // Empty destination connection id, v2.
    let head = initial(0xd0, QUIC_V2, &[], &[2; 5], &[], 900);
    assert!(classify_quic_initial(&datagram(&head, 1200)).is_some());
    // The Length field may cover exactly the rest of the datagram.
    let head = initial(0xc0, QUIC_V1, &[7; 8], &[], &[], 1182);
    assert!(classify_quic_initial(&datagram(&head, 1200)).is_some());
}

#[test]
fn near_misses_are_not_quic() {
    let no = |what: &str, datagram: Vec<u8>| {
        assert!(classify_quic_initial(&datagram).is_none(), "{what}");
    };
    no("one byte short of 1200", datagram(&V1_INITIAL_HEAD, 1199));
    no("empty", Vec::new());

    let mut short_header = datagram(&V1_INITIAL_HEAD, 1200);
    short_header[0] = 0x40;
    no("short header", short_header);

    let mut no_fixed_bit = datagram(&V1_INITIAL_HEAD, 1200);
    no_fixed_bit[0] = 0x80;
    no("fixed bit clear", no_fixed_bit);

    // In v1 the type bits 01 are 0-RTT, 10 Handshake, 11 Retry.
    for first in [0xd0u8, 0xe0, 0xf0] {
        let mut other = datagram(&V1_INITIAL_HEAD, 1200);
        other[0] = first;
        no("v1 packet that is not Initial", other);
    }
    // In v2 the type bits 00 are Retry, 10 0-RTT, 11 Handshake.
    for first in [0xc7u8, 0xe7, 0xf7] {
        let mut other = datagram(&V2_INITIAL_HEAD, 1200);
        other[0] = first;
        no("v2 packet that is not Initial", other);
    }
    // The v1 Initial type bits under the v2 version number and the other way round.
    let mut mixed = datagram(&V2_INITIAL_HEAD, 1200);
    mixed[0] = V1_INITIAL_HEAD[0];
    no("v2 with v1 type bits", mixed);
    let mut mixed = datagram(&V1_INITIAL_HEAD, 1200);
    mixed[0] = V2_INITIAL_HEAD[0];
    no("v1 with v2 type bits", mixed);

    for version in [
        0x0000_0000u32,
        0xff00_001d,
        0x5130_3530,
        0x0000_0002,
        0x4275_6401,
    ] {
        let head = initial(0xc0, version, &[7; 8], &[], &[], 1182);
        no("version that is neither v1 nor v2", datagram(&head, 1200));
    }

    let mut long_dcid = datagram(&V1_INITIAL_HEAD, 1200);
    long_dcid[5] = 21;
    no("destination connection id of 21 bytes", long_dcid);
    let mut head = initial(0xc0, QUIC_V1, &[7; 8], &[], &[], 1182);
    head[14] = 21;
    no("source connection id of 21 bytes", datagram(&head, 1200));

    // A token length that runs past the datagram (two-byte varint 0x7fff).
    let mut head = vec![0xc0];
    head.extend_from_slice(&QUIC_V1.to_be_bytes());
    head.extend_from_slice(&[0x00, 0x00, 0x7f, 0xff]);
    no("token longer than the datagram", datagram(&head, 1200));

    let head = initial(0xc0, QUIC_V1, &[7; 8], &[], &[], 1183);
    no("Length one past the end", datagram(&head, 1200));
    let head = initial(0xc0, QUIC_V1, &[7; 8], &[], &[], 17);
    no("Length too small for a packet", datagram(&head, 1200));

    // Truncated right after the version: nothing to parse.
    let mut truncated = vec![0xc0];
    truncated.extend_from_slice(&QUIC_V1.to_be_bytes());
    no("header ends after the version", truncated);

    // Random-looking data and a DNS-like packet.
    no("pattern", datagram(&[], 1400));
    no("zeros", vec![0u8; 1200]);
}

#[test]
fn long_header_bit() {
    assert!(is_long_header(&[0xc0]));
    assert!(is_long_header(&[0x80]));
    assert!(!is_long_header(&[0x40]));
    assert!(!is_long_header(&[]));
}

#[test]
fn policy_names_and_wire_values() {
    for policy in [QuicPolicy::Auto, QuicPolicy::Block, QuicPolicy::Tunnel] {
        assert_eq!(policy.to_string().parse::<QuicPolicy>().unwrap(), policy);
        assert_eq!(QuicPolicy::from_wire(policy.to_wire()), Some(policy));
    }
    assert!("stream".parse::<QuicPolicy>().is_err());
    assert_eq!(QuicPolicy::from_wire(3), None);
    assert_eq!(QuicPolicy::default(), QuicPolicy::Auto);
}

#[test]
fn loss_gate_needs_samples() {
    let now = Instant::now();
    let mut gate = LossGate::new();
    // 49 packets, all lost: not enough to decide.
    assert!(!gate.update(49, 49, now));
    // The 50th packet completes the sample: 49 of 50 lost.
    assert!(gate.update(1, 0, now));
}

#[test]
fn loss_gate_enters_at_two_percent() {
    let now = Instant::now();
    let mut gate = LossGate::new();
    assert!(!gate.update(1000, 19, now), "1.9 % stays open");
    assert!(gate.update(1000, 20, now), "2 % blocks");
}

#[test]
fn loss_gate_holds_and_leaves_with_hysteresis() {
    let start = Instant::now();
    let mut gate = LossGate::new();
    assert!(gate.update(1000, 50, start));
    // Clean again, but inside the minimum hold.
    assert!(gate.update(1000, 0, start + Duration::from_secs(10)));
    assert!(gate.update(1000, 0, start + AUTO_MIN_HOLD - Duration::from_secs(1)));
    // Past the hold, but between the two thresholds: still blocking.
    assert!(gate.update(1000, 10, start + AUTO_MIN_HOLD + Duration::from_secs(1)));
    // An idle line (too few packets) changes nothing.
    assert!(gate.update(10, 0, start + AUTO_MIN_HOLD + Duration::from_secs(2)));
    // Past the hold and at the exit threshold: open. The 10 packets above count.
    assert!(!gate.update(990, 5, start + AUTO_MIN_HOLD + Duration::from_secs(3)));
    assert!(!gate.blocking());
    // And 1 % does not re-enter.
    assert!(!gate.update(1000, 10, start + AUTO_MIN_HOLD + Duration::from_secs(4)));
}
