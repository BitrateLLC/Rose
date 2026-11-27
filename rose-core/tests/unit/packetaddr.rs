use super::*;

#[test]
fn roundtrips_ipv4_and_ipv6_packetaddr() {
    let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);
    let mut out = Vec::new();
    encode_packet(v4, b"dns-query", &mut out);
    assert_eq!(
        out,
        [
            &[ADDR_TYPE_IPV4, 8, 8, 8, 8, 0, 53][..],
            &b"dns-query"[..]
        ]
        .concat()
    );
    let (decoded_addr, payload) = decode_packet(&out).unwrap();
    assert_eq!(decoded_addr, v4);
    assert_eq!(payload, b"dns-query");

    let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 5353);
    out.clear();
    encode_packet(v6, b"hello", &mut out);
    assert_eq!(out[0], ADDR_TYPE_IPV6);
    let (decoded_addr, payload) = decode_packet(&out).unwrap();
    assert_eq!(decoded_addr, v6);
    assert_eq!(payload, b"hello");
}

#[test]
fn canonicalizes_ipv4_mapped_ipv6_packetaddr() {
    let mapped = SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped()),
        9999,
    );
    let mut out = Vec::new();
    encode_packet(mapped, b"ok", &mut out);
    assert_eq!(out[0], ADDR_TYPE_IPV4);
    let (decoded, payload) = decode_packet(&out).unwrap();
    assert_eq!(decoded, "127.0.0.1:9999".parse::<SocketAddr>().unwrap());
    assert_eq!(payload, b"ok");
}

#[test]
fn rejects_malformed_packetaddr() {
    assert!(matches!(decode_packet(&[]), Err(Error::InvalidPacketAddr)));
    assert!(matches!(
        decode_packet(&[ADDR_TYPE_IPV4, 1, 2, 3]),
        Err(Error::InvalidPacketAddr)
    ));
    assert!(matches!(
        decode_packet(&[0x03, 1, 2, 3, 4, 0, 53]),
        Err(Error::InvalidAddressType(0x03))
    ));
}
