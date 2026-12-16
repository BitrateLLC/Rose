use super::*;
use std::io::Cursor;

#[tokio::test]
async fn roundtrips_v2ray_destinations() {
    let cases = [
        Destination::new(Address::Ipv4(Ipv4Addr::new(1, 1, 1, 1)), 53),
        Destination::domain("example.com", 443),
        Destination::new(
            Address::Ipv6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
            853,
        ),
    ];

    for dest in cases {
        let mut wire = Vec::new();
        write_v2ray_destination(&mut wire, &dest).await.unwrap();
        assert_eq!(wire.len(), dest.v2ray_encoded_len().unwrap());

        let (decoded_slice, tail) = decode_v2ray_destination(&wire).unwrap();
        assert_eq!(decoded_slice, dest);
        assert!(tail.is_empty());

        let mut cursor = Cursor::new(&wire);
        let decoded_reader = read_v2ray_destination(&mut cursor).await.unwrap();
        assert_eq!(decoded_reader, dest);
    }
}

#[test]
fn verifies_v2ray_port_first_wire_layout() {
    let dest = Destination::domain("a.b", 0x01bb);
    let mut wire = Vec::new();
    encode_v2ray_destination(&dest, &mut wire).unwrap();
    assert_eq!(wire, vec![0x01, 0xbb, ADDR_TYPE_DOMAIN, 3, b'a', b'.', b'b']);
}

#[test]
fn rejects_invalid_addresses() {
    assert!(matches!(
        decode_v2ray_destination(&[0x00, 0x50, 0x09]),
        Err(Error::InvalidAddressType(0x09))
    ));
    assert!(matches!(
        decode_v2ray_destination(&[0x00, 0x50, ADDR_TYPE_DOMAIN, 0]),
        Err(Error::InvalidDomain)
    ));
    assert!(matches!(
        decode_v2ray_destination(&[0x00, 0x50, ADDR_TYPE_IPV4, 1, 2]),
        Err(Error::InvalidAddress)
    ));
}

#[test]
fn formats_endpoints_and_destinations() {
    assert_eq!(Endpoint::new("127.0.0.1", 1080).to_string(), "127.0.0.1:1080");
    assert_eq!(Endpoint::new("::1", 1080).to_string(), "[::1]:1080");
    assert_eq!(
        Destination::new(Address::Ipv6(Ipv6Addr::LOCALHOST), 443).to_string(),
        "[::1]:443"
    );
}

#[tokio::test]
async fn roundtrips_socks5_destinations() {
    let cases = [
        Destination::new(Address::Ipv4(Ipv4Addr::new(8, 8, 8, 8)), 53),
        Destination::domain("trojan.example.com", 443),
        Destination::new(
            Address::Ipv6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
            8443,
        ),
    ];

    for dest in cases {
        let mut wire = Vec::new();
        write_socks5_destination(&mut wire, &dest).await.unwrap();
        let (decoded_slice, tail) = decode_socks5_destination(&wire).unwrap();
        assert_eq!(decoded_slice, dest);
        assert!(tail.is_empty());

        let mut cursor = Cursor::new(&wire);
        let decoded_reader = read_socks5_destination(&mut cursor).await.unwrap();
        assert_eq!(decoded_reader, dest);
    }

    let mut wire = Vec::new();
    encode_socks5_destination(&Destination::domain("a.b", 0x01bb), &mut wire).unwrap();
    assert_eq!(wire, vec![SOCKS5_ATYP_DOMAIN, 3, b'a', b'.', b'b', 0x01, 0xbb]);

    assert!(matches!(
        decode_socks5_destination(&[0x02, 1, 2, 3, 4, 0, 80]),
        Err(Error::InvalidAddressType(0x02))
    ));
    assert!(matches!(
        decode_socks5_destination(&[SOCKS5_ATYP_DOMAIN, 0, 0, 80]),
        Err(Error::InvalidDomain)
    ));
}

#[test]
fn numeric_hosts_resolve_like_getaddrinfo() {
    let v4 = |s: &str| numeric_host_ip(s).map(|ip| ip.to_string());
    assert_eq!(v4("127.0.0.1").as_deref(), Some("127.0.0.1"));
    assert_eq!(v4("127.1").as_deref(), Some("127.0.0.1"));
    assert_eq!(v4("2130706433").as_deref(), Some("127.0.0.1"));
    assert_eq!(v4("0x7f000001").as_deref(), Some("127.0.0.1"));
    assert_eq!(v4("0177.0.0.1").as_deref(), Some("127.0.0.1"));
    assert_eq!(v4("0x7f.1").as_deref(), Some("127.0.0.1"));
    assert_eq!(v4("10.1.2").as_deref(), Some("10.1.0.2"));
    assert_eq!(v4("[::1]").as_deref(), Some("::1"));
    assert_eq!(v4("::1%lo").as_deref(), Some("::1"));
    assert_eq!(v4("fe80::1%eth0").as_deref(), Some("fe80::1"));

    for name in ["example.com", "1.2.3.4.5", "256.0.0.1", "08.0.0.1", "1..2", "", "1.2.3.", "::1%", "4294967296"] {
        assert_eq!(numeric_host_ip(name), None, "{name}");
    }
}
