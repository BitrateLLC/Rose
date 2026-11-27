use super::*;
use std::io::Cursor;
use std::net::Ipv4Addr;

#[test]
fn hashes_password_with_sha224_lowercase_hex() {
    // Known SHA-224("password") vector
    assert_eq!(
        std::str::from_utf8(&hash_password("password")).unwrap(),
        "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01"
    );
    assert_eq!(hash_password("secret").len(), PASSWORD_HASH_LEN);
}

#[tokio::test]
async fn parses_request_after_hash_and_udp_packets() {
    let dest = Destination::domain("example.com", 443);
    let mut wire = vec![COMMAND_TCP];
    encode_socks5_destination(&dest, &mut wire).unwrap();
    wire.extend_from_slice(b"\r\nearly");

    let mut cursor = Cursor::new(wire);
    let req = read_request_after_hash(&mut cursor).await.unwrap();
    assert_eq!(req.command, Command::Tcp);
    assert_eq!(req.destination, dest);
    let mut tail = Vec::new();
    cursor.read_to_end(&mut tail).await.unwrap();
    assert_eq!(tail, b"early");

    // UDP packet roundtrip
    let udp_dest = Destination::new(rose_core::Address::Ipv4(Ipv4Addr::new(8, 8, 8, 8)), 53);
    let mut udp_wire = Vec::new();
    write_udp_packet(&mut udp_wire, &udp_dest, b"dns-query")
        .await
        .unwrap();
    let mut udp_cursor = Cursor::new(udp_wire);
    let (got_dest, got_payload) = read_udp_packet(&mut udp_cursor).await.unwrap().unwrap();
    assert_eq!(got_dest, udp_dest);
    assert_eq!(got_payload, b"dns-query");
    assert_eq!(read_udp_packet(&mut udp_cursor).await.unwrap(), None);
}
