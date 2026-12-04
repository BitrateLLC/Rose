use super::*;
use rose_core::Address;
use std::net::{Ipv4Addr, Ipv6Addr};

#[test]
fn hello_round_trip_and_bytes() {
    let hello = Hello {
        rx_rate: 12_500_000,
        features: FEATURE_UDP,
        flow_table_size: 300,
    };
    let bytes = hello.encode();
    // Message type 1, then the fields: rx rate (4-byte varint), features, table size.
    assert_eq!(
        bytes,
        [
            0x01, 0x0d, // Hello, 13 bytes
            0x01, 0x04, 0x80, 0xbe, 0xbc, 0x20, // rx_rate = 12_500_000
            0x02, 0x01, 0x01, // features = 1
            0x03, 0x02, 0x41, 0x2c, // flow table = 300
        ]
    );
    assert_eq!(Hello::decode(&bytes).unwrap(), hello);
}

#[test]
fn settings_round_trip_and_bytes() {
    let settings = Settings {
        udp: false,
        rx_rate: 0,
        flow_table_size: 16,
        quic: QuicPolicy::Block,
    };
    let bytes = settings.encode();
    assert_eq!(
        bytes,
        [
            0x02, 0x0c, // Settings, 12 bytes
            0x01, 0x01, 0x00, // udp = false
            0x02, 0x01, 0x00, // rx_rate = 0 (auto)
            0x03, 0x01, 0x10, // flow table = 16
            0x04, 0x01, 0x01, // quic advice = block
        ]
    );
    assert_eq!(Settings::decode(&bytes).unwrap(), settings);
    for quic in [QuicPolicy::Auto, QuicPolicy::Block, QuicPolicy::Tunnel] {
        let settings = Settings {
            udp: true,
            rx_rate: u64::from(u32::MAX) + 7,
            flow_table_size: MAX_FLOW_TABLE_SIZE,
            quic,
        };
        assert_eq!(Settings::decode(&settings.encode()).unwrap(), settings);
    }
}

#[test]
fn empty_and_foreign_blobs_decode_to_defaults() {
    assert_eq!(Hello::decode(&[]).unwrap(), Hello::default());
    assert_eq!(Settings::decode(&[]).unwrap(), Settings::default());
    // A settings message is not a hello and the other way round.
    assert_eq!(
        Hello::decode(&Settings::default().encode()).unwrap(),
        Hello::default()
    );
}

#[test]
fn unknown_messages_and_fields_are_skipped() {
    let hello = Hello {
        rx_rate: 99,
        features: FEATURE_UDP | 1 << 40,
        flow_table_size: 5,
    };
    // An unknown message in front, an unknown field inside, an unknown message behind.
    let mut fields = Vec::new();
    put_tlv(&mut fields, 0x3f, b"future");
    put_tlv_varint(&mut fields, HELLO_FEATURES, hello.features);
    put_tlv_varint(&mut fields, HELLO_RX_RATE, hello.rx_rate);
    put_tlv(&mut fields, 0x4321, &[]);
    put_tlv_varint(&mut fields, HELLO_FLOW_TABLE, 5);
    let mut bytes = Vec::new();
    put_tlv(&mut bytes, 0x99, &[1, 2, 3]);
    put_tlv(&mut bytes, MSG_HELLO, &fields);
    put_tlv(&mut bytes, 0x77, &[]);
    assert_eq!(Hello::decode(&bytes).unwrap(), hello);
}

#[test]
fn unknown_quic_advice_is_no_advice() {
    let mut fields = Vec::new();
    put_tlv(&mut fields, SETTINGS_QUIC, &[9]);
    let mut bytes = Vec::new();
    put_tlv(&mut bytes, MSG_SETTINGS, &fields);
    assert_eq!(Settings::decode(&bytes).unwrap().quic, QuicPolicy::Auto);
}

#[test]
fn oversized_flow_table_is_clamped() {
    let mut fields = Vec::new();
    put_tlv_varint(&mut fields, SETTINGS_FLOW_TABLE, 1 << 40);
    let mut bytes = Vec::new();
    put_tlv(&mut bytes, MSG_SETTINGS, &fields);
    assert_eq!(
        Settings::decode(&bytes).unwrap().flow_table_size,
        MAX_FLOW_TABLE_SIZE
    );
}

#[test]
fn truncated_tlvs_are_rejected() {
    let bytes = Hello::default().encode();
    for cut in 1..bytes.len() {
        assert!(Hello::decode(&bytes[..cut]).is_err(), "cut at {cut}");
    }
    // A field whose value is not exactly one varint.
    let mut fields = Vec::new();
    put_tlv(&mut fields, HELLO_RX_RATE, &[0x01, 0x02]);
    let mut bytes = Vec::new();
    put_tlv(&mut bytes, MSG_HELLO, &fields);
    assert!(Hello::decode(&bytes).is_err());
    let mut fields = Vec::new();
    put_tlv(&mut fields, SETTINGS_UDP, &[]);
    let mut bytes = Vec::new();
    put_tlv(&mut bytes, MSG_SETTINGS, &fields);
    assert!(Settings::decode(&bytes).is_err());
}

#[test]
fn tcp_request_bytes() {
    let mut out = Vec::new();
    let v4 = Destination::new(Address::Ipv4(Ipv4Addr::new(192, 0, 2, 7)), 443);
    encode_tcp_request(&v4, 0, &mut out).unwrap();
    assert_eq!(out, [0x01, 0x01, 192, 0, 2, 7, 0x01, 0xbb, 0x00]);

    let mut out = Vec::new();
    encode_tcp_request(&Destination::domain("example.org", 80), 3, &mut out).unwrap();
    let mut expected = vec![0x01, 0x03, 11];
    expected.extend_from_slice(b"example.org");
    expected.extend_from_slice(&[0x00, 0x50, 0x03, 0, 0, 0]);
    assert_eq!(out, expected);

    let mut out = Vec::new();
    let v6 = Destination::new(Address::Ipv6(Ipv6Addr::LOCALHOST), 8443);
    encode_tcp_request(&v6, 100, &mut out).unwrap();
    assert_eq!(out[..2], [0x01, 0x04]);
    assert_eq!(out[2..18], Ipv6Addr::LOCALHOST.octets());
    // Port, then the padding length as a two-byte varint, then the padding.
    assert_eq!(out[18..22], [0x20, 0xfb, 0x40, 100]);
    assert_eq!(out.len(), 22 + 100);
    assert!(out[22..].iter().all(|b| *b == 0));
}

#[tokio::test]
async fn tcp_request_is_followed_directly_by_data() {
    for (destination, padding) in [
        (
            Destination::new(Address::Ipv4(Ipv4Addr::LOCALHOST), 1),
            0usize,
        ),
        (Destination::domain("a.example", 65535), 63),
        (Destination::new(Address::Ipv6(Ipv6Addr::LOCALHOST), 22), 64),
        (Destination::domain("b.example", 5), MAX_PADDING as usize),
    ] {
        let mut wire = Vec::new();
        encode_tcp_request(&destination, padding, &mut wire).unwrap();
        wire.extend_from_slice(b"payload");
        let mut reader = &wire[..];
        assert_eq!(read_tcp_request(&mut reader).await.unwrap(), destination);
        assert_eq!(reader, b"payload");
    }
}

#[tokio::test]
async fn malformed_tcp_requests_are_rejected() {
    // Unknown command.
    let mut reader = &[0x02u8, 0x01, 1, 2, 3, 4, 0, 80, 0][..];
    assert!(matches!(
        read_tcp_request(&mut reader).await,
        Err(Error::Protocol(_))
    ));
    // Unknown address type.
    let mut reader = &[0x01u8, 0x09, 1, 2, 3, 4, 0, 80, 0][..];
    assert!(read_tcp_request(&mut reader).await.is_err());
    // Padding longer than allowed (4097 as a two-byte varint).
    let mut reader = &[0x01u8, 0x01, 1, 2, 3, 4, 0, 80, 0x50, 0x01][..];
    assert!(matches!(
        read_tcp_request(&mut reader).await,
        Err(Error::Protocol(_))
    ));
    // Truncated in every position.
    let mut wire = Vec::new();
    encode_tcp_request(&Destination::domain("example.org", 80), 5, &mut wire).unwrap();
    for cut in 0..wire.len() {
        let mut reader = &wire[..cut];
        assert!(read_tcp_request(&mut reader).await.is_err(), "cut at {cut}");
    }
    assert!(
        encode_tcp_request(
            &Destination::domain("example.org", 80),
            MAX_PADDING as usize + 1,
            &mut Vec::new()
        )
        .is_err()
    );
    assert!(encode_tcp_request(&Destination::domain("", 80), 0, &mut Vec::new()).is_err());
}

#[tokio::test]
async fn tcp_response_bytes_and_parsing() {
    assert_eq!(encode_tcp_response(Status::Ok, 0), [0x00, 0x00]);
    assert_eq!(encode_tcp_response(Status::Refused, 2), [0x02, 0x02, 0, 0]);
    for status in [
        Status::Ok,
        Status::Failed,
        Status::Refused,
        Status::Unreachable,
        Status::TimedOut,
        Status::Denied,
        Status::BadRequest,
        Status::Other(0xee),
    ] {
        assert_eq!(Status::from_wire(status.to_wire()), status);
        let mut wire = encode_tcp_response(status, 70);
        wire.extend_from_slice(b"data");
        let mut reader = &wire[..];
        assert_eq!(read_tcp_response(&mut reader).await.unwrap(), status);
        assert_eq!(reader, b"data");
    }
    let mut reader = &[0x00u8][..];
    assert!(read_tcp_response(&mut reader).await.is_err());
}

#[test]
fn dial_errors_map_to_statuses() {
    let io = |kind| rose_core::Error::Io(io::Error::from(kind));
    assert_eq!(
        Status::from_dial_error(&io(io::ErrorKind::ConnectionRefused)),
        Status::Refused
    );
    assert_eq!(
        Status::from_dial_error(&io(io::ErrorKind::TimedOut)),
        Status::TimedOut
    );
    assert_eq!(
        Status::from_dial_error(&io(io::ErrorKind::HostUnreachable)),
        Status::Unreachable
    );
    assert_eq!(
        Status::from_dial_error(&rose_core::Error::PolicyDenied("no".into())),
        Status::Denied
    );
    assert_eq!(
        Status::from_dial_error(&rose_core::Error::InvalidEndpoint("x".into())),
        Status::Unreachable
    );
    assert_eq!(
        Status::Refused.io_error_kind(),
        io::ErrorKind::ConnectionRefused
    );
}

#[test]
fn random_padding_stays_in_range() {
    assert_eq!(random_padding(0), 0);
    let mut seen_nonzero = false;
    for _ in 0..200 {
        let padding = random_padding(7);
        assert!(padding <= 7);
        seen_nonzero |= padding != 0;
    }
    assert!(seen_nonzero);
}

/// A limit above what a request may carry used to make every request fail
/// (`encode_tcp_request` refuses more than `MAX_PADDING`), and `u16::MAX` overflowed.
#[test]
fn random_padding_never_exceeds_what_a_request_may_carry() {
    let destination = Destination::new(Address::Domain("example.com".into()), 443);
    for max in [4096, 4097, 40_000, u16::MAX] {
        let mut largest = 0;
        for _ in 0..2000 {
            let padding = random_padding(max);
            assert!(
                padding as u64 <= MAX_PADDING,
                "{padding} for a limit of {max}"
            );
            largest = largest.max(padding);
            encode_tcp_request(&destination, padding, &mut Vec::new()).unwrap();
        }
        // The whole range is used, not a part of it.
        assert!(
            largest > 3000,
            "largest padding {largest} for a limit of {max}"
        );
    }
}
