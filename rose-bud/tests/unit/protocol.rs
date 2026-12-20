use super::*;
use rose_core::Address;
use std::net::{Ipv4Addr, Ipv6Addr};

/// A hello as a client sends it: message type 1, then the fields: rx rate (4-byte
/// varint), features, table size.
const HELLO_BYTES: [u8; 15] = [
    0x01, 0x0d, // Hello, 13 bytes
    0x01, 0x04, 0x80, 0xbe, 0xbc, 0x20, // rx_rate = 12_500_000
    0x02, 0x01, 0x01, // features = 1
    0x03, 0x02, 0x41, 0x2c, // flow table = 300
];

#[test]
fn hello_bytes() {
    let hello = Hello {
        rx_rate: 12_500_000,
        features: FEATURE_UDP,
        flow_table_size: 300,
    };
    assert_eq!(Hello::decode(&HELLO_BYTES).unwrap(), hello);
}

#[test]
fn settings_bytes() {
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
}

#[test]
fn empty_and_foreign_blobs_decode_to_defaults() {
    assert_eq!(Hello::decode(&[]).unwrap(), Hello::default());
    // A settings message is not a hello.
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
fn truncated_tlvs_are_rejected() {
    for cut in 1..HELLO_BYTES.len() {
        assert!(Hello::decode(&HELLO_BYTES[..cut]).is_err(), "cut at {cut}");
    }
    // A field whose value is not exactly one varint.
    let mut fields = Vec::new();
    put_tlv(&mut fields, HELLO_RX_RATE, &[0x01, 0x02]);
    let mut bytes = Vec::new();
    put_tlv(&mut bytes, MSG_HELLO, &fields);
    assert!(Hello::decode(&bytes).is_err());
}

/// TCP requests as a client sends them, with what they ask for.
fn tcp_requests() -> Vec<(Vec<u8>, Destination)> {
    let v4 = vec![0x01, 0x01, 192, 0, 2, 7, 0x01, 0xbb, 0x00];
    let mut domain = vec![0x01, 0x03, 11];
    domain.extend_from_slice(b"example.org");
    domain.extend_from_slice(&[0x00, 0x50, 0x03, 0, 0, 0]);
    // Port, then the padding length as a two-byte varint, then the padding.
    let mut v6 = vec![0x01, 0x04];
    v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
    v6.extend_from_slice(&[0x20, 0xfb, 0x40, 100]);
    v6.resize(v6.len() + 100, 0);
    vec![
        (
            v4,
            Destination::new(Address::Ipv4(Ipv4Addr::new(192, 0, 2, 7)), 443),
        ),
        (domain, Destination::domain("example.org", 80)),
        (
            v6,
            Destination::new(Address::Ipv6(Ipv6Addr::LOCALHOST), 8443),
        ),
    ]
}

#[tokio::test]
async fn tcp_request_is_followed_directly_by_data() {
    for (mut wire, destination) in tcp_requests() {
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
    for (wire, _) in tcp_requests() {
        for cut in 0..wire.len() {
            let mut reader = &wire[..cut];
            assert!(read_tcp_request(&mut reader).await.is_err(), "cut at {cut}");
        }
    }
}

#[test]
fn tcp_response_bytes() {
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
    ] {
        let wire = encode_tcp_response(status, 70);
        assert_eq!(wire[..3], [status.to_wire(), 0x40, 70]);
        assert_eq!(wire.len(), 3 + 70);
    }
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

/// Padding never exceeds what a message may carry (`MAX_PADDING`), and `u16::MAX`
/// used to overflow.
#[test]
fn random_padding_never_exceeds_what_a_request_may_carry() {
    for max in [4096, 4097, 40_000, u16::MAX] {
        let mut largest = 0;
        for _ in 0..2000 {
            let padding = random_padding(max);
            assert!(
                padding as u64 <= MAX_PADDING,
                "{padding} for a limit of {max}"
            );
            largest = largest.max(padding);
        }
        // The whole range is used, not a part of it.
        assert!(
            largest > 3000,
            "largest padding {largest} for a limit of {max}"
        );
    }
}
