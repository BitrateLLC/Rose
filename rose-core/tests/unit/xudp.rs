use super::*;
use crate::Address;
use std::io::Cursor;
use std::net::Ipv4Addr;

#[tokio::test]
async fn roundtrips_xudp_frames() {
    let frames = vec![
        Frame {
            session_id: 1,
            status: SessionStatus::New,
            option: OPTION_DATA,
            network: Some(Network::Udp),
            destination: Some(Destination::new(Address::Ipv4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
            global_id: Some([1, 2, 3, 4, 5, 6, 7, 8]),
            payload: b"query-1".to_vec(),
        },
        Frame {
            session_id: 1,
            status: SessionStatus::Keep,
            option: OPTION_DATA,
            network: Some(Network::Udp),
            destination: Some(Destination::domain("dns.google", 53)),
            global_id: None,
            payload: b"query-2".to_vec(),
        },
        Frame {
            session_id: 1,
            status: SessionStatus::Keep,
            option: OPTION_DATA,
            network: None,
            destination: None,
            global_id: None,
            payload: b"reuse-dest".to_vec(),
        },
        Frame {
            session_id: 0,
            status: SessionStatus::KeepAlive,
            option: 0,
            network: None,
            destination: None,
            global_id: None,
            payload: Vec::new(),
        },
        Frame {
            session_id: 1,
            status: SessionStatus::End,
            option: 0,
            network: None,
            destination: None,
            global_id: None,
            payload: Vec::new(),
        },
    ];

    let mut wire = Vec::new();
    for frame in &frames {
        write_frame(&mut wire, frame).await.unwrap();
    }

    let mut cursor = Cursor::new(wire);
    for expected in frames {
        let actual = read_frame(&mut cursor).await.unwrap().unwrap();
        assert_eq!(actual, expected);
    }
    assert_eq!(read_frame(&mut cursor).await.unwrap(), None);
}

#[tokio::test]
async fn rejects_invalid_xudp_frames() {
    let mut cursor = Cursor::new(vec![0x00, 0x03, 0, 1, 1]);
    assert!(matches!(
        read_frame(&mut cursor).await,
        Err(Error::InvalidXudpFrame)
    ));

    let mut cursor = Cursor::new(vec![0x00, 0x04, 0x00, 0x01, 0x09, 0x00]);
    assert!(matches!(
        read_frame(&mut cursor).await,
        Err(Error::UnsupportedXudpStatus(0x09))
    ));

    let mut cursor = Cursor::new(vec![0x00, 0x05, 0x00, 0x01, STATUS_NEW, 0x00, 0x09]);
    assert!(matches!(
        read_frame(&mut cursor).await,
        Err(Error::UnsupportedXudpNetwork(0x09))
    ));
}
