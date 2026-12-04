//! What an observer sees: no version field, no constant bytes, and every datagram long
//! enough for the mask. The captures are opened with a mask implementation written from
//! the specification, independent of the crate's own.

mod common;

use bytes::Bytes;
use common::spec::Kind;
use common::*;
use rose_bud::{BudCipher, BudConnector};
use std::collections::HashSet;

const CONNECTIONS: usize = 50;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wire_image() {
    let server = EchoServer::start();
    let mask_key = spec::mask_key(server.public_key.as_bytes());
    let version = rose_bud::BUD_VERSION.to_be_bytes();
    assert_eq!(rose_bud::BUD_VERSION, spec::VERSION);

    let mut first_client = Vec::new();
    let mut first_server = Vec::new();
    let mut all = Vec::new();
    for i in 0..CONNECTIONS {
        let relay = Relay::transparent(server.addr).await;
        let mut config = server.client_config(relay.addr);
        config.cipher = if i % 2 == 0 {
            BudCipher::Aes128Gcm
        } else {
            BudCipher::ChaCha20Poly1305
        };
        config.client_hello = pattern(i * 3, i as u8);
        let connecting = BudConnector::connect(config).await.expect("connect");
        let request = pattern(100 + i * 13, i as u8);
        let (mut send, mut recv) = connecting.connection().open_bi().await.expect("open");
        send.write_all(&request).await.expect("write");
        send.finish().expect("finish");
        let client = within("handshake", connecting.established())
            .await
            .expect("handshake");
        let response = within("response", recv.read_to_end(1 << 20))
            .await
            .expect("read");
        assert_eq!(response, request);

        // A bulk transfer (full-sized packets and bare acknowledgements) and a datagram.
        let data = pattern(20_000, i as u8);
        assert_eq!(echo(&client.connection, &data).await, data);
        let datagram = Bytes::from(pattern(1 + i, 0));
        client
            .connection
            .send_datagram(datagram.clone())
            .expect("send datagram");
        let back = within("datagram", client.connection.read_datagram())
            .await
            .expect("read datagram");
        assert_eq!(back, datagram);

        client.connection.close(0u32.into(), b"done");
        within("drain", client.endpoint().wait_idle()).await;

        let seen = relay.seen();
        first_client.push(relay.datagrams(Dir::ToServer)[0].clone());
        first_server.push(relay.datagrams(Dir::ToClient)[0].clone());
        all.extend(seen);
    }
    assert!(all.len() > CONNECTIONS * 10);

    // 1. The version number never shows: not where a QUIC long header has it, not near
    //    the start of any datagram, and at no offset at all in the datagrams of the
    //    handshake (those with long headers, where coalesced packets would each carry
    //    it in the clear without the mask).
    for seen in &all {
        let (is_long, _) = spec::unmask(&mask_key, &seen.data).expect("unmask");
        let scope = if is_long {
            &seen.data[..]
        } else {
            &seen.data[..seen.data.len().min(64)]
        };
        assert!(
            !scope.windows(4).any(|w| w == version),
            "version bytes visible in a {:?} datagram",
            seen.dir
        );
    }

    // 2. Every datagram unmasks to well-formed packets of this protocol, and respects
    //    the length minimums of the mask.
    let (mut long, mut short) = (0, 0);
    let mut small_lengths = HashSet::new();
    for seen in &all {
        assert!(seen.data.len() >= rose_bud::MIN_SHORT_DATAGRAM);
        let (is_long, plain) =
            spec::unmask(&mask_key, &seen.data).expect("datagram long enough to unmask");
        // `packets` asserts the fixed bit, the version, and the absence of Retry packets
        // and tokens.
        let packets = spec::packets(&plain);
        if is_long {
            long += 1;
            assert!(seen.data.len() >= rose_bud::MIN_LONG_DATAGRAM);
        } else {
            short += 1;
            assert_eq!(packets.len(), 1);
            if seen.data.len() < 100 {
                small_lengths.insert(seen.data.len());
            }
        }
        for packet in &packets {
            match (seen.dir, packet.kind) {
                (_, Kind::Short) => {}
                // The client addresses the server by its own 16 random bytes at first,
                // by an 8-byte id the server chose afterwards, and has no id itself.
                (Dir::ToServer, Kind::Initial | Kind::Handshake) => {
                    assert!(matches!(packet.dcid_len, 8 | 16));
                    assert_eq!(packet.scid_len, 0);
                }
                (Dir::ToServer, Kind::ZeroRtt) => {
                    assert_eq!((packet.dcid_len, packet.scid_len), (16, 0));
                }
                (Dir::ToClient, Kind::Initial | Kind::Handshake) => {
                    assert_eq!((packet.dcid_len, packet.scid_len), (0, 8));
                }
                (dir, kind) => panic!("unexpected {kind:?} packet {dir:?}"),
            }
        }
        if seen.dir == Dir::ToServer && seen.index == 0 {
            assert!(seen.data.len() >= 1200);
            assert_eq!(packets[0].kind, Kind::Initial);
            assert_eq!(packets[0].dcid_len, 16);
            // The early request rides along with the handshake message.
            assert!(packets.iter().any(|p| p.kind == Kind::ZeroRtt));
        }
    }
    assert!(long >= CONNECTIONS * 3, "long-header datagrams: {long}");
    assert!(short >= CONNECTIONS * 10, "short-header datagrams: {short}");
    // Small packets (bare acknowledgements and the like) do not share one length.
    assert!(
        small_lengths.len() >= 8,
        "small datagram lengths: {small_lengths:?}"
    );

    // 3. No constant leading bytes: across connections, every one of the first 24 byte
    //    positions of the first datagram in each direction takes many values, and every
    //    one of the first 64 bits is set about half of the time.
    for (name, samples) in [("client", &first_client), ("server", &first_server)] {
        assert_eq!(samples.len(), CONNECTIONS);
        for position in 0..24 {
            let distinct: HashSet<u8> = samples.iter().map(|d| d[position]).collect();
            assert!(
                distinct.len() >= 20,
                "{name} first datagram, byte {position}: only {} distinct values",
                distinct.len()
            );
        }
        for bit in 0..64 {
            let ones = samples
                .iter()
                .filter(|d| d[bit / 8] & (0x80 >> (bit % 8)) != 0)
                .count();
            assert!(
                (8..=42).contains(&ones),
                "{name} first datagram, bit {bit}: set in {ones} of {CONNECTIONS}"
            );
        }
    }
    // The same over every datagram of the capture, for the first byte (where QUIC has
    // its header form and fixed bits).
    for dir in [Dir::ToServer, Dir::ToClient] {
        let datagrams: Vec<&Vec<u8>> = all
            .iter()
            .filter(|s| s.dir == dir)
            .map(|s| &s.data)
            .collect();
        let distinct: HashSet<u8> = datagrams.iter().map(|d| d[0]).collect();
        assert!(
            distinct.len() >= 128,
            "{dir:?}: first byte takes {} values",
            distinct.len()
        );
        for bit in 0..8 {
            let ones = datagrams
                .iter()
                .filter(|d| d[0] & (0x80 >> bit) != 0)
                .count();
            let share = ones as f64 / datagrams.len() as f64;
            assert!(
                (0.35..=0.65).contains(&share),
                "{dir:?}: bit {bit} of the first byte is set in {share:.2} of {} datagrams",
                datagrams.len()
            );
        }
    }

    let stats = server.listener.stats();
    assert_eq!(stats.datagrams_unmaskable, 0);
    assert_eq!(stats.flights_accepted as usize, CONNECTIONS);
}
