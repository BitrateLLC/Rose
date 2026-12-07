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

struct VecReader(std::collections::VecDeque<Vec<u8>>);

impl PacketReader for VecReader {
    async fn read_packet(&mut self) -> Result<Option<Vec<u8>>> {
        Ok(self.0.pop_front())
    }
}

struct ChanWriter(tokio::sync::mpsc::UnboundedSender<Vec<u8>>);

impl PacketWriter for ChanWriter {
    async fn write_packet(&mut self, packet: &[u8]) -> Result<()> {
        let _ = self.0.send(packet.to_vec());
        Ok(())
    }
}

async fn delayed_udp_echo(delay: std::time::Duration) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            tokio::time::sleep(delay).await;
            let _ = sock.send_to(&buf[..n], from).await;
        }
    });
    addr
}

/// A reply that arrives shortly after the client's uplink hit EOF (e.g. the answer to a
/// final DNS query) must still be delivered; the relay then ends on its own.
#[tokio::test]
async fn replies_after_uplink_eof_are_still_relayed() {
    let delay = std::time::Duration::from_millis(300);
    let ctx = SessionContext::default();
    let dialer = crate::DefaultDialer::new(None);

    // packetaddr (Full-Cone) relay.
    let echo = delayed_udp_echo(delay).await;
    let mut pkt = Vec::new();
    encode_packet(echo, b"last-query", &mut pkt);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let reader = VecReader([pkt].into());
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        relay(4096, &ctx, &dialer, reader, ChanWriter(tx)),
    )
    .await
    .expect("relay did not end after the downlink grace")
    .unwrap();
    let got = rx.try_recv().expect("late reply dropped");
    let (src, payload) = decode_packet(&got).unwrap();
    assert_eq!((src, payload), (echo, &b"last-query"[..]));

    // Single fixed destination relay.
    let echo = delayed_udp_echo(delay).await;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let reader = VecReader([b"one".to_vec()].into());
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        crate::udp::relay_single_destination(
            &crate::Destination::from(echo),
            4096,
            &ctx,
            &dialer,
            reader,
            ChanWriter(tx),
        ),
    )
    .await
    .expect("relay did not end after the downlink grace")
    .unwrap();
    assert_eq!(rx.try_recv().expect("late reply dropped"), b"one");
}

#[tokio::test]
async fn udp_session_timer_expires_on_idle_and_after_grace() {
    use crate::udp::UdpSessionTimer;
    use std::time::Duration;
    let ms = Duration::from_millis;
    let timer = UdpSessionTimer::new(ms(300), ms(100));
    let start = tokio::time::Instant::now();
    timer.expired().await;
    assert!(start.elapsed() >= ms(300));

    // Activity keeps the session alive; after uplink EOF only the grace remains.
    let timer = UdpSessionTimer::new(ms(300), ms(100));
    let start = tokio::time::Instant::now();
    tokio::join!(timer.expired(), async {
        for _ in 0..4 {
            tokio::time::sleep(ms(100)).await;
            timer.touch();
        }
        timer.finish_uplink();
    });
    let took = start.elapsed();
    assert!(took >= ms(500) && took < ms(700), "{took:?}");

    // The grace period never outlives a shorter idle timeout.
    let timer = UdpSessionTimer::new(ms(120), ms(2000));
    let start = tokio::time::Instant::now();
    timer.finish_uplink();
    timer.expired().await;
    assert!(start.elapsed() < ms(500));
}
