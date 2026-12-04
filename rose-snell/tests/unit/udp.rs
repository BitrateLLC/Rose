use super::*;
use crate::{BoxFuture, Dialer, SessionContext};
use rose_core::DefaultDialer;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::mpsc;

const TIMEOUT: Duration = Duration::from_secs(3);

fn request(address: SocketAddr, data: &[u8]) -> Vec<u8> {
    let mut record = vec![FORWARD, 0];
    encode_source(address, &mut record);
    record.extend_from_slice(data);
    record
}

fn empty_context() -> SessionContext {
    SessionContext {
        peer: None,
        user: None,
    }
}

struct ChannelInbound {
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
}

impl InboundRecords for ChannelInbound {
    async fn next_record(&mut self) -> Result<Option<Vec<u8>>> {
        Ok(self.rx.recv().await)
    }
    fn transport_ended(&self) -> bool {
        false
    }
    fn logical_eof(&self) -> bool {
        false
    }
    fn next_tunnel(&mut self) {}
}

struct ChannelOutbound {
    tx: mpsc::UnboundedSender<Vec<u8>>,
}

impl OutboundRecords for ChannelOutbound {
    async fn send_record(&mut self, payload: &[u8]) -> Result<()> {
        self.tx
            .send(payload.to_vec())
            .map_err(|_| io::Error::other("channel closed"))?;
        Ok(())
    }
    async fn send_stream(&mut self, payload: &[u8]) -> Result<()> {
        self.send_record(payload).await
    }
    async fn shutdown(&mut self) -> Result<()> {
        Ok(())
    }
}

struct FailingOutbound;

impl OutboundRecords for FailingOutbound {
    async fn send_record(&mut self, _payload: &[u8]) -> Result<()> {
        Err(Error::InvalidRecord)
    }
    async fn send_stream(&mut self, _payload: &[u8]) -> Result<()> {
        Err(Error::InvalidRecord)
    }
    async fn shutdown(&mut self) -> Result<()> {
        Ok(())
    }
}

#[test]
fn parses_and_encodes_wire_addresses() {
    let domain = b"\x01\x03dns\x00\x35query";
    assert_eq!(
        parse_request(domain, 100, false).unwrap(),
        Some((Destination::Host("dns", 53), &b"query"[..]))
    );
    let v4 = b"\x01\x00\x04\x7f\x00\x00\x01\x1f\x90";
    assert_eq!(
        parse_request(v4, 100, false).unwrap(),
        Some((
            Destination::Literal("127.0.0.1:8080".parse().unwrap()),
            &b""[..]
        ))
    );
    let v6 =
        b"\x01\x00\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x35v6";
    assert_eq!(
        parse_request(v6, 100, true).unwrap(),
        Some((
            Destination::Literal("[::1]:53".parse().unwrap()),
            &b"v6"[..]
        ))
    );
    let mut source = Vec::new();
    encode_source("[::ffff:127.0.0.1]:8080".parse().unwrap(), &mut source);
    assert_eq!(source, v4[2..]);
    source.clear();
    encode_source("[::1]:53".parse().unwrap(), &mut source);
    assert_eq!(source, v6[2..v6.len() - 2]);
}

#[test]
fn handles_unknown_family_and_truncation() {
    let unknown = [FORWARD, 0, 0xff];
    // v5 drops unknown address family; v6 rejects it.
    assert!(parse_request(&unknown, 100, false).unwrap().is_none());
    assert!(matches!(
        parse_request(&unknown, 100, true),
        Err(Error::InvalidRequest)
    ));
    for truncated in [
        &[][..],
        &[FORWARD],
        &[FORWARD, 0],
        &[FORWARD, 0, IPV4, 127],
        &[FORWARD, 2, b'x'],
    ] {
        assert!(matches!(
            parse_request(truncated, 100, false),
            Err(Error::InvalidRequest)
        ));
    }
    assert!(matches!(
        parse_request(&[0xff], 100, false),
        Err(Error::UnsupportedCommand(0xff))
    ));
    assert!(matches!(
        parse_request(&[0; 101], 100, false),
        Err(Error::PayloadTooLarge(101))
    ));
}

#[tokio::test]
async fn full_cone_nat_reuses_source_port_and_accepts_other_sources() {
    let target1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr1 = target1.local_addr().unwrap();
    let addr2 = target2.local_addr().unwrap();

    // Use a portable max_record cap (1024 B) well below macOS's default net.inet.udp.maxdgram
    // (9216 B) so the oversized-datagram drop path is exercised reliably on all platforms.
    const TEST_MAX_RECORD: usize = 1024;
    let (input, requests) = mpsc::unbounded_channel();
    let (output, mut replies) = mpsc::unbounded_channel();
    let worker = tokio::spawn(async move {
        let dialer = DefaultDialer::new(None);
        let ctx = empty_context();
        relay(
            TEST_MAX_RECORD,
            false,
            &ctx,
            Arc::new(dialer),
            ChannelInbound { rx: requests },
            ChannelOutbound { tx: output },
        )
        .await
    });

    let mut data = [0; 64];
    input.send(request(addr1, b"one")).unwrap();
    let (length, source1) = tokio::time::timeout(TIMEOUT, target1.recv_from(&mut data))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&data[..length], b"one");

    // Different destination reuses the exact same local NAT port (Full-Cone NAT).
    input.send(request(addr2, b"two")).unwrap();
    let (length, source2) = tokio::time::timeout(TIMEOUT, target2.recv_from(&mut data))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&data[..length], b"two");
    assert_eq!(source1, source2);

    // Unsolicited third peer sending to the NAT port is forwarded with its own source addr.
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other_addr = other.local_addr().unwrap();
    other.send_to(b"from-other", source1).await.unwrap();
    let mut expected_other = request(other_addr, b"from-other");
    expected_other.drain(..2);
    assert_eq!(
        tokio::time::timeout(TIMEOUT, replies.recv())
            .await
            .unwrap()
            .unwrap(),
        expected_other
    );

    // Oversized datagram (7-byte header + TEST_MAX_RECORD > TEST_MAX_RECORD) is dropped without
    // killing the tunnel; next reply still arrives.
    target1
        .send_to(&vec![0; TEST_MAX_RECORD], source1)
        .await
        .unwrap();
    target1.send_to(b"reply", source1).await.unwrap();
    let mut expected_reply = request(addr1, b"reply");
    expected_reply.drain(..2);
    assert_eq!(
        tokio::time::timeout(TIMEOUT, replies.recv())
            .await
            .unwrap()
            .unwrap(),
        expected_reply
    );

    drop(input);
    worker.await.unwrap().unwrap();
}

#[tokio::test]
async fn udp_policy_filters_denied_destinations_only() {
    struct BlockingUdpDialer {
        blocked_port: u16,
    }
    impl Dialer for BlockingUdpDialer {
        fn connect_tcp<'a>(
            &'a self,
            _ctx: &'a SessionContext,
            _dst: &'a Endpoint,
        ) -> BoxFuture<'a, rose_core::Result<TcpStream>> {
            unreachable!()
        }
        fn resolve_udp<'a>(
            &'a self,
            ctx: &'a SessionContext,
            dst: &'a Endpoint,
        ) -> BoxFuture<'a, rose_core::Result<Vec<SocketAddr>>> {
            Box::pin(async move {
                if dst.port == self.blocked_port {
                    return Err(rose_core::Error::PolicyDenied(dst.to_string()));
                }
                DefaultDialer::new(None).resolve_udp(ctx, dst).await
            })
        }
    }

    let allowed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let blocked = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let allowed_addr = allowed.local_addr().unwrap();
    let blocked_addr = blocked.local_addr().unwrap();

    let (input, requests) = mpsc::unbounded_channel();
    let (output, mut replies) = mpsc::unbounded_channel();
    let worker = tokio::spawn(async move {
        let dialer = BlockingUdpDialer {
            blocked_port: blocked_addr.port(),
        };
        let ctx = empty_context();
        relay(
            crate::protocol::MAX_PAYLOAD_LEN,
            false,
            &ctx,
            Arc::new(dialer),
            ChannelInbound { rx: requests },
            ChannelOutbound { tx: output },
        )
        .await
    });

    input.send(request(blocked_addr, b"nope")).unwrap();
    input.send(request(allowed_addr, b"ok")).unwrap();
    let mut data = [0; 16];
    let (len, src) = tokio::time::timeout(TIMEOUT, allowed.recv_from(&mut data))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&data[..len], b"ok");
    assert!(
        tokio::time::timeout(Duration::from_millis(80), blocked.recv_from(&mut data))
            .await
            .is_err()
    );
    allowed.send_to(b"pong", src).await.unwrap();
    let mut expected = request(allowed_addr, b"pong");
    expected.drain(..2);
    assert_eq!(
        tokio::time::timeout(TIMEOUT, replies.recv())
            .await
            .unwrap()
            .unwrap(),
        expected
    );

    drop(input);
    worker.await.unwrap().unwrap();
}

#[tokio::test]
async fn write_failure_cancels_pending_record_reader() {
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = target.local_addr().unwrap();
    let (input, requests) = mpsc::unbounded_channel();
    input.send(request(address, b"ping")).unwrap();

    let worker = tokio::spawn(async move {
        let dialer = DefaultDialer::new(None);
        let ctx = empty_context();
        relay(
            u16::MAX as usize,
            false,
            &ctx,
            Arc::new(dialer),
            ChannelInbound { rx: requests },
            FailingOutbound,
        )
        .await
    });

    let (_, source) = tokio::time::timeout(TIMEOUT, target.recv_from(&mut [0; 4]))
        .await
        .unwrap()
        .unwrap();
    target.send_to(b"pong", source).await.unwrap();
    assert!(matches!(worker.await.unwrap(), Err(Error::InvalidRecord)));
    drop(input);
}
