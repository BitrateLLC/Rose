use super::*;
use quinn::udp::EcnCodepoint;
use std::time::Duration;

/// Admits everything except datagrams whose second byte (unmasked) is `0xee`.
struct RejectMarked;

impl Admission for RejectMarked {
    fn admit(&self, _shape: Shape, datagram: &[u8], _remote: SocketAddr) -> bool {
        datagram[1] != 0xee
    }
}

const KEY: [u8; 16] = [0x5c; 16];

fn socket() -> (Arc<BudSocket>, Arc<SocketCounters>) {
    let counters = Arc::new(SocketCounters::default());
    let socket = BudSocket::new(
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
        Mask::new(&KEY),
        Arc::new(RejectMarked),
        counters.clone(),
    )
    .unwrap();
    (Arc::new(socket), counters)
}

fn plain(len: usize, first: u8, second: u8) -> Vec<u8> {
    let mut out: Vec<u8> = (0..len)
        .map(|i| (i as u8).wrapping_mul(11) ^ first)
        .collect();
    out[0] = first;
    out[1] = second;
    out
}

fn masked(datagram: &[u8]) -> Vec<u8> {
    let mut out = datagram.to_vec();
    assert!(Mask::new(&KEY).mask(&mut out));
    out
}

fn count(counter: &AtomicU64) -> u64 {
    counter.load(Ordering::Relaxed)
}

#[tokio::test]
async fn filter_unmasks_and_compacts_coalesced_receives() {
    let (socket, counters) = socket();
    // What the kernel hands over for a coalesced receive: equal-sized segments, the last
    // one possibly shorter. The second and fourth are to be dropped.
    let segments = [
        plain(100, 0x40, 1),
        plain(100, 0x41, 0xee),
        plain(100, 0xc3, 2),
        plain(100, 0xc0, 0xee),
        plain(60, 0x7f, 3),
    ];
    let mut buf: Vec<u8> = segments.iter().flat_map(|s| masked(s)).collect();
    buf.extend_from_slice(&[0xaa; 40]);
    let mut meta = RecvMeta {
        len: 460,
        stride: 100,
        ..RecvMeta::default()
    };
    socket.filter(&mut buf, &mut meta);
    assert_eq!((meta.len, meta.stride), (260, 100));
    assert_eq!(buf[..100], segments[0][..]);
    assert_eq!(buf[100..200], segments[2][..]);
    assert_eq!(buf[200..260], segments[4][..]);
    assert_eq!(count(&counters.received), 5);
    assert_eq!(count(&counters.dropped), 2);

    // Nothing survives: the buffer is reported empty.
    let mut buf = masked(&plain(80, 0x40, 0xee));
    let mut meta = RecvMeta {
        len: 80,
        stride: 80,
        ..RecvMeta::default()
    };
    socket.filter(&mut buf, &mut meta);
    assert_eq!(meta.len, 0);

    // Too short to have been masked: dropped, whatever it contains.
    let mut buf = vec![0x40u8; 31];
    let mut meta = RecvMeta {
        len: 31,
        stride: 31,
        ..RecvMeta::default()
    };
    socket.filter(&mut buf, &mut meta);
    assert_eq!(meta.len, 0);

    // A zero stride (never produced by the kernel interface, but cheap to tolerate)
    // means one datagram.
    let one = plain(90, 0x40, 4);
    let mut buf = masked(&one);
    let mut meta = RecvMeta {
        len: 90,
        stride: 0,
        ..RecvMeta::default()
    };
    socket.filter(&mut buf, &mut meta);
    assert_eq!((meta.len, meta.stride), (90, 90));
    assert_eq!(buf, one);
    assert_eq!(count(&counters.received), 8);
    assert_eq!(count(&counters.dropped), 4);
}

/// Reads datagrams from a plain socket, with their ECN bits.
struct PlainReceiver {
    io: tokio::net::UdpSocket,
    state: UdpSocketState,
}

impl PlainReceiver {
    fn new() -> Self {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let state = UdpSocketState::new((&socket).into()).unwrap();
        Self {
            io: tokio::net::UdpSocket::from_std(socket).unwrap(),
            state,
        }
    }

    /// The next datagrams (a coalesced receive is split up), or nothing within 300 ms.
    async fn recv(&self) -> Vec<(Vec<u8>, Option<EcnCodepoint>)> {
        let read = async {
            loop {
                self.io.readable().await.unwrap();
                let mut buf = vec![0u8; 65535];
                let mut meta = [RecvMeta::default()];
                let result = self.io.try_io(Interest::READABLE, || {
                    self.state.recv(
                        (&self.io).into(),
                        &mut [IoSliceMut::new(&mut buf)],
                        &mut meta,
                    )
                });
                if result.is_ok() {
                    let meta = meta[0];
                    return buf[..meta.len]
                        .chunks(meta.stride.max(1))
                        .map(|d| (d.to_vec(), meta.ecn))
                        .collect();
                }
            }
        };
        tokio::time::timeout(Duration::from_millis(300), read)
            .await
            .unwrap_or_default()
    }
}

#[tokio::test]
async fn send_masks_every_segment_and_strips_ecn() {
    let (socket, counters) = socket();
    let receiver = PlainReceiver::new();
    let destination = receiver.io.local_addr().unwrap();
    socket.io.writable().await.unwrap();

    let segments = [plain(120, 0x40, 1), plain(120, 0xc0, 2), plain(50, 0x41, 3)];
    // Shown with `--nocapture`: which code path this machine exercises.
    println!(
        "segmentation offload: {} transmit segments, {} receive segments",
        socket.max_transmit_segments(),
        socket.max_receive_segments()
    );
    if socket.max_transmit_segments() >= 3 {
        // One batch, as quinn hands it over when segmentation offload is available.
        let contents: Vec<u8> = segments.concat();
        socket
            .try_send(&Transmit {
                destination,
                ecn: Some(EcnCodepoint::Ect0),
                contents: &contents,
                segment_size: Some(120),
                src_ip: None,
            })
            .unwrap();
    } else {
        for segment in &segments {
            socket
                .try_send(&Transmit {
                    destination,
                    ecn: Some(EcnCodepoint::Ect0),
                    contents: segment,
                    segment_size: None,
                    src_ip: None,
                })
                .unwrap();
        }
    }
    assert_eq!(count(&counters.sent), 3);

    let mut received = Vec::new();
    while received.len() < 3 {
        let batch = receiver.recv().await;
        assert!(
            !batch.is_empty(),
            "datagrams missing: got {}",
            received.len()
        );
        received.extend(batch);
    }
    let mask = Mask::new(&KEY);
    for ((mut wire, ecn), expected) in received.into_iter().zip(&segments) {
        // No ECN marks leave the socket, whatever quinn asked for.
        assert_eq!(ecn, None);
        assert_eq!(wire.len(), expected.len());
        assert_ne!(wire[..16], expected[..16]);
        assert!(mask.unmask(&mut wire).is_some());
        assert_eq!(&wire, expected);
    }
}

#[tokio::test]
async fn unmaskable_datagrams_are_never_sent() {
    let (socket, counters) = socket();
    let receiver = PlainReceiver::new();
    let destination = receiver.io.local_addr().unwrap();
    socket.io.writable().await.unwrap();

    // 20 bytes cannot be masked; a 40-byte long header cannot either.
    for contents in [plain(20, 0x40, 1), plain(40, 0xc0, 1)] {
        socket
            .try_send(&Transmit {
                destination,
                ecn: None,
                contents: &contents,
                segment_size: None,
                src_ip: None,
            })
            .unwrap();
    }
    assert_eq!(count(&counters.unmaskable), 2);
    assert_eq!(count(&counters.sent), 0);
    assert!(receiver.recv().await.is_empty());

    if socket.max_transmit_segments() >= 3 {
        // A batch whose last segment is too short loses just that segment.
        let contents: Vec<u8> =
            [plain(100, 0x40, 1), plain(100, 0x40, 2), plain(20, 0x40, 3)].concat();
        socket
            .try_send(&Transmit {
                destination,
                ecn: None,
                contents: &contents,
                segment_size: Some(100),
                src_ip: None,
            })
            .unwrap();
        assert_eq!(count(&counters.unmaskable), 3);
        assert_eq!(count(&counters.sent), 2);
        let mut received = receiver.recv().await;
        if received.len() < 2 {
            received.extend(receiver.recv().await);
        }
        assert_eq!(received.len(), 2);
        assert!(received.iter().all(|(d, _)| d.len() == 100));
        assert!(receiver.recv().await.is_empty());
    }
}

#[tokio::test]
async fn receive_path_end_to_end() {
    let (sender, _) = socket();
    let (receiver, counters) = socket();
    let destination = receiver.local_addr().unwrap();
    sender.io.writable().await.unwrap();

    let datagrams = [
        plain(200, 0x40, 1),
        plain(300, 0xc0, 0xee),
        plain(250, 0xc1, 2),
    ];
    for datagram in &datagrams {
        sender
            .try_send(&Transmit {
                destination,
                ecn: None,
                contents: datagram,
                segment_size: None,
                src_ip: None,
            })
            .unwrap();
    }

    let mut got = Vec::new();
    let collect = async {
        while got.len() < 2 {
            let mut storage = vec![vec![0u8; 65535]; 4];
            let mut metas = [RecvMeta::default(); 4];
            let count = {
                let mut bufs: Vec<IoSliceMut<'_>> =
                    storage.iter_mut().map(|b| IoSliceMut::new(b)).collect();
                std::future::poll_fn(|cx| receiver.poll_recv(cx, &mut bufs, &mut metas))
                    .await
                    .unwrap()
            };
            for (buf, meta) in storage.iter().zip(&metas).take(count) {
                if meta.len == 0 {
                    continue;
                }
                assert_eq!(meta.addr, sender.local_addr().unwrap());
                for datagram in buf[..meta.len].chunks(meta.stride) {
                    got.push(datagram.to_vec());
                }
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), collect)
        .await
        .expect("datagrams received");
    assert_eq!(got, [datagrams[0].clone(), datagrams[2].clone()]);
    assert_eq!(count(&counters.received), 3);
    assert_eq!(count(&counters.dropped), 1);
    assert!(receiver.may_fragment() == receiver.state.may_fragment());
    assert!(receiver.max_receive_segments() >= 1);
    assert!(format!("{receiver:?}").contains("BudSocket"));
}
