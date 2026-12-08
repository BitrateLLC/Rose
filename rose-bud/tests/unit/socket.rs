use super::*;
use crate::congestion::{BrutalFactory, take_pacing_wake};
use quinn::congestion::{Controller, ControllerFactory};
use quinn::udp::EcnCodepoint;
use std::sync::atomic::AtomicUsize;
use std::task::{Wake, Waker};
use std::time::Duration;

/// Admits everything except datagrams whose second byte (unmasked) is `0xee`.
struct RejectMarked;

impl Admission for RejectMarked {
    fn admit(&self, _shape: Shape, datagram: &[u8], _remote: SocketAddr) -> Admit {
        if datagram[1] != 0xee {
            Admit::Accept
        } else {
            Admit::Drop
        }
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
    socket.accept(0, &mut buf, &mut meta);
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
    socket.accept(0, &mut buf, &mut meta);
    assert_eq!(meta.len, 0);

    // Too short to have been masked: dropped, whatever it contains.
    let mut buf = vec![0x40u8; 31];
    let mut meta = RecvMeta {
        len: 31,
        stride: 31,
        ..RecvMeta::default()
    };
    socket.accept(0, &mut buf, &mut meta);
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
    socket.accept(0, &mut buf, &mut meta);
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
    socket.ports[0].io.writable().await.unwrap();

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
    socket.ports[0].io.writable().await.unwrap();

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
    sender.ports[0].io.writable().await.unwrap();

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
    assert!(receiver.may_fragment() == receiver.ports[0].state.may_fragment());
    assert!(receiver.max_receive_segments() >= 1);
    assert!(format!("{receiver:?}").contains("BudSocket"));
}

/// Counts how often it is woken.
#[derive(Default)]
struct CountingWaker(AtomicUsize);

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl CountingWaker {
    fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

/// A Brutal controller at 100 kB/s whose bucket is empty: every packet it is told of
/// asks for a wake-up 12 ms after the (paused) clock.
fn empty_pacer() -> Box<dyn Controller> {
    let now = tokio::time::Instant::now().into_std();
    let mut controller = BrutalFactory::new(100_000).build(now, 1200);
    for packet in 0..9 {
        controller.on_sent(now, 1200, packet);
    }
    assert_eq!(take_pacing_wake(), None);
    controller
}

/// What quinn does with a transmit of one packet: tells the controller, then asks the
/// poller before it sends.
fn transmit(
    controller: &mut dyn Controller,
    poller: &mut Pin<Box<WritePoller>>,
    waker: &Arc<CountingWaker>,
) -> Poll<io::Result<()>> {
    controller.on_sent(tokio::time::Instant::now().into_std(), 1200, 0);
    poll(poller, waker)
}

fn poll(poller: &mut Pin<Box<WritePoller>>, waker: &Arc<CountingWaker>) -> Poll<io::Result<()>> {
    let waker = Waker::from(waker.clone());
    poller
        .as_mut()
        .poll_writable(&mut Context::from_waker(&waker))
}

/// A poller on a socket that is known to be writable.
async fn writable_poller() -> Pin<Box<WritePoller>> {
    let (socket, _) = socket();
    socket.ports[0].io.writable().await.unwrap();
    Box::pin(WritePoller {
        socket,
        pending: None,
        pace: None,
    })
}

fn millis(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

#[tokio::test(start_paused = true)]
async fn poller_arms_the_posted_wake_up_and_still_reports_the_socket() {
    let mut poller = writable_poller().await;
    let waker = Arc::new(CountingWaker::default());
    let mut controller = empty_pacer();
    let start = tokio::time::Instant::now();

    // The transmit that empties the bucket is not held back: the socket is writable
    // and the poller says so.
    assert!(matches!(
        transmit(&mut *controller, &mut poller, &waker),
        Poll::Ready(Ok(()))
    ));
    // The wake-up was collected and the timer set for it.
    assert_eq!(take_pacing_wake(), None);
    let sleep = poller.pace.as_ref().expect("a timer");
    assert_eq!(sleep.deadline(), start + millis(12));
    assert_eq!(controller.window(), 1);

    // Nothing wakes the connection before the time has come.
    tokio::time::advance(millis(11)).await;
    assert_eq!(waker.count(), 0);
    assert_eq!(controller.window(), 1);
    // Then it is woken, once, and finds the pacer's gate open.
    tokio::time::advance(millis(2)).await;
    assert_eq!(waker.count(), 1);
    assert_eq!(controller.window(), 12_000);
    tokio::time::advance(millis(50)).await;
    assert_eq!(waker.count(), 1);

    // The same through the trait object quinn holds.
    let (socket, _) = socket();
    socket.ports[0].io.writable().await.unwrap();
    let mut poller = socket.create_io_poller();
    let waker = Arc::new(CountingWaker::default());
    let mut controller = empty_pacer();
    controller.on_sent(tokio::time::Instant::now().into_std(), 1200, 0);
    let std_waker = Waker::from(waker.clone());
    let polled = poller
        .as_mut()
        .poll_writable(&mut Context::from_waker(&std_waker));
    assert!(matches!(polled, Poll::Ready(Ok(()))));
    assert_eq!(take_pacing_wake(), None);
    tokio::time::advance(millis(13)).await;
    assert_eq!(waker.count(), 1);
    assert!(format!("{poller:?}").contains("WritePoller"));
}

#[tokio::test(start_paused = true)]
async fn poller_without_a_post_does_not_touch_the_timer() {
    let mut poller = writable_poller().await;
    let waker = Arc::new(CountingWaker::default());

    // A connection that is not paced never gets a timer.
    for _ in 0..3 {
        assert!(matches!(poll(&mut poller, &waker), Poll::Ready(Ok(()))));
        assert!(poller.pace.is_none());
    }
    tokio::time::advance(millis(100)).await;
    assert_eq!(waker.count(), 0);

    // An armed timer stays as it is when the poller is asked again without a new
    // wake-up: for a transmit the controller was not told of, or a second time for
    // the same one after the socket was busy.
    let mut controller = empty_pacer();
    let start = tokio::time::Instant::now();
    assert!(transmit(&mut *controller, &mut poller, &waker).is_ready());
    tokio::time::advance(millis(5)).await;
    let other = Arc::new(CountingWaker::default());
    for _ in 0..3 {
        assert!(matches!(poll(&mut poller, &other), Poll::Ready(Ok(()))));
    }
    assert_eq!(
        poller.pace.as_ref().expect("a timer").deadline(),
        start + millis(12)
    );
    tokio::time::advance(millis(8)).await;
    // It wakes whoever armed it.
    assert_eq!((waker.count(), other.count()), (1, 0));
}

#[tokio::test(start_paused = true)]
async fn a_later_post_moves_the_timer() {
    let mut poller = writable_poller().await;
    let waker = Arc::new(CountingWaker::default());
    let mut controller = empty_pacer();
    let start = tokio::time::Instant::now();
    assert!(transmit(&mut *controller, &mut poller, &waker).is_ready());
    assert_eq!(
        poller.pace.as_ref().expect("a timer").deadline(),
        start + millis(12)
    );

    // 5 ms later a packet the pacer does not hold (a loss probe) takes what had
    // accrued: the next packet is 12 ms away again.
    tokio::time::advance(millis(5)).await;
    assert!(transmit(&mut *controller, &mut poller, &waker).is_ready());
    assert_eq!(
        poller.pace.as_ref().expect("a timer").deadline(),
        start + millis(17)
    );
    // The first time passes without a wake-up ...
    tokio::time::advance(millis(8)).await;
    assert_eq!(waker.count(), 0);
    assert_eq!(controller.window(), 1);
    // ... the second one wakes.
    tokio::time::advance(millis(5)).await;
    assert_eq!(waker.count(), 1);
    assert_eq!(controller.window(), 12_000);

    // A timer that has fired is armed again by the next wake-up.
    assert!(transmit(&mut *controller, &mut poller, &waker).is_ready());
    tokio::time::advance(millis(13)).await;
    assert_eq!(waker.count(), 2);
}

/// A sleep that is polled when the task has used up its cooperative budget returns
/// without having set its timer. The connection driver can get there: every event it
/// takes from its queue costs one unit before it sends.
#[tokio::test(start_paused = true)]
async fn poller_arms_the_timer_with_the_task_budget_used_up() {
    // In a task of its own: that is where the budget is certain to apply.
    tokio::spawn(async {
        let mut poller = writable_poller().await;
        let waker = Arc::new(CountingWaker::default());
        let mut controller = empty_pacer();
        let start = tokio::time::Instant::now();

        let mut units = 0;
        while tokio::task::coop::has_budget_remaining() {
            tokio::task::coop::consume_budget().await;
            units += 1;
            assert!(units < 10_000, "the task has no budget to use up");
        }
        // Whatever the poller answers for the socket now, the timer has to be set.
        let _ = transmit(&mut *controller, &mut poller, &waker);
        assert_eq!(take_pacing_wake(), None);
        assert_eq!(
            poller.pace.as_ref().expect("a timer").deadline(),
            start + millis(12)
        );
        // Out of budget, the wait for the socket asked to be polled again; let that
        // happen first.
        tokio::task::yield_now().await;
        let before = waker.count();
        tokio::time::advance(millis(13)).await;
        assert_eq!(waker.count(), before + 1, "the timer did not fire");
        assert_eq!(controller.window(), 12_000);
    })
    .await
    .expect("the test body");
}

/// Admits everything.
struct AdmitAll;

impl Admission for AdmitAll {
    fn admit(&self, _shape: Shape, _datagram: &[u8], _remote: SocketAddr) -> Admit {
        Admit::Accept
    }
}

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

#[test]
fn the_reply_table_follows_a_client_from_port_to_port() {
    let replies = ReplyPorts::new(Duration::from_secs(60), 16);
    let (alice, bob) = (addr("192.0.2.1:5000"), addr("192.0.2.2:5000"));
    // Nobody is known: everybody is answered from the first socket.
    assert_eq!(replies.get(alice), 0);
    replies.heard_at(alice, 0, 0);
    assert_eq!(replies.len(), 0, "the first socket needs no entry");
    replies.heard_at(alice, 3, 1);
    assert_eq!((replies.get(alice), replies.get(bob)), (3, 0));
    replies.heard_at(alice, 5, 2);
    replies.heard_at(bob, 1, 2);
    assert_eq!((replies.get(alice), replies.get(bob)), (5, 1));
    assert_eq!(replies.len(), 2);
    // Back on the first socket the entry goes.
    replies.heard_at(alice, 0, 3);
    assert_eq!((replies.get(alice), replies.len()), (0, 1));
    // Flow label and scope of an IPv6 address are not part of the key.
    let plain: SocketAddr = addr("[2001:db8::1]:7000");
    let labelled = SocketAddr::V6(std::net::SocketAddrV6::new(
        "2001:db8::1".parse().unwrap(),
        7000,
        0x1234,
        7,
    ));
    replies.heard_at(labelled, 2, 4);
    assert_eq!(replies.get(plain), 2);
    assert_eq!(replies.evicted(), 0);
}

#[test]
fn a_full_reply_table_evicts_and_stays_usable() {
    let replies = ReplyPorts::new(Duration::from_secs(60), 4);
    let client = |index: u16| SocketAddr::new("192.0.2.1".parse().unwrap(), 1000 + index);
    for index in 0..4 {
        replies.heard_at(client(index), 1, 0);
    }
    assert_eq!((replies.len(), replies.evicted()), (4, 0));
    // A fifth client is not turned away: one of the others gives way.
    replies.heard_at(client(4), 2, 1);
    assert_eq!((replies.len(), replies.evicted()), (4, 1));
    assert_eq!(replies.get(client(4)), 2);
    // The evicted one gets its entry back with its next datagram.
    let evicted = (0..4)
        .find(|index| replies.get(client(*index)) == 0)
        .unwrap();
    replies.heard_at(client(evicted), 1, 2);
    assert_eq!(replies.get(client(evicted)), 1);
    assert_eq!((replies.len(), replies.evicted()), (4, 2));
    // A known client that moves needs no room.
    let known = (0..5)
        .find(|index| replies.get(client(*index)) != 0)
        .unwrap();
    replies.heard_at(client(known), 3, 3);
    assert_eq!((replies.get(client(known)), replies.evicted()), (3, 2));
}

#[test]
fn a_full_reply_table_evicts_the_clients_heard_longest_ago() {
    let replies = ReplyPorts::new(Duration::from_secs(600), 32);
    let client = |index: u16| SocketAddr::new("192.0.2.1".parse().unwrap(), 1000 + index);
    // Heard in this order, the first ones refreshed last.
    for index in 0..32 {
        replies.heard_at(client(index), 1, u32::from(index));
    }
    replies.heard_at(client(0), 1, 40);
    replies.heard_at(client(1), 1, 41);
    // One more: a sixteenth of the table goes, the two that were silent the longest.
    replies.heard_at(client(32), 1, 42);
    assert_eq!((replies.len(), replies.evicted()), (31, 2));
    let gone: Vec<u16> = (0..33)
        .filter(|index| replies.get(client(*index)) == 0)
        .collect();
    assert_eq!(gone, [2, 3]);
}

/// Times are whole seconds: most of a busy table was heard in the same one. The
/// entries that go are the older ones all the same, not whichever the table happens
/// to list first among those of the cutoff second and before.
#[test]
fn eviction_takes_older_entries_before_those_of_the_same_second() {
    let client = |index: u16| SocketAddr::new("192.0.2.1".parse().unwrap(), 1000 + index);
    let replies = ReplyPorts::new(Duration::from_secs(3600), 32);
    // One client heard long ago, 31 heard in the same second.
    replies.heard_at(client(0), 1, 0);
    for index in 1..32 {
        replies.heard_at(client(index), 1, 100);
    }
    // Room for two is made: the old one goes, and one of the others.
    replies.heard_at(client(32), 2, 100);
    assert_eq!((replies.len(), replies.evicted()), (31, 2));
    assert_eq!(replies.get(client(0)), 0);
    assert_eq!(replies.get(client(32)), 2);
    assert_eq!(
        (1..32)
            .filter(|index| replies.get(client(*index)) == 1)
            .count(),
        30
    );

    // Three old ones and room for two: two of the three, none of the others.
    let replies = ReplyPorts::new(Duration::from_secs(3600), 32);
    for index in 0..32 {
        replies.heard_at(client(index), 1, if index < 3 { 7 } else { 100 });
    }
    replies.heard_at(client(32), 2, 100);
    assert_eq!((replies.len(), replies.evicted()), (31, 2));
    assert_eq!(
        (0..3)
            .filter(|index| replies.get(client(*index)) == 1)
            .count(),
        1
    );
    assert_eq!(
        (3..32)
            .filter(|index| replies.get(client(*index)) == 1)
            .count(),
        29
    );
}

#[test]
fn expired_reply_entries_make_room_before_anything_is_evicted() {
    let replies = ReplyPorts::new(Duration::from_secs(60), 4);
    let client = |index: u16| SocketAddr::new("192.0.2.1".parse().unwrap(), 1000 + index);
    for index in 0..4 {
        replies.heard_at(client(index), 1, 0);
    }
    // One of them is still there a minute later.
    replies.heard_at(client(2), 1, 61);
    replies.heard_at(client(9), 2, 61);
    assert_eq!(replies.evicted(), 0);
    assert_eq!(replies.len(), 2);
    assert_eq!((replies.get(client(2)), replies.get(client(9))), (1, 2));
    assert_eq!(replies.get(client(0)), 0);
}

/// A connection is kicked when a packet of its own shows its client on another
/// socket than before, and only then.
#[test]
fn a_change_of_socket_kicks_the_connection_of_that_client() {
    use crate::congestion::PathKick;
    let replies = ReplyPorts::new(Duration::from_secs(60), 16);
    let (client, other) = (addr("198.51.100.7:4000"), addr("198.51.100.8:4000"));
    // Every step gets a kick of its own: one kick is not given twice in a moment.
    // The connection of the step before ended by then.
    let watch = |remote| {
        let kick = Arc::new(PathKick::default());
        replies.claim_began(remote, &kick);
        kick
    };
    let hear = |remote, index, kick: &Arc<PathKick>| {
        replies.heard_authenticated(remote, index, kick, false);
    };

    // On the first socket from the start: nothing changes.
    let kick = watch(client);
    hear(client, 0, &kick);
    assert!(!kick.open());
    // To another socket.
    hear(client, 2, &kick);
    assert!(kick.open());
    // Staying there, and what another client does, changes nothing.
    drop(kick);
    let kick = watch(client);
    let theirs = watch(other);
    hear(client, 2, &kick);
    hear(other, 1, &theirs);
    assert!(theirs.open());
    drop(theirs);
    let theirs = watch(other);
    hear(other, 0, &theirs);
    assert!(theirs.open() && !kick.open());
    // On to a third socket, and back to the first.
    hear(client, 1, &kick);
    assert!(kick.open());
    drop(kick);
    let kick = watch(client);
    hear(client, 0, &kick);
    assert!(kick.open());
    assert_eq!(replies.len(), 0);

    // A connection that ended is forgotten with the next move at its address.
    drop(kick);
    drop(theirs);
    drop(watch(client));
    hear(client, 1, &Arc::new(PathKick::default()));
    hear(other, 1, &Arc::new(PathKick::default()));
    assert!(replies.paths.lock().unwrap().is_empty());
    assert_eq!(replies.get(client), 1);
    assert_eq!(replies.withheld(), 0);
}

/// Whoever writes source addresses on recorded datagrams fills the table with
/// addresses that no connection is known at. Those make room for each other; the
/// entries of connected clients stay, however long ago they were heard.
#[test]
fn a_full_reply_table_keeps_the_entries_of_connected_clients() {
    use crate::congestion::PathKick;
    let replies = ReplyPorts::new(Duration::from_secs(3600), 64);
    let client = |index: u16| SocketAddr::new("192.0.2.1".parse().unwrap(), 1000 + index);
    let forged = |index: u16| SocketAddr::new("203.0.113.9".parse().unwrap(), 1000 + index);
    // Eight quiet clients with connections, heard first.
    let kicks: Vec<_> = (0..8)
        .map(|index| {
            let kick = Arc::new(PathKick::default());
            replies.claim(client(index), &kick);
            replies.heard_at(client(index), 1, 0);
            kick
        })
        .collect();
    // Many times the table's size from addresses nobody is at.
    for index in 0..1000 {
        replies.heard_at(forged(index), 2, 1 + u32::from(index) / 100);
    }
    assert_eq!(replies.len(), 64);
    assert!(replies.evicted() > 900);
    assert_eq!(replies.refused(), 0);
    // A sixteenth of the table went with every search: four entries.
    assert!(
        (230..=240).contains(&replies.searches()),
        "{}",
        replies.searches()
    );
    for index in 0..8 {
        assert_eq!(replies.get(client(index)), 1, "client {index}");
    }
    // The newest of the others are the ones still there.
    assert_eq!(replies.get(forged(999)), 2);
    assert_eq!(replies.get(forged(0)), 0);

    // A connection that ended protects nothing.
    drop(kicks);
    for index in 1000..2000 {
        replies.heard_at(forged(index), 2, 20);
    }
    assert!((0..8).all(|index| replies.get(client(index)) == 0));
}

/// A table full of connected clients has no room for an address without a
/// connection, and grows for a client.
#[test]
fn a_reply_table_full_of_connected_clients_refuses_other_addresses() {
    use crate::congestion::PathKick;
    let replies = ReplyPorts::new(Duration::from_secs(3600), 32);
    let client = |index: u16| SocketAddr::new("192.0.2.1".parse().unwrap(), 1000 + index);
    let connect = |index: u16| {
        let kick = Arc::new(PathKick::default());
        replies.claim(client(index), &kick);
        kick
    };
    let kicks: Vec<_> = (0..32)
        .map(|index| {
            let kick = connect(index);
            replies.heard_at(client(index), 1, u32::from(index));
            kick
        })
        .collect();
    let forged = |index: u16| SocketAddr::new("203.0.113.9".parse().unwrap(), 4000 + index);
    replies.heard_at(forged(0), 2, 40);
    assert_eq!((replies.get(forged(0)), replies.len()), (0, 32));
    assert_eq!((replies.refused(), replies.evicted()), (1, 0));
    assert!((0..32).all(|index| replies.get(client(index)) == 1));
    // That took one search of the table. However many more of them come in that
    // second, it is not searched again; in the next second once more.
    assert_eq!(replies.searches(), 1);
    for index in 1..500 {
        replies.heard_at(forged(index), 2, 40);
    }
    assert_eq!((replies.searches(), replies.refused()), (1, 500));
    replies.heard_at(forged(500), 2, 41);
    replies.heard_at(forged(501), 2, 41);
    assert_eq!((replies.searches(), replies.refused()), (2, 502));
    assert_eq!((replies.len(), replies.evicted()), (32, 0));

    // A client gets its entry all the same, and no connected client loses its own
    // for it: a verified first flight,
    let begins = addr("198.51.100.20:6000");
    replies.note(begins, 2, 41, true);
    assert_eq!(replies.get(begins), 2);
    assert_eq!((replies.len(), replies.evicted()), (33, 0));
    // and a connected client that comes without an entry.
    let _one_more = connect(32);
    replies.heard_at(client(32), 3, 41);
    assert_eq!((replies.get(client(32)), replies.len()), (3, 34));
    assert!((0..32).all(|index| replies.get(client(index)) == 1));
    assert_eq!(replies.searches(), 2, "no search for them in that second");
    // The listener tells the table of the connection of a first flight a moment
    // after the flight: a search in between leaves its entry alone.
    replies.heard_at(forged(502), 2, 42);
    assert_eq!((replies.get(begins), replies.get(forged(502))), (2, 0));
    assert_eq!((replies.len(), replies.evicted()), (34, 0));
    assert_eq!((replies.searches(), replies.refused()), (3, 503));
    // No connection came of it: its entry is what the search after that finds to
    // go, whatever was heard from the address since.
    replies.heard_at(begins, 2, 43);
    replies.heard_at(forged(503), 2, 43);
    assert_eq!((replies.get(begins), replies.get(forged(503))), (0, 0));
    assert_eq!((replies.len(), replies.evicted()), (33, 1));
    assert_eq!((replies.searches(), replies.refused()), (4, 504));
    assert!((0..33).all(|index| replies.get(client(index)) != 0));
    drop(kicks);
}

/// Anybody can write the address of a connected client on a recorded datagram. Such
/// a datagram moves that client's own entry and nobody else's, also when the table
/// is full of connected clients and that client has no entry.
#[test]
fn the_address_of_a_connected_client_costs_no_other_client_its_entry() {
    use crate::congestion::PathKick;
    let replies = ReplyPorts::new(Duration::from_secs(3600), 32);
    let client = |index: u16| SocketAddr::new("192.0.2.1".parse().unwrap(), 1000 + index);
    let kicks: Vec<_> = (0..33)
        .map(|index| {
            let kick = Arc::new(PathKick::default());
            replies.claim(client(index), &kick);
            kick
        })
        .collect();
    for index in 0..32 {
        replies.heard_at(client(index), 1, u32::from(index));
    }
    let untouched = || (0..32).all(|index| replies.get(client(index)) == 1);
    // The last client is on the first port and has no entry. Its address on a
    // datagram to another port:
    replies.heard_at(client(32), 2, 50);
    assert_eq!((replies.get(client(32)), replies.len()), (2, 33));
    assert_eq!((replies.evicted(), replies.refused()), (0, 0));
    assert!(untouched());
    // On one to the first port, which takes the entry away; a made-up address for
    // the room that left; and the client's address again.
    let forged = addr("203.0.113.9:4000");
    for _ in 0..100 {
        replies.heard_at(client(32), 0, 50);
        replies.heard_at(forged, 2, 50);
        replies.heard_at(client(32), 2, 50);
    }
    assert_eq!(replies.evicted(), 0);
    assert!(untouched());
    assert_eq!(replies.get(client(32)), 2);
    drop(kicks);
}

/// The first packet of a connection from a new address moves the entry of that
/// address before quinn has heard of the address at all, and the connection is
/// kicked. Its entry there is then kept like that of any connected client.
#[test]
fn the_reply_table_follows_a_connection_to_a_new_address() {
    use crate::congestion::PathKick;
    let replies = ReplyPorts::new(Duration::from_secs(60), 16);
    let (before, after) = (addr("198.51.100.7:4000"), addr("198.51.100.7:4711"));
    let kick = Arc::new(PathKick::default());
    kick.confirm();
    replies.claim_began(before, &kick);
    replies.heard_authenticated(after, 1, &kick, false);
    assert!(kick.open());
    assert_eq!((replies.get(after), replies.get(before)), (1, 0));
    assert!(replies.claim(after, &kick));
    assert!(replies.knows(before) && replies.knows(after));
    assert_eq!(replies.claim_at(before, &kick), Some(Claim::Began));
    assert_eq!(replies.claim_at(after, &kick), Some(Claim::Tried));

    // The old address may belong to another connection by then: that one stays,
    // and the address is no longer the first one's to move.
    let other = Arc::new(PathKick::default());
    other.confirm();
    replies.claim_began(before, &other);
    replies.release(before, &kick);
    replies.heard_authenticated(before, 1, &kick, false);
    assert_eq!((replies.get(before), replies.withheld()), (0, 1));
    assert!(!other.open());
    replies.heard_authenticated(before, 1, &other, false);
    assert!(other.open());
    assert_eq!(replies.get(before), 1);
    // An address of this connection that is gone is forgotten.
    replies.release(after, &kick);
    assert!(!replies.knows(after) && replies.knows(before));
}

/// A second connection can begin where a first one lives: the same client again
/// before the server gave the first one up, or a first flight of somebody who
/// holds a user's key and wrote that address on it. Neither costs the other its
/// place, whichever of them ends first.
#[test]
fn a_connection_that_ends_costs_another_at_its_address_nothing() {
    use crate::congestion::PathKick;
    let replies = ReplyPorts::new(Duration::from_secs(60), 1);
    let (address, other) = (addr("198.51.100.7:4000"), addr("203.0.113.5:6000"));
    let first = Arc::new(PathKick::default());
    assert!(replies.claim(address, &first));
    replies.heard_at(address, 1, 1);
    let second = Arc::new(PathKick::default());
    assert!(replies.claim(address, &second));
    assert!(replies.claim(address, &first), "known there already");
    assert_eq!(replies.paths.lock().unwrap()[&address].len(), 2);
    drop(second);

    // The first one is still kicked, and its entry in a full table still kept.
    assert!(replies.knows(address));
    replies.heard_at(other, 1, 2);
    assert_eq!((replies.get(address), replies.get(other)), (1, 0));
    replies.heard_authenticated(address, 2, &first, false);
    assert!(first.open());
    assert_eq!(replies.paths.lock().unwrap()[&address].len(), 1);

    // The other way round: the one that came later outlives the first.
    let later = Arc::new(PathKick::default());
    assert!(replies.claim(address, &later));
    drop(first);
    assert!(replies.knows(address));
    replies.heard_authenticated(address, 1, &later, false);
    assert!(later.open());
    replies.release(address, &later);
    assert!(!replies.knows(address));
    assert!(replies.paths.lock().unwrap().is_empty());
}

/// The table knows only so many connections at one address: one more is told so
/// and can ask again. Of those it knows, the one whose packet shows the client on
/// another socket is kicked, and no other.
#[test]
fn an_address_holds_a_few_connections_and_no_more() {
    use crate::congestion::PathKick;
    let replies = ReplyPorts::new(Duration::from_secs(60), 16);
    let address = addr("198.51.100.7:4000");
    let mut kicks: Vec<_> = (0..PATHS_PER_ADDRESS)
        .map(|_| Arc::new(PathKick::default()))
        .collect();
    for kick in &kicks {
        assert!(replies.claim(address, kick));
    }
    let late = Arc::new(PathKick::default());
    assert!(!replies.claim(address, &late));
    assert!(!replies.claim(address, &late));
    assert!(replies.claim(address, &kicks[0]), "known there already");
    replies.heard_authenticated(address, 1, &kicks[0], false);
    assert!(kicks[0].open());
    assert!(kicks[1..].iter().all(|kick| !kick.open()) && !late.open());

    // Releasing what the table does not know changes nothing.
    replies.release(address, &late);
    assert_eq!(
        replies.paths.lock().unwrap()[&address].len(),
        PATHS_PER_ADDRESS
    );

    // One of them ended: there is room, also before anything swept the table.
    kicks.pop();
    assert!(replies.claim(address, &late));
    replies.heard_authenticated(address, 2, &late, false);
    assert!(late.open());
    assert_eq!(
        replies.paths.lock().unwrap()[&address].len(),
        PATHS_PER_ADDRESS
    );
    drop(kicks);
    assert!(replies.knows(address));
    drop(late);
    assert!(!replies.knows(address));
}

/// Whoever holds a user's key can write a client's address on first flights and
/// take every place at that address with connections whose handshakes never
/// complete: his are not answered there. A connection whose handshake completed
/// takes the place of one of those, at the address its first flight came from.
#[tokio::test]
async fn a_completed_handshake_takes_the_place_of_one_that_did_not() {
    use crate::congestion::PathKick;
    async fn told(kick: &PathKick) -> bool {
        tokio::time::timeout(Duration::from_millis(20), kick.path_changes())
            .await
            .is_ok()
    }
    let replies = ReplyPorts::new(Duration::from_secs(60), 16);
    let address = addr("198.51.100.7:4000");
    let begun: Vec<_> = (0..PATHS_PER_ADDRESS)
        .map(|_| Arc::new(PathKick::default()))
        .collect();
    for kick in &begun {
        assert!(replies.claim_began(address, kick));
    }
    let known = |kicks: &[Arc<PathKick>]| {
        let paths = replies.paths.lock().unwrap();
        kicks
            .iter()
            .filter(|kick| paths[&address].iter().any(|known| known.is(kick)))
            .count()
    };

    // Not before its own handshake completed, and not at an address quinn only
    // tries for it.
    let client = Arc::new(PathKick::default());
    assert!(!replies.claim_began(address, &client));
    client.confirm();
    assert!(told(&client).await, "worth asking again");
    assert!(!replies.claim(address, &client));
    assert_eq!(known(&begun), PATHS_PER_ADDRESS);

    assert!(replies.claim_began(address, &client));
    assert_eq!(known(&begun), PATHS_PER_ADDRESS - 1);
    assert_eq!(
        replies.paths.lock().unwrap()[&address].len(),
        PATHS_PER_ADDRESS
    );
    // The one that went is told, and gets no place back as it is.
    let mut gone = None;
    for kick in &begun {
        if told(kick).await {
            assert!(gone.replace(kick.clone()).is_none(), "one of them");
        }
    }
    let gone = gone.expect("told");
    assert!(!replies.claim_began(address, &gone));
    // Nor does a packet of it move the entry of the address any more.
    replies.heard_authenticated(address, 2, &gone, false);
    assert_eq!((replies.get(address), replies.withheld()), (0, 1));
    replies.heard_authenticated(address, 1, &client, false);
    assert!(client.open() && !gone.open());
    assert_eq!(replies.get(address), 1);

    // Completed handshakes keep their places among each other.
    let mut clients = vec![client];
    for _ in 1..PATHS_PER_ADDRESS {
        let client = Arc::new(PathKick::default());
        client.confirm();
        assert!(replies.claim_began(address, &client));
        clients.push(client);
    }
    assert_eq!(known(&begun), 0);
    let late = Arc::new(PathKick::default());
    late.confirm();
    assert!(!replies.claim_began(address, &late));
    assert!(!replies.claim_stayed(address, &late));
    assert_eq!(known(&clients), PATHS_PER_ADDRESS);
    clients.pop();
    assert!(replies.claim_began(address, &late));
}

/// A verified first flight gets its entry from the socket, and the listener tells
/// the table of the connection a moment later. A search of the full table in
/// between takes the entry for that of a client, in the second of the flight and
/// in the one after it.
#[test]
fn the_entry_of_a_first_flight_waits_for_its_connection() {
    use crate::congestion::PathKick;
    let replies = ReplyPorts::new(Duration::from_secs(3600), 4);
    let client = |index: u16| SocketAddr::new("192.0.2.1".parse().unwrap(), 1000 + index);
    let forged = |index: u16| SocketAddr::new("203.0.113.9".parse().unwrap(), 4000 + index);
    let kicks: Vec<_> = (0..3)
        .map(|index| {
            let kick = Arc::new(PathKick::default());
            assert!(replies.claim(client(index), &kick));
            replies.heard_at(client(index), 1, 0);
            kick
        })
        .collect();
    // The table is full with one entry that may go; a first flight in the last
    // moment of a second,
    replies.heard_at(forged(0), 1, 9);
    let (begins, never) = (addr("198.51.100.20:6000"), addr("198.51.100.21:6000"));
    replies.note(begins, 2, 10, true);
    replies.note(never, 2, 10, true);
    assert_eq!((replies.len(), replies.evicted()), (5, 1));
    // and searches of the table in that second and the next, before the listener
    // came to it.
    replies.heard_at(forged(1), 1, 10);
    replies.heard_at(forged(2), 1, 11);
    assert_eq!((replies.get(begins), replies.get(never)), (2, 2));
    assert_eq!((replies.len(), replies.refused()), (5, 2));
    let kick = Arc::new(PathKick::default());
    assert!(replies.claim(begins, &kick));

    // After that the entry is kept for its connection, and one that no connection
    // came of goes like any other.
    replies.heard_at(forged(3), 1, 12);
    assert_eq!((replies.get(begins), replies.get(never)), (2, 0));
    assert_eq!((replies.len(), replies.evicted()), (4, 2));
    // A second flight from an address renews that, and a datagram that is none
    // does not.
    replies.note(never, 3, 20, true);
    replies.heard_at(never, 3, 21);
    replies.heard_at(forged(4), 1, 21);
    assert_eq!(replies.get(never), 3);
    replies.heard_at(never, 3, 22);
    replies.heard_at(forged(5), 1, 22);
    assert_eq!(replies.get(never), 0);
    drop((kicks, kick));
}

/// Nearly every datagram comes from an address on the socket it is already
/// answered from: its arrival is not noted.
#[test]
fn only_an_arrival_that_could_change_something_is_noted() {
    use crate::congestion::PathKick;
    let replies = ReplyPorts::new(Duration::from_secs(60), 16);
    let client = addr("198.51.100.7:4000");
    let kick = Arc::new(PathKick::default());
    // Nobody is known: the first socket is where everybody is answered from.
    assert_eq!(replies.needs_arrival(client, 0), None);
    assert!(replies.needs_arrival(client, 1).is_some());
    replies.heard_authenticated(client, 1, &kick, false);
    // Known on the second socket and heard there in this second.
    assert_eq!(replies.needs_arrival(client, 1), None);
    assert!(replies.needs_arrival(client, 0).is_some());
    assert!(replies.needs_arrival(client, 2).is_some());
    // Heard there in another second: the entry is to be kept alive.
    replies.heard_at(client, 1, 7);
    assert!(replies.needs_arrival(client, 1).is_some());
    // Nothing of this left a note, moved an entry or kicked anybody.
    assert_eq!((replies.arrivals_pending(), replies.get(client)), (0, 1));
}

/// The entry of an address moves when a key of a connection opened a packet of
/// a datagram from there and the packet was new.
#[test]
fn a_packet_that_was_opened_moves_the_entry_of_its_arrival() {
    use crate::congestion::PathKick;
    let replies = ReplyPorts::new(Duration::from_secs(60), 16);
    let (client, other) = (addr("198.51.100.7:4000"), addr("198.51.100.8:4000"));
    let kick = Arc::new(PathKick::default());
    let tag = |n: u8| [n; TAG_LEN];
    let note = |n: u8, index: usize, remote: SocketAddr| {
        let stamp = replies.needs_arrival(remote, index).expect("worth a note");
        replies.arrived(&tag(n), index, remote, stamp);
    };

    // No note waits: nothing to look up.
    replies.authenticated(&tag(1), true, &kick, None);
    assert_eq!(replies.len(), 0);

    note(1, 2, client);
    assert_eq!((replies.get(client), replies.arrivals_pending()), (0, 1));
    // The packet of another datagram changes nothing.
    replies.authenticated(&tag(9), true, &kick, None);
    assert_eq!((replies.get(client), replies.arrivals_pending()), (0, 1));
    replies.authenticated(&tag(1), true, &kick, None);
    assert_eq!((replies.get(client), replies.arrivals_pending()), (2, 0));
    assert!(kick.open());

    // A copy of the datagram that arrives on another socket before the packet was
    // opened does not count: the first arrival does.
    let kick = Arc::new(PathKick::default());
    note(2, 2, other);
    replies.arrived(&tag(2), 3, other, 0);
    replies.authenticated(&tag(2), true, &kick, None);
    assert_eq!((replies.get(other), replies.arrivals_pending()), (2, 0));
    // One that arrives after it does not either: the packet is opened once more
    // (quinn looks for duplicates after decryption) and its number is not new.
    let kick = Arc::new(PathKick::default());
    note(2, 3, other);
    note(1, 0, client);
    replies.authenticated(&tag(2), false, &kick, None);
    replies.authenticated(&tag(1), false, &kick, None);
    assert_eq!((replies.get(other), replies.get(client)), (2, 2));
    assert_eq!(replies.arrivals_pending(), 0);
    assert!(!kick.open());
    assert_eq!(replies.withheld(), 0);
}

/// A datagram that passed the filter and that no key opens (it takes a connection
/// id that somebody read on the path to make one) leaves a note nobody reads. It
/// is given up, so that the packets of all connections stop looking for theirs.
#[test]
fn the_note_of_an_arrival_nobody_decrypted_is_given_up() {
    let replies = ReplyPorts::new(Duration::from_secs(60), 16);
    let client = addr("198.51.100.7:4000");
    replies.arrived(&[1; TAG_LEN], 1, client, 0);
    replies.expire_arrivals(ARRIVAL_SECONDS - 1);
    assert_eq!(replies.arrivals_pending(), 1);
    replies.expire_arrivals(ARRIVAL_SECONDS);
    assert_eq!(replies.arrivals_pending(), 0);
    // Looked through once in that time, whoever asks.
    replies.arrived(&[2; TAG_LEN], 1, client, ARRIVAL_SECONDS as u16);
    replies.arrived(&[3; TAG_LEN], 1, client, ARRIVAL_SECONDS as u16 + 1);
    replies.expire_arrivals(ARRIVAL_SECONDS + 1);
    assert_eq!(replies.arrivals_pending(), 2);
    replies.expire_arrivals(2 * ARRIVAL_SECONDS);
    assert_eq!(replies.arrivals_pending(), 1);
    replies.expire_arrivals(3 * ARRIVAL_SECONDS + 1);
    assert_eq!((replies.arrivals_pending(), replies.len()), (0, 0));
}

/// Whoever has a user's key can write any source address on the packets of his
/// own connection. They open under his keys and are new, and do not move the
/// entry of an address that is another connection's.
#[test]
fn a_connection_does_not_move_the_entry_of_an_address_that_is_anothers() {
    use crate::congestion::PathKick;
    let replies = ReplyPorts::new(Duration::from_secs(60), 16);
    let (hers, his) = (addr("198.51.100.7:4000"), addr("203.0.113.5:6000"));
    let connection = |remote| {
        let kick = Arc::new(PathKick::default());
        kick.confirm();
        assert!(replies.claim_began(remote, &kick));
        kick
    };
    let (alice, eve) = (connection(hers), connection(his));
    replies.heard_authenticated(hers, 1, &alice, false);
    replies.heard_authenticated(his, 2, &eve, false);
    assert_eq!((replies.get(hers), replies.get(his)), (1, 2));
    let alice = {
        // A kick is not given twice in a moment: a new one to see the next.
        drop(alice);
        connection(hers)
    };

    // His packets with her address on them, to his port.
    let mut withheld = 0;
    let mut tries = |claimed: Option<Claim>| {
        replies.heard_authenticated(hers, 2, &eve, false);
        withheld += 1;
        assert_eq!((replies.get(hers), replies.withheld()), (1, withheld));
        assert!(!alice.open());
        assert_eq!(replies.claim_at(hers, &eve), claimed);
    };
    tries(None);
    // quinn takes the first of them for a change of address and tries the
    // address: his connection is known there, and that is all.
    assert!(replies.claim(hers, &eve));
    tries(Some(Claim::Tried));
    // He keeps it up for half a minute, and his connection counts as one that
    // stayed there. Hers began there.
    assert!(replies.claim_stayed(hers, &eve));
    tries(Some(Claim::Stayed));
    // What quinn tries afterwards does not take that back, nor add to it.
    assert!(replies.claim(hers, &eve));
    tries(Some(Claim::Stayed));

    // Her own packets move her entry as before, and only she is kicked.
    replies.heard_authenticated(hers, 3, &alice, false);
    assert_eq!((replies.get(hers), replies.withheld()), (3, withheld));
    assert!(alice.open());

    // An address at which a connection stayed is that connection's against one
    // that only tries it, and two that stayed or two that only try are equals.
    let (moved, tried) = (addr("198.51.100.7:4711"), addr("198.51.100.7:4712"));
    assert!(replies.claim_stayed(moved, &alice));
    assert!(replies.claim(moved, &eve));
    replies.heard_authenticated(moved, 2, &eve, false);
    assert_eq!((replies.get(moved), replies.withheld()), (0, withheld + 1));
    replies.heard_authenticated(moved, 1, &alice, false);
    assert_eq!(replies.get(moved), 1);
    assert!(replies.claim(tried, &alice));
    replies.heard_authenticated(tried, 2, &eve, false);
    replies.heard_authenticated(tried, 2, &alice, false);
    assert_eq!((replies.get(tried), replies.withheld()), (2, withheld + 1));

    // A connection whose handshake did not complete holds no address against
    // anybody: its first flight may have had any address written on it.
    let begun = addr("198.51.100.9:4000");
    let never = Arc::new(PathKick::default());
    assert!(replies.claim_began(begun, &never));
    replies.heard_authenticated(begun, 2, &eve, false);
    assert_eq!((replies.get(begun), replies.withheld()), (2, withheld + 1));

    // Once her connection ended, the address is nobody's.
    drop(alice);
    replies.heard_authenticated(hers, 2, &eve, false);
    assert_eq!((replies.get(hers), replies.withheld()), (2, withheld + 1));
}

/// A first flight has a source address that nothing has verified. Where a
/// connection lives whose handshake completed, the flight moves nothing and
/// kicks nobody; its answers still leave from the socket it came to.
#[test]
fn a_first_flight_does_not_move_the_entry_of_a_connected_client() {
    use crate::congestion::PathKick;
    let replies = ReplyPorts::new(Duration::from_secs(60), 16);
    let (hers, fresh) = (addr("198.51.100.7:4000"), addr("198.51.100.8:4000"));
    let key = ReplyPorts::key(hers);

    // Nobody lives at the address: the flight is heard like before.
    replies.heard_first_flight(fresh, 2);
    assert_eq!((replies.get(fresh), replies.flight_port(fresh)), (2, None));
    // Nor does a connection whose handshake did not complete hold it.
    let begun = Arc::new(PathKick::default());
    assert!(replies.claim_began(fresh, &begun));
    replies.heard_first_flight(fresh, 3);
    assert_eq!((replies.get(fresh), replies.flight_port(fresh)), (3, None));
    assert!(!begun.open());

    let alice = Arc::new(PathKick::default());
    alice.confirm();
    assert!(replies.claim_began(hers, &alice));
    replies.heard_authenticated(hers, 1, &alice, false);
    drop(alice);
    let alice = Arc::new(PathKick::default());
    alice.confirm();
    assert!(replies.claim_began(hers, &alice));
    assert_eq!(replies.needs_arrival(hers, 1), None);

    // A first flight with her address on it, to another socket.
    replies.heard_first_flight(hers, 2);
    assert_eq!(replies.get(hers), 1, "her packets leave as before");
    assert_eq!(
        replies.flight_port(hers),
        Some(2),
        "the answer to the flight"
    );
    assert_eq!(replies.flight_port(fresh), None);
    assert!(!alice.open());
    // Its Handshake packet is waited for, also on the socket she is known on.
    assert!(replies.needs_arrival(hers, 1).is_some());
    assert!(replies.needs_arrival(hers, 2).is_some());
    // The flight came of somebody else: no Handshake packet follows, and the
    // socket of the flight is forgotten after a moment.
    assert_eq!(replies.flight_at(&key, FLIGHT_SECONDS - 1), Some(2));
    assert_eq!(replies.flight_at(&key, FLIGHT_SECONDS), None);
    assert_eq!(replies.flights_len.load(Ordering::Relaxed), 0);
    assert_eq!(replies.flight_port(hers), None);
    assert_eq!(replies.needs_arrival(hers, 1), None);

    // It was she who began again from the same address: the Handshake packet of
    // the new connection opens, and moves the entry whatever lives there.
    replies.heard_first_flight(hers, 2);
    let again = Arc::new(PathKick::default());
    assert!(replies.claim_began(hers, &again));
    replies.heard_authenticated(hers, 2, &again, true);
    assert_eq!((replies.get(hers), replies.flight_port(hers)), (2, None));
    assert!(again.open() && !alice.open());
    assert_eq!(replies.withheld(), 0);
    // The address on a note is that of the first datagram with the packet's tag,
    // which somebody on the path may have sent ahead as a copy with another
    // address on it. quinn took the packet from the address its connection began
    // at: a Handshake packet moves the entry of that address without being
    // asked, and says nothing about any other, be it a client's or nobody's.
    let third = Arc::new(PathKick::default());
    assert!(replies.claim_began(fresh, &third));
    let entries = replies.len();
    replies.arrived(&[7; TAG_LEN], 3, hers, 0);
    replies.authenticated(&[7; TAG_LEN], true, &third, Some(fresh));
    assert_eq!((replies.get(hers), replies.withheld()), (2, 0));
    replies.arrived(&[9; TAG_LEN], 3, addr("203.0.113.99:9"), 0);
    replies.authenticated(&[9; TAG_LEN], true, &third, Some(fresh));
    assert_eq!((replies.len(), replies.arrivals_pending()), (entries, 0));
    assert!(!third.open());
    replies.arrived(&[8; TAG_LEN], 1, fresh, 0);
    replies.authenticated(&[8; TAG_LEN], true, &third, Some(fresh));
    assert_eq!((replies.get(fresh), replies.withheld()), (1, 0));
    assert!(third.open());
}

/// When all places at an address are taken, a connection that began there takes
/// that of one that only came there later.
#[test]
fn the_connection_that_began_at_an_address_gets_a_place_there() {
    use crate::congestion::PathKick;
    let replies = ReplyPorts::new(Duration::from_secs(60), 16);
    let address = addr("198.51.100.7:4000");
    let confirmed = || {
        let kick = Arc::new(PathKick::default());
        kick.confirm();
        kick
    };
    // Connections of one user, each made to stay at the address of another.
    let stayed: Vec<_> = (0..PATHS_PER_ADDRESS).map(|_| confirmed()).collect();
    for kick in &stayed {
        assert!(replies.claim_stayed(address, kick));
    }
    let one_more = confirmed();
    assert!(!replies.claim(address, &one_more));
    assert!(!replies.claim_stayed(address, &one_more));
    // The client whose address it is begins a connection.
    let client = confirmed();
    assert!(replies.claim_began(address, &client));
    assert_eq!(replies.claim_at(address, &client), Some(Claim::Began));
    assert_eq!(
        stayed
            .iter()
            .filter(|kick| replies.claim_at(address, kick).is_some())
            .count(),
        PATHS_PER_ADDRESS - 1
    );
    // The address is the client's against all of them.
    for kick in &stayed {
        replies.heard_authenticated(address, 2, kick, false);
    }
    assert_eq!(replies.get(address), 0);
    assert_eq!(replies.withheld(), PATHS_PER_ADDRESS as u64);
    replies.heard_authenticated(address, 1, &client, false);
    assert_eq!(replies.get(address), 1);
    // What a connection is known as only grows.
    assert!(replies.claim(address, &client));
    assert!(replies.claim_stayed(address, &client));
    assert_eq!(replies.claim_at(address, &client), Some(Claim::Began));
}

#[test]
fn the_segmentation_limit_only_falls() {
    assert_eq!(fold_gso(64, 64), 64);
    assert_eq!(fold_gso(64, 1), 1);
    assert_eq!(fold_gso(1, 64), 1);
    assert_eq!(fold_gso(usize::MAX, 10), 10);
    assert_eq!(fold_gso(8, 0), 1, "a limit is at least one datagram");
}

#[test]
fn socket_buffers_shrink_with_the_number_of_ports() {
    assert_eq!(socket_buffer(1), 8 << 20);
    assert_eq!(socket_buffer(64), 8 << 20);
    assert_eq!(socket_buffer(128), 4 << 20);
    assert_eq!(socket_buffer(512), 1 << 20);
    assert_eq!(socket_buffer(1024), 1 << 20);
    assert_eq!(socket_buffer(0), 8 << 20);
}

/// Reads until `want` datagrams arrived or nothing came for 300 ms; returns the
/// datagrams with the address quinn would see.
async fn read_all(socket: &BudSocket, want: usize) -> Vec<(Vec<u8>, SocketAddr)> {
    let mut got = Vec::new();
    while got.len() < want {
        let mut storage = vec![vec![0u8; 65535]; 4];
        let mut metas = [RecvMeta::default(); 4];
        let mut bufs: Vec<IoSliceMut<'_>> =
            storage.iter_mut().map(|b| IoSliceMut::new(b)).collect();
        let polled = tokio::time::timeout(
            Duration::from_millis(300),
            std::future::poll_fn(|cx| socket.poll_recv(cx, &mut bufs, &mut metas)),
        )
        .await;
        drop(bufs);
        let Ok(count) = polled else { break };
        for (buf, meta) in storage.iter().zip(&metas).take(count.unwrap()) {
            if meta.len > 0 {
                for datagram in buf[..meta.len].chunks(meta.stride) {
                    got.push((datagram.to_vec(), meta.addr));
                }
            }
        }
    }
    got
}

async fn plain_send(socket: &BudSocket, destination: SocketAddr, datagram: &[u8]) {
    for port in &socket.ports {
        port.io.writable().await.unwrap();
    }
    socket
        .try_send(&Transmit {
            destination,
            ecn: None,
            contents: datagram,
            segment_size: None,
            src_ip: None,
        })
        .unwrap();
}

/// A server on three ports reads all of them through one socket, and answers each
/// client from the port it was last heard on.
#[tokio::test]
async fn a_listener_on_several_ports_answers_from_the_port_last_heard() {
    let sockets: Vec<std::net::UdpSocket> = (0..3)
        .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let ports: Vec<SocketAddr> = sockets.iter().map(|s| s.local_addr().unwrap()).collect();
    let counters = Arc::new(SocketCounters::default());
    let server = BudSocket::listening(
        sockets,
        Some(Arc::new(ReplyPorts::new(Duration::from_secs(60), 16))),
        Mask::new(&KEY),
        Arc::new(RejectMarked),
        counters.clone(),
    )
    .unwrap();
    assert_eq!(server.port_count(), 3);
    assert_eq!(server.local_addr().unwrap(), ports[0]);
    assert!(server.max_transmit_segments() >= 1);

    let (client, _) = socket();
    let client_addr = client.local_addr().unwrap();
    let peer = tokio::net::UdpSocket::from_std({
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        socket
    })
    .unwrap();

    let replies = server.replies().unwrap();
    let kick = Arc::new(crate::congestion::PathKick::default());
    let tag = |datagram: &[u8]| *datagram.last_chunk::<TAG_LEN>().unwrap();
    // What the key of the client's connection says when it opened a packet.
    let opened = |datagram: &[u8], fresh| replies.authenticated(&tag(datagram), fresh, &kick, None);

    // One datagram to each port; all of them come out of the one socket.
    for (index, port) in ports.iter().enumerate() {
        plain_send(&client, *port, &plain(100 + index, 0x40, index as u8)).await;
    }
    let mut got = read_all(&server, 3).await;
    got.sort();
    assert_eq!(got.len(), 3);
    assert!(got.iter().all(|(_, from)| *from == client_addr));
    // That a datagram passed the filter moves nothing: where it arrived is noted
    // for the key that opens its packet. Not on the first port, where the client
    // is answered from anyway.
    assert_eq!((replies.get(client_addr), replies.len()), (0, 0));
    assert_eq!(replies.arrivals_pending(), 2);
    // The packets are opened: the client is answered from the port of the last.
    for index in 0..3 {
        opened(&plain(100 + index, 0x40, index as u8), true);
    }
    assert_eq!(replies.arrivals_pending(), 0);
    assert_eq!(replies.get(client_addr), 2);
    assert!(kick.open());
    // A packet that opened and was not new (an old one, sent again by somebody)
    // takes its note along and moves nothing.
    plain_send(&client, ports[1], &plain(91, 0x40, 9)).await;
    assert_eq!(read_all(&server, 1).await.len(), 1);
    assert_eq!(replies.arrivals_pending(), 1);
    opened(&plain(91, 0x40, 9), false);
    assert_eq!(
        (replies.arrivals_pending(), replies.get(client_addr)),
        (0, 2)
    );
    // On the port the client is known on, a datagram leaves a note once in a
    // second at most.
    for second in 0..20 {
        plain_send(&client, ports[2], &plain(92, 0x40, second)).await;
    }
    assert_eq!(read_all(&server, 20).await.len(), 20);
    assert!(replies.arrivals_pending() <= 2);
    opened(&plain(92, 0x40, 0), true);
    assert_eq!(
        (replies.arrivals_pending(), replies.get(client_addr)),
        (0, 2)
    );

    let reply = async |server: &BudSocket, to: SocketAddr, peer: &tokio::net::UdpSocket| {
        plain_send(server, to, &plain(80, 0x40, 1)).await;
        let mut buf = [0u8; 2048];
        tokio::time::timeout(Duration::from_secs(5), peer.recv_from(&mut buf))
            .await
            .expect("a reply")
            .unwrap()
            .1
    };
    // A client nobody heard of is answered from the first port,
    assert_eq!(
        reply(&server, peer.local_addr().unwrap(), &peer).await,
        ports[0]
    );
    // the known one from its port.
    plain_send(&server, client_addr, &plain(80, 0x40, 1)).await;
    let answer = read_all(&client, 1).await;
    assert_eq!(answer.len(), 1);
    assert_eq!(answer[0].1, ports[2]);
    // A datagram the filter dropped leaves no note.
    plain_send(&client, ports[1], &plain(93, 0x40, 0xee)).await;
    assert!(read_all(&server, 1).await.is_empty());
    assert_eq!(
        (replies.arrivals_pending(), replies.get(client_addr)),
        (0, 2)
    );
    // Back on the first port, the entry goes.
    plain_send(&client, ports[0], &plain(94, 0x40, 3)).await;
    assert_eq!(read_all(&server, 1).await.len(), 1);
    assert_eq!((replies.arrivals_pending(), replies.len()), (1, 1));
    opened(&plain(94, 0x40, 3), true);
    assert_eq!((replies.arrivals_pending(), replies.len()), (0, 0));
    assert!(format!("{server:?}").contains("sockets: 3"));
}

/// Says of a datagram whose second byte is `0xf1` that it is a verified first
/// flight, of `0xf0` that it is one that came before; admits the others.
struct Flights;

impl Admission for Flights {
    fn admit(&self, _shape: Shape, datagram: &[u8], _remote: SocketAddr) -> Admit {
        match datagram[1] {
            0xf1 => Admit::FirstFlight { fresh: true },
            0xf0 => Admit::FirstFlight { fresh: false },
            _ => Admit::Accept,
        }
    }
}

/// A verified first flight is heard at once: there is no key yet that could open
/// anything. Its answer leaves from the port it came to. A copy of it is not
/// heard again, and where a connection lives the flight moves nothing: only the
/// packets with a long header go to its port, which a connection whose handshake
/// completed does not send.
#[tokio::test]
async fn a_first_flight_is_answered_from_the_port_it_came_to() {
    use crate::congestion::PathKick;
    let sockets: Vec<std::net::UdpSocket> = (0..3)
        .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let ports: Vec<SocketAddr> = sockets.iter().map(|s| s.local_addr().unwrap()).collect();
    let server = BudSocket::listening(
        sockets,
        Some(Arc::new(ReplyPorts::new(Duration::from_secs(60), 16))),
        Mask::new(&KEY),
        Arc::new(Flights),
        Arc::default(),
    )
    .unwrap();
    let replies = server.replies().unwrap();
    let (client, _) = socket();
    let client_addr = client.local_addr().unwrap();
    // Where the server's next datagram to the client comes from; `first` is its
    // first byte, which says whether its header is a long one.
    let answer = async |first: u8| {
        plain_send(&server, client_addr, &plain(80, first, 1)).await;
        let got = read_all(&client, 1).await;
        assert_eq!(got.len(), 1);
        got[0].1
    };

    plain_send(&client, ports[1], &plain(1200, 0xc0, 0xf1)).await;
    assert_eq!(read_all(&server, 1).await.len(), 1);
    assert_eq!(
        (replies.get(client_addr), replies.arrivals_pending()),
        (1, 0)
    );
    assert_eq!(
        (answer(0xc0).await, answer(0x40).await),
        (ports[1], ports[1])
    );
    // The same datagram once more, to another port: passed on to quinn, which
    // knows it for a duplicate, and nothing else.
    plain_send(&client, ports[2], &plain(1200, 0xc0, 0xf0)).await;
    assert_eq!(read_all(&server, 1).await.len(), 1);
    assert_eq!(
        (replies.get(client_addr), replies.arrivals_pending()),
        (1, 0)
    );
    // The flight again under a new packet number, to the port the client went on
    // to because the first one did not answer.
    plain_send(&client, ports[2], &plain(1200, 0xc0, 0xf1)).await;
    assert_eq!(read_all(&server, 1).await.len(), 1);
    assert_eq!(replies.get(client_addr), 2);
    assert_eq!(
        (answer(0xc0).await, answer(0x40).await),
        (ports[2], ports[2])
    );

    // The handshake completed, and the client is known at its address.
    let kick = Arc::new(PathKick::default());
    kick.confirm();
    assert!(replies.claim_began(client_addr, &kick));
    // A first flight with that address on it comes to another port.
    plain_send(&client, ports[1], &plain(1200, 0xc0, 0xf1)).await;
    assert_eq!(read_all(&server, 1).await.len(), 1);
    assert_eq!(replies.get(client_addr), 2);
    assert!(!kick.open());
    // The answer to the flight leaves from there, and the packets of the
    // connection from where they did before.
    assert_eq!(
        (answer(0xe0).await, answer(0x40).await),
        (ports[1], ports[2])
    );
    // The Handshake packet of the new connection is waited for on any port: it
    // was the client that began again.
    let handshake = plain(300, 0x41, 2);
    plain_send(&client, ports[1], &handshake).await;
    assert_eq!(read_all(&server, 1).await.len(), 1);
    assert_eq!(replies.arrivals_pending(), 1);
    let again = Arc::new(PathKick::default());
    assert!(replies.claim_began(client_addr, &again));
    replies.authenticated(
        handshake.last_chunk::<TAG_LEN>().unwrap(),
        true,
        &again,
        Some(client_addr),
    );
    assert_eq!(
        (replies.get(client_addr), replies.flight_port(client_addr)),
        (1, None)
    );
    assert_eq!(
        (answer(0xe0).await, answer(0x40).await),
        (ports[1], ports[1])
    );
    assert!(again.open() && !kick.open());
}

/// A socket set does not starve a quiet port behind a busy one, and a poller on it
/// only waits for a socket that refused a datagram.
#[tokio::test]
async fn every_port_of_a_listener_gets_read() {
    let sockets: Vec<std::net::UdpSocket> = (0..4)
        .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let ports: Vec<SocketAddr> = sockets.iter().map(|s| s.local_addr().unwrap()).collect();
    let server = Arc::new(
        BudSocket::listening(
            sockets,
            Some(Arc::new(ReplyPorts::new(Duration::from_secs(60), 16))),
            Mask::new(&KEY),
            Arc::new(AdmitAll),
            Arc::default(),
        )
        .unwrap(),
    );
    let (client, _) = socket();
    // Nothing to read at first: every socket's waker gets registered.
    assert!(read_all(&server, 1).await.is_empty());
    for round in 0..40u8 {
        // Most of it to one port, one datagram to another.
        for index in 0..5u8 {
            plain_send(&client, ports[1], &plain(100, 0x40, index)).await;
        }
        plain_send(
            &client,
            ports[usize::from(round % 4)],
            &plain(60, 0x40, round),
        )
        .await;
    }
    let got = read_all(&server, 240).await;
    assert_eq!(got.len(), 240);
    assert_eq!(got.iter().filter(|(data, _)| data.len() == 60).count(), 40);

    // Nothing refused a datagram on this thread: the poller does not wait.
    let waker = Arc::new(CountingWaker::default());
    let mut poller: Pin<Box<dyn UdpPoller>> = server.clone().create_io_poller();
    let std_waker = Waker::from(waker.clone());
    let mut cx = Context::from_waker(&std_waker);
    assert!(matches!(
        poller.as_mut().poll_writable(&mut cx),
        Poll::Ready(Ok(()))
    ));
    // One that did is waited for (and is writable again at once here).
    BLOCKED.set(Some((server.id(), 2)));
    let polled = tokio::time::timeout(
        Duration::from_secs(5),
        std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)),
    )
    .await
    .expect("writable");
    assert!(polled.is_ok());
    assert_eq!(BLOCKED.take(), None);

    // What another socket set left behind on this thread is not this poller's: the
    // other set may have more sockets than this one, and its entry stays for it.
    let foreign = Some((server.id() + 1, 1000));
    BLOCKED.set(foreign);
    assert!(matches!(
        poller.as_mut().poll_writable(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(BLOCKED.get(), foreign);
    // An entry of this set that names no socket of it is dropped.
    BLOCKED.set(Some((server.id(), 1000)));
    assert!(matches!(
        poller.as_mut().poll_writable(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(BLOCKED.take(), None);
}

/// A client with a port set: datagrams go to the port in use, and everything from a
/// port of the server's set is presented under the address quinn connected to.
#[tokio::test]
async fn a_hopping_client_sends_to_its_port_and_takes_every_port_of_the_set() {
    use crate::hop::{Hop, HopConfig};
    use crate::ports::PortSet;
    use crate::session::ClientOutcome;

    // Three "server ports" and one port that is not in the set.
    let servers: Vec<Arc<BudSocket>> = (0..4).map(|_| socket().0).collect();
    let addrs: Vec<SocketAddr> = servers.iter().map(|s| s.local_addr().unwrap()).collect();
    let set = format!(
        "{},{},{}",
        addrs[0].port(),
        addrs[1].port(),
        addrs[2].port()
    );
    let mut config = HopConfig::new(PortSet::parse(&set).unwrap());
    config.interval = None;
    config.first_port = Some(addrs[1].port());
    let canonical = addrs[0];
    let hop = Hop::new(
        canonical,
        config,
        Arc::new(ClientOutcome::default()),
        Arc::default(),
        Instant::now(),
        &mut random_below,
    );
    let shared = hop.shared().clone();
    let counters = Arc::new(SocketCounters::default());
    let client = BudSocket::hopping(
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
        hop,
        Mask::new(&KEY),
        Arc::new(AdmitAll),
        counters.clone(),
    )
    .unwrap();
    assert!(client.hop().is_some());
    let client_addr = client.local_addr().unwrap();

    // quinn sends to the address it connected to; the datagram goes to the port in use.
    plain_send(&client, canonical, &plain(100, 0x40, 1)).await;
    assert_eq!(read_all(&servers[1], 1).await.len(), 1);
    assert!(read_all(&servers[0], 1).await.is_empty());

    // From the port in use: delivered under the canonical address. That it passed
    // the filter is no answer yet: where it came from is noted for the key that
    // opens its packet.
    let current = addrs[1].port();
    let tag = |datagram: &[u8]| *datagram.last_chunk::<TAG_LEN>().unwrap();
    plain_send(&servers[1], client_addr, &plain(70, 0x40, 2)).await;
    let got = read_all(&client, 1).await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].1, canonical);
    assert_eq!(
        (shared.arrivals_pending(), shared.answered(current)),
        (1, false)
    );
    // From another port of the set: delivered the same way, and not noted.
    plain_send(&servers[2], client_addr, &plain(71, 0x40, 3)).await;
    let got = read_all(&client, 1).await;
    assert_eq!((got.len(), got[0].1), (1, canonical));
    // From a port outside the set: under its own address, for the filter to drop.
    plain_send(&servers[3], client_addr, &plain(72, 0x40, 4)).await;
    let got = read_all(&client, 1).await;
    assert_eq!((got.len(), got[0].1), (1, addrs[3]));
    assert_eq!(
        (shared.arrivals_pending(), shared.answered(current)),
        (1, false)
    );

    // A packet that opened and was not new (a recorded datagram, sent again) is no
    // answer and takes its note along; one that was new is.
    shared.authenticated(&tag(&plain(71, 0x40, 3)), true);
    assert_eq!(
        (shared.arrivals_pending(), shared.answered(current)),
        (1, false)
    );
    shared.authenticated(&tag(&plain(70, 0x40, 2)), false);
    assert_eq!(
        (shared.arrivals_pending(), shared.answered(current)),
        (0, false)
    );
    plain_send(&servers[1], client_addr, &plain(73, 0x40, 2)).await;
    assert_eq!(read_all(&client, 1).await.len(), 1);
    shared.authenticated(&tag(&plain(73, 0x40, 2)), true);
    assert_eq!(
        (shared.arrivals_pending(), shared.answered(current)),
        (0, true)
    );
    // While the port counts as answered, nothing more is noted.
    plain_send(&servers[1], client_addr, &plain(74, 0x40, 2)).await;
    assert_eq!(read_all(&client, 1).await.len(), 1);
    assert_eq!(shared.arrivals_pending(), 0);
    // The send path looks, and the next datagram is noted again.
    plain_send(&client, canonical, &plain(100, 0x40, 6)).await;
    assert_eq!(read_all(&servers[1], 1).await.len(), 1);
    assert!(!shared.answered(current));
    plain_send(&servers[1], client_addr, &plain(75, 0x40, 2)).await;
    assert_eq!(read_all(&client, 1).await.len(), 1);
    assert_eq!(shared.arrivals_pending(), 1);

    // Three more datagrams and two seconds would be needed to leave the port, and
    // the request of the tunnel does it at once.
    assert_eq!(shared.stats().current_port, addrs[1].port());
    shared.request_leave(shared.generation());
    plain_send(&client, canonical, &plain(100, 0x40, 5)).await;
    let now = shared.stats().current_port;
    assert_ne!(now, addrs[1].port());
    assert_eq!(shared.stats().unacked, 1);
    let index = addrs.iter().position(|addr| addr.port() == now).unwrap();
    assert_eq!(read_all(&servers[index], 1).await.len(), 1);
}
