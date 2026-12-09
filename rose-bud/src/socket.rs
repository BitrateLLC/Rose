//! The UDP socket handed to quinn: applies the datagram mask in both directions and lets
//! an [`Admission`] policy drop received datagrams before quinn can react to them.
//!
//! Built on [`quinn::udp::UdpSocketState`], so segmentation offload (GSO), receive
//! coalescing (GRO) and the don't-fragment setting that path MTU discovery needs all stay
//! in effect: the mask never changes a datagram's length.

use crate::arrival::{ArrivalTable, each_tag};
use crate::congestion::PathKick;
use crate::crypto::TAG_LEN;
use crate::hop::{Hop, HopShared, random_below};
use crate::mask::{Mask, Shape};
use quinn::udp::{BATCH_SIZE, RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncUdpSocket, UdpPoller};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::task::{Context, Poll, Wake, Waker, ready};
use std::time::{Duration, Instant};
use tokio::io::Interest;

/// What an [`Admission`] says about a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Admit {
    /// Dropped without a trace.
    Drop,
    /// Passed on to quinn.
    Accept,
    /// Passed on to quinn, and it begins a connection whose first flight this side
    /// verified from the datagram's address: the one kind of datagram from an
    /// address without a connection that is known to come from a client. `fresh`:
    /// the flight for the first time, or again under a packet number above every
    /// one it came under before. A copy of an earlier datagram of the flight is
    /// passed on as well (quinn drops it as a duplicate) but says nothing new.
    FirstFlight { fresh: bool },
}

impl Admit {
    /// Whether quinn gets to see the datagram.
    pub(crate) fn passes(self) -> bool {
        self != Self::Drop
    }
}

/// Decides which received datagrams quinn gets to see.
pub(crate) trait Admission: Send + Sync + 'static {
    /// `datagram` is already unmasked.
    fn admit(&self, shape: Shape, datagram: &[u8], remote: SocketAddr) -> Admit;
}

/// The policy of a socket without a mask, which is not asked.
#[cfg(feature = "h3")]
struct Unfiltered;

#[cfg(feature = "h3")]
impl Admission for Unfiltered {
    fn admit(&self, _: Shape, _: &[u8], _: SocketAddr) -> Admit {
        Admit::Accept
    }
}

/// Datagram counters of one socket.
#[derive(Default)]
pub(crate) struct SocketCounters {
    /// Datagrams handed to the kernel.
    pub(crate) sent: AtomicU64,
    /// Outgoing datagrams discarded because they were too short to mask (never expected).
    pub(crate) unmaskable: AtomicU64,
    /// Datagrams read from the kernel.
    pub(crate) received: AtomicU64,
    /// Received datagrams dropped before quinn saw them.
    pub(crate) dropped: AtomicU64,
    /// Reads that failed with an error other than "nothing to read".
    pub(crate) receive_errors: AtomicU64,
}

thread_local! {
    /// Scratch space for masking outgoing batches (quinn lends the plaintext immutably).
    static SEND_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    /// The socket set and, in it, the UDP socket whose send buffer the last `try_send`
    /// on this thread found full. Only written by a [`BudSocket`] with several sockets;
    /// quinn asks the poller on the same thread right after the refused send. Not
    /// every refused send is followed by that question (the endpoint's own datagrams
    /// are not), so an entry can be left behind: a poller only takes the entry of its
    /// own socket set.
    static BLOCKED: Cell<Option<(u64, usize)>> = const { Cell::new(None) };
}

/// One bound UDP socket.
struct Port {
    io: tokio::net::UdpSocket,
    state: UdpSocketState,
    /// With several sockets: queues this socket for reading and wakes the endpoint
    /// driver.
    waker: Waker,
    /// Reads of this socket that failed in a row.
    errors: AtomicU32,
}

/// Which sockets may have something to read. Only built for more than one socket.
struct Ready {
    state: Mutex<ReadyState>,
    /// The endpoint driver's waker.
    driver: Mutex<Option<Waker>>,
    /// The socket read last and the number of batches read from it in a row.
    last: AtomicUsize,
    streak: AtomicU32,
}

/// The queue and what decides whether a socket goes into it, behind one lock. As
/// separate atomic flags they lost sockets: the reader took a socket out and then
/// looked whether it paused, the end of a pause cleared that and then looked whether
/// the socket was queued, and each could see the other's old value. The socket was
/// then neither queued nor paused nor waited for, and never read again.
struct ReadyState {
    queue: VecDeque<usize>,
    /// Whether a socket is in `queue`.
    queued: Vec<bool>,
    /// Whether a socket waits out [`RECEIVE_ERROR_PAUSE`]. It is not handed out for
    /// reading then, and the end of the pause queues it.
    paused: Vec<bool>,
}

impl ReadyState {
    fn push(&mut self, index: usize, front: bool) {
        if std::mem::replace(&mut self.queued[index], true) {
            return;
        }
        if front {
            self.queue.push_front(index);
        } else {
            self.queue.push_back(index);
        }
    }
}

/// The pause of the one socket of a set without a queue.
#[derive(Default)]
struct Pause {
    /// Only changed with `waker` locked.
    set: AtomicBool,
    /// Who is told when the pause ends: the task that asked last.
    waker: Mutex<Option<Waker>>,
}

impl Pause {
    /// Whether the socket pauses. `waker` is then woken when it no longer does.
    fn holds(&self, waker: &Waker) -> bool {
        if !self.set.load(Ordering::Acquire) {
            return false;
        }
        let mut slot = self.waker.lock().unwrap();
        // Looked at again under the lock: the pause either still holds, and its end
        // finds this waker, or it is over.
        if !self.set.load(Ordering::Acquire) {
            return false;
        }
        if !slot.as_ref().is_some_and(|old| old.will_wake(waker)) {
            *slot = Some(waker.clone());
        }
        true
    }

    /// Starts a pause that ends by itself after [`RECEIVE_ERROR_PAUSE`].
    fn start(self: &Arc<Self>, waker: &Waker) {
        {
            let mut slot = self.waker.lock().unwrap();
            *slot = Some(waker.clone());
            if self.set.swap(true, Ordering::AcqRel) {
                return;
            }
        }
        let pause = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(RECEIVE_ERROR_PAUSE).await;
            let waker = {
                let mut slot = pause.waker.lock().unwrap();
                pause.set.store(false, Ordering::Release);
                slot.take()
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        });
    }
}

/// Batches read from one socket before the others get their turn.
/// Whether a read that returns fewer datagrams than it had room for has emptied the
/// socket. True where quinn-udp reads with `recvmmsg` and the runtime is told about
/// every arrival (epoll, edge-triggered); elsewhere a read takes one datagram at a
/// time and says nothing about the rest.
const SHORT_BATCH_EMPTIES: bool = cfg!(any(target_os = "linux", target_os = "android"));

const READ_STREAK: u32 = 16;

/// The number of the next socket set; see [`BudSocket::id`].
static NEXT_SOCKET_ID: AtomicU64 = AtomicU64::new(1);

/// After this many failed reads in a row a socket is read again only after
/// [`RECEIVE_ERROR_PAUSE`].
const RECEIVE_ERROR_STREAK: u32 = 8;
const RECEIVE_ERROR_PAUSE: Duration = Duration::from_millis(20);

impl Ready {
    fn new(sockets: usize) -> Self {
        Self {
            state: Mutex::new(ReadyState {
                queue: VecDeque::with_capacity(sockets),
                queued: vec![false; sockets],
                paused: vec![false; sockets],
            }),
            driver: Mutex::new(None),
            last: AtomicUsize::new(0),
            streak: AtomicU32::new(0),
        }
    }

    fn push_back(&self, index: usize) {
        self.state.lock().unwrap().push(index, false);
    }

    fn push_front(&self, index: usize) {
        self.state.lock().unwrap().push(index, true);
    }

    /// The next socket to read. One that pauses is taken out of the queue and not
    /// handed out: [`Ready::pause`] puts it back when the pause ends.
    fn pop(&self) -> Option<usize> {
        let mut state = self.state.lock().unwrap();
        loop {
            let index = state.queue.pop_front()?;
            state.queued[index] = false;
            if !state.paused[index] {
                return Some(index);
            }
        }
    }

    /// Keeps socket `index` from being read for [`RECEIVE_ERROR_PAUSE`], then queues
    /// it and wakes the driver. One pause has one task to end it.
    fn pause(self: &Arc<Self>, index: usize) {
        if std::mem::replace(&mut self.state.lock().unwrap().paused[index], true) {
            return;
        }
        let ready = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(RECEIVE_ERROR_PAUSE).await;
            {
                let mut state = ready.state.lock().unwrap();
                state.paused[index] = false;
                state.push(index, false);
            }
            ready.wake_driver();
        });
    }

    fn wake_driver(&self) {
        if let Some(waker) = &*self.driver.lock().unwrap() {
            waker.wake_by_ref();
        }
    }

    /// Queues `index` for its next read: in front, so that a socket is emptied before
    /// the next one is read, unless it had [`READ_STREAK`] batches in a row.
    fn stay(&self, index: usize) {
        if self.last.swap(index, Ordering::Relaxed) != index {
            self.streak.store(0, Ordering::Relaxed);
        }
        if self.streak.fetch_add(1, Ordering::Relaxed) + 1 >= READ_STREAK {
            self.streak.store(0, Ordering::Relaxed);
            self.push_back(index);
        } else {
            self.push_front(index);
        }
    }
}

struct PortWaker {
    index: usize,
    ready: Arc<Ready>,
}

impl Wake for PortWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.ready.push_back(self.index);
        self.ready.wake_driver();
    }
}

/// For each client address of a server with several sockets, the socket it was last
/// heard on. Entries exist only for sockets other than the first.
///
/// *Heard* means that a packet of the datagram was authenticated and new: a
/// Handshake or 1-RTT packet that the keys of a connection opened and whose number
/// was above every one before it, or a first flight that passed section 8.1 of
/// `PROTOCOL.md` for the first time or under a new packet number. A datagram that
/// only passed the socket's filter, which needs no key, writes nothing here: the
/// socket notes where it arrived (`arrivals`), and the key that opens its packet
/// reads the note ([`ReplyPorts::authenticated`]). And a packet of one connection
/// does not move the entry of an address that is another connection's
/// ([`ReplyPorts::may_move`]): whoever has a user's key can write any source
/// address on the packets of a connection of his own.
///
/// Such a user can still take entries for addresses at which no connection is
/// known. So the entry of an address at which a connection is known is never
/// given up for another address: a full table gives up entries of addresses
/// without a connection only, and an address with a connection or with a
/// verified first flight gets its entry also when nothing can go for it. The size
/// of the table bounds the entries of addresses without a connection; the others
/// are two per connection at most (the address that lasted and the one after it)
/// and those of the first flights of a moment ago. For an address without a
/// connection a full table is searched at most once per second unless a whole
/// share of it can go, so that made-up addresses cost no search each.
pub(crate) struct ReplyPorts {
    map: RwLock<HashMap<SocketAddr, ReplyEntry>>,
    /// Where the datagrams arrived whose packets may still move an entry: the
    /// socket and the address, under the authentication tags of those packets.
    arrivals: ArrivalTable<(u16, SocketAddr)>,
    /// The second `arrivals` was last looked through for notes nobody read.
    arrivals_swept: AtomicU32,
    /// The sockets of first flights from addresses whose entry is not theirs to
    /// move; see [`ReplyPorts::heard_first_flight`].
    flights: Mutex<Flights>,
    /// The size of `flights`, so that nobody locks an empty table.
    flights_len: AtomicUsize,
    /// Packets that were authenticated and new, and did not move the entry of
    /// their address because it is another connection's.
    withheld: AtomicU64,
    /// The connections to tell when their client is heard on another socket: for
    /// each address the connections known there, [`PATHS_PER_ADDRESS`] at most.
    paths: Mutex<Paths>,
    /// The size at which `paths` is next swept for connections that ended.
    paths_sweep_at: AtomicUsize,
    /// Seconds without a datagram after which an entry may go.
    ttl: u32,
    capacity: usize,
    /// The size at which the next sweep for expired entries runs.
    sweep_at: AtomicUsize,
    evicted: AtomicU64,
    /// Datagrams that got no entry: the table was full, and nothing could go for them.
    refused: AtomicU64,
    /// Entries of addresses without a connection: those the last search of a full
    /// table left, and every entry made since. Too high by the entries made since
    /// for addresses with a connection, which costs a search; too low by the
    /// connections that ended since and the first flights no connection came of,
    /// which the next search finds, a second later at most.
    spare: AtomicUsize,
    /// The second of the last search of a full table, plus one; 0: none yet.
    searched: AtomicU32,
    /// Searches of a full table.
    searches: AtomicU64,
    /// Looks at the address of a connection's client, by whoever follows it.
    looks: AtomicU64,
    started: Instant,
}

struct ReplyEntry {
    index: AtomicU16,
    /// Seconds since the table was made.
    seen: AtomicU32,
    /// The second from which the entry is one of an address without a connection
    /// unless a connection is known there; 0 when no first flight came from the
    /// address. A verified first flight is noted here before the listener has
    /// made the connection and told the table of it, a moment later: until then
    /// the entry is that of a client like any other, and a search of the table
    /// in between must not take it.
    begun: AtomicU32,
}

/// The entry of a verified first flight is kept as that of a client for the second
/// of the flight and the one after it.
const FLIGHT_SECONDS: u32 = 2;

/// Entries of the reply table of a server; one that is full evicts.
pub(crate) const REPLY_PORTS_CAPACITY: usize = 65_536;

/// The reply table is not swept for expired entries below this size.
const REPLY_PORTS_MIN_SWEEP: usize = 1024;

/// A full reply table makes room by this share of its entries, the oldest ones.
const EVICTION_SHARE: usize = 16;

/// The table of connections to kick is not swept for ended ones below this size.
const PATHS_MIN_SWEEP: usize = 1024;

/// Connections the reply table knows at one address. More than one is rare: a
/// client that began again from the same socket before its last connection was
/// given up, an address quinn tries for a connection. The bound is for whoever
/// holds a user's key and writes one address on many first flights: every
/// connection known at an address is looked at for every change of socket there.
/// Such a sender does not get his handshakes completed at an address that is not
/// his, so a connection whose handshake completed takes the place of one whose
/// handshake did not when all places are taken.
const PATHS_PER_ADDRESS: usize = 4;

/// How a connection came to an address, weakest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Claim {
    /// quinn has the connection's client there now. It changes to an address before
    /// it has verified it, for one packet with that source address written on it.
    Tried,
    /// quinn had the client there for long enough to have verified the address, or
    /// to have gone back (`PATH_LOOKS` of `crate::server`). A sender who goes on
    /// writing the address on his packets gets there as well.
    Stayed,
    /// The first flight of the connection came from there. Its handshake completes
    /// for somebody who receives at that address and for nobody else: message 2
    /// goes there, and without it there are no keys.
    Began,
}

/// A connection the table knows at an address.
struct Known {
    kick: Weak<PathKick>,
    claim: Claim,
}

impl Known {
    fn is(&self, kick: &Arc<PathKick>) -> bool {
        std::ptr::eq(self.kick.as_ptr(), Arc::as_ptr(kick))
    }

    fn lives(&self) -> bool {
        self.kick.strong_count() > 0
    }

    /// Whether the connection lives and its handshake completed.
    fn confirmed(&self) -> bool {
        self.kick.upgrade().is_some_and(|kick| kick.confirmed())
    }
}

type Paths = HashMap<SocketAddr, Vec<Known>>;

/// The sockets of the first flights of a moment ago that came from addresses at
/// which a connection whose handshake completed is known.
#[derive(Default)]
struct Flights {
    /// For each such address the socket and the second from which the entry no
    /// longer counts.
    ports: HashMap<SocketAddr, (u16, u32)>,
    /// The second in which entries that no longer count were last taken out.
    purged: u32,
}

/// The table of a server's arrivals: 64 shards of 64 buckets, 16 384 notes, made
/// once (about 800 kB).
const ARRIVAL_SHARDS: usize = 64;
const ARRIVAL_BUCKETS: usize = 64;

/// A note of an arrival is given up when its packet was not decrypted within this
/// many seconds: it was not one any key of this server opens.
const ARRIVAL_SECONDS: u32 = 2;

impl ReplyPorts {
    pub(crate) fn new(ttl: Duration, capacity: usize) -> Self {
        Self {
            map: RwLock::new(HashMap::new()),
            arrivals: ArrivalTable::new(
                ARRIVAL_SHARDS,
                ARRIVAL_BUCKETS,
                (0, SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)),
            ),
            arrivals_swept: AtomicU32::new(0),
            flights: Mutex::default(),
            flights_len: AtomicUsize::new(0),
            withheld: AtomicU64::new(0),
            paths: Mutex::new(HashMap::new()),
            paths_sweep_at: AtomicUsize::new(PATHS_MIN_SWEEP),
            ttl: ttl.as_secs().min(u64::from(u32::MAX)) as u32,
            capacity: capacity.max(1),
            sweep_at: AtomicUsize::new(REPLY_PORTS_MIN_SWEEP),
            evicted: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            spare: AtomicUsize::new(0),
            searched: AtomicU32::new(0),
            searches: AtomicU64::new(0),
            looks: AtomicU64::new(0),
            started: Instant::now(),
        }
    }

    /// Address and port only: an IPv6 socket address also carries a flow label and a
    /// scope id.
    pub(crate) fn key(remote: SocketAddr) -> SocketAddr {
        SocketAddr::new(remote.ip(), remote.port())
    }

    fn now(&self) -> u32 {
        self.started.elapsed().as_secs().min(u64::from(u32::MAX)) as u32
    }

    /// The socket to answer `remote` from.
    pub(crate) fn get(&self, remote: SocketAddr) -> usize {
        self.map
            .read()
            .unwrap()
            .get(&Self::key(remote))
            .map_or(0, |entry| usize::from(entry.index.load(Ordering::Relaxed)))
    }

    /// quinn has the client of the connection that `kick` belongs to at `remote`
    /// now: has the table know the connection there ([`Claim::Tried`]), for as
    /// long as somebody else holds `kick`. Returns whether it does.
    ///
    /// Several connections can be known at one address, and none of them costs
    /// another its place when it ends: a connection that begins where another one
    /// lives (the same client again, before the server gave the first one up; or a
    /// first flight of somebody with a user's key and that address written on it),
    /// and a connection that quinn moved there before it has verified the address.
    ///
    /// When [`PATHS_PER_ADDRESS`] others live at the address, the connection is
    /// not known there, and it is worth asking again.
    pub(crate) fn claim(&self, remote: SocketAddr, kick: &Arc<PathKick>) -> bool {
        self.place(remote, kick, Claim::Tried)
    }

    /// [`ReplyPorts::claim`] for the address the connection's first flight came
    /// from ([`Claim::Began`]). When all places there are taken, a connection
    /// whose handshake completed takes the place of one whose handshake did not,
    /// or else of one that did not begin there; the one that goes is told so that
    /// it asks again.
    pub(crate) fn claim_began(&self, remote: SocketAddr, kick: &Arc<PathKick>) -> bool {
        self.place(remote, kick, Claim::Began)
    }

    /// [`ReplyPorts::claim`] for an address that lasted ([`Claim::Stayed`]). When
    /// all places there are taken, a connection whose handshake completed takes
    /// the place of one whose handshake did not. An address quinn only tries for
    /// a connection takes nobody's place: anybody on the path can make quinn try
    /// one.
    pub(crate) fn claim_stayed(&self, remote: SocketAddr, kick: &Arc<PathKick>) -> bool {
        self.place(remote, kick, Claim::Stayed)
    }

    fn place(&self, remote: SocketAddr, kick: &Arc<PathKick>, claim: Claim) -> bool {
        let mut paths = self.paths.lock().unwrap();
        if paths.len() >= self.paths_sweep_at.load(Ordering::Relaxed) {
            paths.retain(|_, known| {
                known.retain(Known::lives);
                !known.is_empty()
            });
            // Twice what is left: a table that stays near one size is not swept for
            // every connection.
            self.paths_sweep_at
                .store((paths.len() * 2).max(PATHS_MIN_SWEEP), Ordering::Relaxed);
        }
        let known = paths.entry(Self::key(remote)).or_default();
        known.retain(Known::lives);
        if let Some(own) = known.iter_mut().find(|known| known.is(kick)) {
            // A connection that began at an address began there for good.
            own.claim = own.claim.max(claim);
            return true;
        }
        if known.len() >= PATHS_PER_ADDRESS {
            if claim == Claim::Tried || !kick.confirmed() {
                return false;
            }
            let gone = known
                .iter()
                .position(|known| !known.confirmed())
                .or_else(|| {
                    (claim == Claim::Began)
                        .then(|| known.iter().position(|known| known.claim < Claim::Began))
                        .flatten()
                });
            let Some(gone) = gone else {
                return false;
            };
            if let Some(gone) = known.swap_remove(gone).kick.upgrade() {
                gone.path_changed();
            }
        }
        known.push(Known {
            kick: Arc::downgrade(kick),
            claim,
        });
        true
    }

    /// The client of the connection that `kick` belongs to is no longer at
    /// `remote`.
    pub(crate) fn release(&self, remote: SocketAddr, kick: &Arc<PathKick>) {
        let remote = Self::key(remote);
        let mut paths = self.paths.lock().unwrap();
        if let Some(known) = paths.get_mut(&remote) {
            known.retain(|known| !known.is(kick));
            if known.is_empty() {
                paths.remove(&remote);
            }
        }
    }

    /// Whether a packet of the connection that `kick` belongs to may move the entry
    /// of `key`: unless the address is more another connection's than its own.
    ///
    /// A packet that opened under a connection's keys says who sent it, and not
    /// from where: the source address is not under the keys (it could not be, with
    /// address mappings on the path), and a user of the server writes what he
    /// likes on the packets of his own connection. quinn takes such a packet for a
    /// change of address and tries the address, whereupon the table knows the
    /// connection there ([`Claim::Tried`]), and after half a minute of such
    /// packets as one that stayed ([`Claim::Stayed`]). So every claim is weighed
    /// against those of the other connections whose handshakes completed and that
    /// are known at the address: the packet moves the entry when none of them has
    /// a better claim than its own connection. An address at which a connection
    /// began is that connection's against everybody who came later, and one at
    /// which a connection stayed against everybody who only tried it. Where
    /// nobody is known, or only connections that tried, the first packet of a
    /// connection from a new address (a new address mapping, or a new mapping for
    /// every port) moves the entry before quinn has heard of the address at all.
    fn may_move(&self, key: &SocketAddr, kick: &Arc<PathKick>) -> bool {
        let mut paths = self.paths.lock().unwrap();
        let Some(known) = paths.get_mut(key) else {
            return true;
        };
        // Connections that ended are forgotten with the next move at their address.
        known.retain(Known::lives);
        let (mut own, mut others) = (Claim::Tried, Claim::Tried);
        for known in known.iter() {
            if known.is(kick) {
                own = known.claim;
            } else if known.confirmed() {
                others = others.max(known.claim);
            }
        }
        if known.is_empty() {
            paths.remove(key);
        }
        own >= others
    }

    /// The stamp to note the arrival of a datagram from `remote` on socket `index`
    /// with, or `None` when the arrival would change nothing whatever its packets
    /// turn out to be: the address is heard on the first socket and has no entry,
    /// or it has the entry of this socket and was heard there in this second.
    /// That is nearly every datagram, and it costs what the old note of every
    /// datagram cost: one look into the table under the lock readers share.
    pub(crate) fn needs_arrival(&self, remote: SocketAddr, index: usize) -> Option<u16> {
        let key = Self::key(remote);
        let now = self.now();
        self.expire_arrivals(now);
        let known = match self.map.read().unwrap().get(&key) {
            None => index == 0,
            Some(entry) => {
                usize::from(entry.index.load(Ordering::Relaxed)) == index
                    && entry.seen.load(Ordering::Relaxed) == now
            }
        };
        // A first flight that waits for its Handshake packet is not known yet.
        (!known || self.flight_at(&key, now).is_some()).then_some(now as u16)
    }

    /// A datagram from `remote` passed the filter on socket `index`, and one of its
    /// packets has the authentication tag `tag`; `stamp` is what
    /// [`ReplyPorts::needs_arrival`] gave. Only the first arrival of a tag is
    /// noted.
    pub(crate) fn arrived(
        &self,
        tag: &[u8; TAG_LEN],
        index: usize,
        remote: SocketAddr,
        stamp: u16,
    ) {
        self.arrivals
            .insert(tag, (index as u16, Self::key(remote)), stamp);
    }

    /// Gives up the notes of arrivals whose packets nobody decrypted: datagrams
    /// that passed the filter and were nobody's, which anybody can send. Without
    /// this one of them would have every packet of every connection look into
    /// the table for good.
    fn expire_arrivals(&self, now: u32) {
        if self.arrivals.pending() == 0 {
            return;
        }
        let swept = self.arrivals_swept.load(Ordering::Relaxed);
        if now.wrapping_sub(swept) >= ARRIVAL_SECONDS
            && self
                .arrivals_swept
                .compare_exchange(swept, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.arrivals.expire(now as u16, ARRIVAL_SECONDS as u16);
        }
    }

    /// The key of the connection that `kick` belongs to opened a packet with the
    /// authentication tag `tag`. `fresh`: its number was above every number
    /// authenticated before in its packet number space (`crate::packet`);
    /// `began`: it was a Handshake packet, and the first flight of the connection
    /// came from that address; such a packet counts only when its datagram is
    /// noted as from there. With no note waiting, which is nearly always, this is
    /// one load.
    pub(crate) fn authenticated(
        &self,
        tag: &[u8; TAG_LEN],
        fresh: bool,
        kick: &Arc<PathKick>,
        began: Option<SocketAddr>,
    ) {
        if self.arrivals.pending() == 0 {
            return;
        }
        // The note is taken out whatever the packet was: it is read once.
        if let Some((index, remote)) = self.arrivals.take(tag)
            && fresh
        {
            let handshake = began.is_some();
            // quinn took a Handshake packet from the first flight's address and
            // from no other, and the note is that of the first datagram with its
            // tag: when the two differ, somebody on the path sent a copy ahead
            // with another address on it, which quinn never looked at. Where the
            // packet itself arrived is then not known, and it says nothing.
            if began.is_some_and(|began| Self::key(began) != remote) {
                return;
            }
            self.heard_authenticated(remote, usize::from(index), kick, handshake);
        }
    }

    /// A packet of the connection that `kick` belongs to was authenticated and new,
    /// and its datagram came from `remote` on socket `index`: the client is
    /// answered from that socket now, and when that is another one than before,
    /// the connection is kicked. Not when the address is another connection's
    /// ([`ReplyPorts::may_move`]).
    ///
    /// A Handshake packet from the address of its connection's first flight
    /// (`handshake`) is not asked whose the address is. quinn takes the packets
    /// of a handshake from one address only, that of the first flight
    /// (`Connection::handle_packet`), and a server drops the keys of the
    /// Handshake space in the step that completes the handshake: a Handshake
    /// packet that opened came from where message 2 went, and whoever made it
    /// received message 2 there.
    pub(crate) fn heard_authenticated(
        &self,
        remote: SocketAddr,
        index: usize,
        kick: &Arc<PathKick>,
        handshake: bool,
    ) {
        let key = Self::key(remote);
        if handshake {
            // The connection of the first flight noted for this address is here.
            self.forget_flight(&key);
        } else if !self.may_move(&key, kick) {
            self.withheld.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if self.note(key, index, self.now(), false) {
            kick.kick();
        }
    }

    /// A first flight that passed section 8.1 of `PROTOCOL.md` came from `remote`
    /// on socket `index`, for the first time or under a new packet number: its
    /// answer leaves from that socket.
    ///
    /// The address on a first flight is not verified by anything yet: whoever has
    /// a user's key can write a client's address on a flight of his own. So where
    /// a connection whose handshake completed is known at the address, the entry
    /// of the address stays as it is and nobody is kicked; the socket of the
    /// flight is kept aside for [`FLIGHT_SECONDS`], for the packets with a long
    /// header that go to the address ([`ReplyPorts::flight_port`]). Those are the
    /// answers to the flight and nothing else: a connection whose handshake
    /// completed sends none. When it was the client itself that began again from
    /// the same address, the Handshake packet that follows moves the entry.
    pub(crate) fn heard_first_flight(&self, remote: SocketAddr, index: usize) {
        let key = Self::key(remote);
        let now = self.now();
        let confirmed = self
            .paths
            .lock()
            .unwrap()
            .get(&key)
            .is_some_and(|known| known.iter().any(Known::confirmed));
        if !confirmed {
            self.note(key, index, now, true);
            return;
        }
        let mut flights = self.flights.lock().unwrap();
        Self::purge_flights(&mut flights, now);
        flights
            .ports
            .insert(key, (index as u16, now.saturating_add(FLIGHT_SECONDS)));
        self.flights_len
            .store(flights.ports.len(), Ordering::Relaxed);
    }

    /// Takes out the first flights that no longer count, once per second.
    fn purge_flights(flights: &mut Flights, now: u32) {
        if flights.purged != now {
            flights.purged = now;
            flights.ports.retain(|_, (_, until)| now < *until);
        }
    }

    /// The socket of a first flight of a moment ago from `key`, if one is kept
    /// aside.
    fn flight_at(&self, key: &SocketAddr, now: u32) -> Option<usize> {
        if self.flights_len.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let mut flights = self.flights.lock().unwrap();
        Self::purge_flights(&mut flights, now);
        self.flights_len
            .store(flights.ports.len(), Ordering::Relaxed);
        flights
            .ports
            .get(key)
            .filter(|(_, until)| now < *until)
            .map(|(index, _)| usize::from(*index))
    }

    /// The socket a packet with a long header for `remote` leaves from, when it is
    /// not the one of the address's entry: see [`ReplyPorts::heard_first_flight`].
    /// One load when no first flight is kept aside.
    pub(crate) fn flight_port(&self, remote: SocketAddr) -> Option<usize> {
        if self.flights_len.load(Ordering::Relaxed) == 0 {
            return None;
        }
        self.flight_at(&Self::key(remote), self.now())
    }

    fn forget_flight(&self, key: &SocketAddr) {
        if self.flights_len.load(Ordering::Relaxed) == 0 {
            return;
        }
        let mut flights = self.flights.lock().unwrap();
        flights.ports.remove(key);
        self.flights_len
            .store(flights.ports.len(), Ordering::Relaxed);
    }

    /// [`ReplyPorts::note`] at second `now` for a datagram that is no first flight
    /// and was heard.
    #[cfg(test)]
    pub(crate) fn heard_at(&self, remote: SocketAddr, index: usize, now: u32) -> bool {
        self.note(Self::key(remote), index, now, false)
    }

    /// The client at `key` was heard on socket `index` in second `now`; `flight`
    /// says that it was a verified first flight. Returns whether that is another
    /// socket than the one the address was answered from before.
    fn note(&self, key: SocketAddr, index: usize, now: u32, flight: bool) -> bool {
        {
            let map = self.map.read().unwrap();
            match map.get(&key) {
                Some(entry) if index != 0 => {
                    let before = entry.index.swap(index as u16, Ordering::Relaxed);
                    entry.seen.store(now, Ordering::Relaxed);
                    if flight {
                        entry
                            .begun
                            .store(now.saturating_add(FLIGHT_SECONDS), Ordering::Relaxed);
                    }
                    return usize::from(before) != index;
                }
                None if index == 0 => return false,
                // What `make_room` would refuse is refused here, without the lock
                // that keeps every reader and sender out.
                None if !flight
                    && map.len() >= self.capacity
                    && self.nothing_to_go(map.len(), now)
                    && !Self::connected(&self.paths.lock().unwrap(), &key) =>
                {
                    self.refused.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
                _ => {}
            }
        }
        let mut map = self.map.write().unwrap();
        if index == 0 {
            return map.remove(&key).is_some();
        }
        if !map.contains_key(&key) {
            if map.len() >= self.capacity {
                if !self.make_room(&mut map, key, now, flight) {
                    // Answered from the first socket.
                    self.refused.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
            } else if map.len() >= self.sweep_at.load(Ordering::Relaxed) {
                self.sweep(&mut map, now);
            }
            self.spare.fetch_add(1, Ordering::Relaxed);
        }
        // An entry that another reader made in between keeps what a first flight
        // noted in it.
        let begun = if flight {
            now.saturating_add(FLIGHT_SECONDS)
        } else {
            map.get(&key)
                .map_or(0, |entry| entry.begun.load(Ordering::Relaxed))
        };
        let before = map.insert(
            key,
            ReplyEntry {
                index: AtomicU16::new(index as u16),
                seen: AtomicU32::new(now),
                begun: AtomicU32::new(begun),
            },
        );
        // From the first socket, or (after a race with another task) from another one.
        before.is_none_or(|entry| usize::from(entry.index.into_inner()) != index)
    }

    /// Drops the entries that lapsed.
    fn sweep(&self, map: &mut HashMap<SocketAddr, ReplyEntry>, now: u32) {
        let ttl = self.ttl;
        map.retain(|_, entry| now.saturating_sub(entry.seen.load(Ordering::Relaxed)) <= ttl);
        self.sweep_at.store(
            (map.len() * 2).max(REPLY_PORTS_MIN_SWEEP),
            Ordering::Relaxed,
        );
    }

    /// How many entries a full table of `len` gives up at once.
    fn share(len: usize) -> usize {
        (len / EVICTION_SHARE).max(1)
    }

    /// Whether a search of the full table is left out: less than a share of it is
    /// known to be without a connection, and it was searched in this second
    /// already.
    fn nothing_to_go(&self, len: usize, now: u32) -> bool {
        self.spare.load(Ordering::Relaxed) < Self::share(len)
            && self.searched.load(Ordering::Relaxed) == now.saturating_add(1)
    }

    /// Whether a connection is known at `key`.
    fn connected(paths: &Paths, key: &SocketAddr) -> bool {
        paths
            .get(key)
            .is_some_and(|known| known.iter().any(Known::lives))
    }

    /// A full table and the new address `key`: returns whether the address gets an
    /// entry, after making room for it if that is possible. `flight` says that the
    /// address sent a verified first flight.
    ///
    /// Room is made by entries that lapsed, and then by a sixteenth of the table at
    /// once, so that a full table is not searched for every new address: the
    /// entries heard longest ago among the addresses without a connection. The
    /// entry of an address with a connection never goes: anybody can write such an
    /// address on a datagram, so that nothing a datagram shows before it is
    /// decrypted may cost a connected client its entry.
    ///
    /// A client (an address with a connection or with a first flight) gets its
    /// entry also when no room could be made: the table then grows past its size,
    /// by no more than two entries per connection and those of the first flights
    /// of the last [`FLIGHT_SECONDS`] seconds, which are kept like those of
    /// connected clients. For any other address the table is
    /// only searched when a whole share of it may go, or once in a second: what
    /// such an address costs must not grow with the table. That holds for a client
    /// as well, whose address is as easily written on a datagram.
    fn make_room(
        &self,
        map: &mut HashMap<SocketAddr, ReplyEntry>,
        key: SocketAddr,
        now: u32,
        flight: bool,
    ) -> bool {
        let paths = self.paths.lock().unwrap();
        let client = flight || Self::connected(&paths, &key);
        if self.nothing_to_go(map.len(), now) {
            return client;
        }
        self.searched
            .store(now.saturating_add(1), Ordering::Relaxed);
        self.searches.fetch_add(1, Ordering::Relaxed);
        self.sweep(map, now);

        let mut spare: Vec<(u32, SocketAddr)> = map
            .iter()
            .filter(|(key, entry)| {
                now >= entry.begun.load(Ordering::Relaxed) && !Self::connected(&paths, key)
            })
            .map(|(key, entry)| (entry.seen.load(Ordering::Relaxed), *key))
            .collect();
        // Nothing goes when the sweep made room. A share goes also when the
        // addresses with a connection fill the table by themselves and the new
        // address is refused all the same: the size bounds the entries of
        // addresses without a connection, and there is no room for any then.
        let count = if map.len() < self.capacity {
            0
        } else {
            Self::share(map.len()).min(spare.len())
        };
        if count > 0 {
            // The `count` heard longest ago, in any order, come first.
            if count < spare.len() {
                spare.select_nth_unstable_by_key(count - 1, |(seen, _)| *seen);
            }
            for (_, gone) in &spare[..count] {
                map.remove(gone);
            }
            self.evicted.fetch_add(count as u64, Ordering::Relaxed);
        }
        self.spare.store(spare.len() - count, Ordering::Relaxed);
        map.len() < self.capacity || client
    }

    pub(crate) fn len(&self) -> usize {
        self.map.read().unwrap().len()
    }

    /// How often a full table was searched for entries to evict.
    #[cfg(test)]
    pub(crate) fn searches(&self) -> u64 {
        self.searches.load(Ordering::Relaxed)
    }

    pub(crate) fn evicted(&self) -> u64 {
        self.evicted.load(Ordering::Relaxed)
    }

    /// Whoever follows a connection looked at its client's address.
    pub(crate) fn looked(&self) {
        self.looks.fetch_add(1, Ordering::Relaxed);
    }

    /// How often that happened.
    pub(crate) fn looks(&self) -> u64 {
        self.looks.load(Ordering::Relaxed)
    }

    /// Datagrams from addresses without a connection that got no entry.
    pub(crate) fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    /// Packets that were authenticated and new, and whose connection may not move
    /// the entry of the address written on them.
    #[cfg(test)]
    pub(crate) fn withheld(&self) -> u64 {
        self.withheld.load(Ordering::Relaxed)
    }

    /// Notes of arrivals that wait for their packets.
    #[cfg(test)]
    pub(crate) fn arrivals_pending(&self) -> usize {
        self.arrivals.pending()
    }

    /// The connections known at `remote`.
    #[cfg(test)]
    pub(crate) fn paths_at(&self, remote: SocketAddr) -> Vec<Weak<PathKick>> {
        let paths = self.paths.lock().unwrap();
        paths
            .get(&Self::key(remote))
            .map(|known| known.iter().map(|known| known.kick.clone()).collect())
            .unwrap_or_default()
    }

    /// How the connection that `kick` belongs to is known at `remote`.
    #[cfg(test)]
    pub(crate) fn claim_at(&self, remote: SocketAddr, kick: &Arc<PathKick>) -> Option<Claim> {
        let paths = self.paths.lock().unwrap();
        paths
            .get(&Self::key(remote))?
            .iter()
            .find(|known| known.is(kick))
            .map(|known| known.claim)
    }

    /// Whether a connection is known at `remote`.
    #[cfg(test)]
    pub(crate) fn knows(&self, remote: SocketAddr) -> bool {
        Self::connected(&self.paths.lock().unwrap(), &Self::key(remote))
    }
}

/// The segmentation limit of a socket set: the lowest any of its sockets reported.
/// quinn-udp lowers a socket's limit when a batch failed on it, and that batch is lost.
pub(crate) fn fold_gso(current: usize, socket: usize) -> usize {
    current.min(socket).max(1)
}

pub(crate) struct BudSocket {
    /// One for a client and for a server on one port.
    ports: Vec<Port>,
    ready: Option<Arc<Ready>>,
    /// The pause of the one socket of a set without `ready`.
    pause: Arc<Pause>,
    /// Server on several ports. The sessions of its connections hold the table as
    /// well: their keys tell it what they authenticated.
    replies: Option<Arc<ReplyPorts>>,
    /// The lowest segmentation limit of the sockets.
    gso: AtomicUsize,
    /// Client with a port set.
    hop: Option<(Arc<HopShared>, Mutex<Hop>)>,
    /// `None` for a socket of standard QUIC, whose datagrams go out as quinn made
    /// them and come in unfiltered.
    mask: Option<Mask>,
    admission: Arc<dyn Admission>,
    counters: Arc<SocketCounters>,
    id: u64,
}

/// Size requested for the kernel's send and receive buffers of a UDP socket.
const SOCKET_BUFFER: usize = 8 << 20;

/// What the sockets of one set ask for together, as long as each gets at least
/// [`MIN_SOCKET_BUFFER`].
const SOCKET_BUFFER_TOTAL: usize = 512 << 20;
const MIN_SOCKET_BUFFER: usize = 1 << 20;

/// The buffer size each of `sockets` sockets asks for.
pub(crate) fn socket_buffer(sockets: usize) -> usize {
    (SOCKET_BUFFER_TOTAL / sockets.max(1)).clamp(MIN_SOCKET_BUFFER, SOCKET_BUFFER)
}

impl BudSocket {
    /// Wraps a bound UDP socket. Must be called inside a Tokio runtime.
    pub(crate) fn new(
        socket: std::net::UdpSocket,
        mask: Mask,
        admission: Arc<dyn Admission>,
        counters: Arc<SocketCounters>,
    ) -> io::Result<Self> {
        Self::build(vec![socket], None, None, Some(mask), admission, counters)
    }

    /// Wraps a bound UDP socket for standard QUIC: no mask and no filter. What is
    /// left is what every socket of this crate does for quinn: the buffer sizes,
    /// the counters, and the wake-up of a paced sender (`WritePoller`). Must be
    /// called inside a Tokio runtime.
    #[cfg(feature = "h3")]
    pub(crate) fn plain(
        socket: std::net::UdpSocket,
        counters: Arc<SocketCounters>,
    ) -> io::Result<Self> {
        Self::build(
            vec![socket],
            None,
            None,
            None,
            Arc::new(Unfiltered),
            counters,
        )
    }

    /// The socket of a client that sends to the ports `hop` chooses.
    pub(crate) fn hopping(
        socket: std::net::UdpSocket,
        hop: Hop,
        mask: Mask,
        admission: Arc<dyn Admission>,
        counters: Arc<SocketCounters>,
    ) -> io::Result<Self> {
        Self::build(
            vec![socket],
            None,
            Some(hop),
            Some(mask),
            admission,
            counters,
        )
    }

    /// The sockets of a server that listens on several ports of one address. Each
    /// client is answered from the socket it was last heard on; `replies` remembers
    /// which, and is only kept for more than one socket. Without it every answer
    /// leaves from the first socket.
    pub(crate) fn listening(
        sockets: Vec<std::net::UdpSocket>,
        replies: Option<Arc<ReplyPorts>>,
        mask: Mask,
        admission: Arc<dyn Admission>,
        counters: Arc<SocketCounters>,
    ) -> io::Result<Self> {
        if sockets.is_empty() || sockets.len() > usize::from(u16::MAX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a listener needs between 1 and 65535 sockets",
            ));
        }
        let replies = replies.filter(|_| sockets.len() > 1);
        Self::build(sockets, replies, None, Some(mask), admission, counters)
    }

    fn build(
        sockets: Vec<std::net::UdpSocket>,
        replies: Option<Arc<ReplyPorts>>,
        hop: Option<Hop>,
        mask: Option<Mask>,
        admission: Arc<dyn Admission>,
        counters: Arc<SocketCounters>,
    ) -> io::Result<Self> {
        let ready = (sockets.len() > 1).then(|| Arc::new(Ready::new(sockets.len())));
        let buffer = socket_buffer(sockets.len());
        let mut ports = Vec::with_capacity(sockets.len());
        let mut gso = usize::MAX;
        for (index, socket) in sockets.into_iter().enumerate() {
            socket.set_nonblocking(true)?;
            let state = UdpSocketState::new((&socket).into())?;
            // The system default (about 200 kB on Linux) overflows within milliseconds at
            // the rates a tunnel carries, and every overflow is packet loss. Ask for more;
            // the kernel grants what its limits allow, and a refusal is not an error.
            if state.recv_buffer_size((&socket).into()).unwrap_or(0) < buffer {
                let _ = state.set_recv_buffer_size((&socket).into(), buffer);
            }
            if state.send_buffer_size((&socket).into()).unwrap_or(0) < buffer {
                let _ = state.set_send_buffer_size((&socket).into(), buffer);
            }
            gso = fold_gso(gso, state.max_gso_segments());
            let waker = match &ready {
                Some(ready) => {
                    // Every socket starts queued, so that the first poll registers its
                    // waker.
                    ready.push_back(index);
                    Waker::from(Arc::new(PortWaker {
                        index,
                        ready: ready.clone(),
                    }))
                }
                None => Waker::noop().clone(),
            };
            ports.push(Port {
                io: tokio::net::UdpSocket::from_std(socket)?,
                state,
                waker,
                errors: AtomicU32::new(0),
            });
        }
        Ok(Self {
            ports,
            ready,
            pause: Arc::default(),
            replies,
            gso: AtomicUsize::new(gso),
            hop: hop.map(|hop| (hop.shared().clone(), Mutex::new(hop))),
            mask,
            admission,
            counters,
            id: NEXT_SOCKET_ID.fetch_add(1, Ordering::Relaxed),
        })
    }

    /// What tells this socket set from every other one of the process.
    fn id(&self) -> u64 {
        self.id
    }

    /// The number of UDP sockets.
    pub(crate) fn port_count(&self) -> usize {
        self.ports.len()
    }

    /// The reply table of a server on several ports.
    pub(crate) fn replies(&self) -> Option<&ReplyPorts> {
        self.replies.as_deref()
    }

    /// The hopping state of a client with a port set.
    #[cfg(test)]
    pub(crate) fn hop(&self) -> Option<&Arc<HopShared>> {
        self.hop.as_ref().map(|(shared, _)| shared)
    }

    /// What every receive buffer goes through; `index` is the socket it was read
    /// from. Unmasks and filters every datagram in the buffer, compacting the
    /// survivors to the front so they stay aligned to `meta.stride`.
    ///
    /// Where a survivor arrived is not taken for anything here, since it passed
    /// without a key. It is noted under the authentication tags of its packets, for
    /// whoever decrypts them, and only when that could change something: for a
    /// client with a port set while its current port has not answered, for a
    /// server on several sockets when the address is not known on this socket
    /// already. A verified first flight is the one datagram that is heard at
    /// once.
    fn accept(&self, index: usize, buf: &mut [u8], meta: &mut RecvMeta) {
        // A buffer holds datagrams of one source. For a client with a port set, every
        // port of the server's set is the server: quinn knows it by one address.
        let unanswered = self.hop.as_ref().and_then(|(shared, _)| {
            let port = shared.server_port(meta.addr)?;
            meta.addr = shared.canonical();
            (port == shared.current() && !shared.answered(port)).then_some((shared, port))
        });
        let replies = self.replies.as_deref();
        let remote = meta.addr;
        // Asked of the reply table once per buffer, when the first datagram passed.
        let mut stamp: Option<Option<u16>> = None;

        let total = meta.len.min(buf.len());
        let stride = if meta.stride == 0 { total } else { meta.stride };
        let (mut read, mut write) = (0, 0);
        while read < total {
            let len = stride.min(total - read);
            let datagram = &mut buf[read..read + len];
            self.counters.received.fetch_add(1, Ordering::Relaxed);
            let admit = match &self.mask {
                Some(mask) => match mask.unmask(datagram) {
                    Some(shape) => self.admission.admit(shape, datagram, remote),
                    None => Admit::Drop,
                },
                None => Admit::Accept,
            };
            match admit {
                Admit::Drop => {}
                Admit::Accept => {
                    if let Some((shared, port)) = unanswered {
                        each_tag(datagram, |tag| shared.arrived(tag, port));
                    } else if let Some(replies) = replies {
                        let stamp =
                            *stamp.get_or_insert_with(|| replies.needs_arrival(remote, index));
                        if let Some(stamp) = stamp {
                            each_tag(datagram, |tag| replies.arrived(tag, index, remote, stamp));
                        }
                    }
                }
                Admit::FirstFlight { fresh } => {
                    if let Some(replies) = replies.filter(|_| fresh) {
                        replies.heard_first_flight(remote, index);
                    }
                }
            }
            if admit.passes() {
                if write != read {
                    buf.copy_within(read..read + len, write);
                }
                write += len;
            } else {
                self.counters.dropped.fetch_add(1, Ordering::Relaxed);
            }
            read += len;
        }
        meta.len = write;
        if meta.stride == 0 {
            // quinn splits buffers by `stride`; zero would never make progress.
            meta.stride = write;
        }
    }

    /// Reads from one socket: the number of buffers for quinn, and whether the read
    /// found the socket empty behind them.
    fn recv_from(
        &self,
        index: usize,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> io::Result<(usize, bool)> {
        let port = &self.ports[index];
        // quinn reads until a socket says that nothing is left, which at rates where
        // datagrams arrive one by one is a second system call for every datagram, to
        // learn nothing. Where a batch is read with one call (`recvmmsg`), a batch
        // that comes back short already says it: the kernel stopped because the
        // queue was empty. The read then ends like one that found nothing, which is
        // what makes tokio forget the readiness it took note of *before* the read; a
        // datagram that arrives later is reported anew.
        //
        // The kernel also ends a batch early for an error on a later datagram. A
        // signal is not one of them: these sockets do not block, and a read that does
        // not wait is not interrupted. What is left is an error of the socket itself
        // that turns up between two datagrams of one batch, which for a socket
        // without a peer address means no memory for the read. The datagrams behind
        // it then wait for the next one to arrive, as they would have waited for
        // memory.
        let capacity = bufs.len().min(meta.len()).min(BATCH_SIZE);
        let mut emptied = None;
        let read = port.io.try_io(Interest::READABLE, || {
            let count = port.state.recv((&port.io).into(), bufs, meta)?;
            if SHORT_BATCH_EMPTIES && count < capacity {
                emptied = Some(count);
                return Err(io::ErrorKind::WouldBlock.into());
            }
            Ok(count)
        });
        let (count, emptied) = match emptied {
            Some(count) => (count, true),
            None => (read?, false),
        };
        for (buf, meta) in bufs.iter_mut().zip(meta.iter_mut()).take(count) {
            self.accept(index, buf, meta);
        }
        // Buffers emptied by the filter are reported with `len == 0`; quinn skips them
        // and polls again.
        Ok((count, emptied))
    }
}

impl BudSocket {
    /// A read of socket `index` failed with something else than "nothing to read".
    /// The error is not passed on: quinn ends the whole endpoint for it, and what a
    /// UDP socket reports while reading (a message about an earlier datagram, no
    /// memory for this one) is over with the next read. The read is not repeated at
    /// once either, as quinn's own socket does it: should the error stay, that loop
    /// would never leave this call and take the thread with it. `waker` is asked to
    /// bring the socket back instead: after everything else that waits for the
    /// thread, and after a pause once its reads keep failing, so that an error that
    /// does stay does not keep a processor busy with nothing. The pause is the
    /// socket's own. The other sockets of a set are read meanwhile, and a socket
    /// that pauses is not read, so that one pause has one task to end it.
    fn receive_failed(&self, index: usize, waker: &Waker) {
        self.counters.receive_errors.fetch_add(1, Ordering::Relaxed);
        let port = &self.ports[index];
        let errors = port.errors.load(Ordering::Relaxed);
        if errors < RECEIVE_ERROR_STREAK {
            port.errors.store(errors + 1, Ordering::Relaxed);
            waker.wake_by_ref();
            return;
        }
        match &self.ready {
            Some(ready) => ready.pause(index),
            None => self.pause.start(waker),
        }
    }

    /// A read of socket `index` came back with datagrams.
    fn received(&self, index: usize) {
        let errors = &self.ports[index].errors;
        if errors.load(Ordering::Relaxed) != 0 {
            errors.store(0, Ordering::Relaxed);
        }
    }
}

impl BudSocket {
    /// Sends `contents`, the `segments` datagrams of `transmit` as they go on the
    /// wire, to where and from where this socket set sends for that destination.
    fn send_segments(&self, transmit: &Transmit, contents: &[u8], segments: u64) -> io::Result<()> {
        // A client with a port set sends to the port of its choice, a server with
        // several sockets from the one the client was last heard on.
        let mut hop = match &self.hop {
            Some((shared, hop)) if transmit.destination == shared.canonical() => {
                Some((hop.lock().unwrap(), Instant::now()))
            }
            _ => None,
        };
        let destination = match &mut hop {
            Some((hop, now)) => hop.destination(*now, &mut random_below),
            None => transmit.destination,
        };
        let index = match &self.replies {
            Some(replies) => {
                // A packet with a long header answers a first flight, and leaves
                // from the socket of that flight where the entry of the address
                // is not the flight's to move. Everything else has a short
                // header and is not asked.
                let long = transmit
                    .contents
                    .first()
                    .is_some_and(|first| first & 0x80 != 0);
                long.then(|| replies.flight_port(transmit.destination))
                    .flatten()
                    .unwrap_or_else(|| replies.get(transmit.destination))
                    .min(self.ports.len() - 1)
            }
            None => 0,
        };
        let port = &self.ports[index];
        let masked = Transmit {
            destination,
            // No ECN marks on the wire: quinn would otherwise set ECT(0) on every packet.
            ecn: None,
            contents,
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
        };
        let sent = port.io.try_io(Interest::WRITABLE, || {
            port.state.send((&port.io).into(), &masked)
        });
        if self.ports.len() > 1 {
            if sent
                .as_ref()
                .is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock)
            {
                BLOCKED.set(Some((self.id(), index)));
            }
            // The limit of a socket only ever goes down, after a send that the
            // kernel refused, so there is next to never anything to write.
            let segments = port.state.max_gso_segments().max(1);
            if segments < self.gso.load(Ordering::Relaxed) {
                self.gso.fetch_min(segments, Ordering::Relaxed);
            }
        }
        sent?;
        if let Some((hop, now)) = &mut hop {
            // After the send: quinn offers a refused transmit again, and it must
            // count once.
            hop.sent(*now, segments.min(u64::from(u32::MAX)) as u32);
        }
        self.counters.sent.fetch_add(segments, Ordering::Relaxed);
        Ok(())
    }
}

impl fmt::Debug for BudSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BudSocket")
            .field("local_addr", &self.ports[0].io.local_addr().ok())
            .field("sockets", &self.ports.len())
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for BudSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(WritePoller {
            socket: self,
            pending: None,
            pace: None,
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let Some(mask) = &self.mask else {
            // Standard QUIC: the datagrams leave as quinn made them.
            let segment = transmit
                .segment_size
                .unwrap_or(transmit.contents.len())
                .max(1);
            let segments = transmit.contents.len().div_ceil(segment) as u64;
            return self.send_segments(transmit, transmit.contents, segments);
        };
        SEND_SCRATCH.with(|scratch| {
            let mut scratch = scratch.borrow_mut();
            scratch.clear();
            scratch.extend_from_slice(transmit.contents);
            let segment = transmit.segment_size.unwrap_or(scratch.len()).max(1);
            // Mask every segment. Only the last one can be shorter than the others; if it
            // is too short to mask it is left out rather than sent in the clear.
            let (mut masked_len, mut segments) = (0, 0u64);
            for datagram in scratch.chunks_mut(segment) {
                if !mask.mask(datagram) {
                    self.counters.unmaskable.fetch_add(1, Ordering::Relaxed);
                    break;
                }
                masked_len += datagram.len();
                segments += 1;
            }
            if masked_len == 0 {
                return Ok(());
            }
            self.send_segments(transmit, &scratch[..masked_len], segments)
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let Some(ready_ports) = &self.ready else {
            loop {
                if self.pause.holds(cx.waker()) {
                    // The task that ends the pause wakes whoever asked last.
                    return Poll::Pending;
                }
                ready!(self.ports[0].io.poll_recv_ready(cx))?;
                match self.recv_from(0, bufs, meta) {
                    Ok((count, _)) => {
                        self.received(0);
                        return Poll::Ready(Ok(count));
                    }
                    // The readiness was stale and is cleared now: ask again.
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => {
                        self.receive_failed(0, cx.waker());
                        return Poll::Pending;
                    }
                }
            }
        };
        // Several sockets: each reports its readiness through its own waker, which
        // queues the socket and wakes the endpoint driver. The driver's waker is stored
        // before the queue is looked at, so that a wake-up between "queue empty" and
        // `Pending` is not lost.
        {
            let mut driver = ready_ports.driver.lock().unwrap();
            if !driver
                .as_ref()
                .is_some_and(|waker| waker.will_wake(cx.waker()))
            {
                *driver = Some(cx.waker().clone());
            }
        }
        // Sockets whose read failed in this call. They are asked for again when the
        // call is left, however it is left, and not queued at once: the loop below
        // would meet them again.
        let mut failed = Vec::new();
        let mut result = Poll::Pending;
        // A socket that pauses is not handed out here; the end of its pause queues it.
        while let Some(index) = ready_ports.pop() {
            let port = &self.ports[index];
            match port
                .io
                .poll_recv_ready(&mut Context::from_waker(&port.waker))
            {
                // The socket's waker is registered now; it queues the socket again.
                Poll::Pending => continue,
                Poll::Ready(Err(error)) => {
                    // The runtime no longer watches the socket. quinn ends the
                    // endpoint for this; should it ask again, it meets the socket
                    // again.
                    ready_ports.push_back(index);
                    result = Poll::Ready(Err(error));
                    break;
                }
                Poll::Ready(Ok(())) => {}
            }
            // Either there is more to read or the readiness was stale and has to be
            // asked for again: both need another visit. Staying with a socket until it
            // is empty keeps what queued up on the port a client just left ahead of
            // what it already sent to the next one. A socket that gave nothing waits
            // behind the others for its visit, and one whose read failed does not
            // keep the others from theirs.
            match self.recv_from(index, bufs, meta) {
                Ok((count, emptied)) => {
                    self.received(index);
                    if emptied {
                        // Nothing is left there: the others come first.
                        ready_ports.push_back(index);
                    } else {
                        ready_ports.stay(index);
                    }
                    result = Poll::Ready(Ok(count));
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    ready_ports.push_back(index);
                }
                // Once per call: a socket can come up a second time when its own
                // waker queued it in between.
                Err(_) if failed.contains(&index) => {}
                Err(_) => failed.push(index),
            }
        }
        for index in failed {
            // The socket's waker queues it and wakes the driver; a pause does the
            // same when it ends.
            self.receive_failed(index, &self.ports[index].waker);
        }
        result
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.ports[0].io.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        if self.ports.len() == 1 {
            self.ports[0].state.max_gso_segments()
        } else {
            self.gso.load(Ordering::Relaxed)
        }
    }

    fn max_receive_segments(&self) -> usize {
        self.ports[0].state.gro_segments()
    }

    fn may_fragment(&self) -> bool {
        self.ports[0].state.may_fragment()
    }
}

type WritableFuture = Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>;

/// Per-task write-readiness poller, so that any number of connections can wait for the
/// same socket at once.
///
/// quinn creates one per connection and polls it right after it built a transmit, which
/// makes it the place where a connection's Brutal pacer gets its timer: the controller
/// leaves the time of its next packet behind (`crate::congestion::take_pacing_wake`),
/// and the poller wakes the connection's driver at that time.
///
/// A socket set with several sockets has no single socket to wait for: the poller waits
/// for the one that refused this thread's last datagram, if any.
///
/// The timer lives and dies with the poller. quinn replaces the poller only in
/// `Endpoint::rebind`, which this crate does not call; a rebind would lose an armed
/// wake-up.
struct WritePoller {
    socket: Arc<BudSocket>,
    pending: Option<WritableFuture>,
    /// Wakes the connection when its pacer lets the next packet go.
    pace: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl fmt::Debug for WritePoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WritePoller")
    }
}

impl UdpPoller for WritePoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let this = &mut *self;
        // First, and whatever the socket says: the transmit quinn is about to send may
        // have emptied the pacer's bucket.
        if let Some(at) = crate::congestion::take_pacing_wake() {
            let at = tokio::time::Instant::from_std(at);
            let sleep = match &mut this.pace {
                Some(sleep) => {
                    sleep.as_mut().reset(at);
                    sleep
                }
                pace => pace.insert(Box::pin(tokio::time::sleep_until(at))),
            };
            // Polled once to register the waker; the result does not matter, since a
            // time that has come already finds the pacer's gate open. Outside the
            // task's cooperative budget: with the budget used up a sleep returns
            // without having set its timer.
            let _ = Pin::new(&mut tokio::task::coop::unconstrained(sleep.as_mut())).poll(cx);
        }
        let socket = &this.socket;
        let future = match &mut this.pending {
            Some(future) => future,
            pending => {
                // With several sockets nobody knows which one the next transmit will
                // use. Wait only for one that refused a datagram on this thread just
                // now; otherwise the send finds out.
                let index = if socket.ports.len() == 1 {
                    0
                } else {
                    match BLOCKED.get() {
                        Some((id, index)) if id == socket.id() => {
                            BLOCKED.set(None);
                            // An entry a set at the same place left before this one
                            // existed can name a socket this one does not have.
                            if index >= socket.ports.len() {
                                return Poll::Ready(Ok(()));
                            }
                            index
                        }
                        _ => return Poll::Ready(Ok(())),
                    }
                };
                // Nearly always the socket is known to be writable, and that is
                // answered without a future to wait with. The closure does nothing:
                // `try_io` only runs it when the socket counts as writable.
                if socket.ports[index]
                    .io
                    .try_io(Interest::WRITABLE, || Ok(()))
                    .is_ok()
                {
                    return Poll::Ready(Ok(()));
                }
                let socket = socket.clone();
                pending.insert(Box::pin(
                    async move { socket.ports[index].io.writable().await },
                ))
            }
        };
        let result = ready!(future.as_mut().poll(cx));
        this.pending = None;
        Poll::Ready(result)
    }
}

#[cfg(test)]
#[path = "../tests/unit/socket.rs"]
mod tests;
