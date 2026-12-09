//! A UDP relay with one front port per server port, for the port hopping tests: it
//! stands for the path between a client with a port set and a server that listens on
//! several ports (or, in its N-to-1 variant, behind a redirect rule).

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Direction of a datagram through the relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    /// Client to server.
    Up,
    /// Server to client.
    Down,
}

/// What a block applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Block {
    Both,
    Up,
    Down,
}

impl Block {
    fn covers(self, way: Way) -> bool {
        matches!(
            (self, way),
            (Self::Both, _) | (Self::Up, Way::Up) | (Self::Down, Way::Down)
        )
    }
}

/// How the relay maps the client towards the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Nat {
    /// One upstream socket for all ports: the server sees one client address.
    Plain,
    /// Like `Plain`, and a datagram from a server port the client has not sent to yet
    /// is dropped, as a port-restricted address mapping does.
    Restricted,
    /// One upstream socket per port: the server sees another client address for every
    /// port, as behind a symmetric address mapping or a redirect rule.
    Symmetric,
}

/// One datagram the relay saw.
#[derive(Clone, Copy, Debug)]
pub struct Hopped {
    pub way: Way,
    /// Index of the port (of the front port for `Up`, of the server port for `Down`).
    pub port: usize,
    pub forwarded: bool,
    /// Time since the relay started.
    pub at: Duration,
}

/// A datagram the relay kept: a copy of one it forwarded, or one it held back.
#[derive(Clone, Debug)]
pub struct Kept {
    pub way: Way,
    /// As in [`Hopped`].
    pub port: usize,
    pub data: Vec<u8>,
    /// Time since the relay started.
    pub at: Duration,
}

/// Says of a datagram, as it is on the wire, whether it is one to hold back.
type Pick = Box<dyn Fn(&[u8]) -> bool + Send>;

/// Which datagrams to hold back.
struct Hold {
    way: Way,
    /// How many more.
    left: usize,
    pick: Pick,
}

#[derive(Default)]
struct State {
    client: Option<SocketAddr>,
    /// The port of the last datagram from the client.
    last_up: Option<usize>,
    /// Ports the client has sent to.
    opened: Vec<bool>,
    blocked: Vec<Option<Block>>,
    /// Nothing is forwarded at all.
    cut: bool,
    /// The client's address mapping changed: the server sees another address.
    rebound: bool,
    log: Vec<Hopped>,
    /// Copies are kept of what is forwarded.
    keeping: bool,
    kept: Vec<Kept>,
    hold: Option<Hold>,
    held: Vec<Kept>,
    mute: Option<Mute>,
}

/// A port that carries nothing towards the client until the client was heard on
/// it a second time, and from then on nothing more towards the server.
struct Mute {
    port: usize,
    /// How long after the client's first datagram to the port the second one
    /// comes at the earliest.
    after: Duration,
    /// When the first one came.
    first: Option<Duration>,
    /// The second one came.
    again: bool,
}

struct Shared {
    state: Mutex<State>,
    nat: Nat,
    started: Instant,
}

impl Shared {
    /// Records a datagram and says whether it is forwarded.
    fn pass(&self, way: Way, port: usize, from: Option<SocketAddr>, data: &[u8]) -> bool {
        let mut state = self.state.lock().unwrap();
        if way == Way::Up {
            state.client = from.or(state.client);
            state.last_up = Some(port);
            state.opened[port] = true;
        }
        let mut forwarded = !state.cut
            && !state.blocked[port].is_some_and(|block| block.covers(way))
            && !(way == Way::Down && self.nat == Nat::Restricted && !state.opened[port]);
        let at = self.started.elapsed();
        if let Some(mute) = state.mute.as_mut().filter(|mute| mute.port == port) {
            match (way, mute.first) {
                (Way::Down, _) => forwarded &= mute.again,
                (Way::Up, _) if mute.again => forwarded = false,
                (Way::Up, None) => mute.first = Some(at),
                (Way::Up, Some(first)) => mute.again = at - first >= mute.after,
            }
        }
        if forwarded {
            let kept = || Kept {
                way,
                port,
                data: data.to_vec(),
                at,
            };
            let held = state
                .hold
                .as_mut()
                .filter(|hold| hold.way == way && hold.left > 0 && (hold.pick)(data))
                .map(|hold| hold.left -= 1)
                .is_some();
            if held {
                // Held back: it never reaches the other side through the relay.
                forwarded = false;
                state.held.push(kept());
            } else if state.keeping {
                state.kept.push(kept());
            }
        }
        state.log.push(Hopped {
            way,
            port,
            forwarded,
            at,
        });
        forwarded
    }
}

/// What waits longer than this for its turn on a rate-limited line is dropped.
const LINE_QUEUE: Duration = Duration::from_millis(100);

/// Delivers what it is given in order, each datagram `delay` after it arrived, and no
/// faster than `rate` bytes per second if a rate is given: what would then wait longer
/// than [`LINE_QUEUE`] is dropped, as the queue of a bottleneck drops.
fn delay_line(
    delay: Duration,
    rate: Option<u64>,
    mut deliver: impl FnMut(usize, Vec<u8>) + Send + 'static,
) -> (mpsc::UnboundedSender<(usize, Vec<u8>)>, JoinHandle<()>) {
    let (sender, mut receiver) = mpsc::unbounded_channel::<(usize, Vec<u8>)>();
    let task = tokio::spawn(async move {
        let mut queue: VecDeque<(tokio::time::Instant, usize, Vec<u8>)> = VecDeque::new();
        // When the line is free again.
        let mut free = tokio::time::Instant::now();
        loop {
            let due = queue.front().map(|(due, _, _)| *due);
            tokio::select! {
                received = receiver.recv() => match received {
                    Some((port, data)) => {
                        let now = tokio::time::Instant::now();
                        let mut leaves = now;
                        if let Some(rate) = rate {
                            if free.saturating_duration_since(now) > LINE_QUEUE {
                                continue;
                            }
                            leaves = free.max(now);
                            free = leaves
                                + Duration::from_secs_f64(data.len() as f64 / rate as f64);
                        }
                        queue.push_back((leaves + delay, port, data));
                    }
                    None => return,
                },
                _ = async { tokio::time::sleep_until(due.unwrap()).await }, if due.is_some() => {
                    let (_, port, data) = queue.pop_front().unwrap();
                    deliver(port, data);
                }
            }
        }
    });
    (sender, task)
}

/// The relay. The client is given [`HopRelay::addr`] and [`HopRelay::ports`].
pub struct HopRelay {
    /// The address of the first front port.
    pub addr: SocketAddr,
    /// The front ports, in the order of the server's ports.
    pub front: Vec<u16>,
    shared: Arc<Shared>,
    tasks: Vec<JoinHandle<()>>,
    front_sockets: Vec<Arc<UdpSocket>>,
    upstream: Vec<Arc<UdpSocket>>,
    servers: Vec<SocketAddr>,
    mapping: Vec<usize>,
}

impl HopRelay {
    /// Starts a relay with one front port for each of `servers`.
    pub async fn start(servers: Vec<SocketAddr>, nat: Nat, one_way: Duration) -> Self {
        let mapping = (0..servers.len()).collect();
        Self::start_mapped(servers, mapping, nat, one_way, None).await
    }

    /// Like [`HopRelay::start`], carrying no more than `rate` bytes per second in each
    /// direction.
    pub async fn start_limited(
        servers: Vec<SocketAddr>,
        nat: Nat,
        one_way: Duration,
        rate: u64,
    ) -> Self {
        let mapping = (0..servers.len()).collect();
        Self::start_mapped(servers, mapping, nat, one_way, Some(rate)).await
    }

    /// Starts a relay with `fronts` front ports that all lead to the one `server`
    /// port. With [`Nat::Symmetric`] this is what a redirect rule on the server's host
    /// looks like to the server: another client address for every port.
    pub async fn start_funnel(
        server: SocketAddr,
        fronts: usize,
        nat: Nat,
        one_way: Duration,
    ) -> Self {
        Self::start_mapped(vec![server], vec![0; fronts], nat, one_way, None).await
    }

    /// `mapping[front]` is the index of the server port that front port leads to.
    async fn start_mapped(
        servers: Vec<SocketAddr>,
        mapping: Vec<usize>,
        nat: Nat,
        one_way: Duration,
        rate: Option<u64>,
    ) -> Self {
        let fronts = mapping.len();
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                opened: vec![false; fronts],
                blocked: vec![None; fronts],
                ..State::default()
            }),
            nat,
            started: Instant::now(),
        });
        let mut front_sockets = Vec::new();
        for _ in 0..fronts {
            front_sockets.push(Arc::new(
                UdpSocket::bind("127.0.0.1:0").await.expect("bind front"),
            ));
        }
        let front: Vec<u16> = front_sockets
            .iter()
            .map(|socket| socket.local_addr().unwrap().port())
            .collect();
        // One upstream socket for everything and a second one for after
        // [`HopRelay::rebind`], or one per front port.
        let upstream_count = if nat == Nat::Symmetric { fronts } else { 2 };
        let mut upstream = Vec::new();
        for _ in 0..upstream_count {
            upstream.push(Arc::new(
                UdpSocket::bind("127.0.0.1:0").await.expect("bind upstream"),
            ));
        }
        let mut tasks = Vec::new();

        // Client to server.
        let (up, task) = delay_line(one_way, rate, {
            let (upstream, servers, mapping) = (upstream.clone(), servers.clone(), mapping.clone());
            let shared = shared.clone();
            move |port, data| {
                let socket = if nat == Nat::Symmetric {
                    &upstream[port]
                } else {
                    &upstream[usize::from(shared.state.lock().unwrap().rebound)]
                };
                let _ = socket.try_send_to(&data, servers[mapping[port]]);
            }
        });
        tasks.push(task);
        for (port, socket) in front_sockets.iter().enumerate() {
            let (socket, shared, up) = (socket.clone(), shared.clone(), up.clone());
            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                while let Ok((len, from)) = socket.recv_from(&mut buf).await {
                    if shared.pass(Way::Up, port, Some(from), &buf[..len]) {
                        let _ = up.send((port, buf[..len].to_vec()));
                    }
                }
            }));
        }

        // Server to client: from the front port that belongs to the server port the
        // datagram came from, or, when several front ports lead to one server port,
        // from the front port the upstream socket belongs to (symmetric) or the one
        // the client used last.
        let (down, task) = delay_line(one_way, rate, {
            let (front_sockets, shared) = (front_sockets.clone(), shared.clone());
            move |port, data| {
                let client = shared.state.lock().unwrap().client;
                if let Some(client) = client {
                    let _ = front_sockets[port].try_send_to(&data, client);
                }
            }
        });
        tasks.push(task);
        let funnel = servers.len() == 1 && fronts > 1;
        for (index, socket) in upstream.iter().enumerate() {
            let (socket, shared, down) = (socket.clone(), shared.clone(), down.clone());
            let (servers, symmetric) = (servers.clone(), nat == Nat::Symmetric);
            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                while let Ok((len, from)) = socket.recv_from(&mut buf).await {
                    let Some(server) = servers.iter().position(|server| *server == from) else {
                        continue;
                    };
                    let port = if !funnel {
                        server
                    } else if symmetric {
                        index
                    } else {
                        match shared.state.lock().unwrap().last_up {
                            Some(port) => port,
                            None => continue,
                        }
                    };
                    if shared.pass(Way::Down, port, None, &buf[..len]) {
                        let _ = down.send((port, buf[..len].to_vec()));
                    }
                }
            }));
        }

        Self {
            addr: SocketAddr::new("127.0.0.1".parse().unwrap(), front[0]),
            front,
            shared,
            tasks,
            front_sockets,
            upstream,
            servers,
            mapping,
        }
    }

    /// Keeps copies of the datagrams forwarded from now on (`true`), or stops.
    pub fn keep(&self, keeping: bool) {
        self.shared.state.lock().unwrap().keeping = keeping;
    }

    /// The copies kept so far.
    pub fn kept(&self) -> Vec<Kept> {
        self.shared.state.lock().unwrap().kept.clone()
    }

    /// Holds back the next `count` datagrams in direction `way` that `pick`
    /// accepts and that would have been forwarded: they do not reach the other
    /// side, as with somebody on the path who takes them out.
    pub fn hold(&self, way: Way, count: usize, pick: impl Fn(&[u8]) -> bool + Send + 'static) {
        self.shared.state.lock().unwrap().hold = Some(Hold {
            way,
            left: count,
            pick: Box::new(pick),
        });
    }

    /// Drops what goes down on the port with index `port` from now on, until the
    /// client sends to that port again `after` or more after its first datagram
    /// there. That datagram goes up and what answers it comes down, but nothing
    /// more goes up on the port until [`HopRelay::unmute`]: what the server made
    /// of that one datagram can be looked at in peace.
    pub fn mute(&self, port: usize, after: Duration) {
        self.shared.state.lock().unwrap().mute = Some(Mute {
            port,
            after,
            first: None,
            again: false,
        });
    }

    /// The port of [`HopRelay::mute`] carries everything again.
    pub fn unmute(&self) {
        self.shared.state.lock().unwrap().mute = None;
    }

    /// The datagrams held back so far.
    pub fn held(&self) -> Vec<Kept> {
        self.shared.state.lock().unwrap().held.clone()
    }

    /// Waits until `count` datagrams were held back, and returns them.
    pub async fn held_when(&self, count: usize) -> Vec<Kept> {
        super::within("datagrams to hold back", async {
            loop {
                let held = self.held();
                if held.len() >= count {
                    return held;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
    }

    /// Sends `data` to the client from the front port with index `port`, at once
    /// and past every block: what somebody does who writes the address of that
    /// server port on a datagram of his own.
    pub fn inject_down(&self, port: usize, data: &[u8]) {
        let client = self.shared.state.lock().unwrap().client;
        if let Some(client) = client {
            let _ = self.front_sockets[port].try_send_to(data, client);
        }
    }

    /// Sends `data` to the server port that the front port with index `port`
    /// leads to, from the address the server sees the client at, at once and past
    /// every block: what somebody does who writes the client's address on a
    /// datagram of his own.
    pub fn inject_up(&self, port: usize, data: &[u8]) {
        let socket = if self.shared.nat == Nat::Symmetric {
            &self.upstream[port]
        } else {
            &self.upstream[usize::from(self.shared.state.lock().unwrap().rebound)]
        };
        let _ = socket.try_send_to(data, self.servers[self.mapping[port]]);
    }

    /// From now on the server sees the client at another address, as after a new
    /// address mapping on the client's path. Not for [`Nat::Symmetric`].
    pub fn rebind(&self) {
        assert_ne!(self.shared.nat, Nat::Symmetric);
        self.shared.state.lock().unwrap().rebound = true;
    }

    /// The front ports as a client's port set is written.
    pub fn ports(&self) -> rose_bud::PortSet {
        let list: Vec<String> = self.front.iter().map(u16::to_string).collect();
        rose_bud::PortSet::parse(&list.join(",")).expect("port set")
    }

    /// The index of the front port `port`.
    pub fn index_of(&self, port: u16) -> usize {
        self.front
            .iter()
            .position(|front| *front == port)
            .expect("a front port")
    }

    /// Blocks the port with index `port` from now on.
    pub fn block(&self, port: usize, block: Block) {
        self.shared.state.lock().unwrap().blocked[port] = Some(block);
    }

    /// Blocks the port the client sent its last datagram to, and returns its index:
    /// "the port in use gets blocked", without knowing the client's choice.
    pub fn block_current(&self, block: Block) -> usize {
        let mut state = self.shared.state.lock().unwrap();
        let port = state.last_up.expect("the client has sent something");
        state.blocked[port] = Some(block);
        port
    }

    /// Forwards nothing any more (`true`) or everything that is not blocked (`false`).
    pub fn cut(&self, cut: bool) {
        self.shared.state.lock().unwrap().cut = cut;
    }

    /// Everything the relay saw so far.
    pub fn log(&self) -> Vec<Hopped> {
        self.shared.state.lock().unwrap().log.clone()
    }

    /// The indices of the ports that carried forwarded datagrams in direction `way`.
    pub fn ports_used(&self, way: Way) -> Vec<usize> {
        let mut ports: Vec<usize> = self
            .log()
            .iter()
            .filter(|seen| seen.way == way && seen.forwarded)
            .map(|seen| seen.port)
            .collect();
        ports.sort_unstable();
        ports.dedup();
        ports
    }

    /// The time since the relay started.
    pub fn elapsed(&self) -> Duration {
        self.shared.started.elapsed()
    }
}

impl Drop for HopRelay {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}
