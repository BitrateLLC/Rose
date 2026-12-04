//! `linkemu`: a userspace IP link emulator.
//!
//! Two network namespaces each get a TUN interface with an address on a
//! shared prefix. This process holds both TUN descriptors and moves IP
//! packets between them, applying per direction: a path-MTU filter, an
//! optional UDP policer, random and time-correlated loss, a rate-limited
//! bottleneck with a tail-drop queue, and a fixed propagation delay with
//! optional jitter.
//! Because it works at the IP layer, TCP and UDP based protocols see exactly
//! the same link, and the kernel TCP stack reacts to it as to a real path.

mod config;
mod shaper;
mod stall;
mod stats;
mod tun;

use std::cmp::Ordering as CmpOrdering;
use std::collections::BinaryHeap;
use std::io::Write as _;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use config::{Config, Parsed};
use shaper::{DirConfig, Proto, Shaper, Verdict};
use stall::StallWatch;
use stats::DirStats;
use tun::{NetNs, SideConfig};

/// Longest time a forwarding thread sleeps before re-checking the stop flag.
const IDLE_WAIT_NS: u64 = 100_000_000;
/// Packets handled per stage before the loop switches to the other stage.
const BATCH: usize = 64;
/// Read buffer size. Larger than any MTU on purpose, so that a GSO
/// super-packet (which must never appear) would be visible in
/// `max_packet_len` instead of being silently truncated.
const READ_BUF: usize = 65536;

/// A packet waiting for its delivery deadline.
struct Pending {
    due_ns: u64,
    seq: u64,
    data: Vec<u8>,
}

impl PartialEq for Pending {
    fn eq(&self, other: &Self) -> bool {
        self.due_ns == other.due_ns && self.seq == other.seq
    }
}

impl Eq for Pending {}

impl PartialOrd for Pending {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

impl Ord for Pending {
    // Reversed: `BinaryHeap` is a max-heap and the earliest deadline has to
    // come out first; the sequence number keeps equal deadlines in FIFO order.
    fn cmp(&self, other: &Self) -> CmpOrdering {
        (other.due_ns, other.seq).cmp(&(self.due_ns, self.seq))
    }
}

/// Scheduling knobs of a forwarding thread.
#[derive(Debug, Clone, Copy)]
struct Timing {
    /// Busy-wait window before each deadline.
    spin_ns: u64,
    /// `SCHED_FIFO` priority, 0 for the normal scheduler.
    rt_prio: i32,
    /// Origin of the fade schedule, shared by both directions.
    fade_origin_ns: u64,
    /// Seed of the fade schedule, shared by both directions.
    fade_seed: u64,
    /// Stalls longer than this are counted as long ones.
    long_stall_ns: u64,
}

/// Forwards one direction until `stop` is set.
fn run_direction(
    in_fd: RawFd,
    out_fd: RawFd,
    cfg: DirConfig,
    seed: u64,
    timing: Timing,
    stats: &DirStats,
    stop: &AtomicBool,
) {
    let Timing {
        spin_ns,
        rt_prio,
        fade_origin_ns,
        fade_seed,
        long_stall_ns,
    } = timing;
    tun::set_min_timer_slack();
    if rt_prio > 0
        && let Err(e) = tun::set_realtime(rt_prio)
    {
        eprintln!("linkemu: {e}; continuing with normal scheduling");
    }
    let limited = cfg.rate_bps > 0;
    let mut shaper = Shaper::new(cfg, seed);
    // Both directions fade at the same instants: a route flap or a radio
    // fade takes out data and acknowledgements together.
    shaper.sync_fades(fade_origin_ns, fade_seed);
    let mut watch = StallWatch::new(tun::now_ns());
    let mut heap: BinaryHeap<Pending> = BinaryHeap::new();
    let mut pool: Vec<Vec<u8>> = Vec::new();
    let mut scratch = vec![0u8; READ_BUF];
    let mut seq = 0u64;

    while !stop.load(Ordering::Relaxed) {
        // Stage 1: deliver everything that is due.
        let mut now = tun::now_ns();
        if let Some(over) = watch.tick(now) {
            stats.on_stall(over, long_stall_ns);
        }
        let mut delivered = 0;
        while delivered < BATCH {
            match heap.peek() {
                Some(top) if top.due_ns <= now => {}
                _ => break,
            }
            let Some(p) = heap.pop() else { break };
            let late = now - p.due_ns;
            match tun::write_packet(out_fd, &p.data) {
                Ok(()) => stats.on_forward(p.data.len(), late, heap.len()),
                Err(_) => stats.on_write_error(),
            }
            pool.push(p.data);
            delivered += 1;
            now = tun::now_ns();
            if let Some(over) = watch.tick(now) {
                stats.on_stall(over, long_stall_ns);
            }
        }

        // Stage 2: take in what the kernel has queued for us.
        let mut received = 0;
        while received < BATCH {
            let n = match tun::read_packet(in_fd, &mut scratch) {
                Ok(Some(n)) => n,
                Ok(None) => {
                    watch.nothing_waiting();
                    break;
                }
                Err(e) => {
                    eprintln!("linkemu: read failed, stopping direction: {e}");
                    return;
                }
            };
            received += 1;
            if n == 0 {
                continue;
            }
            // The packet is stamped when it is read. If the thread was
            // stalled, it may have been waiting in the TUN queue for a
            // while; the watch measures how much link time that hides.
            let arrival = tun::now_ns();
            if let Some(over) = watch.tick(arrival) {
                stats.on_stall(over, long_stall_ns);
            }
            let idle = watch.idle_after_stall(arrival, shaper.link_free_ns());
            if limited && idle > 0 {
                stats.on_stall_idle(idle);
            }
            let packet = &scratch[..n];
            let proto = Proto::classify(packet);
            stats.on_rx(n, proto);
            match shaper.offer(arrival, n, proto) {
                Verdict::Drop(reason) => stats.on_drop(n, reason),
                Verdict::Forward { due_ns } => {
                    let mut data = pool.pop().unwrap_or_default();
                    data.clear();
                    data.extend_from_slice(packet);
                    heap.push(Pending { due_ns, seq, data });
                    seq += 1;
                    stats.on_queued(heap.len(), shaper.backlog_peak_bytes());
                }
            }
        }
        if received > 0 || delivered == BATCH {
            continue;
        }

        // Stage 3: nothing to do right now. Sleep until shortly before the
        // next deadline (or until a packet arrives), then busy-wait the
        // remaining `spin_ns` so that the wake-up latency of the timer does
        // not turn into delivery lateness.
        let before = tun::now_ns();
        let wait = heap
            .peek()
            .map_or(IDLE_WAIT_NS, |top| top.due_ns.saturating_sub(before));
        if wait > spin_ns {
            let timeout = (wait - spin_ns).min(IDLE_WAIT_NS);
            tun::wait_readable(in_fd, timeout);
            if let Some(over) = watch.after_sleep(before, timeout, tun::now_ns()) {
                stats.on_stall(over, long_stall_ns);
            }
        } else {
            std::hint::spin_loop();
        }
    }
}

/// Everything the main thread needs to produce a statistics snapshot.
struct Runtime {
    cfg: Config,
    ns_a: NetNs,
    ns_b: NetNs,
    up: Arc<DirStats>,
    down: Arc<DirStats>,
    started_ns: u64,
}

impl Runtime {
    fn snapshot(&self, last: bool) -> String {
        // The main thread hops between the namespaces to read the kernel's
        // interface counters; it does nothing else, so where it ends up does
        // not matter.
        let a = self
            .ns_a
            .enter()
            .ok()
            .and_then(|()| tun::read_if_counters(&self.cfg.ifname));
        let b = self
            .ns_b
            .enter()
            .ok()
            .and_then(|()| tun::read_if_counters(&self.cfg.ifname));
        format!(
            "{{\"pid\":{},\"final\":{},\"uptime_ns\":{},\"seed\":{},\"mtu\":{},\"spin_ns\":{},\
             \"rt_prio\":{},\"txqueuelen\":{},\"long_stall_ns\":{},\"addr_a\":\"{}\",\
             \"addr_b\":\"{}\",\"up\":{},\"down\":{}}}\n",
            std::process::id(),
            last,
            tun::now_ns() - self.started_ns,
            self.cfg.seed,
            self.cfg.mtu,
            self.cfg.spin_ns,
            self.cfg.rt_prio,
            self.cfg.txqueuelen,
            self.cfg.long_stall_ns,
            self.cfg.addr_a,
            self.cfg.addr_b,
            stats::render_dir(&self.cfg.up_spec, &self.cfg.up, &self.up, a, b),
            stats::render_dir(&self.cfg.down_spec, &self.cfg.down, &self.down, b, a),
        )
    }

    fn dump(&self, last: bool) {
        let text = self.snapshot(last);
        match &self.cfg.stats_file {
            Some(path) => {
                if let Err(e) = write_atomic(path, &text) {
                    eprintln!("linkemu: cannot write {}: {e}", path.display());
                }
            }
            None => {
                let mut out = std::io::stdout().lock();
                let _ = out.write_all(text.as_bytes());
                let _ = out.flush();
            }
        }
    }
}

/// Writes `text` to `path` through a temporary file and a rename, so readers
/// never observe a partially written snapshot.
fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)
}

fn signal_set() -> libc::sigset_t {
    // SAFETY: `sigset_t` is plain data; `sigemptyset` initialises it before
    // any other use.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for sig in [libc::SIGUSR1, libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            libc::sigaddset(&mut set, sig);
        }
        set
    }
}

fn setup(cfg: &Config) -> std::io::Result<(NetNs, NetNs, OwnedFd, OwnedFd)> {
    let ns_a = NetNs::open(&cfg.ns_a)?;
    let ns_b = NetNs::open(&cfg.ns_b)?;
    let home = NetNs::current()?;
    let side = |addr| SideConfig {
        ifname: &cfg.ifname,
        addr,
        prefix: cfg.prefix,
        mtu: cfg.mtu,
        txqueuelen: cfg.txqueuelen,
    };
    ns_a.enter()?;
    let tun_a = tun::create_tun(&side(cfg.addr_a));
    ns_b.enter()?;
    let tun_b = tun::create_tun(&side(cfg.addr_b));
    home.enter()?;
    Ok((ns_a, ns_b, tun_a?, tun_b?))
}

fn run(cfg: Config) -> Result<(), String> {
    // Block the signals we handle before any thread exists, so every thread
    // inherits the mask and only the main thread's `sigwait` sees them.
    let set = signal_set();
    // SAFETY: `set` is initialised; a null old-set pointer is allowed.
    unsafe {
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }

    let (ns_a, ns_b, tun_a, tun_b) = setup(&cfg).map_err(|e| format!("setup failed: {e}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let rt = Runtime {
        ns_a,
        ns_b,
        up: Arc::new(DirStats::default()),
        down: Arc::new(DirStats::default()),
        started_ns: tun::now_ns(),
        cfg,
    };

    let spawn = |name: &str, in_fd: RawFd, out_fd: RawFd, dir: DirConfig, seed, stats| {
        let stop = Arc::clone(&stop);
        let timing = Timing {
            spin_ns: rt.cfg.spin_ns,
            rt_prio: rt.cfg.rt_prio,
            fade_origin_ns: rt.started_ns,
            fade_seed: rt.cfg.seed,
            long_stall_ns: rt.cfg.long_stall_ns,
        };
        std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                let stats: Arc<DirStats> = stats;
                run_direction(in_fd, out_fd, dir, seed, timing, &stats, &stop);
            })
            .map_err(|e| format!("cannot spawn thread: {e}"))
    };
    let (a, b) = (tun_a.as_raw_fd(), tun_b.as_raw_fd());
    let up_seed = rt.cfg.seed;
    let down_seed = rt.cfg.seed ^ 0xD1B5_4A32_D192_ED03;
    let t_up = spawn(
        "linkemu-up",
        a,
        b,
        rt.cfg.up.clone(),
        up_seed,
        Arc::clone(&rt.up),
    )?;
    let t_down = spawn(
        "linkemu-down",
        b,
        a,
        rt.cfg.down.clone(),
        down_seed,
        Arc::clone(&rt.down),
    )?;

    if let Some(path) = &rt.cfg.ready_file {
        write_atomic(path, &format!("{}\n", std::process::id()))
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    }
    eprintln!(
        "linkemu: ready (pid {}), up [{}], down [{}]",
        std::process::id(),
        rt.cfg.up_spec,
        rt.cfg.down_spec
    );

    loop {
        let mut sig: libc::c_int = 0;
        // SAFETY: `set` is initialised and `sig` is a valid out-pointer.
        let rc = unsafe { libc::sigwait(&set, &mut sig) };
        if rc != 0 {
            continue;
        }
        if sig == libc::SIGUSR1 {
            rt.dump(false);
        } else {
            break;
        }
    }

    stop.store(true, Ordering::Relaxed);
    let _ = t_up.join();
    let _ = t_down.join();
    rt.dump(true);
    // The TUN descriptors are closed only now, after both threads are gone.
    drop((tun_a, tun_b));
    Ok(())
}

fn main() -> ExitCode {
    match config::parse_args(std::env::args().skip(1)) {
        Ok(Parsed::Help) => {
            print!("{}", config::USAGE);
            ExitCode::SUCCESS
        }
        Ok(Parsed::Run(cfg)) => match run(*cfg) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("linkemu: {e}");
                ExitCode::FAILURE
            }
        },
        Err(e) => {
            eprintln!("linkemu: {e}\n\nrun `linkemu --help` for usage");
            ExitCode::from(2)
        }
    }
}
