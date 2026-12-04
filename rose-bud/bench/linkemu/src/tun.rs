//! Network-namespace and TUN plumbing done with raw system calls.
//!
//! The benchmark machine has no `ip` binary, so the interface is created and
//! configured here with `setns(2)` and `ioctl(2)`. `unsafe` is unavoidable for
//! these calls; every block is limited to one system call on memory this
//! module owns.

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const SIOCGIFFLAGS: libc::c_ulong = 0x8913;
const SIOCSIFFLAGS: libc::c_ulong = 0x8914;
const SIOCSIFADDR: libc::c_ulong = 0x8916;
const SIOCSIFNETMASK: libc::c_ulong = 0x891c;
const SIOCSIFMTU: libc::c_ulong = 0x8922;
const SIOCSIFTXQLEN: libc::c_ulong = 0x8943;

/// `struct ifreq` as laid out on 64-bit Linux: a 16-byte name followed by a
/// 24-byte union.
#[repr(C)]
#[derive(Clone, Copy)]
struct IfReq {
    name: [u8; 16],
    data: [u8; 24],
}

impl IfReq {
    fn new(name: &str) -> Self {
        let mut req = Self {
            name: [0; 16],
            data: [0; 24],
        };
        let bytes = name.as_bytes();
        let n = bytes.len().min(15);
        req.name[..n].copy_from_slice(&bytes[..n]);
        req
    }

    fn set_short(&mut self, v: libc::c_short) {
        self.data[..2].copy_from_slice(&v.to_ne_bytes());
    }

    fn short(&self) -> libc::c_short {
        libc::c_short::from_ne_bytes([self.data[0], self.data[1]])
    }

    fn set_int(&mut self, v: libc::c_int) {
        self.data[..4].copy_from_slice(&v.to_ne_bytes());
    }

    fn set_ipv4(&mut self, addr: Ipv4Addr) {
        // struct sockaddr_in: family (native endian), port, address.
        self.data = [0; 24];
        self.data[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        self.data[4..8].copy_from_slice(&addr.octets());
    }
}

fn os_err(what: &str) -> io::Error {
    let e = io::Error::last_os_error();
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

fn ioctl(fd: RawFd, request: libc::c_ulong, req: &mut IfReq, what: &str) -> io::Result<()> {
    // SAFETY: `req` is a valid, exclusively borrowed `struct ifreq`-sized
    // buffer for the duration of the call.
    let rc = unsafe { libc::ioctl(fd, request as _, std::ptr::from_mut(req)) };
    if rc < 0 { Err(os_err(what)) } else { Ok(()) }
}

/// Handle to a network namespace.
#[derive(Debug)]
pub struct NetNs {
    file: File,
}

impl NetNs {
    /// Opens a namespace by its file (a bind mount of `/proc/<pid>/ns/net`).
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)
            .map_err(|e| io::Error::new(e.kind(), format!("open {}: {e}", path.display())))?;
        Ok(Self { file })
    }

    /// Namespace of the calling thread.
    pub fn current() -> io::Result<Self> {
        Self::open(Path::new("/proc/thread-self/ns/net"))
    }

    /// Moves the calling thread into this namespace.
    pub fn enter(&self) -> io::Result<()> {
        // SAFETY: plain system call on a file descriptor we own.
        let rc = unsafe { libc::setns(self.file.as_raw_fd(), libc::CLONE_NEWNET) };
        if rc < 0 { Err(os_err("setns")) } else { Ok(()) }
    }
}

/// Parameters of one side of the link.
#[derive(Debug, Clone)]
pub struct SideConfig<'a> {
    /// Interface name.
    pub ifname: &'a str,
    /// Local address.
    pub addr: Ipv4Addr,
    /// Prefix length.
    pub prefix: u8,
    /// Interface MTU.
    pub mtu: usize,
    /// Transmit queue length in packets.
    pub txqueuelen: u32,
}

fn write_sysctl(path: &str, value: &str) {
    // Best effort: the knob may be absent (for example IPv6 compiled out).
    let _ = std::fs::write(path, value);
}

fn control_socket() -> io::Result<OwnedFd> {
    // SAFETY: plain system call; the returned descriptor is owned below.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(os_err("socket"));
    }
    // SAFETY: `fd` is a fresh descriptor not owned by anything else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn set_up(sock: RawFd, name: &str) -> io::Result<()> {
    let mut req = IfReq::new(name);
    ioctl(sock, SIOCGIFFLAGS, &mut req, "SIOCGIFFLAGS")?;
    let flags = req.short() | (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    req.set_short(flags);
    ioctl(sock, SIOCSIFFLAGS, &mut req, "SIOCSIFFLAGS")
}

/// Creates and configures the TUN interface in the namespace the calling
/// thread is currently in, brings loopback up, and returns the non-blocking
/// TUN descriptor.
///
/// The device is opened without `IFF_VNET_HDR`, so the kernel never hands
/// GSO/TSO super-packets to this process: every `read` returns exactly one
/// IP packet no larger than the interface MTU.
pub fn create_tun(side: &SideConfig<'_>) -> io::Result<OwnedFd> {
    // Keep IPv6 autoconfiguration chatter off the link so byte counters only
    // contain test traffic.
    write_sysctl("/proc/sys/net/ipv6/conf/all/disable_ipv6", "1");
    write_sysctl("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1");

    let path = CString::new("/dev/net/tun").expect("static string");
    // SAFETY: `path` is a valid NUL-terminated string.
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(os_err("open /dev/net/tun"));
    }
    // SAFETY: `fd` is a fresh descriptor not owned by anything else.
    let tun = unsafe { OwnedFd::from_raw_fd(fd) };

    let mut req = IfReq::new(side.ifname);
    req.set_short(IFF_TUN | IFF_NO_PI);
    ioctl(tun.as_raw_fd(), TUNSETIFF, &mut req, "TUNSETIFF")?;

    let sock = control_socket()?;
    let s = sock.as_raw_fd();

    let mut req = IfReq::new(side.ifname);
    req.set_ipv4(side.addr);
    ioctl(s, SIOCSIFADDR, &mut req, "SIOCSIFADDR")?;

    let mask = if side.prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(side.prefix))
    };
    let mut req = IfReq::new(side.ifname);
    req.set_ipv4(Ipv4Addr::from(mask));
    ioctl(s, SIOCSIFNETMASK, &mut req, "SIOCSIFNETMASK")?;

    let mut req = IfReq::new(side.ifname);
    req.set_int(side.mtu as libc::c_int);
    ioctl(s, SIOCSIFMTU, &mut req, "SIOCSIFMTU")?;

    let mut req = IfReq::new(side.ifname);
    req.set_int(side.txqueuelen as libc::c_int);
    ioctl(s, SIOCSIFTXQLEN, &mut req, "SIOCSIFTXQLEN")?;

    set_up(s, side.ifname)?;
    set_up(s, "lo")?;
    Ok(tun)
}

/// Interface counters as seen by the kernel, read from `/proc/net/dev` of the
/// namespace the calling thread is in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IfCounters {
    /// Packets the kernel delivered into the namespace from the emulator.
    pub rx_packets: u64,
    /// Packets dropped on that path.
    pub rx_dropped: u64,
    /// Packets the namespace sent towards the emulator.
    pub tx_packets: u64,
    /// Packets dropped before the emulator could read them (TUN queue full).
    pub tx_dropped: u64,
}

/// Parses one interface line out of `/proc/net/dev` content.
pub fn parse_proc_net_dev(content: &str, ifname: &str) -> Option<IfCounters> {
    for line in content.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        if name.trim() != ifname {
            continue;
        }
        let f: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|v| v.parse().ok())
            .collect();
        if f.len() < 16 {
            return None;
        }
        return Some(IfCounters {
            rx_packets: f[1],
            rx_dropped: f[3],
            tx_packets: f[9],
            tx_dropped: f[11],
        });
    }
    None
}

/// Reads the counters of `ifname` in the calling thread's namespace.
pub fn read_if_counters(ifname: &str) -> Option<IfCounters> {
    let content = std::fs::read_to_string("/proc/thread-self/net/dev").ok()?;
    parse_proc_net_dev(&content, ifname)
}

/// Reads one packet. Returns `Ok(None)` when nothing is queued.
pub fn read_packet(fd: RawFd, buf: &mut [u8]) -> io::Result<Option<usize>> {
    // SAFETY: `buf` is a valid writable buffer of the given length.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n >= 0 {
        return Ok(Some(n as usize));
    }
    let e = io::Error::last_os_error();
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(None),
        _ => Err(e),
    }
}

/// Writes one packet into the namespace behind `fd`.
pub fn write_packet(fd: RawFd, packet: &[u8]) -> io::Result<()> {
    // SAFETY: `packet` is a valid readable buffer of the given length.
    let n = unsafe { libc::write(fd, packet.as_ptr().cast(), packet.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Waits until `fd` is readable or `timeout_ns` elapsed.
pub fn wait_readable(fd: RawFd, timeout_ns: u64) {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let ts = libc::timespec {
        tv_sec: (timeout_ns / 1_000_000_000) as libc::time_t,
        tv_nsec: (timeout_ns % 1_000_000_000) as libc::c_long,
    };
    // SAFETY: `pfd` and `ts` are valid for the duration of the call; a null
    // signal mask leaves the thread's mask unchanged.
    unsafe {
        libc::ppoll(&mut pfd, 1, &ts, std::ptr::null());
    }
}

/// Monotonic clock in nanoseconds.
pub fn now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid out-pointer.
    unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    }
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// Asks the kernel for 1 ns timer slack on the calling thread so that
/// `ppoll` timeouts are not rounded up by the default 50 us slack.
pub fn set_min_timer_slack() {
    // SAFETY: plain system call without pointers.
    unsafe {
        libc::prctl(libc::PR_SET_TIMERSLACK, 1 as libc::c_ulong);
    }
}

/// Moves the calling thread to the `SCHED_FIFO` real-time class with the
/// given priority, so that busy proxy processes on the same machine cannot
/// delay packet delivery.
pub fn set_realtime(priority: i32) -> io::Result<()> {
    let param = libc::sched_param {
        sched_priority: priority,
    };
    // SAFETY: `param` is a valid pointer for the duration of the call; a
    // PID of 0 addresses the calling thread.
    let rc = unsafe { libc::sched_setscheduler(0, libc::SCHED_FIFO, &param) };
    if rc < 0 {
        Err(os_err("sched_setscheduler(SCHED_FIFO)"))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ifreq_layout() {
        assert_eq!(std::mem::size_of::<IfReq>(), 40);
        let mut r = IfReq::new("bb0");
        assert_eq!(&r.name[..4], b"bb0\0");
        r.set_ipv4(Ipv4Addr::new(10, 77, 0, 1));
        assert_eq!(&r.data[4..8], &[10, 77, 0, 1]);
        assert_eq!(
            u16::from_ne_bytes([r.data[0], r.data[1]]),
            libc::AF_INET as u16
        );
    }

    #[test]
    fn proc_net_dev_parsing() {
        let content = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo:     100       2    0    0    0     0          0         0      100       2    0    0    0     0       0          0\n   bb0: 123456     789    0    3    0     0          0         0   654321     987    0   11    0     0       0          0\n";
        let c = parse_proc_net_dev(content, "bb0").unwrap();
        assert_eq!(
            c,
            IfCounters {
                rx_packets: 789,
                rx_dropped: 3,
                tx_packets: 987,
                tx_dropped: 11
            }
        );
        assert!(parse_proc_net_dev(content, "eth9").is_none());
    }
}
