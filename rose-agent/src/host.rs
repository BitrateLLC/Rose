//! Ultra-lightweight, zero-bloat host telemetry collector for `rose-agent`.
//!
//! Designed specifically for high-throughput proxy nodes on Linux:
//! - Static machine inventory ([`HostInfo`]) is probed ONCE at startup and sent in `Hello`.
//! - CPU usage is computed via delta ticks on the first line of `/proc/stat` (zero `sleep()`).
//! - Memory & Swap are extracted in a single pass over `/proc/meminfo`.
//! - Load averages (1m/5m/15m) and OS task count are parsed from `/proc/loadavg`
//!   (never traverses `/proc/<pid>`).
//! - TCP/UDP socket counts are read in O(1) from `/proc/net/sockstat{,6}`
//!   (never scans `/proc/net/tcp`, avoiding kernel lock contention at 10k+ connections).
//! - Physical NIC bandwidth & cumulative counters come from `/proc/net/dev` (virtual/tunnel
//!   interfaces filtered out, with delta rates computed across the reporting window).
//! - Disk usage runs `statvfs` on deduplicated physical mounts with a 60-second cache TTL.
//! - A single reusable `String` scratch buffer minimizes per-collection heap allocations.

use std::time::Instant;
#[cfg(any(target_os = "linux", test))]
use std::time::Duration;

#[cfg(target_os = "linux")]
const DISK_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

/// Minimum sampling interval for delta-based metrics (CPU % and NIC throughput).
/// Calls arriving inside this window reuse the previous cached value without
/// overwriting the baseline, preventing artificial 0%/100% CPU or multi-Gbps
/// spikes when `SyncDesiredState`, `ForceReport`, and `report_timer` burst together.
#[cfg(any(target_os = "linux", test))]
const MIN_SAMPLE_WINDOW: Duration = Duration::from_millis(500);

/// Static host inventory probed once at startup and sent in `AgentMessage::Hello`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostInfo {
    pub os: &'static str,
    pub arch: &'static str,
    pub os_name: Option<String>,
    pub kernel_version: Option<String>,
    pub cpu_model: Option<String>,
    pub cpu_cores: u32,
    pub virtualization: Option<String>,
    pub tcp_cc: Option<String>,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub mem_total_bytes: Option<u64>,
    pub swap_total_bytes: Option<u64>,
    pub disk_total_bytes: Option<u64>,
}

/// Dynamic host telemetry collected periodically and sent in `AgentMessage::ReportMetrics`.
#[derive(Clone, Debug, Default)]
pub struct SystemStats {
    /// Uptime of the `rose` process in seconds.
    pub uptime_secs: u64,
    /// Host OS uptime in seconds (from `/proc/uptime`; helps panels detect host reboots).
    pub host_uptime_secs: Option<u64>,
    pub os: &'static str,
    pub arch: &'static str,
    /// Average CPU utilization across the sampling window (`0.0..=100.0`).
    pub cpu_percent: Option<f64>,
    pub load_1m: Option<f64>,
    pub load_5m: Option<f64>,
    pub load_15m: Option<f64>,
    /// Total kernel tasks/threads from `/proc/loadavg` (`running/total`).
    pub processes: Option<u32>,
    /// Legacy KiB fields retained for wire backward compatibility.
    pub mem_total_kb: Option<u64>,
    pub mem_avail_kb: Option<u64>,
    /// Memory metrics in bytes.
    pub mem_total_bytes: Option<u64>,
    pub mem_used_bytes: Option<u64>,
    /// Swap metrics in bytes.
    pub swap_total_bytes: Option<u64>,
    pub swap_used_bytes: Option<u64>,
    /// Aggregated physical disk capacity & used space in bytes.
    pub disk_total_bytes: Option<u64>,
    pub disk_used_bytes: Option<u64>,
    /// Host physical NIC receive/transmit throughput in bytes/sec.
    pub net_rx_bps: Option<u64>,
    pub net_tx_bps: Option<u64>,
    /// Cumulative host physical NIC bytes since boot.
    pub net_total_rx_bytes: Option<u64>,
    pub net_total_tx_bytes: Option<u64>,
    /// O(1) host-wide active TCP/UDP socket counts from `/proc/net/sockstat{,6}`.
    pub tcp_conns: Option<u64>,
    pub udp_conns: Option<u64>,
}

impl SystemStats {
    /// One-shot convenience collection (note: delta-based fields like `cpu_percent` and
    /// `net_rx_bps`/`net_tx_bps` require a stateful [`HostCollector`]).
    pub fn collect(started_at: Instant) -> Self {
        let mut collector = HostCollector::new(started_at);
        collector.collect()
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CpuTicks {
    total: u64,
    idle: u64,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NetBytes {
    rx: u64,
    tx: u64,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct MemSnapshot {
    mem_total_kb: Option<u64>,
    mem_avail_kb: Option<u64>,
    mem_free_kb: Option<u64>,
    buffers_kb: Option<u64>,
    cached_kb: Option<u64>,
    swap_total_kb: Option<u64>,
    swap_free_kb: Option<u64>,
}

#[cfg(any(target_os = "linux", test))]
impl MemSnapshot {
    fn mem_avail_effective_kb(&self) -> Option<u64> {
        self.mem_avail_kb.or_else(|| {
            let free = self.mem_free_kb?;
            Some(
                free.saturating_add(self.buffers_kb.unwrap_or(0))
                    .saturating_add(self.cached_kb.unwrap_or(0)),
            )
        })
    }

    fn mem_total_bytes(&self) -> Option<u64> {
        self.mem_total_kb.map(|kb| kb.saturating_mul(1024))
    }

    fn mem_used_bytes(&self) -> Option<u64> {
        let total = self.mem_total_kb?;
        let avail = self.mem_avail_effective_kb()?;
        Some(total.saturating_sub(avail).saturating_mul(1024))
    }

    fn swap_total_bytes(&self) -> Option<u64> {
        self.swap_total_kb.map(|kb| kb.saturating_mul(1024))
    }

    fn swap_used_bytes(&self) -> Option<u64> {
        let total = self.swap_total_kb?;
        let free = self.swap_free_kb?;
        Some(total.saturating_sub(free).saturating_mul(1024))
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct LoadAvgSnapshot {
    load_1m: Option<f64>,
    load_5m: Option<f64>,
    load_15m: Option<f64>,
    processes: Option<u32>,
}

/// Stateful, allocation-minimal host telemetry collector.
///
/// Seeds initial CPU & NIC baselines at creation so the very first periodic
/// [`collect`](Self::collect) call yields accurate window averages without sleeping.
pub struct HostCollector {
    started_at: Instant,
    host_info: HostInfo,
    #[cfg(target_os = "linux")]
    buf: String,
    #[cfg(target_os = "linux")]
    prev_cpu: Option<(Instant, CpuTicks)>,
    #[cfg(target_os = "linux")]
    cached_cpu_percent: Option<f64>,
    #[cfg(target_os = "linux")]
    prev_net: Option<(Instant, NetBytes)>,
    #[cfg(target_os = "linux")]
    cached_net_bps: Option<(u64, u64)>,
    #[cfg(target_os = "linux")]
    cached_disk: Option<(Instant, u64, u64)>,
}

impl HostCollector {
    pub fn new(started_at: Instant) -> Self {
        #[allow(unused_mut)]
        let mut detected_cores: Option<u32> = std::thread::available_parallelism()
            .ok()
            .map(|n| n.get() as u32);

        #[allow(unused_mut)]
        let mut host_info = HostInfo {
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            os_name: None,
            kernel_version: None,
            cpu_model: None,
            cpu_cores: detected_cores.unwrap_or(1),
            virtualization: None,
            tcp_cc: None,
            ipv4: probe_primary_ipv4(),
            ipv6: probe_primary_ipv6(),
            mem_total_bytes: None,
            swap_total_bytes: None,
            disk_total_bytes: None,
        };

        #[cfg(target_os = "linux")]
        {
            let mut buf = String::with_capacity(2048);

            if read_file_into(&mut buf, "/etc/os-release") {
                host_info.os_name = parse_os_release(&buf);
            }
            if read_file_into(&mut buf, "/proc/sys/kernel/osrelease") {
                let k = buf.trim();
                if !k.is_empty() {
                    host_info.kernel_version = Some(k.to_owned());
                }
            }
            if read_file_into(&mut buf, "/proc/sys/net/ipv4/tcp_congestion_control") {
                let cc = buf.trim();
                if !cc.is_empty() {
                    host_info.tcp_cc = Some(cc.to_owned());
                }
            }
            let mut cpuinfo_has_hypervisor = false;
            if read_file_into(&mut buf, "/proc/cpuinfo") {
                let (model, parsed_cores, has_hv) = parse_proc_cpuinfo(&buf);
                host_info.cpu_model = model;
                if detected_cores.is_none() && parsed_cores > 0 {
                    detected_cores = Some(parsed_cores);
                }
                cpuinfo_has_hypervisor = has_hv;
            }
            host_info.cpu_cores = detected_cores.unwrap_or(1);
            host_info.virtualization = probe_virtualization(&mut buf, cpuinfo_has_hypervisor);

            if read_file_into(&mut buf, "/proc/meminfo") {
                let mem = parse_proc_meminfo(&buf);
                host_info.mem_total_bytes = mem.mem_total_bytes();
                host_info.swap_total_bytes = mem.swap_total_bytes();
            }

            let now = Instant::now();
            let cached_disk = collect_disk_usage(&mut buf).map(|(total, used)| {
                host_info.disk_total_bytes = Some(total);
                (now, total, used)
            });

            let prev_cpu = read_first_line_into(&mut buf, "/proc/stat")
                .then(|| parse_proc_stat_first_line(&buf))
                .flatten()
                .map(|ticks| (now, ticks));

            let prev_net = read_file_into(&mut buf, "/proc/net/dev")
                .then(|| parse_proc_net_dev(&buf))
                .flatten()
                .map(|nb| (now, nb));

            Self {
                started_at,
                host_info,
                buf,
                prev_cpu,
                cached_cpu_percent: None,
                prev_net,
                cached_net_bps: None,
                cached_disk,
            }
        }

        #[cfg(not(target_os = "linux"))]
        Self {
            started_at,
            host_info,
        }
    }

    /// Returns the static host inventory probed at startup.
    pub fn host_info(&self) -> &HostInfo {
        &self.host_info
    }

    /// Refreshes mutable host inventory fields (primary egress IPv4/IPv6 and Linux TCP
    /// congestion control) before sending a new `Hello` after panel reconnect.
    pub fn refresh_dynamic_host_info(&mut self) {
        self.host_info.ipv4 = probe_primary_ipv4();
        self.host_info.ipv6 = probe_primary_ipv6();
        #[cfg(target_os = "linux")]
        {
            if read_file_into(&mut self.buf, "/proc/sys/net/ipv4/tcp_congestion_control") {
                let cc = self.buf.trim();
                self.host_info.tcp_cc = if cc.is_empty() {
                    None
                } else {
                    Some(cc.to_owned())
                };
            }
        }
    }

    /// Collects current dynamic host metrics using cached baselines (zero `sleep()`).
    pub fn collect(&mut self) -> SystemStats {
        #[allow(unused_mut)]
        let mut stats = SystemStats {
            uptime_secs: self.started_at.elapsed().as_secs(),
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            ..SystemStats::default()
        };

        #[cfg(target_os = "linux")]
        {
            let now = Instant::now();

            // 1. CPU % (first line of /proc/stat only, gated by MIN_SAMPLE_WINDOW)
            let cpu_due = match self.prev_cpu {
                Some((ts, _)) => now.saturating_duration_since(ts) >= MIN_SAMPLE_WINDOW,
                None => true,
            };
            if cpu_due
                && read_first_line_into(&mut self.buf, "/proc/stat")
                && let Some(cur) = parse_proc_stat_first_line(&self.buf)
            {
                stats.cpu_percent = update_cpu_sample(
                    &mut self.prev_cpu,
                    &mut self.cached_cpu_percent,
                    now,
                    cur,
                );
            } else {
                stats.cpu_percent = self.cached_cpu_percent;
            }

            // 2. Host OS uptime (/proc/uptime)
            if read_file_into(&mut self.buf, "/proc/uptime") {
                stats.host_uptime_secs = parse_proc_uptime(&self.buf);
            }

            // 3. Load 1m/5m/15m + total OS tasks (/proc/loadavg)
            if read_file_into(&mut self.buf, "/proc/loadavg") {
                let la = parse_proc_loadavg(&self.buf);
                stats.load_1m = la.load_1m;
                stats.load_5m = la.load_5m;
                stats.load_15m = la.load_15m;
                stats.processes = la.processes;
            }

            // 4. Memory & Swap (/proc/meminfo)
            if read_file_into(&mut self.buf, "/proc/meminfo") {
                let mem = parse_proc_meminfo(&self.buf);
                stats.mem_total_kb = mem.mem_total_kb;
                stats.mem_avail_kb = mem.mem_avail_effective_kb();
                stats.mem_total_bytes = mem.mem_total_bytes();
                stats.mem_used_bytes = mem.mem_used_bytes();
                stats.swap_total_bytes = mem.swap_total_bytes();
                stats.swap_used_bytes = mem.swap_used_bytes();
            }

            // 5. Disk usage (cached for 60s; statvfs on deduplicated physical mounts)
            let refresh_disk = match self.cached_disk {
                Some((ts, _, _)) => now.saturating_duration_since(ts) >= DISK_REFRESH_INTERVAL,
                None => true,
            };
            if refresh_disk && let Some((total, used)) = collect_disk_usage(&mut self.buf) {
                self.cached_disk = Some((now, total, used));
                self.host_info.disk_total_bytes = Some(total);
            }
            if let Some((_, total, used)) = self.cached_disk {
                stats.disk_total_bytes = Some(total);
                stats.disk_used_bytes = Some(used);
            }

            // 6. Physical NIC bandwidth & cumulative counters (/proc/net/dev)
            if read_file_into(&mut self.buf, "/proc/net/dev")
                && let Some(cur) = parse_proc_net_dev(&self.buf)
            {
                stats.net_total_rx_bytes = Some(cur.rx);
                stats.net_total_tx_bytes = Some(cur.tx);
                if let Some((rx_bps, tx_bps)) = update_net_sample(
                    &mut self.prev_net,
                    &mut self.cached_net_bps,
                    now,
                    cur,
                ) {
                    stats.net_rx_bps = Some(rx_bps);
                    stats.net_tx_bps = Some(tx_bps);
                }
            } else if let Some((rx_bps, tx_bps)) = self.cached_net_bps {
                stats.net_rx_bps = Some(rx_bps);
                stats.net_tx_bps = Some(tx_bps);
            }

            // 7. O(1) TCP / UDP socket counts (/proc/net/sockstat + sockstat6)
            let mut tcp_total: Option<u64> = None;
            let mut udp_total: Option<u64> = None;
            if read_file_into(&mut self.buf, "/proc/net/sockstat") {
                let (tcp, udp) = parse_proc_sockstat(&self.buf);
                if let Some(t) = tcp {
                    tcp_total = Some(tcp_total.unwrap_or(0).saturating_add(t));
                }
                if let Some(u) = udp {
                    udp_total = Some(udp_total.unwrap_or(0).saturating_add(u));
                }
            }
            if read_file_into(&mut self.buf, "/proc/net/sockstat6") {
                let (tcp6, udp6) = parse_proc_sockstat(&self.buf);
                if let Some(t) = tcp6 {
                    tcp_total = Some(tcp_total.unwrap_or(0).saturating_add(t));
                }
                if let Some(u) = udp6 {
                    udp_total = Some(udp_total.unwrap_or(0).saturating_add(u));
                }
            }
            stats.tcp_conns = tcp_total;
            stats.udp_conns = udp_total;
        }

        stats
    }
}

fn probe_primary_ipv4() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => {
            Some(ip.to_string())
        }
        _ => None,
    }
}

fn probe_primary_ipv6() -> Option<String> {
    let sock = std::net::UdpSocket::bind("[::]:0").ok()?;
    sock.connect("[2606:4700:4700::1111]:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        std::net::IpAddr::V6(ip)
            if !ip.is_loopback() && !ip.is_unspecified() && (ip.segments()[0] & 0xffc0) != 0xfe80 =>
        {
            Some(ip.to_string())
        }
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn read_file_into(buf: &mut String, path: &str) -> bool {
    use std::io::Read;
    buf.clear();
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    file.read_to_string(buf).is_ok()
}

#[cfg(target_os = "linux")]
fn read_first_line_into(buf: &mut String, path: &str) -> bool {
    use std::io::BufRead;
    buf.clear();
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let mut reader = std::io::BufReader::with_capacity(256, file);
    reader.read_line(buf).is_ok() && !buf.is_empty()
}

#[cfg(target_os = "linux")]
fn probe_virtualization(buf: &mut String, cpuinfo_has_hypervisor: bool) -> Option<String> {
    let has_dockerenv = std::path::Path::new("/.dockerenv").exists();
    let has_containerenv = std::path::Path::new("/run/.containerenv").exists();
    let has_openvz = std::path::Path::new("/proc/user_beancounters").exists()
        && !std::path::Path::new("/proc/bc").exists();

    let cgroup = if read_file_into(buf, "/proc/1/cgroup") {
        buf.clone()
    } else {
        String::new()
    };
    let product = if read_file_into(buf, "/sys/class/dmi/id/product_name") {
        buf.trim().to_owned()
    } else {
        String::new()
    };
    let vendor = if read_file_into(buf, "/sys/class/dmi/id/sys_vendor") {
        buf.trim().to_owned()
    } else {
        String::new()
    };
    let hypervisor_type = if read_file_into(buf, "/sys/hypervisor/type") {
        buf.trim().to_owned()
    } else {
        String::new()
    };

    let detected = detect_virtualization_from_hints(
        has_dockerenv,
        has_containerenv,
        has_openvz,
        &cgroup,
        &product,
        &vendor,
        &hypervisor_type,
        cpuinfo_has_hypervisor,
    );
    // Hosting providers often rebrand the DMI strings; the CPUID signature still names the hypervisor.
    if detected.as_deref() == Some("vm")
        && let Some(name) = probe_cpuid_hypervisor()
    {
        return Some(name.to_owned());
    }
    detected
}

/// Must only be called when the CPU reports the `hypervisor` flag: the leaves are undefined otherwise.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn probe_cpuid_hypervisor() -> Option<&'static str> {
    let signature = |leaf: u32| {
        let regs = std::arch::x86_64::__cpuid(leaf);
        let mut sig = [0u8; 12];
        sig[..4].copy_from_slice(&regs.ebx.to_le_bytes());
        sig[4..8].copy_from_slice(&regs.ecx.to_le_bytes());
        sig[8..].copy_from_slice(&regs.edx.to_le_bytes());
        sig
    };
    // KVM with Hyper-V enlightenments (Windows-friendly hosts) answers as Hyper-V on the first
    // leaf and moves its own signature to the second one.
    match hypervisor_from_signature(&signature(0x4000_0000)) {
        Some("hyperv") => {
            hypervisor_from_signature(&signature(0x4000_0100)).or(Some("hyperv"))
        }
        other => other,
    }
}

#[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
fn probe_cpuid_hypervisor() -> Option<&'static str> {
    None
}

#[cfg(target_os = "linux")]
fn collect_disk_usage(buf: &mut String) -> Option<(u64, u64)> {
    use std::collections::HashSet;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let mut mounts = if read_file_into(buf, "/proc/self/mounts") {
        parse_physical_mount_points(buf)
    } else {
        Vec::new()
    };
    if mounts.is_empty() {
        mounts.push("/".to_owned());
    }

    let mut seen_fsid: HashSet<(u64, u64)> = HashSet::new();
    let mut total_bytes: u64 = 0;
    let mut used_bytes: u64 = 0;
    let mut any = false;

    for mp in &mounts {
        let Ok(c_path) = CString::new(std::path::Path::new(mp).as_os_str().as_bytes()) else {
            continue;
        };
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut st) };
        if rc != 0 {
            continue;
        }
        let block_size = if st.f_frsize > 0 {
            st.f_frsize as u64
        } else {
            st.f_bsize as u64
        };
        let blocks = st.f_blocks as u64;
        if block_size == 0 || blocks == 0 {
            continue;
        }
        // Deduplicate bind mounts / subvolumes pointing to the same underlying filesystem.
        let key = (st.f_fsid as u64, blocks.saturating_mul(block_size));
        if key.0 != 0 && !seen_fsid.insert(key) {
            continue;
        }
        let total = blocks.saturating_mul(block_size);
        let free = (st.f_bfree as u64).saturating_mul(block_size);
        total_bytes = total_bytes.saturating_add(total);
        used_bytes = used_bytes.saturating_add(total.saturating_sub(free));
        any = true;
    }

    if !any {
        // Last-resort fallback to `/` if all filtered mounts failed statvfs.
        let c_root = CString::new("/").ok()?;
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c_root.as_ptr(), &mut st) } == 0 {
            let block_size = if st.f_frsize > 0 {
                st.f_frsize as u64
            } else {
                st.f_bsize as u64
            };
            let total = (st.f_blocks as u64).saturating_mul(block_size);
            let free = (st.f_bfree as u64).saturating_mul(block_size);
            if total > 0 {
                return Some((total, total.saturating_sub(free)));
            }
        }
        return None;
    }

    Some((total_bytes, used_bytes))
}

// ---------------------------------------------------------------------------
// Pure-Rust parsers (cross-platform testable without touching host `/proc`)
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "linux", test))]
fn parse_proc_stat_first_line(line: &str) -> Option<CpuTicks> {
    let mut parts = line.split_whitespace();
    if parts.next()? != "cpu" {
        return None;
    }
    // Format: cpu user nice system idle iowait irq softirq steal [guest guest_nice]
    // Linux kernel already includes guest in user and guest_nice in nice.
    let user = parts.next()?.parse::<u64>().ok()?;
    let nice = parts.next()?.parse::<u64>().ok()?;
    let system = parts.next()?.parse::<u64>().ok()?;
    let idle = parts.next()?.parse::<u64>().ok()?;
    let iowait = parts.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let irq = parts.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let softirq = parts.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let steal = parts.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);

    let idle_all = idle.saturating_add(iowait);
    let total = user
        .saturating_add(nice)
        .saturating_add(system)
        .saturating_add(idle_all)
        .saturating_add(irq)
        .saturating_add(softirq)
        .saturating_add(steal);

    Some(CpuTicks {
        total,
        idle: idle_all,
    })
}

#[cfg(any(target_os = "linux", test))]
fn compute_cpu_percent(prev: CpuTicks, cur: CpuTicks) -> Option<f64> {
    let delta_total = cur.total.saturating_sub(prev.total);
    if delta_total == 0 {
        return None;
    }
    let delta_idle = cur.idle.saturating_sub(prev.idle);
    let busy = delta_total.saturating_sub(delta_idle);
    let pct = ((busy as f64) / (delta_total as f64)) * 100.0;
    let rounded = (pct.clamp(0.0, 100.0) * 100.0).round() / 100.0;
    Some(rounded)
}

#[cfg(any(target_os = "linux", test))]
fn update_cpu_sample(
    prev_cpu: &mut Option<(Instant, CpuTicks)>,
    cached: &mut Option<f64>,
    now: Instant,
    cur: CpuTicks,
) -> Option<f64> {
    match *prev_cpu {
        None => {
            *prev_cpu = Some((now, cur));
            *cached
        }
        Some((prev_ts, prev_ticks)) => {
            if now.saturating_duration_since(prev_ts) < MIN_SAMPLE_WINDOW {
                return *cached;
            }
            if let Some(pct) = compute_cpu_percent(prev_ticks, cur) {
                *cached = Some(pct);
                *prev_cpu = Some((now, cur));
            }
            *cached
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn update_net_sample(
    prev_net: &mut Option<(Instant, NetBytes)>,
    cached: &mut Option<(u64, u64)>,
    now: Instant,
    cur: NetBytes,
) -> Option<(u64, u64)> {
    match *prev_net {
        None => {
            *prev_net = Some((now, cur));
            *cached
        }
        Some((prev_ts, prev_bytes)) => {
            let elapsed = now.saturating_duration_since(prev_ts);
            if elapsed < MIN_SAMPLE_WINDOW {
                return *cached;
            }
            let secs = elapsed.as_secs_f64();
            let rx_bps = (cur.rx.saturating_sub(prev_bytes.rx) as f64 / secs).round().max(0.0) as u64;
            let tx_bps = (cur.tx.saturating_sub(prev_bytes.tx) as f64 / secs).round().max(0.0) as u64;
            *cached = Some((rx_bps, tx_bps));
            *prev_net = Some((now, cur));
            *cached
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_meminfo(content: &str) -> MemSnapshot {
    let mut snap = MemSnapshot::default();
    for line in content.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let val = rest.split_whitespace().next().and_then(|v| v.parse::<u64>().ok());
        match key {
            "MemTotal" => snap.mem_total_kb = val,
            "MemAvailable" => snap.mem_avail_kb = val,
            "MemFree" => snap.mem_free_kb = val,
            "Buffers" => snap.buffers_kb = val,
            "Cached" => snap.cached_kb = val,
            "SwapTotal" => snap.swap_total_kb = val,
            "SwapFree" => snap.swap_free_kb = val,
            _ => {}
        }
    }
    snap
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_loadavg(content: &str) -> LoadAvgSnapshot {
    let mut parts = content.split_whitespace();
    let load_1m = parts.next().and_then(|v| v.parse::<f64>().ok());
    let load_5m = parts.next().and_then(|v| v.parse::<f64>().ok());
    let load_15m = parts.next().and_then(|v| v.parse::<f64>().ok());
    let processes = parts
        .next()
        .and_then(|v| v.split_once('/'))
        .and_then(|(_, total)| total.parse::<u32>().ok());
    LoadAvgSnapshot {
        load_1m,
        load_5m,
        load_15m,
        processes,
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_uptime(content: &str) -> Option<u64> {
    content
        .split_whitespace()
        .next()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| *v >= 0.0 && v.is_finite())
        .map(|v| v as u64)
}

#[cfg(any(target_os = "linux", test))]
fn is_virtual_net_iface(iface: &str) -> bool {
    if iface == "lo" {
        return true;
    }
    const VIRTUAL_PREFIXES: &[&str] = &[
        "docker",
        "veth",
        "br-",
        "virbr",
        "vmbr",
        "bond",
        "team",
        "vxlan",
        "geneve",
        "macvlan",
        "ipvlan",
        "cni",
        "flannel",
        "cali",
        "cilium",
        "kube",
        "wg",
        "warp",
        "tun",
        "tap",
        "tailscale",
        "utun",
        "zt",
        "podman",
        "lxc",
        "lxd",
        "dummy",
        "sit",
        "ip6tnl",
        "gre",
        "gretap",
        "erspan",
        "ifb",
        "bonding_masters",
    ];
    VIRTUAL_PREFIXES.iter().any(|p| iface.starts_with(p))
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_net_dev(content: &str) -> Option<NetBytes> {
    let mut phys = NetBytes { rx: 0, tx: 0 };
    let mut phys_count = 0usize;
    let mut fallback = NetBytes { rx: 0, tx: 0 };
    let mut fallback_count = 0usize;

    for line in content.lines().skip(2) {
        let Some((iface_raw, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = iface_raw.trim();
        if iface.is_empty() || iface == "lo" {
            continue;
        }
        let mut fields = rest.split_whitespace();
        // Fields: rx_bytes(0) rx_packets(1) ... rx_multicast(7) tx_bytes(8) ...
        let Some(rx) = fields.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        let Some(tx) = fields.nth(7).and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };

        fallback.rx = fallback.rx.saturating_add(rx);
        fallback.tx = fallback.tx.saturating_add(tx);
        fallback_count += 1;

        if !is_virtual_net_iface(iface) {
            phys.rx = phys.rx.saturating_add(rx);
            phys.tx = phys.tx.saturating_add(tx);
            phys_count += 1;
        }
    }

    if phys_count > 0 {
        Some(phys)
    } else if fallback_count > 0 {
        Some(fallback)
    } else {
        None
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_sockstat(content: &str) -> (Option<u64>, Option<u64>) {
    let mut tcp = None;
    let mut udp = None;
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(proto) = parts.next() else {
            continue;
        };
        let is_tcp = proto == "TCP:" || proto == "TCP6:";
        let is_udp = proto == "UDP:" || proto == "UDP6:";
        if !is_tcp && !is_udp {
            continue;
        }
        while let Some(k) = parts.next() {
            if k == "inuse" {
                if let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) {
                    if is_tcp {
                        tcp = Some(val);
                    } else {
                        udp = Some(val);
                    }
                }
                break;
            }
        }
    }
    (tcp, udp)
}

#[cfg(any(target_os = "linux", test))]
fn parse_os_release(content: &str) -> Option<String> {
    let mut pretty = None;
    let mut name = None;
    let mut version = None;
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let clean = v.trim().trim_matches('"').trim_matches('\'').to_owned();
        if clean.is_empty() {
            continue;
        }
        match k {
            "PRETTY_NAME" => pretty = Some(clean),
            "NAME" => name = Some(clean),
            "VERSION_ID" => version = Some(clean),
            _ => {}
        }
    }
    pretty.or_else(|| match (name, version) {
        (Some(n), Some(v)) => Some(format!("{n} {v}")),
        (Some(n), None) => Some(n),
        _ => None,
    })
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_cpuinfo(content: &str) -> (Option<String>, u32, bool) {
    let mut model: Option<String> = None;
    let mut fallback_model: Option<String> = None;
    let mut processors: u32 = 0;
    let mut has_hypervisor = false;

    for line in content.lines() {
        let Some((k_raw, v_raw)) = line.split_once(':') else {
            continue;
        };
        let k = k_raw.trim();
        let v = v_raw.trim();
        match k {
            "processor" => processors = processors.saturating_add(1),
            "model name" => {
                if model.is_none() && !v.is_empty() {
                    model = Some(v.to_owned());
                }
            }
            "Hardware" | "Processor" | "cpu model" => {
                if fallback_model.is_none() && !v.is_empty() {
                    fallback_model = Some(v.to_owned());
                }
            }
            "flags" | "Features"
                if v.split_whitespace().any(|f| f == "hypervisor") => {
                    has_hypervisor = true;
                }
            _ => {}
        }
    }

    (model.or(fallback_model), processors, has_hypervisor)
}

#[cfg(any(target_os = "linux", test))]
#[allow(clippy::too_many_arguments)]
fn detect_virtualization_from_hints(
    has_dockerenv: bool,
    has_containerenv: bool,
    has_openvz: bool,
    cgroup: &str,
    dmi_product: &str,
    dmi_vendor: &str,
    hypervisor_type: &str,
    cpuinfo_has_hypervisor: bool,
) -> Option<String> {
    if has_dockerenv {
        return Some("docker".to_owned());
    }
    if has_containerenv {
        return Some("podman".to_owned());
    }
    if has_openvz {
        return Some("openvz".to_owned());
    }
    let cg_low = cgroup.to_ascii_lowercase();
    if cg_low.contains("docker") || cg_low.contains("kubepods") || cg_low.contains("containerd") {
        return Some("docker".to_owned());
    }
    if cg_low.contains("lxc") {
        return Some("lxc".to_owned());
    }

    let combined = format!(
        "{} {} {}",
        dmi_product.to_ascii_lowercase(),
        dmi_vendor.to_ascii_lowercase(),
        hypervisor_type.to_ascii_lowercase()
    );
    if combined.contains("kvm")
        || combined.contains("qemu")
        || combined.contains("bochs")
        || combined.contains("openstack")
        || combined.contains("google compute engine")
        || combined.contains("amazon ec2")
        || combined.contains("alibaba cloud")
    {
        return Some("kvm".to_owned());
    }
    if combined.contains("vmware") {
        return Some("vmware".to_owned());
    }
    if combined.contains("virtualbox") || combined.contains("innotek") {
        return Some("virtualbox".to_owned());
    }
    if combined.contains("hyper-v") || combined.contains("microsoft corporation") {
        return Some("hyperv".to_owned());
    }
    if combined.contains("xen") {
        return Some("xen".to_owned());
    }
    if combined.contains("parallels") {
        return Some("parallels".to_owned());
    }
    if cpuinfo_has_hypervisor {
        return Some("vm".to_owned());
    }
    Some("none".to_owned())
}

#[cfg(any(all(target_os = "linux", target_arch = "x86_64"), test))]
fn hypervisor_from_signature(signature: &[u8; 12]) -> Option<&'static str> {
    match signature {
        b"KVMKVMKVM\0\0\0" | b"Linux KVM Hv" => Some("kvm"),
        b"TCGTCGTCGTCG" => Some("qemu"),
        b"VMwareVMware" => Some("vmware"),
        b"VBoxVBoxVBox" => Some("virtualbox"),
        b"Microsoft Hv" => Some("hyperv"),
        b"XenVMMXenVMM" => Some("xen"),
        b" lrpepyh  vr" | b" prl hyperv " => Some("parallels"),
        b"bhyve bhyve " => Some("bhyve"),
        _ => None,
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_physical_mount_points(mounts_content: &str) -> Vec<String> {
    use std::collections::HashSet;

    const ALLOWED_FS: &[&str] = &[
        "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "reiserfs", "ntfs",
        "ntfs3", "vfat", "exfat", "fuseblk", "simfs", "ploop",
    ];
    const SKIP_PREFIXES: &[&str] = &[
        "/boot",
        "/snap",
        "/var/lib/docker",
        "/var/lib/containerd",
        "/run",
        "/dev",
        "/proc",
        "/sys",
    ];

    let mut seen_devices: HashSet<String> = HashSet::new();
    let mut points: Vec<String> = Vec::new();

    for line in mounts_content.lines() {
        let mut parts = line.split_whitespace();
        let (Some(dev), Some(raw_mp), Some(fstype)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if !ALLOWED_FS.contains(&fstype) {
            continue;
        }
        if dev.starts_with("/dev/loop")
            || dev.starts_with("/dev/sr")
            || dev.starts_with("/dev/fd")
            || dev.starts_with("/dev/zram")
        {
            continue;
        }
        let mp = unescape_mount_path(raw_mp);
        if mp != "/" && SKIP_PREFIXES.iter().any(|p| mp == *p || mp.starts_with(&format!("{p}/"))) {
            continue;
        }
        // Deduplicate multiple mountpoints / bind mounts backed by the same block device.
        // For ZFS, every dataset reports the entire parent zpool capacity in `statvfs`, so
        // deduplicate by zpool name (`rpool/ROOT` and `rpool/var` share pool `rpool`).
        let dedup_key = if fstype == "zfs" {
            format!("zfs:{}", dev.split('/').next().unwrap_or(dev))
        } else {
            dev.to_owned()
        };
        if !seen_devices.insert(dedup_key) {
            continue;
        }
        points.push(mp);
    }

    // In containers (e.g. Docker), `/` is often `overlay` while an attached volume like
    // `/data` is `ext4`. Always include `/` when missing so the root filesystem isn't
    // dropped (underlying `f_fsid` dedup prevents double counting if they share a FS).
    if !points.iter().any(|p| p == "/") {
        points.insert(0, "/".to_owned());
    }

    points
}

#[cfg(any(target_os = "linux", test))]
fn unescape_mount_path(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_and_computes_cpu_percent() {
        let s1 = "cpu  1000 50 500 8000 200 10 40 200 100 0\n";
        let s2 = "cpu  1200 50 600 8600 200 10 40 300 120 0\n";
        let t1 = parse_proc_stat_first_line(s1).unwrap();
        let t2 = parse_proc_stat_first_line(s2).unwrap();
        // t1: idle=8200, total=10000; t2: idle=8800, total=11000
        // delta_total=1000, delta_idle=600 -> busy=400 -> 40.00%
        assert_eq!(t1, CpuTicks { total: 10_000, idle: 8_200 });
        assert_eq!(t2, CpuTicks { total: 11_000, idle: 8_800 });
        assert_eq!(compute_cpu_percent(t1, t2), Some(40.0));
        assert_eq!(compute_cpu_percent(t2, t2), None);
    }

    #[test]
    fn parses_meminfo_including_swap_and_legacy_fallback() {
        let sample = "\
MemTotal:        4096000 kB
MemFree:          512000 kB
MemAvailable:    2048000 kB
Buffers:          128000 kB
Cached:          1024000 kB
SwapTotal:       1048576 kB
SwapFree:         524288 kB
";
        let snap = parse_proc_meminfo(sample);
        assert_eq!(snap.mem_total_kb, Some(4_096_000));
        assert_eq!(snap.mem_avail_effective_kb(), Some(2_048_000));
        assert_eq!(snap.mem_total_bytes(), Some(4_096_000 * 1024));
        assert_eq!(snap.mem_used_bytes(), Some(2_048_000 * 1024));
        assert_eq!(snap.swap_total_bytes(), Some(1_048_576 * 1024));
        assert_eq!(snap.swap_used_bytes(), Some(524_288 * 1024));

        // Older kernels without MemAvailable fall back to MemFree + Buffers + Cached.
        let legacy = "MemTotal: 1000 kB\nMemFree: 200 kB\nBuffers: 50 kB\nCached: 150 kB\n";
        let lsnap = parse_proc_meminfo(legacy);
        assert_eq!(lsnap.mem_avail_effective_kb(), Some(400));
        assert_eq!(lsnap.mem_used_bytes(), Some(600 * 1024));
    }

    #[test]
    fn parses_loadavg_uptime_and_sockstat() {
        let la = parse_proc_loadavg("0.42 0.85 1.12 2/318 4921\n");
        assert_eq!(la.load_1m, Some(0.42));
        assert_eq!(la.load_5m, Some(0.85));
        assert_eq!(la.load_15m, Some(1.12));
        assert_eq!(la.processes, Some(318));

        assert_eq!(parse_proc_uptime("123456.78 987654.32\n"), Some(123456));

        let ss4 = "\
sockets: used 412
TCP: inuse 48 orphan 0 tw 12 alloc 54 mem 8
UDP: inuse 9 mem 2
";
        let ss6 = "\
TCP6: inuse 14
UDP6: inuse 3
";
        assert_eq!(parse_proc_sockstat(ss4), (Some(48), Some(9)));
        assert_eq!(parse_proc_sockstat(ss6), (Some(14), Some(3)));
    }

    #[test]
    fn parses_net_dev_filtering_virtual_interfaces() {
        let dev = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 9999999   100    0    0    0     0          0         0  9999999   100    0    0    0     0       0       0
  eth0: 1000000   500    0    0    0     0          0         0  2500000   600    0    0    0     0       0       0
  ens3:  500000   200    0    0    0     0          0         0   500000   200    0    0    0     0       0       0
docker0: 888888   100    0    0    0     0          0         0   888888   100    0    0    0     0       0       0
veth1a:  777777   100    0    0    0     0          0         0   777777   100    0    0    0     0       0       0
   wg0:  666666   100    0    0    0     0          0         0   666666   100    0    0    0     0       0       0
 vmbr0: 1000000   500    0    0    0     0          0         0  2500000   600    0    0    0     0       0       0
 bond0: 1000000   500    0    0    0     0          0         0  2500000   600    0    0    0     0       0       0
 team0:  500000   200    0    0    0     0          0         0   500000   200    0    0    0     0       0       0
vxlan0:  400000   100    0    0    0     0          0         0   400000   100    0    0    0     0       0       0
geneve0: 300000   100    0    0    0     0          0         0   300000   100    0    0    0     0       0       0
  warp:  200000   100    0    0    0     0          0         0   200000   100    0    0    0     0       0       0
macvlan0: 100000  100    0    0    0     0          0         0   100000   100    0    0    0     0       0       0
ipvlan0:  100000  100    0    0    0     0          0         0   100000   100    0    0    0     0       0       0
";
        assert_eq!(
            parse_proc_net_dev(dev),
            Some(NetBytes {
                rx: 1_500_000,
                tx: 3_000_000,
            })
        );
    }

    #[test]
    fn min_sample_window_prevents_cpu_and_net_burst_spikes() {
        let t0 = Instant::now();
        let mut prev_cpu = None;
        let mut cached_cpu = None;

        // Baseline seed at t0.
        assert_eq!(
            update_cpu_sample(&mut prev_cpu, &mut cached_cpu, t0, CpuTicks { total: 10_000, idle: 8_000 }),
            None
        );

        // Call after 10ms (< 500ms): must NOT overwrite baseline or produce a spike.
        let t_burst1 = t0 + Duration::from_millis(10);
        assert_eq!(
            update_cpu_sample(&mut prev_cpu, &mut cached_cpu, t_burst1, CpuTicks { total: 10_001, idle: 8_000 }),
            None
        );
        assert_eq!(prev_cpu, Some((t0, CpuTicks { total: 10_000, idle: 8_000 })));

        // Call after 1000ms (>= 500ms): computes exact 25% CPU and updates baseline.
        let t1 = t0 + Duration::from_secs(1);
        assert_eq!(
            update_cpu_sample(&mut prev_cpu, &mut cached_cpu, t1, CpuTicks { total: 12_000, idle: 9_500 }),
            Some(25.0)
        );
        assert_eq!(prev_cpu, Some((t1, CpuTicks { total: 12_000, idle: 9_500 })));

        // Rapid burst 20ms later: returns cached 25.0% without clobbering baseline!
        let t_burst2 = t1 + Duration::from_millis(20);
        assert_eq!(
            update_cpu_sample(&mut prev_cpu, &mut cached_cpu, t_burst2, CpuTicks { total: 12_001, idle: 9_500 }),
            Some(25.0)
        );
        assert_eq!(prev_cpu, Some((t1, CpuTicks { total: 12_000, idle: 9_500 })));

        // Network rate window test:
        let mut prev_net = None;
        let mut cached_net = None;
        assert_eq!(
            update_net_sample(&mut prev_net, &mut cached_net, t0, NetBytes { rx: 1000, tx: 2000 }),
            None
        );
        // 5ms later with 1000 bytes would otherwise spike to 200_000 B/s; must be gated.
        assert_eq!(
            update_net_sample(&mut prev_net, &mut cached_net, t0 + Duration::from_millis(5), NetBytes { rx: 2000, tx: 3000 }),
            None
        );
        assert_eq!(prev_net, Some((t0, NetBytes { rx: 1000, tx: 2000 })));

        // 1s later: 10_000 rx, 20_000 tx -> 10_000 B/s rx, 20_000 B/s tx.
        assert_eq!(
            update_net_sample(&mut prev_net, &mut cached_net, t1, NetBytes { rx: 11_000, tx: 22_000 }),
            Some((10_000, 20_000))
        );
        // Burst 5ms after t1: reuses cached (10_000, 20_000) and keeps t1 baseline.
        assert_eq!(
            update_net_sample(&mut prev_net, &mut cached_net, t1 + Duration::from_millis(5), NetBytes { rx: 50_000, tx: 50_000 }),
            Some((10_000, 20_000))
        );
        assert_eq!(prev_net, Some((t1, NetBytes { rx: 11_000, tx: 22_000 })));
    }

    #[test]
    fn parses_zfs_pool_dedup_and_docker_overlay_root_with_volume() {
        let zfs_mounts = "\
rpool/ROOT/debian / zfs rw,xattr 0 0
rpool/var /var zfs rw,xattr 0 0
rpool/home /home zfs rw,xattr 0 0
tank/data /data zfs rw,xattr 0 0
tank/backup /backup zfs rw,xattr 0 0
";
        assert_eq!(
            parse_physical_mount_points(zfs_mounts),
            vec!["/".to_owned(), "/data".to_owned()]
        );

        // Docker container: `/` is overlay (skipped by ALLOWED_FS), `/data` is ext4 volume.
        // `/` MUST still be preserved alongside `/data`.
        let docker_mounts = "\
overlay / overlay rw,relatime 0 0
/dev/vdb1 /data ext4 rw,relatime 0 0
tmpfs /run tmpfs rw,nosuid 0 0
";
        assert_eq!(
            parse_physical_mount_points(docker_mounts),
            vec!["/".to_owned(), "/data".to_owned()]
        );
    }

    #[test]
    fn parses_os_release_cpuinfo_virtualization_and_mounts() {
        let osr = "NAME=\"Debian GNU/Linux\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n";
        assert_eq!(
            parse_os_release(osr).as_deref(),
            Some("Debian GNU/Linux 12 (bookworm)")
        );

        let cpuinfo = "\
processor\t: 0
model name\t: AMD EPYC 7B13 64-Core Processor
flags\t\t: fpu vme hypervisor avx2

processor\t: 1
model name\t: AMD EPYC 7B13 64-Core Processor
";
        let (model, cores, hv) = parse_proc_cpuinfo(cpuinfo);
        assert_eq!(model.as_deref(), Some("AMD EPYC 7B13 64-Core Processor"));
        assert_eq!(cores, 2);
        assert!(hv);

        assert_eq!(
            detect_virtualization_from_hints(false, false, false, "", "Standard PC (Q35 + ICH9)", "QEMU", "", true).as_deref(),
            Some("kvm")
        );
        assert_eq!(
            detect_virtualization_from_hints(true, false, false, "", "", "", "", false).as_deref(),
            Some("docker")
        );

        assert_eq!(
            detect_virtualization_from_hints(false, false, false, "", "MoonVM", "MoonVM", "", true).as_deref(),
            Some("vm")
        );
        assert_eq!(hypervisor_from_signature(b"KVMKVMKVM\0\0\0"), Some("kvm"));
        assert_eq!(hypervisor_from_signature(b"Microsoft Hv"), Some("hyperv"));
        assert_eq!(hypervisor_from_signature(&[0; 12]), None);

        let mounts = "\
/dev/vda1 / ext4 rw,relatime 0 0
/dev/vda1 /var/lib/docker/overlay2 ext4 rw,relatime 0 0
/dev/vda15 /boot/efi vfat rw,relatime 0 0
/dev/vdb /data\\040disk xfs rw,relatime 0 0
tmpfs /run tmpfs rw,nosuid 0 0
overlay /var/lib/docker/overlay2/abc/merged overlay rw 0 0
/dev/loop0 /snap/core/123 squashfs ro 0 0
";
        assert_eq!(
            parse_physical_mount_points(mounts),
            vec!["/".to_owned(), "/data disk".to_owned()]
        );
    }
}
