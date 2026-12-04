//! Command-line and impairment-spec parsing.

use std::net::Ipv4Addr;
use std::path::PathBuf;

use crate::shaper::{DirConfig, Fade, GilbertElliott, Order, QueueLimit, UdpPolicy};

/// Usage text printed by `--help` and on argument errors.
pub const USAGE: &str = "\
linkemu: userspace IP link emulator between two network namespaces

USAGE:
    linkemu --ns-a <FILE> --ns-b <FILE> [OPTIONS]

Side A is the client side, side B the server side. Direction 'up' is A -> B,
'down' is B -> A. Each side gets a TUN interface; IP packets read from one
are impaired and written to the other.

OPTIONS:
    --ns-a <FILE>         network namespace file of side A (e.g. /run/budbench/ns-client)
    --ns-b <FILE>         network namespace file of side B
    --addr-a <IPV4>       address of side A            [default: 10.77.0.1]
    --addr-b <IPV4>       address of side B            [default: 10.77.0.2]
    --prefix <N>          prefix length of the link    [default: 30]
    --ifname <NAME>       interface name in both namespaces [default: bb0]
    --mtu <N>             interface MTU on both sides  [default: 1500]
    --txqueuelen <N>      TUN transmit queue length    [default: 1000]
    --both <SPEC>         impairment for both directions
    --up <SPEC>           impairment for A -> B (applied on top of --both)
    --down <SPEC>         impairment for B -> A (applied on top of --both)
    --seed <N>            seed of the loss/jitter generators [default: 1]
    --spin-us <N>         busy-wait this long before each deadline [default: 30]
    --rt-prio <N>         run the forwarding threads as SCHED_FIFO with this
                          priority (1-99); 0 keeps the normal scheduler [default: 0]
    --long-stall-ms <N>   count stalls of a forwarding thread longer than this
                          separately (stall_long_count)     [default: 20]
    --stats-file <FILE>   write JSON counters here on SIGUSR1 and on exit
                          (default: standard output)
    --ready-file <FILE>   create this file (containing the PID) once both
                          interfaces are up
    -h, --help            print this text

SPEC is a comma-separated list of key=value items:
    rate=<N>[bit|kbit|mbit|gbit]   bottleneck rate of IP bytes; 0/unlimited = none
    queue=<N>ms|<N>[b|kb|mb]|<N>p  tail-drop queue: milliseconds of the rate,
                                   bytes, or packets          [default: 100ms]
    delay=<N>[us|ms|s]             one-way delay (RTT = up delay + down delay)
    jitter=<N>[us|ms|s]            uniform +/- jitter around the delay
    reorder=<bool>                 let jitter reorder packets  [default: false]
    loss=<N>[%]                    independent loss probability (0.01 or 1%)
    ge=<p>:<r>[:<lossBad>[:<lossGood>]]
                                   Gilbert-Elliott burst loss, per-packet
                                   transition probabilities (each may use %).
                                   A burst is 1/r packets, so its length in
                                   time shrinks as the sender speeds up
    fade=<good>:<bad>[:<lossBad>[:<lossGood>]]
                                   time-correlated loss: good and bad periods
                                   with exponentially distributed lengths of
                                   the given means (durations, e.g. 1980ms:20ms);
                                   lossBad defaults to 100%, lossGood to 0
    outage=<period>:<duration>     drop everything for <duration> once per
                                   <period> (e.g. 5s:200ms), at the end of
                                   each period. fade and outage exclude each
                                   other. With the same spec in both
                                   directions the periods coincide
    order=loss-first|queue-first   where loss sits relative to the bottleneck
                                                              [default: loss-first]
    mtu=<N>                        path MTU: larger packets are dropped silently
                                   [default: the interface MTU]
    udp-rate=<RATE>                police UDP only to this rate (drop excess)
    udp-burst=<N>[b|kb|mb]         policer bucket [default: 50 ms of udp-rate]
    udp-block=<bool>               drop every UDP packet

EXAMPLE:
    linkemu --ns-a /run/budbench/ns-client --ns-b /run/budbench/ns-server \\
        --both rate=100mbit,delay=50ms,queue=100ms --down loss=1% --seed 7
";

/// Fully parsed command line.
#[derive(Debug, Clone)]
pub struct Config {
    /// Namespace file of side A (client side).
    pub ns_a: PathBuf,
    /// Namespace file of side B (server side).
    pub ns_b: PathBuf,
    /// Address of side A.
    pub addr_a: Ipv4Addr,
    /// Address of side B.
    pub addr_b: Ipv4Addr,
    /// Prefix length shared by both addresses.
    pub prefix: u8,
    /// Interface name used in both namespaces.
    pub ifname: String,
    /// Interface MTU.
    pub mtu: usize,
    /// TUN transmit queue length in packets.
    pub txqueuelen: u32,
    /// Impairment of the A -> B direction.
    pub up: DirConfig,
    /// Impairment of the B -> A direction.
    pub down: DirConfig,
    /// Raw spec strings, echoed into the statistics output.
    pub up_spec: String,
    /// See `up_spec`.
    pub down_spec: String,
    /// Seed of the random generators.
    pub seed: u64,
    /// Busy-wait window before each deadline, in nanoseconds.
    pub spin_ns: u64,
    /// `SCHED_FIFO` priority of the forwarding threads (0 = normal scheduling).
    pub rt_prio: i32,
    /// Stalls of a forwarding thread longer than this count as long ones.
    pub long_stall_ns: u64,
    /// Where statistics go (`None` = standard output).
    pub stats_file: Option<PathBuf>,
    /// File created when the link is ready.
    pub ready_file: Option<PathBuf>,
}

/// Result of parsing the arguments.
#[derive(Debug)]
pub enum Parsed {
    /// Run with this configuration.
    Run(Box<Config>),
    /// `--help` was requested.
    Help,
}

fn split_unit(s: &str) -> (&str, &str) {
    let idx = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    (&s[..idx], &s[idx..])
}

fn parse_number(num: &str, what: &str) -> Result<f64, String> {
    num.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .ok_or_else(|| format!("invalid {what}: '{num}'"))
}

/// Parses a bit rate such as `100mbit`, `2.5gbit`, `64kbit`, `0` or `unlimited`.
pub fn parse_rate(s: &str) -> Result<u64, String> {
    let lower = s.trim().to_ascii_lowercase();
    if matches!(lower.as_str(), "unlimited" | "none" | "0") {
        return Ok(0);
    }
    let (num, unit) = split_unit(&lower);
    let v = parse_number(num, "rate")?;
    let mult = match unit {
        "" | "bit" | "bps" => 1.0,
        "k" | "kbit" | "kbps" => 1e3,
        "m" | "mbit" | "mbps" => 1e6,
        "g" | "gbit" | "gbps" => 1e9,
        other => return Err(format!("unknown rate unit '{other}' in '{s}'")),
    };
    Ok((v * mult).round() as u64)
}

/// Parses a duration such as `50ms`, `250us`, `1.5s` into nanoseconds.
pub fn parse_duration_ns(s: &str) -> Result<u64, String> {
    let lower = s.trim().to_ascii_lowercase();
    let (num, unit) = split_unit(&lower);
    let v = parse_number(num, "duration")?;
    let mult = match unit {
        "ns" => 1.0,
        "us" => 1e3,
        "" | "ms" => 1e6,
        "s" => 1e9,
        other => return Err(format!("unknown time unit '{other}' in '{s}'")),
    };
    Ok((v * mult).round() as u64)
}

/// Parses a probability given as a fraction (`0.01`) or a percentage (`1%`).
pub fn parse_probability(s: &str) -> Result<f64, String> {
    let t = s.trim();
    let v = match t.strip_suffix('%') {
        Some(p) => parse_number(p, "probability")? / 100.0,
        None => parse_number(t, "probability")?,
    };
    if v > 1.0 {
        return Err(format!("probability out of range: '{s}'"));
    }
    Ok(v)
}

fn parse_bytes(s: &str) -> Result<u64, String> {
    let lower = s.trim().to_ascii_lowercase();
    let (num, unit) = split_unit(&lower);
    let v = parse_number(num, "size")?;
    let mult = match unit {
        "" | "b" => 1.0,
        "k" | "kb" => 1e3,
        "m" | "mb" => 1e6,
        other => return Err(format!("unknown size unit '{other}' in '{s}'")),
    };
    Ok((v * mult).round() as u64)
}

fn parse_queue(s: &str) -> Result<QueueLimit, String> {
    let lower = s.trim().to_ascii_lowercase();
    let (num, unit) = split_unit(&lower);
    match unit {
        "ms" => Ok(QueueLimit::Millis(parse_number(num, "queue")?)),
        "p" | "pkt" | "pkts" | "packets" => Ok(QueueLimit::Packets(
            parse_number(num, "queue")?.round() as u64,
        )),
        _ => Ok(QueueLimit::Bytes(parse_bytes(&lower)?)),
    }
}

fn parse_bool(s: &str) -> Result<bool, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(format!("invalid boolean '{other}'")),
    }
}

fn parse_ge(s: &str) -> Result<GilbertElliott, String> {
    let parts: Vec<&str> = s.split(':').collect();
    if !(2..=4).contains(&parts.len()) {
        return Err(format!("ge expects p:r[:lossBad[:lossGood]], got '{s}'"));
    }
    let p = parse_probability(parts[0])?;
    let r = parse_probability(parts[1])?;
    let loss_bad = parts.get(2).map_or(Ok(1.0), |v| parse_probability(v))?;
    let loss_good = parts.get(3).map_or(Ok(0.0), |v| parse_probability(v))?;
    Ok(GilbertElliott {
        p,
        r,
        loss_bad,
        loss_good,
    })
}

fn parse_fade(s: &str) -> Result<Fade, String> {
    let parts: Vec<&str> = s.split(':').collect();
    if !(2..=4).contains(&parts.len()) {
        return Err(format!(
            "fade expects good:bad[:lossBad[:lossGood]], got '{s}'"
        ));
    }
    let good_ns = parse_duration_ns(parts[0])?;
    let bad_ns = parse_duration_ns(parts[1])?;
    if good_ns == 0 || bad_ns == 0 {
        return Err(format!("fade periods must be positive, got '{s}'"));
    }
    let loss_bad = parts.get(2).map_or(Ok(1.0), |v| parse_probability(v))?;
    let loss_good = parts.get(3).map_or(Ok(0.0), |v| parse_probability(v))?;
    Ok(Fade {
        good_ns,
        bad_ns,
        loss_bad,
        loss_good,
        periodic: false,
    })
}

fn parse_outage(s: &str) -> Result<Fade, String> {
    let (period, duration) = s
        .split_once(':')
        .ok_or_else(|| format!("outage expects period:duration, got '{s}'"))?;
    let period_ns = parse_duration_ns(period)?;
    let bad_ns = parse_duration_ns(duration)?;
    if bad_ns == 0 || bad_ns >= period_ns {
        return Err(format!(
            "outage duration must be positive and shorter than the period, got '{s}'"
        ));
    }
    Ok(Fade {
        good_ns: period_ns - bad_ns,
        bad_ns,
        loss_bad: 1.0,
        loss_good: 0.0,
        periodic: true,
    })
}

/// Intermediate state of the UDP policer options, which may arrive in any order.
#[derive(Debug, Clone, Copy, Default)]
struct UdpOpts {
    rate: Option<u64>,
    burst: Option<u64>,
    block: Option<bool>,
    mtu_set: bool,
}

/// Applies one impairment spec string on top of `cfg`.
fn apply_spec(cfg: &mut DirConfig, udp: &mut UdpOpts, spec: &str) -> Result<(), String> {
    for item in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (key, value) = item
            .split_once('=')
            .ok_or_else(|| format!("expected key=value, got '{item}'"))?;
        match key.trim().to_ascii_lowercase().as_str() {
            "rate" => cfg.rate_bps = parse_rate(value)?,
            "queue" => cfg.queue = parse_queue(value)?,
            "delay" => cfg.delay_ns = parse_duration_ns(value)?,
            "jitter" => cfg.jitter_ns = parse_duration_ns(value)?,
            "reorder" => cfg.reorder = parse_bool(value)?,
            "loss" => cfg.loss = parse_probability(value)?,
            "ge" => {
                cfg.ge = match value.trim() {
                    "" | "none" | "off" => None,
                    v => Some(parse_ge(v)?),
                }
            }
            "fade" => {
                cfg.fade = match value.trim() {
                    "" | "none" | "off" => None,
                    v => Some(parse_fade(v)?),
                }
            }
            "outage" => {
                cfg.fade = match value.trim() {
                    "" | "none" | "off" => None,
                    v => Some(parse_outage(v)?),
                }
            }
            "order" => {
                cfg.order = match value.trim().to_ascii_lowercase().as_str() {
                    "loss-first" => Order::LossFirst,
                    "queue-first" => Order::QueueFirst,
                    other => return Err(format!("unknown order '{other}'")),
                }
            }
            "mtu" => {
                let v = parse_number(value.trim(), "mtu")? as usize;
                if !(68..=65535).contains(&v) {
                    return Err(format!("mtu out of range: {v}"));
                }
                cfg.mtu = v;
                udp.mtu_set = true;
            }
            "udp-rate" => udp.rate = Some(parse_rate(value)?),
            "udp-burst" => udp.burst = Some(parse_bytes(value)?),
            "udp-block" => udp.block = Some(parse_bool(value)?),
            other => return Err(format!("unknown impairment key '{other}'")),
        }
    }
    Ok(())
}

fn finish_dir(mut cfg: DirConfig, udp: UdpOpts, if_mtu: usize) -> Result<DirConfig, String> {
    if !udp.mtu_set {
        cfg.mtu = if_mtu;
    }
    cfg.udp = if udp.block == Some(true) {
        UdpPolicy::Block
    } else if let Some(rate) = udp.rate.filter(|r| *r > 0) {
        let default_burst = (rate / 8 / 20).max(2 * cfg.mtu as u64);
        UdpPolicy::Police {
            rate_bps: rate,
            burst_bytes: udp.burst.unwrap_or(default_burst).max(cfg.mtu as u64),
        }
    } else {
        UdpPolicy::None
    };
    if cfg.jitter_ns > cfg.delay_ns {
        return Err("jitter must not exceed delay".to_owned());
    }
    Ok(cfg)
}

/// Builds the two direction configs from the `--both`, `--up` and `--down` specs.
pub fn build_dirs(
    both: &[String],
    up: &[String],
    down: &[String],
    if_mtu: usize,
) -> Result<(DirConfig, DirConfig), String> {
    let build = |own: &[String]| -> Result<DirConfig, String> {
        let mut cfg = DirConfig::default();
        let mut udp = UdpOpts::default();
        for spec in both.iter().chain(own) {
            apply_spec(&mut cfg, &mut udp, spec)?;
        }
        finish_dir(cfg, udp, if_mtu)
    };
    Ok((build(up)?, build(down)?))
}

/// Parses the process arguments (without the program name).
pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Parsed, String> {
    let mut ns_a = None;
    let mut ns_b = None;
    let mut addr_a = Ipv4Addr::new(10, 77, 0, 1);
    let mut addr_b = Ipv4Addr::new(10, 77, 0, 2);
    let mut prefix = 30u8;
    let mut ifname = "bb0".to_owned();
    let mut mtu = 1500usize;
    let mut txqueuelen = 1000u32;
    let mut both = Vec::new();
    let mut up = Vec::new();
    let mut down = Vec::new();
    let mut seed = 1u64;
    let mut spin_us = 30u64;
    let mut rt_prio = 0i32;
    let mut long_stall_ms = 20u64;
    let mut stats_file = None;
    let mut ready_file = None;

    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_owned(), Some(v.to_owned())),
            _ => (arg.clone(), None),
        };
        if matches!(flag.as_str(), "-h" | "--help") {
            return Ok(Parsed::Help);
        }
        let mut value = || -> Result<String, String> {
            inline
                .clone()
                .or_else(|| iter.next())
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        let num = |v: String, what: &str| -> Result<u64, String> {
            v.parse::<u64>()
                .map_err(|_| format!("invalid value for {what}: '{v}'"))
        };
        match flag.as_str() {
            "--ns-a" => ns_a = Some(PathBuf::from(value()?)),
            "--ns-b" => ns_b = Some(PathBuf::from(value()?)),
            "--addr-a" => addr_a = value()?.parse().map_err(|e| format!("--addr-a: {e}"))?,
            "--addr-b" => addr_b = value()?.parse().map_err(|e| format!("--addr-b: {e}"))?,
            "--prefix" => prefix = num(value()?, "--prefix")? as u8,
            "--ifname" => ifname = value()?,
            "--mtu" => mtu = num(value()?, "--mtu")? as usize,
            "--txqueuelen" => txqueuelen = num(value()?, "--txqueuelen")? as u32,
            "--both" => both.push(value()?),
            "--up" => up.push(value()?),
            "--down" => down.push(value()?),
            "--seed" => seed = num(value()?, "--seed")?,
            "--spin-us" => spin_us = num(value()?, "--spin-us")?,
            "--rt-prio" => rt_prio = num(value()?, "--rt-prio")? as i32,
            "--long-stall-ms" => long_stall_ms = num(value()?, "--long-stall-ms")?,
            "--stats-file" => stats_file = Some(PathBuf::from(value()?)),
            "--ready-file" => ready_file = Some(PathBuf::from(value()?)),
            other => return Err(format!("unknown argument '{other}'")),
        }
    }

    let ns_a = ns_a.ok_or("--ns-a is required")?;
    let ns_b = ns_b.ok_or("--ns-b is required")?;
    if !(68..=65535).contains(&mtu) {
        return Err(format!("--mtu out of range: {mtu}"));
    }
    if !(1..=30).contains(&prefix) {
        return Err(format!("--prefix out of range: {prefix}"));
    }
    if !(0..=99).contains(&rt_prio) {
        return Err(format!("--rt-prio out of range: {rt_prio}"));
    }
    if ifname.is_empty() || ifname.len() > 15 || ifname.contains('/') {
        return Err(format!("invalid --ifname '{ifname}'"));
    }
    let (up_cfg, down_cfg) = build_dirs(&both, &up, &down, mtu)?;
    let join = |own: &[String]| {
        both.iter()
            .chain(own)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(",")
    };
    Ok(Parsed::Run(Box::new(Config {
        ns_a,
        ns_b,
        addr_a,
        addr_b,
        prefix,
        ifname,
        mtu,
        txqueuelen,
        up_spec: join(&up),
        down_spec: join(&down),
        up: up_cfg,
        down: down_cfg,
        seed,
        spin_ns: spin_us * 1000,
        rt_prio,
        long_stall_ns: long_stall_ms * 1_000_000,
        stats_file,
        ready_file,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn units() {
        assert_eq!(parse_rate("100mbit").unwrap(), 100_000_000);
        assert_eq!(parse_rate("2.5gbit").unwrap(), 2_500_000_000);
        assert_eq!(parse_rate("64kbit").unwrap(), 64_000);
        assert_eq!(parse_rate("unlimited").unwrap(), 0);
        assert!(parse_rate("5furlongs").is_err());
        assert_eq!(parse_duration_ns("50ms").unwrap(), 50_000_000);
        assert_eq!(parse_duration_ns("250us").unwrap(), 250_000);
        assert_eq!(parse_duration_ns("1.5s").unwrap(), 1_500_000_000);
        assert_eq!(parse_duration_ns("15").unwrap(), 15_000_000);
        assert_eq!(parse_probability("1%").unwrap(), 0.01);
        assert_eq!(parse_probability("0.05").unwrap(), 0.05);
        assert!(parse_probability("150%").is_err());
        assert_eq!(parse_queue("100ms").unwrap(), QueueLimit::Millis(100.0));
        assert_eq!(parse_queue("256kb").unwrap(), QueueLimit::Bytes(256_000));
        assert_eq!(parse_queue("200p").unwrap(), QueueLimit::Packets(200));
    }

    #[test]
    fn both_then_direction_override() {
        let cli = "--ns-a /a --ns-b /b --both rate=100mbit,delay=50ms --down loss=1%,order=queue-first --up queue=64kb --mtu 1400 --seed 9";
        let Parsed::Run(cfg) = parse_args(args(cli)).unwrap() else {
            panic!("expected run");
        };
        assert_eq!(cfg.up.rate_bps, 100_000_000);
        assert_eq!(cfg.down.rate_bps, 100_000_000);
        assert_eq!(cfg.up.delay_ns, 50_000_000);
        assert_eq!(cfg.up.loss, 0.0);
        assert_eq!(cfg.down.loss, 0.01);
        assert_eq!(cfg.down.order, Order::QueueFirst);
        assert_eq!(cfg.up.order, Order::LossFirst);
        assert_eq!(cfg.up.queue, QueueLimit::Bytes(64_000));
        assert_eq!(cfg.down.queue, QueueLimit::Millis(100.0));
        assert_eq!(cfg.up.mtu, 1400);
        assert_eq!(cfg.seed, 9);
        assert_eq!(
            cfg.down_spec,
            "rate=100mbit,delay=50ms,loss=1%,order=queue-first"
        );
    }

    #[test]
    fn path_mtu_ge_and_udp_options() {
        let cli =
            "--ns-a=/a --ns-b=/b --both=mtu=1280,ge=1%:25%:100%,udp-rate=1mbit --up=udp-block=true";
        let Parsed::Run(cfg) = parse_args(args(cli)).unwrap() else {
            panic!("expected run");
        };
        assert_eq!(cfg.mtu, 1500);
        assert_eq!(cfg.down.mtu, 1280);
        let ge = cfg.down.ge.unwrap();
        assert_eq!(
            (ge.p, ge.r, ge.loss_bad, ge.loss_good),
            (0.01, 0.25, 1.0, 0.0)
        );
        assert_eq!(
            cfg.down.udp,
            UdpPolicy::Police {
                rate_bps: 1_000_000,
                burst_bytes: 6250
            }
        );
        assert_eq!(cfg.up.udp, UdpPolicy::Block);
    }

    #[test]
    fn fade_and_outage_specs() {
        let cli = "--ns-a /a --ns-b /b --both fade=1980ms:20ms --down outage=5s:200ms";
        let Parsed::Run(cfg) = parse_args(args(cli)).unwrap() else {
            panic!("expected run");
        };
        assert_eq!(
            cfg.up.fade,
            Some(Fade {
                good_ns: 1_980_000_000,
                bad_ns: 20_000_000,
                loss_bad: 1.0,
                loss_good: 0.0,
                periodic: false,
            })
        );
        // The later key replaces the earlier one: one fade stage per direction.
        assert_eq!(
            cfg.down.fade,
            Some(Fade {
                good_ns: 4_800_000_000,
                bad_ns: 200_000_000,
                loss_bad: 1.0,
                loss_good: 0.0,
                periodic: true,
            })
        );
        assert_eq!(cfg.txqueuelen, 1000);
        assert_eq!(cfg.long_stall_ns, 20_000_000);
        let cli = "--ns-a /a --ns-b /b --txqueuelen 10000 --long-stall-ms 35 \
                   --both fade=1s:50ms:50%:1%,fade=off";
        let Parsed::Run(cfg) = parse_args(args(cli)).unwrap() else {
            panic!("expected run");
        };
        assert_eq!(cfg.up.fade, None);
        assert_eq!(cfg.txqueuelen, 10000);
        assert_eq!(cfg.long_stall_ns, 35_000_000);
        let partial = parse_fade("1s:50ms:50%:1%").unwrap();
        assert_eq!((partial.loss_bad, partial.loss_good), (0.5, 0.01));
        for bad in [
            "fade=1s",
            "fade=0:20ms",
            "fade=1s:0",
            "outage=5s",
            "outage=200ms:5s",
            "outage=5s:0",
        ] {
            let cli = format!("--ns-a /a --ns-b /b --both {bad}");
            assert!(parse_args(args(&cli)).is_err(), "{bad}");
        }
    }

    #[test]
    fn errors() {
        assert!(parse_args(args("--ns-a /a")).is_err());
        assert!(parse_args(args("--ns-a /a --ns-b /b --both bogus=1")).is_err());
        assert!(parse_args(args("--ns-a /a --ns-b /b --both delay=1ms,jitter=2ms")).is_err());
        assert!(parse_args(args("--ns-a /a --ns-b /b --wat")).is_err());
        assert!(matches!(parse_args(args("--help")).unwrap(), Parsed::Help));
    }
}
