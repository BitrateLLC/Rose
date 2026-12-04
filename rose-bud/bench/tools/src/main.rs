//! `benchtool`: measurement tools for the proxy benchmark.
//!
//! Every measuring subcommand prints exactly one JSON object on standard
//! output; diagnostics go to standard error.

mod cold;
mod load;
mod proto;
mod sink;
mod udp;
mod util;

use std::process::ExitCode;
use std::time::{Duration, Instant};

const USAGE: &str = "\
benchtool: measurement tools for the proxy benchmark

USAGE:
    benchtool sink [--tcp 0.0.0.0:9000] [--udp 0.0.0.0:9001]
        TCP sink/source server and UDP echo server (server side).

    benchtool load --mode download|upload --target <IP:PORT> [--socks <IP:PORT>]
                   [--duration 15] [--warmup 3] [--streams 1] [--control <IP:PORT>]
        Timed bulk transfer, direct or through SOCKS5. Goodput is measured at
        the receiver; uploads query the sink over --control (default: target).

    benchtool cold --target <IP:PORT> [--socks <IP:PORT>] [--bytes 64]
                   [--repeat 1] [--interval-ms 200] [--timeout-ms 20000]
                   [--second true|false]
        Time to first response byte (and to the whole response) of a
        fixed-size exchange on a fresh connection, then on a second one.

    benchtool udp --target <IP:PORT> [--socks <IP:PORT>] [--size 100] [--pps 50]
                  [--duration 10] [--drain-ms 2000] [--skip 5] [--label <TEXT>]
        Fixed-rate UDP round-trip probe against the echo server, direct or
        through SOCKS5 UDP ASSOCIATE. The first --skip packets are left out
        of the statistics.

    benchtool wait-tcp --target <IP:PORT> [--timeout-ms 10000]
        Exit 0 as soon as a TCP connection to the target succeeds.
";

fn wait_tcp(args: Vec<String>) -> Result<(), String> {
    let args = util::Args::parse(args, &["target", "timeout-ms"])?;
    let target = util::resolve(args.req("target")?)?;
    let timeout = Duration::from_millis(args.num("timeout-ms", 10_000)?);
    let deadline = Instant::now() + timeout;
    loop {
        match std::net::TcpStream::connect_timeout(&target, Duration::from_millis(500)) {
            Ok(_) => return Ok(()),
            Err(e) if Instant::now() >= deadline => {
                return Err(format!("{target} not reachable: {e}"));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(cmd) = args.next() else {
        eprint!("{USAGE}");
        return ExitCode::from(2);
    };
    let rest: Vec<String> = args.collect();
    let result = match cmd.as_str() {
        "sink" => sink::run(rest),
        "load" => load::run(rest),
        "cold" => cold::run(rest),
        "udp" => udp::run(rest),
        "wait-tcp" => wait_tcp(rest),
        "-h" | "--help" | "help" => {
            print!("{USAGE}");
            Ok(())
        }
        other => Err(format!("unknown subcommand '{other}'\n\n{USAGE}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("benchtool {cmd}: {e}");
            ExitCode::FAILURE
        }
    }
}
