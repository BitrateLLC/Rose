mod config;
mod json;

use std::path::PathBuf;
use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");

enum Command {
    Run(PathBuf),
    Check(PathBuf),
    Version,
    Help,
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Command, String> {
    let mut iter = args.into_iter().skip(1).peekable();
    let mut mode: Option<&'static str> = None;
    let mut config_path: Option<PathBuf> = None;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" | "help" => return Ok(Command::Help),
            "-V" | "--version" | "version" => return Ok(Command::Version),
            "run" if mode.is_none() => mode = Some("run"),
            "check" if mode.is_none() => mode = Some("check"),
            "-c" | "--config" => {
                let p = iter
                    .next()
                    .ok_or_else(|| format!("missing path argument after '{arg}'"))?;
                config_path = Some(PathBuf::from(p));
            }
            other if other.starts_with("--config=") => {
                let p = &other["--config=".len()..];
                if p.is_empty() {
                    return Err("empty path in --config=".to_owned());
                }
                config_path = Some(PathBuf::from(p));
            }
            other => {
                return Err(format!("unknown argument: '{other}' (run `rose --help`)"));
            }
        }
    }

    let path = config_path.ok_or_else(|| {
        "missing config file: pass `-c <config.json>` (run `rose --help`)".to_owned()
    })?;

    match mode.unwrap_or("run") {
        "check" => Ok(Command::Check(path)),
        _ => Ok(Command::Run(path)),
    }
}

fn print_help() {
    println!(
        "rose {VERSION} — Pure-Rust async proxy server\n\
         \n\
         USAGE:\n\
         \x20   rose [run] -c <CONFIG.json>\n\
         \x20   rose check -c <CONFIG.json>\n\
         \x20   rose --version\n\
         \x20   rose --help\n\
         \n\
         PROTOCOLS:\n\
         \x20   vless, vmess, trojan, shadowsocks, snell, snell-v6, socks, http,\n\
         \x20   mixed, dokodemo, anytls, naive, hysteria, hysteria2, tuic, masque\n\
         \n\
         TRANSPORTS:\n\
         \x20   tcp (tls/reality), ws, grpc, xhttp, httpupgrade, h2, quic, mkcp, obfs, shadowtls"
    );
}

#[cfg(unix)]
mod unix_signal {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

    extern "C" fn handle_signal(_sig: libc::c_int) {
        SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
    }

    pub async fn wait() {
        SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
        // SAFETY: `handle_signal` only performs an async-signal-safe atomic store.
        unsafe {
            libc::signal(libc::SIGINT, handle_signal as *const () as libc::sighandler_t);
            libc::signal(libc::SIGTERM, handle_signal as *const () as libc::sighandler_t);
        }
        while !SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        unix_signal::wait().await;
    }
    #[cfg(not(unix))]
    {
        std::future::pending::<()>().await;
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cmd = match parse_args(std::env::args()) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    match cmd {
        Command::Help => {
            print_help();
            ExitCode::SUCCESS
        }
        Command::Version => {
            println!("rose {VERSION}");
            ExitCode::SUCCESS
        }
        Command::Check(path) => match config::load_file(&path) {
            Ok(loaded) => {
                if loaded.inbound_summaries.is_empty() {
                    println!(
                        "configuration OK (0 inbound(s) — add entries to 'inbounds' to start listening)"
                    );
                } else {
                    println!(
                        "configuration OK ({} inbound(s)):",
                        loaded.inbound_summaries.len()
                    );
                    for s in loaded.inbound_summaries {
                        println!("  - {s}");
                    }
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("configuration error: {err}");
                ExitCode::FAILURE
            }
        },
        Command::Run(path) => {
            let loaded = match config::load_file(&path) {
                Ok(l) => l,
                Err(err) => {
                    eprintln!("configuration error: {err}");
                    return ExitCode::FAILURE;
                }
            };

            if loaded.inbound_summaries.is_empty() {
                println!(
                    "starting rose {VERSION}: no inbounds configured (idle); edit {} and restart rose",
                    path.display()
                );
            } else {
                println!("starting rose {VERSION}:");
                for s in &loaded.inbound_summaries {
                    println!("  * {s}");
                }
            }

            let handle = loaded.runtime.start();
            wait_shutdown_signal().await;
            println!("shutdown signal received, stopping inbounds...");
            if let Err(err) = handle.shutdown().await {
                eprintln!("shutdown completed with error: {err}");
                return ExitCode::FAILURE;
            }
            println!("rose stopped cleanly.");
            ExitCode::SUCCESS
        }
    }
}
