mod config;
mod json;

#[cfg(feature = "agent")]
use std::path::Path;
use std::path::PathBuf;
use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");

enum Command {
    Run(PathBuf),
    Check(PathBuf),
    #[cfg(feature = "agent")]
    Agent(AgentCliArgs),
    Version,
    Help,
}

#[cfg(feature = "agent")]
struct AgentCliArgs {
    config: Option<PathBuf>,
    panel: Option<String>,
    token: Option<String>,
    machine_id: Option<String>,
    snapshot_path: Option<PathBuf>,
    report_interval_secs: Option<u64>,
    ca_cert_path: Option<String>,
    insecure_skip_verify: bool,
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Command, String> {
    let mut iter = args.into_iter().skip(1).peekable();
    let mut mode: Option<&'static str> = None;
    let mut config_path: Option<PathBuf> = None;

    #[cfg(feature = "agent")]
    let mut panel: Option<String> = None;
    #[cfg(feature = "agent")]
    let mut token: Option<String> = None;
    #[cfg(feature = "agent")]
    let mut machine_id: Option<String> = None;
    #[cfg(feature = "agent")]
    let mut snapshot_path: Option<PathBuf> = None;
    #[cfg(feature = "agent")]
    let mut report_interval_secs: Option<u64> = None;
    #[cfg(feature = "agent")]
    let mut ca_cert_path: Option<String> = None;
    #[cfg(feature = "agent")]
    let mut insecure_skip_verify = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" | "help" => return Ok(Command::Help),
            "-V" | "--version" | "version" => return Ok(Command::Version),
            "run" if mode.is_none() => mode = Some("run"),
            "check" if mode.is_none() => mode = Some("check"),
            #[cfg(feature = "agent")]
            "agent" if mode.is_none() => mode = Some("agent"),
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
            #[cfg(feature = "agent")]
            "--panel" => {
                panel = Some(
                    iter.next()
                        .ok_or_else(|| "missing URL after '--panel'".to_owned())?,
                );
            }
            #[cfg(feature = "agent")]
            "--token" => {
                token = Some(
                    iter.next()
                        .ok_or_else(|| "missing value after '--token'".to_owned())?,
                );
            }
            #[cfg(feature = "agent")]
            "--machine-id" => {
                machine_id = Some(
                    iter.next()
                        .ok_or_else(|| "missing value after '--machine-id'".to_owned())?,
                );
            }
            #[cfg(feature = "agent")]
            "--snapshot" => {
                snapshot_path = Some(PathBuf::from(
                    iter.next()
                        .ok_or_else(|| "missing path after '--snapshot'".to_owned())?,
                ));
            }
            #[cfg(feature = "agent")]
            "--report-interval" => {
                let s = iter
                    .next()
                    .ok_or_else(|| "missing seconds after '--report-interval'".to_owned())?;
                let secs: u64 = s
                    .parse()
                    .map_err(|_| format!("invalid --report-interval '{s}'"))?;
                report_interval_secs = Some(secs.max(1));
            }
            #[cfg(feature = "agent")]
            "--ca-cert" => {
                ca_cert_path = Some(
                    iter.next()
                        .ok_or_else(|| "missing path after '--ca-cert'".to_owned())?,
                );
            }
            #[cfg(feature = "agent")]
            "--insecure" => {
                insecure_skip_verify = true;
            }
            other => {
                return Err(format!("unknown argument: '{other}' (run `rose --help`)"));
            }
        }
    }

    match mode.unwrap_or("run") {
        "check" => {
            let path = config_path.ok_or_else(|| {
                "missing config file: pass `-c <config.json>` (run `rose --help`)".to_owned()
            })?;
            Ok(Command::Check(path))
        }
        #[cfg(feature = "agent")]
        "agent" => Ok(Command::Agent(AgentCliArgs {
            config: config_path,
            panel,
            token,
            machine_id,
            snapshot_path,
            report_interval_secs,
            ca_cert_path,
            insecure_skip_verify,
        })),
        _ => {
            let path = config_path.ok_or_else(|| {
                "missing config file: pass `-c <config.json>` (run `rose --help`)".to_owned()
            })?;
            Ok(Command::Run(path))
        }
    }
}

fn print_help() {
    #[cfg(feature = "agent")]
    let agent_usage = "\n    rose agent -c <AGENT.json>\n    rose agent --panel <wss://...> --token <TOKEN> --machine-id <ID> [--snapshot <PATH>]";
    #[cfg(not(feature = "agent"))]
    let agent_usage = "";

    println!(
        "rose {VERSION} — Pure-Rust async proxy server\n\
         \n\
         USAGE:\n\
         \x20   rose [run] -c <CONFIG.json>\n\
         \x20   rose check -c <CONFIG.json>{agent_usage}\n\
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
            libc::signal(
                libc::SIGTERM,
                handle_signal as *const () as libc::sighandler_t,
            );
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

#[cfg(feature = "agent")]
fn default_snapshot_path(config_file: Option<&Path>) -> PathBuf {
    if let Some(cfg) = config_file
        && let Some(dir) = cfg.parent()
        && !dir.as_os_str().is_empty()
    {
        return dir.join("snapshot.json");
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        return dir.join("snapshot.json");
    }
    PathBuf::from("snapshot.json")
}

#[cfg(feature = "agent")]
fn build_agent_from_cli(
    cli: AgentCliArgs,
) -> Result<(rose_agent::AgentConfig, rose_agent::WsPanelConfig), String> {
    let mut url = cli.panel;
    let mut token = cli.token;
    let mut machine_id = cli.machine_id;
    let mut snapshot_path = cli.snapshot_path;
    let mut report_interval_secs = cli.report_interval_secs;
    let mut ca_cert_path = cli.ca_cert_path;
    let mut insecure_skip_verify = cli.insecure_skip_verify;

    if let Some(cfg_path) = &cli.config {
        let raw = std::fs::read_to_string(cfg_path)
            .map_err(|e| format!("failed to read agent config '{}': {e}", cfg_path.display()))?;
        let val = json::parse(&raw).map_err(|e| e.to_string())?;
        let obj = val
            .as_object()
            .ok_or_else(|| "agent config must be a JSON object".to_owned())?;
        if url.is_none() {
            url = obj.get("panel_url").and_then(json::JsonValue::as_str).map(str::to_owned);
        }
        if token.is_none() {
            token = obj.get("token").and_then(json::JsonValue::as_str).map(str::to_owned);
        }
        if machine_id.is_none() {
            machine_id = obj
                .get("machine_id")
                .and_then(json::JsonValue::as_str)
                .map(str::to_owned);
        }
        if snapshot_path.is_none() {
            snapshot_path = obj
                .get("snapshot_path")
                .and_then(json::JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);
        }
        if report_interval_secs.is_none() {
            report_interval_secs = obj.get("report_interval_secs").and_then(json::JsonValue::as_u64);
        }
        if ca_cert_path.is_none() {
            ca_cert_path = obj
                .get("ca_cert_path")
                .and_then(json::JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
        if !insecure_skip_verify {
            insecure_skip_verify = obj
                .get("insecure_skip_verify")
                .and_then(json::JsonValue::as_bool)
                .unwrap_or(false);
        }
    }

    let url = url.ok_or_else(|| "missing 'panel_url' (or --panel)".to_owned())?;
    let token = token.ok_or_else(|| "missing 'token' (or --token)".to_owned())?;
    let machine_id = machine_id.ok_or_else(|| "missing 'machine_id' (or --machine-id)".to_owned())?;

    let resolved_snapshot =
        snapshot_path.unwrap_or_else(|| default_snapshot_path(cli.config.as_deref()));

    let mut ws_cfg = rose_agent::WsPanelConfig::new(url, token, machine_id.clone());
    ws_cfg.ca_cert_path = ca_cert_path;
    ws_cfg.insecure_skip_verify = insecure_skip_verify;

    let mut agent_cfg = rose_agent::AgentConfig::new(machine_id, VERSION);
    agent_cfg.snapshot_path = Some(resolved_snapshot);
    if let Some(secs) = report_interval_secs {
        agent_cfg.report_interval = std::time::Duration::from_secs(secs.max(1));
    }
    Ok((agent_cfg, ws_cfg))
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
                println!(
                    "configuration OK ({} inbound(s)):",
                    loaded.inbound_summaries.len()
                );
                for s in loaded.inbound_summaries {
                    println!("  - {s}");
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

            println!("starting rose {VERSION} (standalone):");
            for s in &loaded.inbound_summaries {
                println!("  * {s}");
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
        #[cfg(feature = "agent")]
        Command::Agent(cli) => {
            let (agent_cfg, ws_cfg) = match build_agent_from_cli(cli) {
                Ok(pair) => pair,
                Err(err) => {
                    eprintln!("agent configuration error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let provider = match rose_agent::WsPanelProvider::new(ws_cfg.clone()) {
                Ok(p) => std::sync::Arc::new(p),
                Err(err) => {
                    eprintln!("agent provider error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            println!(
                "starting rose {VERSION} (agent mode, machine_id={}, panel={}, snapshot={})",
                agent_cfg.machine_id,
                ws_cfg.url,
                agent_cfg
                    .snapshot_path
                    .as_deref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "disabled".into())
            );

            let (shutdown_tx, shutdown_sig) = rose_runtime::ShutdownSignal::channel();
            tokio::spawn(async move {
                wait_shutdown_signal().await;
                println!("shutdown signal received, stopping rose agent...");
                let _ = shutdown_tx.send(true);
            });

            let runner = rose_agent::AgentRunner::new(agent_cfg, provider);
            if let Err(err) = runner.run(shutdown_sig).await {
                eprintln!("rose agent exited with error: {err}");
                return ExitCode::FAILURE;
            }
            println!("rose agent stopped cleanly.");
            ExitCode::SUCCESS
        }
    }
}
