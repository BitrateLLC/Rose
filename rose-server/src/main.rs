mod config;
mod json;
mod manage;
#[cfg(all(unix, feature = "agent"))]
mod remote_upgrade;

#[cfg(feature = "agent")]
use std::path::Path;
use std::path::PathBuf;
use std::process::ExitCode;

const VERSION: &str = match option_env!("ROSE_BUILD_VERSION") {
    Some(v) if !v.is_empty() => v,
    _ => env!("CARGO_PKG_VERSION"),
};

enum Command {
    RunStandalone(PathBuf),
    CheckStandalone(PathBuf),
    #[cfg(feature = "agent")]
    RunAgent(AgentCliArgs),
    #[cfg(feature = "agent")]
    CheckAgent(AgentCliArgs),
    Upgrade(manage::UpgradeArgs),
    Uninstall(manage::UninstallArgs),
    #[cfg(all(unix, feature = "agent"))]
    RemoteUpgrade(RemoteUpgrade, Option<PathBuf>),
    /// `rose bud ...`: everything after the word `bud`, handed to `rose_bud::cli`.
    Bud(Vec<String>),
    Version,
    Help,
}

/// The internal forms of `rose upgrade`.
#[cfg(all(unix, feature = "agent"))]
enum RemoteUpgrade {
    /// Install the units that let the panel upgrade this host.
    Enable,
    /// Do what the agent left in the request file.
    FromRequest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RunMode {
    Standalone,
    Agent,
}

#[cfg(feature = "agent")]
#[derive(Debug)]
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

fn parse_mode_value(raw: &str) -> Result<RunMode, String> {
    match raw.to_ascii_lowercase().as_str() {
        "standalone" => Ok(RunMode::Standalone),
        "agent" => Ok(RunMode::Agent),
        other => Err(format!(
            "invalid mode '{other}': expected 'standalone' or 'agent'"
        )),
    }
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Command, String> {
    let mut iter = args.into_iter().skip(1).peekable();
    // The Bud tools have their own option set; nothing after `bud` is a `rose` flag.
    if iter.peek().is_some_and(|arg| arg == "bud") {
        return Ok(Command::Bud(iter.skip(1).collect()));
    }
    let mut action: Option<&'static str> = None;
    let mut run_mode: Option<RunMode> = None;
    let mut config_path: Option<PathBuf> = None;
    let mut upgrade_version: Option<String> = None;
    let mut upgrade_repo = manage::DEFAULT_REPO.to_owned();
    let mut upgrade_edition: Option<String> = None;
    let mut manage_dir: Option<PathBuf> = None;
    let mut upgrade_force = false;
    #[cfg(all(unix, feature = "agent"))]
    let mut remote_upgrade: Option<RemoteUpgrade> = None;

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
            "-V" | "--version" | "version" if action.is_none() => return Ok(Command::Version),
            "run" if action.is_none() => action = Some("run"),
            "check" if action.is_none() => action = Some("check"),
            "upgrade" if action.is_none() => action = Some("upgrade"),
            "uninstall" if action.is_none() => action = Some("uninstall"),
            "-v" | "--version" if action == Some("upgrade") => {
                upgrade_version = Some(
                    iter.next()
                        .ok_or_else(|| format!("missing release tag after '{arg}'"))?,
                );
            }
            "-r" | "--repo" if action == Some("upgrade") => {
                upgrade_repo = iter
                    .next()
                    .ok_or_else(|| format!("missing owner/repo after '{arg}'"))?;
            }
            "--edition" if action == Some("upgrade") => {
                upgrade_edition = Some(
                    iter.next()
                        .ok_or_else(|| "missing value after '--edition' (full|standalone)".to_owned())?,
                );
            }
            "--force" if action == Some("upgrade") => {
                upgrade_force = true;
            }
            // For the installer and `rose-upgrade.service`; see `remote_upgrade.rs`.
            #[cfg(all(unix, feature = "agent"))]
            "--enable-remote" if action == Some("upgrade") => {
                remote_upgrade = Some(RemoteUpgrade::Enable);
            }
            #[cfg(all(unix, feature = "agent"))]
            "--from-request" if action == Some("upgrade") => {
                remote_upgrade = Some(RemoteUpgrade::FromRequest);
            }
            "-d" | "--dir" if matches!(action, Some("upgrade" | "uninstall")) => {
                manage_dir = Some(PathBuf::from(
                    iter.next()
                        .ok_or_else(|| format!("missing directory path after '{arg}'"))?,
                ));
            }
            "-m" | "--mode" if matches!(action, None | Some("run" | "check")) => {
                let m = iter
                    .next()
                    .ok_or_else(|| format!("missing mode after '{arg}' (standalone|agent)"))?;
                run_mode = Some(parse_mode_value(&m)?);
            }
            other if other.starts_with("--mode=") && matches!(action, None | Some("run" | "check")) => {
                run_mode = Some(parse_mode_value(&other["--mode=".len()..])?);
            }
            other if other.starts_with("-m=") && matches!(action, None | Some("run" | "check")) => {
                run_mode = Some(parse_mode_value(&other["-m=".len()..])?);
            }
            "-c" | "--config" if matches!(action, None | Some("run" | "check")) => {
                let p = iter
                    .next()
                    .ok_or_else(|| format!("missing path argument after '{arg}'"))?;
                config_path = Some(PathBuf::from(p));
            }
            other if other.starts_with("--config=") && matches!(action, None | Some("run" | "check")) => {
                let p = &other["--config=".len()..];
                if p.is_empty() {
                    return Err("empty path in --config=".to_owned());
                }
                config_path = Some(PathBuf::from(p));
            }
            #[cfg(feature = "agent")]
            "--panel" | "--panel-url" if matches!(action, None | Some("run" | "check")) => {
                panel = Some(
                    iter.next()
                        .ok_or_else(|| format!("missing URL after '{arg}'"))?,
                );
            }
            #[cfg(feature = "agent")]
            "--token" if matches!(action, None | Some("run" | "check")) => {
                token = Some(
                    iter.next()
                        .ok_or_else(|| "missing value after '--token'".to_owned())?,
                );
            }
            #[cfg(feature = "agent")]
            "--machine-id" if matches!(action, None | Some("run" | "check")) => {
                machine_id = Some(
                    iter.next()
                        .ok_or_else(|| "missing value after '--machine-id'".to_owned())?,
                );
            }
            #[cfg(feature = "agent")]
            "--snapshot" if matches!(action, None | Some("run" | "check")) => {
                snapshot_path = Some(PathBuf::from(
                    iter.next()
                        .ok_or_else(|| "missing path after '--snapshot'".to_owned())?,
                ));
            }
            #[cfg(feature = "agent")]
            "--report-interval" if matches!(action, None | Some("run" | "check")) => {
                let s = iter
                    .next()
                    .ok_or_else(|| "missing seconds after '--report-interval'".to_owned())?;
                let secs: u64 = s
                    .parse()
                    .map_err(|_| format!("invalid --report-interval '{s}'"))?;
                report_interval_secs = Some(secs.max(1));
            }
            #[cfg(feature = "agent")]
            "--ca-cert" if matches!(action, None | Some("run" | "check")) => {
                ca_cert_path = Some(
                    iter.next()
                        .ok_or_else(|| "missing path after '--ca-cert'".to_owned())?,
                );
            }
            #[cfg(feature = "agent")]
            "--insecure" | "--insecure-skip-verify" if matches!(action, None | Some("run" | "check")) => {
                insecure_skip_verify = true;
            }
            other => {
                return Err(format!("unknown argument: '{other}' (run `rose --help`)"));
            }
        }
    }

    let action = action.unwrap_or("run");
    if matches!(action, "upgrade" | "uninstall") {
        let has_unrelated = run_mode.is_some() || config_path.is_some() || {
            #[cfg(feature = "agent")]
            {
                panel.is_some()
                    || token.is_some()
                    || machine_id.is_some()
                    || snapshot_path.is_some()
                    || report_interval_secs.is_some()
                    || ca_cert_path.is_some()
                    || insecure_skip_verify
            }
            #[cfg(not(feature = "agent"))]
            {
                false
            }
        };
        if has_unrelated {
            return Err(format!(
                "unsupported options passed to `rose {action}` (run `rose --help`)"
            ));
        }
    }
    #[cfg(all(unix, feature = "agent"))]
    if let Some(what) = remote_upgrade {
        return Ok(Command::RemoteUpgrade(what, manage_dir));
    }
    if action == "upgrade" {
        return Ok(Command::Upgrade(manage::UpgradeArgs {
            version: upgrade_version,
            repo: upgrade_repo,
            edition: upgrade_edition,
            install_dir: manage_dir,
            force: upgrade_force,
        }));
    }
    if action == "uninstall" {
        return Ok(Command::Uninstall(manage::UninstallArgs {
            install_dir: manage_dir,
        }));
    }

    let mode = run_mode.unwrap_or(RunMode::Standalone);

    match mode {
        RunMode::Standalone => {
            #[cfg(feature = "agent")]
            if panel.is_some()
                || token.is_some()
                || machine_id.is_some()
                || snapshot_path.is_some()
                || report_interval_secs.is_some()
                || ca_cert_path.is_some()
                || insecure_skip_verify
            {
                return Err(
                    "agent-specific options (--panel/--token/--machine-id/...) require `-m agent`"
                        .to_owned(),
                );
            }
            let path = config_path.ok_or_else(|| {
                "missing config file: pass `-c <config.json>` (run `rose --help`)".to_owned()
            })?;
            match action {
                "check" => Ok(Command::CheckStandalone(path)),
                _ => Ok(Command::RunStandalone(path)),
            }
        }
        RunMode::Agent => {
            #[cfg(feature = "agent")]
            {
                let cli = AgentCliArgs {
                    config: config_path,
                    panel,
                    token,
                    machine_id,
                    snapshot_path,
                    report_interval_secs,
                    ca_cert_path,
                    insecure_skip_verify,
                };
                match action {
                    "check" => Ok(Command::CheckAgent(cli)),
                    _ => Ok(Command::RunAgent(cli)),
                }
            }
            #[cfg(not(feature = "agent"))]
            {
                let _ = (action, config_path);
                Err(
                    "agent mode is not enabled in this standalone binary (use the full release binary or recompile with `--features agent`)"
                        .to_owned(),
                )
            }
        }
    }
}

fn print_help() {
    #[cfg(feature = "agent")]
    let mode_hint = "[-m standalone|agent]";
    #[cfg(not(feature = "agent"))]
    let mode_hint = "[-m standalone]";

    #[cfg(feature = "agent")]
    let agent_extra = "\n    rose run -m agent --panel <wss://...> --token <TOKEN> --machine-id <ID> [--snapshot <PATH>]";
    #[cfg(not(feature = "agent"))]
    let agent_extra = "";

    println!(
        "rose {VERSION} — Pure-Rust async proxy server\n\
         \n\
         USAGE:\n\
         \x20   rose [run] {mode_hint} -c <CONFIG.json>\n\
         \x20   rose check {mode_hint} -c <CONFIG.json>{agent_extra}\n\
         \x20   rose upgrade [-v <vX.Y.Z>] [--edition full|standalone] [--force]\n\
         \x20   rose uninstall [-d <INSTALL_DIR>]\n\
         \x20   rose bud keygen\n\
         \x20   rose bud pubkey <PRIVATE_KEY>\n\
         \x20   rose --version\n\
         \x20   rose --help\n\
         \n\
         MODES:\n\
         \x20   standalone   Local JSON config server (default)\n\
         \x20   agent        Panel-managed node agent (requires full build with `agent` feature)\n\
         \n\
         PROTOCOLS:\n\
         \x20   vless, vmess, trojan, shadowsocks, snell, snell-v6, socks, http,\n\
         \x20   mixed, dokodemo, anytls, naive, hysteria, hysteria2, tuic, masque,\n\
         \x20   bud (experimental; `rose bud --help` for its key tools)\n\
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

/// Runs `rose bud ...`: the Bud key tools.
fn run_bud(args: Vec<String>) -> ExitCode {
    use rose_bud::cli;

    match cli::parse_args(args) {
        Ok(cli::Command::Help) => {
            println!("{}", cli::usage("rose bud keygen", "rose bud pubkey"));
            ExitCode::SUCCESS
        }
        Ok(cli::Command::Keygen) => {
            print!("{}", cli::keygen());
            ExitCode::SUCCESS
        }
        Ok(cli::Command::Pubkey(private_key)) => match cli::pubkey(&private_key) {
            Ok(line) => {
                print!("{line}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::from(2)
            }
        },
        Err(err) => {
            eprintln!("error: {err} (run `rose bud --help`)");
            ExitCode::from(2)
        }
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

    let url = url
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "missing 'panel_url' (or --panel)".to_owned())?;
    let token = token
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "missing 'token' (or --token)".to_owned())?;
    let machine_id = machine_id
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "missing 'machine_id' (or --machine-id)".to_owned())?;

    if let Some(ca_path) = &ca_cert_path {
        std::fs::read(ca_path)
            .map_err(|e| format!("failed to read ca_cert_path '{ca_path}': {e}"))?;
    }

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

/// Hands memory that connections have freed back to the system once a minute. glibc on its own
/// only returns the end of its heap, so one long-lived connection there keeps the peak of a
/// burst resident.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn return_freed_memory() {
    tokio::spawn(async {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            // SAFETY: `malloc_trim` may be called at any time, from any thread.
            unsafe { libc::malloc_trim(0) };
        }
    });
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn return_freed_memory() {}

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
        Command::Bud(args) => run_bud(args),
        Command::Upgrade(args) => match manage::run_upgrade(args, VERSION) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("[ERROR] upgrade failed: {err}");
                ExitCode::FAILURE
            }
        },
        #[cfg(all(unix, feature = "agent"))]
        Command::RemoteUpgrade(what, dir) => {
            let result = match what {
                RemoteUpgrade::Enable => manage::require_root("upgrade --enable-remote")
                    .and_then(|()| remote_upgrade::enable(&manage::resolve_install_dir(dir))),
                RemoteUpgrade::FromRequest => remote_upgrade::run_from_request(dir, VERSION),
            };
            match result {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("[ERROR] {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Uninstall(args) => match manage::run_uninstall(args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("[ERROR] uninstall failed: {err}");
                ExitCode::FAILURE
            }
        },
        Command::CheckStandalone(path) => match config::load_file(&path) {
            Ok(loaded) => {
                if loaded.inbound_summaries.is_empty() {
                    println!("configuration OK (0 inbound(s))");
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
        Command::RunStandalone(path) => {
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

            return_freed_memory();
            let handle = loaded.runtime.start();
            let mut fatal_inbound_error: Option<(String, String)> = None;
            tokio::select! {
                _ = wait_shutdown_signal() => {
                    println!("shutdown signal received, stopping inbounds...");
                }
                err = handle.wait_for_error() => {
                    if let Some((tag, msg)) = err {
                        eprintln!("[ERROR] inbound '{tag}' failed: {msg}");
                        fatal_inbound_error = Some((tag, msg));
                    }
                }
            }
            let shutdown_res = handle.shutdown().await;
            if fatal_inbound_error.is_some() {
                return ExitCode::FAILURE;
            }
            if let Err(err) = shutdown_res {
                eprintln!("[ERROR] shutdown completed with error: {err}");
                return ExitCode::FAILURE;
            }
            println!("rose stopped cleanly.");
            ExitCode::SUCCESS
        }
        #[cfg(feature = "agent")]
        Command::CheckAgent(cli) => {
            let (agent_cfg, ws_cfg) = match build_agent_from_cli(cli) {
                Ok(pair) => pair,
                Err(err) => {
                    eprintln!("agent configuration error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(err) = rose_agent::WsPanelProvider::new(ws_cfg.clone()) {
                eprintln!("agent configuration error: {err}");
                return ExitCode::FAILURE;
            }
            println!("agent configuration OK:");
            println!("  - panel: {}", ws_cfg.url);
            println!("  - machine_id: {}", agent_cfg.machine_id);
            if let Some(snap) = &agent_cfg.snapshot_path {
                println!("  - snapshot: {}", snap.display());
            }
            println!("  - report_interval: {}s", agent_cfg.report_interval.as_secs());
            ExitCode::SUCCESS
        }
        #[cfg(feature = "agent")]
        Command::RunAgent(cli) => {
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

            return_freed_memory();
            let runner = rose_agent::AgentRunner::new(agent_cfg, provider);
            #[cfg(unix)]
            let runner = runner.with_upgrader(std::sync::Arc::new(
                remote_upgrade::SystemdUpgrader::new(VERSION),
            ));
            if let Err(err) = runner.run(shutdown_sig).await {
                eprintln!("rose agent exited with error: {err}");
                return ExitCode::FAILURE;
            }
            println!("rose agent stopped cleanly.");
            ExitCode::SUCCESS
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_standalone_run_and_check_modes() {
        assert!(matches!(
            parse_args(args(&["rose", "run", "-c", "config.json"])),
            Ok(Command::RunStandalone(p)) if p == *"config.json"
        ));
        assert!(matches!(
            parse_args(args(&["rose", "run", "-m", "standalone", "-c", "config.json"])),
            Ok(Command::RunStandalone(p)) if p == *"config.json"
        ));
        assert!(matches!(
            parse_args(args(&["rose", "check", "--mode=standalone", "-c", "config.json"])),
            Ok(Command::CheckStandalone(p)) if p == *"config.json"
        ));
        assert!(parse_args(args(&["rose", "run", "-m", "bogus", "-c", "config.json"])).is_err());
    }

    #[test]
    fn parses_upgrade_and_uninstall_commands() {
        assert!(matches!(
            parse_args(args(&["rose", "upgrade"])),
            Ok(Command::Upgrade(a)) if a.version.is_none() && !a.force
        ));
        assert!(matches!(
            parse_args(args(&[
                "rose",
                "upgrade",
                "-v",
                "v0.2.0",
                "--edition",
                "full",
                "--force"
            ])),
            Ok(Command::Upgrade(a))
                if a.version.as_deref() == Some("v0.2.0")
                    && a.edition.as_deref() == Some("full")
                    && a.force
        ));
        assert!(matches!(
            parse_args(args(&["rose", "uninstall"])),
            Ok(Command::Uninstall(a)) if a.install_dir.is_none()
        ));
        assert!(matches!(
            parse_args(args(&["rose", "uninstall", "-d", "/opt/Rose"])),
            Ok(Command::Uninstall(a)) if a.install_dir == Some(PathBuf::from("/opt/Rose"))
        ));
        // Unrelated run/check/agent flags must be rejected instead of silently ignored.
        assert!(parse_args(args(&["rose", "upgrade", "-c", "agent.json"])).is_err());
        assert!(parse_args(args(&["rose", "uninstall", "-m", "agent"])).is_err());
        assert!(parse_args(args(&["rose", "-c", "config.json", "upgrade"])).is_err());
    }

    #[test]
    fn hands_everything_after_bud_to_the_bud_command_line() {
        assert!(matches!(
            parse_args(args(&["rose", "bud", "keygen"])),
            Ok(Command::Bud(rest)) if rest == ["keygen"]
        ));
        // Options that `rose` itself knows (`-c`, `--help`) belong to the Bud tools here.
        assert!(matches!(
            parse_args(args(&["rose", "bud", "pubkey", "-c"])),
            Ok(Command::Bud(rest)) if rest == ["pubkey", "-c"]
        ));
        assert!(matches!(
            parse_args(args(&["rose", "bud"])),
            Ok(Command::Bud(rest)) if rest.is_empty()
        ));
        // `bud` is a subcommand only in first position.
        assert!(parse_args(args(&["rose", "run", "bud"])).is_err());
        assert!(parse_args(args(&["rose", "-c", "config.json", "bud"])).is_err());
    }

    #[cfg(feature = "agent")]
    #[test]
    fn parses_and_validates_agent_mode_and_example_config() {
        assert!(matches!(
            parse_args(args(&["rose", "run", "-m", "agent", "-c", "agent.json"])),
            Ok(Command::RunAgent(cli)) if cli.config == Some(PathBuf::from("agent.json"))
        ));
        assert!(matches!(
            parse_args(args(&["rose", "check", "-m", "agent", "-c", "agent.example.json"])),
            Ok(Command::CheckAgent(cli)) if cli.config == Some(PathBuf::from("agent.example.json"))
        ));
        // Agent flags without `-m agent` must fail cleanly.
        assert!(
            parse_args(args(&[
                "rose",
                "run",
                "-c",
                "config.json",
                "--panel",
                "wss://panel.example.com/ws"
            ]))
            .is_err()
        );

        let example_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("agent.example.json");
        let cli = AgentCliArgs {
            config: Some(example_path),
            panel: None,
            token: None,
            machine_id: None,
            snapshot_path: None,
            report_interval_secs: None,
            ca_cert_path: None,
            insecure_skip_verify: false,
        };
        let (agent_cfg, ws_cfg) = build_agent_from_cli(cli).unwrap();
        assert_eq!(agent_cfg.machine_id, "hk-01");
        rose_agent::WsPanelProvider::new(ws_cfg).unwrap();
    }

    #[cfg(not(feature = "agent"))]
    #[test]
    fn rejects_agent_mode_in_standalone_build() {
        let err = parse_args(args(&["rose", "run", "-m", "agent", "-c", "agent.json"]))
            .err()
            .expect("agent mode must fail in standalone-only build");
        assert!(err.contains("agent mode is not enabled"));
    }
}
