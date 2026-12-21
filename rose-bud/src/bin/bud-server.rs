//! `bud-server`: a standalone Bud proxy server with direct outbound connections.

use rose_bud::rose_core::Endpoint;
use rose_bud::{
    BudServer, BudServerConfig, BudUser, CongestionControl, MAX_ACK_THRESHOLD, MIN_BRUTAL_RATE,
    PortSet, QuicPolicy, ServerKeys, UserKey,
};
use std::process::ExitCode;

const USAGE: &str = "\
Usage:
  bud-server --key PRIVATE_KEY (--user NAME:KEY | --user-secret NAME:TEXT)... [options]
  bud-server keygen
  bud-server pubkey PRIVATE_KEY

Options:
  --listen ADDR:PORTS       UDP address to listen on (default 0.0.0.0:443; wrap IPv6
                            addresses in brackets, e.g. [::]:443). PORTS is a port, or
                            a list of ports and ranges such as 443,20000-20063 (at most
                            1024 ports) for clients that change port
  --key PRIVATE_KEY         the server's private key (base64, from `bud-server keygen`)
  --user NAME:KEY           a user and its key (base64); may be repeated
  --user-secret NAME:TEXT   a user whose key is derived from a high-entropy secret (a
                            UUID or random text of at least 16 bytes, not a password)
  --congestion NAME         bbr (default), cubic or brutal (send at the rate each client
                            declares; clients that declare none get bbr)
  --max-send-mbps N         cap of the Brutal rate of any connection, in Mbit/s (0: no cap,
                            otherwise at least 0.525); without effect unless --congestion
                            is brutal
  --recv-mbps N             the server's receive rate announced to clients, in Mbit/s
                            (at least 0.525)
  --quic-advice POLICY      advice to clients on QUIC to port 443: auto, block or tunnel
  --ack-threshold N         let clients acknowledge once per N + 1 packets (1 to 100,
                            default 10; 1 is every second packet, as QUIC does unasked)
  --no-udp                  do not relay UDP
  --no-zero-rtt             do not accept requests in the first flight";

#[cfg(feature = "h3")]
const H3_USAGE: &str =
    "The HTTP/3 appearance: a web server with a certificate on one UDP port, and the tunnel
for whoever authenticates (--no-zero-rtt says nothing there):
  --appearance NAME         stealth (default) or h3
  --cert FILE               the certificate chain (PEM)
  --cert-key FILE           its private key (PEM)
  --site DIR                the web site everybody gets: a directory with an index.html,
                            read into memory at the start (at most 1024 files of at most
                            16 MiB, 32 MiB in all)
  --auth-path PATH          the path clients post their authentication to: begins with a
                            slash, known to the users only
  --sni NAME                answer only clients that ask for this server name; may be
                            repeated (default: any name)
  --no-tcp-fallback         do not serve the site over HTTPS on the TCP port of the same
                            number (for when a web server has that port)";

/// The options of the HTTP/3 appearance as the command line names them.
#[cfg(feature = "h3")]
#[derive(Default)]
struct H3Flags {
    cert: Option<String>,
    cert_key: Option<String>,
    site: Option<String>,
    auth_path: Option<String>,
    sni: Vec<String>,
    no_tcp_fallback: bool,
}

#[cfg(feature = "h3")]
impl H3Flags {
    fn any(&self) -> bool {
        self.cert.is_some()
            || self.cert_key.is_some()
            || self.site.is_some()
            || self.auth_path.is_some()
            || !self.sni.is_empty()
            || self.no_tcp_fallback
    }

    fn appearance(self) -> Result<rose_bud::ServerAppearance, String> {
        let cert = self.cert.ok_or("--appearance h3 needs --cert")?;
        let key = self.cert_key.ok_or("--appearance h3 needs --cert-key")?;
        let site = self.site.ok_or("--appearance h3 needs --site")?;
        let auth_path = self.auth_path.ok_or("--appearance h3 needs --auth-path")?;
        let tls = rose_bud::rose_core::TlsConfig::from_pem_files(&cert, &key)
            .map_err(|e| format!("--cert {cert}, --cert-key {key}: {e}"))?
            .with_server_names(self.sni);
        let mut h3 = rose_bud::H3ServerConfig::new(tls, site, auth_path);
        h3.tcp_fallback = !self.no_tcp_fallback;
        Ok(rose_bud::ServerAppearance::H3(h3))
    }
}

fn usage() -> String {
    #[cfg(feature = "h3")]
    return format!("{USAGE}\n\n{H3_USAGE}");
    #[cfg(not(feature = "h3"))]
    USAGE.to_owned()
}

/// Parses `ADDR:PORTS` (or `[ADDR]:PORTS` for IPv6). The endpoint carries the first
/// port listed; the set is `None` for a single port. Port 0 on its own lets the system
/// pick one.
fn parse_endpoint(text: &str) -> Result<(Endpoint, Option<PortSet>), String> {
    let (host, ports) = if let Some(rest) = text.strip_prefix('[') {
        let (host, ports) = rest
            .split_once("]:")
            .ok_or_else(|| format!("{text}: expected [ADDR]:PORTS"))?;
        if host.is_empty() || host.contains('[') || host.contains(']') {
            return Err(format!("{text}: invalid bracketed address"));
        }
        (host, ports)
    } else {
        let (host, ports) = text
            .rsplit_once(':')
            .ok_or_else(|| format!("{text}: expected ADDR:PORTS"))?;
        if host.is_empty() || host.contains(':') || host.contains('[') || host.contains(']') {
            return Err(format!(
                "{text}: expected ADDR:PORTS (wrap IPv6 addresses in brackets, e.g. [::]:443)"
            ));
        }
        (host, ports)
    };
    if ports.trim() == "0" {
        return Ok((Endpoint::new(host, 0), None));
    }
    let ports = PortSet::parse(ports).map_err(|e| format!("{text}: invalid port ({e})"))?;
    let endpoint = Endpoint::new(host, ports.first());
    Ok((endpoint, (ports.len() > 1).then_some(ports)))
}

/// Parses a rate in Mbit/s into bytes per second. Zero stands for "not set"; anything
/// else below the lowest rate Brutal paces at is refused.
/// The highest rate an option takes, in Mbit/s: far above any path, far below where
/// the number stops fitting what carries it.
const MAX_RATE_MBPS: f64 = 1_000_000.0;

fn parse_rate(text: &str) -> Result<u64, String> {
    let mbps: f64 = text
        .parse()
        .map_err(|_| format!("{text}: expected a rate in Mbit/s"))?;
    if !(mbps.is_finite() && mbps >= 0.0) {
        return Err(format!("{text}: expected a rate in Mbit/s"));
    }
    if mbps > MAX_RATE_MBPS {
        return Err(format!(
            "{text}: the highest rate is {MAX_RATE_MBPS} Mbit/s"
        ));
    }
    let rate = (mbps * 125_000.0) as u64;
    if mbps > 0.0 && rate < MIN_BRUTAL_RATE {
        return Err(format!(
            "{text}: the lowest rate is 0.525 Mbit/s ({MIN_BRUTAL_RATE} bytes per second)"
        ));
    }
    Ok(rate)
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<BudServerConfig, String> {
    let (mut listen, mut hop_ports) = (Endpoint::new("0.0.0.0", 443), None);
    let (mut keys, mut users) = (None, Vec::new());
    let (mut congestion, mut max_send, mut recv) = (CongestionControl::default(), None, 0);
    let (mut udp, mut zero_rtt, mut advice) = (true, true, QuicPolicy::Auto);
    let mut ack_threshold = None;
    let mut appearance = None::<String>;
    #[cfg(feature = "h3")]
    let mut h3 = H3Flags::default();
    while let Some(flag) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--listen" => (listen, hop_ports) = parse_endpoint(&value()?)?,
            "--key" => {
                keys = Some(
                    ServerKeys::from_base64(&value()?)
                        .map_err(|_| "--key: invalid key".to_string())?,
                )
            }
            "--user" | "--user-secret" => {
                let value = value()?;
                let (name, secret) = value
                    .split_once(':')
                    .ok_or_else(|| format!("{flag}: expected NAME:VALUE"))?;
                if name.is_empty() || secret.is_empty() {
                    return Err(format!("{flag}: neither NAME nor VALUE may be empty"));
                }
                let key = if flag == "--user" {
                    UserKey::from_base64(secret).map_err(|_| format!("{flag}: invalid key"))?
                } else {
                    UserKey::from_secret(secret).map_err(|e| format!("{flag}: {e}"))?
                };
                users.push(BudUser::new(name, key));
            }
            "--congestion" => {
                congestion = value()?
                    .to_ascii_lowercase()
                    .parse()
                    .map_err(|e| format!("--congestion: {e}"))?
            }
            "--max-send-mbps" => max_send = Some(parse_rate(&value()?)?).filter(|rate| *rate > 0),
            "--recv-mbps" => recv = parse_rate(&value()?)?,
            "--quic-advice" => {
                advice = value()?
                    .to_ascii_lowercase()
                    .parse()
                    .map_err(|e| format!("--quic-advice: {e}"))?
            }
            "--ack-threshold" => {
                ack_threshold = match value()?.parse::<u32>() {
                    Ok(threshold @ 1..=MAX_ACK_THRESHOLD) => Some(threshold),
                    _ => return Err(format!("--ack-threshold: 1 to {MAX_ACK_THRESHOLD}")),
                }
            }
            "--no-udp" => udp = false,
            "--no-zero-rtt" => zero_rtt = false,
            "--appearance" => appearance = Some(value()?.to_ascii_lowercase()),
            #[cfg(feature = "h3")]
            "--cert" => h3.cert = Some(value()?),
            #[cfg(feature = "h3")]
            "--cert-key" => h3.cert_key = Some(value()?),
            #[cfg(feature = "h3")]
            "--site" => h3.site = Some(value()?),
            #[cfg(feature = "h3")]
            "--auth-path" => h3.auth_path = Some(value()?),
            #[cfg(feature = "h3")]
            "--sni" => h3.sni.push(value()?),
            #[cfg(feature = "h3")]
            "--no-tcp-fallback" => h3.no_tcp_fallback = true,
            other => return Err(format!("unknown option {other}")),
        }
    }
    let keys = keys.ok_or("--key is required")?;
    if users.is_empty() {
        return Err("at least one --user or --user-secret is required".into());
    }
    if max_send.is_some() && congestion != CongestionControl::Brutal {
        eprintln!(
            "bud-server: warning: --max-send-mbps has no effect with --congestion {congestion}"
        );
    }
    let appearance = match appearance.as_deref() {
        None | Some("stealth") => {
            #[cfg(feature = "h3")]
            if h3.any() {
                return Err(
                    "--cert, --cert-key, --site, --auth-path, --sni and --no-tcp-fallback \
                     belong to --appearance h3"
                        .into(),
                );
            }
            rose_bud::ServerAppearance::Stealth
        }
        #[cfg(feature = "h3")]
        Some("h3") => {
            if hop_ports.is_some() {
                return Err("--appearance h3 listens on one port: one port in --listen".into());
            }
            h3.appearance()?
        }
        #[cfg(not(feature = "h3"))]
        Some("h3") => {
            return Err("--appearance h3: this build is without the HTTP/3 appearance".into());
        }
        Some(other) => return Err(format!("{other}: appearance must be stealth or h3")),
    };
    let mut config = BudServerConfig::new(listen, keys, users)
        .with_appearance(appearance)
        .with_hop_ports(hop_ports)
        .with_congestion(congestion)
        .with_max_send_rate(max_send)
        .with_recv_rate(recv)
        .with_udp_enabled(udp)
        .with_accept_zero_rtt(zero_rtt)
        .with_quic_advice(advice);
    if ack_threshold.is_some() {
        config.transport.ack_eliciting_threshold = ack_threshold;
    }
    Ok(config)
}

async fn run(config: BudServerConfig) -> Result<(), String> {
    #[cfg(feature = "h3")]
    let pin = match &config.appearance {
        rose_bud::ServerAppearance::H3(h3) => h3.tls.certificate_chain.first().map(|leaf| {
            rose_bud::rose_core::quic::certificate_pin(leaf)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        }),
        rose_bud::ServerAppearance::Stealth => None,
    };
    let server = BudServer::new(config).map_err(|e| e.to_string())?;
    let listener = server.bind().await.map_err(|e| e.to_string())?;
    #[cfg(feature = "h3")]
    if let Some(pin) = pin {
        eprintln!("bud-server: HTTP/3 appearance, certificate pin {pin}");
        if let Some(tcp) = listener.tcp_local_addr() {
            eprintln!("bud-server: HTTPS fallback listening on {tcp} (TCP)");
        }
    }
    match listener.stats().ports {
        1 => eprintln!("bud-server: listening on {}", listener.local_addr()),
        ports => eprintln!(
            "bud-server: listening on {} and {} more ports",
            listener.local_addr(),
            ports - 1
        ),
    }
    // On SIGINT and SIGTERM every connection is closed with a CONNECTION_CLOSE, so that
    // clients open a new one at once instead of sending into the void until they give
    // the old one up.
    server
        .serve_listener_until(listener, shutdown_signal())
        .await
        .map_err(|e| e.to_string())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate()).ok();
        let terminated = async {
            match &mut terminate {
                Some(terminate) => {
                    terminate.recv().await;
                }
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = terminated => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// `bud-server keygen` and `bud-server pubkey KEY`.
fn key_tools() -> ExitCode {
    use rose_bud::cli;
    match cli::parse_args(std::env::args().skip(1)) {
        Ok(cli::Command::Keygen) => print!("{}", cli::keygen()),
        Ok(cli::Command::Pubkey(key)) => match cli::pubkey(&key) {
            Ok(line) => print!("{line}"),
            Err(error) => {
                eprintln!("bud-server: {error}");
                return ExitCode::from(2);
            }
        },
        Ok(cli::Command::Help) => println!("{}", usage()),
        Err(error) => {
            eprintln!("bud-server: {error}");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args = std::env::args().skip(1);
    if std::env::args()
        .nth(1)
        .is_none_or(|arg| matches!(arg.as_str(), "-h" | "--help" | "help"))
    {
        println!("{}", usage());
        return ExitCode::SUCCESS;
    }
    if std::env::args()
        .nth(1)
        .is_some_and(|arg| matches!(arg.as_str(), "keygen" | "pubkey"))
    {
        return key_tools();
    }
    let config = match parse(args) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("bud-server: {error}\n\n{}", usage());
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("bud-server: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("bud-server: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_endpoint_accepts_valid_addresses_and_ports() {
        let (ep, set) = parse_endpoint("0.0.0.0:443").unwrap();
        assert_eq!(ep, Endpoint::new("0.0.0.0", 443));
        assert_eq!(set, None);

        let (ep, set) = parse_endpoint("example.com:8443").unwrap();
        assert_eq!(ep, Endpoint::new("example.com", 8443));
        assert_eq!(set, None);

        let (ep, set) = parse_endpoint("[::]:443").unwrap();
        assert_eq!(ep, Endpoint::new("::", 443));
        assert_eq!(set, None);

        let (ep, set) = parse_endpoint("[::1]:443,8443").unwrap();
        assert_eq!(ep, Endpoint::new("::1", 443));
        let set = set.expect("multi-port set");
        assert_eq!(set.first(), 443);
        assert_eq!(set.len(), 2);

        let (ep, set) = parse_endpoint("0.0.0.0:20000-20063").unwrap();
        assert_eq!(ep, Endpoint::new("0.0.0.0", 20000));
        let set = set.expect("port range set");
        assert_eq!(set.first(), 20000);
        assert_eq!(set.len(), 64);

        let (ep, set) = parse_endpoint("[::1]:0").unwrap();
        assert_eq!(ep, Endpoint::new("::1", 0));
        assert_eq!(set, None);

        let (ep, set) = parse_endpoint("127.0.0.1:0").unwrap();
        assert_eq!(ep, Endpoint::new("127.0.0.1", 0));
        assert_eq!(set, None);

        // Keep bracket grammar separate from address parsing (bracketed host/IPv4/scoped IPv6).
        let (ep, set) = parse_endpoint("[localhost]:443").unwrap();
        assert_eq!(ep, Endpoint::new("localhost", 443));
        assert_eq!(set, None);

        let (ep, set) = parse_endpoint("[127.0.0.1]:443").unwrap();
        assert_eq!(ep, Endpoint::new("127.0.0.1", 443));
        assert_eq!(set, None);

        let (ep, set) = parse_endpoint("[fe80::1%eth0]:443").unwrap();
        assert_eq!(ep, Endpoint::new("fe80::1%eth0", 443));
        assert_eq!(set, None);
    }

    #[test]
    fn parse_endpoint_rejects_bare_ipv6_and_malformed_inputs() {
        for bad in [
            "",
            ":443",
            "[]:443",
            "::1",
            "::1:443",
            "2001:db8::1:443",
            "[[::1]]:443",
            "[::1:443",
            "127.0.0.1]:443",
            "127.0.0.1[:443",
            "[::1]extra:443",
            "[::1]:",
            "[::1]:443]:8443",
            "0.0.0.0:abc",
            "[::1]:0,443",
            "[::1]:70000",
            "[::1]:443-442",
        ] {
            assert!(
                parse_endpoint(bad).is_err(),
                "expected parse_endpoint({bad:?}) to fail"
            );
        }
    }

    #[test]
    fn parse_cli_preserves_ipv6_listen_and_h3_single_port_rule() {
        let key = ServerKeys::generate().secret_base64();
        let user = format!("alice:{}", UserKey::generate().to_base64());

        let cfg = parse(
            ["--listen", "[::1]:443,8443", "--key", &key, "--user", &user]
                .into_iter()
                .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(cfg.listen, Endpoint::new("::1", 443));
        assert_eq!(cfg.hop_ports.as_ref().map(PortSet::len), Some(2));

        let err = parse(
            ["--listen", "::1", "--key", &key, "--user", &user]
                .into_iter()
                .map(str::to_owned),
        )
        .unwrap_err();
        assert!(err.contains("brackets"), "unexpected error: {err}");

        #[cfg(feature = "h3")]
        {
            let err = parse(
                [
                    "--listen",
                    "[::1]:443,8443",
                    "--key",
                    &key,
                    "--user",
                    &user,
                    "--appearance",
                    "h3",
                ]
                .into_iter()
                .map(str::to_owned),
            )
            .unwrap_err();
            assert!(
                err.contains("one port"),
                "expected H3 single-port error, got: {err}"
            );
        }
    }
}
