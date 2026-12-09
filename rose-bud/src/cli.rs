//! The command line of the Bud client: key generation and the local SOCKS5 server.
//!
//! The `bud-client` binary and the `rose bud` subcommand of the Rose server binary are
//! both thin wrappers around this module, so the two accept the same options.

use crate::protocol::MAX_PADDING;
use crate::socks5::{Socks5Options, serve_socks5};
use crate::{
    BudCipher, BudClient, BudClientConfig, CongestionControl, HopConfig, MAX_ACK_THRESHOLD,
    MIN_BRUTAL_RATE, PortSet, QuicPolicy, ServerKeys, ServerPublicKey, TunnelFailure, UserKey,
};
use rose_core::Endpoint;
use std::io::Write as _;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

/// Failed connection attempts are reported at most this often.
const REPORT_INTERVAL: Duration = Duration::from_secs(10);

const OPTIONS: &str = "\
Options:
  --listen ADDR:PORT      local SOCKS5 address (default 127.0.0.1:1080)
  --server HOST:PORTS     Bud server (UDP). PORTS is a port, or a list of ports and
                          ranges such as 443,20000-20063: the client then changes
                          between these ports, all of which the server must accept on
  --hop-interval TIME     with several ports: seconds on one port. 30 (default) means
                          24 to 36, drawn per change; 20-60 gives the range; off
                          changes port only when the one in use stops answering
  --hop-silence SECONDS   with several ports: leave a port that did not answer for this
                          long (default 2, at least 1; above the path's round-trip time)
  --server-key KEY        the server's public key (base64)
  --user-key KEY          this user's key (base64)
  --user-secret TEXT      derive this user's key from a high-entropy secret instead
                          (a UUID or random text of at least 16 bytes, not a password)
  --congestion NAME       bbr (default), cubic or brutal
  --up-mbps N             upload rate in Mbit/s; the Brutal send rate (required for brutal)
  --down-mbps N           download rate in Mbit/s, declared to the server for its Brutal
                          (both rates: at least 0.525)
  --quic POLICY           QUIC to port 443: auto, block or tunnel (default: server's advice)
  --no-zero-rtt           send nothing before the handshake completed
  --fast-open             answer SOCKS5 CONNECT before the server reported on the destination
  --cipher NAME           packet cipher: aes or chacha (default: by CPU support)
  --padding N             pad requests with up to N random bytes (default 0, at most 4096)
  --receive-window S,C    receive windows in MiB, per stream and for the connection:
                          what the server may have on its way to this client at once
                          (default 16,128, and 8,20 with --down-mbps)
  --ack-threshold N       let the server acknowledge once per N + 1 packets (1 to 100,
                          default 10; 1 is every second packet, as QUIC does unasked)

keygen prints a fresh server key pair and a fresh user key.
pubkey prints the public key that belongs to a server's private key.";

#[cfg(feature = "h3")]
const H3_OPTIONS: &str =
    "The HTTP/3 appearance, towards a server that has it (one port; --no-zero-rtt, --cipher
and the hop options say nothing there):
  --appearance NAME       stealth (default) or h3
  --auth-path PATH        the path of the request that authenticates, as the server has it
  --sni NAME              the server name asked for, and checked in the certificate
                          (default: the host of --server)
  --ca-cert FILE          check the server's certificate against the CA certificates in
                          this PEM file (default: the roots of the system, from
                          SSL_CERT_FILE or the usual places of Linux and the BSDs;
                          elsewhere this option or --cert-pin is needed)
  --cert-pin HEX          take exactly the certificate with this SHA-256 fingerprint
                          (64 hex digits, colons allowed: what `openssl x509 -noout
                          -fingerprint -sha256` prints, and the server at its start)
  --insecure              do not check the certificate (the tunnel still authenticates
                          the server by its key; what goes is that a party in the middle
                          cannot see that this is a tunnel)";

/// The options of the HTTP/3 appearance as the command line names them.
#[cfg(feature = "h3")]
#[derive(Default)]
struct H3Flags {
    auth_path: Option<String>,
    sni: Option<String>,
    ca_cert: Option<String>,
    cert_pin: Option<[u8; 32]>,
    insecure: bool,
}

/// Parses a certificate fingerprint: 64 hex digits, with or without colons between
/// the bytes.
#[cfg(feature = "h3")]
pub fn parse_cert_pin(text: &str) -> Result<[u8; 32], String> {
    let digits: Vec<u8> = text.bytes().filter(|b| *b != b':').collect();
    let nibble = |digit: u8| (digit as char).to_digit(16).map(|value| value as u8);
    let mut pin = [0u8; 32];
    if digits.len() != 64 {
        return Err(format!("{text}: expected the 64 hex digits of a SHA-256"));
    }
    for (byte, pair) in pin.iter_mut().zip(digits.chunks(2)) {
        match (nibble(pair[0]), nibble(pair[1])) {
            (Some(high), Some(low)) => *byte = high << 4 | low,
            _ => return Err(format!("{text}: expected the 64 hex digits of a SHA-256")),
        }
    }
    Ok(pin)
}

#[cfg(feature = "h3")]
impl H3Flags {
    fn any(&self) -> bool {
        self.auth_path.is_some()
            || self.sni.is_some()
            || self.ca_cert.is_some()
            || self.cert_pin.is_some()
            || self.insecure
    }

    /// The appearance these options describe, for a server at `host`.
    fn appearance(self, host: &str) -> Result<crate::ClientAppearance, String> {
        let auth_path = self.auth_path.ok_or("--appearance h3 needs --auth-path")?;
        let chosen = [
            self.ca_cert.is_some(),
            self.cert_pin.is_some(),
            self.insecure,
        ];
        if chosen.iter().filter(|chosen| **chosen).count() > 1 {
            return Err("--ca-cert, --cert-pin and --insecure exclude one another".into());
        }
        let verify = match (self.ca_cert, self.cert_pin, self.insecure) {
            (Some(file), _, _) => crate::H3Verify::CaFile(file.into()),
            (_, Some(pin), _) => crate::H3Verify::Pin(pin),
            (_, _, true) => crate::H3Verify::InsecureSkipVerify,
            _ => crate::H3Verify::SystemRoots,
        };
        let server_name = self.sni.unwrap_or_else(|| host.to_owned());
        Ok(crate::ClientAppearance::H3(crate::H3ClientConfig::new(
            server_name,
            verify,
            auth_path,
        )))
    }
}

/// The help text. `client`, `keygen` and `pubkey` are the three commands as the user
/// types them, for example `bud-client`, `bud-client keygen` and `bud-client pubkey`.
pub fn usage(client: &str, keygen: &str, pubkey: &str) -> String {
    let usage = format!(
        "Usage:\n  {client} --server HOST:PORT --server-key KEY (--user-key KEY | --user-secret TEXT) [options]\n  {keygen}\n  {pubkey} PRIVATE_KEY\n\n{OPTIONS}"
    );
    #[cfg(feature = "h3")]
    let usage = format!("{usage}\n\n{H3_OPTIONS}");
    usage
}

/// What [`parse_args`] made of a command line.
#[derive(Debug)]
pub enum Command {
    /// Print the help text.
    Help,
    /// Print fresh keys.
    Keygen,
    /// Print the public key of the server's private key given here.
    Pubkey(String),
    /// Run the local SOCKS5 server.
    Client(Box<ClientOptions>),
}

/// Everything the local SOCKS5 server needs to run.
#[derive(Debug)]
pub struct ClientOptions {
    /// The local SOCKS5 address, `ADDR:PORT`.
    pub listen: String,
    /// The connection to the Bud server.
    pub config: BudClientConfig,
    /// Behaviour of the SOCKS5 server.
    pub socks: Socks5Options,
}

/// Parses `HOST:PORTS`. The endpoint carries the first port listed.
fn parse_endpoint(text: &str) -> Result<(Endpoint, PortSet), String> {
    let (host, ports) = text
        .rsplit_once(':')
        .ok_or_else(|| format!("{text}: expected HOST:PORT"))?;
    let ports = PortSet::parse(ports).map_err(|e| format!("{text}: invalid port ({e})"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return Err(format!("{text}: empty host"));
    }
    Ok((Endpoint::new(host, ports.first()), ports))
}

/// Parses `--receive-window`: `STREAM,CONNECTION` in MiB, into bytes.
fn parse_windows(text: &str) -> Result<(u32, u32), String> {
    let mib = |part: &str| match part.trim().parse::<u32>() {
        Ok(mib @ 1..=2048) => Ok(mib << 20),
        _ => Err(format!(
            "--receive-window {text}: expected STREAM,CONNECTION in MiB, each between 1 and 2048"
        )),
    };
    let (stream, connection) = text
        .split_once(',')
        .ok_or_else(|| format!("--receive-window {text}: expected STREAM,CONNECTION in MiB"))?;
    let (stream, connection) = (mib(stream)?, mib(connection)?);
    if connection < stream {
        return Err(format!(
            "--receive-window {text}: the connection's window is below the stream's"
        ));
    }
    Ok((stream, connection))
}

/// The shortest time on one port the command line accepts.
const MIN_HOP_INTERVAL: f64 = 5.0;

/// Parses `--hop-interval`: `SECONDS` (20 % either way), `MIN-MAX` or `off`.
fn parse_hop_interval(text: &str) -> Result<Option<(Duration, Duration)>, String> {
    if text.eq_ignore_ascii_case("off") {
        return Ok(None);
    }
    let seconds = |part: &str| -> Result<f64, String> {
        match part.trim().parse::<f64>() {
            Ok(seconds) if seconds.is_finite() && seconds >= MIN_HOP_INTERVAL => Ok(seconds),
            Ok(seconds) if seconds.is_finite() && seconds >= 0.0 => Err(format!(
                "--hop-interval {text}: at least {MIN_HOP_INTERVAL} seconds"
            )),
            _ => Err(format!(
                "--hop-interval {text}: expected SECONDS, MIN-MAX or off"
            )),
        }
    };
    let (low, high) = match text.split_once('-') {
        Some((low, high)) => (seconds(low)?, seconds(high)?),
        None => {
            let middle = seconds(text)?;
            ((middle * 0.8).max(MIN_HOP_INTERVAL), middle * 1.2)
        }
    };
    if low > high {
        return Err(format!(
            "--hop-interval {text}: the range ends before it starts"
        ));
    }
    let duration = |seconds: f64| {
        Duration::try_from_secs_f64(seconds)
            .map_err(|_| format!("--hop-interval {text}: out of range"))
    };
    Ok(Some((duration(low)?, duration(high)?)))
}

/// Parses `--hop-silence`.
fn parse_hop_silence(text: &str) -> Result<Duration, String> {
    match text.parse::<f64>() {
        Ok(seconds) if seconds.is_finite() && seconds >= 1.0 => {
            Duration::try_from_secs_f64(seconds)
                .map_err(|_| format!("--hop-silence {text}: out of range"))
        }
        Ok(seconds) if seconds.is_finite() && seconds >= 0.0 => {
            Err(format!("--hop-silence {text}: at least 1 second"))
        }
        _ => Err(format!(
            "--hop-silence {text}: expected a number of seconds"
        )),
    }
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

/// Parses the arguments after the program name.
///
/// No arguments or a help flag (anywhere an option may stand) give [`Command::Help`],
/// `keygen` gives [`Command::Keygen`], `pubkey KEY` gives [`Command::Pubkey`], and
/// everything else is read as the options of the SOCKS5 client, optionally introduced
/// by the word `run` or `client`.
pub fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Command, String> {
    let mut args = args.into_iter().peekable();
    match args.peek().map(String::as_str) {
        None | Some("-h" | "--help" | "help") => return Ok(Command::Help),
        Some("keygen") => {
            args.next();
            return match args.next() {
                None => Ok(Command::Keygen),
                Some(extra) => Err(format!("keygen takes no arguments (got {extra})")),
            };
        }
        Some("pubkey") => {
            args.next();
            return match (args.next(), args.next()) {
                (Some(key), None) => Ok(Command::Pubkey(key)),
                _ => Err("pubkey takes one argument, the server's private key".into()),
            };
        }
        Some("run" | "client") => {
            args.next();
        }
        Some(_) => {}
    }
    Ok(match parse_client_options(args)? {
        Some(options) => Command::Client(Box::new(options)),
        None => Command::Help,
    })
}

/// `None` when a help flag stands among the options.
fn parse_client_options(
    mut args: impl Iterator<Item = String>,
) -> Result<Option<ClientOptions>, String> {
    let (mut listen, mut server, mut server_key, mut user_key) =
        ("127.0.0.1:1080".to_string(), None, None, None);
    let (mut congestion, mut up, mut down, mut quic) = (CongestionControl::default(), 0, 0, None);
    let (mut zero_rtt, mut cipher, mut padding) = (true, None, 0u16);
    let (mut hop_interval, mut hop_silence) = (None, None);
    let (mut windows, mut ack_threshold) = (None, None);
    let mut appearance = None::<String>;
    #[cfg(feature = "h3")]
    let mut h3 = H3Flags::default();
    let mut socks = Socks5Options::default();
    while let Some(flag) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "-h" | "--help" => return Ok(None),
            "--listen" => listen = value()?,
            "--server" => server = Some(parse_endpoint(&value()?)?),
            "--hop-interval" => hop_interval = Some(parse_hop_interval(&value()?)?),
            "--hop-silence" => hop_silence = Some(parse_hop_silence(&value()?)?),
            "--server-key" => {
                server_key = Some(
                    ServerPublicKey::from_base64(&value()?)
                        .map_err(|_| "--server-key: invalid key".to_string())?,
                )
            }
            "--user-key" => {
                user_key = Some(
                    UserKey::from_base64(&value()?)
                        .map_err(|_| "--user-key: invalid key".to_string())?,
                )
            }
            "--user-secret" => {
                user_key = Some(
                    UserKey::from_secret(&value()?).map_err(|e| format!("--user-secret: {e}"))?,
                )
            }
            "--congestion" => {
                congestion = value()?
                    .to_ascii_lowercase()
                    .parse()
                    .map_err(|e| format!("--congestion: {e}"))?
            }
            "--up-mbps" => up = parse_rate(&value()?)?,
            "--down-mbps" => down = parse_rate(&value()?)?,
            "--quic" => {
                quic = Some(
                    value()?
                        .to_ascii_lowercase()
                        .parse::<QuicPolicy>()
                        .map_err(|e| format!("--quic: {e}"))?,
                )
            }
            "--no-zero-rtt" => zero_rtt = false,
            "--fast-open" => socks.fast_open = true,
            "--cipher" => {
                cipher = Some(match value()?.to_ascii_lowercase().as_str() {
                    "aes" => BudCipher::Aes128Gcm,
                    "chacha" => BudCipher::ChaCha20Poly1305,
                    other => return Err(format!("{other}: cipher must be aes or chacha")),
                })
            }
            "--padding" => {
                padding = value()?
                    .parse()
                    .map_err(|_| "--padding: expected a number".to_string())?;
                if u64::from(padding) > MAX_PADDING {
                    return Err(format!("--padding: at most {MAX_PADDING}"));
                }
            }
            "--appearance" => appearance = Some(value()?.to_ascii_lowercase()),
            #[cfg(feature = "h3")]
            "--auth-path" => h3.auth_path = Some(value()?),
            #[cfg(feature = "h3")]
            "--sni" => h3.sni = Some(value()?),
            #[cfg(feature = "h3")]
            "--ca-cert" => h3.ca_cert = Some(value()?),
            #[cfg(feature = "h3")]
            "--cert-pin" => {
                h3.cert_pin =
                    Some(parse_cert_pin(&value()?).map_err(|e| format!("--cert-pin {e}"))?)
            }
            #[cfg(feature = "h3")]
            "--insecure" => h3.insecure = true,
            "--receive-window" => windows = Some(parse_windows(&value()?)?),
            "--ack-threshold" => {
                ack_threshold = match value()?.parse::<u32>() {
                    Ok(threshold @ 1..=MAX_ACK_THRESHOLD) => Some(threshold),
                    _ => return Err(format!("--ack-threshold: 1 to {MAX_ACK_THRESHOLD}")),
                }
            }
            other => return Err(format!("unknown option {other}")),
        }
    }
    let (server, ports) = server.ok_or("--server is required")?;
    let server_key = server_key.ok_or("--server-key is required")?;
    let user_key = user_key.ok_or("--user-key or --user-secret is required")?;
    let appearance = match appearance.as_deref() {
        None | Some("stealth") => {
            #[cfg(feature = "h3")]
            if h3.any() {
                return Err(
                    "--auth-path, --sni, --ca-cert, --cert-pin and --insecure belong to \
                     --appearance h3"
                        .into(),
                );
            }
            crate::ClientAppearance::Stealth
        }
        #[cfg(feature = "h3")]
        Some("h3") => {
            if ports.len() > 1 {
                return Err("--appearance h3 stays on one port: one port in --server".into());
            }
            h3.appearance(&server.host)?
        }
        #[cfg(not(feature = "h3"))]
        Some("h3") => {
            return Err("--appearance h3: this build is without the HTTP/3 appearance".into());
        }
        Some(other) => return Err(format!("{other}: appearance must be stealth or h3")),
    };
    let mut config = BudClientConfig::new(server, server_key, user_key)
        .with_appearance(appearance)
        .with_congestion(congestion)
        .with_rates(up, down)
        .with_zero_rtt(zero_rtt);
    config.quic = quic;
    config.request_padding = padding;
    if let Some((stream, connection)) = windows {
        config.transport.stream_receive_window = stream;
        config.transport.receive_window = connection;
        config.transport.cap_windows_for_declared_rates = false;
    }
    if ack_threshold.is_some() {
        config.transport.ack_eliciting_threshold = ack_threshold;
    }
    if ports.len() > 1 {
        let mut hop = HopConfig::new(ports);
        if let Some(interval) = hop_interval {
            hop.interval = interval;
        }
        if let Some(silence) = hop_silence {
            hop.silence = Some(silence);
        }
        config.hop = Some(hop);
    } else if hop_interval.is_some() || hop_silence.is_some() {
        return Err(
            "--hop-interval and --hop-silence need several ports in --server \
             (HOST:443,20000-20063)"
                .into(),
        );
    }
    if let Some(cipher) = cipher {
        config.cipher = cipher;
    }
    if config.congestion == CongestionControl::Brutal && config.up_rate == 0 {
        return Err("--congestion brutal needs --up-mbps".into());
    }
    config.validate().map_err(|e| e.to_string())?;
    Ok(Some(ClientOptions {
        listen,
        config,
        socks,
    }))
}

/// A fresh server key pair and a fresh user key, as the three lines `keygen` prints.
pub fn keygen() -> String {
    let keys = ServerKeys::generate();
    format!(
        "server-private-key: {}\nserver-public-key:  {}\nuser-key:           {}\n",
        keys.secret_base64(),
        keys.public_key().to_base64(),
        UserKey::generate().to_base64()
    )
}

/// The public key that belongs to a server's private key, as the line `pubkey` prints.
pub fn pubkey(private_key: &str) -> Result<String, String> {
    let keys = ServerKeys::from_base64(private_key.trim())
        .map_err(|_| "pubkey: invalid private key".to_string())?;
    Ok(format!("{}\n", keys.public_key().to_base64()))
}

/// The line that tells the operator about an outer connection that could not be
/// established. `suppressed` is the number of failures since the last line that were
/// not reported.
/// `h3` says that the connection has the HTTP/3 appearance, where a server that is
/// reached answers.
fn failure_line(name: &str, failure: &TunnelFailure, suppressed: u64, h3: bool) -> String {
    let mut line = match (failure.lost, failure.server) {
        (true, Some(server)) => format!("{name}: lost the connection to the server at {server}: "),
        (true, None) => format!("{name}: lost the connection to the server: "),
        (false, Some(server)) => format!("{name}: no connection to the server at {server}: "),
        (false, None) => format!("{name}: no connection to the server: "),
    };
    line.push_str(&failure.reason);
    if failure.timed_out && failure.ports > 1 {
        line.push_str(&format!(" on any of the {} ports tried", failure.ports));
    }
    if failure.timed_out && h3 {
        line.push_str(" (nothing answered: check that UDP reaches the server on that port)");
    } else if failure.timed_out {
        // A Bud server does not answer what it cannot verify, so a timeout is all
        // there is to see of every one of these.
        line.push_str(
            " (the server did not answer: check --server-key, the user key, that the \
             clocks of both ends agree within 120 s, and that UDP reaches the server)",
        );
    }
    if suppressed > 0 {
        line.push_str(&format!(" [{suppressed} more since the last report]"));
    }
    line
}

/// Reports outer connections that could not be established, and established ones that
/// broke, on standard error, at most once per [`REPORT_INTERVAL`]. Without this a wrong key shows as nothing but SOCKS5
/// clients that are refused one by one.
fn report_failures(name: &str, client: &BudClient, h3: bool) {
    let name = name.to_owned();
    let mut failures = client.failures();
    tokio::spawn(async move {
        let mut last = None::<Instant>;
        let mut suppressed = 0;
        while failures.changed().await.is_ok() {
            let Some(failure) = failures.borrow_and_update().clone() else {
                continue;
            };
            if last.is_some_and(|at| at.elapsed() < REPORT_INTERVAL) {
                suppressed += 1;
                continue;
            }
            // Not `eprintln!`, which panics when standard error went away.
            let line = failure_line(&name, &failure, suppressed, h3);
            let _ = writeln!(std::io::stderr(), "{line}");
            last = Some(Instant::now());
            suppressed = 0;
        }
    });
}

/// Runs the local SOCKS5 server. It only returns when the configuration is unusable
/// or the listener cannot be bound: errors of single connections, of the tunnel and of
/// accepting are survived.
///
/// Once the listener is bound, the line `<name>: SOCKS5 listening on <address>` goes to
/// standard error; with port 0 in [`ClientOptions::listen`] this is how the caller
/// learns the port. Outer connections that cannot be established are reported there
/// too.
pub async fn run_client(name: &str, options: ClientOptions) -> Result<(), String> {
    let h3 = options.config.appearance != crate::ClientAppearance::Stealth;
    let client = BudClient::new(options.config).map_err(|e| e.to_string())?;
    let listener = TcpListener::bind(&options.listen)
        .await
        .map_err(|e| format!("{}: {e}", options.listen))?;
    let local = listener.local_addr().map_err(|e| e.to_string())?;
    // Not `eprintln!`, which panics when stderr is closed.
    let _ = writeln!(std::io::stderr(), "{name}: SOCKS5 listening on {local}");
    report_failures(name, &client, h3);
    serve_socks5(client, listener, options.socks)
        .await
        .map_err(|e| e.to_string())
}

#[cfg(test)]
#[path = "../tests/unit/cli.rs"]
mod tests;
