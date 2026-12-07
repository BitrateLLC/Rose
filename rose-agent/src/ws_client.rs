//! 100% pure-Rust RFC 6455 WebSocket client (`ws://` and `wss://`) implementing
//! [`ControlPlane`] with cancel-safe incremental framing, Bearer token auth,
//! Ping/Pong dead-connection detection, graceful outbound draining, and
//! exponential-backoff reconnection.

use crate::error::{Error, Result};
use crate::protocol::{parse_control_event, AgentMessage};
use crate::traits::{ControlEvent, ControlPlane};
use base64ct::{Base64, Encoding};
use rose_core::BoxFuture;
use rose_runtime::ShutdownSignal;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;
const MAX_HTTP_HEADER_LEN: usize = 16 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const PING_INTERVAL: Duration = Duration::from_secs(25);
const MAX_HELD_BEFORE_HELLO: usize = 256;

/// Configuration for [`WsPanelProvider`].
#[derive(Clone, Debug)]
pub struct WsPanelConfig {
    /// WebSocket URL (`ws://host:port/path` or `wss://host:port/path`).
    ///
    /// Note: `wss://` uses `rose-core`'s 100% pure-Rust TLS 1.3 `CryptoProvider`.
    pub url: String,
    /// Shared authentication token sent in `Authorization: Bearer <token>`.
    pub token: String,
    /// Unique identifier for this Rose server machine.
    pub machine_id: String,
    /// Optional custom PEM CA bundle path for `wss://` certificate verification.
    pub ca_cert_path: Option<String>,
    /// Skip TLS server certificate verification (for self-signed dev panels only).
    pub insecure_skip_verify: bool,
    /// Initial reconnect backoff (doubles up to `max_reconnect_delay`).
    pub initial_reconnect_delay: Duration,
    /// Maximum reconnect backoff.
    pub max_reconnect_delay: Duration,
    /// Interval between client Ping frames; missing Pong for a full interval triggers reconnect.
    pub ping_interval: Duration,
}

impl WsPanelConfig {
    pub fn new(
        url: impl Into<String>,
        token: impl Into<String>,
        machine_id: impl Into<String>,
    ) -> Self {
        Self {
            url: url.into(),
            token: token.into(),
            machine_id: machine_id.into(),
            ca_cert_path: None,
            insecure_skip_verify: false,
            initial_reconnect_delay: Duration::from_secs(1),
            max_reconnect_delay: Duration::from_secs(30),
            ping_interval: PING_INTERVAL,
        }
    }
}

/// Pluggable [`ControlPlane`] provider connecting outbound to a Rose Panel over `ws://` or `wss://`.
pub struct WsPanelProvider {
    config: WsPanelConfig,
}

impl WsPanelProvider {
    pub fn new(config: WsPanelConfig) -> Result<Self> {
        let parsed = ParsedWsUrl::parse(&config.url)?;
        if config.machine_id.trim().is_empty() {
            return Err(Error::Config("machine_id must not be empty".into()));
        }
        if config.token.trim().is_empty() {
            return Err(Error::Config("token must not be empty".into()));
        }
        // These values are interpolated verbatim into the HTTP upgrade request; reject
        // anything that could inject extra header lines or break the request line.
        for (field, value) in [
            ("token", config.token.as_str()),
            ("machine_id", config.machine_id.as_str()),
        ] {
            if value.chars().any(char::is_control) {
                return Err(Error::Config(format!("{field} must not contain control characters")));
            }
        }
        if parsed
            .path_and_query
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(Error::Config(
                "panel URL path must not contain whitespace or control characters".into(),
            ));
        }
        if parsed.use_tls && !config.insecure_skip_verify {
            if let Some(ca_path) = config.ca_cert_path.as_deref() {
                // Validate explicit custom CA bundle eagerly (so `rose check -m agent` catches bad PEMs).
                let _ = build_tls_client_config(Some(ca_path), false)?;
            } else {
                #[cfg(unix)]
                {
                    let _ = build_tls_client_config(None, false)?;
                }
            }
        } else if !parsed.use_tls && !is_loopback_host(&parsed.host) {
            eprintln!(
                "rose-agent: WARNING: panel_url '{}' uses plaintext ws:// over a non-loopback host; Bearer token, user credentials, and node configs will be transmitted unencrypted. Use wss:// in production.",
                config.url
            );
        } else if parsed.use_tls && config.insecure_skip_verify && !is_loopback_host(&parsed.host) {
            eprintln!(
                "rose-agent: WARNING: insecure_skip_verify is enabled for non-loopback panel '{}'; TLS certificate verification is disabled.",
                config.url
            );
        }
        Ok(Self { config })
    }
}

impl ControlPlane for WsPanelProvider {
    fn name(&self) -> &'static str {
        "ws-panel"
    }

    fn run<'a>(
        &'a self,
        events_tx: mpsc::Sender<ControlEvent>,
        mut outbound_rx: mpsc::Receiver<AgentMessage>,
        mut shutdown: ShutdownSignal,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let parsed = ParsedWsUrl::parse(&self.config.url)?;
            let tls_cfg = if parsed.use_tls {
                Some(build_tls_client_config(
                    self.config.ca_cert_path.as_deref(),
                    self.config.insecure_skip_verify,
                )?)
            } else {
                None
            };

            let mut backoff = self.config.initial_reconnect_delay;

            loop {
                if shutdown.is_shutdown() {
                    return Ok(());
                }

                let connect_res = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return Ok(()),
                    res = tokio::time::timeout(
                        HANDSHAKE_TIMEOUT,
                        connect_ws(&parsed, &self.config, tls_cfg.clone()),
                    ) => res,
                };

                let mut conn = match connect_res {
                    Ok(Ok(ws)) => {
                        backoff = self.config.initial_reconnect_delay;
                        ws
                    }
                    Ok(Err(err)) => {
                        eprintln!(
                            "rose-agent: panel connect failed ({err}), retrying in {}s",
                            backoff.as_secs()
                        );
                        tokio::select! {
                            biased;
                            _ = shutdown.cancelled() => return Ok(()),
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        backoff = (backoff * 2).min(self.config.max_reconnect_delay);
                        continue;
                    }
                    Err(_) => {
                        eprintln!(
                            "rose-agent: panel connect timed out, retrying in {}s",
                            backoff.as_secs()
                        );
                        tokio::select! {
                            biased;
                            _ = shutdown.cancelled() => return Ok(()),
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        backoff = (backoff * 2).min(self.config.max_reconnect_delay);
                        continue;
                    }
                };

                // Drain any stale pre-disconnect messages from `outbound_rx` before signaling
                // `Connected` so the runner's `Hello` is guaranteed to be sent first, and
                // unacked metrics are cleanly rolled back & re-reported without duplication.
                while outbound_rx.try_recv().is_ok() {}

                if events_tx.send(ControlEvent::Connected).await.is_err() {
                    let _ = conn.send_frame(0x8, &[]).await;
                    return Ok(());
                }

                let mut ping_ticker = tokio::time::interval(self.config.ping_interval);
                // `Delay` (not the default `Burst`): if this loop was blocked for several
                // intervals (e.g. `events_tx.send` backpressure while the reconciler applies a
                // large state), missed ticks must not fire back-to-back, which would send a
                // Ping and immediately declare its Pong missing.
                ping_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                ping_ticker.tick().await; // skip immediate tick
                let mut awaiting_pong = false;
                // The runner may queue metrics before it handles `Connected`; the panel must
                // see `Hello` first on every connection, so hold anything else until then.
                let mut hello_sent = false;
                let mut held: std::collections::VecDeque<AgentMessage> =
                    std::collections::VecDeque::new();

                loop {
                    // First drain any complete messages already buffered in `conn` without
                    // needing another socket read (guarantees cancel-safe progress!).
                    match conn.try_next_buffered_message() {
                        Ok(Some(msg)) => {
                            match handle_ws_message(msg, &mut conn, &events_tx, &mut awaiting_pong)
                                .await
                            {
                                LoopAction::Continue => continue,
                                LoopAction::Reconnect => break,
                                LoopAction::Stop => return Ok(()),
                            }
                        }
                        Ok(None) => {}
                        Err(_) => break,
                    }

                    tokio::select! {
                        biased;
                        // Prioritize outbound draining so final shutdown metrics are sent
                        // before Close when the runner drops `outbound_tx`.
                        maybe_msg = outbound_rx.recv() => {
                            let Some(msg) = maybe_msg else {
                                let _ = conn.send_frame(0x8, &[]).await;
                                return Ok(());
                            };
                            if !hello_sent {
                                if !matches!(msg, AgentMessage::Hello { .. }) {
                                    if held.len() >= MAX_HELD_BEFORE_HELLO {
                                        held.pop_front();
                                    }
                                    held.push_back(msg);
                                    continue;
                                }
                                hello_sent = true;
                                held.push_front(msg);
                                let mut failed = false;
                                while let Some(m) = held.pop_front() {
                                    if conn.send_frame(0x1, m.to_json_string().as_bytes()).await.is_err() {
                                        failed = true;
                                        break;
                                    }
                                }
                                if failed {
                                    break;
                                }
                                continue;
                            }
                            let payload = msg.to_json_string();
                            if conn.send_frame(0x1, payload.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                        _ = shutdown.cancelled() => {
                            // Drain any already-queued messages (e.g. final metrics) before
                            // closing, keeping the Hello-first order: without a Hello the panel
                            // would reject them, so then nothing is sent.
                            let mut queued: Vec<AgentMessage> = held.drain(..).collect();
                            while let Ok(msg) = outbound_rx.try_recv() {
                                queued.push(msg);
                            }
                            if !hello_sent {
                                match queued.iter().position(|m| matches!(m, AgentMessage::Hello { .. })) {
                                    Some(i) => {
                                        let hello = queued.remove(i);
                                        queued.insert(0, hello);
                                    }
                                    None => queued.clear(),
                                }
                            }
                            for msg in queued {
                                let payload = msg.to_json_string();
                                if conn.send_frame(0x1, payload.as_bytes()).await.is_err() {
                                    break;
                                }
                            }
                            let _ = conn.send_frame(0x8, &[]).await;
                            return Ok(());
                        }
                        _ = ping_ticker.tick() => {
                            if awaiting_pong {
                                eprintln!("rose-agent: panel Pong timed out, reconnecting");
                                break;
                            }
                            if conn.send_frame(0x9, b"rose").await.is_err() {
                                break;
                            }
                            awaiting_pong = true;
                        }
                        // Single cancel-safe socket read appending directly into `conn.read_buf`.
                        read_res = conn.read_more_into_buffer() => {
                            match read_res {
                                Ok(0) | Err(_) => break,
                                // Any inbound bytes prove the connection is alive.
                                Ok(_) => awaiting_pong = false,
                            }
                        }
                    }
                }

                eprintln!(
                    "rose-agent: panel disconnected, reconnecting in {}s",
                    backoff.as_secs()
                );
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return Ok(()),
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(self.config.max_reconnect_delay);
            }
        })
    }
}

enum LoopAction {
    Continue,
    Reconnect,
    Stop,
}

async fn handle_ws_message(
    msg: WsMessage,
    conn: &mut WsConnection,
    events_tx: &mpsc::Sender<ControlEvent>,
    awaiting_pong: &mut bool,
) -> LoopAction {
    match msg {
        WsMessage::Ping(payload) => {
            if conn.send_frame(0xA, &payload).await.is_err() {
                return LoopAction::Reconnect;
            }
            LoopAction::Continue
        }
        WsMessage::Pong => {
            *awaiting_pong = false;
            LoopAction::Continue
        }
        WsMessage::Close => {
            let _ = conn.send_frame(0x8, &[]).await;
            LoopAction::Reconnect
        }
        WsMessage::Text(text) => {
            match parse_control_event(&text) {
                Ok(ev) => {
                    if events_tx.send(ev).await.is_err() {
                        let _ = conn.send_frame(0x8, &[]).await;
                        return LoopAction::Stop;
                    }
                }
                Err(err) => {
                    eprintln!("rose-agent: ignoring invalid panel message: {err}");
                }
            }
            LoopAction::Continue
        }
        WsMessage::Binary(bytes) => {
            if let Ok(text) = String::from_utf8(bytes)
                && let Ok(ev) = parse_control_event(&text)
                && events_tx.send(ev).await.is_err()
            {
                let _ = conn.send_frame(0x8, &[]).await;
                return LoopAction::Stop;
            }
            LoopAction::Continue
        }
    }
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

struct ParsedWsUrl {
    use_tls: bool,
    host: String,
    port: u16,
    path_and_query: String,
    host_header: String,
}

impl ParsedWsUrl {
    fn parse(url: &str) -> Result<Self> {
        let trimmed = url.trim();
        let (use_tls, rest, default_port) = if let Some(r) = trimmed.strip_prefix("wss://") {
            (true, r, 443u16)
        } else if let Some(r) = trimmed.strip_prefix("ws://") {
            (false, r, 80u16)
        } else {
            return Err(Error::Config(format!(
                "panel URL must start with ws:// or wss://, got '{url}'"
            )));
        };

        // The authority ends at the first '/', '?' or '#' (`wss://host?token=x` has an
        // empty path and must not fold the query into the host / port).
        let rest = rest.split('#').next().unwrap_or(rest);
        let (authority, path_and_query) = match rest.find(['/', '?']) {
            Some(idx) if rest.as_bytes()[idx] == b'?' => {
                (&rest[..idx], format!("/{}", &rest[idx..]))
            }
            Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
            None => (rest, "/".to_owned()),
        };

        let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
            let close = after_open
                .find(']')
                .ok_or_else(|| Error::Config(format!("invalid IPv6 host in URL '{url}'")))?;
            let h = after_open[..close].to_owned();
            let tail = &after_open[close + 1..];
            let p = if tail.is_empty() {
                default_port
            } else if let Some(port_str) = tail.strip_prefix(':') {
                port_str
                    .parse::<u16>()
                    .map_err(|_| Error::Config(format!("invalid port in URL '{url}'")))?
            } else {
                return Err(Error::Config(format!("invalid authority in URL '{url}'")));
            };
            (h, p)
        } else if let Some((h, port_str)) = authority.rsplit_once(':') {
            let p = port_str
                .parse::<u16>()
                .map_err(|_| Error::Config(format!("invalid port in URL '{url}'")))?;
            (h.to_owned(), p)
        } else {
            (authority.to_owned(), default_port)
        };

        if host.is_empty() {
            return Err(Error::Config(format!("empty host in URL '{url}'")));
        }

        let host_header = if port == default_port {
            if host.contains(':') {
                format!("[{host}]")
            } else {
                host.clone()
            }
        } else if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };

        Ok(Self {
            use_tls,
            host,
            port,
            path_and_query,
            host_header,
        })
    }
}

enum TransportIo {
    Plain(TcpStream),
    Tls(Box<RustlsClientStream>),
}

impl TransportIo {
    async fn read_some(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf).await,
            Self::Tls(s) => s.read_some(buf).await,
        }
    }

    async fn write_all_flush(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            Self::Plain(s) => {
                s.write_all(buf).await?;
                s.flush().await
            }
            Self::Tls(s) => s.write_all_flush(buf).await,
        }
    }
}

struct RustlsClientStream {
    tcp: TcpStream,
    tls: ClientConnection,
}

impl RustlsClientStream {
    async fn connect(tcp: TcpStream, config: Arc<ClientConfig>, host: &str) -> Result<Self> {
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|_| Error::Tls(format!("invalid TLS server name '{host}'")))?;
        let tls = ClientConnection::new(config, server_name)
            .map_err(|e| Error::Tls(format!("TLS client init failed: {e}")))?;
        let mut stream = Self { tcp, tls };
        stream.complete_handshake().await?;
        Ok(stream)
    }

    fn feed_tls(&mut self, mut slice: &[u8]) -> io::Result<()> {
        while !slice.is_empty() {
            let consumed = self.tls.read_tls(&mut slice)?;
            self.tls
                .process_new_packets()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            if consumed == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "rustls made no progress consuming TLS bytes",
                ));
            }
        }
        Ok(())
    }

    async fn complete_handshake(&mut self) -> Result<()> {
        let mut wire_buf = [0u8; 4096];
        while self.tls.is_handshaking() {
            self.flush_tls_write().await?;
            if !self.tls.is_handshaking() {
                break;
            }
            let n = self.tcp.read(&mut wire_buf).await?;
            if n == 0 {
                return Err(Error::Tls("unexpected EOF during TLS handshake".into()));
            }
            self.feed_tls(&wire_buf[..n])
                .map_err(|e| Error::Tls(e.to_string()))?;
        }
        self.flush_tls_write().await?;
        Ok(())
    }

    async fn flush_tls_write(&mut self) -> io::Result<()> {
        let mut out = Vec::new();
        while self.tls.wants_write() {
            self.tls.write_tls(&mut out)?;
        }
        if !out.is_empty() {
            self.tcp.write_all(&out).await?;
            self.tcp.flush().await?;
        }
        Ok(())
    }

    /// Cancel-safe TLS read: first drains any already-decrypted plaintext, otherwise
    /// performs a single `tcp.read().await` and synchronously feeds all received
    /// ciphertext bytes into `rustls` (looping `read_tls` + `process_new_packets`
    /// until the entire slice is consumed).
    async fn read_some(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut wire_buf = [0u8; 4096];
        loop {
            match self.tls.reader().read(buf) {
                Ok(n) if n > 0 => return Ok(n),
                Ok(_) => return Ok(0),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
            let n = self.tcp.read(&mut wire_buf).await?;
            if n == 0 {
                return Ok(0);
            }
            self.feed_tls(&wire_buf[..n])?;
        }
    }

    async fn write_all_flush(&mut self, data: &[u8]) -> io::Result<()> {
        self.tls.writer().write_all(data)?;
        self.flush_tls_write().await
    }
}

struct WsConnection {
    io: TransportIo,
    read_buf: Vec<u8>,
    read_pos: usize,
    frag_opcode: Option<u8>,
    frag_buf: Vec<u8>,
}

enum WsMessage {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong,
    Close,
}

impl WsConnection {
    /// Cancel-safe single read appending raw bytes directly into `self.read_buf`.
    async fn read_more_into_buffer(&mut self) -> io::Result<usize> {
        // Compact consumed prefix before appending new bytes.
        if self.read_pos > 0 {
            if self.read_pos == self.read_buf.len() {
                self.read_buf.clear();
            } else {
                self.read_buf.drain(..self.read_pos);
            }
            self.read_pos = 0;
        }
        if self.read_buf.len() > MAX_FRAME_LEN + 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket read buffer exceeded limit",
            ));
        }
        let mut tmp = [0u8; 4096];
        let n = self.io.read_some(&mut tmp).await?;
        if n > 0 {
            self.read_buf.extend_from_slice(&tmp[..n]);
        }
        Ok(n)
    }

    /// Incrementally parses complete WebSocket frames from `self.read_buf` without
    /// consuming partial frames, guaranteeing 100% cancel-safety under `tokio::select!`.
    fn try_next_buffered_message(&mut self) -> Result<Option<WsMessage>> {
        loop {
            let slice = &self.read_buf[self.read_pos..];
            if slice.len() < 2 {
                return Ok(None);
            }
            let fin = (slice[0] & 0x80) != 0;
            let opcode = slice[0] & 0x0f;
            // RFC 6455 §5.2: no extension is negotiated, so RSV1-3 must be zero.
            if slice[0] & 0x70 != 0 {
                return Err(Error::WebSocket("reserved bits set without a negotiated extension".into()));
            }
            // RFC 6455 §5.1: a client MUST close the connection on a masked server frame.
            if slice[1] & 0x80 != 0 {
                return Err(Error::WebSocket("server sent a masked frame".into()));
            }
            // RFC 6455 §5.5: control frames must not be fragmented and carry <= 125 bytes.
            if opcode & 0x08 != 0 && (!fin || (slice[1] & 0x7f) > 125) {
                return Err(Error::WebSocket("invalid (fragmented or oversized) control frame".into()));
            }
            let mut offset = 2usize;
            let mut len = (slice[1] & 0x7f) as u64;
            if len == 126 {
                if slice.len() < offset + 2 {
                    return Ok(None);
                }
                len = u16::from_be_bytes([slice[offset], slice[offset + 1]]) as u64;
                offset += 2;
            } else if len == 127 {
                if slice.len() < offset + 8 {
                    return Ok(None);
                }
                len = u64::from_be_bytes([
                    slice[offset],
                    slice[offset + 1],
                    slice[offset + 2],
                    slice[offset + 3],
                    slice[offset + 4],
                    slice[offset + 5],
                    slice[offset + 6],
                    slice[offset + 7],
                ]);
                offset += 8;
            }
            if len > MAX_FRAME_LEN as u64
                || self.frag_buf.len().saturating_add(len as usize) > MAX_FRAME_LEN
            {
                return Err(Error::WebSocket("frame exceeds 16 MiB limit".into()));
            }
            let payload_len = len as usize;
            if slice.len() < offset + payload_len {
                return Ok(None);
            }

            // Complete frame available -> commit consumption of `offset + payload_len`.
            let payload = slice[offset..offset + payload_len].to_vec();
            self.read_pos += offset + payload_len;
            if self.read_pos == self.read_buf.len() {
                self.read_buf.clear();
                self.read_pos = 0;
            }

            match opcode {
                0x8 => return Ok(Some(WsMessage::Close)),
                0x9 => return Ok(Some(WsMessage::Ping(payload))),
                0xA => return Ok(Some(WsMessage::Pong)),
                0x1 | 0x2 => {
                    if self.frag_opcode.is_some() {
                        return Err(Error::WebSocket(
                            "interleaved data frame before continuation finished".into(),
                        ));
                    }
                    if fin {
                        return if opcode == 0x1 {
                            String::from_utf8(payload)
                                .map(|s| Some(WsMessage::Text(s)))
                                .map_err(|_| Error::WebSocket("invalid UTF-8 text frame".into()))
                        } else {
                            Ok(Some(WsMessage::Binary(payload)))
                        };
                    }
                    self.frag_opcode = Some(opcode);
                    self.frag_buf.extend_from_slice(&payload);
                }
                0x0 => {
                    let Some(op) = self.frag_opcode else {
                        return Err(Error::WebSocket("unexpected continuation frame".into()));
                    };
                    self.frag_buf.extend_from_slice(&payload);
                    if fin {
                        self.frag_opcode = None;
                        let full = std::mem::take(&mut self.frag_buf);
                        return if op == 0x1 {
                            String::from_utf8(full)
                                .map(|s| Some(WsMessage::Text(s)))
                                .map_err(|_| Error::WebSocket("invalid UTF-8 text frame".into()))
                        } else {
                            Ok(Some(WsMessage::Binary(full)))
                        };
                    }
                }
                other => {
                    return Err(Error::WebSocket(format!("unsupported opcode 0x{other:x}")));
                }
            }
        }
    }

    async fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let mut mask = [0u8; 4];
        getrandom::fill(&mut mask).map_err(|_| io::Error::other("random mask failed"))?;

        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x80 | (opcode & 0x0f));
        let len = payload.len();
        if len <= 125 {
            frame.push(0x80 | (len as u8));
        } else if len <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i & 3]);
        }
        tokio::time::timeout(WS_WRITE_TIMEOUT, self.io.write_all_flush(&frame))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WebSocket write timed out"))?
    }
}

async fn connect_ws(
    url: &ParsedWsUrl,
    cfg: &WsPanelConfig,
    tls_cfg: Option<Arc<ClientConfig>>,
) -> Result<WsConnection> {
    let tcp = TcpStream::connect((url.host.as_str(), url.port)).await?;
    rose_core::configure_tcp_stream(&tcp);

    let mut io = match tls_cfg {
        Some(client_cfg) => {
            let tls = RustlsClientStream::connect(tcp, client_cfg, &url.host).await?;
            TransportIo::Tls(Box::new(tls))
        }
        None => TransportIo::Plain(tcp),
    };

    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| Error::WebSocket("random key failed".into()))?;
    let ws_key = Base64::encode_string(&nonce);

    let req = format!(
        "GET {} HTTP/1.1\r\n\
         Host: {}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Authorization: Bearer {}\r\n\
         X-Rose-Machine-Id: {}\r\n\
         \r\n",
        url.path_and_query, url.host_header, ws_key, cfg.token, cfg.machine_id
    );
    io.write_all_flush(req.as_bytes()).await?;

    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = find_crlf_crlf(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_LEN {
            return Err(Error::WebSocket("HTTP upgrade response exceeds 16 KiB".into()));
        }
        let n = io.read_some(&mut chunk).await?;
        if n == 0 {
            return Err(Error::WebSocket(
                "unexpected EOF during WebSocket upgrade".into(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| Error::WebSocket("non-UTF-8 HTTP upgrade response".into()))?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| Error::WebSocket("empty HTTP response".into()))?;
    if !status_line.starts_with("HTTP/1.1 101") {
        return Err(Error::WebSocket(format!(
            "panel rejected WebSocket upgrade: {status_line}"
        )));
    }

    let expected_accept = compute_ws_accept(&ws_key);
    let mut accept_ok = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("sec-websocket-accept")
            && v.trim() == expected_accept
        {
            accept_ok = true;
        }
    }
    if !accept_ok {
        return Err(Error::WebSocket(
            "invalid or missing Sec-WebSocket-Accept header".into(),
        ));
    }

    let leftover = buf.split_off(header_end + 4);
    Ok(WsConnection {
        io,
        read_buf: leftover,
        read_pos: 0,
        frag_opcode: None,
        frag_buf: Vec::new(),
    })
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn compute_ws_accept(key: &str) -> String {
    let mut input = Vec::with_capacity(key.len() + WS_GUID.len());
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(WS_GUID);
    let digest = sha1(&input);
    Base64::encode_string(&digest)
}

/// Minimal RFC 3174 SHA-1 used exclusively for RFC 6455 `Sec-WebSocket-Accept` validation.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn build_tls_client_config(
    ca_cert_path: Option<&str>,
    insecure_skip_verify: bool,
) -> Result<Arc<ClientConfig>> {
    let provider = rose_core::quic::pure_rust_crypto_provider();
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::Tls(e.to_string()))?;

    if insecure_skip_verify {
        let cfg = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
            .with_no_client_auth();
        return Ok(Arc::new(cfg));
    }

    let mut roots = RootCertStore::empty();
    let mut loaded_any = false;

    if let Some(path) = ca_cert_path {
        let pem = std::fs::read_to_string(path)
            .map_err(|e| Error::Tls(format!("failed to read ca_cert_path '{path}': {e}")))?;
        let certs = rose_core::tls::parse_pem_certificates(&pem)
            .map_err(|e| Error::Tls(format!("invalid PEM in ca_cert_path '{path}': {e}")))?;
        for der in certs {
            if roots.add(CertificateDer::from(der)).is_ok() {
                loaded_any = true;
            }
        }
        if !loaded_any {
            return Err(Error::Tls(format!(
                "ca_cert_path '{path}' did not contain any valid X.509 certificates"
            )));
        }
    } else {
        for path in [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/ca-bundle.pem",
            "/etc/ssl/cert.pem",
        ] {
            if let Ok(pem) = std::fs::read_to_string(path)
                && let Ok(certs) = rose_core::tls::parse_pem_certificates(&pem)
            {
                for der in certs {
                    if roots.add(CertificateDer::from(der)).is_ok() {
                        loaded_any = true;
                    }
                }
                if loaded_any {
                    break;
                }
            }
        }
        if !loaded_any {
            return Err(Error::Tls(
                "no CA certificates found; specify 'ca_cert_path' or set 'insecure_skip_verify: true' for dev panels".into(),
            ));
        }
    }

    let cfg = builder.with_root_certificates(roots).with_no_client_auth();
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct NoCertVerifier;

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ED25519,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}

#[cfg(test)]
mod url_tests {
    use super::*;

    #[test]
    fn query_without_path_is_not_part_of_authority() {
        let p = ParsedWsUrl::parse("wss://panel.example.com:8443?token=abc").unwrap();
        assert_eq!(p.host, "panel.example.com");
        assert_eq!(p.port, 8443);
        assert_eq!(p.path_and_query, "/?token=abc");

        let p = ParsedWsUrl::parse("ws://panel.example.com/agent?x=1#frag").unwrap();
        assert_eq!((p.port, p.path_and_query.as_str()), (80, "/agent?x=1"));
    }
}
