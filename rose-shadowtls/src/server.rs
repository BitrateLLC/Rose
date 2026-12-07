use crate::crypto::{apply_xor_mask, constant_time_eq, v3_xor_key, HmacSha1};
use crate::protocol::{
    finish_handshake_records, is_valid_sni_domain, parse_client_hello, parse_server_hello,
    read_handshake_records, verify_v3_client_hello, write_tls_record, RecordBuffer, TlsRecord,
    CONTENT_TYPE_APPLICATION_DATA, CONTENT_TYPE_CHANGE_CIPHER_SPEC, CONTENT_TYPE_HANDSHAKE,
};
use crate::stream::FrameMode;
use crate::{Address, Destination, Dialer, Endpoint, Error, Result, SessionContext, ShadowTlsStream};
use rose_core::DefaultDialer;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

/// How many earlier v2 server-stream digests a client tag may match.
const V2_RECENT_DIGESTS: usize = 8;
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_FALLBACK_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const REPLAY_MAX_ENTRIES: usize = 65_536;

/// ShadowTLS protocol version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShadowTlsVersion {
    V1,
    V2,
    V3,
}

/// Wildcard SNI behavior for handshake target selection (matches sing-box `wildcard_sni`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WildcardSni {
    Off,
    Authed,
    All,
}

/// Upstream TLS handshake server target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandshakeTarget {
    pub destination: Destination,
}

impl HandshakeTarget {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        let host_str = host.into();
        let addr = match host_str.parse::<std::net::IpAddr>() {
            Ok(ip) => Address::from_ip(ip),
            Err(_) => Address::Domain(host_str),
        };
        Self {
            destination: Destination::new(addr, port),
        }
    }
}

/// A configured ShadowTLS v3 user.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShadowTlsUser {
    pub name: String,
    pub password: String,
}

impl ShadowTlsUser {
    pub fn new(name: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            password: password.into(),
        }
    }
}

/// Result of [`ShadowTlsServer::accept_stream`].
#[allow(clippy::large_enum_variant)] // returned once per connection and consumed immediately
pub enum AcceptOutcome<IO = TcpStream> {
    /// Client authenticated as a genuine ShadowTLS session; carry inner protocol over this stream.
    Authenticated(ShadowTlsStream<IO>),
    /// Unauthenticated client / probe was transparently relayed to the handshake server until close.
    FallbackHandled,
}

/// Configuration for [`ShadowTlsServer`].
#[derive(Clone)]
pub struct ServerConfig {
    pub listen: Endpoint,
    pub version: ShadowTlsVersion,
    /// Shared password for ShadowTLS v2 (ignored for v1; optional fallback for v3 if `users` is empty).
    pub password: Option<String>,
    /// Multi-user credentials for ShadowTLS v3.
    pub users: Vec<ShadowTlsUser>,
    /// Default upstream TLS handshake server (e.g. `www.microsoft.com:443`).
    pub handshake: HandshakeTarget,
    /// Per-SNI handshake server overrides (v2 & v3; matched case-insensitively).
    pub handshake_for_server_name: HashMap<String, HandshakeTarget>,
    /// Require TLS 1.3 handshake in v3 (default: true).
    pub strict_mode: bool,
    /// Wildcard SNI routing mode (default: `WildcardSni::Off`).
    pub wildcard_sni: WildcardSni,
    /// Optional custom dialer for connecting to the handshake server (and detour target).
    pub dialer: Option<Arc<dyn Dialer>>,
    /// Timeout for TLS handshake completion (default: 15s).
    pub handshake_timeout: Option<Duration>,
    /// Idle timeout for transparent fallback relay (default: 60s).
    pub fallback_idle_timeout: Duration,
    /// Optional TCP connect timeout for the default dialer.
    pub connect_timeout: Option<Duration>,
    /// Optional concurrent connection cap.
    pub max_connections: Option<usize>,
}

impl ServerConfig {
    pub fn new(listen: Endpoint, version: ShadowTlsVersion, handshake: HandshakeTarget) -> Self {
        Self {
            listen,
            version,
            password: None,
            users: Vec::new(),
            handshake,
            handshake_for_server_name: HashMap::new(),
            strict_mode: true,
            wildcard_sni: WildcardSni::Off,
            dialer: None,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            fallback_idle_timeout: DEFAULT_FALLBACK_IDLE_TIMEOUT,
            connect_timeout: None,
            max_connections: None,
        }
    }

    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    pub fn with_users(mut self, users: Vec<ShadowTlsUser>) -> Self {
        self.users = users;
        self
    }
}

/// Capacity-bounded SessionID replay cache (no short expiry TTL so recorded ClientHellos
/// cannot be replayed minutes later to trigger v3 XOR probing).
struct SessionReplayFilter {
    seen: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
}

impl SessionReplayFilter {
    fn new() -> Self {
        Self {
            seen: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    fn check_and_insert(&mut self, sid: [u8; 32]) -> bool {
        if self.seen.contains(&sid) {
            return false;
        }
        while self.seen.len() >= REPLAY_MAX_ENTRIES {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            } else {
                break;
            }
        }
        self.seen.insert(sid);
        self.order.push_back(sid);
        true
    }
}

struct ServerState {
    listen: Endpoint,
    version: ShadowTlsVersion,
    v2_password: Option<Vec<u8>>,
    v3_users: Vec<ShadowTlsUser>,
    handshake: HandshakeTarget,
    handshake_for_server_name: HashMap<String, HandshakeTarget>,
    strict_mode: bool,
    wildcard_sni: WildcardSni,
    dialer: Arc<dyn Dialer>,
    handshake_timeout: Option<Duration>,
    fallback_idle_timeout: Duration,
    limiter: Option<Arc<Semaphore>>,
    replay: Mutex<SessionReplayFilter>,
}

/// Async Tokio ShadowTLS v1/v2/v3 inbound server.
#[derive(Clone)]
pub struct ShadowTlsServer {
    state: Arc<ServerState>,
}

impl ShadowTlsServer {
    pub fn new(config: ServerConfig) -> Result<Self> {
        if config.handshake.destination.port == 0 {
            return Err(Error::InvalidConfig(
                "handshake target port must be non-zero".into(),
            ));
        }
        let mut sni_map = HashMap::with_capacity(config.handshake_for_server_name.len());
        for (sni, target) in config.handshake_for_server_name {
            let lower = sni.trim().to_ascii_lowercase();
            if lower.is_empty() || target.destination.port == 0 {
                return Err(Error::InvalidConfig(
                    "invalid handshake_for_server_name entry".into(),
                ));
            }
            sni_map.insert(lower, target);
        }

        let v2_password = match config.version {
            ShadowTlsVersion::V1 => None,
            ShadowTlsVersion::V2 => {
                let p = config.password.as_deref().unwrap_or("");
                if p.is_empty() {
                    return Err(Error::InvalidConfig(
                        "shadowtls v2 requires a non-empty password".into(),
                    ));
                }
                Some(p.as_bytes().to_vec())
            }
            ShadowTlsVersion::V3 => None,
        };
        let v3_users = match config.version {
            ShadowTlsVersion::V3 => {
                let mut users = config.users;
                if users.is_empty()
                    && let Some(p) = config.password.filter(|s| !s.is_empty())
                {
                    users.push(ShadowTlsUser::new("default", p));
                }
                if users.is_empty() || users.iter().any(|u| u.password.is_empty()) {
                    return Err(Error::InvalidConfig(
                        "shadowtls v3 requires at least one user with non-empty password".into(),
                    ));
                }
                users
            }
            _ => Vec::new(),
        };

        let dialer: Arc<dyn Dialer> = config
            .dialer
            .clone()
            .unwrap_or_else(|| Arc::new(DefaultDialer::new(config.connect_timeout)));
        let limiter = config
            .max_connections
            .map(|limit| Arc::new(Semaphore::new(limit.max(1))));

        Ok(Self {
            state: Arc::new(ServerState {
                listen: config.listen,
                version: config.version,
                v2_password,
                v3_users,
                handshake: config.handshake,
                handshake_for_server_name: sni_map,
                strict_mode: config.strict_mode,
                wildcard_sni: config.wildcard_sni,
                dialer,
                handshake_timeout: config.handshake_timeout,
                fallback_idle_timeout: config.fallback_idle_timeout.max(Duration::from_secs(1)),
                limiter,
                replay: Mutex::new(SessionReplayFilter::new()),
            }),
        })
    }

    /// Runs the ShadowTLS server and forwards every authenticated session to `detour`.
    pub async fn run_detour(&self, detour: Destination) -> Result<()> {
        let listener =
            TcpListener::bind((self.state.listen.host.as_str(), self.state.listen.port)).await?;
        self.run_listener_detour(listener, detour).await
    }

    /// Runs over an already-bound [`TcpListener`] and forwards authenticated sessions to `detour`.
    pub async fn run_listener_detour(
        &self,
        listener: TcpListener,
        detour: Destination,
    ) -> Result<()> {
        loop {
            let permit = match &self.state.limiter {
                Some(semaphore) => Some(
                    semaphore
                        .clone()
                        .acquire_owned()
                        .await
                        .map_err(|_| io::Error::other("connection limiter closed"))?,
                ),
                None => None,
            };
            let (stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => {
                    drop(permit);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let server = self.clone();
            let target = detour.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Ok(AcceptOutcome::Authenticated(mut stls)) =
                    server.accept_connection(stream).await
                {
                    let ctx = SessionContext {
                        peer: stls.peer_addr(),
                        user: stls.user().map(ToOwned::to_owned),
                    };
                    let endpoint = target.to_endpoint();
                    if let Ok(mut upstream) = server.state.dialer.connect_tcp(&ctx, &endpoint).await
                    {
                        let _ = tokio::io::copy_bidirectional(&mut stls, &mut upstream).await;
                    }
                }
            });
        }
    }

    /// Performs the ShadowTLS handshake on an accepted [`TcpStream`].
    pub async fn accept_connection(&self, client: TcpStream) -> Result<AcceptOutcome<TcpStream>> {
        let _ = client.set_nodelay(true);
        let peer = client.peer_addr().ok();
        self.accept_stream(client, peer).await
    }

    /// Performs the ShadowTLS handshake on an arbitrary async stream.
    pub async fn accept_stream<IO>(
        &self,
        mut client: IO,
        peer: Option<SocketAddr>,
    ) -> Result<AcceptOutcome<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let mut client_rb = RecordBuffer::new();
        // Single unified handshake deadline shared across all phases of accept_stream
        // (ClientHello read, wildcard DNS, upstream connect, prefix forward, and TLS handshake).
        let deadline = self.state.handshake_timeout.map(|d| Instant::now() + d);

        // Step 1: Read initial ClientHello (handling fragmented post-quantum ClientHellos AND non-TLS probes!)
        let ch_attempt = with_deadline(deadline, async {
            read_handshake_records(&mut client, &mut client_rb).await
        })
        .await;

        let (ch_records, ch_assembled) = match ch_attempt {
            Ok(pair) => pair,
            Err(Error::InvalidTlsRecord(_)) => {
                // Non-TLS probe bytes: transparently forward verbatim to default handshake server
                // rather than abruptly closing (prevents active probing fingerprint!).
                let raw_prefix = client_rb.take_remaining();
                let hs_endpoint = self.state.handshake.destination.to_endpoint();
                let ctx = SessionContext { peer, user: None };
                if let Ok(mut hs_conn) = with_deadline(deadline, async {
                    self.state
                        .dialer
                        .connect_tcp(&ctx, &hs_endpoint)
                        .await
                        .map_err(Error::from)
                })
                .await
                    && with_deadline(deadline, async
                {
                    hs_conn.write_all(&raw_prefix).await.map_err(Error::from)
                })
                    .await
                    .is_ok()
                    {
                        relay_fallback(
                            &mut client,
                            &mut hs_conn,
                            &[],
                            &[],
                            self.state.fallback_idle_timeout,
                        )
                        .await;
                    }
                return Ok(AcceptOutcome::FallbackHandled);
            }
            Err(e) => return Err(e),
        };

        let parsed_ch = if ch_records
            .first()
            .is_some_and(|r| r.content_type == CONTENT_TYPE_HANDSHAKE)
        {
            parse_client_hello(&ch_assembled)
        } else {
            None
        };
        let sni = parsed_ch.as_ref().and_then(|c| c.server_name.clone());

        // Step 2: For v3, authenticate ClientHello SessionID BEFORE choosing handshake target
        let v3_matched = if self.state.version == ShadowTlsVersion::V3 {
            let mut matched: Option<ShadowTlsUser> = None;
            if let Some(ch) = &parsed_ch
                && let (Some(sid), Some(sid_off)) = (ch.session_id, ch.session_id_offset)
            {
                for u in &self.state.v3_users {
                    if verify_v3_client_hello(&ch_assembled, sid_off, u.password.as_bytes()) {
                        let fresh = self
                            .state
                            .replay
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .check_and_insert(sid);
                        if fresh {
                            matched = Some(u.clone());
                        }
                        break;
                    }
                }
            }
            matched
        } else {
            None
        };

        // WildcardSni::Authed is ONLY authorized when client has ALREADY proven identity (v3 only; NOT v2!).
        let authed_for_sni = match self.state.version {
            ShadowTlsVersion::V3 => v3_matched.is_some(),
            ShadowTlsVersion::V1 | ShadowTlsVersion::V2 => false,
        };
        let (hs_dest, is_wildcard) = self.select_handshake_target(sni.as_deref(), authed_for_sni);
        let ctx = SessionContext { peer, user: None };
        let hs_endpoint = if is_wildcard {
            // Defense-in-depth SSRF check: resolve wildcard SNI first and reject private/loopback/
            // link-local/metadata IPs (e.g., 127.0.0.1.nip.io, 169.254.169.254.nip.io), dialing the
            // validated public IP directly to prevent DNS rebinding.
            let candidate = hs_dest.to_endpoint();
            let resolved = with_deadline(deadline, async {
                self.state
                    .dialer
                    .resolve_udp(&ctx, &candidate)
                    .await
                    .map_err(Error::from)
            })
            .await;
            match resolved
                .ok()
                .and_then(|addrs| addrs.into_iter().find(|a| !is_forbidden_wildcard_ip(a.ip())))
            {
                Some(public_addr) => Endpoint::new(public_addr.ip().to_string(), public_addr.port()),
                None => self.state.handshake.destination.to_endpoint(),
            }
        } else {
            hs_dest.to_endpoint()
        };
        let mut hs_conn = with_deadline(deadline, async {
            self.state
                .dialer
                .connect_tcp(&ctx, &hs_endpoint)
                .await
                .map_err(Error::from)
        })
        .await?;
        let _ = hs_conn.set_nodelay(true);

        // Forward initial ClientHello record(s) verbatim to the real handshake server (with shared deadline)
        with_deadline(deadline, async {
            for rec in &ch_records {
                write_tls_record(&mut hs_conn, rec).await?;
            }
            Ok::<(), Error>(())
        })
        .await?;

        // If v3 and ClientHello did NOT authenticate -> pure transparent fallback relay
        if self.state.version == ShadowTlsVersion::V3 && v3_matched.is_none() {
            let rem = client_rb.take_remaining();
            relay_fallback(
                &mut client,
                &mut hs_conn,
                &rem,
                &[],
                self.state.fallback_idle_timeout,
            )
            .await;
            return Ok(AcceptOutcome::FallbackHandled);
        }

        match self.state.version {
            ShadowTlsVersion::V1 => {
                self.handshake_v1(client, client_rb, hs_conn, peer, sni, deadline)
                    .await
            }
            ShadowTlsVersion::V2 => {
                let password = self.state.v2_password.clone().unwrap_or_default();
                self.handshake_v2(client, client_rb, hs_conn, peer, sni, password, deadline)
                    .await
            }
            ShadowTlsVersion::V3 => {
                let user = v3_matched.unwrap();
                self.handshake_v3(client, client_rb, hs_conn, peer, sni, user, deadline)
                    .await
            }
        }
    }

    fn select_handshake_target(&self, sni: Option<&str>, authed: bool) -> (Destination, bool) {
        if self.state.version != ShadowTlsVersion::V1
            && let Some(name) = sni
        {
            let lower = name.to_ascii_lowercase();
            if let Some(target) = self.state.handshake_for_server_name.get(&lower) {
                return (target.destination.clone(), false);
            }
            let use_wildcard = match self.state.wildcard_sni {
                WildcardSni::Off => false,
                WildcardSni::Authed => authed,
                WildcardSni::All => true,
            };
            if use_wildcard && is_valid_sni_domain(&lower) {
                return (
                    Destination::new(
                        Address::Domain(lower),
                        self.state.handshake.destination.port,
                    ),
                    true,
                );
            }
        }
        (self.state.handshake.destination.clone(), false)
    }

    /// ShadowTLS v1 (TLS 1.2): relays handshake records with cancel-safe `RecordBuffer`
    /// until BOTH client and server have exchanged `ChangeCipherSpec` + encrypted `Finished`,
    /// then switches immediately to raw plaintext TCP passthrough (`FrameMode::V1Raw`).
    async fn handshake_v1<IO>(
        &self,
        mut client: IO,
        mut client_rb: RecordBuffer,
        mut hs_conn: TcpStream,
        peer: Option<SocketAddr>,
        sni: Option<String>,
        deadline: Option<Instant>,
    ) -> Result<AcceptOutcome<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let mut server_rb = RecordBuffer::new();
        let mut client_ccs = false;
        let mut client_finished = false;
        let mut server_ccs = false;
        let mut server_finished = false;

        with_deadline(deadline, async {
            while !(client_finished && server_finished) {
                tokio::select! {
                    c_rec = client_rb.read_record(&mut client), if !client_finished => {
                        let rec = c_rec?;
                        if rec.content_type == CONTENT_TYPE_CHANGE_CIPHER_SPEC {
                            client_ccs = true;
                        } else if client_ccs && rec.content_type == CONTENT_TYPE_HANDSHAKE {
                            client_finished = true;
                        }
                        write_tls_record(&mut hs_conn, &rec).await?;
                    }
                    s_rec = server_rb.read_record(&mut hs_conn), if !server_finished => {
                        let rec = s_rec?;
                        if rec.content_type == CONTENT_TYPE_CHANGE_CIPHER_SPEC {
                            server_ccs = true;
                        } else if server_ccs && rec.content_type == CONTENT_TYPE_HANDSHAKE {
                            server_finished = true;
                        }
                        write_tls_record(&mut client, &rec).await?;
                    }
                }
            }
            Ok::<(), Error>(())
        })
        .await?;

        drop(hs_conn);
        let leftover = client_rb.take_remaining();
        Ok(AcceptOutcome::Authenticated(ShadowTlsStream::new(
            client,
            FrameMode::V1Raw,
            Vec::new(),
            leftover,
            peer,
            None,
            sni,
        )))
    }

    /// ShadowTLS v2 (`ihciah/shadow-tls` / `sing-shadowtls`):
    /// - Feeds EVERY raw wire byte sent by `hs_conn` into `server_hmac = HmacSha1::new(password)`.
    /// - On each client `ApplicationData` record, checks if `payload[..8] == server_hmac.digest8()`.
    /// - If it does NOT match (e.g. TLS 1.3 Finished or unauthenticated probe), forwards verbatim
    ///   to `hs_conn` and keeps relaying transparently (never prematurely kicks TLS 1.3 clients!).
    /// - Once it matches, switches to pure TLS ApplicationData framing (`FrameMode::V2PlainAppData`)
    ///   with NO per-frame HMAC on subsequent records.
    #[allow(clippy::too_many_arguments)]
    async fn handshake_v2<IO>(
        &self,
        mut client: IO,
        mut client_rb: RecordBuffer,
        mut hs_conn: TcpStream,
        peer: Option<SocketAddr>,
        sni: Option<String>,
        password: Vec<u8>,
        deadline: Option<Instant>,
    ) -> Result<AcceptOutcome<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let mut server_rb = RecordBuffer::new();
        let mut server_hmac = HmacSha1::new(&password);
        // Digests before the latest server records: sing-shadowtls accepts the previous one
        // (`LastSum`), since a client may sign before our newest relayed records reached it.
        // Servers often send several NewSessionTickets back to back, so keep a few. Only
        // digests that already cover server data are kept (never the static empty-input tag).
        let mut recent_digests: std::collections::VecDeque<[u8; 8]> =
            std::collections::VecDeque::with_capacity(V2_RECENT_DIGESTS);
        let mut server_sent_any = false;
        let mut pending_to_server: Vec<u8> = Vec::new();
        let mut pending_to_server_pos: usize = 0;
        let mut pending_to_client: Vec<u8> = Vec::new();
        let mut pending_to_client_pos: usize = 0;

        let authed_initial = with_deadline(deadline, async {
            async fn drain_pending<W: AsyncWrite + Unpin>(
                writer: &mut W,
                buf: &mut Vec<u8>,
                pos: &mut usize,
            ) -> Result<()> {
                while *pos < buf.len() {
                    let n = writer.write(&buf[*pos..]).await?;
                    if n == 0 {
                        return Err(Error::Io(io::Error::from(io::ErrorKind::WriteZero)));
                    }
                    *pos += n;
                }
                buf.clear();
                *pos = 0;
                Ok(())
            }

            loop {
                tokio::select! {
                    c_rec = client_rb.read_record(&mut client) => {
                        let rec = match c_rec {
                            Ok(r) => r,
                            Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {
                                return Ok::<Option<Vec<u8>>, Error>(None);
                            }
                            Err(e) => return Err(e),
                        };
                        if server_sent_any
                            && rec.content_type == CONTENT_TYPE_APPLICATION_DATA
                            && rec.payload.len() >= 8
                        {
                            let expected = server_hmac.digest8();
                            let tag = &rec.payload[..8];
                            let matches_recent = recent_digests
                                .iter()
                                .fold(false, |acc, d| acc | constant_time_eq(d, tag));
                            if constant_time_eq(&expected, tag) || matches_recent {
                                return Ok(Some(rec.payload[8..].to_vec()));
                            }
                        }
                        // Either TLS 1.3 Finished or unauthenticated probe traffic -> forward verbatim
                        // using a cancel-safe buffer so timeout fallback never loses partial record tails.
                        pending_to_server = rec.encode();
                        pending_to_server_pos = 0;
                        drain_pending(&mut hs_conn, &mut pending_to_server, &mut pending_to_server_pos).await?;
                        hs_conn.flush().await?;
                    }
                    s_rec = server_rb.read_record(&mut hs_conn) => {
                        let rec = match s_rec {
                            Ok(r) => r,
                            Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {
                                return Ok(None);
                            }
                            Err(e) => return Err(e),
                        };
                        let encoded = rec.encode();
                        if server_sent_any {
                            if recent_digests.len() == V2_RECENT_DIGESTS {
                                recent_digests.pop_front();
                            }
                            recent_digests.push_back(server_hmac.digest8());
                        }
                        server_hmac.update(&encoded);
                        server_sent_any = true;
                        pending_to_client = encoded;
                        pending_to_client_pos = 0;
                        drain_pending(&mut client, &mut pending_to_client, &mut pending_to_client_pos).await?;
                        client.flush().await?;
                    }
                }
            }
        })
        .await;

        match authed_initial {
            Ok(Some(initial_data)) => {
                drop(hs_conn);
                let leftover = client_rb.take_remaining();
                Ok(AcceptOutcome::Authenticated(ShadowTlsStream::new(
                    client,
                    FrameMode::V2PlainAppData,
                    initial_data,
                    leftover,
                    peer,
                    None,
                    sni,
                )))
            }
            Ok(None) => Ok(AcceptOutcome::FallbackHandled),
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::TimedOut => {
                // Handshake auth window elapsed without authenticating -> continue transparent fallback,
                // prepending any partially-written TLS record tails ahead of buffered read bytes.
                let mut c_rem = pending_to_server[pending_to_server_pos..].to_vec();
                c_rem.extend_from_slice(&client_rb.take_remaining());
                let mut s_rem = pending_to_client[pending_to_client_pos..].to_vec();
                s_rem.extend_from_slice(&server_rb.take_remaining());
                relay_fallback(
                    &mut client,
                    &mut hs_conn,
                    &c_rem,
                    &s_rem,
                    self.state.fallback_idle_timeout,
                )
                .await;
                Ok(AcceptOutcome::FallbackHandled)
            }
            Err(e) => Err(e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handshake_v3<IO>(
        &self,
        mut client: IO,
        mut client_rb: RecordBuffer,
        mut hs_conn: TcpStream,
        peer: Option<SocketAddr>,
        sni: Option<String>,
        user: ShadowTlsUser,
        deadline: Option<Instant>,
    ) -> Result<AcceptOutcome<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let pwd = user.password.as_bytes();
        let strict_mode = self.state.strict_mode;
        let mut server_rb = RecordBuffer::new();

        let (hmac_c, hmac_s, initial_data) =
            with_deadline(deadline, async {
                // Read ServerHello (handling fragmented ServerHello, TLS 1.3 middlebox CCS 0x14,
                // AND at most one HelloRetryRequest with possibly fragmented retried ClientHello!)
                let mut seen_hrr = false;
                let mut server_ccs_count = 0usize;
                let parsed_sh = loop {
                    let first = server_rb.read_record(&mut hs_conn).await?;
                    if first.content_type == CONTENT_TYPE_CHANGE_CIPHER_SPEC {
                        server_ccs_count += 1;
                        if server_ccs_count > 4 {
                            return Err(Error::InvalidTlsRecord(
                                "too many ChangeCipherSpec records from handshake server".into(),
                            ));
                        }
                        write_tls_record(&mut client, &first).await?;
                        continue;
                    }
                    if first.content_type != CONTENT_TYPE_HANDSHAKE {
                        return Err(Error::InvalidTlsRecord(
                            "expected ServerHello handshake record".into(),
                        ));
                    }
                    let (sh_records, sh_assembled) =
                        finish_handshake_records(&mut hs_conn, &mut server_rb, first).await?;
                    let parsed = parse_server_hello(&sh_assembled).ok_or_else(|| {
                        Error::InvalidTlsRecord(
                            "malformed ServerHello from handshake server".into(),
                        )
                    })?;
                    for rec in &sh_records {
                        write_tls_record(&mut client, rec).await?;
                    }
                    if !parsed.is_hello_retry_request {
                        break parsed;
                    }
                    if seen_hrr {
                        return Err(Error::InvalidTlsRecord(
                            "duplicate HelloRetryRequest from handshake server".into(),
                        ));
                    }
                    seen_hrr = true;
                    // Relay optional server/client middlebox CCS (0x14) concurrently while awaiting
                    // the client's complete (possibly fragmented) retried ClientHello.
                    let mut client_ccs_count = 0usize;
                    loop {
                        tokio::select! {
                            s_rec = server_rb.read_record(&mut hs_conn) => {
                                let rec = s_rec?;
                                if rec.content_type == CONTENT_TYPE_CHANGE_CIPHER_SPEC {
                                    server_ccs_count += 1;
                                    if server_ccs_count > 4 {
                                        return Err(Error::InvalidTlsRecord(
                                            "too many ChangeCipherSpec records from handshake server".into(),
                                        ));
                                    }
                                    write_tls_record(&mut client, &rec).await?;
                                } else {
                                    return Err(Error::InvalidTlsRecord(
                                        "unexpected record from handshake server after HelloRetryRequest".into(),
                                    ));
                                }
                            }
                            c_rec = client_rb.read_record(&mut client) => {
                                let c_first = c_rec?;
                                if c_first.content_type == CONTENT_TYPE_CHANGE_CIPHER_SPEC {
                                    client_ccs_count += 1;
                                    if client_ccs_count > 4 {
                                        return Err(Error::InvalidTlsRecord(
                                            "too many client ChangeCipherSpec records".into(),
                                        ));
                                    }
                                    write_tls_record(&mut hs_conn, &c_first).await?;
                                    continue;
                                }
                                if c_first.content_type != CONTENT_TYPE_HANDSHAKE {
                                    return Err(Error::InvalidTlsRecord(
                                        "expected retried ClientHello after HelloRetryRequest".into(),
                                    ));
                                }
                                let (retry_records, _) =
                                    finish_handshake_records(&mut client, &mut client_rb, c_first).await?;
                                for rec in &retry_records {
                                    write_tls_record(&mut hs_conn, rec).await?;
                                }
                                break;
                            }
                        }
                    }
                };

                if strict_mode && !parsed_sh.is_tls13 {
                    return Err(Error::StrictModeViolation);
                }

                let xor_key = v3_xor_key(pwd, &parsed_sh.server_random);
                let mut hmac_sr = HmacSha1::new(pwd);
                hmac_sr.update(&parsed_sh.server_random);

                let mut hmac_c = HmacSha1::new(pwd);
                hmac_c.update(&parsed_sh.server_random);
                hmac_c.update(b"C");

                let mut hmac_s = HmacSha1::new(pwd);
                hmac_s.update(&parsed_sh.server_random);
                hmac_s.update(b"S");

                // Relay remaining TLS 1.3 handshake records using cancel-safe RecordBuffer.
                // Like sing-shadowtls, the handshake server closing its side only stops that
                // relay direction; the client may still authenticate.
                let mut server_open = true;
                loop {
                    tokio::select! {
                        c_rec = client_rb.read_record(&mut client) => {
                            let rec = c_rec?;
                            if rec.content_type == CONTENT_TYPE_APPLICATION_DATA && rec.payload.len() >= 4 {
                                let tag = [rec.payload[0], rec.payload[1], rec.payload[2], rec.payload[3]];
                                if hmac_c.verify_v3_frame(&tag, &rec.payload[4..]) {
                                    return Ok::<(HmacSha1, HmacSha1, Vec<u8>), Error>((
                                        hmac_c,
                                        hmac_s,
                                        rec.payload[4..].to_vec(),
                                    ));
                                }
                            }
                            // After the handshake server closed, drop in-flight client records
                            // (CCS/Finished) instead of failing the handshake on a broken pipe.
                            // A write failure means the handshake server just went away (its
                            // EOF may not have been read yet): treat it like that EOF.
                            if server_open && write_tls_record(&mut hs_conn, &rec).await.is_err() {
                                server_open = false;
                            }
                        }
                        s_rec = server_rb.read_record(&mut hs_conn), if server_open => {
                            let rec = match s_rec {
                                Ok(rec) => rec,
                                Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {
                                    server_open = false;
                                    continue;
                                }
                                Err(e) => return Err(e),
                            };
                            if rec.content_type == CONTENT_TYPE_APPLICATION_DATA {
                                // Keep every TLS 1.3 encrypted handshake record intact (never split AEAD
                                // ciphertext across records!). rec.payload.len() <= 16640, so +4 <= 16644 <= u16::MAX.
                                let mut masked = rec.payload;
                                apply_xor_mask(&mut masked, &xor_key);
                                let tag = hmac_sr.sign_v3_frame(&masked);
                                let mut wrapped = Vec::with_capacity(4 + masked.len());
                                wrapped.extend_from_slice(&tag);
                                wrapped.extend_from_slice(&masked);
                                write_tls_record(
                                    &mut client,
                                    &TlsRecord {
                                        content_type: CONTENT_TYPE_APPLICATION_DATA,
                                        version: rec.version,
                                        payload: wrapped,
                                    },
                                )
                                .await?;
                            } else {
                                write_tls_record(&mut client, &rec).await?;
                            }
                        }
                    }
                }
            })
            .await?;

        drop(hs_conn);
        let leftover = client_rb.take_remaining();
        Ok(AcceptOutcome::Authenticated(ShadowTlsStream::new(
            client,
            FrameMode::V3 { hmac_c, hmac_s },
            initial_data,
            leftover,
            peer,
            Some(user.name),
            sni,
        )))
    }
}

async fn with_deadline<T, F>(deadline: Option<Instant>, fut: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    let Some(dl) = deadline else {
        return fut.await;
    };
    let rem = dl.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(Error::Io(io::Error::from(io::ErrorKind::TimedOut)));
    }
    match tokio::time::timeout(rem, fut).await {
        Ok(res) => res,
        Err(_) => Err(Error::Io(io::Error::from(io::ErrorKind::TimedOut))),
    }
}

fn is_forbidden_ipv4(v4: Ipv4Addr) -> bool {
    let oct = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
        || oct[0] == 0
        || (oct[0] == 100 && (oct[1] & 0xc0) == 64)
        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0)
        || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19))
        || oct[0] >= 240
}

fn is_forbidden_wildcard_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ipv4(mapped);
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
                || (seg0 == 0x2001 && v6.segments()[1] == 0x0db8)
        }
    }
}

async fn relay_fallback<IO>(
    client: &mut IO,
    hs_conn: &mut TcpStream,
    client_prefix: &[u8],
    server_prefix: &[u8],
    idle_timeout: Duration,
) where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    if !client_prefix.is_empty()
        && !matches!(
            tokio::time::timeout(idle_timeout, hs_conn.write_all(client_prefix)).await,
            Ok(Ok(()))
        )
    {
        return;
    }
    if !server_prefix.is_empty()
        && !matches!(
            tokio::time::timeout(idle_timeout, client.write_all(server_prefix)).await,
            Ok(Ok(()))
        )
    {
        return;
    }
    let mut cbuf = [0u8; 8192];
    let mut sbuf = [0u8; 8192];
    let mut client_eof = false;
    let mut server_eof = false;

    while !(client_eof && server_eof) {
        let step = tokio::time::timeout(idle_timeout, async {
            tokio::select! {
                cr = client.read(&mut cbuf), if !client_eof => {
                    match cr {
                        Ok(0) => {
                            client_eof = true;
                            let _ = hs_conn.shutdown().await;
                            true
                        }
                        Err(_) => false,
                        Ok(n) => hs_conn.write_all(&cbuf[..n]).await.is_ok(),
                    }
                }
                sr = hs_conn.read(&mut sbuf), if !server_eof => {
                    match sr {
                        Ok(0) => {
                            server_eof = true;
                            let _ = client.shutdown().await;
                            true
                        }
                        Err(_) => false,
                        Ok(n) => client.write_all(&sbuf[..n]).await.is_ok(),
                    }
                }
            }
        })
        .await;
        if !matches!(step, Ok(true)) {
            break;
        }
    }
}
