use crate::crypto::{apply_xor_mask, constant_time_eq, v2_record_tag, v3_xor_key, HmacSha1};
use crate::protocol::{
    is_valid_sni_domain, parse_client_hello, parse_server_hello, read_tls_record,
    verify_v3_client_hello, write_tls_record, CONTENT_TYPE_APPLICATION_DATA,
    CONTENT_TYPE_HANDSHAKE,
};
use crate::stream::FrameMode;
use crate::{Address, Destination, Dialer, Endpoint, Error, Result, SessionContext, ShadowTlsStream};
use rose_core::{with_optional_timeout, DefaultDialer};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const REPLAY_TTL: Duration = Duration::from_secs(120);
const REPLAY_MAX_ENTRIES: usize = 16384;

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
pub enum AcceptOutcome {
    /// Client authenticated as a genuine ShadowTLS session; carry inner protocol over this stream.
    Authenticated(ShadowTlsStream),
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
    /// Per-SNI handshake server overrides (v2 & v3).
    pub handshake_for_server_name: HashMap<String, HandshakeTarget>,
    /// Require TLS 1.3 handshake in v3 (default: true).
    pub strict_mode: bool,
    /// Wildcard SNI routing mode (default: `WildcardSni::Off`).
    pub wildcard_sni: WildcardSni,
    /// Optional custom dialer for connecting to the handshake server (and detour target).
    pub dialer: Option<Arc<dyn Dialer>>,
    /// Timeout for TLS handshake completion (default: 15s).
    pub handshake_timeout: Option<Duration>,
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

struct SessionReplayFilter {
    seen: HashMap<[u8; 32], Instant>,
    order: VecDeque<([u8; 32], Instant)>,
}

impl SessionReplayFilter {
    fn new() -> Self {
        Self {
            seen: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Returns `true` if `sid` is fresh and records it; `false` if replayed.
    fn check_and_insert(&mut self, sid: [u8; 32]) -> bool {
        let now = Instant::now();
        while let Some(&(old_sid, ts)) = self.order.front() {
            if now.saturating_duration_since(ts) >= REPLAY_TTL || self.seen.len() >= REPLAY_MAX_ENTRIES
            {
                self.order.pop_front();
                if self.seen.get(&old_sid) == Some(&ts) {
                    self.seen.remove(&old_sid);
                }
            } else {
                break;
            }
        }
        if self.seen.contains_key(&sid) {
            return false;
        }
        self.seen.insert(sid, now);
        self.order.push_back((sid, now));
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
        for (sni, target) in &config.handshake_for_server_name {
            if sni.is_empty() || target.destination.port == 0 {
                return Err(Error::InvalidConfig(
                    "invalid handshake_for_server_name entry".into(),
                ));
            }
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
                if users.is_empty() {
                    if let Some(p) = config.password.filter(|s| !s.is_empty()) {
                        users.push(ShadowTlsUser::new("default", p));
                    }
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
                handshake_for_server_name: config.handshake_for_server_name,
                strict_mode: config.strict_mode,
                wildcard_sni: config.wildcard_sni,
                dialer,
                handshake_timeout: config.handshake_timeout,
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
            let server = self.clone();
            let target = detour.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Ok(AcceptOutcome::Authenticated(mut stls)) = server.accept_connection(stream).await
                {
                    let ctx = SessionContext {
                        peer: stls.peer_addr(),
                        user: stls.user().map(ToOwned::to_owned),
                    };
                    let endpoint = target.to_endpoint();
                    if let Ok(mut upstream) = server.state.dialer.connect_tcp(&ctx, &endpoint).await {
                        let _ = tokio::io::copy_bidirectional(&mut stls, &mut upstream).await;
                    }
                }
            });
        }
    }

    /// Performs the ShadowTLS handshake on an accepted [`TcpStream`].
    pub async fn accept_connection(&self, client: TcpStream) -> Result<AcceptOutcome> {
        let peer = client.peer_addr().ok();
        self.accept_stream(client, peer).await
    }

    /// Performs the ShadowTLS handshake on an arbitrary async stream.
    pub async fn accept_stream<IO>(
        &self,
        mut client: IO,
        peer: Option<SocketAddr>,
    ) -> Result<AcceptOutcome>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Step 1: Read initial ClientHello record
        let first_rec = with_optional_timeout(self.state.handshake_timeout, async {
            read_tls_record(&mut client).await
        })
        .await?;

        let parsed_ch = if first_rec.content_type == CONTENT_TYPE_HANDSHAKE {
            parse_client_hello(&first_rec.payload)
        } else {
            None
        };
        let sni = parsed_ch.as_ref().and_then(|c| c.server_name.clone());

        // Step 2: For v3, authenticate ClientHello SessionID before choosing handshake target
        let v3_matched = if self.state.version == ShadowTlsVersion::V3 {
            let mut matched: Option<ShadowTlsUser> = None;
            if let Some(ch) = &parsed_ch {
                if let (Some(sid), Some(sid_off)) = (ch.session_id, ch.session_id_offset) {
                    for u in &self.state.v3_users {
                        if verify_v3_client_hello(&first_rec.payload, sid_off, u.password.as_bytes()) {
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
            }
            matched
        } else {
            None
        };

        // Determine handshake server destination
        let authed_for_sni = match self.state.version {
            ShadowTlsVersion::V3 => v3_matched.is_some(),
            ShadowTlsVersion::V1 | ShadowTlsVersion::V2 => true,
        };
        let hs_dest = self.select_handshake_target(sni.as_deref(), authed_for_sni);
        let hs_endpoint = hs_dest.to_endpoint();
        let ctx = SessionContext { peer, user: None };
        let mut hs_conn = with_optional_timeout(self.state.handshake_timeout, async {
            self.state
                .dialer
                .connect_tcp(&ctx, &hs_endpoint)
                .await
                .map_err(Error::from)
        })
        .await?;

        // Forward initial ClientHello verbatim to the real handshake server
        write_tls_record(&mut hs_conn, &first_rec).await?;

        // If v3 and ClientHello did NOT authenticate -> pure transparent fallback relay
        if self.state.version == ShadowTlsVersion::V3 && v3_matched.is_none() {
            let _ = tokio::io::copy_bidirectional(&mut client, &mut hs_conn).await;
            return Ok(AcceptOutcome::FallbackHandled);
        }

        match self.state.version {
            ShadowTlsVersion::V1 => {
                self.handshake_v1(client, hs_conn, peer, sni).await
            }
            ShadowTlsVersion::V2 => {
                let password = self.state.v2_password.clone().unwrap_or_default();
                self.handshake_v2(client, hs_conn, peer, sni, password).await
            }
            ShadowTlsVersion::V3 => {
                let user = v3_matched.unwrap();
                self.handshake_v3(client, hs_conn, peer, sni, user).await
            }
        }
    }

    fn select_handshake_target(&self, sni: Option<&str>, authed: bool) -> Destination {
        if self.state.version != ShadowTlsVersion::V1 {
            if let Some(name) = sni {
                if let Some(target) = self.state.handshake_for_server_name.get(name) {
                    return target.destination.clone();
                }
                let use_wildcard = match self.state.wildcard_sni {
                    WildcardSni::Off => false,
                    WildcardSni::Authed => authed,
                    WildcardSni::All => true,
                };
                if use_wildcard && is_valid_sni_domain(name) {
                    return Destination::new(
                        Address::Domain(name.to_string()),
                        self.state.handshake.destination.port,
                    );
                }
            }
        }
        self.state.handshake.destination.clone()
    }

    async fn handshake_v1<IO>(
        &self,
        mut client: IO,
        mut hs_conn: TcpStream,
        peer: Option<SocketAddr>,
        sni: Option<String>,
    ) -> Result<AcceptOutcome>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut hs_done_from_server = false;
        let result = with_optional_timeout(self.state.handshake_timeout, async {
            loop {
                tokio::select! {
                    c_rec = read_tls_record(&mut client) => {
                        let rec = c_rec?;
                        if rec.content_type == CONTENT_TYPE_APPLICATION_DATA && hs_done_from_server {
                            return Ok::<Vec<u8>, Error>(rec.payload);
                        }
                        write_tls_record(&mut hs_conn, &rec).await?;
                    }
                    s_rec = read_tls_record(&mut hs_conn) => {
                        let rec = s_rec?;
                        if rec.content_type == CONTENT_TYPE_APPLICATION_DATA || rec.content_type == CONTENT_TYPE_HANDSHAKE {
                            hs_done_from_server = true;
                        }
                        write_tls_record(&mut client, &rec).await?;
                    }
                }
            }
        })
        .await?;

        drop(hs_conn);
        Ok(AcceptOutcome::Authenticated(ShadowTlsStream::new(
            client,
            FrameMode::V1Raw,
            result,
            peer,
            None,
            sni,
        )))
    }

    async fn handshake_v2<IO>(
        &self,
        mut client: IO,
        mut hs_conn: TcpStream,
        peer: Option<SocketAddr>,
        sni: Option<String>,
        password: Vec<u8>,
    ) -> Result<AcceptOutcome>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let auth_result = with_optional_timeout(self.state.handshake_timeout, async {
            loop {
                tokio::select! {
                    c_rec = read_tls_record(&mut client) => {
                        let rec = c_rec?;
                        if rec.content_type == CONTENT_TYPE_APPLICATION_DATA {
                            if rec.payload.len() >= 8 {
                                let expected = v2_record_tag(&password, &rec.payload[8..]);
                                if constant_time_eq(&expected, &rec.payload[..8]) {
                                    return Ok::<Option<Vec<u8>>, Error>(Some(rec.payload[8..].to_vec()));
                                }
                            }
                            // Unauthenticated ApplicationData -> forward and switch to fallback relay
                            write_tls_record(&mut hs_conn, &rec).await?;
                            return Ok(None);
                        }
                        write_tls_record(&mut hs_conn, &rec).await?;
                    }
                    s_rec = read_tls_record(&mut hs_conn) => {
                        let rec = s_rec?;
                        write_tls_record(&mut client, &rec).await?;
                    }
                }
            }
        })
        .await?;

        match auth_result {
            Some(initial_data) => {
                drop(hs_conn);
                Ok(AcceptOutcome::Authenticated(ShadowTlsStream::new(
                    client,
                    FrameMode::V2 { password },
                    initial_data,
                    peer,
                    None,
                    sni,
                )))
            }
            None => {
                let _ = tokio::io::copy_bidirectional(&mut client, &mut hs_conn).await;
                Ok(AcceptOutcome::FallbackHandled)
            }
        }
    }

    async fn handshake_v3<IO>(
        &self,
        mut client: IO,
        mut hs_conn: TcpStream,
        peer: Option<SocketAddr>,
        sni: Option<String>,
        user: ShadowTlsUser,
    ) -> Result<AcceptOutcome>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let pwd = user.password.as_bytes();
        let strict_mode = self.state.strict_mode;

        let (hmac_c, hmac_s, initial_data) =
            with_optional_timeout(self.state.handshake_timeout, async {
                // Read ServerHello from handshake server first
                let sh_rec = read_tls_record(&mut hs_conn).await?;
                if sh_rec.content_type != CONTENT_TYPE_HANDSHAKE {
                    return Err(Error::InvalidTlsRecord(
                        "expected ServerHello handshake record".into(),
                    ));
                }
                let parsed_sh = parse_server_hello(&sh_rec.payload).ok_or_else(|| {
                    Error::InvalidTlsRecord("malformed ServerHello from handshake server".into())
                })?;
                if strict_mode && !parsed_sh.is_tls13 {
                    return Err(Error::StrictModeViolation);
                }

                // Forward ServerHello verbatim to client
                write_tls_record(&mut client, &sh_rec).await?;

                let xor_key = v3_xor_key(pwd, &parsed_sh.server_random);
                let mut hmac_sr = HmacSha1::new(pwd);
                hmac_sr.update(&parsed_sh.server_random);

                let mut hmac_c = HmacSha1::new(pwd);
                hmac_c.update(&parsed_sh.server_random);
                hmac_c.update(b"C");

                let mut hmac_s = HmacSha1::new(pwd);
                hmac_s.update(&parsed_sh.server_random);
                hmac_s.update(b"S");

                // Relay remaining TLS 1.3 handshake records until client sends an `hmac_c`-authenticated ApplicationData frame
                loop {
                    tokio::select! {
                        c_rec = read_tls_record(&mut client) => {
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
                            write_tls_record(&mut hs_conn, &rec).await?;
                        }
                        s_rec = read_tls_record(&mut hs_conn) => {
                            let mut rec = s_rec?;
                            if rec.content_type == CONTENT_TYPE_APPLICATION_DATA {
                                // ShadowTLS v3 modifies handshake server's ApplicationData records:
                                // XOR payload with SHA256(password || server_random) and prepend 4-byte hmac_sr tag.
                                apply_xor_mask(&mut rec.payload, &xor_key);
                                let tag = hmac_sr.sign_v3_frame(&rec.payload);
                                let mut wrapped = Vec::with_capacity(4 + rec.payload.len());
                                wrapped.extend_from_slice(&tag);
                                wrapped.extend_from_slice(&rec.payload);
                                rec.payload = wrapped;
                            }
                            write_tls_record(&mut client, &rec).await?;
                        }
                    }
                }
            })
            .await?;

        drop(hs_conn);
        Ok(AcceptOutcome::Authenticated(ShadowTlsStream::new(
            client,
            FrameMode::V3 { hmac_c, hmac_s },
            initial_data,
            peer,
            Some(user.name),
            sni,
        )))
    }
}
