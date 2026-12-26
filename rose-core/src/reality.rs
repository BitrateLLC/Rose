use crate::policy::with_optional_timeout;
use crate::tcp::{
    configure_tcp_stream, connect_tcp_host, relay_bidirectional_with_timeouts, RelayTimeouts,
};
use crate::tls::{
    complete_tls13_server_handshake_with_mimic, decode_base64_url,
    encode_base64_url_nopad, read_client_hello, CipherSuite, HandshakeMimic, ParsedClientHello,
    ServerSigningKey, TlsStream, RECORD_APPLICATION_DATA, RECORD_CHANGE_CIPHER_SPEC,
    RECORD_HANDSHAKE,
};
use crate::{Endpoint, Error, Result};
use crate::aes_gcm::aead::{Aead, KeyInit, Payload};
use crate::aes_gcm::{Aes256Gcm, Nonce};
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha512};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

#[cfg(test)]
#[path = "../tests/unit/reality.rs"]
mod tests;

const DEFAULT_DEST_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_FALLBACK_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Upper / lower bounds for the idle gap that ends `dest` handshake probing once
/// encrypted records stop arriving. The actual gap adapts to the measured TCP
/// connect RTT to `dest` (records beyond the initial congestion window arrive
/// about one RTT later), so nearby `dest`s no longer add a fixed 80ms to every
/// authenticated handshake.
const DEST_PROBE_POST_RECORD_IDLE: Duration = Duration::from_millis(80);
const DEST_PROBE_POST_RECORD_IDLE_MIN: Duration = Duration::from_millis(15);
const DEST_PROBE_MAX_RECORDS: usize = 8;
/// How long a learned per-(dest, SNI, ALPN) encrypted handshake record count is
/// trusted before the next probe re-learns it with the idle-gap method.
const DEST_RECORD_COUNT_TTL: Duration = Duration::from_secs(600);
const DEST_RECORD_COUNT_MAX_ENTRIES: usize = 1024;

/// Learned number of encrypted handshake records `dest` sends after ServerHello,
/// keyed by `dest SNI ALPN`. Mirrors Xray REALITY's `GlobalPostHandshakeRecordsLens`:
/// once known, probing stops as soon as that many records arrived instead of
/// waiting for an idle gap on every authenticated handshake.
static DEST_RECORD_COUNTS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, (usize, Instant)>>,
> = std::sync::OnceLock::new();

fn dest_record_count_key(dest: &Endpoint, client_hello: &ParsedClientHello) -> String {
    format!(
        "{}:{} {} {}",
        dest.host,
        dest.port,
        client_hello.sni.as_deref().unwrap_or(""),
        client_hello.alpn.join(",")
    )
}

fn cached_dest_record_count(key: &str) -> Option<usize> {
    let map = DEST_RECORD_COUNTS.get()?.lock().unwrap_or_else(|e| e.into_inner());
    map.get(key)
        .filter(|(_, learned)| learned.elapsed() < DEST_RECORD_COUNT_TTL)
        .map(|(count, _)| *count)
}

fn store_dest_record_count(key: String, count: usize) {
    let mut map = DEST_RECORD_COUNTS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if map.len() >= DEST_RECORD_COUNT_MAX_ENTRIES && !map.contains_key(&key) {
        map.retain(|_, (_, learned)| learned.elapsed() < DEST_RECORD_COUNT_TTL);
        if map.len() >= DEST_RECORD_COUNT_MAX_ENTRIES {
            return;
        }
    }
    // Keep the largest count seen within the TTL: a probe cut short by a transient
    // mid-flight pause would otherwise teach later probes to stop too early. A smaller
    // or equal count does not refresh the timestamp, so a one-off inflated count (e.g.
    // an extra NewSessionTicket) expires instead of being renewed forever.
    if let Some(&(prev, learned)) = map.get(&key)
        && learned.elapsed() < DEST_RECORD_COUNT_TTL
        && count <= prev
    {
        return;
    }
    map.insert(key, (count, Instant::now()));
}

/// Configuration for XTLS/REALITY inbound termination.
#[derive(Clone, Debug)]
pub struct RealityConfig {
    /// Allowed SNI values (e.g. `["www.apple.com"]`). Must contain at least one hostname.
    pub server_names: Vec<String>,
    /// 32-byte X25519 static private key.
    pub private_key: [u8; 32],
    /// Allowed 8-byte short IDs (right-padded with zeros). Empty defaults to `{[0u8; 8]}`.
    pub short_ids: Vec<[u8; 8]>,
    /// Fallback camouflage destination for active probers or unauthorized clients.
    pub dest: Endpoint,
    /// Optional maximum allowed clock skew between client timestamp and server time.
    pub max_time_diff: Option<Duration>,
    /// Optional minimum accepted client version `[major, minor, patch]` (Xray `minClientVer`).
    pub min_client_ver: Option<[u8; 3]>,
    /// Optional maximum accepted client version `[major, minor, patch]` (Xray `maxClientVer`).
    pub max_client_ver: Option<[u8; 3]>,
    /// Optional ALPN protocols to negotiate with authenticated REALITY clients.
    pub alpn: Vec<String>,
    /// Connect timeout when dialing `dest` for fallback splicing or handshake imitation.
    pub dest_connect_timeout: Option<Duration>,
    /// Idle timeout for fallback TCP relay (never bounded by `handshake_timeout`).
    pub fallback_idle_timeout: Option<Duration>,
    /// Whether authenticated handshakes probe `dest` to mirror its cipher suite, CCS,
    /// RTT, and encrypted handshake record lengths (enabled by default).
    pub imitate_dest: bool,
}

impl RealityConfig {
    pub fn new(private_key: [u8; 32], dest: Endpoint) -> Self {
        Self {
            server_names: Vec::new(),
            private_key,
            short_ids: Vec::new(),
            dest,
            max_time_diff: None,
            min_client_ver: None,
            max_client_ver: None,
            alpn: Vec::new(),
            dest_connect_timeout: Some(DEFAULT_DEST_CONNECT_TIMEOUT),
            fallback_idle_timeout: Some(DEFAULT_FALLBACK_IDLE_TIMEOUT),
            imitate_dest: true,
        }
    }

    pub fn from_base64url_key(private_key_b64url: &str, dest: Endpoint) -> Result<Self> {
        let decoded = decode_base64_url(private_key_b64url)?;
        let private_key: [u8; 32] = decoded.try_into().map_err(|_| {
            Error::InvalidRealityConfig("private_key must decode to exactly 32 bytes".to_owned())
        })?;
        Ok(Self::new(private_key, dest))
    }

    pub fn with_server_names(mut self, server_names: Vec<String>) -> Self {
        self.server_names = server_names;
        self
    }

    pub fn with_short_ids(mut self, short_ids: Vec<[u8; 8]>) -> Self {
        self.short_ids = short_ids;
        self
    }

    pub fn with_hex_short_ids<S: AsRef<str>>(mut self, short_ids: &[S]) -> Result<Self> {
        let mut parsed = Vec::with_capacity(short_ids.len());
        for s in short_ids {
            parsed.push(parse_short_id(s.as_ref())?);
        }
        self.short_ids = parsed;
        Ok(self)
    }

    pub fn with_max_time_diff(mut self, max_time_diff: Duration) -> Self {
        self.max_time_diff = Some(max_time_diff);
        self
    }

    pub fn with_min_client_ver(mut self, ver: [u8; 3]) -> Self {
        self.min_client_ver = Some(ver);
        self
    }

    pub fn with_max_client_ver(mut self, ver: [u8; 3]) -> Self {
        self.max_client_ver = Some(ver);
        self
    }

    pub fn with_alpn(mut self, alpn: Vec<String>) -> Self {
        self.alpn = alpn;
        self
    }

    pub fn with_dest_connect_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.dest_connect_timeout = timeout;
        self
    }

    pub fn with_fallback_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.fallback_idle_timeout = timeout;
        self
    }

    pub fn with_imitate_dest(mut self, imitate: bool) -> Self {
        self.imitate_dest = imitate;
        self
    }

    pub fn public_key(&self) -> [u8; 32] {
        let secret = StaticSecret::from(self.private_key);
        X25519PublicKey::from(&secret).to_bytes()
    }

    pub fn public_key_base64url(&self) -> String {
        encode_base64_url_nopad(&self.public_key())
    }

    pub fn validate(&self) -> Result<()> {
        if self.dest.host.is_empty() || self.dest.port == 0 {
            return Err(Error::InvalidRealityConfig(
                "REALITY dest host and non-zero port are required".to_owned(),
            ));
        }
        if !self.server_names.iter().any(|s| !s.trim().is_empty()) {
            return Err(Error::InvalidRealityConfig(
                "REALITY requires at least one non-empty server_names entry".to_owned(),
            ));
        }
        Ok(())
    }

    fn effective_short_ids(&self) -> &[[u8; 8]] {
        const ZERO_SHORT_ID: [[u8; 8]; 1] = [[0u8; 8]];
        if self.short_ids.is_empty() {
            &ZERO_SHORT_ID
        } else {
            &self.short_ids
        }
    }
}

pub fn parse_short_id(hex_str: &str) -> Result<[u8; 8]> {
    let bytes = hex_str.as_bytes();
    if !bytes.len().is_multiple_of(2) || bytes.len() > 16 {
        return Err(Error::InvalidRealityConfig(format!(
            "invalid short_id {hex_str:?}: expected even hex length <= 16"
        )));
    }
    let mut out = [0u8; 8];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_val(pair[0]).ok_or_else(|| {
            Error::InvalidRealityConfig(format!("invalid hex in short_id {hex_str:?}"))
        })?;
        let lo = hex_val(pair[1]).ok_or_else(|| {
            Error::InvalidRealityConfig(format!("invalid hex in short_id {hex_str:?}"))
        })?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses a dotted client version string like `"1.8.0"` or `"25.1.1"` into `[u8; 3]`.
pub fn parse_client_ver(ver: &str) -> Result<[u8; 3]> {
    let trimmed = ver.trim();
    let mut parts = [0u8; 3];
    let tokens: Vec<&str> = trimmed.split('.').collect();
    if tokens.is_empty() || tokens.len() > 3 {
        return Err(Error::InvalidRealityConfig(format!(
            "invalid REALITY client version {ver:?}: expected x[.y[.z]]"
        )));
    }
    for (i, tok) in tokens.iter().enumerate() {
        parts[i] = tok.parse::<u8>().map_err(|_| {
            Error::InvalidRealityConfig(format!("invalid REALITY client version component {tok:?}"))
        })?;
    }
    Ok(parts)
}

/// Outcome of a REALITY server handshake.
// Returned once per connection and immediately consumed; boxing `TlsStream` would
// change the public API for no measurable gain.
#[allow(clippy::large_enum_variant)]
pub enum HandshakeOutcome {
    Authenticated(TlsStream),
    FallbackHandled,
}

/// Asynchronously performs a REALITY server handshake on `stream` without an
/// explicit handshake timeout (fallback connections remain unbounded by handshake
/// timeout). Prefer [`server_handshake_with_timeout`] in production listeners.
pub async fn server_handshake(
    stream: TcpStream,
    config: &RealityConfig,
) -> Result<HandshakeOutcome> {
    server_handshake_with_timeout(stream, config, None).await
}

/// Asynchronously performs a REALITY server handshake on `stream`.
///
/// `handshake_timeout` bounds **only** reading the initial `ClientHello` and
/// completing the authenticated TLS 1.3 handshake (including optional `dest`
/// handshake probing). Unauthenticated fallback traffic spliced to `config.dest`
/// is **never** truncated by `handshake_timeout`, matching real destination
/// behavior against active probers.
pub async fn server_handshake_with_timeout(
    mut stream: TcpStream,
    config: &RealityConfig,
    handshake_timeout: Option<Duration>,
) -> Result<HandshakeOutcome> {
    let started = Instant::now();
    let client_hello = match with_optional_timeout(handshake_timeout, read_client_hello(&mut stream))
        .await?
    {
        Ok(hello) => hello,
        Err(raw_bytes) => {
            fallback_splice(stream, &raw_bytes, config).await?;
            return Ok(HandshakeOutcome::FallbackHandled);
        }
    };

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let Some(auth_key) = verify_client_hello(&client_hello, config, now_unix) else {
        fallback_splice(stream, &client_hello.raw_wire_bytes, config).await?;
        return Ok(HandshakeOutcome::FallbackHandled);
    };

    let remaining_budget = handshake_timeout.map(|t| t.saturating_sub(started.elapsed()));
    let mimic = if config.imitate_dest {
        // The probe may use at most half of what is left, so a slow or unreachable
        // `dest` costs the authenticated client its imitation, not its handshake.
        let probe_budget = match (remaining_budget.map(|r| r / 2), config.dest_connect_timeout) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a.min(DEFAULT_DEST_CONNECT_TIMEOUT)),
            (None, Some(b)) => Some(b),
            (None, None) => Some(DEFAULT_DEST_CONNECT_TIMEOUT),
        };
        probe_dest_handshake(&client_hello, &config.dest, probe_budget).await
    } else {
        None
    };

    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)
        .map_err(|_| Error::TlsHandshake("random generation failed".to_owned()))?;
    let ed_key = Ed25519SigningKey::from_bytes(&seed);
    let ed_pub = ed_key.verifying_key().to_bytes();
    let cert_der = build_reality_ed25519_cert(&ed_pub, &auth_key);

    let hs_budget = handshake_timeout.map(|t| t.saturating_sub(started.elapsed()));
    let tls_stream = with_optional_timeout(
        hs_budget,
        complete_tls13_server_handshake_with_mimic(
            stream,
            &client_hello,
            &[cert_der],
            &ServerSigningKey::Ed25519(ed_key),
            &config.alpn,
            mimic.as_ref(),
        ),
    )
    .await?;
    Ok(HandshakeOutcome::Authenticated(tls_stream))
}

pub(crate) fn verify_client_hello(
    hello: &ParsedClientHello,
    config: &RealityConfig,
    now_unix: u64,
) -> Option<[u8; 32]> {
    if !hello.supports_tls13 || hello.session_id.len() != 32 {
        return None;
    }
    if !config.server_names.iter().any(|s| !s.trim().is_empty())
        || !crate::tls::matches_server_names(&config.server_names, hello.sni.as_deref())
    {
        return None;
    }
    // Like xtls/reality: the plain X25519 share, or the one inside X25519MLKEM768 when
    // the client sent no plain share.
    let client_pub_bytes: [u8; 32] = match hello.x25519_key_share() {
        Some(key) => key.try_into().ok()?,
        None => *hello.x25519_mlkem768_key_share()?.1,
    };

    let server_secret = StaticSecret::from(config.private_key);
    let shared = server_secret.diffie_hellman(&X25519PublicKey::from(client_pub_bytes));
    if !shared.was_contributory() {
        return None;
    }

    let hkdf = Hkdf::<Sha256>::new(Some(&hello.random[..20]), shared.as_bytes());
    let mut auth_key = [0u8; 32];
    hkdf.expand(b"REALITY", &mut auth_key).ok()?;

    let mut aad = hello.handshake_bytes.clone();
    let sid_start = hello.session_id_offset;
    let sid_end = sid_start + 32;
    if sid_end > aad.len() {
        return None;
    }
    aad[sid_start..sid_end].fill(0);

    let cipher = Aes256Gcm::new_from_slice(&auth_key).ok()?;
    let nonce = Nonce::from_slice(&hello.random[20..32]);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &hello.session_id,
                aad: &aad,
            },
        )
        .ok()?;
    if plaintext.len() != 16 {
        return None;
    }

    let client_ver = [plaintext[0], plaintext[1], plaintext[2]];
    if let Some(min_ver) = config.min_client_ver
        && client_ver < min_ver
    {
        return None;
    }
    if let Some(max_ver) = config.max_client_ver
        && client_ver > max_ver
    {
        return None;
    }

    // Like Xray, a zero `maxTimeDiff` disables the check.
    if let Some(max_diff) = config.max_time_diff.filter(|d| !d.is_zero()) {
        let client_ts = u64::from(u32::from_be_bytes([
            plaintext[4],
            plaintext[5],
            plaintext[6],
            plaintext[7],
        ]));
        if now_unix.abs_diff(client_ts) > max_diff.as_secs() {
            return None;
        }
    }

    let mut short_id = [0u8; 8];
    short_id.copy_from_slice(&plaintext[8..16]);
    if !config
        .effective_short_ids().contains(&short_id)
    {
        return None;
    }

    Some(auth_key)
}

pub(crate) fn build_reality_ed25519_cert(ed25519_pub: &[u8; 32], auth_key: &[u8; 32]) -> Vec<u8> {
    let ed25519_alg_id = der_sequence(&[0x06, 0x03, 0x2b, 0x65, 0x70]);
    let version = der_wrap(0xa0, &der_integer(&[0x02]));
    let mut serial = [0u8; 8];
    let _ = getrandom::fill(&mut serial);
    serial[0] &= 0x7f;
    if serial[0] == 0 {
        serial[0] = 1;
    }
    let serial_number = der_integer(&serial);
    let empty_name = der_sequence(&[]);

    let not_before = der_wrap(0x17, b"200101000000Z");
    let not_after = der_wrap(0x17, b"491231235959Z");
    let mut validity_inner = Vec::with_capacity(not_before.len() + not_after.len());
    validity_inner.extend_from_slice(&not_before);
    validity_inner.extend_from_slice(&not_after);
    let validity = der_sequence(&validity_inner);

    let mut spki_inner = Vec::with_capacity(ed25519_alg_id.len() + 36);
    spki_inner.extend_from_slice(&ed25519_alg_id);
    spki_inner.extend_from_slice(&der_bit_string(ed25519_pub));
    let spki = der_sequence(&spki_inner);

    let mut tbs_inner = Vec::new();
    tbs_inner.extend_from_slice(&version);
    tbs_inner.extend_from_slice(&serial_number);
    tbs_inner.extend_from_slice(&ed25519_alg_id);
    tbs_inner.extend_from_slice(&empty_name);
    tbs_inner.extend_from_slice(&validity);
    tbs_inner.extend_from_slice(&empty_name);
    tbs_inner.extend_from_slice(&spki);
    let tbs = der_sequence(&tbs_inner);

    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(auth_key).expect("HMAC-SHA512 key");
    mac.update(ed25519_pub);
    let sig = mac.finalize().into_bytes();
    let sig_bit_string = der_bit_string(&sig);

    let mut cert_inner =
        Vec::with_capacity(tbs.len() + ed25519_alg_id.len() + sig_bit_string.len());
    cert_inner.extend_from_slice(&tbs);
    cert_inner.extend_from_slice(&ed25519_alg_id);
    cert_inner.extend_from_slice(&sig_bit_string);
    der_sequence(&cert_inner)
}

fn der_sequence(content: &[u8]) -> Vec<u8> {
    der_wrap(0x30, content)
}

fn der_integer(bytes: &[u8]) -> Vec<u8> {
    der_wrap(0x02, bytes)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(1 + bytes.len());
    content.push(0x00);
    content.extend_from_slice(bytes);
    der_wrap(0x03, &content)
}

fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(1 + 4 + len);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

/// Connects to `dest`, forwards a sanitized copy of `ClientHello` (with random
/// `session_id` so the REALITY auth tag is never exposed to `dest`), and observes
/// `dest`'s chosen TLS 1.3 cipher suite, CCS usage, and encrypted handshake record
/// lengths so our authenticated TLS 1.3 flight mirrors `dest` on the wire.
async fn probe_dest_handshake(
    client_hello: &ParsedClientHello,
    dest: &Endpoint,
    budget: Option<Duration>,
) -> Option<HandshakeMimic> {
    let deadline = budget.map(|d| Instant::now() + d);
    let mut sanitized = client_hello.raw_wire_bytes.clone();
    // Replace the 32-byte session_id in the first record with random bytes.
    // If ClientHello was fragmented across records or session_id cannot be
    // safely located and overwritten, abort probing rather than leaking the
    // REALITY auth tag to `dest`.
    if sanitized.len() < 5 {
        return None;
    }
    let first_rec_len = u16::from_be_bytes([sanitized[3], sanitized[4]]) as usize;
    let wire_sid_start = 5 + client_hello.session_id_offset;
    let sid_end = wire_sid_start.checked_add(32)?;
    if 5 + first_rec_len < sid_end
        || sanitized.len() < sid_end
        || client_hello.session_id.len() != 32
        || &sanitized[wire_sid_start..sid_end] != client_hello.session_id.as_slice()
    {
        return None;
    }
    let mut fake_sid = [0u8; 32];
    if getrandom::fill(&mut fake_sid).is_err() {
        return None;
    }
    sanitized[wire_sid_start..sid_end].copy_from_slice(&fake_sid);

    let rem = || deadline.map(|d| d.saturating_duration_since(Instant::now()));
    let connect_started = Instant::now();
    let mut target = with_optional_timeout(
        rem(),
        connect_tcp_host(&dest.host, dest.port),
    )
    .await
    .ok()?;
    configure_tcp_stream(&target);
    let post_record_idle = probe_post_record_idle(connect_started.elapsed());
    with_optional_timeout(rem(), target.write_all(&sanitized))
        .await
        .ok()?;
    let _ = with_optional_timeout(rem(), target.flush()).await;

    let mut mimic = HandshakeMimic::default();
    let mut saw_server_hello = false;
    let count_key = dest_record_count_key(dest, client_hello);
    let expected_records = cached_dest_record_count(&count_key);
    let mut ended_by_idle_gap = false;

    for _ in 0..DEST_PROBE_MAX_RECORDS {
        if expected_records.is_some_and(|n| mimic.encrypted_hs_record_lens.len() >= n) {
            break;
        }
        let waiting_for_idle_gap = !mimic.encrypted_hs_record_lens.is_empty();
        let read_timeout = if waiting_for_idle_gap {
            Some(post_record_idle)
        } else {
            rem().map(|d| d.min(Duration::from_secs(3)))
        };
        let mut hdr = [0u8; 5];
        match with_optional_timeout(read_timeout, target.read_exact(&mut hdr)).await {
            Ok(_) => {}
            Err(e) => {
                ended_by_idle_gap =
                    waiting_for_idle_gap && e.kind() == std::io::ErrorKind::TimedOut;
                break;
            }
        }
        let rec_type = hdr[0];
        let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if rec_len > 16_384 + 256 {
            break;
        }
        let mut body = vec![0u8; rec_len];
        if with_optional_timeout(rem(), target.read_exact(&mut body))
            .await
            .is_err()
        {
            break;
        }
        match rec_type {
            RECORD_HANDSHAKE => {
                // TLS 1.3 sends nothing but encrypted records after ServerHello; a
                // plaintext handshake record (Certificate...) means a TLS 1.2 dest, whose
                // flight cannot be mimicked, so stop instead of reading it to the end.
                if saw_server_hello {
                    break;
                }
                // Parse ServerHello cipher suite: [0x02, len(3), ver(2), random(32), sid_len(1), sid..., cipher(2)]
                if !saw_server_hello && body.len() >= 41 && body[0] == 0x02 {
                    // Reject HelloRetryRequest (RFC 8446 §4.1.4 magic random) immediately
                    // instead of waiting 3s for encrypted handshake records that won't arrive.
                    if &body[6..38] == crate::tls::HRR_RANDOM.as_slice() {
                        break;
                    }
                    let sid_len = body[38] as usize;
                    if body.len() >= 39 + sid_len + 2 {
                        let cs_id = u16::from_be_bytes([body[39 + sid_len], body[40 + sid_len]]);
                        mimic.forced_cipher_suite = CipherSuite::from_id(cs_id);
                        mimic.preferred_group =
                            body.get(42 + sid_len..).and_then(server_hello_group);
                        saw_server_hello = true;
                    }
                }
            }
            RECORD_CHANGE_CIPHER_SPEC => {
                mimic.send_ccs = Some(true);
            }
            RECORD_APPLICATION_DATA => {
                if saw_server_hello {
                    if mimic.send_ccs.is_none() {
                        mimic.send_ccs = Some(false);
                    }
                    mimic.encrypted_hs_record_lens.push(rec_len);
                }
            }
            _ => break,
        }
    }

    if ended_by_idle_gap && saw_server_hello {
        store_dest_record_count(count_key, mimic.encrypted_hs_record_lens.len());
    }

    if saw_server_hello {
        Some(mimic)
    } else {
        None
    }
}

/// Reads the key_share group from a ServerHello, given the bytes after its
/// compression method (the extension block).
fn server_hello_group(extensions: &[u8]) -> Option<u16> {
    let total = usize::from(u16::from_be_bytes(extensions.get(..2)?.try_into().ok()?));
    let mut rest = extensions.get(2..2 + total)?;
    while let [t0, t1, l0, l1, tail @ ..] = rest {
        let len = usize::from(u16::from_be_bytes([*l0, *l1]));
        let body = tail.get(..len)?;
        if u16::from_be_bytes([*t0, *t1]) == crate::tls::EXT_KEY_SHARE {
            return Some(u16::from_be_bytes(body.get(..2)?.try_into().ok()?));
        }
        rest = &tail[len..];
    }
    None
}

/// Idle gap after the last observed encrypted record: ~1.5x the connect RTT plus
/// scheduling slack, clamped to `[15ms, 80ms]`.
fn probe_post_record_idle(connect_rtt: Duration) -> Duration {
    (connect_rtt.saturating_mul(3) / 2 + Duration::from_millis(5))
        .clamp(DEST_PROBE_POST_RECORD_IDLE_MIN, DEST_PROBE_POST_RECORD_IDLE)
}

async fn fallback_splice(
    client: TcpStream,
    initial_bytes: &[u8],
    config: &RealityConfig,
) -> Result<()> {
    let mut target = with_optional_timeout(
        config.dest_connect_timeout,
        connect_tcp_host(&config.dest.host, config.dest.port),
    )
    .await?;
    configure_tcp_stream(&target);
    configure_tcp_stream(&client);
    if !initial_bytes.is_empty() {
        with_optional_timeout(config.dest_connect_timeout, target.write_all(initial_bytes)).await?;
    }
    let mut timeouts = RelayTimeouts::default();
    if let Some(idle) = config.fallback_idle_timeout {
        timeouts.idle = idle;
    }
    let _ = relay_bidirectional_with_timeouts(client, target, timeouts).await;
    Ok(())
}

/// Builds a REALITY-authenticated TLS 1.3 `ClientHello` handshake message
/// (for cross-crate integration tests).
#[doc(hidden)]
pub fn build_reality_client_hello_for_test(
    server_pub: &[u8; 32],
    client_secret: &StaticSecret,
    sni: &str,
    short_id: [u8; 8],
    timestamp: u32,
) -> (Vec<u8>, [u8; 32]) {
    let client_pub = X25519PublicKey::from(client_secret).to_bytes();
    let shares = [(crate::tls::GROUP_X25519, client_pub.as_slice())];
    build_reality_client_hello_with_shares(
        server_pub,
        client_secret,
        sni,
        short_id,
        timestamp,
        &shares,
    )
}

/// [`build_reality_client_hello_for_test`] with explicit key shares.
pub(crate) fn build_reality_client_hello_with_shares(
    server_pub: &[u8; 32],
    client_secret: &StaticSecret,
    sni: &str,
    short_id: [u8; 8],
    timestamp: u32,
    shares: &[(u16, &[u8])],
) -> (Vec<u8>, [u8; 32]) {
    let mut random = [0u8; 32];
    getrandom::fill(&mut random).expect("random");

    let zero_sid = [0u8; 32];
    // Chrome / uTLS HelloChrome signature_algorithms: no Ed25519 (0x0807).
    let mut ch = crate::tls::build_client_hello_with_shares(
        &random,
        &zero_sid,
        &[0x1301, 0x1303],
        sni,
        &["h2", "http/1.1"],
        shares,
        &[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601],
    );

    let shared = client_secret.diffie_hellman(&X25519PublicKey::from(*server_pub));
    let hkdf = Hkdf::<Sha256>::new(Some(&random[..20]), shared.as_bytes());
    let mut auth_key = [0u8; 32];
    hkdf.expand(b"REALITY", &mut auth_key).expect("HKDF expand");

    let mut plain = [0u8; 16];
    plain[0] = 1;
    plain[1] = 8;
    plain[2] = 2;
    plain[4..8].copy_from_slice(&timestamp.to_be_bytes());
    plain[8..16].copy_from_slice(&short_id);

    let cipher = Aes256Gcm::new_from_slice(&auth_key).expect("AES-256-GCM key");
    let sealed = cipher
        .encrypt(
            Nonce::from_slice(&random[20..32]),
            Payload {
                msg: &plain,
                aad: &ch,
            },
        )
        .expect("AES-256-GCM seal");
    ch[39..71].copy_from_slice(&sealed);
    (ch, auth_key)
}

/// Verifies a REALITY temporary certificate's HMAC-SHA512 signature and returns
/// its Ed25519 public key (for cross-crate integration tests).
#[doc(hidden)]
pub fn verify_reality_cert_hmac_for_test(cert_der: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let sig_pos = cert_der.len() - 64;
    assert_eq!(&cert_der[sig_pos - 3..sig_pos], &[0x03, 0x41, 0x00]);
    let cert_sig = &cert_der[sig_pos..];

    let pub_marker = [0x03u8, 0x21, 0x00];
    let pub_start = cert_der
        .windows(3)
        .position(|w| w == pub_marker)
        .expect("Ed25519 SPKI bit string")
        + 3;
    let mut ed_pub = [0u8; 32];
    ed_pub.copy_from_slice(&cert_der[pub_start..pub_start + 32]);

    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(auth_key).expect("HMAC-SHA512 key");
    mac.update(&ed_pub);
    assert_eq!(mac.finalize().into_bytes().as_slice(), cert_sig);
    ed_pub
}
