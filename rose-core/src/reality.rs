use crate::tls::{
    build_client_hello_handshake, complete_tls13_server_handshake, decode_base64_url,
    encode_base64_url_nopad, read_client_hello, ParsedClientHello, ServerSigningKey, TlsStream,
};
use crate::{Endpoint, Error, Result};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha512};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

#[cfg(test)]
#[path = "../tests/unit/reality.rs"]
mod tests;

/// Configuration for XTLS/REALITY inbound termination.
#[derive(Clone, Debug)]
pub struct RealityConfig {
    /// Allowed SNI values (e.g. `["www.apple.com"]`). Empty accepts any SNI.
    pub server_names: Vec<String>,
    /// 32-byte X25519 static private key.
    pub private_key: [u8; 32],
    /// Allowed 8-byte short IDs (right-padded with zeros). Empty defaults to `{[0u8; 8]}`.
    pub short_ids: Vec<[u8; 8]>,
    /// Fallback camouflage destination for active probers or unauthorized clients.
    pub dest: Endpoint,
    /// Optional maximum allowed clock skew between client timestamp and server time.
    pub max_time_diff: Option<Duration>,
    /// Optional ALPN protocols to negotiate with authenticated REALITY clients.
    pub alpn: Vec<String>,
}

impl RealityConfig {
    pub fn new(private_key: [u8; 32], dest: Endpoint) -> Self {
        Self {
            server_names: Vec::new(),
            private_key,
            short_ids: Vec::new(),
            dest,
            max_time_diff: None,
            alpn: Vec::new(),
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

    pub fn with_alpn(mut self, alpn: Vec<String>) -> Self {
        self.alpn = alpn;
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
    if bytes.len() % 2 != 0 || bytes.len() > 16 {
        return Err(Error::InvalidRealityConfig(format!(
            "invalid short_id {hex_str:?}: expected even hex length <= 16"
        )));
    }
    let mut out = [0u8; 8];
    for (i, pair) in bytes.chunks_exact(2).enumerate() {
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

/// Outcome of a REALITY server handshake.
pub enum HandshakeOutcome {
    Authenticated(TlsStream),
    FallbackHandled,
}

/// Asynchronously performs a REALITY server handshake on `stream`,
/// transparently falling back to `config.dest` on authentication failure.
pub async fn server_handshake(
    mut stream: TcpStream,
    config: &RealityConfig,
) -> Result<HandshakeOutcome> {
    let client_hello = match read_client_hello(&mut stream).await? {
        Ok(hello) => hello,
        Err(raw_bytes) => {
            fallback_splice(stream, &raw_bytes, &config.dest).await?;
            return Ok(HandshakeOutcome::FallbackHandled);
        }
    };

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let Some(auth_key) = verify_client_hello(&client_hello, config, now_unix) else {
        fallback_splice(stream, &client_hello.raw_wire_bytes, &config.dest).await?;
        return Ok(HandshakeOutcome::FallbackHandled);
    };

    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed)
        .map_err(|_| Error::TlsHandshake("random generation failed".to_owned()))?;
    let ed_key = Ed25519SigningKey::from_bytes(&seed);
    let ed_pub = ed_key.verifying_key().to_bytes();
    let cert_der = build_reality_ed25519_cert(&ed_pub, &auth_key);

    let tls_stream = complete_tls13_server_handshake(
        stream,
        &client_hello,
        &[cert_der],
        &ServerSigningKey::Ed25519(ed_key),
        &config.alpn,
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
    if !config.server_names.is_empty() {
        let sni = hello.sni.as_deref()?;
        if !config.server_names.iter().any(|allowed| allowed == sni) {
            return None;
        }
    }
    let client_x25519 = hello.x25519_key_share()?;
    let mut client_pub_bytes = [0u8; 32];
    client_pub_bytes.copy_from_slice(client_x25519);

    let server_secret = StaticSecret::from(config.private_key);
    let shared = server_secret.diffie_hellman(&X25519PublicKey::from(client_pub_bytes));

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

    if let Some(max_diff) = config.max_time_diff {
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
        .effective_short_ids()
        .iter()
        .any(|allowed| *allowed == short_id)
    {
        return None;
    }

    Some(auth_key)
}

pub(crate) fn build_reality_ed25519_cert(ed25519_pub: &[u8; 32], auth_key: &[u8; 32]) -> Vec<u8> {
    let ed25519_alg_id = der_sequence(&[0x06, 0x03, 0x2b, 0x65, 0x70]);
    let version = der_wrap(0xa0, &der_integer(&[0x02]));
    let mut serial = [0u8; 8];
    let _ = getrandom::getrandom(&mut serial);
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

async fn fallback_splice(
    mut client: TcpStream,
    initial_bytes: &[u8],
    dest: &Endpoint,
) -> Result<()> {
    let target_addr = dest.resolve().await?;
    let mut target = TcpStream::connect(target_addr).await?;
    if !initial_bytes.is_empty() {
        target.write_all(initial_bytes).await?;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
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
    let mut random = [0u8; 32];
    getrandom::getrandom(&mut random).expect("random");

    let zero_sid = [0u8; 32];
    let mut ch = build_client_hello_handshake(
        &random,
        &zero_sid,
        &[0x1301, 0x1303],
        sni,
        &["h2", "http/1.1"],
        &client_pub,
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
