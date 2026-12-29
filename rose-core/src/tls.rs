use crate::{Error, Result};
use crate::aes_gcm::aead::{AeadInPlace, KeyInit};
use crate::aes_gcm::{Aes128Gcm, Aes256Gcm};
use crate::chacha20poly1305::ChaCha20Poly1305;
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey as _};
use ed25519_dalek::Signer as Ed25519Signer;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p256::elliptic_curve::zeroize::{Zeroize, Zeroizing};
use p256::ecdsa::signature::RandomizedSigner;
use rand_core::OsRng;
use rsa::pkcs1::DecodeRsaPrivateKey;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};

#[cfg(test)]
#[path = "../tests/unit/tls.rs"]
pub(crate) mod tests;

pub const RECORD_CHANGE_CIPHER_SPEC: u8 = 0x14;
pub const RECORD_ALERT: u8 = 0x15;
pub const RECORD_HANDSHAKE: u8 = 0x16;
pub const RECORD_APPLICATION_DATA: u8 = 0x17;

pub const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const HANDSHAKE_SERVER_HELLO: u8 = 0x02;
const HANDSHAKE_ENCRYPTED_EXTENSIONS: u8 = 0x08;
const HANDSHAKE_CERTIFICATE: u8 = 0x0b;
const HANDSHAKE_CERTIFICATE_VERIFY: u8 = 0x0f;
const HANDSHAKE_FINISHED: u8 = 0x14;
const HANDSHAKE_KEY_UPDATE: u8 = 0x18;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
pub(crate) const EXT_KEY_SHARE: u16 = 0x0033;

/// RFC 8446 §4.1.4 SHA-256("HelloRetryRequest") magic ServerHello.random.
pub(crate) const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
    0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
    0x33, 0x9c,
];

/// Default server TLS 1.3 cipher suite preference order.
const SERVER_CIPHER_PREFERENCE: [CipherSuite; 3] = [
    CipherSuite::Aes128GcmSha256,
    CipherSuite::Aes256GcmSha384,
    CipherSuite::ChaCha20Poly1305Sha256,
];

pub const TLS_VERSION_1_3: u16 = 0x0304;
pub const GROUP_SECP256R1: u16 = 0x0017;
pub const GROUP_X25519: u16 = 0x001d;
pub const GROUP_X25519_MLKEM768: u16 = 0x11ec;

/// Encapsulation key and ciphertext sizes of ML-KEM-768 (FIPS 203). In an
/// X25519MLKEM768 key share either one is followed by the 32-byte X25519 key.
const MLKEM768_ENCAPSULATION_KEY_LEN: usize = 1184;
#[cfg(test)]
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

const SIG_ECDSA_SECP256R1_SHA256: u16 = 0x0403;
pub(crate) const SIG_RSA_PSS_RSAE_SHA256: u16 = 0x0804;
pub(crate) const SIG_RSA_PSS_RSAE_SHA384: u16 = 0x0805;
pub(crate) const SIG_RSA_PSS_RSAE_SHA512: u16 = 0x0806;
const SIG_ED25519: u16 = 0x0807;

const MAX_PLAINTEXT_RECORD: usize = 16_384;
/// Plaintext sealed per `poll_write`: two full records, which is one relay buffer, so a bulk
/// relay hands both to the socket in a single write.
const MAX_PLAINTEXT_PER_WRITE: usize = 2 * MAX_PLAINTEXT_RECORD;
const MAX_CIPHERTEXT_RECORD: usize = 16_384 + 256;
const MAX_CLIENT_HELLO_BYTES: usize = 65_536;

/// Supported TLS 1.3 cipher suites (RFC 8446).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CipherSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl CipherSuite {
    pub fn from_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    pub const fn id(self) -> u16 {
        match self {
            Self::Aes128GcmSha256 => 0x1301,
            Self::Aes256GcmSha384 => 0x1302,
            Self::ChaCha20Poly1305Sha256 => 0x1303,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn hash_alg(self) -> HashAlg {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => HashAlg::Sha256,
            Self::Aes256GcmSha384 => HashAlg::Sha384,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HashAlg {
    Sha256,
    Sha384,
}

impl HashAlg {
    fn len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    fn empty_hash(self) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest([]).to_vec(),
            Self::Sha384 => Sha384::digest([]).to_vec(),
        }
    }

    fn hkdf_extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Hkdf::<Sha256>::extract(Some(salt), ikm).0.to_vec(),
            Self::Sha384 => Hkdf::<Sha384>::extract(Some(salt), ikm).0.to_vec(),
        }
    }

    fn hkdf_expand_label(self, secret: &[u8], label: &[u8], context: &[u8], out_len: usize) -> Vec<u8> {
        let full_label_len = 6 + label.len();
        let mut hkdf_label = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
        hkdf_label.extend_from_slice(&(out_len as u16).to_be_bytes());
        hkdf_label.push(full_label_len as u8);
        hkdf_label.extend_from_slice(b"tls13 ");
        hkdf_label.extend_from_slice(label);
        hkdf_label.push(context.len() as u8);
        hkdf_label.extend_from_slice(context);

        let mut out = vec![0u8; out_len];
        match self {
            Self::Sha256 => {
                let hkdf = Hkdf::<Sha256>::from_prk(secret).expect("valid SHA-256 PRK length");
                hkdf.expand(&hkdf_label, &mut out)
                    .expect("valid HKDF-SHA256 output length");
            }
            Self::Sha384 => {
                let hkdf = Hkdf::<Sha384>::from_prk(secret).expect("valid SHA-384 PRK length");
                hkdf.expand(&hkdf_label, &mut out)
                    .expect("valid HKDF-SHA384 output length");
            }
        }
        out
    }

    fn derive_secret(self, secret: &[u8], label: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
        self.hkdf_expand_label(secret, label, transcript_hash, self.len())
    }

    fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => {
                let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC key");
                mac.update(data);
                mac.finalize().into_bytes().to_vec()
            }
            Self::Sha384 => {
                let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(key).expect("HMAC key");
                mac.update(data);
                mac.finalize().into_bytes().to_vec()
            }
        }
    }
}

enum Transcript {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl Transcript {
    fn new(alg: HashAlg) -> Self {
        match alg {
            HashAlg::Sha256 => Self::Sha256(Sha256::new()),
            HashAlg::Sha384 => Self::Sha384(Sha384::new()),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(data),
            Self::Sha384(h) => h.update(data),
        }
    }

    fn current_hash(&self) -> Vec<u8> {
        match self {
            Self::Sha256(h) => h.clone().finalize().to_vec(),
            Self::Sha384(h) => h.clone().finalize().to_vec(),
        }
    }
}

/// RSA-PSS (blinded, salt length = digest length) signature over `message`,
/// borrowing the private key instead of cloning it for every handshake.
pub(crate) fn rsa_pss_sign(key: &rsa::RsaPrivateKey, scheme: u16, message: &[u8]) -> Result<Vec<u8>> {
    let mut rng = OsRng;
    let signed = match scheme {
        SIG_RSA_PSS_RSAE_SHA256 => key.sign_with_rng(
            &mut rng,
            rsa::Pss::new_blinded::<Sha256>(),
            &Sha256::digest(message),
        ),
        SIG_RSA_PSS_RSAE_SHA384 => key.sign_with_rng(
            &mut rng,
            rsa::Pss::new_blinded::<Sha384>(),
            &Sha384::digest(message),
        ),
        SIG_RSA_PSS_RSAE_SHA512 => key.sign_with_rng(
            &mut rng,
            rsa::Pss::new_blinded::<Sha512>(),
            &Sha512::digest(message),
        ),
        _ => {
            return Err(Error::TlsHandshake(format!(
                "unsupported RSA-PSS signature scheme 0x{scheme:04x}"
            )));
        }
    };
    signed.map_err(|e| Error::TlsHandshake(format!("RSA-PSS signing failed: {e}")))
}

/// Supported server signing keys for TLS 1.3 `CertificateVerify`.
#[derive(Clone)]
pub enum ServerSigningKey {
    Ed25519(ed25519_dalek::SigningKey),
    EcdsaP256(p256::ecdsa::SigningKey),
    Rsa(Arc<rsa::RsaPrivateKey>),
}

impl std::fmt::Debug for ServerSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ed25519(_) => f.write_str("ServerSigningKey::Ed25519(..)"),
            Self::EcdsaP256(_) => f.write_str("ServerSigningKey::EcdsaP256(..)"),
            Self::Rsa(_) => f.write_str("ServerSigningKey::Rsa(..)"),
        }
    }
}

impl ServerSigningKey {
    /// Parses a PEM-encoded PKCS#8 (`PRIVATE KEY`), SEC1 (`EC PRIVATE KEY`), or
    /// PKCS#1 (`RSA PRIVATE KEY`) private key.
    pub fn from_pem(pem: &str) -> Result<Self> {
        if let Ok(key) = ed25519_dalek::SigningKey::from_pkcs8_pem(pem) {
            return Ok(Self::Ed25519(key));
        }
        if let Ok(key) = p256::ecdsa::SigningKey::from_pkcs8_pem(pem) {
            return Ok(Self::EcdsaP256(key));
        }
        if let Ok(secret) = p256::SecretKey::from_sec1_pem(pem) {
            return Ok(Self::EcdsaP256(p256::ecdsa::SigningKey::from(secret)));
        }
        if let Ok(key) = rsa::RsaPrivateKey::from_pkcs8_pem(pem) {
            return Ok(Self::Rsa(Arc::new(key)));
        }
        if let Ok(key) = rsa::RsaPrivateKey::from_pkcs1_pem(pem) {
            return Ok(Self::Rsa(Arc::new(key)));
        }
        Err(Error::InvalidTlsConfig(
            "unsupported or malformed private key PEM (expected Ed25519, ECDSA P-256, or RSA)"
                .to_owned(),
        ))
    }

    fn sign_tls13_verify(
        &self,
        client_schemes: &[u16],
        transcript_hash: &[u8],
    ) -> Result<(u16, Vec<u8>)> {
        let mut content = Vec::with_capacity(64 + 34 + transcript_hash.len());
        content.extend_from_slice(&[0x20u8; 64]);
        content.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
        content.extend_from_slice(transcript_hash);

        match self {
            Self::Ed25519(key) => {
                if !client_schemes.is_empty() && !client_schemes.contains(&SIG_ED25519) {
                    return Err(Error::TlsHandshake(
                        "client does not support Ed25519 signature scheme".to_owned(),
                    ));
                }
                let sig = key.sign(&content);
                Ok((SIG_ED25519, sig.to_bytes().to_vec()))
            }
            Self::EcdsaP256(key) => {
                if !client_schemes.is_empty() && !client_schemes.contains(&SIG_ECDSA_SECP256R1_SHA256)
                {
                    return Err(Error::TlsHandshake(
                        "client does not support ecdsa_secp256r1_sha256".to_owned(),
                    ));
                }
                let mut rng = OsRng;
                let sig: p256::ecdsa::DerSignature = key.sign_with_rng(&mut rng, &content);
                Ok((SIG_ECDSA_SECP256R1_SHA256, sig.as_bytes().to_vec()))
            }
            Self::Rsa(key) => {
                let scheme = if client_schemes.is_empty()
                    || client_schemes.contains(&SIG_RSA_PSS_RSAE_SHA256)
                {
                    SIG_RSA_PSS_RSAE_SHA256
                } else if client_schemes.contains(&SIG_RSA_PSS_RSAE_SHA384) {
                    SIG_RSA_PSS_RSAE_SHA384
                } else if client_schemes.contains(&SIG_RSA_PSS_RSAE_SHA512) {
                    SIG_RSA_PSS_RSAE_SHA512
                } else {
                    return Err(Error::TlsHandshake(
                        "client does not support RSA-PSS signature schemes".to_owned(),
                    ));
                };
                let sig = rsa_pss_sign(key, scheme, &content)?;
                Ok((scheme, sig))
            }
        }
    }
    fn matches_spki_der(&self, spki_der: &[u8]) -> bool {
        match self {
            Self::Ed25519(key) => ed25519_dalek::VerifyingKey::from_public_key_der(spki_der)
                .is_ok_and(|pk| pk == key.verifying_key()),
            Self::EcdsaP256(key) => p256::PublicKey::from_public_key_der(spki_der)
                .is_ok_and(|pk| pk == p256::PublicKey::from(key.verifying_key())),
            Self::Rsa(key) => rsa::RsaPublicKey::from_public_key_der(spki_der)
                .is_ok_and(|pk| pk == rsa::RsaPublicKey::from(key.as_ref())),
        }
    }
}

/// `(tag, full_tlv, value, rest)` of one DER TLV element.
type DerTlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

fn read_der_tlv(input: &[u8]) -> Option<DerTlv<'_>> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (header_len, len) = if len_byte < 0x80 {
        (2usize, len_byte as usize)
    } else {
        let num_bytes = (len_byte & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | (b as usize);
        }
        (2 + num_bytes, len)
    };
    let end = header_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[..end], &input[header_len..end], &input[end..]))
}

fn extract_leaf_spki(cert_der: &[u8]) -> Result<&[u8]> {
    let (outer_tag, _, outer_val, outer_rest) = read_der_tlv(cert_der).ok_or_else(|| {
        Error::InvalidTlsConfig("malformed leaf X.509 certificate DER".to_owned())
    })?;
    if outer_tag != 0x30 || !outer_rest.is_empty() {
        return Err(Error::InvalidTlsConfig(
            "leaf X.509 certificate is not a valid DER SEQUENCE".to_owned(),
        ));
    }
    let (tbs_tag, _, mut tbs_val, _) = read_der_tlv(outer_val).ok_or_else(|| {
        Error::InvalidTlsConfig("malformed X.509 tbsCertificate".to_owned())
    })?;
    if tbs_tag != 0x30 {
        return Err(Error::InvalidTlsConfig(
            "X.509 tbsCertificate is not a DER SEQUENCE".to_owned(),
        ));
    }
    // Optional explicit [0] version
    if let Some((0xa0, _, _, rest)) = read_der_tlv(tbs_val) {
        tbs_val = rest;
    }
    // Skip: serialNumber, signature, issuer, validity, subject (5 elements)
    for _ in 0..5 {
        let (_, _, _, rest) = read_der_tlv(tbs_val).ok_or_else(|| {
            Error::InvalidTlsConfig("truncated X.509 tbsCertificate fields".to_owned())
        })?;
        tbs_val = rest;
    }
    let (spki_tag, spki_tlv, _, _) = read_der_tlv(tbs_val).ok_or_else(|| {
        Error::InvalidTlsConfig("missing X.509 subjectPublicKeyInfo".to_owned())
    })?;
    if spki_tag != 0x30 {
        return Err(Error::InvalidTlsConfig(
            "X.509 subjectPublicKeyInfo is not a DER SEQUENCE".to_owned(),
        ));
    }
    Ok(spki_tlv)
}

/// Builds a minimal valid DER-encoded self-signed Ed25519 X.509 certificate
/// matching `key`, intended for unit and integration tests.
#[doc(hidden)]
pub fn build_test_ed25519_cert(key: &ed25519_dalek::SigningKey) -> Vec<u8> {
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
    fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut content = Vec::with_capacity(1 + bytes.len());
        content.push(0x00);
        content.extend_from_slice(bytes);
        der_wrap(0x03, &content)
    }

    let ed25519_alg_id = der_wrap(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);
    let version = der_wrap(0xa0, &der_wrap(0x02, &[0x02]));
    let serial = der_wrap(0x02, &[0x01]);
    let empty_name = der_wrap(0x30, &[]);
    let mut validity_inner = Vec::new();
    validity_inner.extend_from_slice(&der_wrap(0x17, b"200101000000Z"));
    validity_inner.extend_from_slice(&der_wrap(0x17, b"491231235959Z"));
    let validity = der_wrap(0x30, &validity_inner);

    let pub_bytes = key.verifying_key().to_bytes();
    let mut spki_inner = Vec::with_capacity(ed25519_alg_id.len() + 36);
    spki_inner.extend_from_slice(&ed25519_alg_id);
    spki_inner.extend_from_slice(&der_bit_string(&pub_bytes));
    let spki = der_wrap(0x30, &spki_inner);

    let mut tbs_inner = Vec::new();
    tbs_inner.extend_from_slice(&version);
    tbs_inner.extend_from_slice(&serial);
    tbs_inner.extend_from_slice(&ed25519_alg_id);
    tbs_inner.extend_from_slice(&empty_name);
    tbs_inner.extend_from_slice(&validity);
    tbs_inner.extend_from_slice(&empty_name);
    tbs_inner.extend_from_slice(&spki);
    let tbs = der_wrap(0x30, &tbs_inner);

    let sig = key.sign(&tbs);
    let sig_bits = der_bit_string(&sig.to_bytes());
    let mut cert_inner = Vec::with_capacity(tbs.len() + ed25519_alg_id.len() + sig_bits.len());
    cert_inner.extend_from_slice(&tbs);
    cert_inner.extend_from_slice(&ed25519_alg_id);
    cert_inner.extend_from_slice(&sig_bits);
    der_wrap(0x30, &cert_inner)
}

/// Shared ASCII case-insensitive, trimmed DNS SNI matcher used consistently
/// across TCP TLS, REALITY, and QUIC.
pub(crate) fn matches_server_names(allowed_names: &[String], sni: Option<&str>) -> bool {
    if !allowed_names.iter().any(|allowed| !allowed.trim().is_empty()) {
        return true;
    }
    let Some(sni) = sni.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    allowed_names.iter().any(|allowed| {
        let trimmed = allowed.trim();
        !trimmed.is_empty() && trimmed.eq_ignore_ascii_case(sni)
    })
}

/// Configuration for standard TLS 1.3 inbound termination.
#[derive(Clone, Debug)]
pub struct TlsConfig {
    /// DER-encoded X.509 certificate chain (leaf first).
    pub certificate_chain: Vec<Vec<u8>>,
    pub signing_key: ServerSigningKey,
    /// Optional ALPN protocols (e.g. `["h2", "http/1.1"]`).
    pub alpn: Vec<String>,
    /// Optional expected SNI values. Empty accepts any SNI.
    pub server_names: Vec<String>,
}

impl TlsConfig {
    pub fn from_pem(certificate_pem: &str, private_key_pem: &str) -> Result<Self> {
        let certificate_chain = parse_pem_certificates(certificate_pem)?;
        if certificate_chain.is_empty() {
            return Err(Error::InvalidTlsConfig(
                "certificate PEM contains no CERTIFICATE blocks".to_owned(),
            ));
        }
        let signing_key = ServerSigningKey::from_pem(private_key_pem)?;
        let cfg = Self {
            certificate_chain,
            signing_key,
            alpn: Vec::new(),
            server_names: Vec::new(),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_pem_files(
        certificate_path: impl AsRef<std::path::Path>,
        private_key_path: impl AsRef<std::path::Path>,
    ) -> Result<Self> {
        let cert_pem = std::fs::read_to_string(certificate_path)?;
        let key_pem = std::fs::read_to_string(private_key_path)?;
        Self::from_pem(&cert_pem, &key_pem)
    }

    pub fn with_alpn(mut self, alpn: Vec<String>) -> Self {
        self.alpn = alpn;
        self
    }

    pub fn with_server_names(mut self, server_names: Vec<String>) -> Self {
        self.server_names = server_names;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.certificate_chain.is_empty()
            || self.certificate_chain.iter().any(|cert| cert.is_empty())
        {
            return Err(Error::InvalidTlsConfig(
                "TLS certificate chain must not be empty".to_owned(),
            ));
        }
        let spki = extract_leaf_spki(&self.certificate_chain[0])?;
        if !self.signing_key.matches_spki_der(spki) {
            return Err(Error::InvalidTlsConfig(
                "TLS private key does not match leaf certificate public key".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Parsed TLS `ClientHello` alongside the exact raw record bytes received on
/// the wire (used by REALITY for both AAD verification and fallback splicing).
pub struct ParsedClientHello {
    pub raw_wire_bytes: Vec<u8>,
    pub handshake_bytes: Vec<u8>,
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub session_id_offset: usize,
    pub cipher_suites: Vec<u16>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub signature_algorithms: Vec<u16>,
    pub supported_groups: Vec<u16>,
    pub supports_tls13: bool,
    pub key_shares: Vec<(u16, Vec<u8>)>,
}

impl ParsedClientHello {
    pub fn x25519_key_share(&self) -> Option<&[u8]> {
        self.key_shares
            .iter()
            .find(|(group, key)| *group == GROUP_X25519 && key.len() == 32)
            .map(|(_, key)| key.as_slice())
    }

    /// Splits the X25519MLKEM768 share into its ML-KEM-768 encapsulation key and
    /// X25519 public key.
    pub fn x25519_mlkem768_key_share(&self) -> Option<(&[u8], &[u8; 32])> {
        self.key_shares
            .iter()
            .find(|(group, key)| {
                *group == GROUP_X25519_MLKEM768
                    && key.len() == MLKEM768_ENCAPSULATION_KEY_LEN + 32
            })
            .and_then(|(_, key)| {
                let (mlkem, x25519) = key.split_at(MLKEM768_ENCAPSULATION_KEY_LEN);
                Some((mlkem, x25519.try_into().ok()?))
            })
    }
}

/// Asynchronously reads an initial TLS `ClientHello` from `stream`, preserving
/// all raw bytes read so REALITY can transparently splice failed connections.
pub async fn read_client_hello<R: AsyncRead + Unpin>(
    stream: &mut R,
) -> io::Result<std::result::Result<ParsedClientHello, Vec<u8>>> {
    let mut raw_wire_bytes = Vec::new();
    let mut handshake_bytes = Vec::new();
    let mut expected_handshake_len: Option<usize> = None;

    loop {
        let mut header = [0u8; 5];
        let mut read_so_far = 0;
        while read_so_far < 5 {
            let n = stream.read(&mut header[read_so_far..]).await?;
            if n == 0 {
                raw_wire_bytes.extend_from_slice(&header[..read_so_far]);
                return Ok(Err(raw_wire_bytes));
            }
            read_so_far += n;
            if header[0] != RECORD_HANDSHAKE || (read_so_far >= 2 && header[1] != 0x03) {
                raw_wire_bytes.extend_from_slice(&header[..read_so_far]);
                return Ok(Err(raw_wire_bytes));
            }
        }
        raw_wire_bytes.extend_from_slice(&header);

        let content_type = header[0];
        let record_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if content_type != RECORD_HANDSHAKE
            || header[1] != 0x03
            || record_len == 0
            || record_len > MAX_CIPHERTEXT_RECORD
            || handshake_bytes.len() + record_len > MAX_CLIENT_HELLO_BYTES
        {
            return Ok(Err(raw_wire_bytes));
        }

        let start = raw_wire_bytes.len();
        raw_wire_bytes.resize(start + record_len, 0);
        stream.read_exact(&mut raw_wire_bytes[start..]).await?;
        handshake_bytes.extend_from_slice(&raw_wire_bytes[start..]);

        if expected_handshake_len.is_none() && handshake_bytes.len() >= 4 {
            if handshake_bytes[0] != HANDSHAKE_CLIENT_HELLO {
                return Ok(Err(raw_wire_bytes));
            }
            let body_len = ((handshake_bytes[1] as usize) << 16)
                | ((handshake_bytes[2] as usize) << 8)
                | (handshake_bytes[3] as usize);
            let total = 4 + body_len;
            if total > MAX_CLIENT_HELLO_BYTES {
                return Ok(Err(raw_wire_bytes));
            }
            expected_handshake_len = Some(total);
        }

        if let Some(total) = expected_handshake_len
            && handshake_bytes.len() >= total
        {
            handshake_bytes.truncate(total);
            break;
        }
    }

    match parse_client_hello_handshake(handshake_bytes, raw_wire_bytes) {
        Ok(parsed) => Ok(Ok(parsed)),
        Err(raw) => Ok(Err(raw)),
    }
}

fn parse_client_hello_handshake(
    handshake_bytes: Vec<u8>,
    raw_wire_bytes: Vec<u8>,
) -> std::result::Result<ParsedClientHello, Vec<u8>> {
    let b = &handshake_bytes;
    if b.len() < 4 + 2 + 32 + 1 || b[0] != HANDSHAKE_CLIENT_HELLO {
        return Err(raw_wire_bytes);
    }
    let mut offset = 6;
    let mut random = [0u8; 32];
    random.copy_from_slice(&b[offset..offset + 32]);
    offset += 32;

    let session_id_len = b[offset] as usize;
    offset += 1;
    let session_id_offset = offset;
    if offset + session_id_len > b.len() || session_id_len > 32 {
        return Err(raw_wire_bytes);
    }
    let session_id = b[offset..offset + session_id_len].to_vec();
    offset += session_id_len;

    if offset + 2 > b.len() {
        return Err(raw_wire_bytes);
    }
    let cs_len = u16::from_be_bytes([b[offset], b[offset + 1]]) as usize;
    offset += 2;
    if cs_len == 0 || !cs_len.is_multiple_of(2) || offset + cs_len > b.len() {
        return Err(raw_wire_bytes);
    }
    let mut cipher_suites = Vec::with_capacity(cs_len / 2);
    for chunk in b[offset..offset + cs_len].as_chunks::<2>().0 {
        cipher_suites.push(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    offset += cs_len;

    if offset >= b.len() {
        return Err(raw_wire_bytes);
    }
    let comp_len = b[offset] as usize;
    offset += 1;
    if offset + comp_len > b.len() {
        return Err(raw_wire_bytes);
    }
    offset += comp_len;

    let mut sni = None;
    let mut alpn = Vec::new();
    let mut signature_algorithms = Vec::new();
    let mut supported_groups = Vec::new();
    let mut supports_tls13 = false;
    let mut key_shares = Vec::new();
    let mut seen_extensions: Vec<u16> = Vec::new();

    if offset + 2 <= b.len() {
        let exts_len = u16::from_be_bytes([b[offset], b[offset + 1]]) as usize;
        offset += 2;
        if offset + exts_len > b.len() {
            return Err(raw_wire_bytes);
        }
        let exts_end = offset + exts_len;
        while offset + 4 <= exts_end {
            let ext_type = u16::from_be_bytes([b[offset], b[offset + 1]]);
            let ext_len = u16::from_be_bytes([b[offset + 2], b[offset + 3]]) as usize;
            offset += 4;
            if offset + ext_len > exts_end {
                return Err(raw_wire_bytes);
            }
            if seen_extensions.contains(&ext_type) {
                return Err(raw_wire_bytes);
            }
            seen_extensions.push(ext_type);
            let ext = &b[offset..offset + ext_len];
            offset += ext_len;

            match ext_type {
                EXT_SERVER_NAME => {
                    if ext.len() >= 5 {
                        let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
                        let mut p = 2;
                        let end = (2 + list_len).min(ext.len());
                        while p + 3 <= end {
                            let name_type = ext[p];
                            let name_len = u16::from_be_bytes([ext[p + 1], ext[p + 2]]) as usize;
                            p += 3;
                            if p + name_len <= end && name_type == 0x00
                                && let Ok(name) = std::str::from_utf8(&ext[p..p + name_len])
                            {
                                sni = Some(name.to_owned());
                            }
                            p += name_len;
                        }
                    }
                }
                EXT_SUPPORTED_GROUPS => {
                    if ext.len() >= 2 {
                        let len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
                        if 2 + len <= ext.len() && len.is_multiple_of(2) {
                            for chunk in ext[2..2 + len].as_chunks::<2>().0 {
                                supported_groups.push(u16::from_be_bytes([chunk[0], chunk[1]]));
                            }
                        }
                    }
                }
                EXT_SIGNATURE_ALGORITHMS => {
                    if ext.len() >= 2 {
                        let len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
                        if 2 + len <= ext.len() && len.is_multiple_of(2) {
                            for chunk in ext[2..2 + len].as_chunks::<2>().0 {
                                signature_algorithms.push(u16::from_be_bytes([chunk[0], chunk[1]]));
                            }
                        }
                    }
                }
                EXT_ALPN => {
                    if ext.len() >= 2 {
                        let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
                        let mut p = 2;
                        let end = (2 + list_len).min(ext.len());
                        while p < end {
                            let plen = ext[p] as usize;
                            p += 1;
                            if p + plen <= end
                                && let Ok(proto) = std::str::from_utf8(&ext[p..p + plen])
                            {
                                alpn.push(proto.to_owned());
                            }
                            p += plen;
                        }
                    }
                }
                EXT_SUPPORTED_VERSIONS => {
                    if !ext.is_empty() {
                        let len = ext[0] as usize;
                        if len < ext.len() && len.is_multiple_of(2) {
                            for chunk in ext[1..1 + len].as_chunks::<2>().0 {
                                if u16::from_be_bytes([chunk[0], chunk[1]]) == TLS_VERSION_1_3 {
                                    supports_tls13 = true;
                                }
                            }
                        }
                    }
                }
                EXT_KEY_SHARE
                    if ext.len() >= 2 => {
                        let len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
                        let mut p = 2;
                        let end = (2 + len).min(ext.len());
                        while p + 4 <= end {
                            let group = u16::from_be_bytes([ext[p], ext[p + 1]]);
                            let klen = u16::from_be_bytes([ext[p + 2], ext[p + 3]]) as usize;
                            p += 4;
                            if p + klen <= end {
                                key_shares.push((group, ext[p..p + klen].to_vec()));
                            }
                            p += klen;
                        }
                    }
                _ => {}
            }
        }
    }

    Ok(ParsedClientHello {
        raw_wire_bytes,
        handshake_bytes,
        random,
        session_id,
        session_id_offset,
        cipher_suites,
        sni,
        alpn,
        signature_algorithms,
        supported_groups,
        supports_tls13,
        key_shares,
    })
}

/// Optional handshake fingerprint mimic parameters observed from a REALITY `dest`
/// so the authenticated server flight mirrors `dest`'s cipher, CCS, and encrypted
/// handshake record framing lengths.
#[derive(Clone, Debug, Default)]
pub(crate) struct HandshakeMimic {
    pub forced_cipher_suite: Option<CipherSuite>,
    /// Key exchange group `dest` picked for the same ClientHello.
    pub preferred_group: Option<u16>,
    pub send_ccs: Option<bool>,
    pub encrypted_hs_record_lens: Vec<usize>,
}

/// Asynchronously performs a standard TLS 1.3 server handshake over `stream`.
pub async fn server_handshake(mut stream: TcpStream, config: &TlsConfig) -> Result<TlsStream> {
    let client_hello = match read_client_hello(&mut stream).await? {
        Ok(hello) => hello,
        Err(_) => {
            let _ = write_plaintext_record(&mut stream, RECORD_ALERT, &[2, 50]).await;
            return Err(Error::TlsHandshake(
                "invalid or truncated TLS ClientHello".to_owned(),
            ));
        }
    };
    if !matches_server_names(&config.server_names, client_hello.sni.as_deref()) {
        let _ = write_plaintext_record(&mut stream, RECORD_ALERT, &[2, 112]).await;
        return Err(Error::TlsHandshake("SNI not allowed".to_owned()));
    }
    complete_tls13_server_handshake_inner(
        stream,
        &client_hello,
        &config.certificate_chain,
        &config.signing_key,
        &config.alpn,
        None,
        true,
        false,
    )
    .await
}

/// Completes an async TLS 1.3 server handshake given an already-parsed
/// `ClientHello`. Used by both standard TLS and REALITY.
pub async fn complete_tls13_server_handshake(
    stream: TcpStream,
    client_hello: &ParsedClientHello,
    certificate_chain: &[Vec<u8>],
    signing_key: &ServerSigningKey,
    server_alpn: &[String],
) -> Result<TlsStream> {
    complete_tls13_server_handshake_inner(
        stream,
        client_hello,
        certificate_chain,
        signing_key,
        server_alpn,
        None,
        false,
        false,
    )
    .await
}

pub(crate) async fn complete_tls13_server_handshake_with_mimic(
    stream: TcpStream,
    client_hello: &ParsedClientHello,
    certificate_chain: &[Vec<u8>],
    signing_key: &ServerSigningKey,
    server_alpn: &[String],
    mimic: Option<&HandshakeMimic>,
) -> Result<TlsStream> {
    complete_tls13_server_handshake_inner(
        stream,
        client_hello,
        certificate_chain,
        signing_key,
        server_alpn,
        mimic,
        false,
        true,
    )
    .await
}

async fn read_client_hello_after_hrr(stream: &mut TcpStream) -> Result<ParsedClientHello> {
    /// ClientHello2 fits in a handful of records; bound the loop against record spam.
    const MAX_CLIENT_HELLO2_RECORDS: usize = 32;
    let mut handshake_bytes = Vec::new();
    let mut expected_handshake_len: Option<usize> = None;
    let mut skipped_ccs = false;
    let mut records = 0usize;

    loop {
        records += 1;
        if records > MAX_CLIENT_HELLO2_RECORDS {
            return Err(Error::TlsHandshake(
                "too many TLS records after HelloRetryRequest".to_owned(),
            ));
        }
        let mut header = [0u8; 5];
        stream.read_exact(&mut header).await?;
        let content_type = header[0];
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if len > MAX_CIPHERTEXT_RECORD {
            return Err(Error::TlsHandshake(
                "oversized TLS record after HelloRetryRequest".to_owned(),
            ));
        }
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await?;

        if content_type == RECORD_CHANGE_CIPHER_SPEC && !skipped_ccs && body == [0x01] {
            skipped_ccs = true;
            continue;
        }
        if content_type == RECORD_ALERT {
            return Err(Error::TlsHandshake(format!(
                "client sent TLS alert after HelloRetryRequest: {body:?}"
            )));
        }
        if content_type != RECORD_HANDSHAKE {
            return Err(Error::TlsHandshake(format!(
                "unexpected TLS record 0x{content_type:02x} after HelloRetryRequest"
            )));
        }
        // RFC 8446 §5.1: zero-length Handshake fragments MUST NOT be sent.
        if body.is_empty() {
            return Err(Error::TlsHandshake(
                "zero-length handshake record after HelloRetryRequest".to_owned(),
            ));
        }
        handshake_bytes.extend_from_slice(&body);
        if handshake_bytes.len() > MAX_CLIENT_HELLO_BYTES {
            return Err(Error::TlsHandshake(
                "ClientHello2 exceeded maximum size".to_owned(),
            ));
        }
        if expected_handshake_len.is_none() && handshake_bytes.len() >= 4 {
            if handshake_bytes[0] != HANDSHAKE_CLIENT_HELLO {
                return Err(Error::TlsHandshake(
                    "expected ClientHello2 after HelloRetryRequest".to_owned(),
                ));
            }
            let msg_len = ((handshake_bytes[1] as usize) << 16)
                | ((handshake_bytes[2] as usize) << 8)
                | (handshake_bytes[3] as usize);
            expected_handshake_len = Some(4 + msg_len);
        }
        if let Some(total) = expected_handshake_len
            && handshake_bytes.len() >= total
        {
            handshake_bytes.truncate(total);
            return parse_client_hello_handshake(handshake_bytes, Vec::new()).map_err(|_| {
                Error::TlsHandshake("malformed ClientHello2 after HelloRetryRequest".to_owned())
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn complete_tls13_server_handshake_inner(
    mut stream: TcpStream,
    initial_client_hello: &ParsedClientHello,
    certificate_chain: &[Vec<u8>],
    signing_key: &ServerSigningKey,
    server_alpn: &[String],
    mimic: Option<&HandshakeMimic>,
    allow_hrr: bool,
    ignore_client_sig_schemes: bool,
) -> Result<TlsStream> {
    if !initial_client_hello.supports_tls13 {
        let _ = write_plaintext_record(&mut stream, RECORD_ALERT, &[2, 70]).await;
        return Err(Error::TlsHandshake(
            "client does not support TLS 1.3".to_owned(),
        ));
    }

    let suite = match select_cipher_suite(&initial_client_hello.cipher_suites, mimic) {
        Some(suite) => suite,
        None => {
            let _ = write_plaintext_record(&mut stream, RECORD_ALERT, &[2, 40]).await;
            return Err(Error::TlsHandshake(
                "no shared TLS 1.3 cipher suite".to_owned(),
            ));
        }
    };
    let hash_alg = suite.hash_alg();

    let selected_alpn = match negotiate_alpn(&initial_client_hello.alpn, server_alpn) {
        Ok(alpn) => alpn,
        Err(err) => {
            let _ = write_plaintext_record(&mut stream, RECORD_ALERT, &[2, 120]).await;
            return Err(err);
        }
    };

    let mut transcript = Transcript::new(hash_alg);
    let owned_ch2: Option<ParsedClientHello>;
    let client_hello: &ParsedClientHello;
    let (selected_group, server_pub_key, shared_secret) =
        match negotiate_key_share(
            initial_client_hello,
            mimic.and_then(|m| m.preferred_group),
        ) {
            Ok(Some(res)) => {
                transcript.update(&initial_client_hello.handshake_bytes);
                owned_ch2 = None;
                client_hello = initial_client_hello;
                res
            }
            Ok(None) if allow_hrr => {
                let target_group = match select_hrr_group(&initial_client_hello.supported_groups) {
                    Some(g) => g,
                    None => {
                        let _ = write_plaintext_record(&mut stream, RECORD_ALERT, &[2, 40]).await;
                        return Err(Error::TlsHandshake(
                            "no shared TLS 1.3 key exchange group".to_owned(),
                        ));
                    }
                };
                // RFC 8446 §4.4.1 synthetic message_hash transcript:
                // message_hash(0xfe) || 0x00 0x00 hash_len || Hash(ClientHello1)
                let mut ch1_transcript = Transcript::new(hash_alg);
                ch1_transcript.update(&initial_client_hello.handshake_bytes);
                let ch1_hash = ch1_transcript.current_hash();
                let mut msg_hash = Vec::with_capacity(4 + ch1_hash.len());
                msg_hash.push(0xfe);
                msg_hash.push(0x00);
                msg_hash.push(0x00);
                msg_hash.push(ch1_hash.len() as u8);
                msg_hash.extend_from_slice(&ch1_hash);

                let hrr = build_hello_retry_request(
                    &initial_client_hello.session_id,
                    suite.id(),
                    target_group,
                );
                let mut hrr_flight = Vec::with_capacity(hrr.len() + 16);
                append_plaintext_record(&mut hrr_flight, RECORD_HANDSHAKE, &hrr);
                if !initial_client_hello.session_id.is_empty() {
                    append_plaintext_record(&mut hrr_flight, RECORD_CHANGE_CIPHER_SPEC, &[0x01]);
                }
                stream.write_all(&hrr_flight).await?;
                stream.flush().await?;

                let ch2 = read_client_hello_after_hrr(&mut stream).await?;
                // RFC 8446 §4.1.2: ClientHello2 must repeat ClientHello1 apart from
                // key_share/cookie/early_data/padding; in particular the SNI that was
                // already checked against `server_names` must not change.
                let same_sni = match (&ch2.sni, &initial_client_hello.sni) {
                    (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                    (None, None) => true,
                    _ => false,
                };
                if !same_sni
                    || ch2.session_id != initial_client_hello.session_id
                    || !ch2.supports_tls13
                    || !ch2.cipher_suites.contains(&suite.id())
                {
                    let _ = write_plaintext_record(&mut stream, RECORD_ALERT, &[2, 47]).await;
                    return Err(Error::TlsHandshake(
                        "ClientHello2 changed SNI/session_id or dropped the negotiated TLS 1.3 suite".to_owned(),
                    ));
                }
                transcript.update(&msg_hash);
                transcript.update(&hrr);
                transcript.update(&ch2.handshake_bytes);
                let res = match negotiate_key_share_for_group(&ch2, target_group) {
                    Ok(Some(res)) => res,
                    Ok(None) => {
                        let _ = write_plaintext_record(&mut stream, RECORD_ALERT, &[2, 47]).await;
                        return Err(Error::TlsHandshake(
                            "ClientHello2 missing requested HelloRetryRequest key_share".to_owned(),
                        ));
                    }
                    Err(err) => {
                        let _ = write_plaintext_record(&mut stream, RECORD_ALERT, &[2, 47]).await;
                        return Err(err);
                    }
                };
                owned_ch2 = Some(ch2);
                client_hello = owned_ch2.as_ref().expect("ch2 populated");
                res
            }
            Ok(None) => {
                let _ = write_plaintext_record(&mut stream, RECORD_ALERT, &[2, 40]).await;
                return Err(Error::TlsHandshake(
                    "client did not provide an X25519MLKEM768, X25519 or secp256r1 key_share".to_owned(),
                ));
            }
            Err(err) => {
                let _ = write_plaintext_record(&mut stream, RECORD_ALERT, &[2, 47]).await;
                return Err(err);
            }
        };

    let mut server_random = [0u8; 32];
    getrandom::fill(&mut server_random)
        .map_err(|_| Error::TlsHandshake("random generation failed".to_owned()))?;

    let server_hello = build_server_hello(
        &server_random,
        &client_hello.session_id,
        suite.id(),
        selected_group,
        &server_pub_key,
    );

    transcript.update(&server_hello);
    let sh_hash = transcript.current_hash();

    let zeros = vec![0u8; hash_alg.len()];
    let empty_hash = hash_alg.empty_hash();
    let early_secret = hash_alg.hkdf_extract(&zeros, &zeros);
    let derived_early = hash_alg.derive_secret(&early_secret, b"derived", &empty_hash);
    let handshake_secret = hash_alg.hkdf_extract(&derived_early, &shared_secret);
    let client_hs_secret = hash_alg.derive_secret(&handshake_secret, b"c hs traffic", &sh_hash);
    let server_hs_secret = hash_alg.derive_secret(&handshake_secret, b"s hs traffic", &sh_hash);

    let mut server_hs_cipher = TrafficCipher::new(suite, server_hs_secret.clone());
    let mut client_hs_cipher = TrafficCipher::new(suite, client_hs_secret.clone());

    let encrypted_extensions = build_encrypted_extensions(selected_alpn.as_deref());
    let certificate_msg = build_certificate_message(certificate_chain);

    transcript.update(&encrypted_extensions);
    transcript.update(&certificate_msg);
    let cert_hash = transcript.current_hash();

    // REALITY authenticates the client via its session_id tag and always signs with the
    // temporary Ed25519 key (xtls/reality hard-codes `sigAlg = Ed25519`), even though
    // browser fingerprints (Chrome/Firefox/Safari) never offer ed25519 (0x0807).
    let offered_schemes: &[u16] = if ignore_client_sig_schemes {
        &[]
    } else {
        &client_hello.signature_algorithms
    };
    let (sig_scheme, signature) = signing_key.sign_tls13_verify(offered_schemes, &cert_hash)?;
    let cert_verify = build_certificate_verify(sig_scheme, &signature);

    transcript.update(&cert_verify);
    let cv_hash = transcript.current_hash();

    let server_finished_key =
        hash_alg.hkdf_expand_label(&server_hs_secret, b"finished", b"", hash_alg.len());
    let server_verify_data = hash_alg.hmac(&server_finished_key, &cv_hash);
    let server_finished = build_handshake_message(HANDSHAKE_FINISHED, &server_verify_data);

    transcript.update(&server_finished);
    let sf_hash = transcript.current_hash();

    let mut flight = Vec::new();
    append_plaintext_record(&mut flight, RECORD_HANDSHAKE, &server_hello);
    let send_ccs = mimic
        .and_then(|m| m.send_ccs)
        .unwrap_or(!client_hello.session_id.is_empty());
    if send_ccs && owned_ch2.is_none() {
        append_plaintext_record(&mut flight, RECORD_CHANGE_CIPHER_SPEC, &[0x01]);
    }
    let mut encrypted_hs = Vec::with_capacity(
        encrypted_extensions.len()
            + certificate_msg.len()
            + cert_verify.len()
            + server_finished.len(),
    );
    encrypted_hs.extend_from_slice(&encrypted_extensions);
    encrypted_hs.extend_from_slice(&certificate_msg);
    encrypted_hs.extend_from_slice(&cert_verify);
    encrypted_hs.extend_from_slice(&server_finished);

    let mimic_lens = mimic
        .map(|m| m.encrypted_hs_record_lens.as_slice())
        .unwrap_or(&[]);
    if !mimic_lens.is_empty() {
        emit_mimic_handshake_records(&mut server_hs_cipher, &encrypted_hs, mimic_lens, &mut flight)?;
    } else {
        for chunk in encrypted_hs.chunks(MAX_PLAINTEXT_RECORD) {
            server_hs_cipher.encrypt_record(RECORD_HANDSHAKE, chunk, &mut flight)?;
        }
    }
    stream.write_all(&flight).await?;
    stream.flush().await?;

    let client_finished_key =
        hash_alg.hkdf_expand_label(&client_hs_secret, b"finished", b"", hash_alg.len());
    let expected_client_verify = hash_alg.hmac(&client_finished_key, &sf_hash);

    const MAX_CLIENT_FINISHED_RECORDS: usize = 8;
    let max_finished_buf = 4 + hash_alg.len();
    let mut hs_buf = Vec::new();
    let mut ccs_count = 0usize;
    let mut record_count = 0usize;
    loop {
        record_count += 1;
        if record_count > MAX_CLIENT_FINISHED_RECORDS {
            return Err(Error::TlsHandshake(
                "too many TLS records before client Finished".to_owned(),
            ));
        }
        let mut header = [0u8; 5];
        stream.read_exact(&mut header).await?;
        let content_type = header[0];
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if len > MAX_CIPHERTEXT_RECORD {
            return Err(Error::TlsHandshake(
                "oversized TLS record during handshake".to_owned(),
            ));
        }
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await?;

        match content_type {
            RECORD_CHANGE_CIPHER_SPEC => {
                ccs_count += 1;
                if ccs_count > 1 || body != [0x01] {
                    return Err(Error::TlsHandshake(
                        "unexpected or duplicate ChangeCipherSpec during handshake".to_owned(),
                    ));
                }
                continue;
            }
            RECORD_ALERT => {
                return Err(Error::TlsHandshake(format!(
                    "client sent TLS alert: {body:?}"
                )));
            }
            RECORD_APPLICATION_DATA => {
                let (inner_type, plaintext) = client_hs_cipher.decrypt_record(&header, body)?;
                match inner_type {
                    RECORD_HANDSHAKE => {
                        if hs_buf.len().saturating_add(plaintext.len()) > max_finished_buf {
                            return Err(Error::TlsHandshake(
                                "oversized client Finished handshake payload".to_owned(),
                            ));
                        }
                        hs_buf.extend_from_slice(&plaintext);
                        if hs_buf.len() >= 4 {
                            if hs_buf[0] != HANDSHAKE_FINISHED {
                                return Err(Error::TlsHandshake(format!(
                                    "expected client Finished (0x14), got 0x{:02x}",
                                    hs_buf[0]
                                )));
                            }
                            let msg_len = ((hs_buf[1] as usize) << 16)
                                | ((hs_buf[2] as usize) << 8)
                                | (hs_buf[3] as usize);
                            if msg_len != hash_alg.len() {
                                return Err(Error::TlsHandshake(format!(
                                    "invalid client Finished length {msg_len}, expected {}",
                                    hash_alg.len()
                                )));
                            }
                            if hs_buf.len() >= 4 + msg_len {
                                let verify_data = &hs_buf[4..4 + msg_len];
                                if !constant_time_eq(verify_data, &expected_client_verify) {
                                    let mut alert_rec = Vec::new();
                                    let _ = server_hs_cipher.encrypt_record(
                                        RECORD_ALERT,
                                        &[2, 51],
                                        &mut alert_rec,
                                    );
                                    let _ = stream.write_all(&alert_rec).await;
                                    return Err(Error::TlsHandshake(
                                        "client Finished MAC verification failed".to_owned(),
                                    ));
                                }
                                break;
                            }
                        }
                    }
                    RECORD_ALERT => {
                        return Err(Error::TlsHandshake(format!(
                            "client sent encrypted TLS alert: {plaintext:?}"
                        )));
                    }
                    other => {
                        return Err(Error::TlsHandshake(format!(
                            "unexpected TLS record type 0x{other:02x} during handshake"
                        )));
                    }
                }
            }
            other => {
                return Err(Error::TlsHandshake(format!(
                    "unexpected outer TLS record type 0x{other:02x} during handshake"
                )));
            }
        }
    }

    let derived_hs = hash_alg.derive_secret(&handshake_secret, b"derived", &empty_hash);
    let master_secret = hash_alg.hkdf_extract(&derived_hs, &zeros);
    let client_app_secret = hash_alg.derive_secret(&master_secret, b"c ap traffic", &sf_hash);
    let server_app_secret = hash_alg.derive_secret(&master_secret, b"s ap traffic", &sf_hash);

    let (read_half, write_half) = stream.into_split();
    let tx_key_update_requested = Arc::new(AtomicBool::new(false));
    let suppress_close_notify = Arc::new(AtomicBool::new(false));
    Ok(TlsStream {
        reader: TlsReader::new(
            read_half,
            TrafficCipher::new(suite, client_app_secret),
            Arc::clone(&tx_key_update_requested),
            Arc::clone(&suppress_close_notify),
        ),
        writer: TlsWriter::new(
            write_half,
            TrafficCipher::new(suite, server_app_secret),
            tx_key_update_requested,
            suppress_close_notify,
        ),
        negotiated_alpn: selected_alpn,
        server_name: client_hello.sni.clone(),
    })
}

/// Performs a minimal RFC 8446 TLS 1.3 client handshake over `stream` using
/// a caller-supplied `ClientHello` handshake message and X25519 secret.
/// Primarily intended for integration tests across Rose protocol crates.
#[doc(hidden)]
pub struct ClientHandshakeResult {
    pub reader: TlsReader<OwnedReadHalf>,
    pub writer: TlsWriter<OwnedWriteHalf>,
    pub server_certs: Vec<Vec<u8>>,
    pub negotiated_alpn: Option<String>,
}

impl AsyncRead for ClientHandshakeResult {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().reader).poll_read(cx, out)
    }
}

impl AsyncWrite for ClientHandshakeResult {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_shutdown(cx)
    }
}

/// Builds a TLS 1.3 `ClientHello` handshake message (without the 5-byte record header).
#[doc(hidden)]
pub fn build_client_hello_handshake(
    random: &[u8; 32],
    session_id: &[u8],
    cipher_suites: &[u16],
    sni: &str,
    alpn: &[&str],
    x25519_pub: &[u8; 32],
) -> Vec<u8> {
    build_client_hello_handshake_with_sigs(
        random,
        session_id,
        cipher_suites,
        sni,
        alpn,
        x25519_pub,
        &[SIG_ED25519, SIG_ECDSA_SECP256R1_SHA256, SIG_RSA_PSS_RSAE_SHA256],
    )
}

/// Like [`build_client_hello_handshake`] with an explicit `signature_algorithms` list
/// (e.g. Chrome's, which offers no Ed25519).
#[doc(hidden)]
pub fn build_client_hello_handshake_with_sigs(
    random: &[u8; 32],
    session_id: &[u8],
    cipher_suites: &[u16],
    sni: &str,
    alpn: &[&str],
    x25519_pub: &[u8; 32],
    sigs: &[u16],
) -> Vec<u8> {
    let shares = [(GROUP_X25519, x25519_pub.as_slice())];
    build_client_hello_with_shares(random, session_id, cipher_suites, sni, alpn, &shares, sigs)
}

/// Like [`build_client_hello_handshake_with_sigs`] with explicit key shares.
pub(crate) fn build_client_hello_with_shares(
    random: &[u8; 32],
    session_id: &[u8],
    cipher_suites: &[u16],
    sni: &str,
    alpn: &[&str],
    shares: &[(u16, &[u8])],
    sigs: &[u16],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&((cipher_suites.len() * 2) as u16).to_be_bytes());
    for suite in cipher_suites {
        body.extend_from_slice(&suite.to_be_bytes());
    }
    body.push(1);
    body.push(0);

    let mut exts = Vec::new();
    if !sni.is_empty() {
        let name = sni.as_bytes();
        let entry_len = 1 + 2 + name.len();
        exts.extend_from_slice(&EXT_SERVER_NAME.to_be_bytes());
        exts.extend_from_slice(&((2 + entry_len) as u16).to_be_bytes());
        exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(name.len() as u16).to_be_bytes());
        exts.extend_from_slice(name);
    }
    if !alpn.is_empty() {
        let mut list = Vec::new();
        for p in alpn {
            list.push(p.len() as u8);
            list.extend_from_slice(p.as_bytes());
        }
        exts.extend_from_slice(&EXT_ALPN.to_be_bytes());
        exts.extend_from_slice(&((2 + list.len()) as u16).to_be_bytes());
        exts.extend_from_slice(&(list.len() as u16).to_be_bytes());
        exts.extend_from_slice(&list);
    }
    exts.extend_from_slice(&EXT_SIGNATURE_ALGORITHMS.to_be_bytes());
    exts.extend_from_slice(&((2 + sigs.len() * 2) as u16).to_be_bytes());
    exts.extend_from_slice(&((sigs.len() * 2) as u16).to_be_bytes());
    for s in sigs {
        exts.extend_from_slice(&s.to_be_bytes());
    }
    exts.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
    exts.extend_from_slice(&3u16.to_be_bytes());
    exts.push(2);
    exts.extend_from_slice(&TLS_VERSION_1_3.to_be_bytes());
    exts.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
    let shares_len: usize = shares.iter().map(|(_, key)| 4 + key.len()).sum();
    exts.extend_from_slice(&((2 + shares_len) as u16).to_be_bytes());
    exts.extend_from_slice(&(shares_len as u16).to_be_bytes());
    for (group, key) in shares {
        exts.extend_from_slice(&group.to_be_bytes());
        exts.extend_from_slice(&(key.len() as u16).to_be_bytes());
        exts.extend_from_slice(key);
    }

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    build_handshake_message(HANDSHAKE_CLIENT_HELLO, &body)
}

/// Runs a TLS 1.3 client handshake against a server (for cross-crate tests).
#[doc(hidden)]
pub async fn client_handshake_for_test(
    stream: TcpStream,
    client_hello_handshake: &[u8],
    client_x25519_secret: &x25519_dalek::StaticSecret,
    expected_ed25519_pub: Option<&[u8; 32]>,
) -> Result<ClientHandshakeResult> {
    let exchange = |group: u16, share: &[u8]| {
        let server_pub: [u8; 32] = share.try_into().ok()?;
        let shared = client_x25519_secret.diffie_hellman(&X25519PublicKey::from(server_pub));
        (group == GROUP_X25519).then(|| shared.to_bytes().to_vec())
    };
    client_handshake_with_exchange(stream, client_hello_handshake, exchange, expected_ed25519_pub)
        .await
}

/// [`client_handshake_for_test`] with the key exchange left to `exchange`, which turns
/// the server's `(group, key share)` into the shared secret.
pub(crate) async fn client_handshake_with_exchange(
    mut stream: TcpStream,
    client_hello_handshake: &[u8],
    exchange: impl FnOnce(u16, &[u8]) -> Option<Vec<u8>>,
    expected_ed25519_pub: Option<&[u8; 32]>,
) -> Result<ClientHandshakeResult> {
    use ed25519_dalek::{Signature as Ed25519Sig, Verifier as Ed25519Verifier, VerifyingKey};

    write_plaintext_record(&mut stream, RECORD_HANDSHAKE, client_hello_handshake).await?;
    stream.flush().await?;

    let mut sh_hdr = [0u8; 5];
    stream.read_exact(&mut sh_hdr).await?;
    if sh_hdr[0] != RECORD_HANDSHAKE {
        return Err(Error::TlsHandshake("expected ServerHello record".to_owned()));
    }
    let sh_len = u16::from_be_bytes([sh_hdr[3], sh_hdr[4]]) as usize;
    let mut sh_bytes = vec![0u8; sh_len];
    stream.read_exact(&mut sh_bytes).await?;
    if sh_bytes.first() != Some(&HANDSHAKE_SERVER_HELLO) {
        return Err(Error::TlsHandshake("expected ServerHello".to_owned()));
    }

    let sid_len = sh_bytes[4 + 2 + 32] as usize;
    let cs_off = 4 + 2 + 32 + 1 + sid_len;
    let suite_id = u16::from_be_bytes([sh_bytes[cs_off], sh_bytes[cs_off + 1]]);
    let suite = CipherSuite::from_id(suite_id)
        .ok_or_else(|| Error::TlsHandshake("unsupported ServerHello suite".to_owned()))?;
    let hash_alg = suite.hash_alg();

    let mut p = cs_off + 3 + 2;
    let mut server_share = None;
    while p + 4 <= sh_bytes.len() {
        let et = u16::from_be_bytes([sh_bytes[p], sh_bytes[p + 1]]);
        let el = u16::from_be_bytes([sh_bytes[p + 2], sh_bytes[p + 3]]) as usize;
        p += 4;
        if et == EXT_KEY_SHARE && el >= 36 {
            let group = u16::from_be_bytes([sh_bytes[p], sh_bytes[p + 1]]);
            server_share = Some((group, &sh_bytes[p + 4..p + el]));
        }
        p += el;
    }
    let shared = server_share
        .and_then(|(group, share)| exchange(group, share))
        .ok_or_else(|| Error::TlsHandshake("unusable ServerHello key_share".to_owned()))?;

    let mut transcript = Transcript::new(hash_alg);
    transcript.update(client_hello_handshake);
    transcript.update(&sh_bytes);
    let sh_hash = transcript.current_hash();

    let zeros = vec![0u8; hash_alg.len()];
    let empty_hash = hash_alg.empty_hash();
    let early = hash_alg.hkdf_extract(&zeros, &zeros);
    let derived_early = hash_alg.derive_secret(&early, b"derived", &empty_hash);
    let hs_secret = hash_alg.hkdf_extract(&derived_early, &shared);
    let client_hs_secret = hash_alg.derive_secret(&hs_secret, b"c hs traffic", &sh_hash);
    let server_hs_secret = hash_alg.derive_secret(&hs_secret, b"s hs traffic", &sh_hash);

    let mut server_hs_cipher = TrafficCipher::new(suite, server_hs_secret.clone());
    let mut client_hs_cipher = TrafficCipher::new(suite, client_hs_secret.clone());

    let mut hs_stream = Vec::new();
    let mut server_certs = Vec::new();
    let mut negotiated_alpn = None;
    let mut got_finished = false;

    while !got_finished {
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).await?;
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await?;
        if hdr[0] == RECORD_CHANGE_CIPHER_SPEC {
            continue;
        }
        let (inner_type, plain) = server_hs_cipher.decrypt_record(&hdr, body)?;
        if inner_type != RECORD_HANDSHAKE {
            return Err(Error::TlsHandshake(
                "expected encrypted handshake record".to_owned(),
            ));
        }
        hs_stream.extend_from_slice(&plain);

        while hs_stream.len() >= 4 {
            let msg_type = hs_stream[0];
            let msg_len = ((hs_stream[1] as usize) << 16)
                | ((hs_stream[2] as usize) << 8)
                | (hs_stream[3] as usize);
            if hs_stream.len() < 4 + msg_len {
                break;
            }
            let msg: Vec<u8> = hs_stream.drain(..4 + msg_len).collect();
            let body = &msg[4..];
            match msg_type {
                HANDSHAKE_ENCRYPTED_EXTENSIONS => {
                    let mut ep = 2;
                    while ep + 4 <= body.len() {
                        let et = u16::from_be_bytes([body[ep], body[ep + 1]]);
                        let el = u16::from_be_bytes([body[ep + 2], body[ep + 3]]) as usize;
                        ep += 4;
                        if et == EXT_ALPN && el >= 3 {
                            let plen = body[ep + 2] as usize;
                            negotiated_alpn = std::str::from_utf8(&body[ep + 3..ep + 3 + plen])
                                .ok()
                                .map(ToOwned::to_owned);
                        }
                        ep += el;
                    }
                    transcript.update(&msg);
                }
                HANDSHAKE_CERTIFICATE => {
                    let mut cp = 4;
                    while cp + 3 <= body.len() {
                        let clen = ((body[cp] as usize) << 16)
                            | ((body[cp + 1] as usize) << 8)
                            | (body[cp + 2] as usize);
                        cp += 3;
                        server_certs.push(body[cp..cp + clen].to_vec());
                        cp += clen;
                        let ext_len = u16::from_be_bytes([body[cp], body[cp + 1]]) as usize;
                        cp += 2 + ext_len;
                    }
                    transcript.update(&msg);
                }
                HANDSHAKE_CERTIFICATE_VERIFY => {
                    let cert_hash = transcript.current_hash();
                    if let Some(pub_bytes) = expected_ed25519_pub {
                        let slen = u16::from_be_bytes([body[2], body[3]]) as usize;
                        let sig = Ed25519Sig::from_slice(&body[4..4 + slen])
                            .map_err(|_| Error::TlsHandshake("bad Ed25519 sig".to_owned()))?;
                        let vk = VerifyingKey::from_bytes(pub_bytes)
                            .map_err(|_| Error::TlsHandshake("bad Ed25519 pubkey".to_owned()))?;
                        let mut verify_content = Vec::new();
                        verify_content.extend_from_slice(&[0x20u8; 64]);
                        verify_content.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
                        verify_content.extend_from_slice(&cert_hash);
                        vk.verify(&verify_content, &sig).map_err(|_| {
                            Error::TlsHandshake("CertificateVerify failed".to_owned())
                        })?;
                    }
                    transcript.update(&msg);
                }
                HANDSHAKE_FINISHED => {
                    let cv_hash = transcript.current_hash();
                    let sf_key = hash_alg.hkdf_expand_label(
                        &server_hs_secret,
                        b"finished",
                        b"",
                        hash_alg.len(),
                    );
                    let expected_sf = hash_alg.hmac(&sf_key, &cv_hash);
                    if !constant_time_eq(body, &expected_sf) {
                        return Err(Error::TlsHandshake("server Finished mismatch".to_owned()));
                    }
                    transcript.update(&msg);
                    got_finished = true;
                }
                _ => return Err(Error::TlsHandshake("unexpected handshake msg".to_owned())),
            }
        }
    }

    let sf_hash = transcript.current_hash();
    let cf_key = hash_alg.hkdf_expand_label(&client_hs_secret, b"finished", b"", hash_alg.len());
    let cf_verify = hash_alg.hmac(&cf_key, &sf_hash);
    let cf_msg = build_handshake_message(HANDSHAKE_FINISHED, &cf_verify);
    let mut client_flight = Vec::new();
    client_hs_cipher.encrypt_record(RECORD_HANDSHAKE, &cf_msg, &mut client_flight)?;
    stream.write_all(&client_flight).await?;
    stream.flush().await?;

    let derived_hs = hash_alg.derive_secret(&hs_secret, b"derived", &empty_hash);
    let master = hash_alg.hkdf_extract(&derived_hs, &zeros);
    let client_app = hash_alg.derive_secret(&master, b"c ap traffic", &sf_hash);
    let server_app = hash_alg.derive_secret(&master, b"s ap traffic", &sf_hash);

    let (read_half, write_half) = stream.into_split();
    let tx_key_update_requested = Arc::new(AtomicBool::new(false));
    let suppress_close_notify = Arc::new(AtomicBool::new(false));
    Ok(ClientHandshakeResult {
        reader: TlsReader::new(
            read_half,
            TrafficCipher::new(suite, server_app),
            Arc::clone(&tx_key_update_requested),
            Arc::clone(&suppress_close_notify),
        ),
        writer: TlsWriter::new(
            write_half,
            TrafficCipher::new(suite, client_app),
            tx_key_update_requested,
            suppress_close_notify,
        ),
        server_certs,
        negotiated_alpn,
    })
}

fn select_cipher_suite(
    client_suites: &[u16],
    mimic: Option<&HandshakeMimic>,
) -> Option<CipherSuite> {
    if let Some(forced) = mimic.and_then(|m| m.forced_cipher_suite)
        && client_suites.contains(&forced.id())
    {
        return Some(forced);
    }
    SERVER_CIPHER_PREFERENCE
        .iter()
        .copied()
        .find(|suite| client_suites.contains(&suite.id()))
}

fn select_hrr_group(supported_groups: &[u16]) -> Option<u16> {
    [GROUP_X25519, GROUP_SECP256R1, GROUP_X25519_MLKEM768]
        .iter()
        .find(|&&preferred| supported_groups.contains(&preferred))
        .copied()
}

fn build_hello_retry_request(session_id: &[u8], cipher_suite: u16, selected_group: u16) -> Vec<u8> {
    let mut body = Vec::with_capacity(96);
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&HRR_RANDOM);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&cipher_suite.to_be_bytes());
    body.push(0x00);

    let mut exts = Vec::with_capacity(24);
    exts.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&TLS_VERSION_1_3.to_be_bytes());

    exts.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&selected_group.to_be_bytes());

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    build_handshake_message(HANDSHAKE_SERVER_HELLO, &body)
}

fn emit_mimic_handshake_records(
    cipher: &mut TrafficCipher,
    encrypted_hs: &[u8],
    target_ct_lens: &[usize],
    out: &mut Vec<u8>,
) -> Result<()> {
    let mut offset = 0usize;
    let total = encrypted_hs.len();

    for (idx, &ct_len) in target_ct_lens.iter().enumerate() {
        if offset >= total {
            break;
        }
        // Ciphertext len = plaintext + 1 (inner_type) + pad + 16 (GCM/Poly1305 tag).
        let target_inner_total = ct_len.saturating_sub(17).min(MAX_PLAINTEXT_RECORD);
        let is_last_target = idx + 1 == target_ct_lens.len();
        let remaining = total - offset;
        // Leave at least one byte for every later target record so a small flight still
        // reproduces dest's record count (an empty handshake record is illegal).
        let later_records = target_ct_lens.len() - idx - 1;
        let budget = remaining.saturating_sub(later_records).max(1);
        let take = if is_last_target {
            remaining.min(MAX_PLAINTEXT_RECORD)
        } else if target_inner_total > 0 {
            budget.min(target_inner_total)
        } else {
            budget.min(1)
        };
        let chunk = &encrypted_hs[offset..offset + take];
        offset += take;
        let pad_len = target_inner_total.saturating_sub(chunk.len());
        cipher.encrypt_record_padded(RECORD_HANDSHAKE, chunk, pad_len, out)?;
    }

    // Flush any remaining handshake bytes if our flight exceeded dest's total capacity.
    while offset < total {
        let take = (total - offset).min(MAX_PLAINTEXT_RECORD);
        let chunk = &encrypted_hs[offset..offset + take];
        offset += take;
        cipher.encrypt_record(RECORD_HANDSHAKE, chunk, out)?;
    }
    Ok(())
}

/// `(group, server_key_share, shared_secret)` of a negotiated key exchange.
type NegotiatedKeyShare = (u16, Vec<u8>, Zeroizing<Vec<u8>>);

/// Picks `preferred` when the client sent a share for it, otherwise the first of the
/// server's own order (hybrid post-quantum first, like Go, BoringSSL and OpenSSL).
fn negotiate_key_share(
    client_hello: &ParsedClientHello,
    preferred: Option<u16>,
) -> Result<Option<NegotiatedKeyShare>> {
    let order = [GROUP_X25519_MLKEM768, GROUP_X25519, GROUP_SECP256R1];
    for group in preferred.into_iter().chain(order) {
        if let Some(res) = negotiate_key_share_for_group(client_hello, group)? {
            return Ok(Some(res));
        }
    }
    Ok(None)
}

/// Ephemeral X25519 exchange: `(server public key, shared secret)`.
fn x25519_exchange(peer_pub: &[u8; 32]) -> Result<([u8; 32], Zeroizing<[u8; 32]>)> {
    let secret = EphemeralSecret::random_from_rng(OsRng);
    let server_pub = X25519PublicKey::from(&secret).to_bytes();
    let shared = secret.diffie_hellman(&X25519PublicKey::from(*peer_pub));
    if !shared.was_contributory() {
        return Err(Error::TlsHandshake(
            "non-contributory X25519 key_share rejected".to_owned(),
        ));
    }
    Ok((server_pub, Zeroizing::new(shared.to_bytes())))
}

fn negotiate_key_share_for_group(
    client_hello: &ParsedClientHello,
    group: u16,
) -> Result<Option<NegotiatedKeyShare>> {
    if group == GROUP_X25519 {
        let Some(peer_pub) = client_hello.x25519_key_share() else {
            return Ok(None);
        };
        let mut peer_bytes = [0u8; 32];
        peer_bytes.copy_from_slice(peer_pub);
        let (server_pub, shared) = x25519_exchange(&peer_bytes)?;
        return Ok(Some((GROUP_X25519, server_pub.to_vec(), Zeroizing::new(shared.to_vec()))));
    }

    if group == GROUP_X25519_MLKEM768 {
        let Some((mlkem_pub, peer_pub)) = client_hello.x25519_mlkem768_key_share() else {
            return Ok(None);
        };
        let invalid = || Error::TlsHandshake("invalid X25519MLKEM768 key_share".to_owned());
        let key = mlkem_pub.try_into().map_err(|_| invalid())?;
        let encapsulation_key =
            ml_kem::EncapsulationKey768::new(&key).map_err(|_| invalid())?;
        let mut seed = ml_kem::B32::default();
        getrandom::fill(&mut seed)
            .map_err(|_| Error::TlsHandshake("random generation failed".to_owned()))?;
        let (ciphertext, mut mlkem_shared) = encapsulation_key.encapsulate_deterministic(&seed);
        seed.as_mut_slice().zeroize();
        let (server_pub, x25519_shared) = x25519_exchange(peer_pub)?;
        // ML-KEM comes first in both the share and the secret (draft-ietf-tls-ecdhe-mlkem).
        let shared = Zeroizing::new([mlkem_shared.as_slice(), x25519_shared.as_slice()].concat());
        mlkem_shared.as_mut_slice().zeroize();
        return Ok(Some((
            GROUP_X25519_MLKEM768,
            [ciphertext.as_slice(), &server_pub].concat(),
            shared,
        )));
    }

    if group == GROUP_SECP256R1 {
        let Some((_, peer_pub)) = client_hello
            .key_shares
            .iter()
            .find(|(g, _)| *g == GROUP_SECP256R1)
        else {
            return Ok(None);
        };
        let peer_key = p256::PublicKey::from_sec1_bytes(peer_pub)
            .map_err(|_| Error::TlsHandshake("invalid secp256r1 key_share".to_owned()))?;
        let secret = p256::ecdh::EphemeralSecret::random(&mut OsRng);
        let server_pub = p256::EncodedPoint::from(secret.public_key())
            .as_bytes()
            .to_vec();
        let shared = Zeroizing::new(
            secret
                .diffie_hellman(&peer_key)
                .raw_secret_bytes()
                .to_vec(),
        );
        return Ok(Some((GROUP_SECP256R1, server_pub, shared)));
    }

    Ok(None)
}

fn negotiate_alpn(client_alpn: &[String], server_alpn: &[String]) -> Result<Option<String>> {
    if server_alpn.is_empty() || client_alpn.is_empty() {
        return Ok(None);
    }
    for server_proto in server_alpn {
        if client_alpn.iter().any(|c| c == server_proto) {
            return Ok(Some(server_proto.clone()));
        }
    }
    Err(Error::TlsHandshake(
        "no shared ALPN application protocol".to_owned(),
    ))
}

fn build_server_hello(
    server_random: &[u8; 32],
    session_id: &[u8],
    cipher_suite: u16,
    group: u16,
    server_pub_key: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(128);
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(server_random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&cipher_suite.to_be_bytes());
    body.push(0x00);

    let mut exts = Vec::with_capacity(64);
    exts.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&TLS_VERSION_1_3.to_be_bytes());

    let ks_len = 4 + server_pub_key.len();
    exts.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
    exts.extend_from_slice(&(ks_len as u16).to_be_bytes());
    exts.extend_from_slice(&group.to_be_bytes());
    exts.extend_from_slice(&(server_pub_key.len() as u16).to_be_bytes());
    exts.extend_from_slice(server_pub_key);

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    build_handshake_message(HANDSHAKE_SERVER_HELLO, &body)
}

fn build_encrypted_extensions(alpn: Option<&str>) -> Vec<u8> {
    let mut exts = Vec::new();
    if let Some(proto) = alpn {
        let pbytes = proto.as_bytes();
        let list_len = 1 + pbytes.len();
        exts.extend_from_slice(&EXT_ALPN.to_be_bytes());
        exts.extend_from_slice(&((2 + list_len) as u16).to_be_bytes());
        exts.extend_from_slice(&(list_len as u16).to_be_bytes());
        exts.push(pbytes.len() as u8);
        exts.extend_from_slice(pbytes);
    }
    let mut body = Vec::with_capacity(2 + exts.len());
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    build_handshake_message(HANDSHAKE_ENCRYPTED_EXTENSIONS, &body)
}

fn build_certificate_message(chain: &[Vec<u8>]) -> Vec<u8> {
    let mut entries = Vec::new();
    for cert in chain {
        append_u24(&mut entries, cert.len());
        entries.extend_from_slice(cert);
        entries.extend_from_slice(&0u16.to_be_bytes());
    }
    let mut body = Vec::with_capacity(1 + 3 + entries.len());
    body.push(0x00);
    append_u24(&mut body, entries.len());
    body.extend_from_slice(&entries);
    build_handshake_message(HANDSHAKE_CERTIFICATE, &body)
}

fn build_certificate_verify(scheme: u16, signature: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + signature.len());
    body.extend_from_slice(&scheme.to_be_bytes());
    body.extend_from_slice(&(signature.len() as u16).to_be_bytes());
    body.extend_from_slice(signature);
    build_handshake_message(HANDSHAKE_CERTIFICATE_VERIFY, &body)
}

fn build_handshake_message(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(msg_type);
    append_u24(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

fn append_u24(out: &mut Vec<u8>, value: usize) {
    out.push(((value >> 16) & 0xff) as u8);
    out.push(((value >> 8) & 0xff) as u8);
    out.push((value & 0xff) as u8);
}

fn append_plaintext_record(out: &mut Vec<u8>, content_type: u8, payload: &[u8]) {
    out.push(content_type);
    out.extend_from_slice(&[0x03, 0x03]);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

async fn write_plaintext_record<W: AsyncWrite + Unpin>(
    writer: &mut W,
    content_type: u8,
    payload: &[u8],
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(5 + payload.len());
    append_plaintext_record(&mut buf, content_type, payload);
    writer.write_all(&buf).await
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

enum AeadKey {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha20(Box<ChaCha20Poly1305>),
}

pub(crate) struct TrafficCipher {
    suite: CipherSuite,
    secret: Vec<u8>,
    key: AeadKey,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficCipher {
    fn new(suite: CipherSuite, secret: Vec<u8>) -> Self {
        let hash_alg = suite.hash_alg();
        let raw_key = hash_alg.hkdf_expand_label(&secret, b"key", b"", suite.key_len());
        let raw_iv = hash_alg.hkdf_expand_label(&secret, b"iv", b"", 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&raw_iv);
        let key = match suite {
            CipherSuite::Aes128GcmSha256 => {
                AeadKey::Aes128(Box::new(Aes128Gcm::new_from_slice(&raw_key).expect("AES-128 key")))
            }
            CipherSuite::Aes256GcmSha384 => {
                AeadKey::Aes256(Box::new(Aes256Gcm::new_from_slice(&raw_key).expect("AES-256 key")))
            }
            CipherSuite::ChaCha20Poly1305Sha256 => AeadKey::ChaCha20(Box::new(
                ChaCha20Poly1305::new_from_slice(&raw_key).expect("ChaCha20 key"),
            )),
        };
        Self {
            suite,
            secret,
            key,
            iv,
            seq: 0,
        }
    }

    fn update_traffic_secret(&mut self) {
        let hash_alg = self.suite.hash_alg();
        let next_secret =
            hash_alg.hkdf_expand_label(&self.secret, b"traffic upd", b"", hash_alg.len());
        *self = Self::new(self.suite, next_secret);
    }

    fn next_nonce(&mut self) -> Result<[u8; 12]> {
        if self.seq == u64::MAX {
            return Err(Error::TlsHandshake("TLS sequence number overflow".to_owned()));
        }
        let mut nonce = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        self.seq += 1;
        Ok(nonce)
    }

    fn encrypt_record(&mut self, inner_type: u8, plaintext: &[u8], out: &mut Vec<u8>) -> Result<()> {
        self.encrypt_record_padded(inner_type, plaintext, 0, out)
    }

    fn encrypt_record_padded(
        &mut self,
        inner_type: u8,
        plaintext: &[u8],
        pad_len: usize,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let nonce = self.next_nonce()?;
        let max_pad = MAX_PLAINTEXT_RECORD.saturating_sub(plaintext.len());
        let actual_pad = pad_len.min(max_pad);
        let ct_len = plaintext.len() + 1 + actual_pad + 16;
        let header = [
            RECORD_APPLICATION_DATA,
            0x03,
            0x03,
            (ct_len >> 8) as u8,
            (ct_len & 0xff) as u8,
        ];
        // Sealed where it is sent from, so a record costs one copy and no allocation.
        let record_start = out.len();
        out.reserve(header.len() + ct_len);
        out.extend_from_slice(&header);
        let body_start = out.len();
        out.extend_from_slice(plaintext);
        out.push(inner_type);
        out.resize(out.len() + actual_pad, 0);
        let body = &mut out[body_start..];
        let sealed = match &self.key {
            AeadKey::Aes128(c) => c.encrypt_in_place_detached(&nonce.into(), &header, body),
            AeadKey::Aes256(c) => c.encrypt_in_place_detached(&nonce.into(), &header, body),
            AeadKey::ChaCha20(c) => c.encrypt_in_place_detached(&nonce.into(), &header, body),
        };
        let Ok(tag) = sealed else {
            // Never leave plaintext behind in the send buffer.
            out.truncate(record_start);
            return Err(Error::TlsHandshake("TLS record encryption failed".to_owned()));
        };
        out.extend_from_slice(&tag);
        Ok(())
    }

    fn decrypt_record(&mut self, header: &[u8; 5], mut body: Vec<u8>) -> Result<(u8, Vec<u8>)> {
        if body.len() < 17 {
            return Err(Error::TlsHandshake("TLS record too short".to_owned()));
        }
        let nonce = self.next_nonce()?;
        let dec_result = match &self.key {
            AeadKey::Aes128(cipher) => cipher.decrypt_in_place(&nonce.into(), header, &mut body),
            AeadKey::Aes256(cipher) => cipher.decrypt_in_place(&nonce.into(), header, &mut body),
            AeadKey::ChaCha20(cipher) => cipher.decrypt_in_place(&nonce.into(), header, &mut body),
        };
        dec_result.map_err(|_| Error::TlsHandshake("TLS record decryption failed".to_owned()))?;

        while body.last() == Some(&0) {
            body.pop();
        }
        let inner_type = body
            .pop()
            .ok_or_else(|| Error::TlsHandshake("empty TLS inner plaintext".to_owned()))?;
        if body.len() > MAX_PLAINTEXT_RECORD {
            return Err(Error::TlsHandshake(
                "decrypted TLS record exceeds 16384 bytes".to_owned(),
            ));
        }
        Ok((inner_type, body))
    }
}

/// An async TLS 1.3 stream implementing [`AsyncRead`] + [`AsyncWrite`] directly
/// (compatible with `hyper` and `rose-xhttp`'s `serve_io`), while also allowing
/// splitting via [`TlsStream::split`] for exact record-boundary direct copy
/// (`xtls-rprx-vision`).
pub struct TlsStream {
    pub reader: TlsReader<OwnedReadHalf>,
    pub writer: TlsWriter<OwnedWriteHalf>,
    negotiated_alpn: Option<String>,
    server_name: Option<String>,
}

impl TlsStream {
    pub fn split(self) -> (TlsReader<OwnedReadHalf>, TlsWriter<OwnedWriteHalf>) {
        (self.reader, self.writer)
    }

    pub fn negotiated_alpn(&self) -> Option<&str> {
        self.negotiated_alpn.as_deref()
    }

    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }
}

impl AsyncRead for TlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().reader).poll_read(cx, out)
    }
}

impl AsyncWrite for TlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_shutdown(cx)
    }
}

/// Trait implemented by async readers that can switch to raw underlying I/O
/// for `xtls-rprx-vision` direct copy.
pub trait DirectAsyncRead: AsyncRead + Unpin + Send {
    fn enable_direct_read(&mut self);
}

/// Trait implemented by async writers that can switch to raw underlying I/O
/// for `xtls-rprx-vision` direct copy.
pub trait DirectAsyncWrite: AsyncWrite + Unpin + Send {
    fn enable_direct_write(&mut self);
}

enum ReadRecordState {
    Header { buf: [u8; 5], pos: usize },
    Body { header: [u8; 5], body: Vec<u8>, pos: usize },
}

pub struct TlsReader<R: AsyncRead + Unpin> {
    inner: R,
    cipher: TrafficCipher,
    record_state: ReadRecordState,
    plaintext: Vec<u8>,
    plaintext_pos: usize,
    post_hs_buf: Vec<u8>,
    tx_key_update_requested: Arc<AtomicBool>,
    suppress_close_notify: Arc<AtomicBool>,
    direct: bool,
    eof: bool,
}

impl<R: AsyncRead + Unpin> TlsReader<R> {
    pub(crate) fn new(
        inner: R,
        cipher: TrafficCipher,
        tx_key_update_requested: Arc<AtomicBool>,
        suppress_close_notify: Arc<AtomicBool>,
    ) -> Self {
        Self {
            inner,
            cipher,
            record_state: ReadRecordState::Header { buf: [0; 5], pos: 0 },
            plaintext: Vec::new(),
            plaintext_pos: 0,
            post_hs_buf: Vec::new(),
            tx_key_update_requested,
            suppress_close_notify,
            direct: false,
            eof: false,
        }
    }

    fn handle_post_handshake_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        const MAX_POST_HS_BUF: usize = 65_536;
        if self.post_hs_buf.len().saturating_add(bytes.len()) > MAX_POST_HS_BUF {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "post-handshake TLS buffer exceeded limit",
            ));
        }
        self.post_hs_buf.extend_from_slice(bytes);
        while self.post_hs_buf.len() >= 4 {
            let msg_type = self.post_hs_buf[0];
            let msg_len = ((self.post_hs_buf[1] as usize) << 16)
                | ((self.post_hs_buf[2] as usize) << 8)
                | (self.post_hs_buf[3] as usize);
            let total_len = 4 + msg_len;
            if self.post_hs_buf.len() < total_len {
                break;
            }
            if msg_type == HANDSHAKE_KEY_UPDATE {
                if msg_len != 1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed TLS 1.3 KeyUpdate length",
                    ));
                }
                let request_update = self.post_hs_buf[4];
                match request_update {
                    0 => {
                        self.cipher.update_traffic_secret();
                    }
                    1 => {
                        self.cipher.update_traffic_secret();
                        self.tx_key_update_requested.store(true, Ordering::Release);
                    }
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("illegal TLS 1.3 KeyUpdate request value {request_update}"),
                        ));
                    }
                }
            }
            self.post_hs_buf.drain(..total_len);
        }
        Ok(())
    }
}

impl<R: AsyncRead + Unpin + Send> DirectAsyncRead for TlsReader<R> {
    fn enable_direct_read(&mut self) {
        self.direct = true;
        self.suppress_close_notify.store(true, Ordering::Release);
    }
}

impl crate::splice::SpliceSource for TlsReader<OwnedReadHalf> {
    fn splice_source(&self) -> Option<crate::splice::SpliceEnd<'_>> {
        let between_records = matches!(self.record_state, ReadRecordState::Header { pos: 0, .. });
        (self.direct && !self.eof && self.plaintext_pos >= self.plaintext.len() && between_records)
            .then(|| crate::splice::SpliceEnd::new(self.inner.as_ref()))
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for TlsReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if this.plaintext_pos < this.plaintext.len() {
                let n = (this.plaintext.len() - this.plaintext_pos).min(out.remaining());
                out.put_slice(&this.plaintext[this.plaintext_pos..this.plaintext_pos + n]);
                this.plaintext_pos += n;
                if this.plaintext_pos == this.plaintext.len() {
                    // The next record brings its own buffer, so an idle connection keeps none.
                    this.plaintext = Vec::new();
                    this.plaintext_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            if this.direct {
                return Pin::new(&mut this.inner).poll_read(cx, out);
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }

            match &mut this.record_state {
                ReadRecordState::Header { buf, pos } => {
                    while *pos < 5 {
                        let mut rb = ReadBuf::new(&mut buf[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    if *pos == 0 {
                                        this.eof = true;
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::from(
                                        io::ErrorKind::UnexpectedEof,
                                    )));
                                }
                                *pos += n;
                            }
                        }
                    }
                    let header = *buf;
                    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
                    if len > MAX_CIPHERTEXT_RECORD {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "oversized TLS record",
                        )));
                    }
                    this.record_state = ReadRecordState::Body {
                        header,
                        body: vec![0u8; len],
                        pos: 0,
                    };
                }
                ReadRecordState::Body { header, body, pos } => {
                    while *pos < body.len() {
                        let mut rb = ReadBuf::new(&mut body[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::from(
                                        io::ErrorKind::UnexpectedEof,
                                    )));
                                }
                                *pos += n;
                            }
                        }
                    }
                    let header_copy = *header;
                    let body_taken = std::mem::take(body);
                    this.record_state = ReadRecordState::Header { buf: [0; 5], pos: 0 };

                    match header_copy[0] {
                        // RFC 8446 §5: after the handshake every record (including
                        // alerts) is protected; a plaintext CCS or alert is an
                        // `unexpected_message`. Accepting a plaintext close_notify
                        // would let an on-path attacker forge a clean EOF.
                        RECORD_CHANGE_CIPHER_SPEC | RECORD_ALERT => {
                            this.eof = true;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "unexpected plaintext TLS record 0x{:02x} after handshake",
                                    header_copy[0]
                                ),
                            )));
                        }
                        RECORD_APPLICATION_DATA => {
                            let (inner_type, plaintext) = this
                                .cipher
                                .decrypt_record(&header_copy, body_taken)
                                .map_err(|e| {
                                    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
                                })?;
                            match inner_type {
                                RECORD_APPLICATION_DATA => {
                                    if !plaintext.is_empty() {
                                        this.plaintext = plaintext;
                                        this.plaintext_pos = 0;
                                    }
                                }
                                RECORD_ALERT => {
                                    this.eof = true;
                                    if plaintext.len() >= 2 && plaintext[1] == 0 {
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::ConnectionReset,
                                        format!("TLS alert: {plaintext:?}"),
                                    )));
                                }
                                RECORD_HANDSHAKE => {
                                    this.handle_post_handshake_bytes(&plaintext)?;
                                }
                                // RFC 8446 §5: an unknown inner content type is an
                                // `unexpected_message` error, never silently skipped.
                                other => {
                                    this.eof = true;
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!("unexpected TLS inner content type 0x{other:02x}"),
                                    )));
                                }
                            }
                        }
                        other => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unexpected TLS record type 0x{other:02x}"),
                            )));
                        }
                    }
                }
            }
        }
    }
}

pub struct TlsWriter<W: AsyncWrite + Unpin> {
    inner: W,
    cipher: TrafficCipher,
    pending: Vec<u8>,
    pending_pos: usize,
    tx_key_update_requested: Arc<AtomicBool>,
    suppress_close_notify: Arc<AtomicBool>,
    direct: bool,
    close_notify_sent: bool,
}

impl<W: AsyncWrite + Unpin> TlsWriter<W> {
    pub(crate) fn new(
        inner: W,
        cipher: TrafficCipher,
        tx_key_update_requested: Arc<AtomicBool>,
        suppress_close_notify: Arc<AtomicBool>,
    ) -> Self {
        Self {
            inner,
            cipher,
            pending: Vec::new(),
            pending_pos: 0,
            tx_key_update_requested,
            suppress_close_notify,
            direct: false,
            close_notify_sent: false,
        }
    }

    fn maybe_enqueue_key_update(&mut self) -> io::Result<()> {
        if self.direct || self.close_notify_sent {
            return Ok(());
        }
        if self.tx_key_update_requested.swap(false, Ordering::AcqRel) {
            let msg = [HANDSHAKE_KEY_UPDATE, 0x00, 0x00, 0x01, 0x00];
            self.cipher
                .encrypt_record(RECORD_HANDSHAKE, &msg, &mut self.pending)
                .map_err(|e| io::Error::other(e.to_string()))?;
            self.cipher.update_traffic_secret();
        }
        Ok(())
    }

    fn poll_drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_pos < self.pending.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => {
                    self.pending_pos += n;
                }
            }
        }
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin + Send> DirectAsyncWrite for TlsWriter<W> {
    fn enable_direct_write(&mut self) {
        self.direct = true;
        self.suppress_close_notify.store(true, Ordering::Release);
    }
}

impl crate::splice::SpliceSink for TlsWriter<OwnedWriteHalf> {
    fn splice_sink(&self) -> Option<crate::splice::SpliceEnd<'_>> {
        (self.direct && !self.close_notify_sent && self.pending_pos >= self.pending.len())
            .then(|| crate::splice::SpliceEnd::new(self.inner.as_ref()))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for TlsWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.close_notify_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS stream already shut down",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if this.poll_drain_pending(cx)?.is_pending() {
            return Poll::Pending;
        }

        if this.direct {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        this.maybe_enqueue_key_update()?;
        let accepted = &buf[..buf.len().min(MAX_PLAINTEXT_PER_WRITE)];
        for chunk in accepted.chunks(MAX_PLAINTEXT_RECORD) {
            this.cipher
                .encrypt_record(RECORD_APPLICATION_DATA, chunk, &mut this.pending)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }

        let _ = this.poll_drain_pending(cx)?;
        Poll::Ready(Ok(accepted.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.poll_drain_pending(cx)?.is_pending() {
            return Poll::Pending;
        }
        this.maybe_enqueue_key_update()?;
        if this.poll_drain_pending(cx)?.is_pending() {
            return Poll::Pending;
        }
        // Relays flush when they run out of data: keep no buffer while the connection is idle.
        this.pending = Vec::new();
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.poll_drain_pending(cx)?.is_pending() {
            return Poll::Pending;
        }
        if !this.direct
            && !this.close_notify_sent
            && !this.suppress_close_notify.load(Ordering::Acquire)
        {
            this.maybe_enqueue_key_update()?;
            this.close_notify_sent = true;
            this.cipher
                .encrypt_record(RECORD_ALERT, &[1, 0], &mut this.pending)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        if this.poll_drain_pending(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Parses all `-----BEGIN CERTIFICATE-----` blocks from a PEM string into DER bytes.
pub fn parse_pem_certificates(pem: &str) -> Result<Vec<Vec<u8>>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certs = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let after_begin = &rest[start + BEGIN.len()..];
        let end = after_begin.find(END).ok_or_else(|| {
            Error::InvalidTlsConfig("unterminated CERTIFICATE PEM block".to_owned())
        })?;
        let b64: String = after_begin[..end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        certs.push(decode_base64_standard(&b64)?);
        rest = &after_begin[end + END.len()..];
    }
    Ok(certs)
}

pub fn decode_base64_standard(input: &str) -> Result<Vec<u8>> {
    decode_base64_with_table(input, false)
}

pub fn decode_base64_url(input: &str) -> Result<Vec<u8>> {
    decode_base64_with_table(input, true)
}

pub fn encode_base64_url_nopad(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((data.len() * 4).div_ceil(3));
    let (chunks, remainder) = data.as_chunks::<3>();
    for chunk in chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        out.push(ALPHABET[(n & 0x3f) as usize] as char);
    }
    match remainder {
        [a] => {
            let n = (*a as u32) << 16;
            out.push(ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            out.push(ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        }
        [a, b] => {
            let n = ((*a as u32) << 16) | ((*b as u32) << 8);
            out.push(ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            out.push(ALPHABET[((n >> 12) & 0x3f) as usize] as char);
            out.push(ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        }
        _ => {}
    }
    out
}

fn decode_base64_with_table(input: &str, url_safe: bool) -> Result<Vec<u8>> {
    let trimmed = input.trim_end_matches('=');
    let mut out = Vec::with_capacity((trimmed.len() * 3) / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for byte in trimmed.bytes() {
        let val = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' if !url_safe => 62,
            b'/' if !url_safe => 63,
            b'-' if url_safe => 62,
            b'_' if url_safe => 63,
            _ => {
                return Err(Error::InvalidTlsConfig(
                    "invalid base64 character".to_owned(),
                ))
            }
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    if bits >= 6 {
        return Err(Error::InvalidTlsConfig("truncated base64 input".to_owned()));
    }
    Ok(out)
}
