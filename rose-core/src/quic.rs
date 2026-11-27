//! Pure-Rust QUIC + TLS 1.3 transport helpers built on `quinn` and `rustls`
//! with zero C/assembly crypto dependencies (`ring` / `aws-lc-rs` are NOT required).

use crate::tls::{ServerSigningKey, TlsConfig};
use crate::{Error, Result};
use aes::cipher::{BlockEncrypt, KeyInit as BlockKeyInit};
use aes::{Aes128, Aes256};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as GcmNonce};
use bytes::BytesMut;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20::ChaCha20;
use chacha20poly1305::ChaCha20Poly1305;
use ed25519_dalek::Signer as EdSigner;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p256::ecdsa::signature::RandomizedSigner;
use quinn::crypto::{
    self as qcrypto, AeadKey as QuinnAeadKey, CryptoError, ExportKeyingMaterialError,
    HandshakeTokenKey, HeaderKey, HmacKey, KeyPair, Keys as QuinnKeys, PacketKey as QuinnPacketKey,
    Session as QuinnSession, UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectError, ConnectionId, Side, TransportError, TransportErrorCode};
use rand_core::OsRng;
use rsa::pss::BlindedSigningKey;
use rsa::signature::SignatureEncoding;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter,
    Nonce as RustlsNonce, OutboundOpaqueMessage, OutboundPlainMessage, Tls13AeadAlgorithm,
    UnsupportedOperationError,
};
use rustls::crypto::hash::{self, HashAlgorithm};
use rustls::crypto::hmac as rhmac;
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::crypto::{
    ActiveKeyExchange, CipherSuiteCommon, CryptoProvider, GetRandomFailed, KeyProvider,
    SecureRandom, SharedSecret, SupportedKxGroup, WebPkiSupportedAlgorithms,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::quic::{
    self as rquic, Algorithm as QuicAlgorithm, HeaderProtectionKey, KeyChange,
    PacketKey as RustlsPacketKey, Secrets, Suite, Tag, Version,
};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, Signer as RustlsSigner, SigningKey as RustlsSigningKey};
use rustls::{
    CipherSuite, Error as RustlsError, NamedGroup, SignatureAlgorithm, SignatureScheme,
    SupportedCipherSuite, Tls13CipherSuite,
};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::any::Any;
use std::fmt;
use std::io;
use std::sync::Arc;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};

pub use quinn;
pub use rustls;

const RETRY_INTEGRITY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_INTEGRITY_NONCE_V1: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

/// Returns a 100% pure-Rust `rustls::crypto::CryptoProvider` supporting TLS 1.3 + RFC 9001 QUIC.
pub fn pure_rust_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: vec![
            SupportedCipherSuite::Tls13(&TLS13_AES_128_GCM_SHA256),
            SupportedCipherSuite::Tls13(&TLS13_AES_256_GCM_SHA384),
            SupportedCipherSuite::Tls13(&TLS13_CHACHA20_POLY1305_SHA256),
        ],
        kx_groups: vec![&X25519Group],
        signature_verification_algorithms: WebPkiSupportedAlgorithms {
            all: &[],
            mapping: &[],
        },
        secure_random: &PureSecureRandom,
        key_provider: &PureKeyProvider,
    })
}

/// Builds a pure-Rust [`quinn::EndpointConfig`] using HMAC-SHA256 for stateless reset tokens.
pub fn build_endpoint_config() -> quinn::EndpointConfig {
    let mut key = [0u8; 64];
    let _ = getrandom::getrandom(&mut key);
    quinn::EndpointConfig::new(Arc::new(PureHmacKey(key)))
}

/// Builds a pure-Rust [`quinn::ServerConfig`] directly from a [`TlsConfig`].
pub fn build_server_config(
    tls: &TlsConfig,
    alpn_override: Option<&[&str]>,
    transport: quinn::TransportConfig,
) -> Result<quinn::ServerConfig> {
    tls.validate()?;
    let cert_chain: Vec<CertificateDer<'static>> = tls
        .certificate_chain
        .iter()
        .cloned()
        .map(CertificateDer::from)
        .collect();
    let signing_key: Arc<dyn RustlsSigningKey> = Arc::new(RoseSigningKey(tls.signing_key.clone()));
    let certified = Arc::new(CertifiedKey::new(cert_chain, signing_key));
    let resolver = Arc::new(RoseCertResolver {
        certified,
        server_names: tls.server_names.clone(),
    });

    let mut rustls_cfg = rustls::ServerConfig::builder_with_provider(pure_rust_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::TlsHandshake(e.to_string()))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);

    rustls_cfg.max_early_data_size = u32::MAX;
    rustls_cfg.alpn_protocols = match alpn_override {
        Some(list) => list.iter().map(|s| s.as_bytes().to_vec()).collect(),
        None => tls.alpn.iter().map(|s| s.as_bytes().to_vec()).collect(),
    };

    let quic_crypto = PureQuicServerConfig::new(Arc::new(rustls_cfg))?;
    let mut token_secret = [0u8; 32];
    let _ = getrandom::getrandom(&mut token_secret);
    let mut server_cfg =
        quinn::ServerConfig::new(Arc::new(quic_crypto), Arc::new(PureTokenKey(token_secret)));
    server_cfg.transport_config(Arc::new(transport));
    Ok(server_cfg)
}

/// Builds an insecure-cert-skipping pure-Rust [`quinn::ClientConfig`] for local loopback tests.
pub fn build_insecure_client_config_for_test(
    alpn: &[&str],
    transport: quinn::TransportConfig,
) -> Result<quinn::ClientConfig> {
    let mut rustls_cfg = rustls::ClientConfig::builder_with_provider(pure_rust_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::TlsHandshake(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCertForTest))
        .with_no_client_auth();
    rustls_cfg.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    rustls_cfg.enable_early_data = true;

    let quic_crypto = PureQuicClientConfig::new(Arc::new(rustls_cfg))?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    client_cfg.transport_config(Arc::new(transport));
    Ok(client_cfg)
}

// ---------- Quinn Crypto Bridge (wrapping rustls::quic::Connection) ----------

pub struct HandshakeData {
    pub protocol: Option<Vec<u8>>,
    pub server_name: Option<String>,
}

struct PureQuicServerConfig {
    inner: Arc<rustls::ServerConfig>,
    initial: Suite,
}

impl PureQuicServerConfig {
    fn new(inner: Arc<rustls::ServerConfig>) -> Result<Self> {
        let initial = TLS13_AES_128_GCM_SHA256
            .quic_suite()
            .ok_or_else(|| Error::TlsHandshake("missing initial QUIC cipher suite".into()))?;
        Ok(Self { inner, initial })
    }
}

impl qcrypto::ServerConfig for PureQuicServerConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> std::result::Result<QuinnKeys, UnsupportedVersion> {
        let version = interpret_version(version)?;
        Ok(derive_initial_keys(version, *dst_cid, Side::Server, &self.initial))
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        let _ = interpret_version(version).unwrap();
        let mut pseudo = Vec::with_capacity(packet.len() + orig_dst_cid.len() + 1);
        pseudo.push(orig_dst_cid.len() as u8);
        pseudo.extend_from_slice(orig_dst_cid);
        pseudo.extend_from_slice(packet);

        let cipher = Aes128Gcm::new_from_slice(&RETRY_INTEGRITY_KEY_V1).expect("16-byte key");
        let tag = cipher
            .encrypt_in_place_detached(GcmNonce::from_slice(&RETRY_INTEGRITY_NONCE_V1), &pseudo, &mut [])
            .expect("retry tag seal");
        let mut out = [0u8; 16];
        out.copy_from_slice(&tag);
        out
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn QuinnSession> {
        let version = interpret_version(version).unwrap();
        let mut raw_params = Vec::new();
        params.write(&mut raw_params);
        Box::new(PureTlsSession {
            version,
            got_handshake_data: false,
            next_secrets: None,
            inner: rquic::Connection::Server(
                rquic::ServerConnection::new(self.inner.clone(), version, raw_params).unwrap(),
            ),
            suite: self.initial,
        })
    }
}

struct PureQuicClientConfig {
    inner: Arc<rustls::ClientConfig>,
    initial: Suite,
}

impl PureQuicClientConfig {
    fn new(inner: Arc<rustls::ClientConfig>) -> Result<Self> {
        let initial = TLS13_AES_128_GCM_SHA256
            .quic_suite()
            .ok_or_else(|| Error::TlsHandshake("missing initial QUIC cipher suite".into()))?;
        Ok(Self { inner, initial })
    }
}

impl qcrypto::ClientConfig for PureQuicClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> std::result::Result<Box<dyn QuinnSession>, ConnectError> {
        let version = interpret_version(version)?;
        let mut raw_params = Vec::new();
        params.write(&mut raw_params);
        let sni = ServerName::try_from(server_name)
            .map_err(|_| ConnectError::InvalidServerName(server_name.into()))?
            .to_owned();
        Ok(Box::new(PureTlsSession {
            version,
            got_handshake_data: false,
            next_secrets: None,
            inner: rquic::Connection::Client(
                rquic::ClientConnection::new(self.inner.clone(), version, sni, raw_params).unwrap(),
            ),
            suite: self.initial,
        }))
    }
}

struct PureTlsSession {
    version: Version,
    got_handshake_data: bool,
    next_secrets: Option<Secrets>,
    inner: rquic::Connection,
    suite: Suite,
}

impl PureTlsSession {
    fn side(&self) -> Side {
        match self.inner {
            rquic::Connection::Client(_) => Side::Client,
            rquic::Connection::Server(_) => Side::Server,
        }
    }
}

impl QuinnSession for PureTlsSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> QuinnKeys {
        derive_initial_keys(self.version, *dst_cid, side, &self.suite)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.got_handshake_data {
            return None;
        }
        Some(Box::new(HandshakeData {
            protocol: self.inner.alpn_protocol().map(|x| x.to_vec()),
            server_name: match self.inner {
                rquic::Connection::Client(_) => None,
                rquic::Connection::Server(ref s) => s.server_name().map(str::to_owned),
            },
        }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.inner.peer_certificates().map(|certs| -> Box<dyn Any> {
            Box::new(
                certs
                    .iter()
                    .map(|c| c.clone().into_owned())
                    .collect::<Vec<CertificateDer<'static>>>(),
            )
        })
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn QuinnPacketKey>)> {
        let keys = self.inner.zero_rtt_keys()?;
        Some((
            Box::new(HeaderKeyBridge(keys.header)),
            Box::new(PacketKeyBridge(keys.packet)),
        ))
    }

    fn early_data_accepted(&self) -> Option<bool> {
        match self.inner {
            rquic::Connection::Client(ref s) => Some(s.is_early_data_accepted()),
            _ => None,
        }
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> std::result::Result<bool, TransportError> {
        self.inner.read_hs(buf).map_err(|e| {
            if let Some(alert) = self.inner.alert() {
                TransportError {
                    code: TransportErrorCode::crypto(alert.into()),
                    frame: None,
                    reason: e.to_string(),
                }
            } else {
                TransportError {
                    code: TransportErrorCode::PROTOCOL_VIOLATION,
                    frame: None,
                    reason: format!("TLS error: {e}"),
                }
            }
        })?;
        if !self.got_handshake_data {
            let have_sni = match self.inner {
                rquic::Connection::Client(_) => false,
                rquic::Connection::Server(ref s) => s.server_name().is_some(),
            };
            if self.inner.alpn_protocol().is_some() || have_sni || !self.is_handshaking() {
                self.got_handshake_data = true;
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn transport_parameters(
        &self,
    ) -> std::result::Result<Option<TransportParameters>, TransportError> {
        match self.inner.quic_transport_parameters() {
            None => Ok(None),
            Some(buf) => match TransportParameters::read(self.side(), &mut io::Cursor::new(buf)) {
                Ok(params) => Ok(Some(params)),
                Err(e) => Err(e.into()),
            },
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<QuinnKeys> {
        let keys = match self.inner.write_hs(buf)? {
            KeyChange::Handshake { keys } => keys,
            KeyChange::OneRtt { keys, next } => {
                self.next_secrets = Some(next);
                keys
            }
        };
        Some(QuinnKeys {
            header: KeyPair {
                local: Box::new(HeaderKeyBridge(keys.local.header)),
                remote: Box::new(HeaderKeyBridge(keys.remote.header)),
            },
            packet: KeyPair {
                local: Box::new(PacketKeyBridge(keys.local.packet)),
                remote: Box::new(PacketKeyBridge(keys.remote.packet)),
            },
        })
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn QuinnPacketKey>>> {
        let secrets = self.next_secrets.as_mut()?;
        let keys = secrets.next_packet_keys();
        Some(KeyPair {
            local: Box::new(PacketKeyBridge(keys.local)),
            remote: Box::new(PacketKeyBridge(keys.remote)),
        })
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        let Some(tag_start) = payload.len().checked_sub(16) else {
            return false;
        };
        let mut pseudo = Vec::with_capacity(header.len() + payload.len() + orig_dst_cid.len() + 1);
        pseudo.push(orig_dst_cid.len() as u8);
        pseudo.extend_from_slice(orig_dst_cid);
        pseudo.extend_from_slice(header);
        let aad_len = pseudo.len() + tag_start;
        pseudo.extend_from_slice(payload);

        let cipher = Aes128Gcm::new_from_slice(&RETRY_INTEGRITY_KEY_V1).expect("16-byte key");
        let (aad, tag) = pseudo.split_at(aad_len);
        let mut empty = [];
        cipher
            .decrypt_in_place_detached(
                GcmNonce::from_slice(&RETRY_INTEGRITY_NONCE_V1),
                aad,
                &mut empty,
                aes_gcm::Tag::from_slice(tag),
            )
            .is_ok()
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> std::result::Result<(), ExportKeyingMaterialError> {
        self.inner
            .export_keying_material(output, label, Some(context))
            .map_err(|_| ExportKeyingMaterialError)?;
        Ok(())
    }
}

struct HeaderKeyBridge(Box<dyn HeaderProtectionKey>);

impl HeaderKey for HeaderKeyBridge {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let (header, sample) = packet.split_at_mut(pn_offset + 4);
        let (first, rest) = header.split_at_mut(1);
        let pn_end = (pn_offset + 3).min(rest.len());
        self.0
            .decrypt_in_place(
                &sample[..self.0.sample_len()],
                &mut first[0],
                &mut rest[pn_offset - 1..pn_end],
            )
            .unwrap();
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let (header, sample) = packet.split_at_mut(pn_offset + 4);
        let (first, rest) = header.split_at_mut(1);
        let pn_end = (pn_offset + 3).min(rest.len());
        self.0
            .encrypt_in_place(
                &sample[..self.0.sample_len()],
                &mut first[0],
                &mut rest[pn_offset - 1..pn_end],
            )
            .unwrap();
    }

    fn sample_size(&self) -> usize {
        self.0.sample_len()
    }
}

struct PacketKeyBridge(Box<dyn RustlsPacketKey>);

impl QuinnPacketKey for PacketKeyBridge {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, payload_tag) = buf.split_at_mut(header_len);
        let (payload, tag_storage) = payload_tag.split_at_mut(payload_tag.len() - self.0.tag_len());
        let tag = self.0.encrypt_in_place(packet, header, payload).unwrap();
        tag_storage.copy_from_slice(tag.as_ref());
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> std::result::Result<(), CryptoError> {
        let plain = self
            .0
            .decrypt_in_place(packet, header, payload.as_mut())
            .map_err(|_| CryptoError)?;
        let len = plain.len();
        payload.truncate(len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.0.tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.0.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.0.integrity_limit()
    }
}

fn interpret_version(version: u32) -> std::result::Result<Version, UnsupportedVersion> {
    match version {
        0x0000_0001 => Ok(Version::V1),
        _ => Err(UnsupportedVersion),
    }
}

fn derive_initial_keys(version: Version, dst_cid: ConnectionId, side: Side, suite: &Suite) -> QuinnKeys {
    let rside = match side {
        Side::Client => rustls::Side::Client,
        Side::Server => rustls::Side::Server,
    };
    let keys = suite.keys(&dst_cid, rside, version);
    QuinnKeys {
        header: KeyPair {
            local: Box::new(HeaderKeyBridge(keys.local.header)),
            remote: Box::new(HeaderKeyBridge(keys.remote.header)),
        },
        packet: KeyPair {
            local: Box::new(PacketKeyBridge(keys.local.packet)),
            remote: Box::new(PacketKeyBridge(keys.remote.packet)),
        },
    }
}

// ---------- Quinn Stateless Reset HMAC & Handshake Token AEAD ----------

struct PureHmacKey([u8; 64]);

impl HmacKey for PureHmacKey {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.0).expect("hmac key");
        mac.update(data);
        let tag = mac.finalize().into_bytes();
        signature_out.copy_from_slice(&tag[..signature_out.len()]);
    }

    fn signature_len(&self) -> usize {
        32
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> std::result::Result<(), CryptoError> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.0).expect("hmac key");
        mac.update(data);
        mac.verify_slice(signature).map_err(|_| CryptoError)
    }
}

struct PureTokenKey([u8; 32]);

impl HandshakeTokenKey for PureTokenKey {
    fn aead_from_hkdf(&self, random_bytes: &[u8]) -> Box<dyn QuinnAeadKey> {
        let hk = Hkdf::<Sha256>::new(Some(random_bytes), &self.0);
        let mut okm = [0u8; 32];
        hk.expand(b"quinn-token", &mut okm).expect("hkdf expand");
        Box::new(PureTokenAead(Aes256Gcm::new_from_slice(&okm).expect("32-byte key")))
    }
}

struct PureTokenAead(Aes256Gcm);

impl QuinnAeadKey for PureTokenAead {
    fn seal(&self, data: &mut Vec<u8>, additional_data: &[u8]) -> std::result::Result<(), CryptoError> {
        let nonce = GcmNonce::from_slice(&[0u8; 12]);
        self.0
            .encrypt_in_place(nonce, additional_data, data)
            .map_err(|_| CryptoError)
    }

    fn open<'a>(
        &self,
        data: &'a mut [u8],
        additional_data: &[u8],
    ) -> std::result::Result<&'a mut [u8], CryptoError> {
        if data.len() < 16 {
            return Err(CryptoError);
        }
        let ct_len = data.len() - 16;
        let (ct, tag_bytes) = data.split_at_mut(ct_len);
        let nonce = GcmNonce::from_slice(&[0u8; 12]);
        self.0
            .decrypt_in_place_detached(nonce, additional_data, ct, aes_gcm::Tag::from_slice(tag_bytes))
            .map_err(|_| CryptoError)?;
        Ok(&mut data[..ct_len])
    }
}

// ---------- Pure-Rust rustls CryptoProvider ----------

#[derive(Debug)]
struct PureSecureRandom;

impl SecureRandom for PureSecureRandom {
    fn fill(&self, buf: &mut [u8]) -> std::result::Result<(), GetRandomFailed> {
        getrandom::getrandom(buf).map_err(|_| GetRandomFailed)
    }
}

#[derive(Debug)]
struct PureKeyProvider;

impl KeyProvider for PureKeyProvider {
    fn load_private_key(
        &self,
        _key_der: PrivateKeyDer<'static>,
    ) -> std::result::Result<Arc<dyn RustlsSigningKey>, RustlsError> {
        Err(RustlsError::General(
            "use rose_core::quic::build_server_config with TlsConfig".into(),
        ))
    }
}

struct RoseCertResolver {
    certified: Arc<CertifiedKey>,
    server_names: Vec<String>,
}

impl fmt::Debug for RoseCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoseCertResolver")
            .field("server_names", &self.server_names)
            .finish()
    }
}

impl ResolvesServerCert for RoseCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if !self.server_names.is_empty() {
            let sni = client_hello.server_name()?;
            let matched = self
                .server_names
                .iter()
                .any(|allowed| allowed.trim().eq_ignore_ascii_case(sni));
            if !matched {
                return None;
            }
        }
        Some(Arc::clone(&self.certified))
    }
}

struct RoseSigningKey(ServerSigningKey);

impl fmt::Debug for RoseSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RoseSigningKey(<redacted>)")
    }
}

impl RustlsSigningKey for RoseSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn RustlsSigner>> {
        match &self.0 {
            ServerSigningKey::Ed25519(key) => offered
                .contains(&SignatureScheme::ED25519)
                .then(|| Box::new(RoseSigner::Ed25519(key.clone())) as Box<dyn RustlsSigner>),
            ServerSigningKey::EcdsaP256(key) => offered
                .contains(&SignatureScheme::ECDSA_NISTP256_SHA256)
                .then(|| Box::new(RoseSigner::EcdsaP256(key.clone())) as Box<dyn RustlsSigner>),
            ServerSigningKey::Rsa(key) => {
                for &scheme in &[
                    SignatureScheme::RSA_PSS_SHA256,
                    SignatureScheme::RSA_PSS_SHA384,
                    SignatureScheme::RSA_PSS_SHA512,
                ] {
                    if offered.contains(&scheme) {
                        return Some(Box::new(RoseSigner::Rsa {
                            key: key.clone(),
                            scheme,
                        }));
                    }
                }
                None
            }
        }
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        match &self.0 {
            ServerSigningKey::Ed25519(_) => SignatureAlgorithm::ED25519,
            ServerSigningKey::EcdsaP256(_) => SignatureAlgorithm::ECDSA,
            ServerSigningKey::Rsa(_) => SignatureAlgorithm::RSA,
        }
    }
}

enum RoseSigner {
    Ed25519(ed25519_dalek::SigningKey),
    EcdsaP256(p256::ecdsa::SigningKey),
    Rsa {
        key: rsa::RsaPrivateKey,
        scheme: SignatureScheme,
    },
}

impl fmt::Debug for RoseSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RoseSigner(<redacted>)")
    }
}

impl RustlsSigner for RoseSigner {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, RustlsError> {
        match self {
            RoseSigner::Ed25519(key) => Ok(key.sign(message).to_bytes().to_vec()),
            RoseSigner::EcdsaP256(key) => {
                let sig: p256::ecdsa::DerSignature = key.sign_with_rng(&mut OsRng, message);
                Ok(sig.as_bytes().to_vec())
            }
            RoseSigner::Rsa { key, scheme } => match *scheme {
                SignatureScheme::RSA_PSS_SHA256 => {
                    let s = BlindedSigningKey::<Sha256>::new(key.clone());
                    Ok(s.sign_with_rng(&mut OsRng, message).to_bytes().to_vec())
                }
                SignatureScheme::RSA_PSS_SHA384 => {
                    let s = BlindedSigningKey::<Sha384>::new(key.clone());
                    Ok(s.sign_with_rng(&mut OsRng, message).to_bytes().to_vec())
                }
                SignatureScheme::RSA_PSS_SHA512 => {
                    let s = BlindedSigningKey::<Sha512>::new(key.clone());
                    Ok(s.sign_with_rng(&mut OsRng, message).to_bytes().to_vec())
                }
                _ => Err(RustlsError::General("unsupported RSA signature scheme".into())),
            },
        }
    }

    fn scheme(&self) -> SignatureScheme {
        match self {
            RoseSigner::Ed25519(_) => SignatureScheme::ED25519,
            RoseSigner::EcdsaP256(_) => SignatureScheme::ECDSA_NISTP256_SHA256,
            RoseSigner::Rsa { scheme, .. } => *scheme,
        }
    }
}

// ---------- X25519 Key Exchange ----------

#[derive(Debug)]
struct X25519Group;

impl SupportedKxGroup for X25519Group {
    fn start(&self) -> std::result::Result<Box<dyn ActiveKeyExchange>, RustlsError> {
        let secret = EphemeralSecret::random_from_rng(OsRng);
        let pub_key = X25519PublicKey::from(&secret).to_bytes().to_vec();
        Ok(Box::new(ActiveX25519 { secret, pub_key }))
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

struct ActiveX25519 {
    secret: EphemeralSecret,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for ActiveX25519 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> std::result::Result<SharedSecret, RustlsError> {
        let peer_bytes: [u8; 32] = peer_pub_key
            .try_into()
            .map_err(|_| RustlsError::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare))?;
        let shared = self.secret.diffie_hellman(&X25519PublicKey::from(peer_bytes));
        if !shared.was_contributory() {
            return Err(RustlsError::PeerMisbehaved(
                rustls::PeerMisbehaved::InvalidKeyShare,
            ));
        }
        Ok(SharedSecret::from(shared.as_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

// ---------- SHA-256 / SHA-384 Hash & HMAC ----------

struct HashSha256;
impl hash::Hash for HashSha256 {
    fn start(&self) -> Box<dyn hash::Context> {
        Box::new(HashCtxSha256(Sha256::new()))
    }
    fn hash(&self, data: &[u8]) -> hash::Output {
        hash::Output::new(&Sha256::digest(data))
    }
    fn output_len(&self) -> usize {
        32
    }
    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA256
    }
}

struct HashCtxSha256(Sha256);
impl hash::Context for HashCtxSha256 {
    fn fork_finish(&self) -> hash::Output {
        hash::Output::new(&self.0.clone().finalize())
    }
    fn fork(&self) -> Box<dyn hash::Context> {
        Box::new(HashCtxSha256(self.0.clone()))
    }
    fn finish(self: Box<Self>) -> hash::Output {
        hash::Output::new(&self.0.finalize())
    }
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

struct HashSha384;
impl hash::Hash for HashSha384 {
    fn start(&self) -> Box<dyn hash::Context> {
        Box::new(HashCtxSha384(Sha384::new()))
    }
    fn hash(&self, data: &[u8]) -> hash::Output {
        hash::Output::new(&Sha384::digest(data))
    }
    fn output_len(&self) -> usize {
        48
    }
    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA384
    }
}

struct HashCtxSha384(Sha384);
impl hash::Context for HashCtxSha384 {
    fn fork_finish(&self) -> hash::Output {
        hash::Output::new(&self.0.clone().finalize())
    }
    fn fork(&self) -> Box<dyn hash::Context> {
        Box::new(HashCtxSha384(self.0.clone()))
    }
    fn finish(self: Box<Self>) -> hash::Output {
        hash::Output::new(&self.0.finalize())
    }
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

struct HmacSha256Prov;
impl rhmac::Hmac for HmacSha256Prov {
    fn with_key(&self, key: &[u8]) -> Box<dyn rhmac::Key> {
        Box::new(HmacKeySha256(key.to_vec()))
    }
    fn hash_output_len(&self) -> usize {
        32
    }
}

struct HmacKeySha256(Vec<u8>);
impl rhmac::Key for HmacKeySha256 {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> rhmac::Tag {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.0).expect("hmac key");
        mac.update(first);
        for m in middle {
            mac.update(m);
        }
        mac.update(last);
        rhmac::Tag::new(&mac.finalize().into_bytes())
    }
    fn tag_len(&self) -> usize {
        32
    }
}

struct HmacSha384Prov;
impl rhmac::Hmac for HmacSha384Prov {
    fn with_key(&self, key: &[u8]) -> Box<dyn rhmac::Key> {
        Box::new(HmacKeySha384(key.to_vec()))
    }
    fn hash_output_len(&self) -> usize {
        48
    }
}

struct HmacKeySha384(Vec<u8>);
impl rhmac::Key for HmacKeySha384 {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> rhmac::Tag {
        let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(&self.0).expect("hmac key");
        mac.update(first);
        for m in middle {
            mac.update(m);
        }
        mac.update(last);
        rhmac::Tag::new(&mac.finalize().into_bytes())
    }
    fn tag_len(&self) -> usize {
        48
    }
}

// ---------- Stub TLS record AEAD (QUIC uses rustls::quic::Algorithm directly) ----------

struct QuicOnlyAead(usize);

impl Tls13AeadAlgorithm for QuicOnlyAead {
    fn encrypter(&self, _key: AeadKey, _iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(UnsupportedRecordCrypto)
    }
    fn decrypter(&self, _key: AeadKey, _iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(UnsupportedRecordCrypto)
    }
    fn key_len(&self) -> usize {
        self.0
    }
    fn extract_keys(
        &self,
        _key: AeadKey,
        _iv: Iv,
    ) -> std::result::Result<rustls::ConnectionTrafficSecrets, UnsupportedOperationError> {
        Err(UnsupportedOperationError)
    }
}

struct UnsupportedRecordCrypto;

impl MessageEncrypter for UnsupportedRecordCrypto {
    fn encrypt(
        &mut self,
        _msg: OutboundPlainMessage<'_>,
        _seq: u64,
    ) -> std::result::Result<OutboundOpaqueMessage, RustlsError> {
        Err(RustlsError::EncryptError)
    }
    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 17
    }
}

impl MessageDecrypter for UnsupportedRecordCrypto {
    fn decrypt<'a>(
        &mut self,
        _msg: InboundOpaqueMessage<'a>,
        _seq: u64,
    ) -> std::result::Result<InboundPlainMessage<'a>, RustlsError> {
        Err(RustlsError::DecryptError)
    }
}

// ---------- RFC 9001 Pure-Rust QUIC Packet & Header Protection ----------

#[derive(Clone, Copy)]
enum QuicSuiteKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

struct PureQuicAlg(QuicSuiteKind);

impl QuicAlgorithm for PureQuicAlg {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn RustlsPacketKey> {
        match self.0 {
            QuicSuiteKind::Aes128Gcm => Box::new(PureQuicPacketKey::Aes128 {
                cipher: Aes128Gcm::new_from_slice(key.as_ref()).expect("16-byte key"),
                iv,
            }),
            QuicSuiteKind::Aes256Gcm => Box::new(PureQuicPacketKey::Aes256 {
                cipher: Aes256Gcm::new_from_slice(key.as_ref()).expect("32-byte key"),
                iv,
            }),
            QuicSuiteKind::ChaCha20Poly1305 => Box::new(PureQuicPacketKey::ChaCha20 {
                cipher: ChaCha20Poly1305::new_from_slice(key.as_ref()).expect("32-byte key"),
                iv,
            }),
        }
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn HeaderProtectionKey> {
        match self.0 {
            QuicSuiteKind::Aes128Gcm => Box::new(PureHeaderKey::Aes128(
                Aes128::new_from_slice(key.as_ref()).expect("16-byte key"),
            )),
            QuicSuiteKind::Aes256Gcm => Box::new(PureHeaderKey::Aes256(
                Aes256::new_from_slice(key.as_ref()).expect("32-byte key"),
            )),
            QuicSuiteKind::ChaCha20Poly1305 => {
                let mut k = [0u8; 32];
                k.copy_from_slice(key.as_ref());
                Box::new(PureHeaderKey::ChaCha20(k))
            }
        }
    }

    fn aead_key_len(&self) -> usize {
        match self.0 {
            QuicSuiteKind::Aes128Gcm => 16,
            QuicSuiteKind::Aes256Gcm | QuicSuiteKind::ChaCha20Poly1305 => 32,
        }
    }
}

enum PureQuicPacketKey {
    Aes128 { cipher: Aes128Gcm, iv: Iv },
    Aes256 { cipher: Aes256Gcm, iv: Iv },
    ChaCha20 { cipher: ChaCha20Poly1305, iv: Iv },
}

impl RustlsPacketKey for PureQuicPacketKey {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> std::result::Result<Tag, RustlsError> {
        match self {
            Self::Aes128 { cipher, iv } => {
                let nonce = RustlsNonce::new(iv, packet_number);
                let tag = cipher
                    .encrypt_in_place_detached(GcmNonce::from_slice(&nonce.0), header, payload)
                    .map_err(|_| RustlsError::EncryptError)?;
                Ok(Tag::from(tag.as_slice()))
            }
            Self::Aes256 { cipher, iv } => {
                let nonce = RustlsNonce::new(iv, packet_number);
                let tag = cipher
                    .encrypt_in_place_detached(GcmNonce::from_slice(&nonce.0), header, payload)
                    .map_err(|_| RustlsError::EncryptError)?;
                Ok(Tag::from(tag.as_slice()))
            }
            Self::ChaCha20 { cipher, iv } => {
                let nonce = RustlsNonce::new(iv, packet_number);
                let tag = cipher
                    .encrypt_in_place_detached(
                        chacha20poly1305::Nonce::from_slice(&nonce.0),
                        header,
                        payload,
                    )
                    .map_err(|_| RustlsError::EncryptError)?;
                Ok(Tag::from(tag.as_slice()))
            }
        }
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> std::result::Result<&'a [u8], RustlsError> {
        if payload.len() < 16 {
            return Err(RustlsError::DecryptError);
        }
        let plain_len = payload.len() - 16;
        let (ct, tag_bytes) = payload.split_at_mut(plain_len);
        match self {
            Self::Aes128 { cipher, iv } => {
                let nonce = RustlsNonce::new(iv, packet_number);
                cipher
                    .decrypt_in_place_detached(
                        GcmNonce::from_slice(&nonce.0),
                        header,
                        ct,
                        aes_gcm::Tag::from_slice(tag_bytes),
                    )
                    .map_err(|_| RustlsError::DecryptError)?;
            }
            Self::Aes256 { cipher, iv } => {
                let nonce = RustlsNonce::new(iv, packet_number);
                cipher
                    .decrypt_in_place_detached(
                        GcmNonce::from_slice(&nonce.0),
                        header,
                        ct,
                        aes_gcm::Tag::from_slice(tag_bytes),
                    )
                    .map_err(|_| RustlsError::DecryptError)?;
            }
            Self::ChaCha20 { cipher, iv } => {
                let nonce = RustlsNonce::new(iv, packet_number);
                cipher
                    .decrypt_in_place_detached(
                        chacha20poly1305::Nonce::from_slice(&nonce.0),
                        header,
                        ct,
                        chacha20poly1305::Tag::from_slice(tag_bytes),
                    )
                    .map_err(|_| RustlsError::DecryptError)?;
            }
        }
        Ok(&payload[..plain_len])
    }

    fn tag_len(&self) -> usize {
        16
    }

    fn confidentiality_limit(&self) -> u64 {
        match self {
            Self::Aes128 { .. } | Self::Aes256 { .. } => 1 << 23,
            Self::ChaCha20 { .. } => u64::MAX,
        }
    }

    fn integrity_limit(&self) -> u64 {
        match self {
            Self::Aes128 { .. } | Self::Aes256 { .. } => 1 << 52,
            Self::ChaCha20 { .. } => 1 << 36,
        }
    }
}

enum PureHeaderKey {
    Aes128(Aes128),
    Aes256(Aes256),
    ChaCha20([u8; 32]),
}

impl PureHeaderKey {
    fn compute_mask(&self, sample: &[u8]) -> std::result::Result<[u8; 5], RustlsError> {
        if sample.len() != 16 {
            return Err(RustlsError::General("invalid header protection sample length".into()));
        }
        let mut mask = [0u8; 5];
        match self {
            Self::Aes128(cipher) => {
                let mut block = aes::Block::clone_from_slice(sample);
                cipher.encrypt_block(&mut block);
                mask.copy_from_slice(&block[..5]);
            }
            Self::Aes256(cipher) => {
                let mut block = aes::Block::clone_from_slice(sample);
                cipher.encrypt_block(&mut block);
                mask.copy_from_slice(&block[..5]);
            }
            Self::ChaCha20(key) => {
                let counter = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
                let mut cipher = ChaCha20::new(key.into(), sample[4..16].into());
                cipher.seek(u64::from(counter) * 64);
                cipher.apply_keystream(&mut mask);
            }
        }
        Ok(mask)
    }
}

impl HeaderProtectionKey for PureHeaderKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> std::result::Result<(), RustlsError> {
        let mask = self.compute_mask(sample)?;
        let pn_len = ((*first & 0x03) + 1) as usize;
        if packet_number.len() < pn_len {
            return Err(RustlsError::General("packet number slice too short".into()));
        }
        if (*first & 0x80) != 0 {
            *first ^= mask[0] & 0x0f;
        } else {
            *first ^= mask[0] & 0x1f;
        }
        for (b, m) in packet_number[..pn_len].iter_mut().zip(&mask[1..1 + pn_len]) {
            *b ^= *m;
        }
        Ok(())
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> std::result::Result<(), RustlsError> {
        let mask = self.compute_mask(sample)?;
        if (*first & 0x80) != 0 {
            *first ^= mask[0] & 0x0f;
        } else {
            *first ^= mask[0] & 0x1f;
        }
        let pn_len = ((*first & 0x03) + 1) as usize;
        if packet_number.len() < pn_len {
            return Err(RustlsError::General("packet number slice too short".into()));
        }
        for (b, m) in packet_number[..pn_len].iter_mut().zip(&mask[1..1 + pn_len]) {
            *b ^= *m;
        }
        Ok(())
    }

    fn sample_len(&self) -> usize {
        16
    }
}

static TLS13_AES_128_GCM_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
        hash_provider: &HashSha256,
        confidentiality_limit: 1 << 23,
    },
    hkdf_provider: &HkdfUsingHmac(&HmacSha256Prov),
    aead_alg: &QuicOnlyAead(16),
    quic: Some(&PureQuicAlg(QuicSuiteKind::Aes128Gcm)),
};

static TLS13_AES_256_GCM_SHA384: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
        hash_provider: &HashSha384,
        confidentiality_limit: 1 << 23,
    },
    hkdf_provider: &HkdfUsingHmac(&HmacSha384Prov),
    aead_alg: &QuicOnlyAead(32),
    quic: Some(&PureQuicAlg(QuicSuiteKind::Aes256Gcm)),
};

static TLS13_CHACHA20_POLY1305_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        hash_provider: &HashSha256,
        confidentiality_limit: u64::MAX,
    },
    hkdf_provider: &HkdfUsingHmac(&HmacSha256Prov),
    aead_alg: &QuicOnlyAead(32),
    quic: Some(&PureQuicAlg(QuicSuiteKind::ChaCha20Poly1305)),
};

// ---------- Test-only certificate verifier ----------

#[derive(Debug)]
struct AcceptAnyCertForTest;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCertForTest {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, RustlsError> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, RustlsError> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, RustlsError> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ED25519,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[tokio::test]
    async fn pure_rust_quic_handshake_stream_datagram_and_exporter() {
        let ed_key = ed25519_dalek::SigningKey::from_bytes(&[0x91; 32]);
        let tls_cfg = TlsConfig {
            certificate_chain: vec![vec![0x30, 0x03, 0x01, 0x01, 0xff]],
            signing_key: ServerSigningKey::Ed25519(ed_key),
            alpn: vec!["h3".into()],
            server_names: vec!["quic.example.com".into()],
        };

        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(65536));
        let server_cfg = build_server_config(&tls_cfg, Some(&["h3"]), transport).unwrap();

        let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        std_sock.set_nonblocking(true).unwrap();
        let server_addr: SocketAddr = std_sock.local_addr().unwrap();

        let server_ep = quinn::Endpoint::new(
            build_endpoint_config(),
            Some(server_cfg),
            std_sock,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = server_ep.accept().await.unwrap();
            let conn = incoming.await.unwrap();

            let mut exporter = [0u8; 32];
            conn.export_keying_material(&mut exporter, b"tuic-label", b"pw")
                .unwrap();

            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let msg = recv.read_to_end(1024).await.unwrap();
            send.write_all(b"QUIC:").await.unwrap();
            send.write_all(&msg).await.unwrap();
            send.finish().unwrap();

            let dgram = conn.read_datagram().await.unwrap();
            conn.send_datagram(dgram).unwrap();
            let _ = conn.closed().await;
            exporter
        });

        let client_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        client_sock.set_nonblocking(true).unwrap();
        let mut client_ep = quinn::Endpoint::new(
            build_endpoint_config(),
            None,
            client_sock,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        let mut c_transport = quinn::TransportConfig::default();
        c_transport.datagram_receive_buffer_size(Some(65536));
        client_ep.set_default_client_config(
            build_insecure_client_config_for_test(&["h3"], c_transport).unwrap(),
        );

        let conn = client_ep
            .connect(server_addr, "quic.example.com")
            .unwrap()
            .await
            .unwrap();

        let mut client_exporter = [0u8; 32];
        conn.export_keying_material(&mut client_exporter, b"tuic-label", b"pw")
            .unwrap();

        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(b"pure-rust-hello").await.unwrap();
        send.finish().unwrap();
        let reply = recv.read_to_end(1024).await.unwrap();
        assert_eq!(reply, b"QUIC:pure-rust-hello");

        conn.send_datagram(bytes::Bytes::from_static(b"dgram-ping"))
            .unwrap();
        let dgram_reply = conn.read_datagram().await.unwrap();
        assert_eq!(dgram_reply.as_ref(), b"dgram-ping");

        conn.close(0u32.into(), b"done");
        let server_exporter = server_task.await.unwrap();
        assert_eq!(client_exporter, server_exporter);
    }
}
