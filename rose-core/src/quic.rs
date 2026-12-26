//! Pure-Rust QUIC + TLS 1.3 transport helpers built on `quinn` and `rustls`
//! with zero C/assembly crypto dependencies (`ring` / `aws-lc-rs` are NOT required).

use crate::tls::{ServerSigningKey, TlsConfig};
use crate::{Error, Result};
use aes_08::cipher::{BlockEncrypt, KeyInit as BlockKeyInit};
use aes_08::{Aes128, Aes256};
use crate::aes_gcm::aead::AeadInPlace;
use crate::aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as GcmNonce};
use bytes::BytesMut;
use chacha20_09::ChaChaCore;
use chacha20_09::cipher::consts::U10;
use chacha20_09::cipher::{Block as CipherBlock, KeyIvInit, StreamCipherCore, StreamCipherSeekCore};
use crate::chacha20poly1305::ChaCha20Poly1305;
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
use rustls::crypto::cipher::{
    make_tls13_aad, AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter,
    MessageEncrypter, Nonce as RustlsNonce, OutboundOpaqueMessage, OutboundPlainMessage,
    PrefixedPayload, Tls13AeadAlgorithm, UnsupportedOperationError,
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
    CipherSuite, ContentType, Error as RustlsError, NamedGroup, ProtocolVersion,
    SignatureAlgorithm, SignatureScheme, SupportedCipherSuite, Tls13CipherSuite,
};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::any::Any;
use std::fmt;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use tokio::io::AsyncWrite;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};

pub use quinn;
pub use rustls;

const RETRY_INTEGRITY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_INTEGRITY_NONCE_V1: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

static ALL_VERIFY_ALGS: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm] = &[
    &PURE_ED25519_VERIFY,
    &PURE_ECDSA_P256_SHA256_VERIFY,
    &PURE_ECDSA_P256_SHA384_VERIFY,
    &PURE_ECDSA_P384_SHA384_VERIFY,
    &PURE_ECDSA_P384_SHA256_VERIFY,
    &PURE_RSA_PSS_SHA256_VERIFY,
    &PURE_RSA_PSS_SHA384_VERIFY,
    &PURE_RSA_PSS_SHA512_VERIFY,
    &PURE_RSA_PKCS1_SHA256_VERIFY,
    &PURE_RSA_PKCS1_SHA384_VERIFY,
    &PURE_RSA_PKCS1_SHA512_VERIFY,
];

static VERIFY_ED25519_SLICE: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm] =
    &[&PURE_ED25519_VERIFY];
static VERIFY_ECDSA_P256_SLICE: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm] =
    &[&PURE_ECDSA_P256_SHA256_VERIFY];
static VERIFY_ECDSA_P384_SLICE: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm] =
    &[&PURE_ECDSA_P384_SHA384_VERIFY];
static VERIFY_RSA_PSS_256_SLICE: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm] =
    &[&PURE_RSA_PSS_SHA256_VERIFY];
static VERIFY_RSA_PSS_384_SLICE: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm] =
    &[&PURE_RSA_PSS_SHA384_VERIFY];
static VERIFY_RSA_PSS_512_SLICE: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm] =
    &[&PURE_RSA_PSS_SHA512_VERIFY];
static VERIFY_RSA_PKCS1_256_SLICE: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm] =
    &[&PURE_RSA_PKCS1_SHA256_VERIFY];
static VERIFY_RSA_PKCS1_384_SLICE: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm] =
    &[&PURE_RSA_PKCS1_SHA384_VERIFY];
static VERIFY_RSA_PKCS1_512_SLICE: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm] =
    &[&PURE_RSA_PKCS1_SHA512_VERIFY];

static VERIFY_ALG_MAPPING: &[(
    SignatureScheme,
    &[&dyn rustls::pki_types::SignatureVerificationAlgorithm],
)] = &[
    (SignatureScheme::ED25519, VERIFY_ED25519_SLICE),
    (SignatureScheme::ECDSA_NISTP256_SHA256, VERIFY_ECDSA_P256_SLICE),
    (SignatureScheme::ECDSA_NISTP384_SHA384, VERIFY_ECDSA_P384_SLICE),
    (SignatureScheme::RSA_PSS_SHA256, VERIFY_RSA_PSS_256_SLICE),
    (SignatureScheme::RSA_PSS_SHA384, VERIFY_RSA_PSS_384_SLICE),
    (SignatureScheme::RSA_PSS_SHA512, VERIFY_RSA_PSS_512_SLICE),
    (SignatureScheme::RSA_PKCS1_SHA256, VERIFY_RSA_PKCS1_256_SLICE),
    (SignatureScheme::RSA_PKCS1_SHA384, VERIFY_RSA_PKCS1_384_SLICE),
    (SignatureScheme::RSA_PKCS1_SHA512, VERIFY_RSA_PKCS1_512_SLICE),
];

/// Returns a 100% pure-Rust `rustls::crypto::CryptoProvider` supporting TLS 1.3 + RFC 9001 QUIC.
pub fn pure_rust_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: vec![
            SupportedCipherSuite::Tls13(&TLS13_AES_128_GCM_SHA256),
            SupportedCipherSuite::Tls13(&TLS13_AES_256_GCM_SHA384),
            SupportedCipherSuite::Tls13(&TLS13_CHACHA20_POLY1305_SHA256),
        ],
        kx_groups: vec![&X25519Group, &Secp256r1Group],
        signature_verification_algorithms: WebPkiSupportedAlgorithms {
            all: ALL_VERIFY_ALGS,
            mapping: VERIFY_ALG_MAPPING,
        },
        secure_random: &PureSecureRandom,
        key_provider: &PureKeyProvider,
    })
}

/// Builds a pure-Rust [`quinn::EndpointConfig`] using HMAC-SHA256 for stateless reset tokens.
pub fn build_endpoint_config() -> quinn::EndpointConfig {
    let mut key = [0u8; 64];
    let _ = getrandom::fill(&mut key);
    quinn::EndpointConfig::new(Arc::new(PureHmacKey(key)))
}

/// Congestion control algorithm selection for QUIC-based servers (TUIC, Hysteria, Hysteria2).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CongestionControl {
    #[default]
    Bbr,
    Cubic,
    NewReno,
}

impl CongestionControl {
    pub fn parse(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "bbr" | "" => Ok(Self::Bbr),
            "cubic" => Ok(Self::Cubic),
            "new_reno" | "newreno" | "reno" => Ok(Self::NewReno),
            other => Err(Error::InvalidTlsConfig(format!(
                "unsupported QUIC congestion_control '{other}' (expected bbr, cubic, or new_reno)"
            ))),
        }
    }
}

/// Applies the selected congestion control algorithm to `transport`.
pub fn apply_congestion_control(
    transport: &mut quinn::TransportConfig,
    cc: CongestionControl,
) {
    match cc {
        CongestionControl::Bbr => {
            transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        }
        CongestionControl::Cubic => {
            transport
                .congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default()));
        }
        CongestionControl::NewReno => {
            transport.congestion_controller_factory(Arc::new(
                quinn::congestion::NewRenoConfig::default(),
            ));
        }
    }
}

/// Shared handle controlling per-connection Hysteria / Hysteria2 Brutal sending rate.
///
/// While `target_bps == 0` (before authentication or in BBR/`auto` mode), the
/// controller transparently delegates to its fallback (`Bbr` or `Cubic`). Calling
/// [`BrutalHandle::set_bps`] with a non-zero byte/sec rate switches the live
/// QUIC connection immediately into Brutal loss-compensated pacing.
#[derive(Clone, Debug, Default)]
pub struct BrutalHandle {
    target_bps: Arc<std::sync::atomic::AtomicU64>,
}

/// Upper bound on Brutal target send rate (10 Gbps = 1.25 GB/s) and CWND (128 MiB)
/// so misconfigured or untrusted bandwidth hints can never disable QUIC congestion control.
pub const MAX_BRUTAL_BPS: u64 = 1_250_000_000;
const MAX_BRUTAL_CWND: u64 = 128 * 1024 * 1024;

impl BrutalHandle {
    pub fn new(initial_bps: u64) -> Self {
        Self {
            target_bps: Arc::new(std::sync::atomic::AtomicU64::new(
                initial_bps.min(MAX_BRUTAL_BPS),
            )),
        }
    }

    pub fn set_bps(&self, bytes_per_sec: u64) {
        self.target_bps.store(
            bytes_per_sec.min(MAX_BRUTAL_BPS),
            std::sync::atomic::Ordering::Release,
        );
    }

    pub fn bps(&self) -> u64 {
        self.target_bps
            .load(std::sync::atomic::Ordering::Acquire)
    }
}

/// Factory installing a per-connection Brutal congestion controller backed by [`BrutalHandle`].
pub struct BrutalControllerFactory {
    handle: BrutalHandle,
    fallback: CongestionControl,
}

impl BrutalControllerFactory {
    pub fn new(handle: BrutalHandle, fallback: CongestionControl) -> Self {
        Self { handle, fallback }
    }
}

impl quinn::congestion::ControllerFactory for BrutalControllerFactory {
    fn build(
        self: Arc<Self>,
        now: std::time::Instant,
        current_mtu: u16,
    ) -> Box<dyn quinn::congestion::Controller> {
        let fallback: Box<dyn quinn::congestion::Controller> = match self.fallback {
            CongestionControl::Bbr => {
                Arc::new(quinn::congestion::BbrConfig::default()).build(now, current_mtu)
            }
            CongestionControl::Cubic => {
                Arc::new(quinn::congestion::CubicConfig::default()).build(now, current_mtu)
            }
            CongestionControl::NewReno => {
                Arc::new(quinn::congestion::NewRenoConfig::default()).build(now, current_mtu)
            }
        };
        Box::new(BrutalController {
            handle: self.handle.clone(),
            fallback,
            epoch: now,
            current_mtu: u64::from(current_mtu).max(1200),
            smoothed_rtt_secs: 0.1,
            slots: [(0, 0, 0); 5],
            ack_rate: 1.0,
        })
    }
}

struct BrutalController {
    handle: BrutalHandle,
    fallback: Box<dyn quinn::congestion::Controller>,
    epoch: std::time::Instant,
    current_mtu: u64,
    smoothed_rtt_secs: f64,
    /// 5-second sliding window of `(sec_bucket, acked_bytes, lost_bytes)`.
    slots: [(u64, u64, u64); 5],
    ack_rate: f64,
}

impl BrutalController {
    const MIN_ACK_RATE: f64 = 0.8;
    const MIN_SAMPLE_PKTS: u64 = 50;
    const CWND_GAIN: f64 = 1.5;

    fn record_sample(&mut self, now: std::time::Instant, acked: u64, lost: u64) {
        let sec = now.saturating_duration_since(self.epoch).as_secs();
        let idx = (sec % 5) as usize;
        if self.slots[idx].0 != sec {
            self.slots[idx] = (sec, 0, 0);
        }
        self.slots[idx].1 = self.slots[idx].1.saturating_add(acked);
        self.slots[idx].2 = self.slots[idx].2.saturating_add(lost);

        let min_sec = sec.saturating_sub(4);
        let mut total_acked = 0u64;
        let mut total_lost = 0u64;
        for &(slot_sec, a, l) in &self.slots {
            if slot_sec >= min_sec && slot_sec <= sec {
                total_acked = total_acked.saturating_add(a);
                total_lost = total_lost.saturating_add(l);
            }
        }
        let total = total_acked.saturating_add(total_lost);
        if total >= Self::MIN_SAMPLE_PKTS.saturating_mul(self.current_mtu) {
            self.ack_rate = (total_acked as f64 / total as f64).clamp(Self::MIN_ACK_RATE, 1.0);
        } else {
            self.ack_rate = 1.0;
        }
    }
}

impl quinn::congestion::Controller for BrutalController {
    fn on_sent(&mut self, now: std::time::Instant, bytes: u64, last_packet_number: u64) {
        self.fallback.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: std::time::Instant,
        sent: std::time::Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.fallback.on_ack(now, sent, bytes, app_limited, rtt);
        let rtt_s = rtt.get().as_secs_f64();
        // Like Hysteria's BrutalSender, trust any positive RTT sample: clamping sub-ms
        // LAN RTTs to the 100 ms default inflates cwnd (and the pacer) far above `bps`.
        if rtt_s.is_finite() && rtt_s > 0.0 {
            self.smoothed_rtt_secs = rtt_s;
        }
        self.record_sample(now, bytes, 0);
    }

    fn on_end_acks(
        &mut self,
        now: std::time::Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.fallback
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self,
        now: std::time::Instant,
        sent: std::time::Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.fallback
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        if lost_bytes > 0 {
            self.record_sample(now, 0, lost_bytes);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = u64::from(new_mtu).max(1200);
        self.fallback.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        let bps = self.handle.bps();
        if bps == 0 {
            return self.fallback.window();
        }
        let min_cwnd = self.current_mtu.saturating_mul(4).max(16_384);
        let effective_bps = (bps.min(MAX_BRUTAL_BPS) as f64) / self.ack_rate;
        let cwnd = (effective_bps * self.smoothed_rtt_secs * Self::CWND_GAIN) as u64;
        cwnd.clamp(min_cwnd, MAX_BRUTAL_CWND)
    }

    fn clone_box(&self) -> Box<dyn quinn::congestion::Controller> {
        Box::new(Self {
            handle: self.handle.clone(),
            fallback: self.fallback.clone_box(),
            epoch: self.epoch,
            current_mtu: self.current_mtu,
            smoothed_rtt_secs: self.smoothed_rtt_secs,
            slots: self.slots,
            ack_rate: self.ack_rate,
        })
    }

    fn initial_window(&self) -> u64 {
        self.fallback.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

/// The send half of a relayed stream: a write fails as soon as the peer cancels the stream.
///
/// `quinn` checks the connection's flow control before it checks for `STOP_SENDING`, so a
/// write to a cancelled stream keeps waiting for as long as the connection's window is used
/// up. When the cancelled streams themselves hold that window, nobody resets them and every
/// other stream of the connection stands still with them.
pub struct RelaySend {
    inner: quinn::SendStream,
    /// Resolves when the peer cancels the stream; made when a write first has to wait.
    cancelled: Option<Pin<Box<dyn Future<Output = io::Error> + Send + Sync>>>,
}

impl RelaySend {
    pub fn new(inner: quinn::SendStream) -> Self {
        Self {
            inner,
            cancelled: None,
        }
    }
}

impl AsyncWrite for RelaySend {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // The trait method keeps the `io::ErrorKind`; quinn has an inherent one of this name.
        if let Poll::Ready(result) = AsyncWrite::poll_write(Pin::new(&mut this.inner), cx, buf) {
            return Poll::Ready(result);
        }
        let inner = &this.inner;
        let cancelled = this.cancelled.get_or_insert_with(|| {
            let stopped = inner.stopped();
            Box::pin(async move {
                match stopped.await {
                    Ok(Some(code)) => quinn::WriteError::Stopped(code).into(),
                    Ok(None) => io::ErrorKind::BrokenPipe.into(),
                    Err(error) => error.into(),
                }
            })
        });
        let error = ready!(cancelled.as_mut().poll(cx));
        this.cancelled = None;
        Poll::Ready(Err(error))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.inner), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.inner), cx)
    }
}

/// Builds a pure-Rust [`quinn::ServerConfig`] directly from a [`TlsConfig`].
///
/// 0-RTT data is accepted; [`build_server_config_with_options`] has the switch.
pub fn build_server_config(
    tls: &TlsConfig,
    alpn_override: Option<&[&str]>,
    transport: quinn::TransportConfig,
) -> Result<quinn::ServerConfig> {
    build_server_config_with_options(tls, alpn_override, transport, u32::MAX)
}

/// [`build_server_config`] with the amount of 0-RTT data the server takes.
///
/// QUIC knows two values (RFC 9001 section 4.6.1): `u32::MAX` accepts 0-RTT data and
/// `0` refuses it. With `0` the server sends no session tickets either, so a client
/// has nothing to resume or to send early data under.
pub fn build_server_config_with_options(
    tls: &TlsConfig,
    alpn_override: Option<&[&str]>,
    transport: quinn::TransportConfig,
    max_early_data_size: u32,
) -> Result<quinn::ServerConfig> {
    if max_early_data_size != 0 && max_early_data_size != u32::MAX {
        return Err(Error::InvalidTlsConfig(
            "QUIC max_early_data_size must be 0 or u32::MAX".to_owned(),
        ));
    }
    let rustls_cfg = build_rustls_server_config(tls, alpn_override, max_early_data_size)?;
    let quic_crypto = PureQuicServerConfig::new(rustls_cfg)?;
    let mut token_secret = [0u8; 32];
    let _ = getrandom::fill(&mut token_secret);
    let mut server_cfg =
        quinn::ServerConfig::new(Arc::new(quic_crypto), Arc::new(PureTokenKey(token_secret)));
    server_cfg.transport_config(Arc::new(transport));
    Ok(server_cfg)
}

/// Builds the pure-Rust TLS 1.3 [`rustls::ServerConfig`] of a [`TlsConfig`]: the one
/// [`build_server_config`] wraps for QUIC, and one a `rustls::ServerConnection` can
/// serve TLS over TCP with, so that both ports of a server answer a handshake alike.
///
/// `alpn_override` replaces the ALPN list of `tls`. With `max_early_data_size == 0`
/// no early data is accepted and no session tickets are sent.
pub fn build_rustls_server_config(
    tls: &TlsConfig,
    alpn_override: Option<&[&str]>,
    max_early_data_size: u32,
) -> Result<Arc<rustls::ServerConfig>> {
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

    rustls_cfg.max_early_data_size = max_early_data_size;
    if max_early_data_size == 0 {
        rustls_cfg.send_tls13_tickets = 0;
    }
    rustls_cfg.alpn_protocols = match alpn_override {
        Some(list) => list.iter().map(|s| s.as_bytes().to_vec()).collect(),
        None => tls.alpn.iter().map(|s| s.as_bytes().to_vec()).collect(),
    };
    Ok(Arc::new(rustls_cfg))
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

/// How a client decides that the certificate a server shows is the server's.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServerCertVerification {
    /// The certificate chains to a root of the system: the file `SSL_CERT_FILE` names,
    /// or else the first of [`SYSTEM_ROOT_FILES`] that holds a certificate. The name
    /// and the validity period are checked.
    SystemRoots,
    /// The certificate chains to one of the certificates of this PEM file. The name
    /// and the validity period are checked.
    CaFile(PathBuf),
    /// The leaf certificate is this one: the SHA-256 of its whole DER encoding
    /// ([`certificate_pin`]). Nothing of the certificate is read before the digest is
    /// right, and the handshake signature is then checked against the key in exactly
    /// those bytes. Name and validity period are not checked: the certificate was
    /// chosen by whoever configured the pin.
    Pin([u8; 32]),
    /// Any certificate, and any handshake signature. Nothing tells the server from
    /// somebody in the path; for tests and for protocols that authenticate the server
    /// by other means and accept being seen by an active attacker.
    InsecureSkipVerify,
}

/// Where the roots of a Unix system are looked for when `SSL_CERT_FILE` is not set.
pub const SYSTEM_ROOT_FILES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
    "/usr/local/share/certs/ca-root-nss.crt",
];

/// The pin of a certificate for [`ServerCertVerification::Pin`]: the SHA-256 of its
/// DER encoding, all of it.
pub fn certificate_pin(certificate_der: &[u8]) -> [u8; 32] {
    Sha256::digest(certificate_der).into()
}

fn roots_from_pem_file(path: &Path) -> Result<Option<rustls::RootCertStore>> {
    let pem = std::fs::read_to_string(path)?;
    let mut roots = rustls::RootCertStore::empty();
    for der in crate::tls::parse_pem_certificates(&pem)? {
        // A bundle may hold certificates this verifier cannot use; the rest still count.
        let _ = roots.add(CertificateDer::from(der));
    }
    Ok((!roots.is_empty()).then_some(roots))
}

fn system_roots() -> Result<rustls::RootCertStore> {
    system_roots_from(std::env::var_os("SSL_CERT_FILE"), SYSTEM_ROOT_FILES)
}

/// The roots of the file `named` (the value of `SSL_CERT_FILE`, when it is set and
/// not empty), or else of the first of `files` that holds a certificate.
fn system_roots_from(
    named: Option<std::ffi::OsString>,
    files: &[&str],
) -> Result<rustls::RootCertStore> {
    if let Some(path) = named.filter(|path| !path.is_empty()) {
        let path = PathBuf::from(path);
        return match roots_from_pem_file(&path) {
            Ok(Some(roots)) => Ok(roots),
            Ok(None) => Err(Error::InvalidTlsConfig(format!(
                "SSL_CERT_FILE '{}' holds no usable certificate",
                path.display()
            ))),
            Err(e) => Err(Error::InvalidTlsConfig(format!(
                "SSL_CERT_FILE '{}' cannot be read: {e}",
                path.display()
            ))),
        };
    }
    for path in files {
        if let Ok(Some(roots)) = roots_from_pem_file(Path::new(path)) {
            return Ok(roots);
        }
    }
    Err(Error::InvalidTlsConfig(
        "no system root certificates found (SSL_CERT_FILE is not set and none of the usual \
         Unix bundle files exists; Windows and macOS keep their roots where this build does \
         not read): name a CA file or pin the server certificate"
            .to_owned(),
    ))
}

/// Builds the pure-Rust TLS 1.3 [`rustls::ClientConfig`] behind [`build_client_config`].
///
/// No early data is sent and no session is resumed: every connection makes a full
/// handshake, and with it the verification `verify` asks for.
pub fn build_rustls_client_config(
    verify: &ServerCertVerification,
    alpn: &[&str],
) -> Result<Arc<rustls::ClientConfig>> {
    let provider = pure_rust_crypto_provider();
    let algorithms = provider.signature_verification_algorithms;
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::TlsHandshake(e.to_string()))?;
    let mut rustls_cfg = match verify {
        ServerCertVerification::SystemRoots => builder
            .with_root_certificates(system_roots()?)
            .with_no_client_auth(),
        ServerCertVerification::CaFile(path) => {
            let roots = roots_from_pem_file(path)
                .map_err(|e| {
                    Error::InvalidTlsConfig(format!(
                        "CA file '{}' cannot be read: {e}",
                        path.display()
                    ))
                })?
                .ok_or_else(|| {
                    Error::InvalidTlsConfig(format!(
                        "CA file '{}' holds no usable certificate",
                        path.display()
                    ))
                })?;
            builder.with_root_certificates(roots).with_no_client_auth()
        }
        ServerCertVerification::Pin(pin) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier {
                pin: *pin,
                algorithms,
            }))
            .with_no_client_auth(),
        ServerCertVerification::InsecureSkipVerify => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(UncheckedCertVerifier { algorithms }))
            .with_no_client_auth(),
    };
    rustls_cfg.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    rustls_cfg.enable_early_data = false;
    rustls_cfg.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(rustls_cfg))
}

/// Builds a pure-Rust [`quinn::ClientConfig`] that verifies the server as `verify`
/// says, sends no 0-RTT data and resumes no session.
pub fn build_client_config(
    verify: &ServerCertVerification,
    alpn: &[&str],
    transport: quinn::TransportConfig,
) -> Result<quinn::ClientConfig> {
    let quic_crypto = PureQuicClientConfig::new(build_rustls_client_config(verify, alpn)?)?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    client_cfg.transport_config(Arc::new(transport));
    Ok(client_cfg)
}

// ---------- Quinn Crypto Bridge (wrapping rustls::quic::Connection) ----------

/// What [`quinn::Connection::handshake_data`] holds for a connection of this module.
pub struct HandshakeData {
    pub protocol: Option<Vec<u8>>,
    pub server_name: Option<String>,
    /// The TLS 1.3 cipher suite of the connection.
    pub cipher_suite: Option<CipherSuite>,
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
            cipher_suite: self
                .inner
                .negotiated_cipher_suite()
                .map(|suite| suite.suite()),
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
                crate::aes_gcm::Tag::from_slice(tag),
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
            .decrypt_in_place_detached(nonce, additional_data, ct, crate::aes_gcm::Tag::from_slice(tag_bytes))
            .map_err(|_| CryptoError)?;
        Ok(&mut data[..ct_len])
    }
}

// ---------- Pure-Rust rustls CryptoProvider ----------

#[derive(Debug)]
struct PureSecureRandom;

#[derive(Debug)]
struct PureEd25519Verify;

impl rustls_pki_types::SignatureVerificationAlgorithm for PureEd25519Verify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> std::result::Result<(), rustls_pki_types::InvalidSignature> {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let pk_bytes: [u8; 32] = public_key
            .try_into()
            .map_err(|_| rustls_pki_types::InvalidSignature)?;
        let vk =
            VerifyingKey::from_bytes(&pk_bytes).map_err(|_| rustls_pki_types::InvalidSignature)?;
        let sig =
            Signature::from_slice(signature).map_err(|_| rustls_pki_types::InvalidSignature)?;
        vk.verify(message, &sig)
            .map_err(|_| rustls_pki_types::InvalidSignature)
    }

    fn public_key_alg_id(&self) -> rustls_pki_types::AlgorithmIdentifier {
        rustls_pki_types::alg_id::ED25519
    }

    fn signature_alg_id(&self) -> rustls_pki_types::AlgorithmIdentifier {
        rustls_pki_types::alg_id::ED25519
    }
}

#[derive(Debug)]
struct PureEcdsaP256Sha256Verify;

impl rustls_pki_types::SignatureVerificationAlgorithm for PureEcdsaP256Sha256Verify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> std::result::Result<(), rustls_pki_types::InvalidSignature> {
        use p256::ecdsa::signature::Verifier;
        use p256::ecdsa::{DerSignature, VerifyingKey};
        let vk = VerifyingKey::from_sec1_bytes(public_key)
            .map_err(|_| rustls_pki_types::InvalidSignature)?;
        let sig =
            DerSignature::from_bytes(signature).map_err(|_| rustls_pki_types::InvalidSignature)?;
        vk.verify(message, &sig)
            .map_err(|_| rustls_pki_types::InvalidSignature)
    }

    fn public_key_alg_id(&self) -> rustls_pki_types::AlgorithmIdentifier {
        rustls_pki_types::alg_id::ECDSA_P256
    }

    fn signature_alg_id(&self) -> rustls_pki_types::AlgorithmIdentifier {
        rustls_pki_types::alg_id::ECDSA_SHA256
    }
}

#[derive(Debug)]
struct PureEcdsaP256Sha384Verify;

impl rustls_pki_types::SignatureVerificationAlgorithm for PureEcdsaP256Sha384Verify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> std::result::Result<(), rustls_pki_types::InvalidSignature> {
        use p256::ecdsa::signature::hazmat::PrehashVerifier;
        use p256::ecdsa::{DerSignature, VerifyingKey};
        let vk = VerifyingKey::from_sec1_bytes(public_key)
            .map_err(|_| rustls_pki_types::InvalidSignature)?;
        let sig =
            DerSignature::from_bytes(signature).map_err(|_| rustls_pki_types::InvalidSignature)?;
        let digest = Sha384::digest(message);
        vk.verify_prehash(&digest[..32], &sig)
            .map_err(|_| rustls_pki_types::InvalidSignature)
    }

    fn public_key_alg_id(&self) -> rustls_pki_types::AlgorithmIdentifier {
        rustls_pki_types::alg_id::ECDSA_P256
    }

    fn signature_alg_id(&self) -> rustls_pki_types::AlgorithmIdentifier {
        rustls_pki_types::alg_id::ECDSA_SHA384
    }
}

/// Pure-Rust NIST P-384 (secp384r1) ECDSA verifier supporting SHA-384 and SHA-256 digests
/// (covers Let's Encrypt E5/E6, Cloudflare, Google Trust Services, and other public ECDSA CAs
/// with zero C dependencies and zero additional crates).
#[derive(Debug)]
struct PureEcdsaP384Verify {
    use_sha384: bool,
}

impl rustls_pki_types::SignatureVerificationAlgorithm for PureEcdsaP384Verify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> std::result::Result<(), rustls_pki_types::InvalidSignature> {
        let digest_bytes: Vec<u8> = if self.use_sha384 {
            Sha384::digest(message).to_vec()
        } else {
            Sha256::digest(message).to_vec()
        };
        if p384_ecdsa_verify_digest(public_key, &digest_bytes, signature) {
            Ok(())
        } else {
            Err(rustls_pki_types::InvalidSignature)
        }
    }

    fn public_key_alg_id(&self) -> rustls_pki_types::AlgorithmIdentifier {
        rustls_pki_types::alg_id::ECDSA_P384
    }

    fn signature_alg_id(&self) -> rustls_pki_types::AlgorithmIdentifier {
        if self.use_sha384 {
            rustls_pki_types::alg_id::ECDSA_SHA384
        } else {
            rustls_pki_types::alg_id::ECDSA_SHA256
        }
    }
}

// --- Pure-Rust NIST P-384 (SEC 2 v2.0 secp384r1) ECDSA verification using `rsa::BigUint` ---

const P384_P_BYTES: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
];
const P384_B_BYTES: [u8; 48] = [
    0xb3, 0x31, 0x2f, 0xa7, 0xe2, 0x3e, 0xe7, 0xe4, 0x98, 0x8e, 0x05, 0x6b, 0xe3, 0xf8, 0x2d, 0x19,
    0x18, 0x1d, 0x9c, 0x6e, 0xfe, 0x81, 0x41, 0x12, 0x03, 0x14, 0x08, 0x8f, 0x50, 0x13, 0x87, 0x5a,
    0xc6, 0x56, 0x39, 0x8d, 0x8a, 0x2e, 0xd1, 0x9d, 0x2a, 0x85, 0xc8, 0xed, 0xd3, 0xec, 0x2a, 0xef,
];
const P384_N_BYTES: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];
const P384_GX_BYTES: [u8; 48] = [
    0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e, 0xf3, 0x20, 0xad, 0x74,
    0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98, 0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54, 0x2a, 0x38,
    0x55, 0x02, 0xf2, 0x5d, 0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72, 0x76, 0x0a, 0xb7,
];
const P384_GY_BYTES: [u8; 48] = [
    0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f, 0x5d, 0x9e, 0x98, 0xbf, 0x92, 0x92, 0xdc, 0x29,
    0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c, 0xe9, 0xda, 0x31, 0x13, 0xb5, 0xf0, 0xb8, 0xc0,
    0x0a, 0x60, 0xb1, 0xce, 0x1d, 0x7e, 0x81, 0x9d, 0x7a, 0x43, 0x1d, 0x7c, 0x90, 0xea, 0x0e, 0x5f,
];

#[derive(Clone)]
struct P384JacPoint {
    x: rsa::BigUint,
    y: rsa::BigUint,
    z: rsa::BigUint,
}

fn p384_fadd(a: &rsa::BigUint, b: &rsa::BigUint, p: &rsa::BigUint) -> rsa::BigUint {
    let s = a + b;
    if &s >= p { s - p } else { s }
}

fn p384_fsub(a: &rsa::BigUint, b: &rsa::BigUint, p: &rsa::BigUint) -> rsa::BigUint {
    if a >= b { a - b } else { (p + a) - b }
}

fn p384_fmul(a: &rsa::BigUint, b: &rsa::BigUint, p: &rsa::BigUint) -> rsa::BigUint {
    (a * b) % p
}

fn p384_fsq(a: &rsa::BigUint, p: &rsa::BigUint) -> rsa::BigUint {
    (a * a) % p
}

fn p384_double(pt: Option<&P384JacPoint>, p: &rsa::BigUint) -> Option<P384JacPoint> {
    let pt = pt?;
    if pt.y == rsa::BigUint::from(0u8) || pt.z == rsa::BigUint::from(0u8) {
        return None;
    }
    let delta = p384_fsq(&pt.z, p);
    let gamma = p384_fsq(&pt.y, p);
    let beta = p384_fmul(&pt.x, &gamma, p);
    let x_minus_d = p384_fsub(&pt.x, &delta, p);
    let x_plus_d = p384_fadd(&pt.x, &delta, p);
    let alpha = (rsa::BigUint::from(3u8) * p384_fmul(&x_minus_d, &x_plus_d, p)) % p;
    let eight_beta = (rsa::BigUint::from(8u8) * &beta) % p;
    let x3 = p384_fsub(&p384_fsq(&alpha, p), &eight_beta, p);
    let y_plus_z = p384_fadd(&pt.y, &pt.z, p);
    let z3 = p384_fsub(&p384_fsub(&p384_fsq(&y_plus_z, p), &gamma, p), &delta, p);
    let four_beta = (rsa::BigUint::from(4u8) * &beta) % p;
    let eight_gamma_sq = (rsa::BigUint::from(8u8) * p384_fsq(&gamma, p)) % p;
    let y3 = p384_fsub(
        &p384_fmul(&alpha, &p384_fsub(&four_beta, &x3, p), p),
        &eight_gamma_sq,
        p,
    );
    if z3 == rsa::BigUint::from(0u8) {
        None
    } else {
        Some(P384JacPoint {
            x: x3,
            y: y3,
            z: z3,
        })
    }
}

fn p384_add(
    p1: Option<&P384JacPoint>,
    p2: Option<&P384JacPoint>,
    p: &rsa::BigUint,
) -> Option<P384JacPoint> {
    let (Some(a), Some(b)) = (p1, p2) else {
        return p1.cloned().or_else(|| p2.cloned());
    };
    let z1z1 = p384_fsq(&a.z, p);
    let z2z2 = p384_fsq(&b.z, p);
    let u1 = p384_fmul(&a.x, &z2z2, p);
    let u2 = p384_fmul(&b.x, &z1z1, p);
    let s1 = p384_fmul(&a.y, &p384_fmul(&b.z, &z2z2, p), p);
    let s2 = p384_fmul(&b.y, &p384_fmul(&a.z, &z1z1, p), p);
    if u1 == u2 {
        return if s1 == s2 {
            p384_double(Some(a), p)
        } else {
            None
        };
    }
    let h = p384_fsub(&u2, &u1, p);
    let two_h = p384_fadd(&h, &h, p);
    let i = p384_fsq(&two_h, p);
    let j = p384_fmul(&h, &i, p);
    let s2_minus_s1 = p384_fsub(&s2, &s1, p);
    let r = p384_fadd(&s2_minus_s1, &s2_minus_s1, p);
    let v = p384_fmul(&u1, &i, p);
    let two_v = p384_fadd(&v, &v, p);
    let x3 = p384_fsub(&p384_fsub(&p384_fsq(&r, p), &j, p), &two_v, p);
    let s1_j = p384_fmul(&s1, &j, p);
    let two_s1_j = p384_fadd(&s1_j, &s1_j, p);
    let y3 = p384_fsub(&p384_fmul(&r, &p384_fsub(&v, &x3, p), p), &two_s1_j, p);
    let z1_plus_z2 = p384_fadd(&a.z, &b.z, p);
    let z3 = p384_fmul(
        &p384_fsub(&p384_fsub(&p384_fsq(&z1_plus_z2, p), &z1z1, p), &z2z2, p),
        &h,
        p,
    );
    if z3 == rsa::BigUint::from(0u8) {
        None
    } else {
        Some(P384JacPoint {
            x: x3,
            y: y3,
            z: z3,
        })
    }
}

fn p384_parse_sec1_point(sec1: &[u8], p: &rsa::BigUint, b: &rsa::BigUint) -> Option<P384JacPoint> {
    let a = p - rsa::BigUint::from(3u8);
    let one = rsa::BigUint::from(1u8);
    match sec1 {
        [0x04, rest @ ..] if rest.len() == 96 => {
            let x = rsa::BigUint::from_bytes_be(&rest[..48]);
            let y = rsa::BigUint::from_bytes_be(&rest[48..]);
            if &x >= p || &y >= p {
                return None;
            }
            // Verify y^2 == x^3 + a*x + b (mod p)
            let lhs = p384_fsq(&y, p);
            let x3 = p384_fmul(&p384_fsq(&x, p), &x, p);
            let ax = p384_fmul(&a, &x, p);
            let rhs = p384_fadd(&p384_fadd(&x3, &ax, p), b, p);
            if lhs != rhs {
                return None;
            }
            Some(P384JacPoint { x, y, z: one })
        }
        [tag @ (0x02 | 0x03), rest @ ..] if rest.len() == 48 => {
            let x = rsa::BigUint::from_bytes_be(rest);
            if &x >= p {
                return None;
            }
            let x3 = p384_fmul(&p384_fsq(&x, p), &x, p);
            let ax = p384_fmul(&a, &x, p);
            let rhs = p384_fadd(&p384_fadd(&x3, &ax, p), b, p);
            // Since p == 3 (mod 4), sqrt(rhs) = rhs^((p + 1) / 4) mod p
            let exp = (p + &one) >> 2usize;
            let mut y = rhs.modpow(&exp, p);
            if p384_fsq(&y, p) != rhs {
                return None;
            }
            let want_odd = *tag == 0x03;
            let is_odd = (y.to_bytes_be().last().copied().unwrap_or(0) & 1) == 1;
            if is_odd != want_odd {
                y = p - y;
            }
            Some(P384JacPoint { x, y, z: one })
        }
        _ => None,
    }
}

fn parse_der_length(input: &[u8]) -> Option<(usize, &[u8])> {
    let (&first, rest) = input.split_first()?;
    if first < 0x80 {
        Some((first as usize, rest))
    } else if first == 0x81 {
        let (&len, rest) = rest.split_first()?;
        if len < 0x80 {
            return None; // non-minimal DER length
        }
        Some((len as usize, rest))
    } else if first == 0x82 {
        if rest.len() < 2 {
            return None;
        }
        let len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
        if len < 0x100 {
            return None; // non-minimal DER length
        }
        Some((len, &rest[2..]))
    } else {
        None
    }
}

fn parse_der_positive_int(input: &[u8]) -> Option<(rsa::BigUint, &[u8])> {
    let (&tag, rest) = input.split_first()?;
    if tag != 0x02 {
        return None;
    }
    let (len, rest) = parse_der_length(rest)?;
    if len == 0 || rest.len() < len {
        return None;
    }
    let (bytes, rem) = rest.split_at(len);
    // Reject negative integers and non-minimal leading zeros per strict DER.
    if (bytes[0] & 0x80) != 0 {
        return None;
    }
    if bytes.len() > 1 && bytes[0] == 0x00 && (bytes[1] & 0x80) == 0 {
        return None;
    }
    Some((rsa::BigUint::from_bytes_be(bytes), rem))
}

fn parse_der_ecdsa_sig(der: &[u8]) -> Option<(rsa::BigUint, rsa::BigUint)> {
    let (&tag, rest) = der.split_first()?;
    if tag != 0x30 {
        return None;
    }
    let (seq_len, rest) = parse_der_length(rest)?;
    if rest.len() != seq_len {
        return None;
    }
    let (r, rest) = parse_der_positive_int(rest)?;
    let (s, rest) = parse_der_positive_int(rest)?;
    if !rest.is_empty() {
        return None;
    }
    Some((r, s))
}

fn biguint_bit(n: &rsa::BigUint, bit_idx: usize) -> bool {
    let bytes = n.to_bytes_be();
    let byte_from_lsb = bit_idx / 8;
    if byte_from_lsb >= bytes.len() {
        return false;
    }
    let b = bytes[bytes.len() - 1 - byte_from_lsb];
    ((b >> (bit_idx % 8)) & 1) != 0
}

fn p384_ecdsa_verify_digest(public_key: &[u8], digest: &[u8], signature: &[u8]) -> bool {
    let p = rsa::BigUint::from_bytes_be(&P384_P_BYTES);
    let b = rsa::BigUint::from_bytes_be(&P384_B_BYTES);
    let n = rsa::BigUint::from_bytes_be(&P384_N_BYTES);
    let zero = rsa::BigUint::from(0u8);
    let one = rsa::BigUint::from(1u8);
    let two = rsa::BigUint::from(2u8);

    let Some(q) = p384_parse_sec1_point(public_key, &p, &b) else {
        return false;
    };
    let Some((r, s)) = parse_der_ecdsa_sig(signature) else {
        return false;
    };
    if r == zero || r >= n || s == zero || s >= n {
        return false;
    }

    // FIPS 186-4: leftmost min(digest_bits, 384) bits interpreted as big-endian integer.
    let z_bytes = if digest.len() > 48 {
        &digest[..48]
    } else {
        digest
    };
    let z = rsa::BigUint::from_bytes_be(z_bytes) % &n;
    let w = s.modpow(&(&n - &two), &n);
    let u1 = (&z * &w) % &n;
    let u2 = (&r * &w) % &n;

    let g = P384JacPoint {
        x: rsa::BigUint::from_bytes_be(&P384_GX_BYTES),
        y: rsa::BigUint::from_bytes_be(&P384_GY_BYTES),
        z: one,
    };
    let g_plus_q = p384_add(Some(&g), Some(&q), &p);

    // Shamir's trick: compute u1*G + u2*Q in a single 384-bit pass.
    let mut acc: Option<P384JacPoint> = None;
    for bit_idx in (0..384).rev() {
        acc = p384_double(acc.as_ref(), &p);
        match (biguint_bit(&u1, bit_idx), biguint_bit(&u2, bit_idx)) {
            (true, true) => acc = p384_add(acc.as_ref(), g_plus_q.as_ref(), &p),
            (true, false) => acc = p384_add(acc.as_ref(), Some(&g), &p),
            (false, true) => acc = p384_add(acc.as_ref(), Some(&q), &p),
            (false, false) => {}
        }
    }

    let Some(pt) = acc else {
        return false;
    };
    let z2 = p384_fsq(&pt.z, &p);
    let z2_inv = z2.modpow(&(&p - &two), &p);
    let x_affine = p384_fmul(&pt.x, &z2_inv, &p);
    (x_affine % &n) == r
}

/// Parses a PKCS#1 `RSAPublicKey`, accepting moduli of 2048..=8192 bits (the same
/// range webpki/ring enforce). `RsaPublicKey::from_pkcs1_der` alone caps keys at
/// 4096 bits (rejecting legitimate 8192-bit CA/leaf keys) and has no lower bound.
fn parse_rsa_public_key_2048_8192(der: &[u8]) -> Option<rsa::RsaPublicKey> {
    use rsa::pkcs1::der::Decode;
    let parsed = rsa::pkcs1::RsaPublicKey::from_der(der).ok()?;
    let n = rsa::BigUint::from_bytes_be(parsed.modulus.as_bytes());
    let e = rsa::BigUint::from_bytes_be(parsed.public_exponent.as_bytes());
    if !(2048..=8192).contains(&n.bits()) {
        return None;
    }
    rsa::RsaPublicKey::new_with_max_size(n, e, 8192).ok()
}

#[derive(Debug)]
enum PureRsaAlg {
    Pkcs1Sha256,
    Pkcs1Sha384,
    Pkcs1Sha512,
    PssSha256,
    PssSha384,
    PssSha512,
}

impl rustls_pki_types::SignatureVerificationAlgorithm for PureRsaAlg {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> std::result::Result<(), rustls_pki_types::InvalidSignature> {
        use rsa::signature::Verifier;

        let pk = parse_rsa_public_key_2048_8192(public_key)
            .ok_or(rustls_pki_types::InvalidSignature)?;
        match self {
            Self::Pkcs1Sha256 => {
                let vk = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(pk);
                let sig = rsa::pkcs1v15::Signature::try_from(signature)
                    .map_err(|_| rustls_pki_types::InvalidSignature)?;
                vk.verify(message, &sig)
                    .map_err(|_| rustls_pki_types::InvalidSignature)
            }
            Self::Pkcs1Sha384 => {
                let vk = rsa::pkcs1v15::VerifyingKey::<Sha384>::new(pk);
                let sig = rsa::pkcs1v15::Signature::try_from(signature)
                    .map_err(|_| rustls_pki_types::InvalidSignature)?;
                vk.verify(message, &sig)
                    .map_err(|_| rustls_pki_types::InvalidSignature)
            }
            Self::Pkcs1Sha512 => {
                let vk = rsa::pkcs1v15::VerifyingKey::<Sha512>::new(pk);
                let sig = rsa::pkcs1v15::Signature::try_from(signature)
                    .map_err(|_| rustls_pki_types::InvalidSignature)?;
                vk.verify(message, &sig)
                    .map_err(|_| rustls_pki_types::InvalidSignature)
            }
            Self::PssSha256 => {
                let vk = rsa::pss::VerifyingKey::<Sha256>::new(pk);
                let sig = rsa::pss::Signature::try_from(signature)
                    .map_err(|_| rustls_pki_types::InvalidSignature)?;
                vk.verify(message, &sig)
                    .map_err(|_| rustls_pki_types::InvalidSignature)
            }
            Self::PssSha384 => {
                let vk = rsa::pss::VerifyingKey::<Sha384>::new(pk);
                let sig = rsa::pss::Signature::try_from(signature)
                    .map_err(|_| rustls_pki_types::InvalidSignature)?;
                vk.verify(message, &sig)
                    .map_err(|_| rustls_pki_types::InvalidSignature)
            }
            Self::PssSha512 => {
                let vk = rsa::pss::VerifyingKey::<Sha512>::new(pk);
                let sig = rsa::pss::Signature::try_from(signature)
                    .map_err(|_| rustls_pki_types::InvalidSignature)?;
                vk.verify(message, &sig)
                    .map_err(|_| rustls_pki_types::InvalidSignature)
            }
        }
    }

    fn public_key_alg_id(&self) -> rustls_pki_types::AlgorithmIdentifier {
        rustls_pki_types::alg_id::RSA_ENCRYPTION
    }

    fn signature_alg_id(&self) -> rustls_pki_types::AlgorithmIdentifier {
        match self {
            Self::Pkcs1Sha256 => rustls_pki_types::alg_id::RSA_PKCS1_SHA256,
            Self::Pkcs1Sha384 => rustls_pki_types::alg_id::RSA_PKCS1_SHA384,
            Self::Pkcs1Sha512 => rustls_pki_types::alg_id::RSA_PKCS1_SHA512,
            Self::PssSha256 => rustls_pki_types::alg_id::RSA_PSS_SHA256,
            Self::PssSha384 => rustls_pki_types::alg_id::RSA_PSS_SHA384,
            Self::PssSha512 => rustls_pki_types::alg_id::RSA_PSS_SHA512,
        }
    }
}

static PURE_ED25519_VERIFY: PureEd25519Verify = PureEd25519Verify;
static PURE_ECDSA_P256_SHA256_VERIFY: PureEcdsaP256Sha256Verify = PureEcdsaP256Sha256Verify;
static PURE_ECDSA_P256_SHA384_VERIFY: PureEcdsaP256Sha384Verify = PureEcdsaP256Sha384Verify;
static PURE_ECDSA_P384_SHA384_VERIFY: PureEcdsaP384Verify = PureEcdsaP384Verify { use_sha384: true };
static PURE_ECDSA_P384_SHA256_VERIFY: PureEcdsaP384Verify = PureEcdsaP384Verify { use_sha384: false };
static PURE_RSA_PKCS1_SHA256_VERIFY: PureRsaAlg = PureRsaAlg::Pkcs1Sha256;
static PURE_RSA_PKCS1_SHA384_VERIFY: PureRsaAlg = PureRsaAlg::Pkcs1Sha384;
static PURE_RSA_PKCS1_SHA512_VERIFY: PureRsaAlg = PureRsaAlg::Pkcs1Sha512;
static PURE_RSA_PSS_SHA256_VERIFY: PureRsaAlg = PureRsaAlg::PssSha256;
static PURE_RSA_PSS_SHA384_VERIFY: PureRsaAlg = PureRsaAlg::PssSha384;
static PURE_RSA_PSS_SHA512_VERIFY: PureRsaAlg = PureRsaAlg::PssSha512;

impl SecureRandom for PureSecureRandom {
    fn fill(&self, buf: &mut [u8]) -> std::result::Result<(), GetRandomFailed> {
        getrandom::fill(buf).map_err(|_| GetRandomFailed)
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
        if !crate::tls::matches_server_names(&self.server_names, client_hello.server_name()) {
            return None;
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
        key: Arc<rsa::RsaPrivateKey>,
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
            RoseSigner::Rsa { key, scheme } => {
                let tls_scheme = match *scheme {
                    SignatureScheme::RSA_PSS_SHA256 => crate::tls::SIG_RSA_PSS_RSAE_SHA256,
                    SignatureScheme::RSA_PSS_SHA384 => crate::tls::SIG_RSA_PSS_RSAE_SHA384,
                    SignatureScheme::RSA_PSS_SHA512 => crate::tls::SIG_RSA_PSS_RSAE_SHA512,
                    _ => {
                        return Err(RustlsError::General(
                            "unsupported RSA signature scheme".into(),
                        ));
                    }
                };
                crate::tls::rsa_pss_sign(key, tls_scheme, message)
                    .map_err(|e| RustlsError::General(e.to_string()))
            }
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

// ---------- secp256r1 Key Exchange ----------

#[derive(Debug)]
struct Secp256r1Group;

impl SupportedKxGroup for Secp256r1Group {
    fn start(&self) -> std::result::Result<Box<dyn ActiveKeyExchange>, RustlsError> {
        let secret = p256::ecdh::EphemeralSecret::random(&mut OsRng);
        // RFC 8446 section 4.2.8.2: the uncompressed point, 65 bytes.
        let pub_key = p256::EncodedPoint::from(secret.public_key())
            .as_bytes()
            .to_vec();
        Ok(Box::new(ActiveSecp256r1 { secret, pub_key }))
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

struct ActiveSecp256r1 {
    secret: p256::ecdh::EphemeralSecret,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for ActiveSecp256r1 {
    fn complete(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> std::result::Result<SharedSecret, RustlsError> {
        let invalid = || RustlsError::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare);
        // Only the uncompressed form is a key share; `from_sec1_bytes` would take the
        // compressed one as well. It checks that the point is on the curve, and the
        // point at infinity has no such encoding.
        if peer_pub_key.len() != 65 || peer_pub_key[0] != 0x04 {
            return Err(invalid());
        }
        let peer = p256::PublicKey::from_sec1_bytes(peer_pub_key).map_err(|_| invalid())?;
        let shared = self.secret.diffie_hellman(&peer);
        Ok(SharedSecret::from(shared.raw_secret_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp256r1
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

// ---------- RFC 8446 Pure-Rust TLS 1.3 Record AEAD ----------

struct PureTls13Aead(QuicSuiteKind);

impl Tls13AeadAlgorithm for PureTls13Aead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(PureTls13RecordCrypto::new(self.0, key, iv))
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(PureTls13RecordCrypto::new(self.0, key, iv))
    }

    fn key_len(&self) -> usize {
        match self.0 {
            QuicSuiteKind::Aes128Gcm => 16,
            QuicSuiteKind::Aes256Gcm | QuicSuiteKind::ChaCha20Poly1305 => 32,
        }
    }

    fn extract_keys(
        &self,
        _key: AeadKey,
        _iv: Iv,
    ) -> std::result::Result<rustls::ConnectionTrafficSecrets, UnsupportedOperationError> {
        Err(UnsupportedOperationError)
    }
}

// One instance per traffic key; boxing the cipher state would only add a pointer
// chase on every packet.
#[allow(clippy::large_enum_variant)]
enum PureTls13RecordCrypto {
    Aes128 { cipher: Aes128Gcm, iv: Iv },
    Aes256 { cipher: Aes256Gcm, iv: Iv },
    ChaCha20 { cipher: ChaCha20Poly1305, iv: Iv },
}

impl PureTls13RecordCrypto {
    fn new(kind: QuicSuiteKind, key: AeadKey, iv: Iv) -> Self {
        match kind {
            QuicSuiteKind::Aes128Gcm => Self::Aes128 {
                cipher: Aes128Gcm::new_from_slice(key.as_ref()).expect("16-byte key"),
                iv,
            },
            QuicSuiteKind::Aes256Gcm => Self::Aes256 {
                cipher: Aes256Gcm::new_from_slice(key.as_ref()).expect("32-byte key"),
                iv,
            },
            QuicSuiteKind::ChaCha20Poly1305 => Self::ChaCha20 {
                cipher: ChaCha20Poly1305::new_from_slice(key.as_ref()).expect("32-byte key"),
                iv,
            },
        }
    }
}

impl MessageEncrypter for PureTls13RecordCrypto {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> std::result::Result<OutboundOpaqueMessage, RustlsError> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&[msg.typ.into()]);
        let aad = make_tls13_aad(total_len);
        let tag_bytes: [u8; 16] = match self {
            Self::Aes128 { cipher, iv } => {
                let nonce = RustlsNonce::new(iv, seq);
                let tag = cipher
                    .encrypt_in_place_detached(GcmNonce::from_slice(&nonce.0), &aad, payload.as_mut())
                    .map_err(|_| RustlsError::EncryptError)?;
                tag.into()
            }
            Self::Aes256 { cipher, iv } => {
                let nonce = RustlsNonce::new(iv, seq);
                let tag = cipher
                    .encrypt_in_place_detached(GcmNonce::from_slice(&nonce.0), &aad, payload.as_mut())
                    .map_err(|_| RustlsError::EncryptError)?;
                tag.into()
            }
            Self::ChaCha20 { cipher, iv } => {
                let nonce = RustlsNonce::new(iv, seq);
                let tag = cipher
                    .encrypt_in_place_detached(
                        crate::chacha20poly1305::Nonce::from_slice(&nonce.0),
                        &aad,
                        payload.as_mut(),
                    )
                    .map_err(|_| RustlsError::EncryptError)?;
                tag.into()
            }
        };
        payload.extend_from_slice(&tag_bytes);
        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + 16
    }
}

impl MessageDecrypter for PureTls13RecordCrypto {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> std::result::Result<InboundPlainMessage<'a>, RustlsError> {
        let payload = &mut msg.payload;
        if payload.len() < 16 {
            return Err(RustlsError::DecryptError);
        }
        let aad = make_tls13_aad(payload.len());
        let plain_len = payload.len() - 16;
        let (ct, tag_bytes) = payload.split_at_mut(plain_len);
        match self {
            Self::Aes128 { cipher, iv } => {
                let nonce = RustlsNonce::new(iv, seq);
                cipher
                    .decrypt_in_place_detached(
                        GcmNonce::from_slice(&nonce.0),
                        &aad,
                        ct,
                        crate::aes_gcm::Tag::from_slice(tag_bytes),
                    )
                    .map_err(|_| RustlsError::DecryptError)?;
            }
            Self::Aes256 { cipher, iv } => {
                let nonce = RustlsNonce::new(iv, seq);
                cipher
                    .decrypt_in_place_detached(
                        GcmNonce::from_slice(&nonce.0),
                        &aad,
                        ct,
                        crate::aes_gcm::Tag::from_slice(tag_bytes),
                    )
                    .map_err(|_| RustlsError::DecryptError)?;
            }
            Self::ChaCha20 { cipher, iv } => {
                let nonce = RustlsNonce::new(iv, seq);
                cipher
                    .decrypt_in_place_detached(
                        crate::chacha20poly1305::Nonce::from_slice(&nonce.0),
                        &aad,
                        ct,
                        crate::chacha20poly1305::Tag::from_slice(tag_bytes),
                    )
                    .map_err(|_| RustlsError::DecryptError)?;
            }
        }
        payload.truncate(plain_len);
        msg.into_tls13_unpadded_message()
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

// One instance per traffic key; boxing the cipher state would only add a pointer
// chase on every packet.
#[allow(clippy::large_enum_variant)]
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
                        crate::chacha20poly1305::Nonce::from_slice(&nonce.0),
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
                        crate::aes_gcm::Tag::from_slice(tag_bytes),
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
                        crate::aes_gcm::Tag::from_slice(tag_bytes),
                    )
                    .map_err(|_| RustlsError::DecryptError)?;
            }
            Self::ChaCha20 { cipher, iv } => {
                let nonce = RustlsNonce::new(iv, packet_number);
                cipher
                    .decrypt_in_place_detached(
                        crate::chacha20poly1305::Nonce::from_slice(&nonce.0),
                        header,
                        ct,
                        crate::chacha20poly1305::Tag::from_slice(tag_bytes),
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

// One instance per traffic key; boxing the cipher state would only add a pointer
// chase on every packet.
#[allow(clippy::large_enum_variant)]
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
                let mut block = aes_08::Block::clone_from_slice(sample);
                cipher.encrypt_block(&mut block);
                mask.copy_from_slice(&block[..5]);
            }
            Self::Aes256(cipher) => {
                let mut block = aes_08::Block::clone_from_slice(sample);
                cipher.encrypt_block(&mut block);
                mask.copy_from_slice(&block[..5]);
            }
            Self::ChaCha20(key) => {
                // RFC 9001 section 5.4.4: the mask is the start of the ChaCha20 block
                // (RFC 8439 section 2.3) whose counter is the first four bytes of the
                // sample, little endian, and whose nonce is the other twelve.
                //
                // The block is taken from the cipher core. The stream interface of the
                // crate counts the key stream that is left and takes the last block of
                // the 32-bit counter for its end, so `apply_keystream` panics for a
                // sample that begins with `ff ff ff ff`. The sample is ciphertext, and
                // the mask is computed before the packet is authenticated: anybody who
                // can send a packet to a connection chooses it.
                let counter = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
                let mut core = ChaChaCore::<U10>::new(key.into(), sample[4..16].into());
                core.set_block_pos(counter);
                let mut block = CipherBlock::<ChaChaCore<U10>>::default();
                core.write_keystream_block(&mut block);
                mask.copy_from_slice(&block[..5]);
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
    aead_alg: &PureTls13Aead(QuicSuiteKind::Aes128Gcm),
    quic: Some(&PureQuicAlg(QuicSuiteKind::Aes128Gcm)),
};

static TLS13_AES_256_GCM_SHA384: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
        hash_provider: &HashSha384,
        confidentiality_limit: 1 << 23,
    },
    hkdf_provider: &HkdfUsingHmac(&HmacSha384Prov),
    aead_alg: &PureTls13Aead(QuicSuiteKind::Aes256Gcm),
    quic: Some(&PureQuicAlg(QuicSuiteKind::Aes256Gcm)),
};

static TLS13_CHACHA20_POLY1305_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        hash_provider: &HashSha256,
        confidentiality_limit: u64::MAX,
    },
    hkdf_provider: &HkdfUsingHmac(&HmacSha256Prov),
    aead_alg: &PureTls13Aead(QuicSuiteKind::ChaCha20Poly1305),
    quic: Some(&PureQuicAlg(QuicSuiteKind::ChaCha20Poly1305)),
};

// ---------- Pinned certificate verifier ----------

/// Accepts one leaf certificate, known by the SHA-256 of its DER encoding.
///
/// The digest covers every byte of the certificate, so the certificate the handshake
/// signature is then verified against is the pinned one, parsed by the one parser
/// `rustls` verifies signatures with. No second reading of the certificate exists
/// whose view of the key could differ.
struct PinnedCertVerifier {
    pin: [u8; 32],
    algorithms: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for PinnedCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PinnedCertVerifier")
    }
}

impl rustls::client::danger::ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, RustlsError> {
        if certificate_pin(end_entity.as_ref()) != self.pin {
            return Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::General("TLS 1.2 is not offered".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

// ---------- The verifier that does not verify ----------

/// What [`ServerCertVerification::InsecureSkipVerify`] installs. It takes every
/// certificate and every signature, and offers the server the signature schemes a
/// client that checks offers: a server whose key is of a kind left out could not
/// sign for it, and its Client Hello would differ from that of the other modes.
#[derive(Debug)]
struct UncheckedCertVerifier {
    algorithms: WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for UncheckedCertVerifier {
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
        self.algorithms.supported_schemes()
    }
}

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

    fn unhex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert_eq!(digits.len() % 2, 0);
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    /// The ChaCha20 block function, written out from RFC 8439 section 2.3 and
    /// independent of the `chacha20` crate.
    fn rfc8439_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
        fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
            state[a] = state[a].wrapping_add(state[b]);
            state[d] = (state[d] ^ state[a]).rotate_left(16);
            state[c] = state[c].wrapping_add(state[d]);
            state[b] = (state[b] ^ state[c]).rotate_left(12);
            state[a] = state[a].wrapping_add(state[b]);
            state[d] = (state[d] ^ state[a]).rotate_left(8);
            state[c] = state[c].wrapping_add(state[d]);
            state[b] = (state[b] ^ state[c]).rotate_left(7);
        }
        let word = |bytes: &[u8]| u32::from_le_bytes(bytes.try_into().unwrap());
        let mut initial = [0u32; 16];
        initial[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
        for (i, chunk) in key.chunks(4).enumerate() {
            initial[4 + i] = word(chunk);
        }
        initial[12] = counter;
        for (i, chunk) in nonce.chunks(4).enumerate() {
            initial[13 + i] = word(chunk);
        }
        let mut state = initial;
        for _ in 0..10 {
            quarter_round(&mut state, 0, 4, 8, 12);
            quarter_round(&mut state, 1, 5, 9, 13);
            quarter_round(&mut state, 2, 6, 10, 14);
            quarter_round(&mut state, 3, 7, 11, 15);
            quarter_round(&mut state, 0, 5, 10, 15);
            quarter_round(&mut state, 1, 6, 11, 12);
            quarter_round(&mut state, 2, 7, 8, 13);
            quarter_round(&mut state, 3, 4, 9, 14);
        }
        let mut block = [0u8; 64];
        for (i, out) in block.chunks_mut(4).enumerate() {
            out.copy_from_slice(&state[i].wrapping_add(initial[i]).to_le_bytes());
        }
        block
    }

    /// RFC 8439 section 2.3.2: the reference above is the RFC's block function.
    #[test]
    fn rfc8439_reference_block_matches_the_rfc_test_vector() {
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let nonce: [u8; 12] = unhex("000000090000004a00000000").try_into().unwrap();
        let expected = unhex(
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e\
             d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
        );
        assert_eq!(
            rfc8439_block(&key, 1, &nonce).as_slice(),
            expected.as_slice()
        );
    }

    /// The header mask is the start of the RFC 8439 block at the counter the sample
    /// names, for every counter: the last one of the 32-bit range used to panic.
    #[test]
    fn chacha20_header_mask_is_the_rfc8439_block_at_the_sample_counter() {
        let key: [u8; 32] = std::array::from_fn(|i| 0xa0 ^ (i as u8).wrapping_mul(7));
        let nonce: [u8; 12] = std::array::from_fn(|i| 0x31 + i as u8);
        let header_key = PureHeaderKey::ChaCha20(key);
        for counter in [0u32, 1, 0x7fff_ffff, 0x8000_0000, 0xffff_fffe, 0xffff_ffff] {
            let mut sample = [0u8; 16];
            sample[..4].copy_from_slice(&counter.to_le_bytes());
            sample[4..].copy_from_slice(&nonce);
            let mask = header_key.compute_mask(&sample).unwrap();
            assert_eq!(
                mask.as_slice(),
                &rfc8439_block(&key, counter, &nonce)[..5],
                "counter {counter:#010x}"
            );
        }
    }

    /// A sample that begins with `ff ff ff ff` through the interface rustls and quinn
    /// use: protecting and unprotecting a header neither panics nor fails, and the
    /// two undo each other.
    #[test]
    fn chacha20_header_protection_with_a_sample_of_all_ones_does_not_panic() {
        let key = [0x5au8; 32];
        let header_key =
            PureQuicAlg(QuicSuiteKind::ChaCha20Poly1305).header_protection_key(AeadKey::from(key));
        for sample in [[0xffu8; 16], {
            let mut sample = [0x11u8; 16];
            sample[..4].copy_from_slice(&[0xff; 4]);
            sample
        }] {
            let expected = rfc8439_block(&key, u32::MAX, sample[4..].try_into().unwrap());
            for first_plain in [0x43u8, 0xc3] {
                let pn_plain = [0x01u8, 0x02, 0x03, 0x04];
                let (mut first, mut pn) = (first_plain, pn_plain);
                header_key
                    .encrypt_in_place(&sample, &mut first, &mut pn)
                    .unwrap();
                let first_mask = if first_plain & 0x80 != 0 { 0x0f } else { 0x1f };
                assert_eq!(first, first_plain ^ (expected[0] & first_mask));
                for i in 0..4 {
                    assert_eq!(pn[i], pn_plain[i] ^ expected[1 + i]);
                }
                header_key
                    .decrypt_in_place(&sample, &mut first, &mut pn)
                    .unwrap();
                assert_eq!((first, pn), (first_plain, pn_plain));
            }
        }
    }

    /// RFC 9001 appendix A.5: the ChaCha20-Poly1305 short header packet.
    #[test]
    fn chacha20_header_protection_matches_rfc9001_appendix_a5() {
        let hp: [u8; 32] =
            unhex("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4")
                .try_into()
                .unwrap();
        let sample = unhex("5e5cd55c41f69080575d7999c25a5bfb");
        let header_key = PureHeaderKey::ChaCha20(hp);
        assert_eq!(
            header_key.compute_mask(&sample).unwrap().as_slice(),
            unhex("aefefe7d03").as_slice()
        );

        // Unprotected header `4200bff4`: one byte of flags, a three-byte packet number.
        let (mut first, mut pn) = (0x42u8, [0x00u8, 0xbf, 0xf4]);
        header_key
            .encrypt_in_place(&sample, &mut first, &mut pn)
            .unwrap();
        assert_eq!((first, pn), (0x4c, [0xfe, 0x41, 0x89]));
        header_key
            .decrypt_in_place(&sample, &mut first, &mut pn)
            .unwrap();
        assert_eq!((first, pn), (0x42, [0x00, 0xbf, 0xf4]));
    }

    /// A cancelled stream must not wait for a window that other streams hold.
    #[tokio::test]
    async fn relay_send_notices_a_cancelled_stream_while_the_connection_window_is_full() {
        use tokio::io::AsyncWriteExt;

        let endpoint = |server| {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            let runtime = quinn::default_runtime().unwrap();
            quinn::Endpoint::new(build_endpoint_config(), server, socket, runtime).unwrap()
        };
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let tls = TlsConfig {
            certificate_chain: vec![crate::tls::build_test_ed25519_cert(&key)],
            signing_key: ServerSigningKey::Ed25519(key),
            alpn: vec!["h3".into()],
            server_names: Vec::new(),
        };
        let transport = quinn::TransportConfig::default();
        let server =
            endpoint(Some(build_server_config(&tls, Some(&["h3"]), transport).unwrap()));
        let mut transport = quinn::TransportConfig::default();
        transport.receive_window(quinn::VarInt::from_u32(64 * 1024));
        let mut client = endpoint(None);
        client.set_default_client_config(
            build_insecure_client_config_for_test(&["h3"], transport).unwrap(),
        );
        let connecting = client.connect(server.local_addr().unwrap(), "localhost").unwrap();
        let (accepted, connected) =
            tokio::join!(async { server.accept().await.unwrap().await }, connecting);
        let (accepted, connected) = (accepted.unwrap(), connected.unwrap());

        let open = async || {
            let (mut send, recv) = connected.open_bi().await.unwrap();
            send.write_all(b"x").await.unwrap();
            let (relay, _) = accepted.accept_bi().await.unwrap();
            (RelaySend::new(relay), recv, send)
        };
        // The client never reads the first stream, which takes the whole window.
        let (mut held, _held_recv, _held_send) = open().await;
        let (mut cancelled, mut recv, _send) = open().await;
        let chunk = [0u8; 16 * 1024];
        let wait = std::time::Duration::from_millis(200);
        while tokio::time::timeout(wait, held.write_all(&chunk)).await.is_ok() {}
        assert!(tokio::time::timeout(wait, cancelled.write(&chunk)).await.is_err());

        recv.stop(0u32.into()).unwrap();
        let error = tokio::time::timeout(std::time::Duration::from_secs(5), cancelled.write(&chunk))
            .await
            .expect("the write still waits for the window")
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn pure_rust_quic_handshake_stream_datagram_and_exporter() {
        let ed_key = ed25519_dalek::SigningKey::from_bytes(&[0x91; 32]);
        let tls_cfg = TlsConfig {
            certificate_chain: vec![crate::tls::build_test_ed25519_cert(&ed_key)],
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

    fn der_len(len: usize) -> Vec<u8> {
        if len < 0x80 {
            vec![len as u8]
        } else if len <= 0xff {
            vec![0x81, len as u8]
        } else {
            vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
        }
    }

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 3 + content.len());
        out.push(tag);
        out.extend_from_slice(&der_len(content.len()));
        out.extend_from_slice(content);
        out
    }

    /// Generates a minimal standards-compliant X.509 v3 Ed25519 certificate (CA or leaf).
    fn build_test_ed25519_cert(
        issuer_cn: &str,
        subject_cn: &str,
        subject_key: &ed25519_dalek::VerifyingKey,
        issuer_key: &ed25519_dalek::SigningKey,
        is_ca: bool,
        san_dns: Option<&str>,
    ) -> Vec<u8> {
        let ed25519_alg = der_tlv(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);
        let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
        let serial = der_tlv(0x02, &[if is_ca { 0x01 } else { 0x02 }]);
        let build_name = |cn: &str| {
            let mut atv = Vec::new();
            atv.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03]);
            atv.extend_from_slice(&der_tlv(0x0c, cn.as_bytes()));
            let rdn = der_tlv(0x31, &der_tlv(0x30, &atv));
            der_tlv(0x30, &rdn)
        };
        let issuer = build_name(issuer_cn);
        let subject = build_name(subject_cn);
        let mut validity_inner = Vec::new();
        validity_inner.extend_from_slice(&der_tlv(0x18, b"20200101000000Z"));
        validity_inner.extend_from_slice(&der_tlv(0x18, b"20990101000000Z"));
        let validity = der_tlv(0x30, &validity_inner);
        let pk_bytes = subject_key.to_bytes();
        let mut pk_bitstr = Vec::with_capacity(33);
        pk_bitstr.push(0x00);
        pk_bitstr.extend_from_slice(&pk_bytes);
        let mut spki_inner = Vec::new();
        spki_inner.extend_from_slice(&ed25519_alg);
        spki_inner.extend_from_slice(&der_tlv(0x03, &pk_bitstr));
        let spki = der_tlv(0x30, &spki_inner);

        let mut exts_inner = Vec::new();
        // BasicConstraints OID 2.5.29.19, critical=TRUE
        let mut bc_ext = Vec::new();
        bc_ext.extend_from_slice(&[0x06, 0x03, 0x55, 0x1d, 0x13]);
        bc_ext.extend_from_slice(&[0x01, 0x01, 0xff]);
        let bc_val = if is_ca {
            der_tlv(0x30, &[0x01, 0x01, 0xff])
        } else {
            der_tlv(0x30, &[])
        };
        bc_ext.extend_from_slice(&der_tlv(0x04, &bc_val));
        exts_inner.extend_from_slice(&der_tlv(0x30, &bc_ext));

        if let Some(dns) = san_dns {
            let mut san_ext = Vec::new();
            san_ext.extend_from_slice(&[0x06, 0x03, 0x55, 0x1d, 0x11]);
            let san_val = der_tlv(0x30, &der_tlv(0x82, dns.as_bytes()));
            san_ext.extend_from_slice(&der_tlv(0x04, &san_val));
            exts_inner.extend_from_slice(&der_tlv(0x30, &san_ext));
        }
        let extensions = der_tlv(0xa3, &der_tlv(0x30, &exts_inner));

        let mut tbs_inner = Vec::new();
        tbs_inner.extend_from_slice(&version);
        tbs_inner.extend_from_slice(&serial);
        tbs_inner.extend_from_slice(&ed25519_alg);
        tbs_inner.extend_from_slice(&issuer);
        tbs_inner.extend_from_slice(&validity);
        tbs_inner.extend_from_slice(&subject);
        tbs_inner.extend_from_slice(&spki);
        tbs_inner.extend_from_slice(&extensions);
        let tbs = der_tlv(0x30, &tbs_inner);

        let sig = issuer_key.sign(&tbs);
        let mut sig_bitstr = Vec::with_capacity(65);
        sig_bitstr.push(0x00);
        sig_bitstr.extend_from_slice(&sig.to_bytes());

        let mut cert_inner = Vec::new();
        cert_inner.extend_from_slice(&tbs);
        cert_inner.extend_from_slice(&ed25519_alg);
        cert_inner.extend_from_slice(&der_tlv(0x03, &sig_bitstr));
        der_tlv(0x30, &cert_inner)
    }

    // ---------- server and client configurations ----------

    const TEST_NAME: &str = "panel.rose.test";

    /// A root, a leaf it signed for [`TEST_NAME`], and the server side of the leaf.
    fn test_identity() -> (Vec<u8>, Vec<u8>, TlsConfig) {
        let ca_key = ed25519_dalek::SigningKey::from_bytes(&[0x41; 32]);
        let leaf_key = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
        let ca_der = build_test_ed25519_cert(
            "Rose Test Root CA",
            "Rose Test Root CA",
            &ca_key.verifying_key(),
            &ca_key,
            true,
            None,
        );
        let leaf_der = build_test_ed25519_cert(
            "Rose Test Root CA",
            TEST_NAME,
            &leaf_key.verifying_key(),
            &ca_key,
            false,
            Some(TEST_NAME),
        );
        let tls = TlsConfig {
            certificate_chain: vec![leaf_der.clone()],
            signing_key: ServerSigningKey::Ed25519(leaf_key),
            alpn: vec!["h3".into()],
            server_names: Vec::new(),
        };
        (ca_der, leaf_der, tls)
    }

    fn pem_certificate(der: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut body = String::new();
        for chunk in der.chunks(3) {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
            for i in 0..4 {
                if i <= chunk.len() {
                    body.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
                } else {
                    body.push('=');
                }
            }
        }
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for line in body.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(line).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        pem
    }

    /// A file of this test run with `content`; gone when the value is dropped.
    struct TempFile(PathBuf);

    impl TempFile {
        fn new(tag: &str, content: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("rose-core-quic-{}-{tag}.pem", std::process::id()));
            std::fs::write(&path, content).unwrap();
            Self(path)
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// Runs a TLS handshake between the two in memory, to its end or to the first
    /// error of either side.
    fn tls_handshake(
        client_cfg: Arc<rustls::ClientConfig>,
        server_cfg: Arc<rustls::ServerConfig>,
        name: &str,
    ) -> std::result::Result<(rustls::ClientConnection, rustls::ServerConnection), RustlsError>
    {
        let name = ServerName::try_from(name.to_owned()).unwrap();
        let mut client = rustls::ClientConnection::new(client_cfg, name).unwrap();
        let mut server = rustls::ServerConnection::new(server_cfg).unwrap();
        for _ in 0..16 {
            let mut flight = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut flight).unwrap();
            }
            let mut rest = &flight[..];
            while !rest.is_empty() {
                server.read_tls(&mut rest).unwrap();
                server.process_new_packets()?;
            }
            let mut flight = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut flight).unwrap();
            }
            let mut rest = &flight[..];
            while !rest.is_empty() {
                client.read_tls(&mut rest).unwrap();
                client.process_new_packets()?;
            }
            if !client.is_handshaking()
                && !server.is_handshaking()
                && !client.wants_write()
                && !server.wants_write()
            {
                return Ok((client, server));
            }
        }
        Err(RustlsError::General("the handshake did not finish".into()))
    }

    fn provider_with(
        suites: &[&'static Tls13CipherSuite],
        groups: Vec<&'static dyn SupportedKxGroup>,
    ) -> Arc<CryptoProvider> {
        let mut provider = (*pure_rust_crypto_provider()).clone();
        provider.cipher_suites = suites
            .iter()
            .map(|suite| SupportedCipherSuite::Tls13(suite))
            .collect();
        provider.kx_groups = groups;
        Arc::new(provider)
    }

    /// A client configuration that accepts any certificate, with this provider.
    fn trusting_client(provider: Arc<CryptoProvider>) -> rustls::ClientConfig {
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCertForTest))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h3".to_vec()];
        cfg
    }

    #[test]
    fn a_server_without_early_data_sends_no_tickets() {
        let (_, _, tls) = test_identity();

        let with = build_rustls_server_config(&tls, None, u32::MAX).unwrap();
        assert_eq!(with.max_early_data_size, u32::MAX);
        assert!(with.send_tls13_tickets > 0);
        assert_eq!(with.alpn_protocols, vec![b"h3".to_vec()]);
        let without = build_rustls_server_config(&tls, Some(&["http/1.1"]), 0).unwrap();
        assert_eq!(without.max_early_data_size, 0);
        assert_eq!(without.send_tls13_tickets, 0);
        assert_eq!(without.alpn_protocols, vec![b"http/1.1".to_vec()]);

        // What a client that would resume gets from each. Over TCP a server takes early
        // data only in amounts QUIC does not know, so the one with tickets is given none.
        let mut ticketed = (*with).clone();
        ticketed.max_early_data_size = 0;
        let ticketed = Arc::new(ticketed);
        for (server, resumed) in [(ticketed, true), (without, false)] {
            let mut client = trusting_client(pure_rust_crypto_provider());
            client.alpn_protocols = server.alpn_protocols.clone();
            let client = Arc::new(client);
            let (first, _) = tls_handshake(client.clone(), server.clone(), TEST_NAME).unwrap();
            assert_eq!(first.handshake_kind(), Some(rustls::HandshakeKind::Full));
            let (second, _) = tls_handshake(client, server, TEST_NAME).unwrap();
            let expected = if resumed {
                rustls::HandshakeKind::Resumed
            } else {
                rustls::HandshakeKind::Full
            };
            assert_eq!(second.handshake_kind(), Some(expected));
        }
    }

    #[test]
    fn a_quic_server_takes_all_early_data_or_none() {
        let (_, _, tls) = test_identity();
        for size in [0, u32::MAX] {
            let transport = quinn::TransportConfig::default();
            assert!(build_server_config_with_options(&tls, None, transport, size).is_ok());
        }
        for size in [1, 16384, u32::MAX - 1] {
            let transport = quinn::TransportConfig::default();
            assert!(matches!(
                build_server_config_with_options(&tls, None, transport, size),
                Err(Error::InvalidTlsConfig(_))
            ));
        }
    }

    #[test]
    fn secp256r1_key_exchange_agrees_and_refuses_what_is_no_key_share() {
        let ours = Secp256r1Group.start().unwrap();
        let theirs = Secp256r1Group.start().unwrap();
        assert_eq!(ours.group(), NamedGroup::secp256r1);
        assert_eq!(ours.pub_key().len(), 65);
        assert_eq!(ours.pub_key()[0], 0x04);
        let (our_public, their_public) = (ours.pub_key().to_vec(), theirs.pub_key().to_vec());
        let a = ours.complete(&their_public).unwrap();
        let b = theirs.complete(&our_public).unwrap();
        assert_eq!(a.secret_bytes(), b.secret_bytes());
        assert_eq!(a.secret_bytes().len(), 32);

        let refused = |share: &[u8]| {
            let exchange = Secp256r1Group.start().unwrap();
            assert!(matches!(
                exchange.complete(share),
                Err(RustlsError::PeerMisbehaved(
                    rustls::PeerMisbehaved::InvalidKeyShare
                ))
            ));
        };
        // The compressed form of a point on the curve.
        let mut compressed = our_public[..33].to_vec();
        compressed[0] = 0x02 | (our_public[64] & 1);
        refused(&compressed);
        // Short, long, empty, and the encoding of the point at infinity.
        refused(&our_public[..64]);
        refused(&[&our_public[..], &[0]].concat());
        refused(&[]);
        refused(&[0]);
        // Not on the curve.
        let mut off = our_public.clone();
        off[64] ^= 1;
        refused(&off);
        // Another point format.
        let mut hybrid = our_public.clone();
        hybrid[0] = 0x06 | (our_public[64] & 1);
        refused(&hybrid);
    }

    #[test]
    fn the_provider_exchanges_keys_over_x25519_and_secp256r1() {
        let (_, _, tls) = test_identity();
        let server = build_rustls_server_config(&tls, None, 0).unwrap();
        let suites = [&TLS13_AES_128_GCM_SHA256];

        let both = pure_rust_crypto_provider();
        assert_eq!(
            both.kx_groups
                .iter()
                .map(|group| group.name())
                .collect::<Vec<_>>(),
            [NamedGroup::X25519, NamedGroup::secp256r1]
        );
        let client = Arc::new(trusting_client(both));
        let (client, _) = tls_handshake(client, server.clone(), TEST_NAME).unwrap();
        assert_eq!(
            client.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::X25519
        );

        // A client that knows secp256r1 alone.
        let client = Arc::new(trusting_client(provider_with(
            &suites,
            vec![&Secp256r1Group],
        )));
        let (client, server_side) = tls_handshake(client, server.clone(), TEST_NAME).unwrap();
        assert_eq!(
            client.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::secp256r1
        );
        assert_eq!(
            server_side.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::secp256r1
        );

        // A server that knows secp256r1 alone asks a client for it that sent the share
        // of its first group (HelloRetryRequest).
        let certified = Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(tls.certificate_chain[0].clone())],
            Arc::new(RoseSigningKey(tls.signing_key.clone())),
        ));
        let mut narrow = rustls::ServerConfig::builder_with_provider(provider_with(
            &suites,
            vec![&Secp256r1Group],
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(RoseCertResolver {
            certified,
            server_names: Vec::new(),
        }));
        narrow.alpn_protocols = vec![b"h3".to_vec()];
        let client = Arc::new(trusting_client(pure_rust_crypto_provider()));
        let (client, _) = tls_handshake(client, Arc::new(narrow), TEST_NAME).unwrap();
        assert_eq!(
            client.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::secp256r1
        );
    }

    /// One QUIC connection between a server of `server_tls` and a client of
    /// `client_crypto`; what each end's `handshake_data` says its cipher suite is.
    async fn quic_cipher_suites(
        server_cfg: quinn::ServerConfig,
        client_crypto: Arc<rustls::ClientConfig>,
    ) -> (Option<CipherSuite>, Option<CipherSuite>) {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let server_addr = socket.local_addr().unwrap();
        let server_ep = quinn::Endpoint::new(
            build_endpoint_config(),
            Some(server_cfg),
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        let suite_of = |conn: &quinn::Connection| {
            conn.handshake_data()
                .unwrap()
                .downcast::<HandshakeData>()
                .unwrap()
                .cipher_suite
        };
        let server_task = tokio::spawn(async move {
            let conn = server_ep.accept().await.unwrap().await.unwrap();
            let suite = suite_of(&conn);
            let _ = conn.closed().await;
            suite
        });

        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut client_ep = quinn::Endpoint::new(
            build_endpoint_config(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        client_ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            PureQuicClientConfig::new(client_crypto).unwrap(),
        )));
        let conn = client_ep
            .connect(server_addr, TEST_NAME)
            .unwrap()
            .await
            .unwrap();
        let client_suite = suite_of(&conn);
        conn.close(0u32.into(), b"done");
        (client_suite, server_task.await.unwrap())
    }

    #[tokio::test]
    async fn handshake_data_names_the_cipher_suite_of_a_quic_connection() {
        let (_, leaf_der, tls) = test_identity();
        let server = || {
            build_server_config_with_options(&tls, None, quinn::TransportConfig::default(), 0)
                .unwrap()
        };
        let pinned = ServerCertVerification::Pin(certificate_pin(&leaf_der));

        // The provider's own order, through `build_client_config`'s configuration.
        let client = build_rustls_client_config(&pinned, &["h3"]).unwrap();
        assert_eq!(
            quic_cipher_suites(server(), client).await,
            (
                Some(CipherSuite::TLS13_AES_128_GCM_SHA256),
                Some(CipherSuite::TLS13_AES_128_GCM_SHA256)
            )
        );

        // The server follows the order of the client, whatever it is.
        let groups: Vec<&'static dyn SupportedKxGroup> = vec![&X25519Group, &Secp256r1Group];
        for (suites, expected) in [
            (
                [&TLS13_CHACHA20_POLY1305_SHA256, &TLS13_AES_128_GCM_SHA256],
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            ),
            (
                [&TLS13_AES_256_GCM_SHA384, &TLS13_AES_128_GCM_SHA256],
                CipherSuite::TLS13_AES_256_GCM_SHA384,
            ),
        ] {
            let client = Arc::new(trusting_client(provider_with(&suites, groups.clone())));
            assert_eq!(
                quic_cipher_suites(server(), client).await,
                (Some(expected), Some(expected))
            );
        }

        // A QUIC handshake that needs a second ClientHello: the client's first group is
        // one the server does not have.
        let client = Arc::new(trusting_client(provider_with(
            &[&TLS13_AES_128_GCM_SHA256],
            vec![&UnknownGroupForTest, &Secp256r1Group],
        )));
        assert_eq!(
            quic_cipher_suites(server(), client).await,
            (
                Some(CipherSuite::TLS13_AES_128_GCM_SHA256),
                Some(CipherSuite::TLS13_AES_128_GCM_SHA256)
            )
        );
    }

    /// A group no server of this module knows, with a share of the right length.
    #[derive(Debug)]
    struct UnknownGroupForTest;

    struct ActiveUnknownGroup(Vec<u8>);

    impl SupportedKxGroup for UnknownGroupForTest {
        fn start(&self) -> std::result::Result<Box<dyn ActiveKeyExchange>, RustlsError> {
            let mut share = vec![0x04; 97];
            share[1..].fill(0x5a);
            Ok(Box::new(ActiveUnknownGroup(share)))
        }

        fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
            None
        }

        fn name(&self) -> NamedGroup {
            NamedGroup::secp384r1
        }
    }

    impl ActiveKeyExchange for ActiveUnknownGroup {
        fn complete(self: Box<Self>, _: &[u8]) -> std::result::Result<SharedSecret, RustlsError> {
            Err(RustlsError::General("no server chooses this group".into()))
        }

        fn pub_key(&self) -> &[u8] {
            &self.0
        }

        fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
            None
        }

        fn group(&self) -> NamedGroup {
            NamedGroup::secp384r1
        }
    }

    #[test]
    fn a_client_sends_no_early_data_and_resumes_nothing() {
        let (_, leaf_der, tls) = test_identity();
        let pinned = ServerCertVerification::Pin(certificate_pin(&leaf_der));
        let client = build_rustls_client_config(&pinned, &["h3", "other"]).unwrap();
        assert!(!client.enable_early_data);
        assert_eq!(
            client.alpn_protocols,
            vec![b"h3".to_vec(), b"other".to_vec()]
        );

        // Against a server that does send tickets, the second handshake is a full one.
        let mut ticketed = (*build_rustls_server_config(&tls, None, u32::MAX).unwrap()).clone();
        ticketed.max_early_data_size = 0;
        let ticketed = Arc::new(ticketed);
        for _ in 0..2 {
            let (client, _) = tls_handshake(client.clone(), ticketed.clone(), TEST_NAME).unwrap();
            assert_eq!(client.handshake_kind(), Some(rustls::HandshakeKind::Full));
        }
        assert!(build_client_config(&pinned, &["h3"], quinn::TransportConfig::default()).is_ok());
    }

    #[test]
    fn a_pinned_certificate_is_the_only_one_accepted() {
        let (_, leaf_der, tls) = test_identity();
        let server = build_rustls_server_config(&tls, None, 0).unwrap();
        let pin = certificate_pin(&leaf_der);
        assert_eq!(pin, <[u8; 32]>::from(Sha256::digest(&leaf_der)));

        // The pinned certificate, under a name that is not in it: the pin is the
        // identity, the name is not looked at.
        let client =
            build_rustls_client_config(&ServerCertVerification::Pin(pin), &["h3"]).unwrap();
        assert!(tls_handshake(client.clone(), server.clone(), TEST_NAME).is_ok());
        assert!(tls_handshake(client, server.clone(), "another.name.test").is_ok());

        // Another pin: one bit off, and the pin of the root that signed the leaf.
        let (ca_der, _, _) = test_identity();
        let mut near = pin;
        near[31] ^= 1;
        for other in [near, certificate_pin(&ca_der), [0u8; 32]] {
            let client =
                build_rustls_client_config(&ServerCertVerification::Pin(other), &["h3"]).unwrap();
            assert!(matches!(
                tls_handshake(client, server.clone(), TEST_NAME),
                Err(RustlsError::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure
                ))
            ));
        }

        // A certificate with the same key and the same names that is not the pinned one
        // byte for byte (issued again: another serial would do, here another subject).
        let ca_key = ed25519_dalek::SigningKey::from_bytes(&[0x41; 32]);
        let leaf_key = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
        let reissued = build_test_ed25519_cert(
            "Rose Test Root CA",
            "reissued.rose.test",
            &leaf_key.verifying_key(),
            &ca_key,
            false,
            Some(TEST_NAME),
        );
        let mut other_tls = tls.clone();
        other_tls.certificate_chain = vec![reissued];
        let other_server = build_rustls_server_config(&other_tls, None, 0).unwrap();
        let client =
            build_rustls_client_config(&ServerCertVerification::Pin(pin), &["h3"]).unwrap();
        assert!(tls_handshake(client, other_server, TEST_NAME).is_err());
    }

    #[test]
    fn a_pinned_certificate_shown_by_somebody_without_its_key_is_refused() {
        let (_, leaf_der, _) = test_identity();
        // The certificate is public: anybody who connected once has it. Whoever shows it
        // has to sign the handshake with its key as well.
        let forger_key = ed25519_dalek::SigningKey::from_bytes(&[0x66; 32]);
        let certified = Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(leaf_der.clone())],
            Arc::new(RoseSigningKey(ServerSigningKey::Ed25519(forger_key))),
        ));
        let mut forger = rustls::ServerConfig::builder_with_provider(pure_rust_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(RoseCertResolver {
                certified,
                server_names: Vec::new(),
            }));
        forger.alpn_protocols = vec![b"h3".to_vec()];
        let forger = Arc::new(forger);

        let pinned = ServerCertVerification::Pin(certificate_pin(&leaf_der));
        let client = build_rustls_client_config(&pinned, &["h3"]).unwrap();
        assert!(matches!(
            tls_handshake(client, forger.clone(), TEST_NAME),
            Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::BadSignature
            ))
        ));
        // The check is the pin's: a client told to skip verification is taken in.
        let careless =
            build_rustls_client_config(&ServerCertVerification::InsecureSkipVerify, &["h3"])
                .unwrap();
        assert!(tls_handshake(careless, forger, TEST_NAME).is_ok());
    }

    /// Notes the signature schemes a client offers, and resolves as `inner` does.
    #[derive(Debug)]
    struct NotingSchemes {
        inner: Arc<dyn rustls::server::ResolvesServerCert>,
        offered: std::sync::Mutex<Vec<SignatureScheme>>,
    }

    impl rustls::server::ResolvesServerCert for NotingSchemes {
        fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            *self.offered.lock().unwrap() = hello.signature_schemes().to_vec();
            self.inner.resolve(hello)
        }
    }

    #[test]
    fn a_client_that_checks_nothing_offers_what_one_that_checks_offers() {
        let (_, leaf_der, tls) = test_identity();
        let offered_by = |verify: ServerCertVerification| {
            let mut server = (*build_rustls_server_config(&tls, None, 0).unwrap()).clone();
            let noting = Arc::new(NotingSchemes {
                inner: server.cert_resolver.clone(),
                offered: std::sync::Mutex::new(Vec::new()),
            });
            server.cert_resolver = noting.clone();
            let client = build_rustls_client_config(&verify, &["h3"]).unwrap();
            assert!(tls_handshake(client, Arc::new(server), TEST_NAME).is_ok());
            noting.offered.lock().unwrap().clone()
        };
        // The schemes of the provider, the one for a P-384 key among them, which a
        // server with such a key has to be offered to be able to sign at all; and
        // nothing in them that tells this client from one that checks.
        let unchecked = offered_by(ServerCertVerification::InsecureSkipVerify);
        assert!(unchecked.contains(&SignatureScheme::ECDSA_NISTP384_SHA384));
        assert_eq!(
            unchecked,
            offered_by(ServerCertVerification::Pin(certificate_pin(&leaf_der)))
        );
        assert_eq!(
            unchecked,
            pure_rust_crypto_provider()
                .signature_verification_algorithms
                .supported_schemes()
        );
    }

    #[test]
    fn a_ca_file_verifies_chain_and_name() {
        let (ca_der, _, tls) = test_identity();
        let server = build_rustls_server_config(&tls, None, 0).unwrap();
        let file = TempFile::new("ca", &pem_certificate(&ca_der));
        let verify = ServerCertVerification::CaFile(file.0.clone());
        let client = build_rustls_client_config(&verify, &["h3"]).unwrap();

        assert!(tls_handshake(client.clone(), server.clone(), TEST_NAME).is_ok());
        assert!(matches!(
            tls_handshake(client.clone(), server, "another.name.test"),
            Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::NotValidForNameContext { .. }
            ))
        ));

        // A leaf for the same name from a root the file does not hold.
        let other_ca = ed25519_dalek::SigningKey::from_bytes(&[0x51; 32]);
        let other_leaf = ed25519_dalek::SigningKey::from_bytes(&[0x52; 32]);
        let other_tls = TlsConfig {
            certificate_chain: vec![build_test_ed25519_cert(
                "Rose Test Root CA",
                TEST_NAME,
                &other_leaf.verifying_key(),
                &other_ca,
                false,
                Some(TEST_NAME),
            )],
            signing_key: ServerSigningKey::Ed25519(other_leaf),
            alpn: vec!["h3".into()],
            server_names: Vec::new(),
        };
        let other_server = build_rustls_server_config(&other_tls, None, 0).unwrap();
        assert!(matches!(
            tls_handshake(client, other_server, TEST_NAME),
            Err(RustlsError::InvalidCertificate(_))
        ));

        // Files that are no CA file.
        let empty = TempFile::new("empty", "no certificate here\n");
        for path in [
            empty.0.clone(),
            std::env::temp_dir().join("rose-core-no-such-file.pem"),
        ] {
            assert!(matches!(
                build_rustls_client_config(&ServerCertVerification::CaFile(path), &["h3"]),
                Err(Error::InvalidTlsConfig(_))
            ));
        }
    }

    #[test]
    fn system_roots_come_from_the_named_file_or_the_first_bundle_found() {
        let (ca_der, _, tls) = test_identity();
        let bundle = TempFile::new("roots", &pem_certificate(&ca_der));
        let bundle_path = bundle.0.to_str().unwrap();
        let missing = std::env::temp_dir().join("rose-core-no-such-bundle.pem");
        let missing_path = missing.to_str().unwrap();
        let empty = TempFile::new("no-roots", "\n");

        // `SSL_CERT_FILE` wins, and is not passed over when it is unusable.
        let roots = system_roots_from(Some(bundle.0.clone().into()), &[missing_path]).unwrap();
        assert_eq!(roots.len(), 1);
        for unusable in [missing.clone(), empty.0.clone()] {
            let error = system_roots_from(Some(unusable.into()), &[bundle_path]).unwrap_err();
            assert!(error.to_string().contains("SSL_CERT_FILE"), "{error}");
        }
        // Without it, and with it empty: the first file that holds a certificate.
        for unset in [None, Some(std::ffi::OsString::new())] {
            let files = [missing_path, empty.0.to_str().unwrap(), bundle_path];
            assert_eq!(system_roots_from(unset, &files).unwrap().len(), 1);
        }
        // Nothing anywhere: the error says what to do instead.
        let error = system_roots_from(None, &[missing_path])
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("CA file") && error.contains("pin"),
            "{error}"
        );

        // The roots found verify a server like a CA file does.
        let roots = system_roots_from(None, &[bundle_path]).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(pure_rust_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server = build_rustls_server_config(&tls, Some(&[]), 0).unwrap();
        assert!(tls_handshake(Arc::new(client), server, TEST_NAME).is_ok());
    }

    #[test]
    fn pure_rust_tls13_record_aead_and_verified_ed25519_cert_handshake() {
        let ca_key = ed25519_dalek::SigningKey::from_bytes(&[0x41; 32]);
        let leaf_key = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
        let ca_der = build_test_ed25519_cert(
            "Rose Test Root CA",
            "Rose Test Root CA",
            &ca_key.verifying_key(),
            &ca_key,
            true,
            None,
        );
        let leaf_der = build_test_ed25519_cert(
            "Rose Test Root CA",
            "panel.rose.test",
            &leaf_key.verifying_key(),
            &ca_key,
            false,
            Some("panel.rose.test"),
        );

        let provider = pure_rust_crypto_provider();
        let certified = Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(leaf_der)],
            Arc::new(RoseSigningKey(ServerSigningKey::Ed25519(leaf_key))),
        ));
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(RoseCertResolver {
                    certified,
                    server_names: vec!["panel.rose.test".into()],
                })),
        );

        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(ca_der)).unwrap();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );

        let server_name = ServerName::try_from("panel.rose.test".to_owned()).unwrap();
        let mut client = rustls::ClientConnection::new(Arc::clone(&client_cfg), server_name).unwrap();
        let mut server = rustls::ServerConnection::new(server_cfg).unwrap();

        let mut c2s = Vec::new();
        let mut s2c = Vec::new();
        for _ in 0..8 {
            c2s.clear();
            let _ = client.write_tls(&mut c2s).unwrap();
            if !c2s.is_empty() {
                let mut cur = io::Cursor::new(&c2s);
                server.read_tls(&mut cur).unwrap();
                server.process_new_packets().unwrap();
            }
            s2c.clear();
            let _ = server.write_tls(&mut s2c).unwrap();
            if !s2c.is_empty() {
                let mut cur = io::Cursor::new(&s2c);
                client.read_tls(&mut cur).unwrap();
                client.process_new_packets().unwrap();
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert!(!client.is_handshaking());
        assert!(!server.is_handshaking());

        // Verify bidirectional TLS 1.3 record-layer AEAD encryption & decryption.
        use std::io::{Read, Write};
        client.writer().write_all(b"hello-panel-tls13").unwrap();
        c2s.clear();
        client.write_tls(&mut c2s).unwrap();
        server.read_tls(&mut io::Cursor::new(&c2s)).unwrap();
        server.process_new_packets().unwrap();
        let mut got = [0u8; 17];
        server.reader().read_exact(&mut got).unwrap();
        assert_eq!(&got, b"hello-panel-tls13");

        server.writer().write_all(b"ack-from-panel!").unwrap();
        s2c.clear();
        server.write_tls(&mut s2c).unwrap();
        client.read_tls(&mut io::Cursor::new(&s2c)).unwrap();
        client.process_new_packets().unwrap();
        let mut got2 = [0u8; 15];
        client.reader().read_exact(&mut got2).unwrap();
        assert_eq!(&got2, b"ack-from-panel!");
    }

    fn p384_scalar_mul(
        k: &rsa::BigUint,
        pt: &P384JacPoint,
        p: &rsa::BigUint,
    ) -> Option<P384JacPoint> {
        let mut acc: Option<P384JacPoint> = None;
        for bit_idx in (0..384).rev() {
            acc = p384_double(acc.as_ref(), p);
            if biguint_bit(k, bit_idx) {
                acc = p384_add(acc.as_ref(), Some(pt), p);
            }
        }
        acc
    }

    fn der_encode_uint(n: &rsa::BigUint) -> Vec<u8> {
        let mut bytes = n.to_bytes_be();
        if bytes.is_empty() {
            bytes.push(0);
        } else if (bytes[0] & 0x80) != 0 {
            bytes.insert(0, 0x00);
        }
        der_tlv(0x02, &bytes)
    }

    fn to_fixed_48(n: &rsa::BigUint) -> [u8; 48] {
        let b = n.to_bytes_be();
        let mut out = [0u8; 48];
        out[48 - b.len()..].copy_from_slice(&b);
        out
    }

    #[test]
    fn pure_rust_ecdsa_p384_sha384_verification_and_curve_invariants() {
        use rustls_pki_types::SignatureVerificationAlgorithm;

        let p = rsa::BigUint::from_bytes_be(&P384_P_BYTES);
        let b = rsa::BigUint::from_bytes_be(&P384_B_BYTES);
        let n = rsa::BigUint::from_bytes_be(&P384_N_BYTES);
        let one = rsa::BigUint::from(1u8);
        let two = rsa::BigUint::from(2u8);

        let g = P384JacPoint {
            x: rsa::BigUint::from_bytes_be(&P384_GX_BYTES),
            y: rsa::BigUint::from_bytes_be(&P384_GY_BYTES),
            z: one.clone(),
        };

        // 1. Curve self-check: G lies on P-384 and n * G == O (point at infinity).
        let mut g_sec1 = vec![0x04];
        g_sec1.extend_from_slice(&P384_GX_BYTES);
        g_sec1.extend_from_slice(&P384_GY_BYTES);
        assert!(p384_parse_sec1_point(&g_sec1, &p, &b).is_some());
        assert!(p384_scalar_mul(&n, &g, &p).is_none());

        // 2. Generate keypair Q = d * G and sign a message with deterministic nonce k.
        let d = rsa::BigUint::from_bytes_be(&[0x5au8; 48]) % (&n - &one) + &one;
        let q_jac = p384_scalar_mul(&d, &g, &p).unwrap();
        let q_zinv = q_jac.z.modpow(&(&p - &two), &p);
        let q_z2 = p384_fsq(&q_zinv, &p);
        let q_z3 = p384_fmul(&q_z2, &q_zinv, &p);
        let qx = p384_fmul(&q_jac.x, &q_z2, &p);
        let qy = p384_fmul(&q_jac.y, &q_z3, &p);

        let mut pk_uncompressed = vec![0x04];
        pk_uncompressed.extend_from_slice(&to_fixed_48(&qx));
        pk_uncompressed.extend_from_slice(&to_fixed_48(&qy));

        let qy_is_odd = (qy.to_bytes_be().last().copied().unwrap_or(0) & 1) == 1;
        let mut pk_compressed = vec![if qy_is_odd { 0x03 } else { 0x02 }];
        pk_compressed.extend_from_slice(&to_fixed_48(&qx));

        let msg = b"LetsEncrypt-E5-Cloudflare-P384-TLS13-Verify";
        let k = rsa::BigUint::from_bytes_be(&[0x3cu8; 48]) % (&n - &one) + &one;
        let r_jac = p384_scalar_mul(&k, &g, &p).unwrap();
        let r_z2_inv = p384_fsq(&r_jac.z, &p).modpow(&(&p - &two), &p);
        let r = p384_fmul(&r_jac.x, &r_z2_inv, &p) % &n;
        let k_inv = k.modpow(&(&n - &two), &n);

        // SHA-384 signature
        let z384 = rsa::BigUint::from_bytes_be(&Sha384::digest(msg)) % &n;
        let s384 = (&k_inv * ((&z384 + (&r * &d) % &n) % &n)) % &n;
        let mut seq384 = der_encode_uint(&r);
        seq384.extend_from_slice(&der_encode_uint(&s384));
        let der_sig384 = der_tlv(0x30, &seq384);

        // Both uncompressed and compressed SEC1 public keys must verify!
        PURE_ECDSA_P384_SHA384_VERIFY
            .verify_signature(&pk_uncompressed, msg, &der_sig384)
            .expect("P-384 SHA-384 uncompressed pubkey must verify");
        PURE_ECDSA_P384_SHA384_VERIFY
            .verify_signature(&pk_compressed, msg, &der_sig384)
            .expect("P-384 SHA-384 compressed pubkey must verify");

        // Tampered message or trailing DER byte must be rejected.
        assert!(
            PURE_ECDSA_P384_SHA384_VERIFY
                .verify_signature(&pk_uncompressed, b"tampered", &der_sig384)
                .is_err()
        );
        let mut with_trailing = der_sig384.clone();
        with_trailing.push(0x00);
        assert!(
            PURE_ECDSA_P384_SHA384_VERIFY
                .verify_signature(&pk_uncompressed, msg, &with_trailing)
                .is_err()
        );

        // SHA-256 signature with P-384 key
        let z256 = rsa::BigUint::from_bytes_be(&Sha256::digest(msg)) % &n;
        let s256 = (&k_inv * ((&z256 + (&r * &d) % &n) % &n)) % &n;
        let mut seq256 = der_encode_uint(&r);
        seq256.extend_from_slice(&der_encode_uint(&s256));
        let der_sig256 = der_tlv(0x30, &seq256);
        PURE_ECDSA_P384_SHA256_VERIFY
            .verify_signature(&pk_uncompressed, msg, &der_sig256)
            .expect("P-384 SHA-256 must verify");

        // Confirm ECDSA_NISTP384_SHA384 is registered in pure_rust_crypto_provider().
        let provider = pure_rust_crypto_provider();
        assert!(
            provider
                .signature_verification_algorithms
                .mapping
                .iter()
                .any(|(scheme, _)| *scheme == SignatureScheme::ECDSA_NISTP384_SHA384)
        );
    }
}

#[cfg(test)]
mod rsa_size_tests {
    use super::parse_rsa_public_key_2048_8192;
    use rsa::pkcs1::der::{asn1::UintRef, Encode};

    fn der_for_modulus_bits(bits: usize) -> Vec<u8> {
        // n = 2^(bits-1) + 1 (odd, exact bit length); primality is irrelevant here.
        let mut n = vec![0u8; bits.div_ceil(8)];
        n[0] = 1u8 << ((bits - 1) % 8);
        *n.last_mut().unwrap() |= 1;
        let e = [0x01, 0x00, 0x01];
        rsa::pkcs1::RsaPublicKey {
            modulus: UintRef::new(&n).unwrap(),
            public_exponent: UintRef::new(&e).unwrap(),
        }
        .to_der()
        .unwrap()
    }

    #[test]
    fn rsa_public_key_size_bounds() {
        assert!(parse_rsa_public_key_2048_8192(&der_for_modulus_bits(1024)).is_none());
        assert!(parse_rsa_public_key_2048_8192(&der_for_modulus_bits(2048)).is_some());
        assert!(parse_rsa_public_key_2048_8192(&der_for_modulus_bits(4096)).is_some());
        assert!(parse_rsa_public_key_2048_8192(&der_for_modulus_bits(8192)).is_some());
        assert!(parse_rsa_public_key_2048_8192(&der_for_modulus_bits(8200)).is_none());
    }
}
