use crate::policy::{SnellUser, UserStore};
use crate::protocol::{
    nonce_increment, ProtocolVersion, AEAD_TAG_LEN, HEADER_CIPHER_LEN, HEADER_PLAIN_LEN,
    HEADER_VERSION, NONCE_LEN, SALT_LEN,
};
use crate::record::derive_aead;
use crate::salt_cache::SaltReplayCache;
use crate::session::{self, InboundRecords, OutboundRecords};
use crate::v6_profile::Profile;
use crate::{Dialer, Endpoint, Error, Result};
use rose_core::aes_gcm::{aead::AeadInPlace, Aes128Gcm, Nonce};
use rose_core::{configure_tcp_stream, with_optional_timeout, DefaultDialer};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

#[cfg(test)]
#[path = "../tests/unit/v6.rs"]
mod tests;

const MAX_PAYLOAD: usize = u16::MAX as usize;
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Both peers must use the same mode; there is no negotiation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum V6Mode {
    #[default]
    Default,
    Unshaped,
    /// Plaintext, without PSK authentication or integrity protection. For local testing only.
    UnsafeRaw,
}

#[derive(Clone)]
pub struct V6ServerConfig {
    pub listen: Endpoint,
    pub psk: Vec<u8>,
    pub mode: V6Mode,
    /// Legacy unnamed user keys. Combined with `users`; when both are empty and
    /// `multi_user` is `false`, the server runs in single-user mode.
    pub user_keys: Vec<Vec<u8>>,
    /// Multi-user entries with optional display names.
    pub users: Vec<SnellUser>,
    /// Forces multi-user fail-closed authentication even when `users` is initially empty.
    pub multi_user: bool,
    /// Optional custom dialer / destination policy hook.
    pub dialer: Option<Arc<dyn Dialer>>,
    /// Optional timeout applied while reading the initial client handshake (default: 10s).
    pub handshake_timeout: Option<Duration>,
    /// Optional TCP connect timeout for the default dialer.
    pub connect_timeout: Option<Duration>,
    /// Optional concurrent connection cap for `run` / `run_listener`.
    pub max_connections: Option<usize>,
}

impl V6ServerConfig {
    pub fn new(listen: Endpoint, psk: impl AsRef<[u8]>) -> Self {
        Self {
            listen,
            psk: psk.as_ref().to_vec(),
            mode: V6Mode::Default,
            user_keys: Vec::new(),
            users: Vec::new(),
            multi_user: false,
            dialer: None,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            connect_timeout: None,
            max_connections: None,
        }
    }
}

#[derive(Clone)]
pub struct SnellV6Server {
    config: Arc<V6ServerConfig>,
    users: Arc<UserStore>,
    dialer: Arc<dyn Dialer>,
    profile: Option<Arc<Profile>>,
    salt_cache: Arc<SaltReplayCache>,
    limiter: Option<Arc<Semaphore>>,
}

impl SnellV6Server {
    pub fn new(config: V6ServerConfig) -> Result<Self> {
        validate_psk(&config.psk)?;
        let users = Arc::new(UserStore::new(
            &config.users,
            &config.user_keys,
            config.multi_user,
        )?);
        let dialer: Arc<dyn Dialer> = config
            .dialer
            .clone()
            .unwrap_or_else(|| Arc::new(DefaultDialer::new(config.connect_timeout)));
        let profile = make_profile(config.mode, &config.psk);
        // `Some(0)` means unlimited (a zero-permit semaphore would refuse everything).
        let limiter = config
            .max_connections
            .filter(|&limit| limit > 0)
            .map(|limit| Arc::new(Semaphore::new(limit)));
        Ok(Self {
            config: Arc::new(config),
            users,
            dialer,
            profile,
            salt_cache: Arc::new(SaltReplayCache::new()),
            limiter,
        })
    }

    /// Atomically replaces the active multi-user list at runtime.
    ///
    /// Passing an empty list keeps multi-user mode active and rejects all
    /// subsequent connections (fail-closed) until users are added again.
    pub fn update_users(&self, users: Vec<SnellUser>) -> Result<()> {
        self.users.update(&users)
    }

    pub async fn run(&self) -> Result<()> {
        let listener = rose_core::bind_tcp_listener((
            self.config.listen.host.as_str(),
            self.config.listen.port,
        ))
        .await?;
        self.run_listener(listener).await
    }

    pub async fn run_listener(&self, listener: TcpListener) -> Result<()> {
        loop {
            let permit = match &self.limiter {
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
                    // Transient accept errors (ECONNABORTED, EMFILE, ENOBUFS, ...) must
                    // not terminate the listener; back off briefly and keep serving.
                    drop(permit);
                    tokio::time::sleep(rose_core::ACCEPT_ERROR_BACKOFF).await;
                    continue;
                }
            };
            let server = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = server.serve_connection(stream).await;
            });
        }
    }

    /// Handles one accepted connection. The caller controls listener and task lifetime.
    pub async fn serve_connection(&self, client: TcpStream) -> Result<()> {
        configure_tcp_stream(&client);
        let peer = client.peer_addr().ok();
        let (read_half, write_half) = client.into_split();
        self.serve_stream(peer, read_half, write_half).await
    }

    /// Handles one Snell v6 stream over any async transport (for example TLS,
    /// WebSocket, gRPC, XHTTP, HTTP/2, mKCP, QUIC, ShadowTLS, or Simple-Obfs).
    pub async fn serve_stream<R, W>(
        &self,
        peer: Option<SocketAddr>,
        read_half: R,
        write_half: W,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        let (reader, writer, first_record) = with_optional_timeout(
            self.config.handshake_timeout,
            async {
                let mut reader = WireReader::new(
                    read_half,
                    &self.config.psk,
                    self.config.mode,
                    self.profile.clone(),
                )
                .await?;
                let Some(first_record) = reader.record().await? else {
                    return Err(Error::InvalidRequest);
                };
                // Check salt replay only after the first record decrypts cleanly.
                if let Some(salt) = reader.client_salt
                    && self.salt_cache.check_and_add(&salt)
                {
                    return Err(Error::DuplicateSalt);
                }
                let writer = WireWriter::new(
                    write_half,
                    &self.config.psk,
                    self.config.mode,
                    self.profile.clone(),
                )?;
                Ok((reader, writer, first_record))
            },
        )
        .await?;
        session::serve(
            peer,
            reader,
            writer,
            Some(first_record),
            &self.users,
            Arc::clone(&self.dialer),
            ProtocolVersion::V6,
            MAX_PAYLOAD,
        )
        .await
    }
}

fn validate_psk(psk: &[u8]) -> Result<()> {
    if (12..=255).contains(&psk.len()) {
        Ok(())
    } else {
        Err(Error::InvalidPskLength)
    }
}

fn make_profile(mode: V6Mode, psk: &[u8]) -> Option<Arc<Profile>> {
    (mode == V6Mode::Default).then(|| Arc::new(Profile::new(psk)))
}

struct WireReader<R> {
    inner: BufReader<R>,
    cipher: Option<Aes128Gcm>,
    client_salt: Option<[u8; SALT_LEN]>,
    profile: Option<Arc<Profile>>,
    nonce: [u8; NONCE_LEN],
    seq: u32,
    logical_eof: bool,
    transport_ended: bool,
}

impl<R: AsyncRead + Unpin> WireReader<R> {
    async fn new(
        inner: R,
        psk: &[u8],
        mode: V6Mode,
        profile: Option<Arc<Profile>>,
    ) -> Result<Self> {
        let mut inner = BufReader::new(inner);
        let (cipher, client_salt) = if let Some(profile) = &profile {
            let mut block = vec![0; profile.salt_block_len];
            inner.read_exact(&mut block).await?;
            let salt = profile.extract_salt(&block);
            (Some(derive_aead(psk, &salt)?), Some(salt))
        } else if mode == V6Mode::Unshaped {
            let mut salt = [0; SALT_LEN];
            inner.read_exact(&mut salt).await?;
            (Some(derive_aead(psk, &salt)?), Some(salt))
        } else {
            (None, None)
        };
        Ok(Self {
            inner,
            cipher,
            client_salt,
            profile,
            nonce: [0; NONCE_LEN],
            seq: 0,
            logical_eof: false,
            transport_ended: false,
        })
    }

    async fn record(&mut self) -> Result<Option<Vec<u8>>> {
        // EOF between records is valid for a non-reuse peer. EOF inside a record is not.
        if self.inner.fill_buf().await?.is_empty() {
            self.transport_ended = true;
            return Ok(None);
        }
        let mut prefix = vec![0; self.profile.as_ref().map_or(0, |p| p.prefix_len(self.seq))];
        if !prefix.is_empty() {
            self.inner.read_exact(&mut prefix).await?;
        }
        let mut header = vec![
            0;
            if self.cipher.is_some() {
                HEADER_CIPHER_LEN
            } else {
                HEADER_PLAIN_LEN
            }
        ];
        self.inner.read_exact(&mut header).await?;
        if let Some(cipher) = &self.cipher {
            cipher
                .decrypt_in_place(Nonce::from_slice(&self.nonce), &prefix, &mut header)
                .map_err(|_| Error::Crypto)?;
            nonce_increment(&mut self.nonce);
        }
        if header[0] != HEADER_VERSION {
            return Err(Error::BadVersion(header[0]));
        }
        if self.profile.is_none() && (header[1] != 0 || header[2] != 0) {
            return Err(Error::ReservedNonZero);
        }
        let padding_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let payload_len = u16::from_be_bytes([header[5], header[6]]) as usize;
        if self.profile.is_none() && padding_len != 0 {
            return Err(Error::InvalidRecord);
        }
        let mut padding = vec![0; padding_len];
        if padding_len > 0 {
            self.inner.read_exact(&mut padding).await?;
        }
        if payload_len == 0 {
            self.seq = self.seq.wrapping_add(1);
            self.logical_eof = true;
            return Ok(None);
        }
        let mut payload = vec![
            0;
            payload_len
                + if self.cipher.is_some() {
                    AEAD_TAG_LEN
                } else {
                    0
                }
        ];
        self.inner.read_exact(&mut payload).await?;
        if let Some(cipher) = &self.cipher {
            if let Some(profile) = &self.profile {
                profile.mix(self.seq, &mut padding, &mut payload);
            }
            cipher
                .decrypt_in_place(Nonce::from_slice(&self.nonce), &padding, &mut payload)
                .map_err(|_| Error::Crypto)?;
            nonce_increment(&mut self.nonce);
        }
        self.seq = self.seq.wrapping_add(1);
        Ok(Some(payload))
    }
}

impl<R: AsyncRead + Unpin + Send> InboundRecords for WireReader<R> {
    async fn next_record(&mut self) -> Result<Option<Vec<u8>>> {
        self.record().await
    }
    fn transport_ended(&self) -> bool {
        self.transport_ended
    }
    fn logical_eof(&self) -> bool {
        self.logical_eof
    }
    fn next_tunnel(&mut self) {
        self.logical_eof = false;
    }
}

struct WireWriter<W> {
    inner: W,
    psk: Vec<u8>,
    mode: V6Mode,
    initialized: bool,
    cipher: Option<Aes128Gcm>,
    profile: Option<Arc<Profile>>,
    nonce: [u8; NONCE_LEN],
    salt_prefix: Vec<u8>,
    seq: u32,
    chunk_size: usize,
    last_write: u64,
    failed: bool,
}

impl<W: AsyncWrite + Unpin> WireWriter<W> {
    /// Creates a lazy v6 wire writer; salt generation and Argon2id key
    /// derivation are deferred until the first record is written.
    fn new(inner: W, psk: &[u8], mode: V6Mode, profile: Option<Arc<Profile>>) -> Result<Self> {
        Ok(Self {
            inner,
            psk: psk.to_vec(),
            mode,
            initialized: false,
            cipher: None,
            profile,
            nonce: [0; NONCE_LEN],
            salt_prefix: Vec::new(),
            seq: 0,
            chunk_size: 0,
            last_write: 0,
            failed: false,
        })
    }

    fn ensure_initialized(&mut self) -> Result<()> {
        if self.initialized {
            return Ok(());
        }
        if self.mode != V6Mode::UnsafeRaw {
            let mut salt = [0; SALT_LEN];
            getrandom::fill(&mut salt).map_err(|_| Error::Crypto)?;
            if let Some(profile) = &self.profile {
                self.salt_prefix.resize(profile.salt_block_len, 0);
                profile.write_salt_block(&salt, &mut self.salt_prefix);
            } else {
                self.salt_prefix.extend_from_slice(&salt);
            }
            self.cipher = Some(derive_aead(&self.psk, &salt)?);
        }
        self.initialized = true;
        Ok(())
    }

    fn payload_limit_at(&mut self, now: u64) -> usize {
        let Some(profile) = &self.profile else {
            return MAX_PAYLOAD;
        };
        if self.chunk_size == 0 || now.saturating_sub(self.last_write) > profile.idle_reset_sec() {
            self.chunk_size = profile.next_chunk(0);
        }
        let mut limit = profile.chunk_limit(self.seq, self.chunk_size);
        if self.seq == 0 {
            limit = limit.min(profile.first_cap());
        }
        self.chunk_size = profile.next_chunk(self.chunk_size);
        self.last_write = now;
        limit.clamp(1, MAX_PAYLOAD)
    }

    fn payload_limit(&mut self) -> usize {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.payload_limit_at(now)
    }

    fn append_record(&mut self, output: &mut Vec<u8>, payload: &[u8]) -> Result<()> {
        self.ensure_initialized()?;
        let len =
            u16::try_from(payload.len()).map_err(|_| Error::PayloadTooLarge(payload.len()))?;
        let (mut prefix, mut padding) = (Vec::new(), Vec::new());
        if let Some(profile) = &self.profile {
            prefix.resize(profile.prefix_len(self.seq), 0);
            padding.resize(
                profile.padding_len(
                    self.seq,
                    payload.len(),
                    prefix.len(),
                    self.salt_prefix.len().saturating_sub(SALT_LEN),
                    self.salt_prefix.len(),
                ),
                0,
            );
            profile.fill_padding(self.seq, &mut prefix);
            profile.fill_padding(self.seq, &mut padding);
        }
        let [p0, p1] = (padding.len() as u16).to_be_bytes();
        let [l0, l1] = len.to_be_bytes();
        let mut header = vec![HEADER_VERSION, 0, 0, p0, p1, l0, l1];
        let mut body = payload.to_vec();
        if let Some(cipher) = &self.cipher {
            cipher
                .encrypt_in_place(Nonce::from_slice(&self.nonce), &prefix, &mut header)
                .map_err(|_| Error::Crypto)?;
            nonce_increment(&mut self.nonce);
            if !body.is_empty() {
                cipher
                    .encrypt_in_place(Nonce::from_slice(&self.nonce), &padding, &mut body)
                    .map_err(|_| Error::Crypto)?;
                nonce_increment(&mut self.nonce);
                if let Some(profile) = &self.profile {
                    profile.mix(self.seq, &mut padding, &mut body);
                }
            }
        }
        if !self.salt_prefix.is_empty() {
            output.extend_from_slice(&self.salt_prefix);
            self.salt_prefix.clear();
        }
        for part in [&prefix, &header, &padding, &body] {
            output.extend_from_slice(part);
        }
        self.seq = self.seq.wrapping_add(1);
        Ok(())
    }

    async fn record(&mut self, payload: &[u8]) -> Result<()> {
        let mut frame = Vec::new();
        self.append_record(&mut frame, payload)?;
        if let Err(error) = self.inner.write_all(&frame).await {
            self.failed = true;
            return Err(error.into());
        }
        if let Err(error) = self.inner.flush().await {
            self.failed = true;
            return Err(error.into());
        }
        Ok(())
    }

    async fn write_stream_all(&mut self, mut input: &[u8]) -> Result<()> {
        if input.is_empty() {
            return Ok(());
        }
        if self.failed {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe).into());
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut output = Vec::with_capacity(input.len() + 256);
        while !input.is_empty() {
            let limit = self.payload_limit_at(now);
            let len = limit.min(input.len());
            self.append_record(&mut output, &input[..len])?;
            input = &input[len..];
        }
        if let Err(error) = self.inner.write_all(&output).await {
            self.failed = true;
            return Err(error.into());
        }
        if let Err(error) = self.inner.flush().await {
            self.failed = true;
            return Err(error.into());
        }
        Ok(())
    }
}

impl<W: AsyncWrite + Unpin + Send> OutboundRecords for WireWriter<W> {
    async fn send_record(&mut self, payload: &[u8]) -> Result<()> {
        if self.failed {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe).into());
        }
        self.payload_limit();
        self.record(payload).await
    }

    async fn send_stream(&mut self, payload: &[u8]) -> Result<()> {
        self.write_stream_all(payload).await
    }

    async fn shutdown(&mut self) -> Result<()> {
        self.inner.shutdown().await?;
        Ok(())
    }
}
