use crate::crypto::{
    derive_aead_subkey, increment_nonce_le, AeadCipher, Method, AEAD_TAG_LEN, NONCE_LEN,
};
use crate::replay::SaltReplayFilter;
use crate::{Destination, Error, Result};
use rose_core::address::{
    decode_socks5_destination, encode_socks5_destination, read_socks5_destination,
};
use rose_core::BehaviorSeedDrainer;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

pub(crate) const MAX_CHUNK_PAYLOAD: usize = 0x3fff;
/// Most plaintext framed by one `poll_write`.
const MAX_WRITE: usize = 64 * 1024;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct ClassicAeadUser {
    pub name: Option<String>,
    pub master_key: Vec<u8>,
}

pub(crate) struct AcceptedAeadTcp {
    pub destination: Destination,
    pub user_name: Option<String>,
    pub master_key: Vec<u8>,
}

/// Reads a classic Shadowsocks AEAD (SIP004) TCP handshake (single-user or
/// multi-user trial-decrypt): `salt + AEAD-chunked(SOCKS5_Addr + early_data)`.
pub(crate) async fn accept_tcp<R: AsyncRead + Unpin>(
    mut reader: R,
    method: Method,
    candidates: &[ClassicAeadUser],
    salt_filter: &SaltReplayFilter,
    behavior_seed: Option<u64>,
    drain_timeout: Option<Duration>,
) -> Result<(AcceptedAeadTcp, AeadStreamReader<R>)> {
    let salt_len = method.salt_len();
    let mut salt = vec![0u8; salt_len];
    reader.read_exact(&mut salt).await?;
    if !salt_filter.check(&salt) {
        if let Some(seed) = behavior_seed {
            let mut drainer = BehaviorSeedDrainer::new(seed);
            drainer.acknowledge(salt_len);
            drainer.drain(&mut reader, drain_timeout).await;
        }
        return Err(Error::ReplayDetected);
    }

    let mut enc_len = [0u8; 2 + AEAD_TAG_LEN];
    reader.read_exact(&mut enc_len).await?;

    let mut matched: Option<(Option<String>, Vec<u8>, AeadCipher, usize)> = None;
    let zero_nonce = [0u8; NONCE_LEN];
    for user in candidates {
        let subkey = derive_aead_subkey(&user.master_key, &salt, method.key_len());
        let cipher = AeadCipher::new(method, &subkey)?;
        let mut trial = enc_len.to_vec();
        if cipher.decrypt_in_place(&zero_nonce, &mut trial).is_ok() {
            let raw_len = u16::from_be_bytes([trial[0], trial[1]]) as usize;
            if (1..=MAX_CHUNK_PAYLOAD).contains(&raw_len) {
                matched = Some((user.name.clone(), user.master_key.clone(), cipher, raw_len));
                break;
            }
        }
    }

    let Some((user_name, master_key, cipher, first_payload_len)) = matched else {
        if let Some(seed) = behavior_seed {
            let mut drainer = BehaviorSeedDrainer::new(seed);
            drainer.acknowledge(salt_len + enc_len.len());
            drainer.drain(&mut reader, drain_timeout).await;
        }
        return Err(Error::Crypto);
    };

    let mut nonce = [0u8; NONCE_LEN];
    increment_nonce_le(&mut nonce);
    let mut stream_reader =
        AeadStreamReader::from_first_length(reader, cipher, nonce, first_payload_len);

    // Authenticate and parse the first AEAD chunk before recording the salt.
    let destination = match read_socks5_destination(&mut stream_reader).await {
        Ok(dest) => dest,
        Err(err) => {
            if let Some(seed) = behavior_seed {
                let mut drainer = BehaviorSeedDrainer::new(seed);
                drainer.acknowledge(salt_len + enc_len.len() + stream_reader.bytes_read);
                drainer.drain(&mut stream_reader.inner, drain_timeout).await;
            }
            return Err(err.into());
        }
    };
    if !salt_filter.add_if_absent(&salt) {
        if let Some(seed) = behavior_seed {
            let mut drainer = BehaviorSeedDrainer::new(seed);
            drainer.acknowledge(salt_len + enc_len.len() + stream_reader.bytes_read);
            drainer.drain(&mut stream_reader.inner, drain_timeout).await;
        }
        return Err(Error::ReplayDetected);
    }
    Ok((
        AcceptedAeadTcp {
            destination,
            user_name,
            master_key,
        },
        stream_reader,
    ))
}

enum ReadState {
    Length { buf: [u8; 2 + AEAD_TAG_LEN], pos: usize },
    Payload { buf: Vec<u8>, pos: usize },
}

pub(crate) struct AeadStreamReader<R: AsyncRead + Unpin> {
    inner: R,
    cipher: AeadCipher,
    nonce: [u8; NONCE_LEN],
    state: ReadState,
    plain: Vec<u8>,
    plain_pos: usize,
    bytes_read: usize,
    eof: bool,
}

impl<R: AsyncRead + Unpin> AeadStreamReader<R> {
    #[cfg(test)]
    pub(crate) fn new(inner: R, cipher: AeadCipher) -> Self {
        Self {
            inner,
            cipher,
            nonce: [0u8; NONCE_LEN],
            state: ReadState::Length {
                buf: [0u8; 2 + AEAD_TAG_LEN],
                pos: 0,
            },
            plain: Vec::new(),
            plain_pos: 0,
            bytes_read: 0,
            eof: false,
        }
    }

    pub(crate) fn from_first_length(
        inner: R,
        cipher: AeadCipher,
        nonce: [u8; NONCE_LEN],
        first_payload_len: usize,
    ) -> Self {
        Self {
            inner,
            cipher,
            nonce,
            state: ReadState::Payload {
                buf: vec![0u8; first_payload_len + AEAD_TAG_LEN],
                pos: 0,
            },
            plain: Vec::new(),
            plain_pos: 0,
            bytes_read: 0,
            eof: false,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for AeadStreamReader<R> {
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
            if this.plain_pos < this.plain.len() {
                let n = (this.plain.len() - this.plain_pos).min(out.remaining());
                out.put_slice(&this.plain[this.plain_pos..this.plain_pos + n]);
                this.plain_pos += n;
                if this.plain_pos == this.plain.len() {
                    // The next chunk brings its own buffer, so an idle connection keeps none.
                    this.plain = Vec::new();
                    this.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }

            match &mut this.state {
                ReadState::Length { buf, pos } => {
                    while *pos < buf.len() {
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
                                this.bytes_read = this.bytes_read.saturating_add(n);
                            }
                        }
                    }
                    let mut len_vec = buf.to_vec();
                    this.cipher
                        .decrypt_in_place(&this.nonce, &mut len_vec)
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "AEAD length decrypt failed"))?;
                    increment_nonce_le(&mut this.nonce);

                    let raw_len = u16::from_be_bytes([len_vec[0], len_vec[1]]) as usize;
                    if raw_len == 0 || raw_len > MAX_CHUNK_PAYLOAD {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid AEAD chunk length (must be 1..=0x3fff)",
                        )));
                    }
                    let payload_len = raw_len;
                    this.state = ReadState::Payload {
                        buf: vec![0u8; payload_len + AEAD_TAG_LEN],
                        pos: 0,
                    };
                }
                ReadState::Payload { buf, pos } => {
                    while *pos < buf.len() {
                        let mut rb = ReadBuf::new(&mut buf[*pos..]);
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
                                this.bytes_read = this.bytes_read.saturating_add(n);
                            }
                        }
                    }
                    let mut payload = std::mem::take(buf);
                    this.state = ReadState::Length {
                        buf: [0u8; 2 + AEAD_TAG_LEN],
                        pos: 0,
                    };
                    this.cipher
                        .decrypt_in_place(&this.nonce, &mut payload)
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "AEAD payload decrypt failed"))?;
                    increment_nonce_le(&mut this.nonce);
                    this.plain = payload;
                    this.plain_pos = 0;
                }
            }
        }
    }
}

/// Lazily initializes server salt + AEAD cipher on first write and encrypts
/// payload chunks (`AEAD(len) + AEAD(payload)`).
pub(crate) struct AeadStreamWriter<W: AsyncWrite + Unpin> {
    inner: W,
    method: Method,
    master_key: Vec<u8>,
    cipher: Option<AeadCipher>,
    nonce: [u8; NONCE_LEN],
    pending: Vec<u8>,
    pending_pos: usize,
}

impl<W: AsyncWrite + Unpin> AeadStreamWriter<W> {
    pub(crate) fn new(inner: W, method: Method, master_key: Vec<u8>) -> Self {
        Self {
            inner,
            method,
            master_key,
            cipher: None,
            nonce: [0u8; NONCE_LEN],
            pending: Vec::new(),
            pending_pos: 0,
        }
    }

    fn ensure_initialized(&mut self) -> io::Result<()> {
        if self.cipher.is_some() {
            return Ok(());
        }
        let mut salt = vec![0u8; self.method.salt_len()];
        getrandom::fill(&mut salt).map_err(|_| io::Error::other("random generation failed"))?;
        let subkey = derive_aead_subkey(&self.master_key, &salt, self.method.key_len());
        let cipher = AeadCipher::new(self.method, &subkey)
            .map_err(|_| io::Error::other("AEAD cipher init failed"))?;
        self.pending.extend_from_slice(&salt);
        self.cipher = Some(cipher);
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
                Poll::Ready(Ok(n)) => self.pending_pos += n,
            }
        }
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for AeadStreamWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.poll_drain_pending(cx)?.is_pending() {
            return Poll::Pending;
        }
        this.ensure_initialized()?;

        // Several chunks go out in one write.
        let accepted = buf.len().min(MAX_WRITE);
        let cipher = this.cipher.as_ref().expect("initialized");
        for chunk in buf[..accepted].chunks(MAX_CHUNK_PAYLOAD) {
            let len = (chunk.len() as u16).to_be_bytes();
            cipher
                .seal_into(&this.nonce, &len, &mut this.pending)
                .map_err(|_| io::Error::other("AEAD length encrypt failed"))?;
            increment_nonce_le(&mut this.nonce);

            cipher
                .seal_into(&this.nonce, chunk, &mut this.pending)
                .map_err(|_| io::Error::other("AEAD payload encrypt failed"))?;
            increment_nonce_le(&mut this.nonce);
        }

        let _ = this.poll_drain_pending(cx)?;
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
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
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Decodes one classic Shadowsocks AEAD UDP packet (`salt + AEAD(SOCKS5_Addr + payload)`).
#[cfg(test)]
pub(crate) fn decode_udp_packet(
    method: Method,
    master_key: &[u8],
    packet: &[u8],
) -> Result<(Destination, Vec<u8>)> {
    let salt_len = method.salt_len();
    if packet.len() <= salt_len + AEAD_TAG_LEN {
        return Err(Error::InvalidPacket);
    }
    let salt = &packet[..salt_len];
    let subkey = derive_aead_subkey(master_key, salt, method.key_len());
    let cipher = AeadCipher::new(method, &subkey)?;
    let mut body = packet[salt_len..].to_vec();
    cipher.decrypt_in_place(&[0u8; NONCE_LEN], &mut body)?;
    let (dest, rest) = decode_socks5_destination(&body)?;
    Ok((dest, rest.to_vec()))
}

/// `(destination, payload, matched user name, matched user master key)`.
pub(crate) type DecodedClassicPacket = (Destination, Vec<u8>, Option<String>, Vec<u8>);

/// Decodes one classic Shadowsocks AEAD UDP packet (`salt + AEAD(SOCKS5_Addr + payload)`)
/// using an optional cached per-peer key hint followed by trial decryption across `candidates`.
pub(crate) fn decode_udp_packet_multi(
    method: Method,
    candidates: &[ClassicAeadUser],
    hint: Option<&ClassicAeadUser>,
    packet: &[u8],
) -> Result<DecodedClassicPacket> {
    let salt_len = method.salt_len();
    if packet.len() <= salt_len + AEAD_TAG_LEN {
        return Err(Error::InvalidPacket);
    }
    let salt = &packet[..salt_len];

    // Only trust the cached hint if its master_key is still present in the live
    // `candidates` snapshot (prevents revoked users from bypassing `update_users`),
    // and always use the latest candidate `name`.
    let active_hint = hint.and_then(|h| candidates.iter().find(|u| u.master_key == h.master_key));

    if let Some(h) = active_hint {
        let subkey = derive_aead_subkey(&h.master_key, salt, method.key_len());
        if let Ok(cipher) = AeadCipher::new(method, &subkey) {
            let mut body = packet[salt_len..].to_vec();
            if cipher.decrypt_in_place(&[0u8; NONCE_LEN], &mut body).is_ok()
                && let Ok((dest, rest)) = decode_socks5_destination(&body)
            {
                return Ok((dest, rest.to_vec(), h.name.clone(), h.master_key.clone()));
            }
        }
    }

    for user in candidates {
        if let Some(h) = active_hint
            && h.master_key == user.master_key
        {
            continue;
        }
        let subkey = derive_aead_subkey(&user.master_key, salt, method.key_len());
        let cipher = AeadCipher::new(method, &subkey)?;
        let mut body = packet[salt_len..].to_vec();
        if cipher.decrypt_in_place(&[0u8; NONCE_LEN], &mut body).is_ok() {
            let (dest, rest) = decode_socks5_destination(&body)?;
            return Ok((
                dest,
                rest.to_vec(),
                user.name.clone(),
                user.master_key.clone(),
            ));
        }
    }
    Err(Error::Crypto)
}

/// Encodes one classic Shadowsocks AEAD UDP packet (`salt + AEAD(SOCKS5_Addr + payload)`).
pub(crate) fn encode_udp_packet(
    method: Method,
    master_key: &[u8],
    source: &Destination,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let salt_len = method.salt_len();
    let mut salt = vec![0u8; salt_len];
    getrandom::fill(&mut salt).map_err(|_| Error::Crypto)?;
    let subkey = derive_aead_subkey(master_key, &salt, method.key_len());
    let cipher = AeadCipher::new(method, &subkey)?;

    let mut plain = Vec::with_capacity(32 + payload.len());
    encode_socks5_destination(source, &mut plain)?;
    plain.extend_from_slice(payload);
    cipher.encrypt_in_place(&[0u8; NONCE_LEN], &mut plain)?;

    let mut out = Vec::with_capacity(salt_len + plain.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&plain);
    Ok(out)
}

#[cfg(test)]
#[path = "../tests/unit/aead.rs"]
mod tests;
