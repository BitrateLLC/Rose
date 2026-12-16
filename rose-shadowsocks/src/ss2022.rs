use crate::crypto::{
    derive_ss2022_identity_subkey, derive_ss2022_session_subkey, increment_nonce_le, AeadCipher,
    AesBlockCipher, Method, xchacha_decrypt, xchacha_encrypt, AEAD_TAG_LEN, AES_BLOCK_LEN,
    NONCE_LEN, XCHACHA_NONCE_LEN,
};
use crate::replay::{SaltReplayFilter, SlidingWindow};
use crate::server::Ss2022UserStore;
use crate::{Destination, Error, Result};
use rose_core::address::{decode_socks5_destination, encode_socks5_destination};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

pub(crate) const HEADER_TYPE_CLIENT: u8 = 0;
pub(crate) const HEADER_TYPE_SERVER: u8 = 1;
pub(crate) const MAX_CHUNK_PAYLOAD: usize = 0xffff;
pub(crate) const MAX_PADDING_LEN: usize = 900;
const REQUEST_FIXED_PLAIN_LEN: usize = 1 + 8 + 2; // 11 bytes
const MAX_TIME_DIFF_SECS: u64 = 30;

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn verify_timestamp(epoch: u64) -> Result<()> {
    if now_unix_secs().abs_diff(epoch) > MAX_TIME_DIFF_SECS {
        return Err(Error::BadTimestamp);
    }
    Ok(())
}

pub(crate) struct AcceptedTcp {
    pub user_name: Option<String>,
    pub session_psk: Vec<u8>,
    pub client_salt: Vec<u8>,
    pub destination: Destination,
}

/// Performs the SIP022 Shadowsocks 2022 TCP server handshake (single-user or
/// AES multi-user EIH).
pub(crate) async fn accept_tcp<R: AsyncRead + Unpin>(
    mut reader: R,
    method: Method,
    master_psk: &[u8],
    users: Option<&Ss2022UserStore>,
    salt_filter: &SaltReplayFilter,
) -> Result<(AcceptedTcp, Ss2022StreamReader<R>)> {
    let salt_len = method.salt_len();
    let eih_len = if users.is_some() { AES_BLOCK_LEN } else { 0 };
    let fixed_cipher_len = REQUEST_FIXED_PLAIN_LEN + AEAD_TAG_LEN;
    let total_initial = salt_len + eih_len + fixed_cipher_len;

    let mut header_buf = vec![0u8; total_initial];
    reader.read_exact(&mut header_buf).await?;

    let client_salt = header_buf[..salt_len].to_vec();
    if !salt_filter.check(&client_salt) {
        return Err(Error::ReplayDetected);
    }

    let (user_name, session_psk) = if let Some(store) = users {
        let identity_subkey = derive_ss2022_identity_subkey(master_psk, &client_salt, method.key_len());
        let block = AesBlockCipher::new(&identity_subkey)?;
        let mut eih = [0u8; AES_BLOCK_LEN];
        eih.copy_from_slice(&header_buf[salt_len..salt_len + AES_BLOCK_LEN]);
        block.decrypt_block(&mut eih);
        store.lookup(&eih).ok_or(Error::AuthenticationFailed)?
    } else {
        (None, master_psk.to_vec())
    };

    let session_subkey = derive_ss2022_session_subkey(&session_psk, &client_salt, method.key_len());
    let cipher = AeadCipher::new(method, &session_subkey)?;
    let mut nonce = [0u8; NONCE_LEN];

    let mut fixed_plain = header_buf[salt_len + eih_len..].to_vec();
    cipher.decrypt_in_place(&nonce, &mut fixed_plain)?;
    increment_nonce_le(&mut nonce);

    if fixed_plain[0] != HEADER_TYPE_CLIENT {
        return Err(Error::BadHeaderType(fixed_plain[0]));
    }
    let epoch = u64::from_be_bytes(fixed_plain[1..9].try_into().unwrap());
    verify_timestamp(epoch)?;

    let var_len = u16::from_be_bytes([fixed_plain[9], fixed_plain[10]]) as usize;
    if var_len == 0 {
        return Err(Error::InvalidHeader);
    }

    let mut var_buf = vec![0u8; var_len + AEAD_TAG_LEN];
    reader.read_exact(&mut var_buf).await?;
    cipher.decrypt_in_place(&nonce, &mut var_buf)?;
    increment_nonce_le(&mut nonce);

    let (destination, rest) = decode_socks5_destination(&var_buf)?;
    if rest.len() < 2 {
        return Err(Error::InvalidHeader);
    }
    let padding_len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
    if padding_len > MAX_PADDING_LEN || rest.len() < 2 + padding_len {
        return Err(Error::InvalidHeader);
    }
    let early_data = rest[2 + padding_len..].to_vec();
    if padding_len == 0 && early_data.is_empty() {
        // SIP022 §3.1.4: request MUST include either padding or initial payload.
        return Err(Error::InvalidHeader);
    }

    // Only record client salt after full AEAD authentication & header validation.
    if !salt_filter.add_if_absent(&client_salt) {
        return Err(Error::ReplayDetected);
    }

    let stream_reader = Ss2022StreamReader::new(reader, cipher, nonce, early_data);
    Ok((
        AcceptedTcp {
            user_name,
            session_psk,
            client_salt,
            destination,
        },
        stream_reader,
    ))
}

enum ReadState {
    Length { buf: [u8; 2 + AEAD_TAG_LEN], pos: usize },
    Payload { buf: Vec<u8>, pos: usize },
}

pub(crate) struct Ss2022StreamReader<R: AsyncRead + Unpin> {
    inner: R,
    cipher: AeadCipher,
    nonce: [u8; NONCE_LEN],
    state: ReadState,
    plain: Vec<u8>,
    plain_pos: usize,
    eof: bool,
}

impl<R: AsyncRead + Unpin> Ss2022StreamReader<R> {
    pub(crate) fn new(
        inner: R,
        cipher: AeadCipher,
        nonce: [u8; NONCE_LEN],
        initial_plain: Vec<u8>,
    ) -> Self {
        Self {
            inner,
            cipher,
            nonce,
            state: ReadState::Length {
                buf: [0u8; 2 + AEAD_TAG_LEN],
                pos: 0,
            },
            plain: initial_plain,
            plain_pos: 0,
            eof: false,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Ss2022StreamReader<R> {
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
                    this.plain.clear();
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
                            }
                        }
                    }
                    let mut len_vec = buf.to_vec();
                    this.cipher
                        .decrypt_in_place(&this.nonce, &mut len_vec)
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "SS-2022 length decrypt failed")
                        })?;
                    increment_nonce_le(&mut this.nonce);

                    let payload_len = u16::from_be_bytes([len_vec[0], len_vec[1]]) as usize;
                    if payload_len == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "zero-length SS-2022 chunk",
                        )));
                    }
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
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "SS-2022 payload decrypt failed")
                        })?;
                    increment_nonce_le(&mut this.nonce);
                    this.plain = payload;
                    this.plain_pos = 0;
                }
            }
        }
    }
}

/// Lazily sends the SIP022 server response header (`server_salt + AEAD(fixed) +
/// AEAD(initial_payload)`) on first write, then standard AEAD chunks.
pub(crate) struct Ss2022StreamWriter<W: AsyncWrite + Unpin> {
    inner: W,
    method: Method,
    session_psk: Vec<u8>,
    client_salt: Vec<u8>,
    cipher: Option<AeadCipher>,
    nonce: [u8; NONCE_LEN],
    pending: Vec<u8>,
    pending_pos: usize,
}

impl<W: AsyncWrite + Unpin> Ss2022StreamWriter<W> {
    pub(crate) fn new(inner: W, method: Method, session_psk: Vec<u8>, client_salt: Vec<u8>) -> Self {
        Self {
            inner,
            method,
            session_psk,
            client_salt,
            cipher: None,
            nonce: [0u8; NONCE_LEN],
            pending: Vec::new(),
            pending_pos: 0,
        }
    }

    /// Queues the server salt, the fixed response header and the sealed first payload,
    /// and switches to the session cipher for the chunks that follow.
    fn queue_response_header(&mut self, first_payload: &[u8]) -> io::Result<()> {
        let mut server_salt = vec![0u8; self.method.salt_len()];
        getrandom::fill(&mut server_salt)
            .map_err(|_| io::Error::other("random generation failed"))?;
        let subkey =
            derive_ss2022_session_subkey(&self.session_psk, &server_salt, self.method.key_len());
        let cipher = AeadCipher::new(self.method, &subkey)
            .map_err(|_| io::Error::other("SS-2022 cipher init failed"))?;

        // Fixed response header: type(1) + timestamp(8) + client_salt + initial_len(2)
        let mut fixed = Vec::with_capacity(1 + 8 + self.client_salt.len() + 2 + AEAD_TAG_LEN);
        fixed.push(HEADER_TYPE_SERVER);
        fixed.extend_from_slice(&now_unix_secs().to_be_bytes());
        fixed.extend_from_slice(&self.client_salt);
        fixed.extend_from_slice(&(first_payload.len() as u16).to_be_bytes());
        cipher
            .encrypt_in_place(&self.nonce, &mut fixed)
            .map_err(|_| io::Error::other("SS-2022 response header encrypt failed"))?;
        increment_nonce_le(&mut self.nonce);

        self.pending.extend_from_slice(&server_salt);
        self.pending.extend_from_slice(&fixed);
        // A zero-length payload has no chunk of its own: Xray-core and sing-box go
        // straight on to the next length chunk, so a lone tag here would be read as one.
        if !first_payload.is_empty() {
            let mut sealed_payload = first_payload.to_vec();
            cipher
                .encrypt_in_place(&self.nonce, &mut sealed_payload)
                .map_err(|_| io::Error::other("SS-2022 initial payload encrypt failed"))?;
            increment_nonce_le(&mut self.nonce);
            self.pending.extend_from_slice(&sealed_payload);
        }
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

impl<W: AsyncWrite + Unpin> AsyncWrite for Ss2022StreamWriter<W> {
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

        let chunk = &buf[..buf.len().min(MAX_CHUNK_PAYLOAD)];

        if let Some(cipher) = this.cipher.as_ref() {
            let mut len_buf = (chunk.len() as u16).to_be_bytes().to_vec();
            cipher
                .encrypt_in_place(&this.nonce, &mut len_buf)
                .map_err(|_| io::Error::other("SS-2022 length encrypt failed"))?;
            increment_nonce_le(&mut this.nonce);

            let mut body_buf = chunk.to_vec();
            cipher
                .encrypt_in_place(&this.nonce, &mut body_buf)
                .map_err(|_| io::Error::other("SS-2022 payload encrypt failed"))?;
            increment_nonce_le(&mut this.nonce);

            this.pending.extend_from_slice(&len_buf);
            this.pending.extend_from_slice(&body_buf);
        } else {
            this.queue_response_header(chunk)?;
        }

        let _ = this.poll_drain_pending(cx)?;
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.poll_drain_pending(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // A target that closed without sending anything still owes the client its
        // response header (with an empty initial payload), as Xray-core sends on Close.
        if this.cipher.is_none() {
            this.queue_response_header(&[])?;
        }
        if this.poll_drain_pending(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// ============================================================================
// Shadowsocks 2022 UDP Packet Codec (AES-GCM single/multi-user & XChaCha20)
// ============================================================================

pub(crate) struct DecodedUdpPacket {
    pub session_id: u64,
    pub packet_id: u64,
    pub user_name: Option<String>,
    pub user_psk: Vec<u8>,
    pub destination: Destination,
    pub payload: Vec<u8>,
}

/// Decodes and authenticates a client SS-2022 UDP packet.
///
/// `check_replay` MUST be a read-only check that does NOT allocate or insert
/// session state (preventing unauthenticated OOM DoS). Only after this function
/// returns `Ok(decoded)` should the caller create/commit the session and mark
/// `decoded.packet_id` in the session's [`SlidingWindow`].
pub(crate) fn decode_client_udp_packet<F>(
    method: Method,
    master_psk: &[u8],
    master_block: Option<&AesBlockCipher>,
    users: Option<&Ss2022UserStore>,
    packet: &[u8],
    check_replay: F,
) -> Result<DecodedUdpPacket>
where
    F: FnOnce(u64, u64) -> bool,
{
    if method.is_chacha() {
        if packet.len() < XCHACHA_NONCE_LEN + 16 + 1 + 8 + 2 + AEAD_TAG_LEN {
            return Err(Error::InvalidPacket);
        }
        let nonce: [u8; XCHACHA_NONCE_LEN] = packet[..XCHACHA_NONCE_LEN].try_into().unwrap();
        let mut plain = packet[XCHACHA_NONCE_LEN..].to_vec();
        xchacha_decrypt(master_psk, &nonce, &mut plain)?;
        if plain.len() < 16 + 1 + 8 + 2 {
            return Err(Error::InvalidPacket);
        }
        let session_id = u64::from_be_bytes(plain[0..8].try_into().unwrap());
        let packet_id = u64::from_be_bytes(plain[8..16].try_into().unwrap());
        if !check_replay(session_id, packet_id) {
            return Err(Error::ReplayDetected);
        }
        let (destination, payload) = parse_udp_body(&plain[16..])?;
        return Ok(DecodedUdpPacket {
            session_id,
            packet_id,
            user_name: None,
            user_psk: master_psk.to_vec(),
            destination,
            payload,
        });
    }

    // AES-128-GCM / AES-256-GCM (single-user or multi-user EIH)
    let eih_len = if users.is_some() { AES_BLOCK_LEN } else { 0 };
    if packet.len() < AES_BLOCK_LEN + eih_len + 1 + 8 + 2 + AEAD_TAG_LEN {
        return Err(Error::InvalidPacket);
    }
    let block = master_block.ok_or(Error::Crypto)?;
    let mut raw_header = [0u8; AES_BLOCK_LEN];
    raw_header.copy_from_slice(&packet[..AES_BLOCK_LEN]);
    block.decrypt_block(&mut raw_header);

    let session_id = u64::from_be_bytes(raw_header[0..8].try_into().unwrap());
    let packet_id = u64::from_be_bytes(raw_header[8..16].try_into().unwrap());
    if !check_replay(session_id, packet_id) {
        return Err(Error::ReplayDetected);
    }

    let (user_name, user_psk) = if let Some(store) = users {
        let mut eih = [0u8; AES_BLOCK_LEN];
        eih.copy_from_slice(&packet[AES_BLOCK_LEN..AES_BLOCK_LEN * 2]);
        block.decrypt_block(&mut eih);
        for i in 0..AES_BLOCK_LEN {
            eih[i] ^= raw_header[i];
        }
        store.lookup(&eih).ok_or(Error::AuthenticationFailed)?
    } else {
        (None, master_psk.to_vec())
    };

    let body_key = derive_ss2022_session_subkey(&user_psk, &raw_header[..8], method.key_len());
    let body_aead = AeadCipher::new(method, &body_key)?;
    let body_nonce: [u8; NONCE_LEN] = raw_header[4..16].try_into().unwrap();
    let mut body_plain = packet[AES_BLOCK_LEN + eih_len..].to_vec();
    body_aead.decrypt_in_place(&body_nonce, &mut body_plain)?;

    let (destination, payload) = parse_udp_body(&body_plain)?;

    Ok(DecodedUdpPacket {
        session_id,
        packet_id,
        user_name,
        user_psk,
        destination,
        payload,
    })
}

fn parse_udp_body(body: &[u8]) -> Result<(Destination, Vec<u8>)> {
    if body.len() < 1 + 8 + 2 {
        return Err(Error::InvalidPacket);
    }
    if body[0] != HEADER_TYPE_CLIENT {
        return Err(Error::BadHeaderType(body[0]));
    }
    let epoch = u64::from_be_bytes(body[1..9].try_into().unwrap());
    verify_timestamp(epoch)?;
    let padding_len = u16::from_be_bytes([body[9], body[10]]) as usize;
    if padding_len > MAX_PADDING_LEN || body.len() < 11 + padding_len {
        return Err(Error::InvalidPacket);
    }
    let (dest, rest) = decode_socks5_destination(&body[11 + padding_len..])?;
    Ok((dest, rest.to_vec()))
}

/// Per-session SS-2022 UDP state: replay window, locked user PSK, and cached
/// server-side AES header block + AEAD body cipher (avoiding per-packet KDF).
pub(crate) struct Ss2022UdpSessionState {
    pub window: SlidingWindow,
    pub locked_user_psk: Vec<u8>,
    server_session_id: u64,
    next_server_packet_id: u64,
    cached_aes_block: Option<AesBlockCipher>,
    cached_aes_aead: Option<AeadCipher>,
}

impl Ss2022UdpSessionState {
    pub(crate) fn new(method: Method, user_psk: Vec<u8>) -> Result<Self> {
        let mut sid = [0u8; 8];
        let mut server_session_id = 0u64;
        while server_session_id == 0 {
            getrandom::fill(&mut sid).map_err(|_| Error::Crypto)?;
            server_session_id = u64::from_be_bytes(sid);
        }
        let (cached_aes_block, cached_aes_aead) = if method.is_chacha() {
            (None, None)
        } else {
            let block = AesBlockCipher::new(&user_psk)?;
            let body_key = derive_ss2022_session_subkey(&user_psk, &sid, method.key_len());
            let aead = AeadCipher::new(method, &body_key)?;
            (Some(block), Some(aead))
        };
        Ok(Self {
            window: SlidingWindow::default(),
            locked_user_psk: user_psk,
            server_session_id,
            next_server_packet_id: 0,
            cached_aes_block,
            cached_aes_aead,
        })
    }

    pub(crate) fn encode_server_packet(
        &mut self,
        method: Method,
        client_session_id: u64,
        source: &Destination,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        let server_session_id = self.server_session_id;
        let server_packet_id = self.next_server_packet_id;
        self.next_server_packet_id = self.next_server_packet_id.wrapping_add(1);
        let now = now_unix_secs();

        if method.is_chacha() {
            let mut nonce = [0u8; XCHACHA_NONCE_LEN];
            getrandom::fill(&mut nonce).map_err(|_| Error::Crypto)?;

            let mut plain =
                Vec::with_capacity(16 + 1 + 8 + 8 + 2 + 32 + payload.len() + AEAD_TAG_LEN);
            plain.extend_from_slice(&server_session_id.to_be_bytes());
            plain.extend_from_slice(&server_packet_id.to_be_bytes());
            plain.push(HEADER_TYPE_SERVER);
            plain.extend_from_slice(&now.to_be_bytes());
            plain.extend_from_slice(&client_session_id.to_be_bytes());
            plain.extend_from_slice(&0u16.to_be_bytes());
            encode_socks5_destination(source, &mut plain)?;
            plain.extend_from_slice(payload);
            xchacha_encrypt(&self.locked_user_psk, &nonce, &mut plain)?;

            let mut out = Vec::with_capacity(XCHACHA_NONCE_LEN + plain.len());
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&plain);
            return Ok(out);
        }

        let mut raw_header = [0u8; AES_BLOCK_LEN];
        raw_header[..8].copy_from_slice(&server_session_id.to_be_bytes());
        raw_header[8..16].copy_from_slice(&server_packet_id.to_be_bytes());

        let mut encrypted_header = raw_header;
        self.cached_aes_block
            .as_ref()
            .ok_or(Error::Crypto)?
            .encrypt_block(&mut encrypted_header);

        let body_nonce: [u8; NONCE_LEN] = raw_header[4..16].try_into().unwrap();
        let mut body = Vec::with_capacity(1 + 8 + 8 + 2 + 32 + payload.len() + AEAD_TAG_LEN);
        body.push(HEADER_TYPE_SERVER);
        body.extend_from_slice(&now.to_be_bytes());
        body.extend_from_slice(&client_session_id.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        encode_socks5_destination(source, &mut body)?;
        body.extend_from_slice(payload);
        self.cached_aes_aead
            .as_ref()
            .ok_or(Error::Crypto)?
            .encrypt_in_place(&body_nonce, &mut body)?;

        let mut out = Vec::with_capacity(AES_BLOCK_LEN + body.len());
        out.extend_from_slice(&encrypted_header);
        out.extend_from_slice(&body);
        Ok(out)
    }
}

#[cfg(test)]
#[path = "../tests/unit/ss2022.rs"]
mod tests;
