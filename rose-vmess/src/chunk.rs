use crate::crypto::{derive_chacha20_key, kdf16, Shake128, KDF_SALT_AUTH_LEN};
use crate::protocol::{
    Security, OPTION_AUTHENTICATED_LENGTH, OPTION_CHUNK_MASKING, OPTION_CHUNK_STREAM,
    OPTION_GLOBAL_PADDING,
};
use crate::{Error, Result};
use rose_core::aes_gcm::aead::{AeadInPlace, KeyInit};
use rose_core::aes_gcm::{Aes128Gcm, Nonce as AesNonce};
use rose_core::chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use rose_core::udp::{PacketReader, PacketWriter};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

#[cfg(test)]
#[path = "../tests/unit/chunk.rs"]
mod tests;

const MAX_WRITE_CHUNK_PLAIN: usize = 8192;
/// Most plaintext framed by one `poll_write`.
const MAX_WRITE: usize = 64 * 1024;
const MAX_READ_CHUNK_WIRE: usize = 32 * 1024;
const AEAD_TAG_LEN: usize = 16;

enum BodyCipher {
    None,
    Aes128Gcm {
        cipher: Box<Aes128Gcm>,
        iv: [u8; 16],
        count: u16,
    },
    ChaCha20Poly1305 {
        cipher: Box<ChaCha20Poly1305>,
        iv: [u8; 16],
        count: u16,
    },
}

impl BodyCipher {
    fn new(security: Security, key: &[u8; 16], iv: [u8; 16]) -> Result<Self> {
        match security {
            Security::Aes128Gcm => {
                let cipher = Aes128Gcm::new_from_slice(key).map_err(|_| Error::Crypto)?;
                Ok(Self::Aes128Gcm {
                    cipher: Box::new(cipher),
                    iv,
                    count: 0,
                })
            }
            Security::ChaCha20Poly1305 => {
                let chacha_key = derive_chacha20_key(key);
                let cipher =
                    ChaCha20Poly1305::new_from_slice(&chacha_key).map_err(|_| Error::Crypto)?;
                Ok(Self::ChaCha20Poly1305 {
                    cipher: Box::new(cipher),
                    iv,
                    count: 0,
                })
            }
            Security::None | Security::Zero => Ok(Self::None),
        }
    }

    fn overhead(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Aes128Gcm { .. } | Self::ChaCha20Poly1305 { .. } => AEAD_TAG_LEN,
        }
    }

    /// Seals `out[start..]` where it is and appends the tag.
    fn seal_tail(&mut self, out: &mut Vec<u8>, start: usize) -> Result<()> {
        let sealed = match self {
            Self::None => return Ok(()),
            Self::Aes128Gcm { cipher, iv, count } => {
                let nonce = make_vmess_nonce(*count, iv);
                *count = count.wrapping_add(1);
                cipher.encrypt_in_place_detached(
                    AesNonce::from_slice(&nonce),
                    &[],
                    &mut out[start..],
                )
            }
            Self::ChaCha20Poly1305 { cipher, iv, count } => {
                let nonce = make_vmess_nonce(*count, iv);
                *count = count.wrapping_add(1);
                cipher.encrypt_in_place_detached(
                    ChaChaNonce::from_slice(&nonce),
                    &[],
                    &mut out[start..],
                )
            }
        };
        let Ok(tag) = sealed else {
            // Never leave plaintext behind in the send buffer.
            out.truncate(start);
            return Err(Error::Crypto);
        };
        out.extend_from_slice(&tag);
        Ok(())
    }

    fn decrypt_in_place(&mut self, buf: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::None => Ok(()),
            Self::Aes128Gcm { cipher, iv, count } => {
                let nonce = make_vmess_nonce(*count, iv);
                *count = count.wrapping_add(1);
                cipher
                    .decrypt_in_place(AesNonce::from_slice(&nonce), &[], buf)
                    .map_err(|_| Error::InvalidChunk)
            }
            Self::ChaCha20Poly1305 { cipher, iv, count } => {
                let nonce = make_vmess_nonce(*count, iv);
                *count = count.wrapping_add(1);
                cipher
                    .decrypt_in_place(ChaChaNonce::from_slice(&nonce), &[], buf)
                    .map_err(|_| Error::InvalidChunk)
            }
        }
    }
}

enum SizeCodec {
    Plain,
    Shake {
        shake: Shake128,
        global_padding: bool,
    },
    AuthenticatedLength {
        cipher: LengthAead,
        iv: [u8; 16],
        count: u16,
        shake: Option<Shake128>,
    },
}

/// AEAD protecting chunk lengths under `OPTION_AUTHENTICATED_LENGTH`: same algorithm
/// as the body (ChaCha20-Poly1305 uses the derived 32-byte key), per Xray-core.
enum LengthAead {
    Aes(Box<Aes128Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
}

impl LengthAead {
    fn encrypt_in_place(&self, nonce: &[u8; 12], block: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Aes(c) => c.encrypt_in_place(AesNonce::from_slice(nonce), &[], block),
            Self::ChaCha(c) => c.encrypt_in_place(ChaChaNonce::from_slice(nonce), &[], block),
        }
        .map_err(|_| Error::Crypto)
    }

    fn decrypt_in_place(&self, nonce: &[u8; 12], block: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Aes(c) => c.decrypt_in_place(AesNonce::from_slice(nonce), &[], block),
            Self::ChaCha(c) => c.decrypt_in_place(ChaChaNonce::from_slice(nonce), &[], block),
        }
        .map_err(|_| Error::InvalidChunk)
    }
}

/// Whether the body is framed as chunks. AEAD security always is: Xray-core reads
/// AES-128-GCM and ChaCha20-Poly1305 bodies as authenticated chunks whether or not
/// the deprecated ChunkStream option is set, and a body that claims AEAD must never
/// be relayed as plaintext. `none` follows the option; `zero` is never chunked.
fn body_is_chunked(security: Security, options: u8) -> bool {
    match security {
        Security::Aes128Gcm | Security::ChaCha20Poly1305 => true,
        Security::None => (options & OPTION_CHUNK_STREAM) != 0,
        Security::Zero => false,
    }
}

impl SizeCodec {
    /// `length_key` / `length_iv` key the authenticated-length AEAD. Per Xray-core both
    /// directions derive it from the REQUEST body key/IV; `shake_iv` (masking / padding)
    /// is the direction's own body IV.
    fn new(
        security: Security,
        options: u8,
        length_key: &[u8; 16],
        length_iv: [u8; 16],
        shake_iv: [u8; 16],
    ) -> Result<Self> {
        let is_aead = matches!(security, Security::Aes128Gcm | Security::ChaCha20Poly1305);
        // Xray uses a plain ChunkStream (no padding) for `none`; clients never pair
        // GlobalPadding with it, and honoring it would desynchronize the SHAKE stream.
        let global_padding = is_aead && (options & OPTION_GLOBAL_PADDING) != 0;
        // Padding lengths come from a SHAKE stream. With neither masking nor an
        // authenticated length there is none, and ignoring the padding would desync
        // the stream; reject it as Xray-core does.
        if global_padding
            && (options & (OPTION_CHUNK_MASKING | OPTION_AUTHENTICATED_LENGTH)) == 0
        {
            return Err(Error::InvalidHeader);
        }

        if is_aead && (options & OPTION_AUTHENTICATED_LENGTH) != 0 {
            let auth_len_key = kdf16(length_key, &[KDF_SALT_AUTH_LEN]);
            let cipher = if security == Security::ChaCha20Poly1305 {
                LengthAead::ChaCha(Box::new(
                    ChaCha20Poly1305::new_from_slice(&derive_chacha20_key(&auth_len_key))
                        .map_err(|_| Error::Crypto)?,
                ))
            } else {
                LengthAead::Aes(Box::new(
                    Aes128Gcm::new_from_slice(&auth_len_key).map_err(|_| Error::Crypto)?,
                ))
            };
            let shake = if global_padding {
                Some(Shake128::new(&shake_iv))
            } else {
                None
            };
            Ok(Self::AuthenticatedLength {
                cipher,
                iv: length_iv,
                count: 0,
                shake,
            })
        } else if (options & OPTION_CHUNK_MASKING) != 0 {
            Ok(Self::Shake {
                shake: Shake128::new(&shake_iv),
                global_padding,
            })
        } else {
            Ok(Self::Plain)
        }
    }

    fn size_wire_len(&self) -> usize {
        match self {
            Self::Plain | Self::Shake { .. } => 2,
            Self::AuthenticatedLength { .. } => 18,
        }
    }

    fn next_padding_len(&mut self) -> usize {
        match self {
            Self::Plain => 0,
            Self::Shake {
                shake,
                global_padding,
            } => {
                if *global_padding {
                    (shake.next_u16() % 64) as usize
                } else {
                    0
                }
            }
            Self::AuthenticatedLength { shake, .. } => match shake {
                Some(s) => (s.next_u16() % 64) as usize,
                None => 0,
            },
        }
    }

    fn encode_size(&mut self, total_chunk_len: u16, out: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Plain => {
                out.extend_from_slice(&total_chunk_len.to_be_bytes());
                Ok(())
            }
            Self::Shake { shake, .. } => {
                let mask = shake.next_u16();
                out.extend_from_slice(&(total_chunk_len ^ mask).to_be_bytes());
                Ok(())
            }
            Self::AuthenticatedLength {
                cipher, iv, count, ..
            } => {
                let adjusted = total_chunk_len
                    .checked_sub(AEAD_TAG_LEN as u16)
                    .ok_or(Error::InvalidChunk)?;
                let nonce = make_vmess_nonce(*count, iv);
                *count = count.wrapping_add(1);
                let mut block = adjusted.to_be_bytes().to_vec();
                cipher.encrypt_in_place(&nonce, &mut block)?;
                out.extend_from_slice(&block);
                Ok(())
            }
        }
    }

    fn decode_size(&mut self, raw: &[u8]) -> Result<usize> {
        match self {
            Self::Plain => Ok(u16::from_be_bytes([raw[0], raw[1]]) as usize),
            Self::Shake { shake, .. } => {
                let mask = shake.next_u16();
                Ok((u16::from_be_bytes([raw[0], raw[1]]) ^ mask) as usize)
            }
            Self::AuthenticatedLength {
                cipher, iv, count, ..
            } => {
                let nonce = make_vmess_nonce(*count, iv);
                *count = count.wrapping_add(1);
                let mut block = raw.to_vec();
                cipher.decrypt_in_place(&nonce, &mut block)?;
                if block.len() != 2 {
                    return Err(Error::InvalidChunk);
                }
                Ok(u16::from_be_bytes([block[0], block[1]]) as usize + AEAD_TAG_LEN)
            }
        }
    }
}

fn make_vmess_nonce(count: u16, iv: &[u8; 16]) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..2].copy_from_slice(&count.to_be_bytes());
    nonce[2..12].copy_from_slice(&iv[2..12]);
    nonce
}

enum ReadChunkState {
    Idle,
    ReadingSize {
        buf: [u8; 18],
        needed: usize,
        pos: usize,
        padding_len: usize,
    },
    ReadingBody {
        buf: Vec<u8>,
        pos: usize,
        cipher_len: usize,
        is_eof_marker: bool,
    },
}

/// Async VMess chunk reader implementing both [`PacketReader`] (for UDP /
/// `packetaddr`) and [`AsyncRead`] (for TCP / `XUDP`).
pub(crate) struct ChunkReader<R: AsyncRead + Unpin> {
    inner: R,
    chunked: bool,
    size_codec: SizeCodec,
    cipher: BodyCipher,
    state: ReadChunkState,
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl<R: AsyncRead + Unpin> ChunkReader<R> {
    pub fn new(
        inner: R,
        security: Security,
        options: u8,
        body_key: &[u8; 16],
        body_iv: [u8; 16],
    ) -> Result<Self> {
        Self::with_length_key(inner, security, options, body_key, body_iv, body_key, body_iv)
    }

    /// Reader whose authenticated-length AEAD is keyed separately (the response
    /// direction, which Xray keys with the request body key/IV).
    pub(crate) fn with_length_key(
        inner: R,
        security: Security,
        options: u8,
        body_key: &[u8; 16],
        body_iv: [u8; 16],
        length_key: &[u8; 16],
        length_iv: [u8; 16],
    ) -> Result<Self> {
        let chunked = body_is_chunked(security, options);
        let size_codec = if chunked {
            SizeCodec::new(security, options, length_key, length_iv, body_iv)?
        } else {
            SizeCodec::Plain
        };
        let cipher = BodyCipher::new(security, body_key, body_iv)?;
        Ok(Self {
            inner,
            chunked,
            size_codec,
            cipher,
            state: ReadChunkState::Idle,
            buf: Vec::new(),
            pos: 0,
            eof: false,
        })
    }

    /// Reads one complete VMess chunk (one UDP datagram in UDP mode). Returns
    /// `Ok(None)` on EOF marker or clean transport EOF.
    pub async fn read_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        if self.eof {
            return Ok(None);
        }
        if !self.chunked {
            let mut tmp = vec![0u8; 16 * 1024];
            let n = self.inner.read(&mut tmp).await?;
            if n == 0 {
                self.eof = true;
                return Ok(None);
            }
            tmp.truncate(n);
            return Ok(Some(tmp));
        }

        let padding_len = self.size_codec.next_padding_len();
        let needed = self.size_codec.size_wire_len();
        let mut size_buf = [0u8; 18];
        let first = self.inner.read(&mut size_buf[..1]).await?;
        if first == 0 {
            self.eof = true;
            return Ok(None);
        }
        self.inner.read_exact(&mut size_buf[1..needed]).await?;
        let total_len = self.size_codec.decode_size(&size_buf[..needed])?;
        if total_len > MAX_READ_CHUNK_WIRE {
            return Err(Error::InvalidChunk);
        }

        let overhead = self.cipher.overhead();
        let min_len = overhead + padding_len;
        if total_len < min_len {
            return Err(Error::InvalidChunk);
        }
        if total_len == min_len {
            // EOF chunk: a sealed empty payload (just the AEAD tag) followed by padding,
            // as Xray writes it. Consume and authenticate the tag so no bytes are left
            // unread on the socket (which would turn the close into an RST).
            let mut eof_chunk = vec![0u8; total_len];
            self.inner.read_exact(&mut eof_chunk).await?;
            eof_chunk.truncate(overhead);
            self.cipher.decrypt_in_place(&mut eof_chunk)?;
            self.eof = true;
            return Ok(None);
        }

        let cipher_len = total_len - padding_len;
        let mut data = vec![0u8; cipher_len];
        self.inner.read_exact(&mut data).await?;
        if padding_len > 0 {
            let mut skip = vec![0u8; padding_len];
            self.inner.read_exact(&mut skip).await?;
        }
        self.cipher.decrypt_in_place(&mut data)?;
        Ok(Some(data))
    }
}

impl<R: AsyncRead + Unpin + Send> PacketReader for ChunkReader<R> {
    async fn read_packet(&mut self) -> rose_core::Result<Option<Vec<u8>>> {
        match self.read_chunk().await {
            Ok(pkt) => Ok(pkt),
            Err(Error::Io(io_err)) => Err(rose_core::Error::Io(io_err)),
            Err(Error::Core(core_err)) => Err(core_err),
            Err(other) => Err(rose_core::Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                other.to_string(),
            ))),
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for ChunkReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !this.chunked {
            return Pin::new(&mut this.inner).poll_read(cx, out);
        }

        loop {
            if this.pos < this.buf.len() {
                let n = (this.buf.len() - this.pos).min(out.remaining());
                out.put_slice(&this.buf[this.pos..this.pos + n]);
                this.pos += n;
                if this.pos == this.buf.len() {
                    this.buf.clear();
                    this.pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }

            match &mut this.state {
                ReadChunkState::Idle => {
                    let padding_len = this.size_codec.next_padding_len();
                    let needed = this.size_codec.size_wire_len();
                    this.state = ReadChunkState::ReadingSize {
                        buf: [0; 18],
                        needed,
                        pos: 0,
                        padding_len,
                    };
                }
                ReadChunkState::ReadingSize {
                    buf,
                    needed,
                    pos,
                    padding_len,
                } => {
                    while *pos < *needed {
                        let mut rb = ReadBuf::new(&mut buf[*pos..*needed]);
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
                    let size_slice = &buf[..*needed];
                    let pad = *padding_len;
                    let total_len = this
                        .size_codec
                        .decode_size(size_slice)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    if total_len > MAX_READ_CHUNK_WIRE {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "VMess chunk exceeds maximum wire length",
                        )));
                    }
                    let min_len = this.cipher.overhead() + pad;
                    if total_len < min_len {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "VMess chunk shorter than overhead + padding",
                        )));
                    }
                    if total_len == min_len {
                        // EOF marker: sealed empty payload (AEAD tag) + padding.
                        if total_len == 0 {
                            this.state = ReadChunkState::Idle;
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        this.state = ReadChunkState::ReadingBody {
                            buf: vec![0u8; total_len],
                            pos: 0,
                            cipher_len: total_len - pad,
                            is_eof_marker: true,
                        };
                    } else {
                        this.state = ReadChunkState::ReadingBody {
                            buf: vec![0u8; total_len],
                            pos: 0,
                            cipher_len: total_len - pad,
                            is_eof_marker: false,
                        };
                    }
                }
                ReadChunkState::ReadingBody {
                    buf,
                    pos,
                    cipher_len,
                    is_eof_marker,
                } => {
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
                    let eof_marker = *is_eof_marker;
                    let clen = *cipher_len;
                    let mut raw = std::mem::take(buf);
                    this.state = ReadChunkState::Idle;

                    raw.truncate(clen);
                    if eof_marker {
                        // Authenticate the tag so a forged EOF cannot truncate the stream.
                        this.cipher
                            .decrypt_in_place(&mut raw)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.cipher
                        .decrypt_in_place(&mut raw)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    this.buf = raw;
                    this.pos = 0;
                }
            }
        }
    }
}

/// Async VMess chunk writer implementing both [`PacketWriter`] (for UDP /
/// `packetaddr`) and [`AsyncWrite`] (for TCP / `XUDP`), lazily prepending the
/// 38-byte AEAD response header before the first outgoing chunk.
pub(crate) struct ChunkWriter<W: AsyncWrite + Unpin> {
    inner: W,
    pending_header: Option<[u8; 38]>,
    chunked: bool,
    size_codec: SizeCodec,
    cipher: BodyCipher,
    pending: Vec<u8>,
    pending_pos: usize,
    finished: bool,
}

impl<W: AsyncWrite + Unpin> ChunkWriter<W> {
    /// `(req_key, req_iv)` is the request body key/IV, which (per Xray-core) keys the
    /// authenticated-length AEAD of the response direction too.
    pub fn new(
        inner: W,
        response_header: [u8; 38],
        security: Security,
        options: u8,
        resp_key: &[u8; 16],
        resp_iv: [u8; 16],
        (req_key, req_iv): (&[u8; 16], [u8; 16]),
    ) -> Result<Self> {
        let chunked = body_is_chunked(security, options);
        let size_codec = if chunked {
            SizeCodec::new(security, options, req_key, req_iv, resp_iv)?
        } else {
            SizeCodec::Plain
        };
        let cipher = BodyCipher::new(security, resp_key, resp_iv)?;
        Ok(Self {
            inner,
            pending_header: Some(response_header),
            chunked,
            size_codec,
            cipher,
            pending: Vec::new(),
            pending_pos: 0,
            finished: false,
        })
    }

    fn encode_chunk_into_pending(&mut self, payload: &[u8]) -> Result<()> {
        if !self.chunked {
            if let Some(hdr) = self.pending_header.take() {
                self.pending.extend_from_slice(&hdr);
            }
            self.pending.extend_from_slice(payload);
            return Ok(());
        }

        let padding_len = self.size_codec.next_padding_len();
        let sealed_len = payload.len() + self.cipher.overhead();
        let total_len = u16::try_from(sealed_len + padding_len).map_err(|_| Error::InvalidChunk)?;
        if let Some(hdr) = self.pending_header.take() {
            self.pending.extend_from_slice(&hdr);
        }
        self.size_codec.encode_size(total_len, &mut self.pending)?;
        let start = self.pending.len();
        self.pending.reserve(sealed_len + padding_len);
        self.pending.extend_from_slice(payload);
        self.cipher.seal_tail(&mut self.pending, start)?;
        if padding_len > 0 {
            let start = self.pending.len();
            self.pending.resize(start + padding_len, 0);
            let _ = getrandom::fill(&mut self.pending[start..]);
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

    /// Writes one complete VMess chunk (one UDP datagram in UDP mode).
    pub async fn write_chunk(&mut self, payload: &[u8]) -> Result<()> {
        if self.pending_pos < self.pending.len() {
            self.inner
                .write_all(&self.pending[self.pending_pos..])
                .await?;
            self.pending.clear();
            self.pending_pos = 0;
        }
        self.encode_chunk_into_pending(payload)?;
        self.inner.write_all(&self.pending).await?;
        self.pending.clear();
        self.pending_pos = 0;
        self.inner.flush().await?;
        Ok(())
    }

    fn enqueue_finish(&mut self) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        if let Some(hdr) = self.pending_header.take() {
            self.pending.extend_from_slice(&hdr);
        }
        if self.chunked {
            // Like Xray's AuthenticationWriter, the EOF marker is a sealed empty
            // payload: the size covers the AEAD tag, which must follow on the wire.
            let padding_len = self.size_codec.next_padding_len();
            let mut tag = Vec::with_capacity(self.cipher.overhead());
            self.cipher.seal_tail(&mut tag, 0)?;
            let eof_len = u16::try_from(tag.len() + padding_len).map_err(|_| Error::InvalidChunk)?;
            self.size_codec.encode_size(eof_len, &mut self.pending)?;
            self.pending.extend_from_slice(&tag);
            if padding_len > 0 {
                let start = self.pending.len();
                self.pending.resize(start + padding_len, 0);
                let _ = getrandom::fill(&mut self.pending[start..]);
            }
        }
        Ok(())
    }

    /// Ensures the AEAD response header has been written and appends the VMess
    /// EOF marker chunk if chunk streaming is enabled.
    #[cfg(test)]
    pub async fn finish(&mut self) -> Result<()> {
        if self.pending_pos < self.pending.len() {
            self.inner
                .write_all(&self.pending[self.pending_pos..])
                .await?;
            self.pending.clear();
            self.pending_pos = 0;
        }
        self.enqueue_finish()?;
        if !self.pending.is_empty() {
            self.inner.write_all(&self.pending).await?;
            self.pending.clear();
            self.pending_pos = 0;
        }
        self.inner.flush().await?;
        Ok(())
    }
}

impl<W: AsyncWrite + Unpin + Send> PacketWriter for ChunkWriter<W> {
    async fn write_packet(&mut self, packet: &[u8]) -> rose_core::Result<()> {
        // An empty datagram would encode as the EOF marker and end the stream.
        if packet.is_empty() {
            return Ok(());
        }
        match self.write_chunk(packet).await {
            Ok(()) => Ok(()),
            Err(Error::Io(io_err)) => Err(rose_core::Error::Io(io_err)),
            Err(Error::Core(core_err)) => Err(core_err),
            Err(other) => Err(rose_core::Error::Io(io::Error::other(other.to_string()))),
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for ChunkWriter<W> {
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
        // Several chunks go out in one write.
        let accepted = buf.len().min(MAX_WRITE);
        let chunk_len = if this.chunked { MAX_WRITE_CHUNK_PLAIN } else { accepted };
        for chunk in buf[..accepted].chunks(chunk_len) {
            this.encode_chunk_into_pending(chunk)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        let _ = this.poll_drain_pending(cx)?;
        Poll::Ready(Ok(accepted))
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
        if this.poll_drain_pending(cx)?.is_pending() {
            return Poll::Pending;
        }
        if !this.finished {
            this.enqueue_finish()
                .map_err(|e| io::Error::other(e.to_string()))?;
            if this.poll_drain_pending(cx)?.is_pending() {
                return Poll::Pending;
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
