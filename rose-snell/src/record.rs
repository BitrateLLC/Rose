use crate::error::{Error, Result};
use crate::protocol::{
    nonce_increment, AEAD_TAG_LEN, HEADER_CIPHER_LEN, HEADER_PLAIN_LEN, HEADER_VERSION,
    MAX_PAYLOAD_LEN, NONCE_LEN, SALT_LEN,
};
use crate::session::{InboundRecords, OutboundRecords};
use rose_core::aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes128Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

const FRAME_SIZE: usize = 0x5b4;
const FIRST_RECORD_OVERHEAD: usize = 0x37;
const RESET_RECORD_OVERHEAD: usize = 0x27;
const FRAME_PAYLOAD_STEP: usize = FRAME_SIZE - RESET_RECORD_OVERHEAD;
const FRAME_PAYLOAD_RESET_INTERVAL: i64 = 31;
const STREAM_PAYLOAD_BATCH_SIZE: usize = 3 * 64 * 1024;
const INITIAL_PADDING_MIN: usize = 0x100;
const INITIAL_PADDING_SPAN: usize = 0x100;

/// Derives the AES-128-GCM key using Snell's Argon2id parameters (m=8 KiB, t=3, p=1).
/// Because m=8 KiB is tiny (~5 us), inline execution is faster than spawn_blocking.
pub(crate) fn derive_aead(psk: &[u8], salt: &[u8; SALT_LEN]) -> Result<Aes128Gcm> {
    if psk.is_empty() {
        return Err(Error::MissingPsk);
    }
    let params = Params::new(8, 3, 1, Some(32)).map_err(|_| Error::Crypto)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(psk, salt, &mut key)
        .map_err(|_| Error::Crypto)?;
    Aes128Gcm::new_from_slice(&key[..16]).map_err(|_| Error::Crypto)
}

fn fill_random(output: &mut [u8]) -> Result<()> {
    getrandom::fill(output).map_err(|_| Error::Crypto)
}

fn random_i31() -> Result<usize> {
    let mut bytes = [0u8; 4];
    fill_random(&mut bytes)?;
    Ok((u32::from_le_bytes(bytes) & 0x7fff_ffff) as usize)
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Bit-ratio shaped initial padding matching snell-server v5.0.1 / sing-snell.
fn fill_padding(padding: &mut [u8], payload_cipher: &[u8]) -> Result<()> {
    if padding.is_empty() {
        return Ok(());
    }
    let count_len = payload_cipher.len() & !3;
    let one_bits: usize = payload_cipher[..count_len]
        .iter()
        .map(|byte| byte.count_ones() as usize)
        .sum();
    let zero_bits = 8 * payload_cipher.len() - one_bits;
    if zero_bits == 0 {
        return fill_random(padding);
    }
    let ratio = one_bits as f64 / zero_bits as f64;
    if ratio <= 0.5 || ratio >= 1.6 {
        return fill_random(padding);
    }
    let target_ratio_base = if zero_bits < one_bits { 0.4 } else { 1.6 };
    let random_value = random_i31()?;
    let target_ratio = target_ratio_base + (random_value as f64) / 2_147_483_647.0 / 10.0;
    let total_bits = 8 * (payload_cipher.len() + padding.len());
    let target_ones =
        ((total_bits as f64) * target_ratio / (target_ratio + 1.0) - (one_bits as f64)) as isize;
    if target_ones < 0 || (target_ones as usize) > 8 * padding.len() {
        return fill_random(padding);
    }
    fill_padding_with_bit_count(padding, target_ones as usize)
}

fn fill_padding_with_bit_count(padding: &mut [u8], one_bits: usize) -> Result<()> {
    let total_bits = 8 * padding.len();
    let mut bitset = vec![0u8; total_bits];
    bitset[..one_bits].fill(1);
    let mut position = 0usize;
    let mut remaining = total_bits;
    while remaining > 1 {
        let random_value = random_i31()?;
        let divisor = 0x7fff_ffff / remaining;
        let swap_index = position + random_value / (divisor + 1);
        bitset.swap(swap_index, position);
        position += 1;
        remaining -= 1;
    }
    padding.fill(0);
    for (index, &bit) in bitset.iter().enumerate() {
        if bit == 1 {
            padding[index / 8] |= 1 << (index % 8);
        }
    }
    Ok(())
}

struct ActiveWriter {
    aead: Aes128Gcm,
    nonce: [u8; NONCE_LEN],
    salt: Option<[u8; SALT_LEN]>,
    initial_padding: usize,
    last_frame_unix: i64,
    frame_payload_len: usize,
    stream_payload_len: usize,
    stream_payload_left: usize,
}

impl ActiveWriter {
    fn new(psk: &[u8]) -> Result<Self> {
        let mut salt = [0u8; SALT_LEN];
        fill_random(&mut salt)?;
        let aead = derive_aead(psk, &salt)?;
        let mut pad_byte = [0u8; 1];
        fill_random(&mut pad_byte)?;
        Ok(Self {
            aead,
            nonce: [0u8; NONCE_LEN],
            salt: Some(salt),
            initial_padding: INITIAL_PADDING_MIN + (pad_byte[0] as usize % INITIAL_PADDING_SPAN),
            last_frame_unix: 0,
            frame_payload_len: 0,
            stream_payload_len: 0,
            stream_payload_left: 0,
        })
    }

    fn next_payload_limit(&mut self) -> usize {
        let now = now_unix();
        let limit = if self.last_frame_unix == 0 {
            FRAME_SIZE - FIRST_RECORD_OVERHEAD - self.initial_padding
        } else if now - self.last_frame_unix < FRAME_PAYLOAD_RESET_INTERVAL {
            if self.frame_payload_len == 0 {
                FRAME_PAYLOAD_STEP
            } else {
                self.frame_payload_len
            }
        } else {
            FRAME_PAYLOAD_STEP
        };
        self.stream_payload_left = 0;
        self.last_frame_unix = now;
        self.frame_payload_len = (limit + FRAME_PAYLOAD_STEP).min(MAX_PAYLOAD_LEN);
        limit
    }

    fn next_stream_payload_batch(&mut self, data_len: usize) -> (usize, usize) {
        let now = now_unix();
        if self.stream_payload_left == 0
            || (self.last_frame_unix != 0
                && now - self.last_frame_unix >= FRAME_PAYLOAD_RESET_INTERVAL)
        {
            self.stream_payload_len = self.next_payload_limit();
            self.stream_payload_left = STREAM_PAYLOAD_BATCH_SIZE;
        } else {
            self.last_frame_unix = now;
        }
        let batch_len = data_len.min(self.stream_payload_left);
        self.stream_payload_left -= batch_len;
        (self.stream_payload_len, batch_len)
    }

    fn seal_record(
        &mut self,
        output: &mut Vec<u8>,
        payload: &[u8],
        padding_len: usize,
    ) -> Result<()> {
        if payload.len() > MAX_PAYLOAD_LEN || padding_len > MAX_PAYLOAD_LEN {
            return Err(Error::PayloadTooLarge(payload.len()));
        }
        if payload.is_empty() && padding_len != 0 {
            return Err(Error::InvalidRecord);
        }
        if let Some(salt) = self.salt.take() {
            output.extend_from_slice(&salt);
        }
        let mut header = [0u8; HEADER_PLAIN_LEN];
        header[0] = HEADER_VERSION;
        header[3..5].copy_from_slice(&(padding_len as u16).to_be_bytes());
        header[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        let mut encrypted_header = Vec::with_capacity(HEADER_CIPHER_LEN);
        encrypted_header.extend_from_slice(&header);
        self.aead
            .encrypt_in_place(Nonce::from_slice(&self.nonce), b"", &mut encrypted_header)
            .map_err(|_| Error::Crypto)?;
        nonce_increment(&mut self.nonce);
        output.extend_from_slice(&encrypted_header);

        if payload.is_empty() {
            return Ok(());
        }

        let mut encrypted_payload = Vec::with_capacity(payload.len() + AEAD_TAG_LEN);
        encrypted_payload.extend_from_slice(payload);
        self.aead
            .encrypt_in_place(Nonce::from_slice(&self.nonce), b"", &mut encrypted_payload)
            .map_err(|_| Error::Crypto)?;
        nonce_increment(&mut self.nonce);

        if padding_len > 0 {
            let mut padding = vec![0u8; padding_len];
            fill_padding(&mut padding, &encrypted_payload)?;
            let limit = padding.len().min(encrypted_payload.len());
            for index in (0..limit).step_by(2) {
                std::mem::swap(&mut padding[index], &mut encrypted_payload[index]);
            }
            output.extend_from_slice(&padding);
        }
        output.extend_from_slice(&encrypted_payload);
        Ok(())
    }
}

pub(crate) struct RecordWriter<W> {
    inner: W,
    psk: Vec<u8>,
    state: Option<ActiveWriter>,
}

impl<W: AsyncWrite + Unpin> RecordWriter<W> {
    /// Creates a lazy v5 record writer; salt generation and Argon2id key
    /// derivation are deferred until the first record is written.
    pub(crate) fn new(inner: W, psk: &[u8]) -> Result<Self> {
        if psk.is_empty() {
            return Err(Error::MissingPsk);
        }
        Ok(Self {
            inner,
            psk: psk.to_vec(),
            state: None,
        })
    }

    fn active(&mut self) -> Result<&mut ActiveWriter> {
        if self.state.is_none() {
            self.state = Some(ActiveWriter::new(&self.psk)?);
        }
        Ok(self.state.as_mut().expect("active writer initialized"))
    }

    pub(crate) async fn write_record(&mut self, payload: &[u8]) -> Result<()> {
        let mut output = Vec::new();
        {
            let state = self.active()?;
            state.next_payload_limit();
            let padding_len = if state.salt.is_some() && !payload.is_empty() {
                state.initial_padding
            } else {
                0
            };
            output
                .reserve(SALT_LEN + HEADER_CIPHER_LEN + padding_len + payload.len() + AEAD_TAG_LEN);
            state.seal_record(&mut output, payload, padding_len)?;
        }
        self.inner.write_all(&output).await?;
        self.inner.flush().await?;
        Ok(())
    }

    pub(crate) async fn write_stream_all(&mut self, mut data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        while !data.is_empty() {
            let mut output = Vec::new();
            let batch_len = {
                let state = self.active()?;
                let (limit, batch_len) = state.next_stream_payload_batch(data.len());
                let record_count = batch_len.div_ceil(limit);
                let extra = if state.salt.is_some() {
                    SALT_LEN + state.initial_padding
                } else {
                    0
                };
                output.reserve(
                    extra + batch_len + record_count * (HEADER_CIPHER_LEN + AEAD_TAG_LEN),
                );
                let mut batch = &data[..batch_len];
                while !batch.is_empty() {
                    let record_len = batch.len().min(limit);
                    let padding_len = if state.salt.is_some() {
                        state.initial_padding
                    } else {
                        0
                    };
                    state.seal_record(&mut output, &batch[..record_len], padding_len)?;
                    batch = &batch[record_len..];
                }
                batch_len
            };
            self.inner.write_all(&output).await?;
            self.inner.flush().await?;
            data = &data[batch_len..];
        }
        Ok(())
    }
}

impl<W: AsyncWrite + Unpin + Send> OutboundRecords for RecordWriter<W> {
    async fn send_record(&mut self, payload: &[u8]) -> Result<()> {
        self.write_record(payload).await
    }

    async fn send_stream(&mut self, payload: &[u8]) -> Result<()> {
        self.write_stream_all(payload).await
    }

    async fn shutdown(&mut self) -> Result<()> {
        self.inner.shutdown().await?;
        Ok(())
    }
}

pub(crate) struct RecordReader<R> {
    inner: BufReader<R>,
    aead: Aes128Gcm,
    nonce: [u8; NONCE_LEN],
    logical_eof: bool,
    transport_ended: bool,
}

impl<R: AsyncRead + Unpin> RecordReader<R> {
    pub(crate) fn new(inner: R, aead: Aes128Gcm) -> Self {
        Self {
            inner: BufReader::new(inner),
            aead,
            nonce: [0; NONCE_LEN],
            logical_eof: false,
            transport_ended: false,
        }
    }

    pub(crate) async fn read_record(&mut self) -> Result<Option<Vec<u8>>> {
        if self.inner.fill_buf().await?.is_empty() {
            self.transport_ended = true;
            return Ok(None);
        }
        let mut header = vec![0u8; HEADER_CIPHER_LEN];
        self.inner.read_exact(&mut header).await?;
        self.aead
            .decrypt_in_place(Nonce::from_slice(&self.nonce), b"", &mut header)
            .map_err(|_| Error::Crypto)?;
        nonce_increment(&mut self.nonce);
        if header[0] != HEADER_VERSION {
            return Err(Error::BadVersion(header[0]));
        }
        // Match sing-snell/snellv5: ignore reserved bytes and accept any u16
        // payload_len on read; zero-length payload signals logical EOF.
        let padding_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let payload_len = u16::from_be_bytes([header[5], header[6]]) as usize;
        let mut padding = vec![0u8; padding_len];
        if padding_len > 0 {
            self.inner.read_exact(&mut padding).await?;
        }
        if payload_len == 0 {
            // Any padding on the EOF record was consumed above, so a reused tunnel's next
            // record starts at the right offset.
            self.logical_eof = true;
            return Ok(None);
        }
        let mut payload = vec![0u8; payload_len + AEAD_TAG_LEN];
        self.inner.read_exact(&mut payload).await?;
        if padding_len > 0 {
            let limit = padding.len().min(payload.len());
            for index in (0..limit).step_by(2) {
                std::mem::swap(&mut padding[index], &mut payload[index]);
            }
        }
        self.aead
            .decrypt_in_place(Nonce::from_slice(&self.nonce), b"", &mut payload)
            .map_err(|_| Error::Crypto)?;
        nonce_increment(&mut self.nonce);
        payload.truncate(payload_len);
        Ok(Some(payload))
    }
}

impl<R: AsyncRead + Unpin + Send> InboundRecords for RecordReader<R> {
    async fn next_record(&mut self) -> Result<Option<Vec<u8>>> {
        self.read_record().await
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
