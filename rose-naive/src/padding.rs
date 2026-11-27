use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Number of initial read/write frames padded by the NaiveProxy protocol.
pub const NAIVE_PADDING_COUNT: usize = 8;

/// Fast-index character set used for the first 16 bytes of the NaiveProxy `Padding` header.
const NON_INDEXED_CHARS: &[u8; 16] = b"!#$()+<>?@[]^`{}";

/// Generates a NaiveProxy response `Padding` header value (30..=61 ASCII bytes).
pub fn generate_padding_header() -> String {
    let mut rnd = [0u8; 17];
    let _ = getrandom::getrandom(&mut rnd);
    let len = 30 + (rnd[0] as usize % 32);
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        if i < 16 {
            out.push(NON_INDEXED_CHARS[(rnd[i + 1] & 0x0f) as usize]);
        } else {
            out.push(b'~');
        }
    }
    String::from_utf8(out).expect("ASCII padding header")
}

/// Generates a random padding length (`0..=255`) appropriate for a NaiveProxy payload chunk.
pub(crate) fn random_padding_len(payload_len: usize) -> u8 {
    let mut b = [0u8; 1];
    let _ = getrandom::getrandom(&mut b);
    if payload_len < 100 {
        // Larger padding for small initial packets (e.g. TLS ClientHello / small responses)
        let min_pad = (100 - payload_len).min(128) as u8;
        let span = 255 - min_pad;
        min_pad.saturating_add(if span == 0 { 0 } else { b[0] % (span + 1) })
    } else {
        b[0] % 64
    }
}

/// Reads from an underlying NaiveProxy stream, stripping framing from the first 8 frames.
pub struct NaivePaddingReader<R> {
    inner: R,
    remaining_padded_frames: usize,
    pending_payload: Vec<u8>,
    pending_pos: usize,
    discard_padding: usize,
}

impl<R: AsyncRead + Unpin> NaivePaddingReader<R> {
    pub fn new(inner: R, padding_enabled: bool) -> Self {
        Self {
            inner,
            remaining_padded_frames: if padding_enabled {
                NAIVE_PADDING_COUNT
            } else {
                0
            },
            pending_payload: Vec::new(),
            pending_pos: 0,
            discard_padding: 0,
        }
    }

    /// Reads the next chunk of unpadded application data. Returns `0` on EOF.
    pub async fn read_chunk(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        loop {
            if self.pending_pos < self.pending_payload.len() {
                let avail = &self.pending_payload[self.pending_pos..];
                let n = avail.len().min(buf.len());
                buf[..n].copy_from_slice(&avail[..n]);
                self.pending_pos += n;
                if self.pending_pos == self.pending_payload.len() {
                    self.pending_payload.clear();
                    self.pending_pos = 0;
                    if self.discard_padding > 0 {
                        let mut skip = [0u8; 256];
                        let mut rem = self.discard_padding;
                        self.discard_padding = 0;
                        while rem > 0 {
                            let take = rem.min(skip.len());
                            self.inner.read_exact(&mut skip[..take]).await?;
                            rem -= take;
                        }
                    }
                }
                return Ok(n);
            }

            if self.remaining_padded_frames == 0 {
                return self.inner.read(buf).await;
            }

            // Read 3-byte NaiveProxy frame header: u16 BE payload len + u8 padding len
            let mut header = [0u8; 3];
            let first = self.inner.read(&mut header[..1]).await?;
            if first == 0 {
                return Ok(0);
            }
            self.inner.read_exact(&mut header[1..]).await?;
            self.remaining_padded_frames -= 1;

            let payload_len = u16::from_be_bytes([header[0], header[1]]) as usize;
            let padding_len = header[2] as usize;

            if payload_len == 0 {
                if padding_len > 0 {
                    let mut skip = [0u8; 256];
                    self.inner.read_exact(&mut skip[..padding_len]).await?;
                }
                continue;
            }

            let mut data = vec![0u8; payload_len];
            self.inner.read_exact(&mut data).await?;
            self.pending_payload = data;
            self.pending_pos = 0;
            self.discard_padding = padding_len;
        }
    }
}

/// Writes to an underlying NaiveProxy stream, applying 3-byte header + zero padding to the first 8 frames.
pub struct NaivePaddingWriter<W> {
    inner: W,
    remaining_padded_frames: usize,
}

impl<W: AsyncWrite + Unpin> NaivePaddingWriter<W> {
    pub fn new(inner: W, padding_enabled: bool) -> Self {
        Self {
            inner,
            remaining_padded_frames: if padding_enabled {
                NAIVE_PADDING_COUNT
            } else {
                0
            },
        }
    }

    pub async fn write_chunk(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            if self.remaining_padded_frames == 0 {
                self.inner.write_all(data).await?;
                return self.inner.flush().await;
            }

            let take = data.len().min(u16::MAX as usize);
            let chunk = &data[..take];
            data = &data[take..];

            let pad_len = random_padding_len(take);
            let mut frame = Vec::with_capacity(3 + take + pad_len as usize);
            frame.extend_from_slice(&(take as u16).to_be_bytes());
            frame.push(pad_len);
            frame.extend_from_slice(chunk);
            frame.resize(frame.len() + pad_len as usize, 0);

            self.remaining_padded_frames -= 1;
            self.inner.write_all(&frame).await?;
            self.inner.flush().await?;
        }
        Ok(())
    }

    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.inner.shutdown().await
    }
}
