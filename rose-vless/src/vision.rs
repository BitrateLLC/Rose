use rose_core::tls::{DirectAsyncRead, DirectAsyncWrite};
use rose_core::Uuid;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[cfg(test)]
#[path = "../tests/unit/vision.rs"]
mod tests;

/// VLESS flow identifier for XTLS-Vision.
pub const FLOW_VISION: &str = "xtls-rprx-vision";

pub(crate) const COMMAND_PADDING_CONTINUE: u8 = 0x00;
pub(crate) const COMMAND_PADDING_END: u8 = 0x01;
pub(crate) const COMMAND_PADDING_DIRECT: u8 = 0x02;

const TLS_CLIENT_HANDSHAKE_START: [u8; 3] = [0x16, 0x03, 0x01];
const TLS_SERVER_HANDSHAKE_START: [u8; 3] = [0x16, 0x03, 0x03];
const TLS_APPLICATION_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];
const TLS13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];

const MAX_PADDED_CONTENT_CHUNK: usize = 8192;
const INITIAL_PACKETS_TO_FILTER: u8 = 8;

/// Shared TLS-inspection state between the upload (reader) and download (writer)
/// directions of one `xtls-rprx-vision` connection.
pub(crate) struct VisionState {
    user_uuid: [u8; 16],
    packets_to_filter: AtomicU8,
    is_tls: AtomicBool,
    is_tls12_or_above: AtomicBool,
    is_tls13: AtomicBool,
    enable_xtls: AtomicBool,
}

impl VisionState {
    pub fn new(user_uuid: Uuid) -> Arc<Self> {
        Arc::new(Self {
            user_uuid: *user_uuid.as_bytes(),
            packets_to_filter: AtomicU8::new(INITIAL_PACKETS_TO_FILTER),
            is_tls: AtomicBool::new(false),
            is_tls12_or_above: AtomicBool::new(false),
            is_tls13: AtomicBool::new(false),
            enable_xtls: AtomicBool::new(false),
        })
    }

    pub fn filter_tls(&self, buf: &[u8]) {
        if buf.len() < 6 {
            return;
        }
        loop {
            let n = self.packets_to_filter.load(Ordering::Acquire);
            if n == 0 {
                return;
            }
            if self
                .packets_to_filter
                .compare_exchange_weak(n, n - 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
        }

        if buf.starts_with(&TLS_SERVER_HANDSHAKE_START) && buf[5] == 0x02 {
            self.is_tls.store(true, Ordering::Release);
            self.is_tls12_or_above.store(true, Ordering::Release);
            if contains_subslice(buf, &TLS13_SUPPORTED_VERSIONS) {
                self.is_tls13.store(true, Ordering::Release);
                self.enable_xtls.store(true, Ordering::Release);
            }
        } else if buf.starts_with(&TLS_CLIENT_HANDSHAKE_START) && buf[5] == 0x01 {
            self.is_tls.store(true, Ordering::Release);
        }
    }

    pub fn is_tls(&self) -> bool {
        self.is_tls.load(Ordering::Acquire)
    }

    pub fn enable_xtls(&self) -> bool {
        self.enable_xtls.load(Ordering::Acquire)
    }

    pub fn packets_remaining(&self) -> u8 {
        self.packets_to_filter.load(Ordering::Acquire)
    }
}

/// Async unpadding reader for `xtls-rprx-vision` that transitions `inner` to
/// raw direct-copy reads when `CommandPaddingDirect` (`0x02`) is received.
pub(crate) struct VisionReader<R: DirectAsyncRead> {
    inner: R,
    state: Arc<VisionState>,
    within_padding: bool,
    uuid_checked: bool,
    need_header: bool,
    current_command: u8,
    remaining_content: usize,
    remaining_padding: usize,
    raw_buf: Vec<u8>,
    raw_pos: usize,
    out_buf: Vec<u8>,
    out_pos: usize,
}

impl<R: DirectAsyncRead> VisionReader<R> {
    pub fn new(inner: R, state: Arc<VisionState>) -> Self {
        Self {
            inner,
            state,
            within_padding: true,
            uuid_checked: false,
            need_header: false,
            current_command: COMMAND_PADDING_CONTINUE,
            remaining_content: 0,
            remaining_padding: 0,
            raw_buf: Vec::new(),
            raw_pos: 0,
            out_buf: Vec::new(),
            out_pos: 0,
        }
    }

    async fn pull_raw(&mut self) -> io::Result<usize> {
        if self.raw_pos > 0 {
            self.raw_buf.drain(..self.raw_pos);
            self.raw_pos = 0;
        }
        let mut tmp = [0u8; 16 * 1024];
        let n = self.inner.read(&mut tmp).await?;
        if n > 0 {
            self.raw_buf.extend_from_slice(&tmp[..n]);
        }
        Ok(n)
    }

    fn process_padding_bytes(&mut self) {
        loop {
            let avail = self.raw_buf.len() - self.raw_pos;
            if avail == 0 {
                return;
            }

            if !self.uuid_checked {
                if avail < 16 {
                    return;
                }
                self.uuid_checked = true;
                if &self.raw_buf[self.raw_pos..self.raw_pos + 16] == &self.state.user_uuid {
                    self.raw_pos += 16;
                    self.need_header = true;
                } else {
                    self.within_padding = false;
                    self.out_buf
                        .extend_from_slice(&self.raw_buf[self.raw_pos..]);
                    self.raw_buf.clear();
                    self.raw_pos = 0;
                    return;
                }
                continue;
            }

            if self.need_header {
                if avail < 5 {
                    return;
                }
                let h = &self.raw_buf[self.raw_pos..self.raw_pos + 5];
                self.current_command = h[0];
                self.remaining_content = u16::from_be_bytes([h[1], h[2]]) as usize;
                self.remaining_padding = u16::from_be_bytes([h[3], h[4]]) as usize;
                self.raw_pos += 5;
                self.need_header = false;
                if self.remaining_content == 0 && self.remaining_padding == 0 {
                    self.finish_block();
                    if !self.within_padding {
                        return;
                    }
                }
                continue;
            }

            if self.remaining_content > 0 {
                let take = avail.min(self.remaining_content);
                self.out_buf
                    .extend_from_slice(&self.raw_buf[self.raw_pos..self.raw_pos + take]);
                self.raw_pos += take;
                self.remaining_content -= take;
                if self.remaining_content == 0 && self.remaining_padding == 0 {
                    self.finish_block();
                    if !self.within_padding {
                        return;
                    }
                }
                continue;
            }

            if self.remaining_padding > 0 {
                let skip = avail.min(self.remaining_padding);
                self.raw_pos += skip;
                self.remaining_padding -= skip;
                if self.remaining_padding == 0 {
                    self.finish_block();
                    if !self.within_padding {
                        return;
                    }
                }
                continue;
            }

            self.finish_block();
            if !self.within_padding {
                return;
            }
        }
    }

    fn finish_block(&mut self) {
        match self.current_command {
            COMMAND_PADDING_CONTINUE => {
                self.need_header = true;
            }
            COMMAND_PADDING_DIRECT => {
                self.within_padding = false;
                if self.raw_pos < self.raw_buf.len() {
                    self.out_buf
                        .extend_from_slice(&self.raw_buf[self.raw_pos..]);
                    self.raw_buf.clear();
                    self.raw_pos = 0;
                }
                self.inner.enable_direct_read();
            }
            _ => {
                self.within_padding = false;
                if self.raw_pos < self.raw_buf.len() {
                    self.out_buf
                        .extend_from_slice(&self.raw_buf[self.raw_pos..]);
                    self.raw_buf.clear();
                    self.raw_pos = 0;
                }
            }
        }
    }

    pub async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        loop {
            if self.out_pos < self.out_buf.len() {
                let n = (self.out_buf.len() - self.out_pos).min(buf.len());
                buf[..n].copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + n]);
                self.out_pos += n;
                if self.out_pos == self.out_buf.len() {
                    self.out_buf.clear();
                    self.out_pos = 0;
                }
                self.state.filter_tls(&buf[..n]);
                return Ok(n);
            }

            if !self.within_padding {
                let n = self.inner.read(buf).await?;
                if n > 0 {
                    self.state.filter_tls(&buf[..n]);
                }
                return Ok(n);
            }

            self.process_padding_bytes();
            if self.out_pos < self.out_buf.len() {
                continue;
            }

            let pulled = self.pull_raw().await?;
            if pulled == 0 {
                if !self.uuid_checked && self.raw_pos < self.raw_buf.len() {
                    self.uuid_checked = true;
                    self.within_padding = false;
                    self.out_buf
                        .extend_from_slice(&self.raw_buf[self.raw_pos..]);
                    self.raw_buf.clear();
                    self.raw_pos = 0;
                    continue;
                }
                return Ok(0);
            }
            self.process_padding_bytes();
        }
    }
}

/// Async padding writer for `xtls-rprx-vision` that transitions `inner` to raw
/// direct-copy writes upon detecting inner TLS 1.3 application data.
pub(crate) struct VisionWriter<W: DirectAsyncWrite> {
    inner: W,
    state: Arc<VisionState>,
    is_padding: bool,
    write_once_uuid: bool,
}

impl<W: DirectAsyncWrite> VisionWriter<W> {
    pub fn new(inner: W, state: Arc<VisionState>) -> Self {
        Self {
            inner,
            state,
            is_padding: true,
            write_once_uuid: true,
        }
    }

    pub fn inner_mut(&mut self) -> &mut W {
        &mut self.inner
    }

    async fn write_padded_chunk(
        &mut self,
        content: &[u8],
        command: u8,
        long_padding: bool,
    ) -> io::Result<()> {
        let content_len = content.len();
        let padding_len = choose_padding_len(content_len, long_padding);

        let uuid_extra = if self.write_once_uuid { 16 } else { 0 };
        let mut block = Vec::with_capacity(uuid_extra + 5 + content_len + padding_len);
        if self.write_once_uuid {
            block.extend_from_slice(&self.state.user_uuid);
            self.write_once_uuid = false;
        }
        block.push(command);
        block.extend_from_slice(&(content_len as u16).to_be_bytes());
        block.extend_from_slice(&(padding_len as u16).to_be_bytes());
        block.extend_from_slice(content);

        if padding_len > 0 {
            let start = block.len();
            block.resize(start + padding_len, 0);
            let _ = getrandom::getrandom(&mut block[start..]);
        }

        self.inner.write_all(&block).await
    }

    pub async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        if !self.is_padding {
            self.inner.write_all(buf).await?;
            return self.inner.flush().await;
        }

        self.state.filter_tls(buf);

        let is_app_data = buf.starts_with(&TLS_APPLICATION_DATA_START);
        let (final_cmd, long_padding, switch_direct) = if self.state.enable_xtls() && is_app_data {
            (COMMAND_PADDING_DIRECT, false, true)
        } else if self.state.is_tls() && self.state.packets_remaining() > 0 {
            (COMMAND_PADDING_CONTINUE, true, false)
        } else {
            (COMMAND_PADDING_END, false, false)
        };

        let mut chunks = buf.chunks(MAX_PADDED_CONTENT_CHUNK).peekable();
        while let Some(chunk) = chunks.next() {
            let is_last = chunks.peek().is_none();
            let cmd = if is_last {
                final_cmd
            } else {
                COMMAND_PADDING_CONTINUE
            };
            self.write_padded_chunk(chunk, cmd, long_padding).await?;
        }
        self.inner.flush().await?;

        if final_cmd == COMMAND_PADDING_END {
            self.is_padding = false;
        } else if switch_direct {
            self.is_padding = false;
            self.inner.enable_direct_write();
        }
        Ok(())
    }

    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.inner.flush().await?;
        self.inner.shutdown().await
    }
}

fn choose_padding_len(content_len: usize, long_padding: bool) -> usize {
    let mut r = [0u8; 2];
    let _ = getrandom::getrandom(&mut r);
    let rand_val = u16::from_be_bytes(r) as usize;
    if long_padding && content_len < 900 {
        let base = 900 - content_len;
        let extra = rand_val % 500;
        (base + extra).min(MAX_PADDED_CONTENT_CHUNK.saturating_sub(content_len))
    } else {
        (rand_val % 256).min(MAX_PADDED_CONTENT_CHUNK.saturating_sub(content_len))
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}
