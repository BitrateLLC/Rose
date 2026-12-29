use rose_core::tls::{DirectAsyncRead, DirectAsyncWrite};
use rose_core::{SpliceEnd, SpliceSink, SpliceSource, Uuid};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg(test)]
#[path = "../tests/unit/vision.rs"]
mod tests;

/// VLESS flow identifier for XTLS-Vision.
pub const FLOW_VISION: &str = "xtls-rprx-vision";

pub(crate) const COMMAND_PADDING_CONTINUE: u8 = 0x00;
pub(crate) const COMMAND_PADDING_END: u8 = 0x01;
pub(crate) const COMMAND_PADDING_DIRECT: u8 = 0x02;

/// Matches Xray-core's `TlsClientHandShakeStart = []byte{0x16, 0x03}` (covers SSL 3.0 / TLS 1.0-1.3 ClientHello).
const TLS_CLIENT_HANDSHAKE_START: [u8; 2] = [0x16, 0x03];
const TLS_SERVER_HANDSHAKE_START: [u8; 3] = [0x16, 0x03, 0x03];
const TLS_APPLICATION_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];
const TLS13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
/// RFC 8446 `TLS_AES_128_CCM_8_SHA256` is excluded from XTLS direct-copy per Xray-core.
const TLS13_CIPHER_AES_128_CCM_8_SHA256: u16 = 0x1305;

/// Mirrors Xray's `Tls13CipherSuiteDic` check: only the known TLS 1.3 suites other than
/// `TLS_AES_128_CCM_8_SHA256` (whose 8-byte tag breaks the record-length heuristics)
/// enable XTLS splicing; an unknown "old cipher" never does.
fn xtls_allowed_cipher(cipher: u16) -> bool {
    matches!(cipher, 0x1301..=0x1304)
}

/// A well-formed TLS 1.3 ServerHello record (32-byte session id, supported_versions)
/// for tests.
#[cfg(test)]
pub(crate) fn test_tls13_server_hello(cipher: u16) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0xaa; 32]);
    body.push(32);
    body.extend_from_slice(&[0xbb; 32]);
    body.extend_from_slice(&cipher.to_be_bytes());
    body.push(0x00);
    body.extend_from_slice(&[0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    let mut hs = vec![0x02, 0x00];
    hs.extend_from_slice(&(body.len() as u16).to_be_bytes());
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 0x03, 0x03];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// Total padded Vision block budget (8192 bytes) minus 16-byte UUID and 5-byte padding header.
const MAX_PADDED_CONTENT_CHUNK: usize = 8192 - 21;
const INITIAL_PACKETS_TO_FILTER: u8 = 8;
/// Fallback write cap while waiting for a TLS 1.3 Application Data record boundary
/// so fragmented/non-standard streams never stay stuck in long-padding forever.
const MAX_PADDING_WRITES_BEFORE_END: u16 = 32;

#[derive(Debug)]
struct FilterState {
    client_packets_to_filter: u8,
    server_packets_to_filter: u8,
    remaining_server_hello: i32,
    server_hello_prefix: Vec<u8>,
    server_hello_tail: [u8; 5],
    server_hello_tail_len: usize,
    cipher: u16,
    is_tls: bool,
    is_tls12_or_above: bool,
    is_tls13: bool,
    enable_xtls: bool,
}

impl Default for FilterState {
    fn default() -> Self {
        Self {
            client_packets_to_filter: INITIAL_PACKETS_TO_FILTER,
            server_packets_to_filter: INITIAL_PACKETS_TO_FILTER,
            remaining_server_hello: -1,
            server_hello_prefix: Vec::new(),
            server_hello_tail: [0u8; 5],
            server_hello_tail_len: 0,
            cipher: 0,
            is_tls: false,
            is_tls12_or_above: false,
            is_tls13: false,
            enable_xtls: false,
        }
    }
}

impl FilterState {
    /// Accumulates up to the first 80 bytes of ServerHello (enough to cover
    /// record_hdr(5) + hs_hdr(4) + ver(2) + random(32) + sid_len(1) + sid(<=32) + cipher(2) = 78B)
    /// across fragments so `TLS_AES_128_CCM_8_SHA256` (0x1305) is never missed.
    fn capture_server_hello_cipher(&mut self, fragment: &[u8]) {
        const MAX_SH_PREFIX: usize = 80;
        if self.cipher != 0 || self.server_hello_prefix.len() >= MAX_SH_PREFIX {
            return;
        }
        let need = MAX_SH_PREFIX - self.server_hello_prefix.len();
        self.server_hello_prefix
            .extend_from_slice(&fragment[..fragment.len().min(need)]);
        if self.server_hello_prefix.len() >= 44 {
            let sid_len = self.server_hello_prefix[43] as usize;
            let cs_off = 44 + sid_len;
            if cs_off + 2 <= self.server_hello_prefix.len() {
                self.cipher = u16::from_be_bytes([
                    self.server_hello_prefix[cs_off],
                    self.server_hello_prefix[cs_off + 1],
                ]);
                if self.cipher == TLS13_CIPHER_AES_128_CCM_8_SHA256 {
                    self.enable_xtls = false;
                }
            }
        }
    }
}

/// Shared TLS-inspection state between the upload (reader) and download (writer)
/// directions of one `xtls-rprx-vision` connection.
pub(crate) struct VisionState {
    user_uuid: [u8; 16],
    inner: Mutex<FilterState>,
}

impl VisionState {
    pub fn new(user_uuid: Uuid) -> Arc<Self> {
        Arc::new(Self {
            user_uuid: *user_uuid.as_bytes(),
            inner: Mutex::new(FilterState::default()),
        })
    }

    /// Inspects client -> target (uplink) traffic only for a TLS ClientHello.
    /// Never touches `remaining_server_hello` or `enable_xtls`, preventing
    /// client-injected uplink bytes from spoofing TLS 1.3 ServerHello detection.
    pub fn filter_client_tls(&self, buf: &[u8]) {
        if buf.is_empty() {
            return;
        }
        let mut st = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if st.client_packets_to_filter == 0 {
            return;
        }
        st.client_packets_to_filter = st.client_packets_to_filter.saturating_sub(1);

        if buf.len() >= 6 && buf.starts_with(&TLS_CLIENT_HANDSHAKE_START) && buf[5] == 0x01 {
            st.is_tls = true;
        }
    }

    /// Inspects target -> client (downlink) traffic for ServerHello and TLS 1.3
    /// `supported_versions`, strictly bounded to the ServerHello record length.
    pub fn filter_server_tls(&self, buf: &[u8]) {
        if buf.is_empty() {
            return;
        }
        let mut st = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if st.server_packets_to_filter == 0 {
            return;
        }
        st.server_packets_to_filter = st.server_packets_to_filter.saturating_sub(1);

        if st.remaining_server_hello == -1 {
            if buf.len() >= 6 && buf.starts_with(&TLS_SERVER_HANDSHAKE_START) && buf[5] == 0x02 {
                st.is_tls = true;
                st.is_tls12_or_above = true;
                let record_total = (u16::from_be_bytes([buf[3], buf[4]]) as usize) + 5;
                let scan_len = buf.len().min(record_total);
                let sh_slice = &buf[..scan_len];
                st.remaining_server_hello = (record_total as i32) - (scan_len as i32);

                st.capture_server_hello_cipher(sh_slice);
                if contains_subslice(sh_slice, &TLS13_SUPPORTED_VERSIONS) {
                    st.is_tls13 = true;
                    if xtls_allowed_cipher(st.cipher) {
                        st.enable_xtls = true;
                    }
                }
                if st.remaining_server_hello <= 0 {
                    st.remaining_server_hello = 0;
                    st.server_hello_tail_len = 0;
                } else {
                    let keep = sh_slice.len().min(5);
                    st.server_hello_tail[..keep].copy_from_slice(&sh_slice[sh_slice.len() - keep..]);
                    st.server_hello_tail_len = keep;
                }
            }
        } else if st.remaining_server_hello > 0 {
            // Continuation fragment of a multi-packet ServerHello, strictly clamped
            // to `remaining_server_hello` so trailing records are never scanned.
            let scan_len = buf.len().min(st.remaining_server_hello as usize);
            let sh_slice = &buf[..scan_len];
            st.remaining_server_hello -= scan_len as i32;
            st.capture_server_hello_cipher(sh_slice);

            let mut matched_tls13 = contains_subslice(sh_slice, &TLS13_SUPPORTED_VERSIONS);
            if !matched_tls13 && st.server_hello_tail_len > 0 {
                let mut bridge = [0u8; 10];
                let head_len = st.server_hello_tail_len;
                let tail_take = sh_slice.len().min(5);
                bridge[..head_len].copy_from_slice(&st.server_hello_tail[..head_len]);
                bridge[head_len..head_len + tail_take].copy_from_slice(&sh_slice[..tail_take]);
                matched_tls13 =
                    contains_subslice(&bridge[..head_len + tail_take], &TLS13_SUPPORTED_VERSIONS);
            }
            if matched_tls13 {
                st.is_tls13 = true;
                if xtls_allowed_cipher(st.cipher) {
                    st.enable_xtls = true;
                }
            }
            if st.remaining_server_hello <= 0 {
                st.remaining_server_hello = 0;
                st.server_hello_tail_len = 0;
            } else {
                let mut combined = [0u8; 10];
                let prev = st.server_hello_tail_len;
                let take = sh_slice.len().min(5);
                let combined_len = if sh_slice.len() >= 5 {
                    combined[..5].copy_from_slice(&sh_slice[sh_slice.len() - 5..]);
                    5
                } else {
                    combined[..prev].copy_from_slice(&st.server_hello_tail[..prev]);
                    combined[prev..prev + take].copy_from_slice(sh_slice);
                    prev + take
                };
                let keep = combined_len.min(5);
                st.server_hello_tail[..keep]
                    .copy_from_slice(&combined[combined_len - keep..combined_len]);
                st.server_hello_tail_len = keep;
            }
        }
    }

    pub fn is_tls(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_tls
    }

    pub fn is_tls12_or_above(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_tls12_or_above
    }

    pub fn enable_xtls(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .enable_xtls
    }

    pub fn server_packets_remaining(&self) -> u8 {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .server_packets_to_filter
    }
}

/// Tracks TLS record boundaries across arbitrarily split or coalesced downlink
/// writes so `VisionWriter` can switch to `COMMAND_PADDING_DIRECT` at the exact
/// end of a TLS 1.3 Application Data record even when a 16 KiB+ record spans
/// multiple TCP segments.
#[derive(Default)]
struct TlsRecordTracker {
    hdr_buf: [u8; 5],
    hdr_len: usize,
    remaining_in_record: usize,
    last_record_type: u8,
    saw_app_data: bool,
    broken: bool,
}

impl TlsRecordTracker {
    /// Feeds `buf` into the record boundary tracker and returns `true` if `buf`
    /// ends cleanly on a complete TLS Application Data (`0x17`) record boundary.
    fn feed(&mut self, buf: &[u8]) -> bool {
        if self.broken || buf.is_empty() {
            return false;
        }
        let mut pos = 0usize;
        while pos < buf.len() {
            if self.remaining_in_record > 0 {
                let take = (buf.len() - pos).min(self.remaining_in_record);
                pos += take;
                self.remaining_in_record -= take;
                continue;
            }
            let need = 5 - self.hdr_len;
            let take = (buf.len() - pos).min(need);
            self.hdr_buf[self.hdr_len..self.hdr_len + take].copy_from_slice(&buf[pos..pos + take]);
            self.hdr_len += take;
            pos += take;
            if self.hdr_len == 5 {
                let content_type = self.hdr_buf[0];
                let major = self.hdr_buf[1];
                let rec_len = u16::from_be_bytes([self.hdr_buf[3], self.hdr_buf[4]]) as usize;
                if !matches!(content_type, 0x14..=0x17) || major != 0x03 || rec_len > 16_384 + 256 {
                    self.broken = true;
                    return false;
                }
                self.last_record_type = content_type;
                if content_type == 0x17 {
                    self.saw_app_data = true;
                }
                self.remaining_in_record = rec_len;
                self.hdr_len = 0;
            }
        }
        !self.broken
            && self.hdr_len == 0
            && self.remaining_in_record == 0
            && self.last_record_type == 0x17
    }
}

/// Returns `true` if `buf` consists of one or more complete TLS records
/// starting with Application Data (`0x17 0x03 0x03`) with exact record alignment.
/// Matches Xray-core's `IsCompleteRecord` so we never switch to direct copy mid-record.
pub(crate) fn is_complete_tls_app_data(buf: &[u8]) -> bool {
    if buf.len() < 6 || !buf.starts_with(&TLS_APPLICATION_DATA_START) {
        return false;
    }
    let mut offset = 0usize;
    while offset < buf.len() {
        if buf.len() - offset < 5 {
            return false;
        }
        let content_type = buf[offset];
        if !matches!(content_type, 0x14..=0x17) || buf[offset + 1] != 0x03 {
            return false;
        }
        let rec_len = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]) as usize;
        offset += 5;
        if rec_len > buf.len() - offset {
            return false;
        }
        offset += rec_len;
    }
    offset == buf.len()
}

/// Async unpadding reader for `xtls-rprx-vision` that transitions `inner` to
/// raw direct-copy reads when `CommandPaddingDirect` (`0x02`) is received (if allowed).
pub(crate) struct VisionReader<R: DirectAsyncRead> {
    inner: R,
    state: Arc<VisionState>,
    allow_direct: bool,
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
    /// The client sent `CommandPaddingDirect` and `inner` now reads raw.
    direct: bool,
}

impl<R: DirectAsyncRead> VisionReader<R> {
    pub fn new(inner: R, state: Arc<VisionState>) -> Self {
        Self::new_with_direct(inner, state, true)
    }

    pub fn new_with_direct(inner: R, state: Arc<VisionState>, allow_direct: bool) -> Self {
        Self {
            inner,
            state,
            allow_direct,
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
            direct: false,
        }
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
                if &self.raw_buf[self.raw_pos..self.raw_pos + 16] == self.state.user_uuid.as_slice()
                {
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

    /// Frees both buffers: once unpadding is over and its last byte is handed out, neither is
    /// used again.
    fn release_buffers(&mut self) {
        self.raw_buf = Vec::new();
        self.raw_pos = 0;
        self.out_buf = Vec::new();
        self.out_pos = 0;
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
                if self.allow_direct {
                    self.inner.enable_direct_read();
                    self.direct = true;
                }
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
}

/// After `CommandPaddingDirect`, once every unpadded byte has been handed out, the client
/// socket carries the inner TLS stream as is and can be spliced.
impl<R: DirectAsyncRead + SpliceSource> SpliceSource for VisionReader<R> {
    fn splice_source(&self) -> Option<SpliceEnd<'_>> {
        let drained = self.out_pos >= self.out_buf.len() && self.raw_pos >= self.raw_buf.len();
        if !self.direct || self.within_padding || !drained {
            return None;
        }
        self.inner.splice_source()
    }
}

impl<R: DirectAsyncRead> AsyncRead for VisionReader<R> {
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
            if this.out_pos < this.out_buf.len() {
                let n = (this.out_buf.len() - this.out_pos).min(out.remaining());
                let slice = &this.out_buf[this.out_pos..this.out_pos + n];
                out.put_slice(slice);
                this.state.filter_client_tls(slice);
                this.out_pos += n;
                if this.out_pos == this.out_buf.len() {
                    this.out_buf.clear();
                    this.out_pos = 0;
                    if !this.within_padding {
                        this.release_buffers();
                    }
                }
                return Poll::Ready(Ok(()));
            }

            if !this.within_padding {
                this.release_buffers();
                let before = out.filled().len();
                match Pin::new(&mut this.inner).poll_read(cx, out) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(())) => {
                        let filled = out.filled();
                        if filled.len() > before {
                            this.state.filter_client_tls(&filled[before..]);
                        }
                        return Poll::Ready(Ok(()));
                    }
                }
            }

            this.process_padding_bytes();
            if this.out_pos < this.out_buf.len() {
                continue;
            }

            if this.raw_pos > 0 {
                this.raw_buf.drain(..this.raw_pos);
                this.raw_pos = 0;
            }
            let mut tmp = [0u8; 16 * 1024];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {
                    let pulled = rbuf.filled().len();
                    if pulled == 0 {
                        if !this.uuid_checked && this.raw_pos < this.raw_buf.len() {
                            this.uuid_checked = true;
                            this.within_padding = false;
                            this.out_buf
                                .extend_from_slice(&this.raw_buf[this.raw_pos..]);
                            this.raw_buf.clear();
                            this.raw_pos = 0;
                            continue;
                        }
                        return Poll::Ready(Ok(()));
                    }
                    this.raw_buf.extend_from_slice(&tmp[..pulled]);
                    this.process_padding_bytes();
                }
            }
        }
    }
}

/// Async padding writer for `xtls-rprx-vision` that transitions `inner` to raw
/// direct-copy writes upon detecting complete inner TLS 1.3 application data.
pub(crate) struct VisionWriter<W: DirectAsyncWrite> {
    inner: W,
    state: Arc<VisionState>,
    allow_direct: bool,
    is_padding: bool,
    write_once_uuid: bool,
    record_tracker: TlsRecordTracker,
    padded_writes: u16,
    pending_write: Vec<u8>,
    pending_pos: usize,
    pending_switch_direct: bool,
    pending_flush_before_direct: bool,
    /// The `CommandPaddingDirect` block left and `inner` now writes raw.
    direct: bool,
}

impl<W: DirectAsyncWrite> VisionWriter<W> {
    pub fn new(inner: W, state: Arc<VisionState>) -> Self {
        Self::new_with_direct(inner, state, true)
    }

    pub fn new_with_direct(inner: W, state: Arc<VisionState>, allow_direct: bool) -> Self {
        Self {
            inner,
            state,
            allow_direct,
            is_padding: true,
            write_once_uuid: true,
            record_tracker: TlsRecordTracker::default(),
            padded_writes: 0,
            pending_write: Vec::new(),
            pending_pos: 0,
            pending_switch_direct: false,
            pending_flush_before_direct: false,
            direct: false,
        }
    }

    #[cfg(test)]
    pub fn inner_mut(&mut self) -> &mut W {
        &mut self.inner
    }

    fn append_padded_chunk(&mut self, content: &[u8], command: u8, long_padding: bool) {
        let content_len = content.len();
        let padding_len = choose_padding_len(content_len, long_padding);

        let uuid_extra = if self.write_once_uuid { 16 } else { 0 };
        self.pending_write
            .reserve(uuid_extra + 5 + content_len + padding_len);
        if self.write_once_uuid {
            self.pending_write.extend_from_slice(&self.state.user_uuid);
            self.write_once_uuid = false;
        }
        self.pending_write.push(command);
        self.pending_write
            .extend_from_slice(&(content_len as u16).to_be_bytes());
        self.pending_write
            .extend_from_slice(&(padding_len as u16).to_be_bytes());
        self.pending_write.extend_from_slice(content);

        if padding_len > 0 {
            let start = self.pending_write.len();
            self.pending_write.resize(start + padding_len, 0);
            let _ = getrandom::fill(&mut self.pending_write[start..]);
        }
    }

    fn encode_padded(&mut self, buf: &[u8]) {
        self.state.filter_server_tls(buf);
        self.padded_writes = self.padded_writes.saturating_add(1);
        let on_app_data_boundary = self.record_tracker.feed(buf);

        let is_tls = self.state.is_tls();
        let is_tls12_or_above = self.state.is_tls12_or_above();
        let enable_xtls = self.allow_direct && self.state.enable_xtls();
        let complete_app_data = is_tls
            && (on_app_data_boundary
                || (self.record_tracker.broken && is_complete_tls_app_data(buf)));
        let saw_app_data = is_tls
            && (self.record_tracker.saw_app_data || buf.starts_with(&TLS_APPLICATION_DATA_START));

        let (final_cmd, long_padding, stop_padding, switch_direct) =
            if enable_xtls && complete_app_data {
                (COMMAND_PADDING_DIRECT, true, true, true)
            } else if !enable_xtls && saw_app_data {
                // Non-XTLS TLS (e.g. TLS 1.2, CCM-8, or allow_direct=false): outer TLS
                // continues framing, so we can exit padding as soon as Application Data
                // starts without requiring exact record alignment.
                (COMMAND_PADDING_END, true, true, false)
            } else if (!is_tls12_or_above && self.state.server_packets_remaining() <= 1)
                || (self.state.server_packets_remaining() == 0
                    && (self.record_tracker.broken
                        || self.padded_writes >= MAX_PADDING_WRITES_BEFORE_END))
            {
                (COMMAND_PADDING_END, is_tls, true, false)
            } else {
                (COMMAND_PADDING_CONTINUE, is_tls, false, false)
            };

        let mut chunks = buf.chunks(MAX_PADDED_CONTENT_CHUNK).peekable();
        while let Some(chunk) = chunks.next() {
            let is_last = chunks.peek().is_none();
            let cmd = if is_last {
                final_cmd
            } else {
                COMMAND_PADDING_CONTINUE
            };
            self.append_padded_chunk(chunk, cmd, long_padding);
        }

        if stop_padding {
            self.is_padding = false;
        }
        if switch_direct {
            self.pending_switch_direct = true;
        }
    }

    fn poll_drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_pos < self.pending_write.len() {
            match Pin::new(&mut self.inner)
                .poll_write(cx, &self.pending_write[self.pending_pos..])
            {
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
        if !self.pending_write.is_empty() {
            self.pending_write.clear();
            self.pending_pos = 0;
        }
        if self.pending_switch_direct {
            self.pending_switch_direct = false;
            self.pending_flush_before_direct = true;
        }
        if self.pending_flush_before_direct {
            match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {
                    self.pending_flush_before_direct = false;
                    self.inner.enable_direct_write();
                    self.direct = true;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// After the switch to direct copy has been written and flushed, the target's bytes go to the
/// client socket unchanged and can be spliced.
impl<W: DirectAsyncWrite + SpliceSink> SpliceSink for VisionWriter<W> {
    fn splice_sink(&self) -> Option<SpliceEnd<'_>> {
        let idle = self.pending_pos >= self.pending_write.len()
            && !self.pending_switch_direct
            && !self.pending_flush_before_direct;
        if !self.direct || self.is_padding || !idle {
            return None;
        }
        self.inner.splice_sink()
    }
}

impl<W: DirectAsyncWrite> AsyncWrite for VisionWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.poll_drain_pending(cx)?.is_pending() {
            return Poll::Pending;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !this.is_padding {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        this.encode_padded(buf);
        // Best-effort immediate flush of the encoded padded block; any remaining
        // bytes will be drained by subsequent poll_write / poll_flush / poll_shutdown.
        let _ = this.poll_drain_pending(cx)?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.poll_drain_pending(cx)?.is_pending() {
            return Poll::Pending;
        }
        // Relays flush when they run out of data: keep no buffer while the connection is idle.
        this.pending_write = Vec::new();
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

fn choose_padding_len(content_len: usize, long_padding: bool) -> usize {
    let mut r = [0u8; 2];
    let _ = getrandom::fill(&mut r);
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
