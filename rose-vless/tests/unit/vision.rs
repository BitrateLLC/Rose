use super::*;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

struct MockDirectReader {
    data: Vec<u8>,
    pos: usize,
    direct_enabled: Arc<AtomicBool>,
    max_chunk: usize,
}

impl DirectAsyncRead for MockDirectReader {
    fn enable_direct_read(&mut self) {
        self.direct_enabled.store(true, Ordering::Release);
    }
}

impl AsyncRead for MockDirectReader {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let avail = this.data.len() - this.pos;
        if avail == 0 {
            return Poll::Ready(Ok(()));
        }
        let n = avail.min(buf.remaining()).min(this.max_chunk);
        buf.put_slice(&this.data[this.pos..this.pos + n]);
        this.pos += n;
        Poll::Ready(Ok(()))
    }
}

struct MockDirectWriter {
    encrypted: Vec<u8>,
    direct_bytes: Vec<u8>,
    direct: bool,
}

impl MockDirectWriter {
    fn new() -> Self {
        Self {
            encrypted: Vec::new(),
            direct_bytes: Vec::new(),
            direct: false,
        }
    }
}

impl DirectAsyncWrite for MockDirectWriter {
    fn enable_direct_write(&mut self) {
        self.direct = true;
    }
}

impl AsyncWrite for MockDirectWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.direct {
            this.direct_bytes.extend_from_slice(buf);
        } else {
            this.encrypted.extend_from_slice(buf);
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[test]
fn vision_state_filters_tls13_vs_tls12_and_ccm8_and_fragmented_sh() {
    let uuid = Uuid::from_bytes([0x11; 16]);

    // TLS 1.2 ServerHello does not enable XTLS, and client uplink bytes cannot
    // pollute fragmented ServerHello detection.
    let st12 = VisionState::new(uuid);
    st12.filter_client_tls(&[0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00]);
    assert!(st12.is_tls());
    assert!(!st12.enable_xtls());
    st12.filter_server_tls(&[0x16, 0x03, 0x03, 0x00, 0x0a, 0x02, 0x00, 0x00]);
    // Client injects TLS 1.3 supported_versions bytes on uplink during fragmented SH:
    st12.filter_client_tls(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    assert!(!st12.enable_xtls());
    st12.filter_server_tls(&[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    assert!(st12.is_tls12_or_above());
    assert!(!st12.enable_xtls());

    // Fragmented TLS 1.3 ServerHello across two chunks enables XTLS.
    let st13 = VisionState::new(uuid);
    st13.filter_server_tls(&[0x16, 0x03, 0x03, 0x00, 0x0c, 0x02, 0x00, 0x00]);
    assert!(!st13.enable_xtls());
    st13.filter_server_tls(&[0x00, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x00]);
    assert!(st13.enable_xtls());

    // TLS 1.3 with TLS_AES_128_CCM_8_SHA256 (0x1305) must NOT enable XTLS.
    let st_ccm8 = VisionState::new(uuid);
    let mut sh_ccm8 = vec![0x16, 0x03, 0x03, 0x00, 0x35, 0x02, 0x00, 0x00, 0x31, 0x03, 0x03];
    sh_ccm8.extend_from_slice(&[0xaa; 32]); // random (bytes 11..43)
    sh_ccm8.push(0x00); // session_id_len = 0 (byte 43)
    sh_ccm8.extend_from_slice(&[0x13, 0x05]); // cipher suite 0x1305
    sh_ccm8.push(0x00); // compression
    sh_ccm8.extend_from_slice(&[0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    st_ccm8.filter_server_tls(&sh_ccm8);
    assert!(st_ccm8.is_tls12_or_above());
    assert!(!st_ccm8.enable_xtls());

    // Complete vs incomplete TLS application data framing check.
    assert!(is_complete_tls_app_data(b"\x17\x03\x03\x00\x04app1"));
    assert!(!is_complete_tls_app_data(b"\x17\x03\x03\x00\x05app1"));
}

#[tokio::test]
async fn vision_writer_switches_direct_after_fragmented_16k_tls13_record() {
    let uuid = Uuid::from_bytes([0x55; 16]);
    let state = VisionState::new(uuid);
    let mut writer = VisionWriter::new(MockDirectWriter::new(), Arc::clone(&state));

    let sh = [
        0x16, 0x03, 0x03, 0x00, 0x0a, 0x02, 0x00, 0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04,
    ];
    writer.write_all(&sh).await.unwrap();
    assert!(state.enable_xtls());
    assert!(!writer.inner_mut().direct);

    // Full 16,401-byte TLS 1.3 Application Data record (5-byte header + 16,384 + 17 = 16,406 bytes)
    // split across two writes (16,384 + 22 bytes), mimicking the old BUF_SIZE split.
    let rec_len: u16 = 16_384 + 17;
    let mut big_rec = Vec::with_capacity(5 + rec_len as usize);
    big_rec.extend_from_slice(&[0x17, 0x03, 0x03]);
    big_rec.extend_from_slice(&rec_len.to_be_bytes());
    big_rec.resize(5 + rec_len as usize, 0xab);

    writer.write_all(&big_rec[..16_384]).await.unwrap();
    writer.flush().await.unwrap();
    assert!(!writer.inner_mut().direct);

    writer.write_all(&big_rec[16_384..]).await.unwrap();
    writer.flush().await.unwrap();
    assert!(writer.inner_mut().direct);
}

#[tokio::test]
async fn vision_reader_unpads_fragmented_stream_and_switches_direct() {
    let uuid = Uuid::from_bytes([0x22; 16]);
    let state = VisionState::new(uuid);
    let direct_flag = Arc::new(AtomicBool::new(false));

    let mut wire = Vec::new();
    wire.extend_from_slice(uuid.as_bytes());
    wire.push(COMMAND_PADDING_CONTINUE);
    wire.extend_from_slice(&5u16.to_be_bytes());
    wire.extend_from_slice(&3u16.to_be_bytes());
    wire.extend_from_slice(b"hello");
    wire.extend_from_slice(&[0xff; 3]);
    wire.push(COMMAND_PADDING_DIRECT);
    wire.extend_from_slice(&6u16.to_be_bytes());
    wire.extend_from_slice(&2u16.to_be_bytes());
    wire.extend_from_slice(b" world");
    wire.extend_from_slice(&[0xee; 2]);
    wire.extend_from_slice(b"!raw!");

    let mock = MockDirectReader {
        data: wire,
        pos: 0,
        direct_enabled: Arc::clone(&direct_flag),
        max_chunk: 1,
    };
    let mut reader = VisionReader::new(mock, state);
    let mut out = Vec::new();
    let mut buf = [0u8; 64];
    loop {
        let n = reader.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }

    assert_eq!(out, b"hello world!raw!");
    assert!(direct_flag.load(Ordering::Acquire));
}

#[tokio::test]
async fn vision_writer_pads_tls13_handshake_then_switches_to_direct() {
    let uuid = Uuid::from_bytes([0x33; 16]);
    let state = VisionState::new(uuid);
    let mut writer = VisionWriter::new(MockDirectWriter::new(), Arc::clone(&state));

    let sh = [
        0x16, 0x03, 0x03, 0x00, 0x0a, 0x02, 0x00, 0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04,
    ];
    writer.write_all(&sh).await.unwrap();
    assert!(state.enable_xtls());
    assert!(!writer.inner_mut().direct);

    let app1 = b"\x17\x03\x03\x00\x04app1";
    writer.write_all(app1).await.unwrap();
    writer.flush().await.unwrap();
    assert!(writer.inner_mut().direct);

    let app2 = b"\x17\x03\x03\x00\x08app2-raw";
    writer.write_all(app2).await.unwrap();
    writer.flush().await.unwrap();
    assert_eq!(writer.inner_mut().direct_bytes, app2);

    let encrypted = writer.inner_mut().encrypted.clone();
    let direct_flag = Arc::new(AtomicBool::new(false));
    let mut reader = VisionReader::new(
        MockDirectReader {
            data: encrypted,
            pos: 0,
            direct_enabled: Arc::clone(&direct_flag),
            max_chunk: 7,
        },
        VisionState::new(uuid),
    );
    let mut decoded = Vec::new();
    let mut buf = [0u8; 64];
    loop {
        let n = reader.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        decoded.extend_from_slice(&buf[..n]);
    }
    let mut expected = sh.to_vec();
    expected.extend_from_slice(app1);
    assert_eq!(decoded, expected);
    assert!(direct_flag.load(Ordering::Acquire));
}

#[tokio::test]
async fn vision_writer_ends_padding_for_non_tls_traffic() {
    let uuid = Uuid::from_bytes([0x44; 16]);
    let state = VisionState::new(uuid);
    let mut writer = VisionWriter::new(MockDirectWriter::new(), state);

    for _ in 0..7 {
        writer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
    }
    writer.flush().await.unwrap();
    assert!(!writer.inner_mut().direct);

    // 8th write is after COMMAND_PADDING_END and goes unpadded over outer TLS.
    let before = writer.inner_mut().encrypted.len();
    writer.write_all(b"plain-after-end").await.unwrap();
    writer.flush().await.unwrap();
    let enc = &writer.inner_mut().encrypted;
    assert_eq!(&enc[..16], uuid.as_bytes());
    assert_eq!(&enc[before..], b"plain-after-end");
}
