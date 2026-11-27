use super::*;
use std::pin::Pin;
use std::sync::atomic::AtomicBool;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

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
fn vision_state_filters_tls13_vs_tls12() {
    let uuid = Uuid::from_bytes([0x11; 16]);
    let state = VisionState::new(uuid);

    state.filter_tls(&[0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00]);
    assert!(state.is_tls());
    assert!(!state.enable_xtls());

    state.filter_tls(&[0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00]);
    assert!(!state.enable_xtls());

    state.filter_tls(&[
        0x16, 0x03, 0x03, 0x00, 0x0c, 0x02, 0x00, 0x00, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04,
    ]);
    assert!(state.enable_xtls());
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

    writer.write_all(b"\x17\x03\x03app1").await.unwrap();
    assert!(writer.inner_mut().direct);

    writer.write_all(b"\x17\x03\x03app2-raw").await.unwrap();
    assert_eq!(writer.inner_mut().direct_bytes, b"\x17\x03\x03app2-raw");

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
    expected.extend_from_slice(b"\x17\x03\x03app1");
    assert_eq!(decoded, expected);
    assert!(direct_flag.load(Ordering::Acquire));
}

#[tokio::test]
async fn vision_writer_ends_padding_for_non_tls_traffic() {
    let uuid = Uuid::from_bytes([0x44; 16]);
    let state = VisionState::new(uuid);
    let mut writer = VisionWriter::new(MockDirectWriter::new(), state);

    writer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
    assert!(!writer.inner_mut().direct);

    let enc = &writer.inner_mut().encrypted;
    assert_eq!(&enc[..16], uuid.as_bytes());
    assert_eq!(enc[16], COMMAND_PADDING_END);
}
