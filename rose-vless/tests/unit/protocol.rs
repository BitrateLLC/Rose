use super::*;
use rose_core::address::encode_v2ray_destination;
use rose_core::Address;
use std::io::Cursor;
use std::net::Ipv4Addr;

#[tokio::test]
async fn parses_vless_tcp_udp_and_mux_requests() {
    let uuid: Uuid = "bf000d23-0752-40b4-affe-68f7707a9661".parse().unwrap();

    let mut raw = Vec::new();
    raw.push(PROTOCOL_VERSION);
    raw.extend_from_slice(uuid.as_bytes());
    raw.push(0);
    raw.push(COMMAND_TCP);
    encode_v2ray_destination(&Destination::domain("example.org", 443), &mut raw).unwrap();

    let req = read_request(&mut Cursor::new(&raw)).await.unwrap();
    assert_eq!(req.version, PROTOCOL_VERSION);
    assert_eq!(req.uuid, uuid);
    assert_eq!(req.addons, Addons::default());
    assert_eq!(req.command, Command::Tcp);
    assert_eq!(req.destination, Some(Destination::domain("example.org", 443)));

    let flow = b"xtls-rprx-vision";
    let seed = b"\xde\xad\xbe\xef";
    let mut addons = Vec::new();
    addons.push((1 << 3) | 2);
    addons.push(flow.len() as u8);
    addons.extend_from_slice(flow);
    addons.push((2 << 3) | 2);
    addons.push(seed.len() as u8);
    addons.extend_from_slice(seed);
    addons.push(3 << 3);
    addons.push(42);

    let mut mux_raw = Vec::new();
    mux_raw.push(PROTOCOL_VERSION);
    mux_raw.extend_from_slice(uuid.as_bytes());
    mux_raw.push(addons.len() as u8);
    mux_raw.extend_from_slice(&addons);
    mux_raw.push(COMMAND_MUX);

    let req = read_request(&mut Cursor::new(&mux_raw)).await.unwrap();
    assert_eq!(req.command, Command::Mux);
    assert_eq!(req.destination, None);
    assert_eq!(req.addons.flow, "xtls-rprx-vision");
    assert_eq!(req.addons.seed, seed);
}

#[tokio::test]
async fn rejects_invalid_vless_headers() {
    let uuid: Uuid = "bf000d23-0752-40b4-affe-68f7707a9661".parse().unwrap();

    let mut bad_ver = vec![0x01];
    bad_ver.extend_from_slice(uuid.as_bytes());
    bad_ver.push(0);
    assert!(matches!(
        read_request(&mut Cursor::new(&bad_ver)).await,
        Err(Error::BadVersion(0x01))
    ));

    let mut bad_cmd = vec![0x00];
    bad_cmd.extend_from_slice(uuid.as_bytes());
    bad_cmd.push(0);
    bad_cmd.push(0x09);
    assert!(matches!(
        read_request(&mut Cursor::new(&bad_cmd)).await,
        Err(Error::UnsupportedCommand(0x09))
    ));

    assert!(matches!(
        decode_addons(&[(1 << 3) | 2, 10, b'a', b'b']),
        Err(Error::InvalidAddons)
    ));
}

#[tokio::test]
async fn response_writer_prepends_header_lazily_and_frames_udp() {
    let mut sink = Vec::new();
    {
        let mut writer = ResponseWriter::new(&mut sink);
        writer.write_all(b"hello").await.unwrap();
        writer.write_all(b" world").await.unwrap();
    }
    assert_eq!(sink, b"\x00\x00hello world");

    let mut empty_sink = Vec::new();
    {
        let mut writer = ResponseWriter::new(&mut empty_sink);
        writer.ensure_header_written().await.unwrap();
        writer.ensure_header_written().await.unwrap();
    }
    assert_eq!(empty_sink, vec![0x00, 0x00]);

    let mut udp_sink = Vec::new();
    {
        let mut writer = ResponseWriter::new(&mut udp_sink);
        writer.write_udp_packet(b"one").await.unwrap();
        writer.write_udp_packet(b"two!").await.unwrap();
    }
    assert_eq!(udp_sink, b"\x00\x00\x00\x03one\x00\x04two!");

    let mut pkt_reader = UdpPacketReader::new(Cursor::new(&udp_sink[2..]));
    assert_eq!(pkt_reader.read_packet().await.unwrap().unwrap(), b"one");
    assert_eq!(pkt_reader.read_packet().await.unwrap().unwrap(), b"two!");
    assert_eq!(pkt_reader.read_packet().await.unwrap(), None);

    let mut udp_req = vec![PROTOCOL_VERSION];
    udp_req.extend_from_slice(&[0x11; 16]);
    udp_req.push(0);
    udp_req.push(COMMAND_UDP);
    encode_v2ray_destination(
        &Destination::new(Address::Ipv4(Ipv4Addr::LOCALHOST), 53),
        &mut udp_req,
    )
    .unwrap();
    let parsed = read_request(&mut Cursor::new(&udp_req)).await.unwrap();
    assert_eq!(parsed.command, Command::Udp);
}

/// Records every `poll_write` call so tests can see how bytes are split into writes
/// (each write is one TLS record on a TLS transport).
#[derive(Default)]
struct WriteLog(Vec<Vec<u8>>);

impl AsyncWrite for WriteLog {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().0.push(buf.to_vec());
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn response_header_shares_first_write_with_payload() {
    use tokio::io::AsyncWriteExt;
    let mut log = WriteLog::default();
    {
        let mut writer = ResponseWriter::new(&mut log);
        writer.write_all(b"hello").await.unwrap();
        writer.write_all(b"world").await.unwrap();
        writer.shutdown().await.unwrap();
    }
    assert_eq!(log.0[0], [&[PROTOCOL_VERSION, 0][..], b"hello"].concat());
    assert_eq!(log.0[1], b"world");

    let mut log = WriteLog::default();
    ResponseWriter::new(&mut log).shutdown().await.unwrap();
    assert_eq!(log.0, vec![vec![PROTOCOL_VERSION, 0]]);
}
