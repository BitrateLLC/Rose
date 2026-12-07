use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn connected_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test listener");
    let address = listener.local_addr().expect("test listener address");
    let (client, server) = tokio::join!(TcpStream::connect(address), listener.accept());
    let client = client.expect("connect test listener");
    let (server, _) = server.expect("accept test connection");
    (server, client)
}

#[tokio::test]
async fn none_is_lazy_and_round_trips() {
    let (server, mut client) = connected_pair().await;
    let (mut reader, mut writer) = wrap(server, ObfsMode::None);
    assert_eq!(reader.read(&mut []).await.expect("empty read"), 0);
    client.write_all(b"request").await.expect("write request");
    let mut request = [0u8; 7];
    reader
        .read_exact(&mut request)
        .await
        .expect("read request");
    assert_eq!(&request, b"request");
    writer.write_all(b"response").await.expect("write response");
    let mut response = [0u8; 8];
    client
        .read_exact(&mut response)
        .await
        .expect("read response");
    assert_eq!(&response, b"response");
}

#[tokio::test]
async fn http_preserves_body_read_with_header() {
    let (server, mut client) = connected_pair().await;
    let (mut reader, _) = wrap(server, ObfsMode::Http);
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: example\r\n\r\nsalt-and-record")
        .await
        .expect("write HTTP request");

    let mut body = [0u8; 15];
    reader.read_exact(&mut body).await.expect("read HTTP body");
    assert_eq!(&body, b"salt-and-record");
}

#[tokio::test]
async fn http_rejects_an_unbounded_header() {
    let (server, mut client) = connected_pair().await;
    let (mut reader, _) = wrap(server, ObfsMode::Http);
    let writer_task = tokio::spawn(async move {
        let _ = client.write_all(&vec![b'x'; MAX_HTTP_HEADER + 1]).await;
    });
    let mut byte = [0u8; 1];
    let error = reader
        .read(&mut byte)
        .await
        .expect_err("oversized header should fail");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    writer_task.await.unwrap();
}

#[tokio::test]
async fn http_writer_prefixes_response_without_losing_payload() {
    let (server, mut client) = connected_pair().await;
    let (_, mut writer) = wrap(server, ObfsMode::Http);
    writer
        .write_all(b"salt-and-record")
        .await
        .expect("write HTTP payload");

    // The response is generated per connection, so parse it off the wire.
    let mut wire = Vec::new();
    let header_len = loop {
        let mut chunk = [0u8; 512];
        let n = client.read(&mut chunk).await.expect("read HTTP response");
        assert!(n > 0, "connection closed before HTTP response");
        wire.extend_from_slice(&chunk[..n]);
        if let Some(pos) = wire.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    while wire.len() < header_len + 15 {
        let mut chunk = [0u8; 64];
        let n = client.read(&mut chunk).await.expect("read payload");
        assert!(n > 0);
        wire.extend_from_slice(&chunk[..n]);
    }
    let header_text = std::str::from_utf8(&wire[..header_len]).expect("UTF-8 HTTP response");
    assert!(header_text.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
    assert!(header_text.contains("Server: nginx/1."));
    assert!(header_text.contains("Date: "));
    assert!(header_text.contains(" GMT\r\n"));
    assert!(header_text.contains("Upgrade: websocket\r\n"));
    assert!(header_text.contains("Connection: Upgrade\r\n"));
    assert!(header_text.contains("Sec-WebSocket-Accept: "));
    assert_eq!(&wire[header_len..], b"salt-and-record");

    // Each connection gets its own response (fresh Sec-WebSocket-Accept).
    assert_ne!(http_server_response(), http_server_response());
}

fn tls_client_wire(first: &[u8], follow_up: &[u8]) -> Vec<u8> {
    let mut wire = vec![0u8; TLS_CLIENT_HELLO_PAYLOAD_OFFSET - 2];
    wire.extend_from_slice(&(first.len() as u16).to_be_bytes());
    wire.extend_from_slice(first);
    wire.extend_from_slice(&[0u8; TLS_CLIENT_HELLO_NAME_HEADER_LEN - 2]);
    wire.extend_from_slice(&(3u16).to_be_bytes());
    wire.extend_from_slice(b"tls");
    wire.extend_from_slice(&[0u8; TLS_CLIENT_HELLO_TRAILER_LEN]);
    wire.extend_from_slice(&[0x17, 0x03, 0x03]);
    wire.extend_from_slice(&(follow_up.len() as u16).to_be_bytes());
    wire.extend_from_slice(follow_up);
    wire
}

#[tokio::test]
async fn tls_reader_extracts_client_hello_and_records() {
    let (server, mut client) = connected_pair().await;
    let (mut reader, _) = wrap(server, ObfsMode::Tls);
    client
        .write_all(&tls_client_wire(b"first", b"second"))
        .await
        .expect("write TLS-shaped request");

    let mut first = [0u8; 5];
    reader
        .read_exact(&mut first)
        .await
        .expect("read ClientHello payload");
    assert_eq!(&first, b"first");
    let mut second = [0u8; 6];
    reader
        .read_exact(&mut second)
        .await
        .expect("read TLS record payload");
    assert_eq!(&second, b"second");
    client.shutdown().await.unwrap();
    assert_eq!(reader.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test]
async fn tls_writer_embeds_first_payload_and_frames_follow_up() {
    let (server, mut client) = connected_pair().await;
    let (_, mut writer) = wrap(server, ObfsMode::Tls);
    writer
        .write_all(b"first")
        .await
        .expect("write first TLS payload");
    writer
        .write_all(b"second")
        .await
        .expect("write second TLS payload");

    let mut wire = vec![0u8; TLS_SERVER_HELLO_PAYLOAD_OFFSET + 5 + 5 + 6];
    client
        .read_exact(&mut wire)
        .await
        .expect("read TLS-shaped response");
    // Timestamp (11..15), random (15..43), and session ID (44..76) are non-zero.
    assert_ne!(&wire[11..15], &[0u8; 4]);
    assert_ne!(&wire[15..43], &[0u8; 28]);
    assert_ne!(&wire[44..76], &[0u8; 32]);
    assert_eq!(u16::from_be_bytes([wire[0x69], wire[0x6a]]), 5);
    assert_eq!(&wire[TLS_SERVER_HELLO_PAYLOAD_OFFSET..0x70], b"first");
    let follow_up_start = TLS_SERVER_HELLO_PAYLOAD_OFFSET + 5;
    assert_eq!(
        &wire[follow_up_start..follow_up_start + 3],
        &[0x17, 0x03, 0x03]
    );
    assert_eq!(
        u16::from_be_bytes([wire[follow_up_start + 3], wire[follow_up_start + 4]]),
        6
    );
    assert_eq!(&wire[follow_up_start + 5..], b"second");
}

#[test]
fn tls_writer_embeds_up_to_16k_in_server_hello_and_randomizes_handshakes() {
    let payload = vec![0x5a; 4096];
    let first = TlsWriter::<tokio::io::Sink>::first_response(&payload).unwrap();
    let second = TlsWriter::<tokio::io::Sink>::first_response(&payload).unwrap();
    assert_eq!(first.len(), TLS_SERVER_HELLO_PAYLOAD_OFFSET + payload.len());
    assert_eq!(
        u16::from_be_bytes([first[0x69], first[0x6a]]) as usize,
        payload.len()
    );
    assert_eq!(&first[TLS_SERVER_HELLO_PAYLOAD_OFFSET..], payload.as_slice());
    assert_ne!(&first[15..43], &second[15..43]);
    assert_ne!(&first[44..76], &second[44..76]);
}

#[tokio::test]
async fn tls_wraps_an_encrypted_v5_ping_and_response() {
    use crate::protocol::{COMMAND_PING, REPLY_PONG, REQUEST_VERSION, SALT_LEN};
    use crate::record::{derive_aead, RecordReader, RecordWriter};
    use crate::session::OutboundRecords;
    use crate::{Endpoint, ServerConfig, SnellServer};

    let (server, mut peer) = connected_pair().await;
    let psk = b"test snell server psk";
    let mut config = ServerConfig::new(Endpoint::from(server.local_addr().unwrap()), psk);
    config.obfs_mode = ObfsMode::Tls;
    let server_impl = SnellServer::new(config).unwrap();
    let task = tokio::spawn(async move { server_impl.serve_connection(server).await });
    let mut request = Vec::new();
    RecordWriter::new(&mut request, psk)
        .unwrap()
        .send_record(&[REQUEST_VERSION, COMMAND_PING, 0])
        .await
        .unwrap();
    peer.write_all(&tls_client_wire(&request, &[]))
        .await
        .unwrap();

    let mut header = [0; TLS_SERVER_HELLO_PAYLOAD_OFFSET];
    peer.read_exact(&mut header).await.unwrap();
    let end = header.len();
    let length = u16::from_be_bytes([header[end - 2], header[end - 1]]) as usize;
    let mut response = vec![0; length];
    peer.read_exact(&mut response).await.unwrap();
    let (salt, body) = response.split_at(SALT_LEN);
    let cipher = derive_aead(psk, salt.try_into().unwrap()).unwrap();
    let mut records = RecordReader::new(body, cipher);
    assert_eq!(records.read_record().await.unwrap().unwrap(), [REPLY_PONG]);
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn wrapping_does_not_read_before_use() {
    let (server, client) = connected_pair().await;
    let (_reader, _writer) = wrap(server, ObfsMode::Http);
    drop(client);
}
