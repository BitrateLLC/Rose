use super::*;
use crate::{BoxFuture, Dialer, SessionContext, SnellUser};
use crate::protocol::{
    COMMAND_CONNECT, COMMAND_CONNECT_V2, COMMAND_PING, COMMAND_UDP, NON_REUSABLE_EOF_CODE,
    NON_REUSABLE_EOF_MESSAGE, REMOTE_EOF_CODE, REMOTE_EOF_MESSAGE, REPLY_ERROR, REPLY_PONG,
    REPLY_TUNNEL, REQUEST_VERSION,
};
use crate::session::OutboundRecords;
use std::io;
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::OwnedReadHalf;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const PSK: &[u8] = b"loopback-test-psk";
const TIMEOUT: Duration = Duration::from_secs(5);

async fn connect_pair_with_server(
    server: SnellServer,
) -> (TcpStream, tokio::task::JoinHandle<Result<()>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let worker = tokio::spawn(async move {
        let (peer, _) = listener.accept().await.unwrap();
        server.serve_connection(peer).await
    });
    let socket = TcpStream::connect(address).await.unwrap();
    (socket, worker)
}

async fn read_v5_reader(mut read_half: OwnedReadHalf) -> RecordReader<OwnedReadHalf> {
    let mut salt = [0; SALT_LEN];
    read_half.read_exact(&mut salt).await.unwrap();
    RecordReader::new(read_half, derive_aead(PSK, &salt).unwrap())
}

fn build_connect(cmd: u8, user_key: &[u8], port: u16, early: &[u8]) -> Vec<u8> {
    let mut request = vec![REQUEST_VERSION, cmd, user_key.len() as u8];
    request.extend_from_slice(user_key);
    request.push(9);
    request.extend_from_slice(b"127.0.0.1");
    request.extend_from_slice(&port.to_be_bytes());
    request.extend_from_slice(early);
    request
}

#[tokio::test]
async fn v5_http_obfs_reuses_tcp_connection_for_udp() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = echo.local_addr().unwrap().port();
    let echo_worker = tokio::spawn(async move {
        let (mut peer, _) = echo.accept().await.unwrap();
        let mut data = Vec::new();
        peer.read_to_end(&mut data).await.unwrap();
        peer.write_all(&data).await.unwrap();
    });

    let mut config = ServerConfig::new(Endpoint::new("127.0.0.1", 0), PSK);
    config.obfs_mode = ObfsMode::Http;
    let server = SnellServer::new(config).unwrap();
    let (socket, worker) = connect_pair_with_server(server).await;
    let (read_half, mut write_half) = socket.into_split();

    write_half
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut writer = RecordWriter::new(write_half, PSK).unwrap();
    writer
        .send_record(&build_connect(COMMAND_CONNECT_V2, b"", tcp_port, b"early data"))
        .await
        .unwrap();
    writer.send_record(&[]).await.unwrap();

    let mut input = BufReader::new(read_half);
    let mut line = String::new();
    input.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("HTTP/1.1 101 "));
    loop {
        line.clear();
        assert_ne!(input.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            break;
        }
    }
    let mut salt = [0; SALT_LEN];
    input.read_exact(&mut salt).await.unwrap();
    let mut reader = RecordReader::new(input, derive_aead(PSK, &salt).unwrap());
    let first = reader.read_record().await.unwrap().unwrap();
    assert_eq!(first[0], REPLY_TUNNEL);
    let mut result = first[1..].to_vec();
    while let Some(data) = reader.read_record().await.unwrap() {
        result.extend_from_slice(&data);
    }
    assert_eq!(result, b"early data");
    echo_worker.await.unwrap();

    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = target.local_addr().unwrap().port().to_be_bytes();
    writer
        .send_record(&[REQUEST_VERSION, COMMAND_UDP, 0])
        .await
        .unwrap();
    assert_eq!(reader.read_record().await.unwrap().unwrap(), [REPLY_TUNNEL]);
    let payload = vec![0x25; 8192];
    let mut request = vec![1, 0, 4, 127, 0, 0, 1, udp_port[0], udp_port[1]];
    request.extend_from_slice(&payload);
    writer.send_record(&request).await.unwrap();
    let mut buffer = vec![0; payload.len() + 1];
    let (length, peer) = tokio::time::timeout(TIMEOUT, target.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..length], payload);
    target.send_to(&buffer[..length], peer).await.unwrap();
    let response = reader.read_record().await.unwrap().unwrap();
    assert_eq!(response, request[2..]);
    writer.send_record(&[]).await.unwrap();
    worker.await.unwrap().unwrap();
}

#[tokio::test]
async fn v5_rejects_replayed_salt() {
    let config = ServerConfig::new(Endpoint::new("127.0.0.1", 0), PSK);
    let server = SnellServer::new(config).unwrap();

    let mut wire = Vec::new();
    RecordWriter::new(&mut wire, PSK)
        .unwrap()
        .send_record(&[REQUEST_VERSION, COMMAND_PING, 0])
        .await
        .unwrap();

    let (first_client, first_worker) = connect_pair_with_server(server.clone()).await;
    let (first_read, mut first_write) = first_client.into_split();
    first_write.write_all(&wire).await.unwrap();
    let mut reader = read_v5_reader(first_read).await;
    assert_eq!(reader.read_record().await.unwrap().unwrap(), [REPLY_PONG]);
    first_worker.await.unwrap().unwrap();

    let (mut replay_client, replay_worker) = connect_pair_with_server(server).await;
    replay_client.write_all(&wire).await.unwrap();
    let err = replay_worker.await.unwrap().unwrap_err();
    assert!(matches!(err, Error::DuplicateSalt));
}

#[tokio::test]
async fn v5_ping_ignores_nonzero_client_id_len_byte() {
    let config = ServerConfig::new(Endpoint::new("127.0.0.1", 0), PSK);
    let server = SnellServer::new(config).unwrap();
    let (socket, worker) = connect_pair_with_server(server).await;
    let (read_half, write_half) = socket.into_split();
    let mut writer = RecordWriter::new(write_half, PSK).unwrap();
    writer
        .send_record(&[REQUEST_VERSION, COMMAND_PING, 0x7f])
        .await
        .unwrap();
    let mut reader = read_v5_reader(read_half).await;
    assert_eq!(reader.read_record().await.unwrap().unwrap(), [REPLY_PONG]);
    worker.await.unwrap().unwrap();
}

#[tokio::test]
async fn v5_reusable_drains_late_client_data_after_target_closes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target_worker = tokio::spawn(async move {
        let (mut first, _) = listener.accept().await.unwrap();
        let mut req = [0u8; 4];
        first.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"req1");
        first.write_all(b"quick").await.unwrap();
        drop(first);

        let (mut second, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        second.read_to_end(&mut buf).await.unwrap();
        second.write_all(&buf).await.unwrap();
    });

    let server = SnellServer::new(ServerConfig::new(Endpoint::new("127.0.0.1", 0), PSK)).unwrap();
    let (socket, worker) = connect_pair_with_server(server).await;
    let (read_half, write_half) = socket.into_split();
    let mut writer = RecordWriter::new(write_half, PSK).unwrap();

    writer
        .send_record(&build_connect(COMMAND_CONNECT_V2, b"", port, b"req1"))
        .await
        .unwrap();
    let mut reader = read_v5_reader(read_half).await;
    let first = reader.read_record().await.unwrap().unwrap();
    assert_eq!(first, b"\x00quick");
    assert!(reader.read_record().await.unwrap().is_none());

    // Client sends late data after target closed, then zero-chunk.
    writer.send_record(b"late trailing bytes").await.unwrap();
    writer.send_record(&[]).await.unwrap();

    // Reuse the same tunnel for a second logical connection.
    writer
        .send_record(&build_connect(COMMAND_CONNECT_V2, b"", port, b"req2"))
        .await
        .unwrap();
    writer.send_record(&[]).await.unwrap();
    let second = reader.read_record().await.unwrap().unwrap();
    assert_eq!(second, b"\x00req2");
    assert!(reader.read_record().await.unwrap().is_none());

    drop((reader, writer));
    target_worker.await.unwrap();
    worker.await.unwrap().unwrap();
}

#[tokio::test]
async fn v5_reports_remote_eof_and_connect_error_codes() {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_port = silent.local_addr().unwrap().port();
    let silent_worker = tokio::spawn(async move {
        for _ in 0..2 {
            let (peer, _) = silent.accept().await.unwrap();
            drop(peer);
        }
    });

    let server = SnellServer::new(ServerConfig::new(Endpoint::new("127.0.0.1", 0), PSK)).unwrap();
    // 1. Reusable tunnel: target closes before sending any data -> Remote EOF (0x65).
    // Note: even without dropping the client socket first, Tokio select! cancels upload immediately.
    let (socket, worker) = connect_pair_with_server(server.clone()).await;
    let (read_half, write_half) = socket.into_split();
    let mut writer = RecordWriter::new(write_half, PSK).unwrap();
    writer
        .send_record(&build_connect(COMMAND_CONNECT_V2, b"", silent_port, b""))
        .await
        .unwrap();
    let mut reader = read_v5_reader(read_half).await;
    let reply = reader.read_record().await.unwrap().unwrap();
    assert_eq!(reply[0], REPLY_ERROR);
    assert_eq!(reply[1], REMOTE_EOF_CODE);
    assert_eq!(&reply[3..], REMOTE_EOF_MESSAGE.as_bytes());
    assert!(reader.read_record().await.unwrap().is_none());
    worker.await.unwrap().unwrap();

    // 2. Non-reusable tunnel: target closes before sending any data -> 0xff "end of file".
    let (socket, worker) = connect_pair_with_server(server).await;
    let (read_half, write_half) = socket.into_split();
    let mut writer = RecordWriter::new(write_half, PSK).unwrap();
    writer
        .send_record(&build_connect(COMMAND_CONNECT, b"", silent_port, b""))
        .await
        .unwrap();
    let mut reader = read_v5_reader(read_half).await;
    let reply = reader.read_record().await.unwrap().unwrap();
    assert_eq!(reply[0], REPLY_ERROR);
    assert_eq!(reply[1], NON_REUSABLE_EOF_CODE);
    assert_eq!(&reply[3..], NON_REUSABLE_EOF_MESSAGE.as_bytes());
    assert!(reader.read_record().await.unwrap().is_none());
    worker.await.unwrap().unwrap();
    silent_worker.await.unwrap();

    // 3. Connect failure maps ConnectionRefused -> 0x06 "connection refused".
    struct RefusingDialer;
    impl Dialer for RefusingDialer {
        fn connect_tcp<'a>(
            &'a self,
            _ctx: &'a SessionContext,
            _dst: &'a Endpoint,
        ) -> BoxFuture<'a, rose_core::Result<TcpStream>> {
            Box::pin(async { Err(io::Error::from(io::ErrorKind::ConnectionRefused).into()) })
        }
    }
    let mut cfg = ServerConfig::new(Endpoint::new("127.0.0.1", 0), PSK);
    cfg.dialer = Some(Arc::new(RefusingDialer));
    let server = SnellServer::new(cfg).unwrap();
    let (socket, worker) = connect_pair_with_server(server).await;
    let (read_half, write_half) = socket.into_split();
    let mut writer = RecordWriter::new(write_half, PSK).unwrap();
    writer
        .send_record(&build_connect(COMMAND_CONNECT_V2, b"", 9, b""))
        .await
        .unwrap();
    let mut reader = read_v5_reader(read_half).await;
    let reply = reader.read_record().await.unwrap().unwrap();
    assert_eq!(reply[0], REPLY_ERROR);
    assert_eq!(reply[1], 0x06);
    assert_eq!(&reply[3..], b"connection refused");
    assert!(worker.await.unwrap().is_err());
}

#[tokio::test]
async fn v5_updates_users_and_enforces_dialer_policy() {
    struct PolicyDialer {
        seen_users: Mutex<Vec<Option<String>>>,
        blocked_port: u16,
    }
    impl Dialer for PolicyDialer {
        fn connect_tcp<'a>(
            &'a self,
            ctx: &'a SessionContext,
            dst: &'a Endpoint,
        ) -> BoxFuture<'a, rose_core::Result<TcpStream>> {
            self.seen_users.lock().unwrap().push(ctx.user.clone());
            Box::pin(async move {
                if dst.port == self.blocked_port {
                    return Err(rose_core::Error::PolicyDenied(dst.to_string()));
                }
                Ok(TcpStream::connect((dst.host.as_str(), dst.port)).await?)
            })
        }
    }

    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = echo.local_addr().unwrap().port();
    let echo_worker = tokio::spawn(async move {
        let (mut peer, _) = echo.accept().await.unwrap();
        let mut data = Vec::new();
        peer.read_to_end(&mut data).await.unwrap();
        peer.write_all(&data).await.unwrap();
    });

    let dialer = Arc::new(PolicyDialer {
        seen_users: Mutex::new(Vec::new()),
        blocked_port: 1,
    });
    let mut cfg = ServerConfig::new(Endpoint::new("127.0.0.1", 0), PSK);
    cfg.users = vec![SnellUser::named("alice", b"key-alice")];
    cfg.dialer = Some(dialer.clone());
    let server = SnellServer::new(cfg).unwrap();

    server
        .update_users(vec![SnellUser::named("bob", b"key-bob")])
        .unwrap();

    // Old user alice is rejected.
    let (socket, worker) = connect_pair_with_server(server.clone()).await;
    let (_, write_half) = socket.into_split();
    let mut writer = RecordWriter::new(write_half, PSK).unwrap();
    writer
        .send_record(&build_connect(COMMAND_CONNECT_V2, b"key-alice", port, b"hi"))
        .await
        .unwrap();
    assert!(matches!(
        worker.await.unwrap(),
        Err(Error::AuthenticationFailed)
    ));

    // New user bob succeeds and context carries name "bob".
    let (socket, worker) = connect_pair_with_server(server.clone()).await;
    let (read_half, write_half) = socket.into_split();
    let mut writer = RecordWriter::new(write_half, PSK).unwrap();
    writer
        .send_record(&build_connect(COMMAND_CONNECT_V2, b"key-bob", port, b"hi"))
        .await
        .unwrap();
    writer.send_record(&[]).await.unwrap();
    let mut reader = read_v5_reader(read_half).await;
    assert_eq!(reader.read_record().await.unwrap().unwrap(), b"\x00hi");
    assert!(reader.read_record().await.unwrap().is_none());
    drop((reader, writer));
    worker.await.unwrap().unwrap();
    echo_worker.await.unwrap();

    // PolicyDenied blocks port 1 and sends REPLY_ERROR.
    let (socket, worker) = connect_pair_with_server(server).await;
    let (read_half, write_half) = socket.into_split();
    let mut writer = RecordWriter::new(write_half, PSK).unwrap();
    writer
        .send_record(&build_connect(COMMAND_CONNECT_V2, b"key-bob", 1, b""))
        .await
        .unwrap();
    let mut reader = read_v5_reader(read_half).await;
    let reply = reader.read_record().await.unwrap().unwrap();
    assert_eq!(reply[0], REPLY_ERROR);
    assert_eq!(reply[1], 0xff);
    assert!(matches!(worker.await.unwrap(), Err(Error::PolicyDenied(_))));

    let seen = dialer.seen_users.lock().unwrap().clone();
    assert_eq!(seen, vec![Some("bob".to_string()), Some("bob".to_string())]);
}

#[tokio::test]
async fn v5_reuse_aborts_on_raw_transport_eof_without_zero_chunk() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = target_listener.local_addr().unwrap().port();
    let target_worker = tokio::spawn(async move {
        let (mut peer, _) = target_listener.accept().await.unwrap();
        let mut buf = [0u8; 4];
        let _ = peer.read(&mut buf).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    });

    let server = SnellServer::new(ServerConfig::new(Endpoint::new("127.0.0.1", 0), PSK)).unwrap();
    let (socket, worker) = connect_pair_with_server(server).await;
    let (_read_half, write_half) = socket.into_split();
    let mut writer = RecordWriter::new(write_half, PSK).unwrap();
    writer
        .send_record(&build_connect(COMMAND_CONNECT_V2, b"", port, b"ping"))
        .await
        .unwrap();
    // Shut down TCP write without sending a Snell zero-chunk.
    writer.shutdown().await.unwrap();
    assert!(worker.await.unwrap().is_err());
    target_worker.await.unwrap();
}

#[tokio::test]
async fn v5_enforces_handshake_timeout() {
    let mut cfg = ServerConfig::new(Endpoint::new("127.0.0.1", 0), PSK);
    cfg.handshake_timeout = Some(Duration::from_millis(50));
    let server = SnellServer::new(cfg).unwrap();
    let (_socket, worker) = connect_pair_with_server(server).await;
    let err = worker.await.unwrap().unwrap_err();
    assert!(matches!(
        err,
        Error::Io(ref io_err) if io_err.kind() == io::ErrorKind::TimedOut
    ));
}

#[tokio::test]
async fn v5_serve_stream_works_over_duplex() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = echo.local_addr().unwrap().port();
    let echo_worker = tokio::spawn(async move {
        let (mut peer, _) = echo.accept().await.unwrap();
        let mut data = Vec::new();
        peer.read_to_end(&mut data).await.unwrap();
        peer.write_all(&data).await.unwrap();
    });

    let server = SnellServer::new(ServerConfig::new(Endpoint::new("127.0.0.1", 0), PSK)).unwrap();
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let (server_read, server_write) = tokio::io::split(server_io);
    let worker = tokio::spawn(async move {
        server
            .serve_stream(None, server_read, server_write)
            .await
    });

    let (mut client_read, client_write) = tokio::io::split(client_io);
    let mut writer = RecordWriter::new(client_write, PSK).unwrap();
    writer
        .send_record(&build_connect(COMMAND_CONNECT_V2, b"", tcp_port, b"over-duplex"))
        .await
        .unwrap();
    writer.send_record(&[]).await.unwrap();

    let mut salt = [0; SALT_LEN];
    client_read.read_exact(&mut salt).await.unwrap();
    let mut reader = RecordReader::new(client_read, derive_aead(PSK, &salt).unwrap());
    let first = reader.read_record().await.unwrap().unwrap();
    assert_eq!(first, b"\x00over-duplex");
    assert!(reader.read_record().await.unwrap().is_none());

    drop((reader, writer));
    echo_worker.await.unwrap();
    worker.await.unwrap().unwrap();
}

#[tokio::test]
async fn v5_multi_user_empty_update_fails_closed() {
    let mut cfg = ServerConfig::new(Endpoint::new("127.0.0.1", 0), PSK);
    cfg.users = vec![SnellUser::named("alice", b"key-alice")];
    let server = SnellServer::new(cfg).unwrap();

    // Updating to an empty user list must keep multi-user auth enabled (fail-closed).
    server.update_users(vec![]).unwrap();

    let (socket, worker) = connect_pair_with_server(server.clone()).await;
    let (_, write_half) = socket.into_split();
    let mut writer = RecordWriter::new(write_half, PSK).unwrap();
    writer
        .send_record(&build_connect(COMMAND_CONNECT_V2, b"key-alice", 80, b""))
        .await
        .unwrap();
    assert!(matches!(
        worker.await.unwrap(),
        Err(Error::AuthenticationFailed)
    ));

    // Also verify empty client_id is rejected (not downgraded to single-user mode).
    let (socket2, worker2) = connect_pair_with_server(server).await;
    let (_, write_half2) = socket2.into_split();
    let mut writer2 = RecordWriter::new(write_half2, PSK).unwrap();
    writer2
        .send_record(&build_connect(COMMAND_CONNECT_V2, b"", 80, b""))
        .await
        .unwrap();
    assert!(matches!(
        worker2.await.unwrap(),
        Err(Error::AuthenticationFailed)
    ));
}
