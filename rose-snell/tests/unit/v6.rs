use super::{make_profile, SnellV6Server, V6Mode, V6ServerConfig, WireReader, WireWriter};
use crate::policy::SnellUser;
use crate::protocol::{
    COMMAND_CONNECT, COMMAND_CONNECT_V2, COMMAND_UDP, REMOTE_EOF_CODE, REMOTE_EOF_MESSAGE,
    REPLY_ERROR, REPLY_TUNNEL, REQUEST_VERSION,
};
use crate::session::{InboundRecords, OutboundRecords};
use crate::{Endpoint, Error};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const PSK: &[u8] = b"loopback-test-psk";
const OTHER_PSK: &[u8] = b"different-test-psk";
const TIMEOUT: Duration = Duration::from_secs(5);

async fn write_connect_cmd(
    writer: &mut impl OutboundRecords,
    cmd: u8,
    user_key: &[u8],
    destination: &Endpoint,
    early: &[u8],
) {
    let host = destination.host.as_bytes();
    let mut request = vec![REQUEST_VERSION, cmd, u8::try_from(user_key.len()).unwrap()];
    request.extend_from_slice(user_key);
    request.push(u8::try_from(host.len()).unwrap());
    request.extend_from_slice(host);
    request.extend_from_slice(&destination.port.to_be_bytes());
    request.extend_from_slice(early);
    writer.send_record(&request).await.unwrap();
}

async fn write_connect(
    writer: &mut impl OutboundRecords,
    user_key: &[u8],
    destination: &Endpoint,
    early: &[u8],
) {
    write_connect_cmd(writer, COMMAND_CONNECT_V2, user_key, destination, early).await;
}

async fn send_connect(
    write_half: OwnedWriteHalf,
    mode: V6Mode,
    psk: &[u8],
    user_key: &[u8],
    destination: &Endpoint,
) -> WireWriter<OwnedWriteHalf> {
    let mut writer = WireWriter::new(write_half, psk, mode, make_profile(mode, psk)).unwrap();
    write_connect(&mut writer, user_key, destination, &[]).await;
    writer
}

async fn echo_round_trip(mode: V6Mode) {
    let payload: Vec<u8> = (0..140_000).map(|index| (index % 251) as u8).collect();
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = Endpoint::from(echo.local_addr().unwrap());
    let echo_task = tokio::spawn(async move {
        let (mut peer, _) = echo.accept().await.unwrap();
        let mut received = Vec::new();
        peer.read_to_end(&mut received).await.unwrap();
        peer.write_all(&received).await.unwrap();
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut server_config = V6ServerConfig::new(Endpoint::from(addr), PSK);
    server_config.mode = mode;
    server_config.user_keys = vec![b"test-user".to_vec()];
    let server = SnellV6Server::new(server_config).unwrap();
    let server_task = tokio::spawn(async move {
        let (peer, _) = listener.accept().await.unwrap();
        server.serve_connection(peer).await.unwrap();
    });

    let socket = TcpStream::connect(addr).await.unwrap();
    let (read_half, write_half) = socket.into_split();
    let mut writer = send_connect(write_half, mode, PSK, b"test-user", &destination).await;
    writer.send_stream(&payload).await.unwrap();
    writer.send_record(&[]).await.unwrap();

    let mut reader = WireReader::new(read_half, PSK, mode, make_profile(mode, PSK))
        .await
        .unwrap();
    let reply = reader.record().await.unwrap().unwrap();
    assert_eq!(reply[0], REPLY_TUNNEL);
    let mut response = reply[1..].to_vec();
    while let Some(chunk) = reader.record().await.unwrap() {
        response.extend_from_slice(&chunk);
    }
    assert_eq!(response, payload);
    drop((reader, writer));
    server_task.await.unwrap();
    echo_task.await.unwrap();
}

#[tokio::test]
async fn v6_default() {
    echo_round_trip(V6Mode::Default).await;
}

#[tokio::test]
async fn v6_unshaped() {
    echo_round_trip(V6Mode::Unshaped).await;
}

#[tokio::test]
async fn v6_unsafe_raw() {
    echo_round_trip(V6Mode::UnsafeRaw).await;
}

#[tokio::test]
async fn v6_rejects_wrong_psk_or_user_key() {
    for (psk, expected) in [(OTHER_PSK, "psk"), (PSK, "user")] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut config = V6ServerConfig::new(Endpoint::from(addr), PSK);
        config.mode = V6Mode::Unshaped;
        config.user_keys = vec![b"valid-user".to_vec()];
        let server = SnellV6Server::new(config).unwrap();
        let worker = tokio::spawn(async move {
            let (peer, _) = listener.accept().await.unwrap();
            server.serve_connection(peer).await
        });
        let socket = TcpStream::connect(addr).await.unwrap();
        let (read_half, write_half) = socket.into_split();
        let _writer = send_connect(
            write_half,
            V6Mode::Unshaped,
            psk,
            b"invalid-user",
            &Endpoint::new("127.0.0.1", 1),
        )
        .await;
        assert!(WireReader::new(read_half, psk, V6Mode::Unshaped, None)
            .await
            .is_err());
        let error = worker.await.unwrap().unwrap_err();
        match expected {
            "psk" => assert!(matches!(error, Error::Crypto)),
            _ => assert!(matches!(error, Error::AuthenticationFailed)),
        }
    }
}

#[tokio::test]
async fn v6_reuses_shaped_connection_after_half_close() {
    let (socket, proxy) = start_v6(V6Mode::Default).await;
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = Endpoint::from(echo.local_addr().unwrap());
    let worker = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut target, _) = echo.accept().await.unwrap();
            let mut data = Vec::new();
            target.read_to_end(&mut data).await.unwrap();
            target.write_all(&data).await.unwrap();
        }
    });
    let (read_half, write_half) = socket.into_split();
    let mut writer = WireWriter::new(
        write_half,
        PSK,
        V6Mode::Default,
        make_profile(V6Mode::Default, PSK),
    )
    .unwrap();
    let mut read_half = Some(read_half);
    let mut reader = None;
    for data in [b"first".as_slice(), b"second".as_slice()] {
        write_connect(&mut writer, b"", &destination, data).await;
        writer.send_record(&[]).await.unwrap();
        if reader.is_none() {
            reader = Some(
                WireReader::new(
                    read_half.take().unwrap(),
                    PSK,
                    V6Mode::Default,
                    make_profile(V6Mode::Default, PSK),
                )
                .await
                .unwrap(),
            );
        }
        let reader = reader.as_mut().unwrap();
        let reply = reader.record().await.unwrap().unwrap();
        assert_eq!(reply[0], REPLY_TUNNEL);
        let mut response = reply[1..].to_vec();
        while let Some(chunk) = reader.record().await.unwrap() {
            response.extend_from_slice(&chunk);
        }
        assert_eq!(response, data);
        reader.next_tunnel();
    }
    drop((reader, writer));
    worker.await.unwrap();
    proxy.await.unwrap().unwrap();
}

#[tokio::test]
async fn v6_relays_udp_as_one_large_record() {
    let mode = V6Mode::Default;
    let (socket, proxy) = start_v6(mode).await;
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let port = target_addr.port().to_be_bytes();
    let (read_half, write_half) = socket.into_split();
    let mut writer = WireWriter::new(write_half, PSK, mode, make_profile(mode, PSK)).unwrap();
    writer
        .send_record(&[REQUEST_VERSION, COMMAND_UDP, 0])
        .await
        .unwrap();
    let mut reader = WireReader::new(read_half, PSK, mode, make_profile(mode, PSK))
        .await
        .unwrap();
    assert_eq!(reader.record().await.unwrap().unwrap(), [REPLY_TUNNEL]);

    // Probe whether the host OS loopback supports 20_000-byte UDP datagrams (Linux/Windows do;
    // stock macOS caps net.inet.udp.maxdgram at 9216 bytes). Fall back to 8192 B on restricted OSes
    // while still testing 20_000-byte single-record wire framing directly below.
    let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let payload_len = match probe.send_to(&vec![0u8; 20_000], target_addr).await {
        Ok(_) => {
            let mut drain = vec![0u8; 20_001];
            let _ = tokio::time::timeout(TIMEOUT, target.recv_from(&mut drain)).await;
            20_000
        }
        Err(_) => 8_192,
    };

    let payload = vec![42; payload_len];
    let mut request = vec![1, 0, 4, 127, 0, 0, 1, port[0], port[1]];
    request.extend_from_slice(&payload);
    writer.send_record(&request).await.unwrap();
    let mut buffer = vec![0; payload.len() + 1];
    let (len, peer) = tokio::time::timeout(TIMEOUT, target.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..len], payload);
    target.send_to(&buffer[..len], peer).await.unwrap();
    let response = reader.record().await.unwrap().unwrap();
    assert_eq!(&response[..7], &request[2..9]);
    assert_eq!(&response[7..], payload);
    writer.send_record(&[]).await.unwrap();
    proxy.await.unwrap().unwrap();

    // Always verify >16 KiB (20_000 B) single-record v6 wire framing independent of OS UDP MTU.
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let mut w = WireWriter::new(client_io, PSK, mode, make_profile(mode, PSK)).unwrap();
    let large = vec![0x5a; 20_000];
    let send_task = tokio::spawn(async move {
        w.send_record(&large).await.unwrap();
    });
    let mut r = WireReader::new(server_io, PSK, mode, make_profile(mode, PSK))
        .await
        .unwrap();
    let received = r.record().await.unwrap().unwrap();
    assert_eq!(received.len(), 20_000);
    assert!(received.iter().all(|&b| b == 0x5a));
    send_task.await.unwrap();
}

#[tokio::test]
async fn v6_remote_eof_and_dynamic_users() {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = Endpoint::from(silent.local_addr().unwrap());
    let silent_worker = tokio::spawn(async move {
        for _ in 0..2 {
            let (peer, _) = silent.accept().await.unwrap();
            drop(peer);
        }
    });

    let mut cfg = V6ServerConfig::new(Endpoint::new("127.0.0.1", 0), PSK);
    cfg.mode = V6Mode::Unshaped;
    cfg.users = vec![SnellUser::named("old", b"old-key")];
    let server = SnellV6Server::new(cfg).unwrap();
    server
        .update_users(vec![SnellUser::named("new", b"new-key")])
        .unwrap();

    // 1. Reusable COMMAND_CONNECT_V2 -> Remote EOF (0x65).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = server.clone();
    let proxy = tokio::spawn(async move {
        let (peer, _) = listener.accept().await.unwrap();
        srv.serve_connection(peer).await
    });
    let socket = TcpStream::connect(addr).await.unwrap();
    let (read_half, write_half) = socket.into_split();
    let _writer = send_connect(write_half, V6Mode::Unshaped, PSK, b"new-key", &destination).await;
    let mut reader = WireReader::new(read_half, PSK, V6Mode::Unshaped, None)
        .await
        .unwrap();
    let reply = reader.record().await.unwrap().unwrap();
    assert_eq!(reply[0], REPLY_ERROR);
    assert_eq!(reply[1], REMOTE_EOF_CODE);
    assert_eq!(&reply[3..], REMOTE_EOF_MESSAGE.as_bytes());
    assert!(reader.record().await.unwrap().is_none());
    proxy.await.unwrap().unwrap();

    // 2. Non-reusable COMMAND_CONNECT -> v6 closes directly without REPLY_ERROR.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let proxy = tokio::spawn(async move {
        let (peer, _) = listener.accept().await.unwrap();
        server.serve_connection(peer).await
    });
    let socket = TcpStream::connect(addr).await.unwrap();
    let (read_half, write_half) = socket.into_split();
    let mut writer = WireWriter::new(write_half, PSK, V6Mode::Unshaped, None).unwrap();
    write_connect_cmd(&mut writer, COMMAND_CONNECT, b"new-key", &destination, &[]).await;
    assert!(WireReader::new(read_half, PSK, V6Mode::Unshaped, None)
        .await
        .is_err());
    proxy.await.unwrap().unwrap();
    silent_worker.await.unwrap();
}

async fn start_v6(mode: V6Mode) -> (TcpStream, tokio::task::JoinHandle<crate::Result<()>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = V6ServerConfig::new(Endpoint::from(addr), PSK);
    config.mode = mode;
    let server = SnellV6Server::new(config).unwrap();
    let proxy = tokio::spawn(async move {
        let (peer, _) = listener.accept().await.unwrap();
        server.serve_connection(peer).await
    });
    let socket = TcpStream::connect(addr).await.unwrap();
    (socket, proxy)
}

#[test]
fn v6_validates_psk_length() {
    for len in [0, 11, 256] {
        let cfg = V6ServerConfig::new(Endpoint::new("127.0.0.1", 1080), vec![b'x'; len]);
        assert!(matches!(
            SnellV6Server::new(cfg),
            Err(Error::InvalidPskLength)
        ));
    }
}

#[tokio::test]
async fn v6_serve_stream_works_over_duplex() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = Endpoint::from(echo.local_addr().unwrap());
    let echo_task = tokio::spawn(async move {
        let (mut peer, _) = echo.accept().await.unwrap();
        let mut received = Vec::new();
        peer.read_to_end(&mut received).await.unwrap();
        peer.write_all(&received).await.unwrap();
    });

    let mut cfg = V6ServerConfig::new(Endpoint::new("127.0.0.1", 0), PSK);
    cfg.mode = V6Mode::Default;
    let server = SnellV6Server::new(cfg).unwrap();
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let (server_read, server_write) = tokio::io::split(server_io);
    let worker = tokio::spawn(async move {
        server
            .serve_stream(None, server_read, server_write)
            .await
    });

    let (client_read, client_write) = tokio::io::split(client_io);
    let mut writer = WireWriter::new(
        client_write,
        PSK,
        V6Mode::Default,
        make_profile(V6Mode::Default, PSK),
    )
    .unwrap();
    write_connect(&mut writer, b"", &destination, b"v6-duplex").await;
    writer.send_record(&[]).await.unwrap();

    let mut reader = WireReader::new(
        client_read,
        PSK,
        V6Mode::Default,
        make_profile(V6Mode::Default, PSK),
    )
    .await
    .unwrap();
    let reply = reader.record().await.unwrap().unwrap();
    assert_eq!(reply, b"\x00v6-duplex");
    assert!(reader.record().await.unwrap().is_none());

    drop((reader, writer));
    echo_task.await.unwrap();
    worker.await.unwrap().unwrap();
}

#[tokio::test]
async fn v6_rejects_replayed_salt_and_empty_multi_user_update_fails_closed() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = Endpoint::from(echo.local_addr().unwrap());
    let echo_task = tokio::spawn(async move {
        let (mut peer, _) = echo.accept().await.unwrap();
        let mut buf = [0u8; 4];
        peer.read_exact(&mut buf).await.unwrap();
        peer.write_all(&buf).await.unwrap();
    });

    let mut cfg = V6ServerConfig::new(Endpoint::new("127.0.0.1", 0), PSK);
    cfg.mode = V6Mode::Unshaped;
    cfg.users = vec![SnellUser::named("alice", b"key-alice")];
    let server = SnellV6Server::new(cfg).unwrap();

    // Capture a valid v6 first flight so we can replay it byte-for-byte.
    let mut captured = Vec::new();
    {
        let mut writer = WireWriter::new(&mut captured, PSK, V6Mode::Unshaped, None).unwrap();
        write_connect(&mut writer, b"key-alice", &destination, b"ping").await;
        writer.send_record(&[]).await.unwrap();
    }

    // 1. First delivery succeeds.
    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a1 = l1.local_addr().unwrap();
    let s1 = server.clone();
    let t1 = tokio::spawn(async move {
        let (peer, _) = l1.accept().await.unwrap();
        s1.serve_connection(peer).await
    });
    let mut c1 = TcpStream::connect(a1).await.unwrap();
    c1.write_all(&captured).await.unwrap();
    let (r1, _w1) = c1.into_split();
    let mut vr1 = WireReader::new(r1, PSK, V6Mode::Unshaped, None).await.unwrap();
    let reply = vr1.record().await.unwrap().unwrap();
    assert_eq!(reply[0], REPLY_TUNNEL);
    assert_eq!(&reply[1..], b"ping");
    drop(vr1);
    drop(_w1);
    echo_task.await.unwrap();
    t1.await.unwrap().unwrap();

    // 2. Exact byte replay of the same salt must be rejected with DuplicateSalt.
    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a2 = l2.local_addr().unwrap();
    let s2 = server.clone();
    let t2 = tokio::spawn(async move {
        let (peer, _) = l2.accept().await.unwrap();
        s2.serve_connection(peer).await
    });
    let mut c2 = TcpStream::connect(a2).await.unwrap();
    c2.write_all(&captured).await.unwrap();
    drop(c2);
    assert!(matches!(t2.await.unwrap(), Err(Error::DuplicateSalt)));

    // 3. Updating multi-user Snell v6 to empty user list fails closed.
    server.update_users(vec![]).unwrap();
    let l3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a3 = l3.local_addr().unwrap();
    let t3 = tokio::spawn(async move {
        let (peer, _) = l3.accept().await.unwrap();
        server.serve_connection(peer).await
    });
    let c3 = TcpStream::connect(a3).await.unwrap();
    let (_r3, w3) = c3.into_split();
    let _w3 = send_connect(w3, V6Mode::Unshaped, PSK, b"", &destination).await;
    assert!(matches!(
        t3.await.unwrap(),
        Err(Error::AuthenticationFailed)
    ));
}
