//! End to end through the `bud-client` binary: an application speaks SOCKS5 to the
//! binary, which relays through a `BudServer` (or the `bud-server` binary) to targets on
//! loopback.

mod common;

use common::proxy::*;
use common::*;
use rose_bud::{BudUser, UserKey};
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// A running binary that is killed when the test ends.
struct Process {
    child: Child,
    /// The address the binary reported on its first line of standard error.
    addr: SocketAddr,
}

impl Process {
    /// Starts `binary` and waits for its `...listening on ADDR` line.
    async fn start(binary: &str, args: &[String]) -> Self {
        let mut child = Command::new(binary)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn binary");
        let stderr = child.stderr.take().expect("stderr");
        let line = tokio::task::spawn_blocking(move || {
            let mut line = String::new();
            BufReader::new(stderr).read_line(&mut line).map(|_| line)
        });
        let line = within("the binary's first line", line)
            .await
            .expect("join")
            .expect("read stderr");
        let addr = line
            .trim()
            .rsplit_once("listening on ")
            .unwrap_or_else(|| panic!("unexpected first line: {line:?}"))
            .1
            .parse()
            .expect("address");
        Self { child, addr }
    }

    /// Starts `bud-client` with a SOCKS5 port chosen by the system.
    async fn client(server: &ProxyServer, extra: &[&str]) -> Self {
        let mut args = vec![
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--server".to_string(),
            server.addr.to_string(),
            "--server-key".to_string(),
            server.public_key.to_base64(),
        ];
        if !extra.contains(&"--user-secret") {
            args.extend(["--user-key".to_string(), server.user_key.to_base64()]);
        }
        args.extend(extra.iter().map(|arg| arg.to_string()));
        Self::start(env!("CARGO_BIN_EXE_bud-client"), &args).await
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A SOCKS5 address: `ATYP | address | port`.
fn socks_address(host: &str, port: u16) -> Vec<u8> {
    let mut out = Vec::new();
    match host.parse::<Ipv4Addr>() {
        Ok(ip) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            out.push(0x03);
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    out
}

/// Reads a SOCKS5 reply and returns its code and bound address (IPv4 only).
async fn read_reply(stream: &mut TcpStream) -> (u8, SocketAddr) {
    let mut reply = [0u8; 10];
    within("socks reply", stream.read_exact(&mut reply))
        .await
        .expect("reply");
    assert_eq!(
        (reply[0], reply[2], reply[3]),
        (0x05, 0x00, 0x01),
        "{reply:?}"
    );
    let ip = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
    let port = u16::from_be_bytes([reply[8], reply[9]]);
    (reply[1], SocketAddr::from((ip, port)))
}

/// Negotiates "no authentication" and sends a request with `command`.
async fn socks_request(
    proxy: SocketAddr,
    command: u8,
    address: &[u8],
) -> (TcpStream, u8, SocketAddr) {
    let mut stream = within("connect to socks", TcpStream::connect(proxy))
        .await
        .expect("connect");
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("greeting");
    let mut choice = [0u8; 2];
    within("method", stream.read_exact(&mut choice))
        .await
        .expect("method");
    assert_eq!(choice, [0x05, 0x00]);
    let mut request = vec![0x05, command, 0x00];
    request.extend_from_slice(address);
    stream.write_all(&request).await.expect("request");
    let (code, bound) = read_reply(&mut stream).await;
    (stream, code, bound)
}

/// Sends `data` through an established CONNECT, half-closes and reads to the end.
async fn echo_through(mut stream: TcpStream, data: &[u8]) -> Vec<u8> {
    let (mut reader, mut writer) = stream.split();
    let write = async {
        writer.write_all(data).await.expect("write");
        writer.shutdown().await.expect("shutdown");
    };
    let mut back = Vec::new();
    let read = async {
        within("read to end", reader.read_to_end(&mut back))
            .await
            .expect("read");
    };
    tokio::join!(write, read);
    back
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_relays_tcp() {
    let server = ProxyServer::start().await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let client = Process::client(&server, &[]).await;

    // By IPv4 address, enough data to need many packets in both directions.
    let address = socks_address("127.0.0.1", target.addr.port());
    let (stream, code, _) = socks_request(client.addr, 0x01, &address).await;
    assert_eq!(code, 0x00);
    let data = Lcg(7).bytes(1 << 20);
    let back = echo_through(stream, &data).await;
    assert_eq!(back.len(), data.len());
    assert_eq!(hash(&back), hash(&data));

    // By domain name, resolved on the server.
    let address = socks_address("localhost", target.addr.port());
    let (stream, code, _) = socks_request(client.addr, 0x01, &address).await;
    assert_eq!(code, 0x00);
    assert_eq!(echo_through(stream, b"by name").await, b"by name");

    let requests = server.dialer.tcp_requests();
    assert_eq!(
        requests,
        vec![
            ("alice".to_string(), target.addr.to_string()),
            (
                "alice".to_string(),
                format!("localhost:{}", target.addr.port())
            ),
        ]
    );
    // Both requests travelled on one outer connection.
    assert_eq!(server.connection_count(), 1);

    // The target's half close reaches the application while it can still send.
    let greeter = TcpTarget::start(TargetMode::GreetAndHalfClose).await;
    let address = socks_address("127.0.0.1", greeter.addr.port());
    let (mut stream, code, _) = socks_request(client.addr, 0x01, &address).await;
    assert_eq!(code, 0x00);
    let mut greeting = Vec::new();
    within("greeting", stream.read_to_end(&mut greeting))
        .await
        .expect("read");
    assert_eq!(greeting, b"hello from target");
    stream
        .write_all(b"thanks")
        .await
        .expect("write after the target's FIN");
    stream.shutdown().await.expect("shutdown");
    greeter.wait_for(0, |connection| connection.eof).await;
    assert_eq!(greeter.connection(0).received, b"thanks");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_failures_become_socks_replies() {
    let server = ProxyServer::start().await;
    let client = Process::client(&server, &[]).await;
    let free = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    };

    // Connection refused.
    let (mut stream, code, _) =
        socks_request(client.addr, 0x01, &socks_address("127.0.0.1", free)).await;
    assert_eq!(code, 0x05);
    let mut rest = Vec::new();
    let _ = within("close", stream.read_to_end(&mut rest)).await;
    assert!(rest.is_empty());

    // A command that is not supported (BIND).
    let (_stream, code, _) =
        socks_request(client.addr, 0x02, &socks_address("127.0.0.1", free)).await;
    assert_eq!(code, 0x07);

    // A client that offers only username/password authentication is turned away.
    let mut stream = TcpStream::connect(client.addr).await.expect("connect");
    stream
        .write_all(&[0x05, 0x01, 0x02])
        .await
        .expect("greeting");
    let mut choice = [0u8; 2];
    within("method", stream.read_exact(&mut choice))
        .await
        .expect("method");
    assert_eq!(choice, [0x05, 0xff]);

    // The server refuses the user's sessions: "not allowed by ruleset".
    server.dialer.deny_user("alice");
    let target = TcpTarget::start(TargetMode::Echo).await;
    let address = socks_address("127.0.0.1", target.addr.port());
    let (_stream, code, _) = socks_request(client.addr, 0x01, &address).await;
    assert_eq!(code, 0x02);
    assert_eq!(target.accepted(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_associate_relays_datagrams() {
    let server = ProxyServer::start().await;
    let echo = UdpEcho::start().await;
    let client = Process::client(&server, &[]).await;

    let (control, code, relay) =
        socks_request(client.addr, 0x03, &socks_address("0.0.0.0", 0)).await;
    assert_eq!(code, 0x00);
    assert_eq!(relay.ip(), client.addr.ip());
    assert_ne!(relay.port(), 0);
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let mut buffer = vec![0u8; 65_535];

    let exchange = |host: &'static str, payload: Vec<u8>| {
        let (socket, port) = (&socket, echo.addr.port());
        async move {
            let mut packet = vec![0x00, 0x00, 0x00];
            packet.extend_from_slice(&socks_address(host, port));
            packet.extend_from_slice(&payload);
            socket.send_to(&packet, relay).await.expect("send");
        }
    };

    // By IPv4 address.
    exchange("127.0.0.1", b"ping".to_vec()).await;
    let (len, from) = within("udp answer", socket.recv_from(&mut buffer))
        .await
        .expect("recv");
    assert_eq!(from, relay);
    // RSV RSV FRAG, then the address the answer came from, then the data.
    let mut expected = vec![0x00, 0x00, 0x00];
    expected.extend_from_slice(&socks_address("127.0.0.1", echo.addr.port()));
    expected.extend_from_slice(b"ping");
    assert_eq!(&buffer[..len], expected);

    // By domain name; the answer names the address, as RFC 1928 relays do.
    exchange("localhost", b"by name".to_vec()).await;
    let (len, _) = within("udp answer", socket.recv_from(&mut buffer))
        .await
        .expect("recv");
    assert_eq!(&buffer[len - 7..len], b"by name");
    assert_eq!(buffer[3], 0x01);

    // A payload larger than a tunnel datagram.
    let large = pattern(9000, 9);
    exchange("127.0.0.1", large.clone()).await;
    let (len, _) = within("udp answer", socket.recv_from(&mut buffer))
        .await
        .expect("recv");
    assert_eq!(len, 10 + large.len());
    assert_eq!(hash(&buffer[10..len]), hash(&large));

    // Fragmented SOCKS5 datagrams (FRAG != 0) are not supported and dropped.
    let mut fragment = vec![0x00, 0x00, 0x01];
    fragment.extend_from_slice(&socks_address("127.0.0.1", echo.addr.port()));
    fragment.extend_from_slice(b"fragment");
    socket.send_to(&fragment, relay).await.expect("send");
    assert!(
        tokio::time::timeout(Duration::from_millis(300), socket.recv_from(&mut buffer))
            .await
            .is_err()
    );

    // One association is one session: one source port at the target.
    let sources = echo.sources();
    assert_eq!(sources.len(), 3);
    assert!(
        sources
            .iter()
            .all(|source| source.port() == sources[0].port())
    );
    assert_eq!(server.dialer.traffic("alice").udp_up, 4 + 7 + 9000);

    // The association ends with its control connection: the relay port is released.
    drop(control);
    let mut closed = false;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        if std::net::UdpSocket::bind(relay).is_ok() {
            closed = true;
            break;
        }
    }
    assert!(closed, "the relay socket outlived its control connection");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flags_are_understood() {
    let secret = "correct horse battery staple, forty-two times over";
    let server = ProxyServer::start_with(|config| {
        config
            .users
            .push(BudUser::new("carol", UserKey::from_secret(secret)));
    })
    .await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let echo = UdpEcho::start().await;
    server.dialer.redirect_udp_port(443, echo.addr);
    let client = Process::client(
        &server,
        &[
            "--user-secret",
            secret,
            "--congestion",
            "brutal",
            "--up-mbps",
            "80",
            "--down-mbps",
            "200",
            "--quic",
            "block",
            "--no-zero-rtt",
            "--fast-open",
            "--cipher",
            "chacha",
            "--padding",
            "64",
        ],
    )
    .await;

    let address = socks_address("127.0.0.1", target.addr.port());
    let (stream, code, _) = socks_request(client.addr, 0x01, &address).await;
    assert_eq!(code, 0x00);
    assert_eq!(
        echo_through(stream, b"with every flag").await,
        b"with every flag"
    );
    // The user derived from the secret, not alice.
    assert_eq!(
        server.dialer.tcp_requests(),
        vec![("carol".to_string(), target.addr.to_string())]
    );
    // (What --no-zero-rtt does to the first flight is tested in `proxy_tcp`.)

    // --fast-open: success is reported before the destination is known, so a refused
    // destination shows as a closed connection.
    let free = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    };
    let (mut stream, code, _) =
        socks_request(client.addr, 0x01, &socks_address("127.0.0.1", free)).await;
    assert_eq!(code, 0x00);
    let mut rest = Vec::new();
    let _ = within("close", stream.read_to_end(&mut rest)).await;
    assert!(rest.is_empty());

    // --quic block: a QUIC Initial to port 443 gets no answer, other packets do.
    let (_control, code, relay) =
        socks_request(client.addr, 0x03, &socks_address("0.0.0.0", 0)).await;
    assert_eq!(code, 0x00);
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let mut initial = vec![0x00, 0x00, 0x00];
    initial.extend_from_slice(&socks_address("203.0.113.7", 443));
    let header = initial.len();
    initial.extend_from_slice(&[
        0xc3, 0x00, 0x00, 0x00, 0x01, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0x00, 0x00,
    ]);
    let rest = 1200 - (initial.len() - header) - 2;
    initial.extend_from_slice(&(0x4000 | rest as u16).to_be_bytes());
    initial.extend(pattern(rest, 1));
    assert_eq!(initial.len() - header, 1200);
    socket.send_to(&initial, relay).await.expect("send");
    let mut buffer = vec![0u8; 65_535];
    assert!(
        tokio::time::timeout(Duration::from_millis(500), socket.recv_from(&mut buffer))
            .await
            .is_err()
    );
    assert!(echo.sources().is_empty());
    // (The blocked flow stays blocked; this is another flow of the same association.)
    let mut plain = vec![0x00, 0x00, 0x00];
    plain.extend_from_slice(&socks_address("203.0.113.8", 443));
    plain.extend_from_slice(b"not quic");
    socket.send_to(&plain, relay).await.expect("send");
    let (len, _) = within("udp answer", socket.recv_from(&mut buffer))
        .await
        .expect("recv");
    assert_eq!(&buffer[len - 8..len], b"not quic");
}

#[test]
fn bad_command_lines_are_rejected() {
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_bud-client"))
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("run bud-client")
    };
    let key = UserKey::generate().to_base64();
    // Nothing to connect to.
    let output = run(&["--user-key", &key]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--server is required"));
    // An option that does not exist.
    let output = run(&["--frobnicate"]);
    assert_eq!(output.status.code(), Some(2));
    // A key that is not one.
    let output = run(&[
        "--server",
        "127.0.0.1:1",
        "--server-key",
        "AAAA",
        "--user-key",
        &key,
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--server-key"));
    // Help goes to standard output and succeeds.
    let output = run(&["--help"]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("--no-zero-rtt"));
}

/// `keygen` output feeds both binaries: the localhost recipe of the README.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keygen_output_runs_a_server_and_a_client() {
    let output = Command::new(env!("CARGO_BIN_EXE_bud-client"))
        .arg("keygen")
        .output()
        .expect("run keygen");
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).expect("utf-8");
    let field = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name))
            .unwrap_or_else(|| panic!("no {name} in {text:?}"))
            .trim()
            .to_string()
    };
    let (private, public, user) = (
        field("server-private-key:"),
        field("server-public-key:"),
        field("user-key:"),
    );
    // Two runs never print the same keys.
    let again = Command::new(env!("CARGO_BIN_EXE_bud-client"))
        .arg("keygen")
        .output()
        .expect("run keygen");
    assert_ne!(again.stdout, text.as_bytes());

    let server = Process::start(
        env!("CARGO_BIN_EXE_bud-server"),
        &[
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--key".to_string(),
            private,
            "--user".to_string(),
            format!("dave:{user}"),
        ],
    )
    .await;
    let client = Process::start(
        env!("CARGO_BIN_EXE_bud-client"),
        &[
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--server".to_string(),
            server.addr.to_string(),
            "--server-key".to_string(),
            public,
            "--user-key".to_string(),
            user,
        ],
    )
    .await;

    let target = TcpTarget::start(TargetMode::Echo).await;
    let address = socks_address("127.0.0.1", target.addr.port());
    let (stream, code, _) = socks_request(client.addr, 0x01, &address).await;
    assert_eq!(code, 0x00);
    let data = Lcg(9).bytes(300_000);
    assert_eq!(hash(&echo_through(stream, &data).await), hash(&data));

    let echo = UdpEcho::start().await;
    let (_control, code, relay) =
        socks_request(client.addr, 0x03, &socks_address("0.0.0.0", 0)).await;
    assert_eq!(code, 0x00);
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let mut packet = vec![0x00, 0x00, 0x00];
    packet.extend_from_slice(&socks_address("127.0.0.1", echo.addr.port()));
    packet.extend_from_slice(b"through two binaries");
    socket.send_to(&packet, relay).await.expect("send");
    let mut buffer = vec![0u8; 2048];
    let (len, _) = within("udp answer", socket.recv_from(&mut buffer))
        .await
        .expect("recv");
    assert_eq!(&buffer[..len], packet);
}
