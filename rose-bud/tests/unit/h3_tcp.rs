use super::*;

fn head(text: &str) -> Option<Head> {
    parse_head(text.as_bytes())
}

#[test]
fn a_request_line_has_a_method_a_target_and_a_version() {
    let parsed = head("GET /index.html HTTP/1.1\r\nHost: bud.test\r\nAccept: */*").unwrap();
    assert_eq!(
        parsed,
        Head {
            method: "GET".into(),
            target: "/index.html".into(),
            keep_alive: true,
        }
    );
    // HTTP/1.0 closes unless told otherwise, and is not told otherwise here.
    assert!(!head("GET / HTTP/1.0").unwrap().keep_alive);

    for bad in [
        "",
        "GET",
        "GET /",
        "GET / HTTP/2.0",
        "GET / HTTP/1.1 extra",
        "GET  / HTTP/1.1",
        " GET / HTTP/1.1",
        "G3T / HTTP/1.1",
        "GET /a\tb HTTP/1.1",
        "GET / HTTP/1.1\r\nno colon here",
        "GET / HTTP/1.1\r\n: no name",
        "GET / HTTP/1.1\r\nbad name: x",
        "GET / HTTP/1.1\nHost: bud.test",
    ] {
        assert_eq!(head(bad), None, "{bad:?}");
    }
    assert_eq!(parse_head(b"GET /\xff HTTP/1.1"), None);
}

#[test]
fn the_connection_closes_when_asked_to_or_when_a_body_comes() {
    let keep = |fields: &str| {
        head(&format!("GET / HTTP/1.1\r\n{fields}"))
            .unwrap()
            .keep_alive
    };
    assert!(keep("Host: bud.test"));
    assert!(keep("Connection: keep-alive"));
    assert!(keep("Content-Length: 0"));
    assert!(!keep("Connection: close"));
    assert!(!keep("connection:  Keep-Alive, Close "));
    assert!(!keep("Content-Length: 12"));
    assert!(!keep("content-length: 00"));
    assert!(!keep("Transfer-Encoding: chunked"));
}

#[test]
fn where_a_head_ends() {
    assert_eq!(head_end(b"", 0), None);
    assert_eq!(head_end(b"GET / HTTP/1.1\r\nHost: x\r\n", 0), None);
    assert_eq!(head_end(b"GET / HTTP/1.1\r\n\r\n", 0), Some(18));
    assert_eq!(
        head_end(b"GET / HTTP/1.1\r\n\r\nGET /2 HTTP/1.1\r\n\r\n", 0),
        Some(18)
    );
    // A search that goes on where the last one stopped finds an empty line that had
    // begun by then, wherever the head was cut.
    let head = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    for cut in 0..head.len() {
        assert_eq!(head_end(&head[..cut], 0), None, "{cut}");
        assert_eq!(head_end(&head[..cut], cut), None, "{cut}");
        assert_eq!(head_end(head, cut), Some(head.len()), "{cut}");
    }
}

#[test]
fn a_response_names_the_udp_port_and_what_becomes_of_the_connection() {
    let response = Response::method_not_allowed();
    let text =
        String::from_utf8(response_head(&response, "h3=\":8443\"; ma=86400", false)).unwrap();
    let mut lines = text.split("\r\n");
    assert_eq!(lines.next(), Some("HTTP/1.1 405 Method Not Allowed"));
    let lines: Vec<&str> = lines.collect();
    assert!(lines[0].starts_with("date: "));
    assert_eq!(
        lines[1..],
        [
            "content-type: text/html; charset=utf-8",
            &format!("content-length: {}", response.body.len()),
            "allow: GET, HEAD",
            "alt-svc: h3=\":8443\"; ma=86400",
            "connection: close",
            "",
            "",
        ]
    );
    let kept =
        String::from_utf8(response_head(&bad_request(), "h3=\":443\"; ma=86400", true)).unwrap();
    assert!(kept.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    assert!(kept.ends_with("connection: keep-alive\r\n\r\n"));
}

// ---- a listener and a client -------------------------------------------------------

use crate::h3::support::{AUTH_PATH, SERVER_NAME, TestServer, big, pin, until, within};
use rose_core::quic::{ServerCertVerification, build_rustls_client_config};

const MS: Duration = Duration::from_millis(1);

/// A response as an HTTP/1.1 client reads it.
#[derive(Debug)]
struct Answer {
    status: u16,
    fields: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Answer {
    fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
    }
}

/// A blocking HTTPS client that checks the certificate of the tests.
struct Https {
    stream: rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream>,
    buffered: Vec<u8>,
}

impl Https {
    /// Connects and completes the TLS handshake, or says why not.
    fn try_connect(addr: SocketAddr) -> io::Result<Self> {
        let config =
            build_rustls_client_config(&ServerCertVerification::Pin(pin()), &[ALPN]).unwrap();
        let name = rustls::pki_types::ServerName::try_from(SERVER_NAME).unwrap();
        let mut session = rustls::ClientConnection::new(config, name).unwrap();
        let mut tcp = std::net::TcpStream::connect(addr)?;
        tcp.set_read_timeout(Some(Duration::from_secs(20)))?;
        while session.is_handshaking() {
            session.complete_io(&mut tcp)?;
        }
        Ok(Self {
            stream: rustls::StreamOwned::new(session, tcp),
            buffered: Vec::new(),
        })
    }

    fn connect(addr: SocketAddr) -> Self {
        Self::try_connect(addr).expect("connected")
    }

    fn write(&mut self, text: &str) {
        self.stream.write_all(text.as_bytes()).unwrap();
        self.stream.flush().unwrap();
    }

    fn fill(&mut self) -> io::Result<usize> {
        let mut chunk = [0u8; 16 << 10];
        let read = self.stream.read(&mut chunk)?;
        self.buffered.extend_from_slice(&chunk[..read]);
        Ok(read)
    }

    /// Reads one response; its body too if `body` says it has one.
    fn answer(&mut self, body: bool) -> Answer {
        self.try_answer(body).expect("closed in a response")
    }

    /// Reads one response, or `None` if the connection ends first.
    fn try_answer(&mut self, body: bool) -> Option<Answer> {
        let end = loop {
            if let Some(end) = head_end(&self.buffered, 0) {
                break end;
            }
            if matches!(self.fill(), Ok(0) | Err(_)) {
                return None;
            }
        };
        let head = String::from_utf8(self.buffered.drain(..end).collect()).unwrap();
        let mut lines = head.trim_end().split("\r\n");
        let status_line = lines.next().unwrap();
        let status = status_line
            .strip_prefix("HTTP/1.1 ")
            .and_then(|rest| rest.split(' ').next())
            .and_then(|code| code.parse().ok())
            .unwrap_or_else(|| panic!("status line {status_line:?}"));
        let fields: Vec<(String, String)> = lines
            .map(|line| {
                let (name, value) = line.split_once(": ").expect("a field");
                (name.to_owned(), value.to_owned())
            })
            .collect();
        let mut answer = Answer {
            status,
            fields,
            body: Vec::new(),
        };
        if body {
            let length: usize = answer.field("content-length").unwrap().parse().unwrap();
            while self.buffered.len() < length {
                if matches!(self.fill(), Ok(0) | Err(_)) {
                    return None;
                }
            }
            answer.body = self.buffered.drain(..length).collect();
        }
        Some(answer)
    }

    fn get(&mut self, target: &str) -> Answer {
        self.write(&format!(
            "GET {target} HTTP/1.1\r\nHost: {SERVER_NAME}\r\n\r\n"
        ));
        self.answer(true)
    }

    /// How the connection ends: `Ok` when TLS was closed as TLS closes, with nothing
    /// before it.
    fn end(&mut self) -> io::Result<()> {
        assert!(self.buffered.is_empty(), "bytes nobody asked for");
        match self.fill()? {
            0 => Ok(()),
            more => panic!("{more} bytes nobody asked for"),
        }
    }
}

/// Runs a client off the runtime the server lives on.
async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    within("the client", tokio::task::spawn_blocking(work))
        .await
        .unwrap()
}

fn with_fallback(adjust: impl FnOnce(&mut crate::h3::H3Limits)) -> (TestServer, SocketAddr) {
    let server = TestServer::start_with(true, |_, h3| adjust(&mut h3.limits));
    let tcp = server.tcp.expect("a TCP port");
    (server, tcp)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_site_is_served_over_https() {
    let (server, tcp) = with_fallback(|_| {});
    let udp_port = server.addr.port();
    blocking(move || {
        let mut client = Https::connect(tcp);
        assert_eq!(
            client.stream.conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(client.stream.conn.alpn_protocol(), Some(ALPN.as_bytes()));

        let home = client.get("/");
        assert_eq!(home.status, 200);
        assert_eq!(home.body, b"<h1>home</h1>");
        assert_eq!(home.field("content-type"), Some("text/html; charset=utf-8"));
        // The field that sends a browser to the UDP port, the port it really is.
        let alt_svc = format!("h3=\":{udp_port}\"; ma=86400");
        assert_eq!(home.field("alt-svc"), Some(alt_svc.as_str()));
        assert_eq!(home.field("connection"), Some("keep-alive"));
        assert!(home.field("date").is_some());

        let moved = client.get("/docs");
        assert_eq!(
            (moved.status, moved.field("location")),
            (301, Some("/docs/"))
        );
        assert_eq!(client.get("/docs/").body, b"<h1>docs</h1>");
        let missing = client.get("/nothing");
        assert_eq!(missing.status, 404);
        // The path clients authenticate at over HTTP/3 is nothing here.
        assert_eq!(client.get(AUTH_PATH).body, missing.body);

        client.write("HEAD /big.bin HTTP/1.1\r\nHost: bud.test\r\n\r\n");
        let head = client.answer(false);
        assert_eq!(head.status, 200);
        assert_eq!(head.field("content-length"), Some("300000"));
        // HTTP/1.0, and what asks for it, closes after the response.
        client.write("GET / HTTP/1.1\r\nHost: bud.test\r\nConnection: close\r\n\r\n");
        let last = client.answer(true);
        assert_eq!(
            (last.status, last.field("connection")),
            (200, Some("close"))
        );
        client.end().expect("a TLS close");
    })
    .await;
    let stats = server.listener.stats();
    assert_eq!(stats.h3_tcp_connections, 1);
    assert_eq!(stats.h3_requests, 7);
    until("the place is free", || {
        server.shared().tcp_slots.taken() == 0
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_response_longer_than_tls_buffers_arrives_whole() {
    let (_server, tcp) = with_fallback(|_| {});
    blocking(move || {
        let mut client = Https::connect(tcp);
        for _ in 0..3 {
            let large = client.get("/big.bin");
            assert_eq!(large.status, 200);
            assert!(large.body == big());
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_that_come_together_are_answered_in_order() {
    let (server, tcp) = with_fallback(|_| {});
    blocking(move || {
        let mut client = Https::connect(tcp);
        // One write, one TLS record, four requests: the server has all of them when
        // it has the first.
        client.write(concat!(
            "GET / HTTP/1.1\r\nHost: bud.test\r\n\r\n",
            "GET /docs/ HTTP/1.1\r\nHost: bud.test\r\n\r\n",
            "GET /big.bin HTTP/1.1\r\nHost: bud.test\r\n\r\n",
            "GET /nothing HTTP/1.1\r\nHost: bud.test\r\nConnection: close\r\n\r\n",
        ));
        assert_eq!(client.answer(true).body, b"<h1>home</h1>");
        assert_eq!(client.answer(true).body, b"<h1>docs</h1>");
        assert!(client.answer(true).body == big());
        assert_eq!(client.answer(true).status, 404);
        client.end().expect("a TLS close");
    })
    .await;
    assert_eq!(server.listener.stats().h3_requests, 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_no_get_is_answered_as_over_http3_and_the_connection_closed() {
    let (server, tcp) = with_fallback(|_| {});
    let expected = Response::method_not_allowed();
    for method in ["POST", "PUT", "DELETE", "OPTIONS"] {
        let expected = expected.body.clone();
        blocking(move || {
            let mut client = Https::connect(tcp);
            // With a body the server does not read, and more behind it.
            let body = "x".repeat(20_000);
            client.write(&format!(
                "{method} {AUTH_PATH} HTTP/1.1\r\nHost: bud.test\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ));
            let answer = client.answer(true);
            assert_eq!(answer.status, 405, "{method}");
            assert_eq!(answer.field("allow"), Some("GET, HEAD"));
            assert_eq!(answer.field("connection"), Some("close"));
            assert!(answer.body == expected);
            client.end().expect("a TLS close");
        })
        .await;
    }
    // Nothing of it was looked at as an authentication.
    assert_eq!(server.readings(), 0);
    assert_eq!(server.listener.stats().h3_auth_failures, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_no_http_gets_400() {
    let (_server, tcp) = with_fallback(|_| {});
    for request in [
        "GET /\r\n\r\n".to_owned(),
        "GET / HTTP/2.0\r\n\r\n".to_owned(),
        "\x01\x02\x03 / HTTP/1.1\r\n\r\n".to_owned(),
        "GET / HTTP/1.1\r\nno colon\r\n\r\n".to_owned(),
        // A head that does not end.
        format!("GET / HTTP/1.1\r\nx: {}", "y".repeat(MAX_FIELD_SECTION)),
    ] {
        blocking(move || {
            let mut client = Https::connect(tcp);
            client.write(&request);
            let answer = client.answer(true);
            assert_eq!(
                (answer.status, answer.field("connection")),
                (400, Some("close"))
            );
            client.end().expect("a TLS close");
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_that_just_ends_gives_its_place_back() {
    let (server, tcp) = with_fallback(|_| {});
    let taken = || server.shared().tcp_slots.taken();
    // Before TLS.
    drop(std::net::TcpStream::connect(tcp).unwrap());
    until("the place is free", || taken() == 0).await;
    // In the middle of the handshake.
    let mut half = std::net::TcpStream::connect(tcp).unwrap();
    half.write_all(&[0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00])
        .unwrap();
    until("the place is taken", || taken() == 1).await;
    drop(half);
    until("the place is free", || taken() == 0).await;
    // In the middle of a request, and between requests, without a word of TLS.
    for sent in ["GET / HTTP/1.1\r\nHost: bud", ""] {
        let client = blocking(move || {
            let mut client = Https::connect(tcp);
            client.write(sent);
            client
        })
        .await;
        until("the place is taken", || taken() == 1).await;
        // The socket closes; the TLS session has said nothing about it.
        drop(client);
        until("the place is free", || taken() == 0).await;
    }
    assert_eq!(server.listener.stats().h3_tcp_connections, 4);
    assert_eq!(server.listener.stats().h3_requests, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_no_tls_is_told_so_before_the_connection_closes() {
    let (server, tcp) = with_fallback(|_| {});
    let answer = blocking(move || {
        let mut plain = std::net::TcpStream::connect(tcp).unwrap();
        plain
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        plain
            .write_all(b"GET / HTTP/1.1\r\nHost: bud.test\r\n\r\n")
            .unwrap();
        let mut answer = Vec::new();
        let _ = plain.read_to_end(&mut answer);
        answer
    })
    .await;
    // A TLS record of type alert, two bytes long: fatal, and what was wrong.
    assert_eq!(answer.len(), 7, "{answer:02x?}");
    assert_eq!(answer[0], 0x15);
    assert_eq!(answer[3..6], [0, 2, 2]);
    until("the place is free", || {
        server.shared().tcp_slots.taken() == 0
    })
    .await;

    // A client that does not accept the certificate says so, and that is the end.
    let refused = blocking(move || {
        let config =
            build_rustls_client_config(&ServerCertVerification::Pin([0u8; 32]), &[ALPN]).unwrap();
        let name = rustls::pki_types::ServerName::try_from(SERVER_NAME).unwrap();
        let mut session = rustls::ClientConnection::new(config, name).unwrap();
        let mut tcp = std::net::TcpStream::connect(tcp).unwrap();
        loop {
            if let Err(error) = session.complete_io(&mut tcp) {
                break error;
            }
            assert!(session.is_handshaking());
        }
    })
    .await;
    assert_eq!(refused.kind(), io::ErrorKind::InvalidData, "{refused}");
    until("the place is free", || {
        server.shared().tcp_slots.taken() == 0
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silence_ends_a_connection() {
    let (server, tcp) = with_fallback(|limits| limits.idle_timeout = 300 * MS);
    blocking(move || {
        // Silence from the start.
        let started = std::time::Instant::now();
        let mut client = Https::connect(tcp);
        client.end().expect("a TLS close");
        let waited = started.elapsed();
        assert!(waited >= 290 * MS && waited < 3_000 * MS, "{waited:?}");

        // Silence after a request.
        let mut client = Https::connect(tcp);
        std::thread::sleep(200 * MS);
        assert_eq!(client.get("/").status, 200);
        let answered = std::time::Instant::now();
        client.end().expect("a TLS close");
        let waited = answered.elapsed();
        assert!(waited >= 290 * MS && waited < 3_000 * MS, "{waited:?}");
    })
    .await;
    // Silence before TLS: the connection is closed, and there is nothing to say.
    let answer = blocking(move || {
        let mut plain = std::net::TcpStream::connect(tcp).unwrap();
        let mut answer = Vec::new();
        let _ = plain.read_to_end(&mut answer);
        answer
    })
    .await;
    assert!(answer.is_empty(), "{answer:02x?}");
    until("the place is free", || {
        server.shared().tcp_slots.taken() == 0
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_has_its_time_however_it_trickles() {
    let (_server, tcp) = with_fallback(|limits| {
        limits.request_timeout = 500 * MS;
        limits.idle_timeout = Duration::from_secs(30);
    });
    blocking(move || {
        let mut client = Https::connect(tcp);
        client.stream.sock.set_read_timeout(Some(100 * MS)).unwrap();
        client.write("GET / HTTP/1.1\r\n");
        let started = std::time::Instant::now();
        // A byte every 100 ms: never silent for long, and never done.
        let ended = loop {
            assert!(started.elapsed() < Duration::from_secs(10), "still open");
            if client.stream.write_all(b"x").is_err() {
                break Ok(());
            }
            match client.fill() {
                Ok(0) => break Ok(()),
                Ok(_) => panic!("an answer: {:?}", String::from_utf8_lossy(&client.buffered)),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(error) => break Err(error),
            }
        };
        ended.expect("a TLS close");
        let lasted = started.elapsed();
        assert!(lasted >= 490 * MS && lasted < 3_000 * MS, "{lasted:?}");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_has_so_many_requests_and_so_much_time() {
    let (_server, tcp) = with_fallback(|limits| limits.max_requests = 3);
    blocking(move || {
        let mut client = Https::connect(tcp);
        assert_eq!(client.get("/").field("connection"), Some("keep-alive"));
        assert_eq!(client.get("/").field("connection"), Some("keep-alive"));
        assert_eq!(client.get("/").field("connection"), Some("close"));
        client.end().expect("a TLS close");
    })
    .await;

    let (_server, tcp) = with_fallback(|limits| limits.max_age = 600 * MS);
    blocking(move || {
        let started = std::time::Instant::now();
        let mut client = Https::connect(tcp);
        let mut served = 0;
        // Busy all the time; the end comes between two responses or in one request.
        loop {
            if client
                .stream
                .write_all(b"GET / HTTP/1.1\r\nHost: bud.test\r\n\r\n")
                .is_err()
            {
                break;
            }
            let Some(answer) = client.try_answer(true) else {
                break;
            };
            assert_eq!(answer.status, 200);
            served += 1;
            std::thread::sleep(50 * MS);
        }
        let lived = started.elapsed();
        assert!(lived >= 590 * MS && lived < 4_000 * MS, "{lived:?}");
        assert!(served >= 3, "{served} responses");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_address_has_so_many_connections() {
    // A sixteenth of all for one address: two.
    let (server, tcp) = with_fallback(|limits| limits.max_tcp_connections = 32);
    let (first, second) = blocking(move || (Https::connect(tcp), Https::connect(tcp))).await;
    until("both are counted", || {
        server.shared().tcp_slots.taken() == 2
    })
    .await;
    // The third is closed without an answer.
    let third = blocking(move || Https::try_connect(tcp).map(|_| ())).await;
    assert!(third.is_err());
    assert_eq!(server.listener.stats().h3_tcp_connections, 2);
    drop(first);
    until("a place is free", || server.shared().tcp_slots.taken() == 1).await;
    blocking(move || assert_eq!(Https::connect(tcp).get("/").status, 200)).await;
    drop(second);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_fallback_ends_with_the_listener() {
    let (server, tcp) = with_fallback(|_| {});
    let mut client = blocking(move || {
        let mut client = Https::connect(tcp);
        assert_eq!(client.get("/").status, 200);
        client
    })
    .await;
    server.shared().close();
    blocking(move || client.end().expect("a TLS close")).await;
    until("the port is closed", || {
        std::net::TcpStream::connect(tcp).is_err()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listener_without_the_fallback_has_no_tcp_port() {
    let server = TestServer::start();
    assert_eq!(server.tcp, None);
    assert_eq!(server.listener.tcp_local_addr(), None);
}
