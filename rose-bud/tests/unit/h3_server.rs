use super::*;
use crate::BudConnector;
use crate::congestion::{BrutalFactory, CongestionControl, bbr_factory, controller_kind};
use crate::h3::codec::{
    FRAME_GOAWAY, FRAME_SETTINGS, H3_CLOSED_CRITICAL_STREAM, H3_STREAM_CREATION_ERROR, MAX_FIELDS,
    QPACK_DECOMPRESSION_FAILED, STREAM_CONTROL, STREAM_QPACK_DECODER, STREAM_QPACK_ENCODER,
};
use crate::h3::support::{
    AUTH_PATH, Failure, Reply, TestServer, begin_raw, big, closed_with, ekm, frames, get, head,
    message1, post, raw, raw_with, request_bytes, response_on, send, send_raw, until, within,
};
use crate::h3::{MAX_QPACK_STREAM_BYTES, MAX_UNI_STREAMS_TOTAL};
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

const MS: Duration = Duration::from_millis(1);

/// Authenticates `connection` as `alice` by hand and returns the server's settings.
async fn authenticate(server: &TestServer, connection: &Connection) -> Vec<u8> {
    let (handshake, message) = message1(server, &server.user_key, &ekm(connection), AUTH_PATH, 0);
    let reply = post(connection, AUTH_PATH, &message).await;
    assert_eq!(reply.status, 200, "{reply:?}");
    assert_eq!(
        reply.field("content-type"),
        Some("application/octet-stream")
    );
    handshake.finish(&reply.body).expect("message 2").0
}

/// The tunnel the listener hands out next.
async fn accepted(server: &TestServer) -> BudIncoming {
    within("a tunnel", server.listener.accept())
        .await
        .expect("the listener is open")
}

fn authenticated(server: &TestServer) -> u64 {
    server
        .shared()
        .counters
        .authenticated
        .load(Ordering::Relaxed)
}

/// The three streams a server opens, the control stream apart.
struct ServerStreams {
    control: RecvStream,
    buffered: Vec<u8>,
    qpack: Vec<RecvStream>,
}

async fn server_streams(connection: &Connection) -> ServerStreams {
    let mut control = None;
    let mut qpack = Vec::new();
    for _ in 0..3 {
        let mut recv = within("a stream of the server", connection.accept_uni())
            .await
            .expect("a stream");
        let mut kind = [0u8; 1];
        within("the type of the stream", recv.read_exact(&mut kind))
            .await
            .expect("a type");
        match u64::from(kind[0]) {
            STREAM_CONTROL => control = Some(recv),
            STREAM_QPACK_ENCODER | STREAM_QPACK_DECODER => qpack.push(recv),
            other => panic!("a stream of type {other:#x}"),
        }
    }
    assert_eq!(qpack.len(), 2);
    ServerStreams {
        control: control.expect("a control stream"),
        buffered: Vec::new(),
        qpack,
    }
}

impl ServerStreams {
    /// The next frame of the control stream; `None` when the stream is over.
    async fn frame(&mut self) -> Option<(u64, Vec<u8>)> {
        loop {
            if let Some((frame_type, used)) = crate::config::get_varint(&self.buffered)
                && let Some((len, more)) = crate::config::get_varint(&self.buffered[used..])
                && self.buffered.len() >= used + more + len as usize
            {
                let payload = self.buffered[used + more..used + more + len as usize].to_vec();
                self.buffered.drain(..used + more + len as usize);
                return Some((frame_type, payload));
            }
            let mut chunk = [0u8; 256];
            match self.control.read(&mut chunk).await {
                Ok(Some(read)) => self.buffered.extend_from_slice(&chunk[..read]),
                _ => return None,
            }
        }
    }

    /// Fails if any of the streams ends, is reset or carries a frame within `time`.
    async fn stay_open(&mut self, time: Duration) {
        let mut bytes = [[0u8; 1]; 3];
        let [control, encoder, decoder] = &mut bytes;
        let [first, second] = &mut self.qpack[..] else {
            unreachable!()
        };
        tokio::select! {
            () = tokio::time::sleep(time) => {}
            read = self.control.read(control) => panic!("the control stream: {read:?}"),
            read = first.read(encoder) => panic!("a QPACK stream: {read:?}"),
            read = second.read(decoder) => panic!("a QPACK stream: {read:?}"),
        }
    }
}

/// Opens a unidirectional stream that begins with `bytes`.
async fn uni(connection: &Connection, bytes: &[u8]) -> SendStream {
    let mut send = within("a stream of the client", connection.open_uni())
        .await
        .expect("a stream");
    send.write_all(bytes).await.expect("written");
    send
}

fn loopback() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

// ---- the site ---------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_site_is_served_over_http3() {
    let server = TestServer::start();
    let raw = raw(server.addr).await;
    let connection = &raw.connection;

    let home = get(connection, "/").await;
    assert_eq!(home.status, 200);
    assert_eq!(home.body, b"<h1>home</h1>");
    assert_eq!(home.field("content-type"), Some("text/html; charset=utf-8"));
    assert_eq!(home.field("content-length"), Some("13"));
    assert!(home.field("date").is_some());
    assert_eq!(home.field("alt-svc"), None);

    let moved = get(connection, "/docs").await;
    assert_eq!(
        (moved.status, moved.field("location")),
        (301, Some("/docs/"))
    );
    assert_eq!(
        get(connection, "/docs/?page=2").await.body,
        b"<h1>docs</h1>"
    );
    assert_eq!(get(connection, "/nothing").await.status, 404);
    // The path clients authenticate at is a path like any other to a GET.
    assert_eq!(
        get(connection, AUTH_PATH).await.undated(),
        get(connection, "/nothing").await.undated()
    );

    // More than a flow-control window of a stream's start, in one response.
    let large = get(connection, "/big.bin").await;
    assert_eq!(large.status, 200);
    assert!(large.body == big());
    let only_head = send(connection, &head("HEAD", "/big.bin"), None)
        .await
        .expect("a response");
    assert_eq!(only_head.status, 200);
    assert_eq!(
        only_head.field("content-length"),
        large.field("content-length")
    );
    assert!(only_head.body.is_empty());

    let stats = server.listener.stats();
    assert_eq!(stats.h3_requests, 8);
    assert_eq!(stats.h3_unauthenticated, 1);
    assert_eq!((stats.h3_authenticated, stats.h3_auth_failures), (0, 0));
    assert_eq!(server.readings(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_is_read_like_any_other_whatever_follows_its_fields() {
    let server = TestServer::start();
    let raw = raw(server.addr).await;
    let connection = &raw.connection;
    let expected = get(connection, "/").await.undated();

    // A body on a GET, frames of unknown types, trailers.
    let mut request = codec::frame_header(0x21, 3);
    request.extend_from_slice(b"abc");
    request.extend_from_slice(&request_bytes(&head("GET", "/"), Some(b"a body")));
    request.extend_from_slice(&codec::frame_header(0x40 + 0x21, 0));
    request.extend_from_slice(&codec::headers_frame(&[("x-trailer", "1")]));
    assert_eq!(
        send_raw(connection, &request).await.unwrap().undated(),
        expected
    );

    // A body that is longer than any authentication: the answer does not wait for it.
    let long = vec![7u8; 3 * MAX_REQUEST_BODY];
    assert_eq!(
        send(connection, &head("GET", "/"), Some(&long))
            .await
            .unwrap()
            .undated(),
        expected
    );

    // What does not fit the fields is malformed.
    let mut fields = head("GET", "/").to_vec();
    fields.push(("content-length", "5"));
    assert_eq!(
        send(connection, &fields, Some(b"four")).await,
        Err(Failure::Reset(u64::from(H3_MESSAGE_ERROR)))
    );
    // A stream that ends before its fields do.
    assert_eq!(
        send_raw(connection, &codec::frame_header(0x21, 0)).await,
        Err(Failure::Reset(u64::from(H3_REQUEST_INCOMPLETE)))
    );
    // Pseudo-header fields in trailers.
    let mut request = request_bytes(&head("GET", "/"), None);
    request.extend_from_slice(&codec::headers_frame(&[(":path", "/")]));
    assert_eq!(
        send_raw(connection, &request).await,
        Err(Failure::Reset(u64::from(H3_MESSAGE_ERROR)))
    );
    // The connection has survived all of it.
    assert_eq!(get(connection, "/").await.undated(), expected);
}

/// A request may come in many frames, and a frame may be empty: how many there are is
/// bounded like everything else of a request, and what the reader of a stream holds
/// does not grow with what went through it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_has_so_many_frames_and_a_reader_holds_one_chunk() {
    let server = TestServer::start();
    let raw = raw(server.addr).await;
    let connection = &raw.connection;
    let expected = get(connection, "/").await.undated();
    // An empty DATA frame with its type and length at their longest: sixteen bytes.
    let long_empty = [0xc0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0];
    let (frame_type, used) = crate::config::get_varint(&long_empty).unwrap();
    assert_eq!((frame_type, used), (FRAME_DATA, 8));

    // A body in a thousand frames of a byte, an empty frame after each: served.
    let mut request = request_bytes(&head("GET", "/"), None);
    for _ in 0..1_000 {
        request.extend_from_slice(&codec::frame_header(FRAME_DATA, 1));
        request.push(7);
        request.extend_from_slice(&long_empty);
    }
    assert_eq!(
        send_raw(connection, &request).await.unwrap().undated(),
        expected
    );

    // As many frames as the bound has room for, and one more.
    let most = (MAX_UNKNOWN_FRAME_BYTES / 2) as usize;
    let mut request = request_bytes(&head("GET", "/"), None);
    request.extend_from_slice(&long_empty.repeat(most));
    assert_eq!(
        send_raw(connection, &request).await.unwrap().undated(),
        expected
    );
    request.extend_from_slice(&long_empty);
    let _ = send_raw(connection, &request).await;
    assert_eq!(closed_with(connection).await, u64::from(H3_EXCESSIVE_LOAD));

    // A reader lets go of what it has handed out: a response of 300 kB read seven
    // bytes at a time, so that what is read never ends where a chunk ends.
    let raw = crate::h3::support::raw(server.addr).await;
    let (mut send, mut recv) = raw.connection.open_bi().await.unwrap();
    send.write_all(&request_bytes(&head("GET", "/big.bin"), None))
        .await
        .unwrap();
    send.finish().unwrap();
    let mut reader = FrameReader::new(&mut recv);
    let failed = |_| panic!("the response broke off");
    assert_eq!(
        reader.varint().await.unwrap_or_else(failed),
        Some(FRAME_HEADERS)
    );
    let len = reader.varint().await.unwrap_or_else(failed).unwrap();
    reader
        .bytes(len as usize)
        .await
        .unwrap_or_else(|_| panic!("fields"));
    assert_eq!(
        reader.varint().await.unwrap_or_else(failed),
        Some(FRAME_DATA)
    );
    let len = reader.varint().await.unwrap_or_else(failed).unwrap() as usize;
    assert_eq!(len, big().len());
    let (mut body, mut held) = (Vec::with_capacity(len), 0);
    while body.len() < len {
        let take = (len - body.len()).min(7);
        body.extend_from_slice(&reader.bytes(take).await.unwrap_or_else(|_| panic!("body")));
        held = held.max(reader.buffered());
    }
    assert_eq!(body, big());
    assert!(held <= 4096 + 7, "the reader held {held} bytes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frames_out_of_place_end_the_connection() {
    let server = TestServer::start();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("DATA before the fields", {
            let mut request = codec::frame_header(FRAME_DATA, 1);
            request.push(0);
            request
        }),
        (
            "SETTINGS on a request stream",
            codec::frame_header(FRAME_SETTINGS, 0),
        ),
        ("GOAWAY after the fields", {
            let mut request = request_bytes(&head("GET", "/"), None);
            request.extend_from_slice(&codec::goaway_frame(0));
            request
        }),
        ("DATA after trailers", {
            let mut request = request_bytes(&head("GET", "/"), Some(b"x"));
            request.extend_from_slice(&codec::headers_frame(&[("x-trailer", "1")]));
            request.extend_from_slice(&codec::frame_header(FRAME_DATA, 0));
            request
        }),
    ];
    for (what, request) in cases {
        let raw = raw(server.addr).await;
        assert!(send_raw(&raw.connection, &request).await.is_err(), "{what}");
        assert_eq!(
            closed_with(&raw.connection).await,
            u64::from(H3_FRAME_UNEXPECTED),
            "{what}"
        );
    }
    until("the places are free", || server.shared().slots.taken() == 0).await;
}

// ---- C-7: field sections ----------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn field_sections_beyond_the_limits_are_refused() {
    let server = TestServer::start();
    let raw = raw(server.addr).await;
    let connection = &raw.connection;

    // Sixty-four fields are taken, the sixty-fifth is not.
    let mut fields = head("GET", "/").to_vec();
    fields.resize(MAX_FIELDS, ("x-pad", "1"));
    assert_eq!(send(connection, &fields, None).await.unwrap().status, 200);
    fields.push(("x-pad", "1"));
    assert_eq!(
        send(connection, &fields, None).await,
        Err(Failure::Reset(u64::from(H3_EXCESSIVE_LOAD)))
    );

    // Bytes: a frame that says it is too long is not read at all, and one that
    // decodes to too much is not decoded to its end.
    let long = "v".repeat(MAX_FIELD_SECTION);
    let mut fields = head("GET", "/").to_vec();
    fields.push(("x-long", &long));
    assert_eq!(
        send(connection, &fields, None).await,
        Err(Failure::Reset(u64::from(H3_EXCESSIVE_LOAD)))
    );
    // Huffman coding: 12 KiB on the wire that stand for 19 KiB. A literal name `x`,
    // then a value of 12290 bytes, each bit of them part of the five-bit code of `0`.
    let mut section = codec::encode_field_section(&head("GET", "/"));
    section.extend_from_slice(&[0x21, b'x', 0xff, 0x83, 0x5f]);
    section.extend(std::iter::repeat_n(0u8, 12290));
    let mut request = codec::frame_header(FRAME_HEADERS, section.len() as u64);
    request.extend_from_slice(&section);
    assert_eq!(
        send_raw(connection, &request).await,
        Err(Failure::Reset(u64::from(H3_EXCESSIVE_LOAD)))
    );
    assert_eq!(get(connection, "/").await.status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_requests_are_reset() {
    let server = TestServer::start();
    let raw = raw(server.addr).await;
    let connection = &raw.connection;
    let get_home = head("GET", "/");
    let cases: Vec<(&str, Vec<(&str, &str)>)> = vec![
        ("no method", get_home[1..].to_vec()),
        ("no scheme", vec![get_home[0], get_home[2], get_home[3]]),
        ("no path", get_home[..3].to_vec()),
        (
            "an empty path",
            vec![get_home[0], get_home[1], get_home[2], (":path", "")],
        ),
        ("a method twice", {
            let mut fields = get_home.to_vec();
            fields.push((":method", "GET"));
            fields
        }),
        ("a pseudo-header after a field", {
            let mut fields = get_home[..3].to_vec();
            fields.push(("accept", "*/*"));
            fields.push(get_home[3]);
            fields
        }),
        ("an unknown pseudo-header", {
            let mut fields = get_home.to_vec();
            fields.insert(0, (":status", "200"));
            fields
        }),
        ("an upper-case name", {
            let mut fields = get_home.to_vec();
            fields.push(("Accept", "*/*"));
            fields
        }),
        ("a connection field", {
            let mut fields = get_home.to_vec();
            fields.push(("connection", "close"));
            fields
        }),
        (
            "neither authority nor host",
            vec![get_home[0], get_home[1], get_home[3]],
        ),
        ("CONNECT with a path", {
            let mut fields = get_home.to_vec();
            fields[0] = (":method", "CONNECT");
            fields
        }),
    ];
    for (what, fields) in cases {
        assert_eq!(
            send(connection, &fields, None).await,
            Err(Failure::Reset(u64::from(H3_MESSAGE_ERROR))),
            "{what}"
        );
    }
    // None of them was looked at as an authentication, or ended the connection.
    assert_eq!(server.readings(), 0);
    assert_eq!(get(connection, "/").await.status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_field_section_that_names_a_dynamic_table_ends_the_connection() {
    let server = TestServer::start();
    // Required Insert Count 1; a Delta Base with nothing inserted; its sign.
    for prefix in [[1u8, 0], [0, 1], [0, 0x80]] {
        let raw = raw(server.addr).await;
        let mut section = codec::encode_field_section(&head("GET", "/"));
        section[..2].copy_from_slice(&prefix);
        let mut request = codec::frame_header(FRAME_HEADERS, section.len() as u64);
        request.extend_from_slice(&section);
        assert!(send_raw(&raw.connection, &request).await.is_err());
        assert_eq!(
            closed_with(&raw.connection).await,
            u64::from(QPACK_DECOMPRESSION_FAILED),
            "{prefix:?}"
        );
    }
}

// ---- C-4: one reading for every request that is no GET, one answer ------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_request_that_is_no_get_costs_one_reading_and_gets_one_answer() {
    let server = TestServer::start();
    let raw = raw(server.addr).await;
    let connection = &raw.connection;
    let ekm = ekm(connection);
    let garbage = vec![0x5au8; 200];
    let too_long = vec![1u8; MAX_REQUEST_BODY + 1];
    let (_, elsewhere) = message1(&server, &server.user_key, &ekm, "/elsewhere", 0);
    let (_, valid) = message1(&server, &server.user_key, &ekm, AUTH_PATH, 0);

    let mut answers: Vec<(String, Reply)> = Vec::new();
    let mut ask = async |what: &str, fields: &[(&str, &str)], body: Option<&[u8]>| {
        let before = server.readings();
        let reply = send(connection, fields, body).await.expect("a response");
        assert_eq!(server.readings(), before + 1, "{what}");
        answers.push((what.to_owned(), reply.undated()));
    };
    // The first request that is no GET: a message 1 that is good for another path.
    ask(
        "the wrong path",
        &head("POST", "/elsewhere"),
        Some(&elsewhere),
    )
    .await;
    // From here on nothing can succeed, and everything is read all the same: even a
    // message 1 that would have been accepted as the first.
    ask("a second attempt", &head("POST", AUTH_PATH), Some(&valid)).await;
    ask("no body", &head("POST", AUTH_PATH), None).await;
    ask("an empty body", &head("POST", AUTH_PATH), Some(b"")).await;
    ask("garbage", &head("POST", AUTH_PATH), Some(&garbage)).await;
    ask("a body too long", &head("POST", AUTH_PATH), Some(&too_long)).await;
    ask("PUT", &head("PUT", "/index.html"), Some(&garbage)).await;
    ask("DELETE", &head("DELETE", "/"), None).await;
    ask("OPTIONS", &head("OPTIONS", "*"), None).await;
    ask(
        "a method of its own",
        &head("BREW", "/pot"),
        Some(b"coffee"),
    )
    .await;
    ask(
        "CONNECT",
        &[(":method", "CONNECT"), (":authority", "example.com:443")],
        None,
    )
    .await;
    let long_path = format!("/{}", "p".repeat(2 * noise::MAX_H3_PATH));
    ask(
        "a path too long to bind",
        &head("POST", &long_path),
        Some(&valid),
    )
    .await;

    let (_, first) = &answers[0];
    assert_eq!(first.status, 405);
    assert_eq!(first.field("allow"), Some("GET, HEAD"));
    for (what, answer) in &answers {
        assert_eq!(answer, first, "{what}");
    }
    // A GET costs none.
    let before = server.readings();
    assert_eq!(get(connection, "/").await.status, 200);
    assert_eq!(server.readings(), before);

    let stats = server.listener.stats();
    assert_eq!(stats.h3_auth_failures, answers.len() as u64);
    assert_eq!((stats.h3_authenticated, authenticated(&server)), (0, 0));
    assert_eq!(server.shared().slots.taken(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_request_that_is_not_quite_right_gets_the_same_answer() {
    let server = TestServer::start();
    let stranger = UserKey::generate();
    let other = raw(server.addr).await;
    let other_ekm = ekm(&other.connection);
    let mut answers = Vec::new();

    // Each on a connection of its own, as the first request that is no GET.
    type Case<'a> = (
        &'a str,
        &'a str,
        &'a str,
        Box<dyn Fn(&[u8; 32]) -> Vec<u8> + 'a>,
    );
    let cases: Vec<Case<'_>> = vec![
        (
            "a user the server does not have",
            "POST",
            AUTH_PATH,
            Box::new(|ekm| message1(&server, &stranger, ekm, AUTH_PATH, 0).1),
        ),
        (
            "a message 1 of another connection",
            "POST",
            AUTH_PATH,
            Box::new(|_| message1(&server, &server.user_key, &other_ekm, AUTH_PATH, 0).1),
        ),
        (
            "a message 1 for another path",
            "POST",
            AUTH_PATH,
            Box::new(|ekm| message1(&server, &server.user_key, ekm, "/api/v2/sessions", 0).1),
        ),
        (
            "the right message at a path that only begins alike",
            "POST",
            "/api/v2/session?x=1",
            Box::new(|ekm| message1(&server, &server.user_key, ekm, "/api/v2/session?x=1", 0).1),
        ),
        (
            "flags",
            "POST",
            AUTH_PATH,
            Box::new(|ekm| message1(&server, &server.user_key, ekm, AUTH_PATH, 1).1),
        ),
        (
            "a time",
            "POST",
            AUTH_PATH,
            Box::new(|ekm| {
                let mut message = message1(&server, &server.user_key, ekm, AUTH_PATH, 0).1;
                message[..4].copy_from_slice(&1u32.to_be_bytes());
                message
            }),
        ),
        (
            "a byte more",
            "POST",
            AUTH_PATH,
            Box::new(|ekm| {
                let mut message = message1(&server, &server.user_key, ekm, AUTH_PATH, 0).1;
                message.push(0);
                message
            }),
        ),
        (
            "the right message with another method",
            "PUT",
            AUTH_PATH,
            Box::new(|ekm| message1(&server, &server.user_key, ekm, AUTH_PATH, 0).1),
        ),
    ];
    for (what, method, path, body) in &cases {
        let raw = raw(server.addr).await;
        let before = server.readings();
        let reply = send(
            &raw.connection,
            &head(method, path),
            Some(&body(&ekm(&raw.connection))),
        )
        .await
        .expect("a response");
        assert_eq!(reply.status, 405, "{what}");
        assert_eq!(server.readings(), before + 1, "{what}");
        answers.push(reply.undated());
        // The connection is a visitor's as before.
        assert_eq!(get(&raw.connection, "/").await.status, 200, "{what}");
    }
    assert!(answers.iter().all(|answer| answer == &answers[0]));
    assert_eq!(authenticated(&server), 0);

    // And what is right is taken, with one reading as well.
    let raw = raw(server.addr).await;
    let before = server.readings();
    assert!(authenticate(&server, &raw.connection).await.is_empty());
    assert_eq!(server.readings(), before + 1);
    assert_eq!(authenticated(&server), 1);
    let tunnel = accepted(&server).await;
    assert_eq!(tunnel.user.name, "alice");
    assert_eq!(tunnel.client_hello, b"hello");
    assert!(!tunnel.zero_rtt);
    assert!(tunnel.cipher.is_stealth() || tunnel.cipher == BudCipher::Aes256Gcm);
}

#[test]
fn the_stand_in_is_a_message_1_nobody_can_have_sent() {
    let keys = ServerKeys::generate();
    let stand_in_key = Zeroizing::new(crypto::random_array());
    let user = UserKey::generate();
    for _ in 0..8 {
        let bytes = stand_in_message();
        let message = Message1::parse(&bytes).expect("the form of a message 1");
        assert_eq!(message.timestamp, 0);
        let binding = Binding::H3 {
            ekm: &[0u8; 32],
            path: b"/",
        };
        let mut asked = 0;
        let read = ServerHandshake::read_with(&keys, &message, &stand_in_key, binding, |_| {
            asked += 1;
            Some(user.clone())
        });
        assert!(read.is_err());
    }
    assert_ne!(stand_in_message(), stand_in_message());
}

// ---- C-1: no stream of the tunnel is taken for a request ---------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_opened_on_the_answer_belongs_to_the_tunnel() {
    let server = TestServer::start();
    for round in 0..24u8 {
        let raw = raw(server.addr).await;
        let connection = &raw.connection;
        // In half of the rounds a response is still under way when the connection
        // authenticates. Its request is on its stream before the request that
        // authenticates is on its own: a stream opened after that one would be a
        // stream of the tunnel, by its number, whatever it carries.
        let download = if round % 2 == 1 {
            let request = request_bytes(&head("GET", "/big.bin"), None);
            let response = begin_raw(connection, &request).await.expect("a stream");
            let connection = connection.clone();
            Some(tokio::spawn(async move {
                response_on(&connection, response)
                    .await
                    .expect("a response")
            }))
        } else {
            None
        };
        authenticate(&server, connection).await;
        // At once: nothing waits for anything between the answer and the stream.
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(&[round]).await.unwrap();
        send.finish().unwrap();

        let tunnel = accepted(&server).await;
        let (mut reply, mut request) = within("the stream", tunnel.connection.accept_bi())
            .await
            .expect("a stream");
        assert_eq!(request.read_to_end(16).await.unwrap(), [round]);
        reply.write_all(b"tunnel").await.unwrap();
        reply.finish().unwrap();
        assert_eq!(recv.read_to_end(16).await.unwrap(), b"tunnel");
        if let Some(download) = download {
            assert!(within("the response", download).await.unwrap().body == big());
        }
        tunnel.connection.close(0u32.into(), b"");
    }
    assert_eq!(authenticated(&server), 24);
    assert_eq!(server.listener.stats().h3_authenticated, 24);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_stream_from_before_finishes_as_a_request() {
    let server = TestServer::start();
    let raw = raw(server.addr).await;
    let connection = &raw.connection;
    // Stream 0 is opened and nothing is said on it yet; the authentication is on
    // stream 4, which opens stream 0 at the server as well.
    let (mut early_send, mut early_recv) = connection.open_bi().await.unwrap();
    authenticate(&server, connection).await;
    let tunnel = accepted(&server).await;

    early_send
        .write_all(&request_bytes(&head("GET", "/"), None))
        .await
        .unwrap();
    early_send.finish().unwrap();
    let bytes = within("the response", early_recv.read_to_end(1 << 16))
        .await
        .unwrap();
    let response = frames(&bytes);
    assert_eq!(response[0].0, FRAME_HEADERS);
    assert_eq!(response[1], (FRAME_DATA, b"<h1>home</h1>".to_vec()));

    // The stream after the authentication is the tunnel's, and the only one it sees.
    let (mut send, _recv) = connection.open_bi().await.unwrap();
    send.write_all(b"first").await.unwrap();
    send.finish().unwrap();
    let (_, mut request) = within("the stream", tunnel.connection.accept_bi())
        .await
        .unwrap();
    assert_eq!(request.read_to_end(16).await.unwrap(), b"first");
    // A request that is no GET is no second authentication on a tunnel either: the
    // tunnel reads it, whatever it is.
    assert_eq!(server.listener.stats().h3_requests, 2);
}

// ---- C-2: the critical streams last as long as the connection ----------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_servers_critical_streams_outlive_the_requests() {
    let server = TestServer::start();
    let raw = raw(server.addr).await;
    let connection = &raw.connection;
    let mut streams = server_streams(connection).await;
    let (frame_type, settings) = within("SETTINGS", streams.frame()).await.unwrap();
    assert_eq!(frame_type, FRAME_SETTINGS);
    codec::check_settings(&settings).expect("settings a client accepts");

    authenticate(&server, connection).await;
    let tunnel = accepted(&server).await;
    // The request loop is over; its streams are not.
    streams.stay_open(400 * MS).await;
    assert!(tunnel.connection.close_reason().is_none());
    assert!(connection.close_reason().is_none());

    // And the client's are read as long: one that ends is the error it is in HTTP/3,
    // on a tunnel as before.
    let mut control = uni(connection, &codec::control_stream_preface()).await;
    tokio::time::sleep(100 * MS).await;
    assert!(connection.close_reason().is_none());
    control.finish().unwrap();
    assert_eq!(
        closed_with(connection).await,
        u64::from(H3_CLOSED_CRITICAL_STREAM)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_keeps_its_critical_streams_open_on_a_tunnel() {
    let server = TestServer::start();
    let client = within("the client", BudConnector::connect_h3(server.connector()))
        .await
        .expect("connected");
    let tunnel = accepted(&server).await;
    // Had the client let go of a stream when its authentication was over, the server
    // would have closed the connection for it.
    tokio::time::sleep(400 * MS).await;
    assert!(tunnel.connection.close_reason().is_none());
    assert!(client.connection.close_reason().is_none());
    let (mut send, _recv) = client.connection.open_bi().await.unwrap();
    send.write_all(b"still here").await.unwrap();
    send.finish().unwrap();
    let (_, mut recv) = within("the stream", tunnel.connection.accept_bi())
        .await
        .unwrap();
    assert_eq!(recv.read_to_end(32).await.unwrap(), b"still here");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn critical_streams_of_a_client_follow_the_rules() {
    let server = TestServer::start();
    let close_code = async |streams: &[&[u8]], finish: bool| {
        let raw = raw(server.addr).await;
        let mut held = Vec::new();
        for bytes in streams {
            held.push(uni(&raw.connection, bytes).await);
        }
        if finish {
            held.last_mut().unwrap().finish().unwrap();
        }
        closed_with(&raw.connection).await
    };
    let preface = codec::control_stream_preface();
    // A second control stream, a second QPACK stream, a push stream.
    assert_eq!(
        close_code(&[&preface, &preface], false).await,
        u64::from(H3_STREAM_CREATION_ERROR)
    );
    assert_eq!(
        close_code(&[&[2], &[2]], false).await,
        u64::from(H3_STREAM_CREATION_ERROR)
    );
    assert_eq!(
        close_code(&[&[1, 0]], false).await,
        u64::from(H3_STREAM_CREATION_ERROR)
    );
    // A control stream that does not begin with SETTINGS, or has them twice.
    assert_eq!(close_code(&[&[0, 0x07, 1, 0]], false).await, 0x10a);
    let mut twice = preface.clone();
    twice.extend_from_slice(&preface[1..]);
    assert_eq!(
        close_code(&[&twice], false).await,
        u64::from(H3_FRAME_UNEXPECTED)
    );
    // Critical streams that end.
    assert_eq!(
        close_code(&[&preface], true).await,
        u64::from(H3_CLOSED_CRITICAL_STREAM)
    );
    assert_eq!(
        close_code(&[&[3]], true).await,
        u64::from(H3_CLOSED_CRITICAL_STREAM)
    );
    until("the places are free", || server.shared().slots.taken() == 0).await;
}

/// A client that gets no answer within its time closes the connection it made: the
/// tasks that hold its HTTP/3 streams would otherwise keep it until the server's
/// idle timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_gives_up_closes_its_connection() {
    // A server that completes the TLS handshake and answers no request.
    let config = rose_core::quic::build_server_config_with_options(
        &crate::h3::support::tls(),
        Some(&["h3"]),
        quinn::TransportConfig::default(),
        0,
    )
    .unwrap();
    let endpoint = quinn::Endpoint::new(
        rose_core::quic::build_endpoint_config(),
        Some(config),
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    let addr = endpoint.local_addr().unwrap();
    let silent = tokio::spawn(async move {
        let connection = endpoint.accept().await.unwrap().await.unwrap();
        connection.closed().await
    });

    let mut config = crate::BudConnectorConfig::new(
        addr,
        crate::ServerKeys::generate().public_key(),
        crate::UserKey::generate(),
    );
    config.appearance = crate::ClientAppearance::H3(crate::h3::H3ClientConfig::new(
        crate::h3::support::SERVER_NAME,
        crate::h3::H3Verify::Pin(crate::h3::support::pin()),
        AUTH_PATH,
    ));
    config.handshake_timeout = 800 * MS;
    let started = Instant::now();
    let error = BudConnector::connect_h3(config)
        .await
        .map(|_| ())
        .expect_err("nobody answered");
    assert!(matches!(error, Error::HandshakeTimeout), "{error}");
    assert!(started.elapsed() >= 790 * MS, "{:?}", started.elapsed());
    // The server hears of it now, not when it has waited long enough.
    let reason = tokio::time::timeout(2_000 * MS, silent)
        .await
        .expect("the connection is closed")
        .unwrap();
    match reason {
        quinn::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(close.error_code, VarInt::from_u32(H3_NO_ERROR));
        }
        other => panic!("closed otherwise: {other}"),
    }
}

// ---- C-5: what a connection that has not authenticated may take ---------------------

#[test]
fn places_are_counted_in_all_and_by_address() {
    let slots = Slots::new(8, 4);
    let a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let b = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    let slot = |entry: Entry| match entry {
        Entry::Slot(slot) => slot,
        Entry::Retry => panic!("told to validate the address"),
        Entry::Refuse => panic!("refused"),
    };
    // Below half of an address's places nobody is asked anything.
    let mut held = vec![slot(slots.enter(a, false)), slot(slots.enter(a, false))];
    // From half on, the address has to be validated.
    assert!(matches!(slots.enter(a, false), Entry::Retry));
    held.push(slot(slots.enter(a, true)));
    held.push(slot(slots.enter(a, true)));
    // All of them taken: refused, validated or not.
    assert!(matches!(slots.enter(a, true), Entry::Refuse));
    assert!(matches!(slots.enter(a, false), Entry::Refuse));
    assert_eq!(slots.taken(), 4);
    // Half of all places are taken now, which asks the same of every other address.
    assert!(matches!(slots.enter(b, false), Entry::Retry));
    for _ in 0..4 {
        held.push(slot(slots.enter(b, true)));
    }
    assert_eq!(slots.taken(), 8);
    let c = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
    assert!(matches!(slots.enter(c, true), Entry::Refuse));
    // A place that is given back is a place again.
    held.truncate(1);
    assert_eq!(slots.taken(), 1);
    drop(slot(slots.enter(c, false)));
    drop(slot(slots.enter(a, false)));
    drop(held);
    assert_eq!(slots.taken(), 0);
    assert!(slots.held.lock().unwrap().by_address.is_empty());
}

#[test]
fn an_ipv6_network_counts_as_one_address() {
    let slots = Slots::new(100, 2);
    let host = |last: u16| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0, 0, 0, last));
    let _one = slots.enter(host(1), true);
    let _two = slots.enter(host(2), true);
    assert!(matches!(slots.enter(host(3), true), Entry::Refuse));
    let elsewhere = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 3, 0, 0, 0, 1));
    assert!(matches!(slots.enter(elsewhere, true), Entry::Slot(_)));
    // An IPv4 address is the same address however it is written.
    let mapped = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped());
    assert_eq!(address_key(mapped), IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    // A limit of one still lets one in without a question.
    let single = Slots::new(100, 1);
    assert!(matches!(single.enter(loopback(), false), Entry::Slot(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_address_gets_so_many_places_and_validates_from_half_of_them() {
    let server = TestServer::start_with(false, |_, h3| {
        h3.limits.max_unauthenticated_per_ip = 4;
    });
    let counters = &server.shared().counters;
    let retried = || counters.retried.load(Ordering::Relaxed);
    let mut held = Vec::new();
    for expected_retries in [0, 0, 1, 2] {
        let raw = raw(server.addr).await;
        assert_eq!(get(&raw.connection, "/").await.status, 200);
        assert_eq!(retried(), expected_retries);
        held.push(raw);
    }
    assert_eq!(server.listener.stats().h3_unauthenticated, 4);

    // The fifth is refused, as a server that is busy refuses.
    let refused = raw_with(server.addr, |_| {}).await;
    match refused {
        Err(quinn::ConnectionError::ConnectionClosed(close)) => {
            assert_eq!(
                close.error_code,
                quinn::TransportErrorCode::CONNECTION_REFUSED
            );
        }
        Err(other) => panic!("not refused but {other}"),
        Ok(_) => panic!("a fifth connection"),
    }
    assert_eq!(server.listener.stats().h3_refused, 1);

    // A connection that authenticates gives its place back at once.
    authenticate(&server, &held[0].connection).await;
    let tunnel = accepted(&server).await;
    assert_eq!(server.shared().slots.taken(), 3);
    let fifth = raw(server.addr).await;
    assert_eq!(get(&fifth.connection, "/").await.status, 200);
    assert!(raw_with(server.addr, |_| {}).await.is_err());

    // So does one that goes.
    held.pop().unwrap().connection.close(0u32.into(), b"");
    until("the place is free", || server.shared().slots.taken() == 3).await;
    let sixth = raw(server.addr).await;
    assert_eq!(get(&sixth.connection, "/").await.status, 200);
    // The tunnel has nothing to do with any of it.
    assert!(tunnel.connection.close_reason().is_none());
    let stats = server.listener.stats();
    assert_eq!((stats.h3_unauthenticated, stats.h3_authenticated), (4, 1));
    assert_eq!(stats.h3_refused, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_places_taken_means_refused_and_half_of_them_means_validated() {
    let server = TestServer::start_with(false, |_, h3| {
        h3.limits.max_unauthenticated = 4;
        h3.limits.max_unauthenticated_per_ip = 64;
    });
    let retried = || server.shared().counters.retried.load(Ordering::Relaxed);
    let mut held = Vec::new();
    for expected_retries in [0, 0, 1, 2] {
        held.push(raw(server.addr).await);
        assert_eq!(retried(), expected_retries);
    }
    assert!(raw_with(server.addr, |_| {}).await.is_err());
    assert_eq!(server.listener.stats().h3_refused, 1);
    assert_eq!(server.listener.stats().h3_retried, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silence_ends_a_connection_whatever_keeps_quic_alive() {
    let server = TestServer::start_with(false, |_, h3| {
        h3.limits.idle_timeout = 400 * MS;
    });
    // Keep-alive packets every 50 ms: the QUIC connection is never idle.
    let raw = raw_with(server.addr, |transport| {
        transport.keep_alive_interval(Some(50 * MS));
    })
    .await
    .unwrap();
    let connection = &raw.connection;
    let mut streams = server_streams(connection).await;
    assert_eq!(streams.frame().await.unwrap().0, FRAME_SETTINGS);

    // A request is not silence: the time counts from the last one.
    tokio::time::sleep(250 * MS).await;
    assert_eq!(get(connection, "/").await.status, 200);
    let last_request = Instant::now();

    // GOAWAY names the first stream that was not served, then the connection is
    // closed without an error.
    let (frame_type, payload) = within("GOAWAY", streams.frame()).await.expect("a frame");
    assert_eq!(frame_type, FRAME_GOAWAY);
    assert_eq!(payload, [4]);
    let announced = last_request.elapsed();
    assert!(announced >= 390 * MS, "{announced:?}");
    assert!(announced < 3_000 * MS, "{announced:?}");
    assert_eq!(closed_with(connection).await, u64::from(H3_NO_ERROR));
    assert!(last_request.elapsed() < 4_000 * MS);
    until("the place is free", || server.shared().slots.taken() == 0).await;
}

/// The frame that announces the end of a connection needs flow control credit, which
/// is the visitor's to give. A visitor that gives none, by reading nothing of what
/// the server sends, is closed when any other is, and gives its place back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_visitor_without_room_for_goaway_is_closed_all_the_same() {
    // What a server writes when its streams open: the type and SETTINGS on the
    // control stream, a type on each of the other two.
    let preface = codec::control_stream_preface().len() as u32;
    for per_stream in [true, false] {
        let server = TestServer::start_with(false, |_, h3| {
            h3.limits.idle_timeout = 300 * MS;
            h3.limits.max_age = 1_000 * MS;
            h3.limits.request_timeout = 500 * MS;
        });
        let started = Instant::now();
        let raw = raw_with(server.addr, |transport| {
            // The QUIC connection is never idle.
            transport.keep_alive_interval(Some(50 * MS));
            // Room for that much and not a byte more, on the stream or on the
            // connection; nothing here reads, so no more room is ever given.
            if per_stream {
                transport.stream_receive_window(preface.into());
            } else {
                transport.receive_window((preface + 2).into());
            }
        })
        .await
        .unwrap();
        until("the place is taken", || server.shared().slots.taken() == 1).await;
        assert_eq!(
            closed_with(&raw.connection).await,
            u64::from(H3_NO_ERROR),
            "per stream: {per_stream}"
        );
        let took = started.elapsed();
        assert!(took >= 290 * MS, "per stream: {per_stream}: {took:?}");
        assert!(took < 3_000 * MS, "per stream: {per_stream}: {took:?}");
        until("the place is free", || server.shared().slots.taken() == 0).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_has_its_time_however_busy_it_is() {
    let server = TestServer::start_with(false, |_, h3| {
        h3.limits.max_age = 600 * MS;
        h3.limits.max_requests = 100_000;
    });
    let started = Instant::now();
    let raw = raw(server.addr).await;
    let connection = &raw.connection;
    let mut streams = server_streams(connection).await;
    assert_eq!(streams.frame().await.unwrap().0, FRAME_SETTINGS);
    let busy = {
        let connection = connection.clone();
        tokio::spawn(async move {
            let mut served = 0u32;
            while let Ok(reply) = send(&connection, &head("GET", "/"), None).await {
                assert_eq!(reply.status, 200);
                served += 1;
                tokio::time::sleep(20 * MS).await;
            }
            served
        })
    };
    let (frame_type, _) = within("GOAWAY", streams.frame()).await.expect("a frame");
    assert_eq!(frame_type, FRAME_GOAWAY);
    assert_eq!(closed_with(connection).await, u64::from(H3_NO_ERROR));
    let lived = started.elapsed();
    assert!(lived >= 590 * MS && lived < 4_000 * MS, "{lived:?}");
    assert!(within("the requests", busy).await.unwrap() >= 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_has_so_many_requests() {
    let server = TestServer::start_with(false, |_, h3| {
        h3.limits.max_requests = 3;
    });
    let raw = raw(server.addr).await;
    let connection = &raw.connection;
    let mut streams = server_streams(connection).await;
    assert_eq!(streams.frame().await.unwrap().0, FRAME_SETTINGS);
    // The last one of them is an authentication that fails: it is answered in full.
    assert_eq!(get(connection, "/").await.status, 200);
    assert_eq!(get(connection, "/docs/").await.status, 200);
    assert_eq!(post(connection, AUTH_PATH, b"no").await.status, 405);
    let (frame_type, payload) = within("GOAWAY", streams.frame()).await.expect("a frame");
    assert_eq!((frame_type, payload), (FRAME_GOAWAY, vec![12]));
    assert!(send(connection, &head("GET", "/"), None).await.is_err());
    assert_eq!(closed_with(connection).await, u64::from(H3_NO_ERROR));
    assert_eq!(server.listener.stats().h3_requests, 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_told_to_go_away_does_not_become_a_tunnel() {
    let server = TestServer::start_with(false, |_, h3| {
        h3.limits.max_requests = 2;
    });
    // The last request a connection may make is one that would authenticate it:
    // GOAWAY has said that no stream behind it is served, and a tunnel's streams
    // would be such streams.
    let late = raw(server.addr).await;
    let connection = &late.connection;
    let mut streams = server_streams(connection).await;
    assert_eq!(streams.frame().await.unwrap().0, FRAME_SETTINGS);
    assert_eq!(get(connection, "/").await.status, 200);
    let (_, message) = message1(&server, &server.user_key, &ekm(connection), AUTH_PATH, 0);
    let reply = post(connection, AUTH_PATH, &message).await;
    assert_eq!(reply.status, 503, "{reply:?}");
    let (frame_type, payload) = within("GOAWAY", streams.frame()).await.expect("a frame");
    assert_eq!((frame_type, payload), (FRAME_GOAWAY, vec![8]));
    assert_eq!(closed_with(connection).await, u64::from(H3_NO_ERROR));
    assert_eq!(authenticated(&server), 0);
    // The message was a user's: nothing failed to authenticate.
    assert_eq!(server.listener.stats().h3_auth_failures, 0);
    until("the place is free", || server.shared().slots.taken() == 0).await;

    // The same request as the first of a connection makes a tunnel.
    let early = raw(server.addr).await;
    authenticate(&server, &early.connection).await;
    accepted(&server).await;
    assert_eq!(authenticated(&server), 1);
}

#[test]
fn the_request_that_authenticates_must_not_be_the_last() {
    for (requests, valid) in [(0, false), (1, false), (2, true), (64, true)] {
        let limits = H3Limits {
            max_requests: requests,
            ..H3Limits::default()
        };
        assert_eq!(limits.validate().is_ok(), valid, "{requests}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_does_not_come_is_given_up() {
    let server = TestServer::start_with(false, |_, h3| {
        h3.limits.request_timeout = 300 * MS;
    });
    let raw = raw(server.addr).await;
    let connection = &raw.connection;
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    // Half a frame header, and then nothing.
    send.write_all(&[FRAME_HEADERS as u8]).await.unwrap();
    let started = Instant::now();
    match within("the reset", recv.read_to_end(16)).await {
        Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(code))) => {
            assert_eq!(code.into_inner(), u64::from(H3_REQUEST_REJECTED));
        }
        other => panic!("{other:?}"),
    }
    assert!(started.elapsed() >= 290 * MS);
    assert_eq!(
        within("the stop", send.stopped())
            .await
            .unwrap()
            .map(VarInt::into_inner),
        Some(u64::from(H3_REQUEST_REJECTED))
    );
    assert_eq!(get(connection, "/").await.status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn streams_of_no_known_type_are_stopped_and_counted() {
    let server = TestServer::start();
    let raw = raw(server.addr).await;
    let connection = &raw.connection;
    // A reserved type, as clients send them to keep servers tolerant.
    let grease = uni(connection, &[0x40, 0x21 + 0x1f, b'x']).await;
    assert_eq!(
        within("the stop", grease.stopped())
            .await
            .unwrap()
            .map(VarInt::into_inner),
        Some(u64::from(H3_STREAM_CREATION_ERROR))
    );
    assert_eq!(get(connection, "/").await.status, 200);

    // So many streams in all, however many of them are open at a time.
    let mut opened = 1;
    let code = loop {
        tokio::select! {
            code = closed_with(connection) => break code,
            send = connection.open_uni() => {
                let Ok(mut send) = send else { continue };
                let _ = send.write_all(&[0x40, 0x21 + 0x1f]).await;
                let _ = send.finish();
                opened += 1;
                // What the client may have open when it hears of the close.
                assert!(opened <= MAX_UNI_STREAMS_TOTAL + 1 + UNI_STREAMS, "{opened} streams");
            }
        }
    };
    assert_eq!(code, u64::from(H3_EXCESSIVE_LOAD));
    assert!(opened > MAX_UNI_STREAMS_TOTAL, "{opened} streams");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_qpack_stream_may_carry_so_much() {
    let server = TestServer::start();
    for stream_type in [STREAM_QPACK_ENCODER, STREAM_QPACK_DECODER] {
        let raw = raw(server.addr).await;
        let connection = &raw.connection;
        let mut stream = uni(connection, &[stream_type as u8]).await;
        // Up to the bound nothing happens.
        stream
            .write_all(&vec![0u8; MAX_QPACK_STREAM_BYTES - 1])
            .await
            .unwrap();
        tokio::time::sleep(150 * MS).await;
        assert_eq!(get(connection, "/").await.status, 200);
        let _ = stream.write_all(&[0u8; 64]).await;
        assert_eq!(closed_with(connection).await, u64::from(H3_EXCESSIVE_LOAD));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn datagrams_reach_nobody_before_the_tunnel() {
    let server = TestServer::start();
    let raw = raw(server.addr).await;
    let connection = &raw.connection;
    for _ in 0..50 {
        connection
            .send_datagram(Bytes::from_static(b"too early"))
            .unwrap();
    }
    assert_eq!(get(connection, "/").await.status, 200);
    authenticate(&server, connection).await;
    let tunnel = accepted(&server).await;
    connection
        .send_datagram(Bytes::from_static(b"tunnel"))
        .unwrap();
    let datagram = within("the datagram", tunnel.connection.read_datagram())
        .await
        .unwrap();
    assert_eq!(&datagram[..], b"tunnel");
}

// ---- the hand-over to the listener --------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tunnel_gets_the_listeners_windows_and_streams() {
    // Streams count as requests when the server hears of them, said or unsaid.
    let server = TestServer::start_with(false, |_, h3| {
        h3.limits.max_requests = 4 * PRE_AUTH_BIDI_STREAMS;
    });
    let raw = raw(server.addr).await;
    let connection = &raw.connection;
    // Before: the stream count of a web server.
    let mut held = Vec::new();
    for _ in 0..PRE_AUTH_BIDI_STREAMS - 1 {
        held.push(within("a stream", connection.open_bi()).await.unwrap());
    }
    authenticate(&server, connection).await;
    let tunnel = accepted(&server).await;
    // After: the listener's, which is ten times that.
    for _ in 0..3 * PRE_AUTH_BIDI_STREAMS {
        held.push(
            within("a stream of the tunnel", connection.open_bi())
                .await
                .unwrap(),
        );
    }
    assert!(tunnel.connection.close_reason().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listener_without_room_answers_503_and_keeps_the_visitor() {
    let server = TestServer::start_with(false, |config, _| {
        config.accept_backlog = 1;
    });
    let first = within("the first", BudConnector::connect_h3(server.connector()))
        .await
        .expect("connected");
    // Nobody has accepted the first one: there is no room for a second.
    let second = within("the second", BudConnector::connect_h3(server.connector())).await;
    assert!(
        matches!(second, Err(Error::Refused(503))),
        "{:?}",
        second.err()
    );
    assert_eq!(authenticated(&server), 1);
    // It was no failed authentication, and it has not become a tunnel by halves.
    assert_eq!(server.listener.stats().h3_auth_failures, 0);

    let tunnel = accepted(&server).await;
    assert_eq!(
        tunnel.remote_address.port(),
        first.endpoint().local_addr().unwrap().port()
    );
    let third = within("the third", BudConnector::connect_h3(server.connector()))
        .await
        .expect("connected");
    assert!(third.server_settings.is_empty());
    accepted(&server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn users_can_be_replaced_while_the_listener_runs() {
    let server = TestServer::start();
    let alice = within("alice", BudConnector::connect_h3(server.connector()))
        .await
        .expect("connected");
    let tunnel = accepted(&server).await;

    let bob = UserKey::generate();
    server
        .listener
        .set_users(vec![BudUser::new("bob", bob.clone())])
        .unwrap();
    let refused = within("alice again", BudConnector::connect_h3(server.connector())).await;
    assert!(
        matches!(refused, Err(Error::Refused(405))),
        "{:?}",
        refused.err()
    );
    within("bob", BudConnector::connect_h3(server.connector_for(bob)))
        .await
        .expect("connected");
    assert_eq!(accepted(&server).await.user.name, "bob");
    // The tunnel alice had is hers until it is closed.
    assert!(tunnel.connection.close_reason().is_none());
    assert!(alice.connection.close_reason().is_none());
    let stats = server.listener.stats();
    assert_eq!((stats.h3_authenticated, stats.h3_auth_failures), (2, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_settings_reach_the_client() {
    let server = TestServer::start_with(false, |config, _| {
        config.settings = ServerSettings::Dynamic(Arc::new(|user, hello| {
            [user.name.as_bytes(), b":", hello].concat()
        }));
    });
    let mut config = server.connector();
    config.client_hello = b"wants".to_vec();
    let client = within("the client", BudConnector::connect_h3(config))
        .await
        .expect("connected");
    assert_eq!(client.server_settings, b"alice:wants");
    assert!(!client.zero_rtt_accepted);
    let tunnel = accepted(&server).await;
    assert_eq!(tunnel.client_hello, b"wants");
}

// ---- C-7: the controller of the tunnel ----------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_selected_controller_is_in_place_when_the_tunnel_begins() {
    let server = TestServer::start_with(false, |config, _| {
        config.transport.congestion = Some(bbr_factory());
        config.congestion_selector = Some(Arc::new(|_, hello| match hello {
            b"brutal" => Some(BrutalFactory::new(1_000_000) as SharedControllerFactory),
            _ => None,
        }));
    });
    let mut config = server.connector();
    config.client_hello = b"brutal".to_vec();
    let _brutal = within("the client", BudConnector::connect_h3(config))
        .await
        .expect("connected");
    let tunnel = accepted(&server).await;
    // No packet of the tunnel has been sent yet, and the controller is the tunnel's.
    assert_eq!(
        controller_kind(&tunnel.connection),
        Some(CongestionControl::Brutal)
    );

    // A user the selector has nothing for keeps the listener's.
    let _plain = within("the client", BudConnector::connect_h3(server.connector()))
        .await
        .expect("connected");
    let tunnel = accepted(&server).await;
    assert_eq!(
        controller_kind(&tunnel.connection),
        Some(CongestionControl::Bbr)
    );
}

/// A listener's `accept`, polled in the very call that wakes it: what whoever
/// accepts can find at the earliest.
struct AtTheHandoff {
    accept: Mutex<Pin<Box<dyn Future<Output = Option<BudIncoming>> + Send>>>,
    /// The connection, and the congestion control it had when it was handed out.
    seen: Mutex<Option<(Option<CongestionControl>, BudIncoming)>>,
}

impl AtTheHandoff {
    fn poll(&self, waker: &Waker) {
        let mut context = Context::from_waker(waker);
        let polled = self.accept.lock().unwrap().as_mut().poll(&mut context);
        if let Poll::Ready(incoming) = polled {
            let incoming = incoming.expect("the listener is open");
            let kind = controller_kind(&incoming.connection);
            *self.seen.lock().unwrap() = Some((kind, incoming));
        }
    }
}

impl std::task::Wake for AtTheHandoff {
    fn wake(self: Arc<Self>) {
        self.poll(Waker::noop());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_is_handed_out_as_the_tunnel_it_is_to_be() {
    let server = TestServer::start_with(false, |config, _| {
        config.transport.congestion = Some(bbr_factory());
        config.congestion_selector = Some(Arc::new(|_, _| {
            Some(BrutalFactory::new(1_000_000) as SharedControllerFactory)
        }));
    });
    let listener = server.listener.clone();
    let handoff = Arc::new(AtTheHandoff {
        accept: Mutex::new(Box::pin(async move { listener.accept().await })),
        seen: Mutex::new(None),
    });
    // Waits now, and is woken by the listener's queue when a connection goes in.
    handoff.poll(&Waker::from(handoff.clone()));
    assert!(handoff.seen.lock().unwrap().is_none());

    let _client = within("the client", BudConnector::connect_h3(server.connector()))
        .await
        .expect("connected");
    // Whoever accepted the connection had it before the client had its answer, and
    // found the congestion control of the tunnel chosen.
    let (kind, tunnel) = handoff.seen.lock().unwrap().take().expect("handed out");
    assert_eq!(kind, Some(CongestionControl::Brutal));
    assert_eq!(
        controller_kind(&tunnel.connection),
        Some(CongestionControl::Brutal)
    );
}

// ---- the listener goes ------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listener_that_is_dropped_closes_its_visitors_and_keeps_its_tunnels() {
    let server = TestServer::start();
    let visitor = raw(server.addr).await;
    assert_eq!(get(&visitor.connection, "/").await.status, 200);
    let client = raw(server.addr).await;
    authenticate(&server, &client.connection).await;
    let tunnel = accepted(&server).await;

    server.shared().close();
    assert_eq!(
        closed_with(&visitor.connection).await,
        u64::from(H3_NO_ERROR)
    );
    tokio::time::sleep(100 * MS).await;
    assert!(tunnel.connection.close_reason().is_none());
    assert!(client.connection.close_reason().is_none());
}
