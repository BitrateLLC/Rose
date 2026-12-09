//! What the tests of the HTTP/3 appearance share: a site in a temporary directory,
//! a certificate, a listener, and a client that speaks HTTP/3 frame by frame.

use crate::h3::codec::{self, FRAME_DATA, FRAME_HEADERS, Field};
use crate::h3::server::Shared;
use crate::h3::{H3ClientConfig, H3ServerConfig, H3Verify};
use crate::noise::{self, Binding, ClientHandshake};
use crate::{
    BudConnectorConfig, BudListener, BudListenerConfig, BudUser, ClientAppearance,
    ServerAppearance, ServerKeys, ServerPublicKey, UserKey, crypto,
};
use quinn::Connection;
use rose_core::tls::TlsConfig;
use std::fs;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

pub(crate) const AUTH_PATH: &str = "/api/v2/session";
pub(crate) const SERVER_NAME: &str = "bud.test";
/// The size of `/big.bin` of [`site_dir`]: more than TLS buffers at once.
pub(crate) const BIG: usize = 300_000;

/// Upper bound for any single step of a test.
pub(crate) const STEP: Duration = Duration::from_secs(20);

/// Awaits `future`, failing the test if it takes longer than [`STEP`].
pub(crate) async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    match tokio::time::timeout(STEP, future).await {
        Ok(value) => value,
        Err(_) => panic!("timed out: {what}"),
    }
}

/// Waits until `done` holds, failing the test if it does not within [`STEP`].
pub(crate) async fn until(what: &str, done: impl Fn() -> bool) {
    within(what, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
}

/// A directory of its own for one test, removed when the test is over.
pub(crate) struct TempDir(pub(crate) PathBuf);

impl TempDir {
    pub(crate) fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "bud-site-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub(crate) fn write(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The bytes of `/big.bin`.
pub(crate) fn big() -> Vec<u8> {
    (0..BIG).map(|index| (index % 251) as u8).collect()
}

/// A small site: `/index.html`, `/docs/index.html` and `/big.bin`.
pub(crate) fn site_dir() -> TempDir {
    let dir = TempDir::new();
    dir.write("index.html", b"<h1>home</h1>");
    dir.write("docs/index.html", b"<h1>docs</h1>");
    dir.write("big.bin", &big());
    dir
}

/// The certificate of the tests, for `bud.test`, and its key.
pub(crate) fn tls() -> TlsConfig {
    TlsConfig::from_pem(
        include_str!("../common/h3/leaf.pem"),
        include_str!("../common/h3/leaf.key"),
    )
    .unwrap()
}

/// The pin of that certificate.
pub(crate) fn pin() -> [u8; 32] {
    rose_core::quic::certificate_pin(&tls().certificate_chain[0])
}

/// A listener of the HTTP/3 appearance on loopback, with the user `alice`.
pub(crate) struct TestServer {
    pub(crate) listener: Arc<BudListener>,
    pub(crate) addr: SocketAddr,
    pub(crate) tcp: Option<SocketAddr>,
    pub(crate) public_key: ServerPublicKey,
    pub(crate) user_key: UserKey,
    _site: TempDir,
}

impl TestServer {
    pub(crate) fn start() -> Self {
        Self::start_with(false, |_, _| {})
    }

    /// A listener whose configuration `adjust` has changed, with the HTTPS fallback
    /// on a TCP port of its own if `tcp` says so.
    pub(crate) fn start_with(
        tcp: bool,
        adjust: impl FnOnce(&mut BudListenerConfig, &mut H3ServerConfig),
    ) -> Self {
        let site = site_dir();
        let keys = ServerKeys::generate();
        let public_key = keys.public_key();
        let user_key = UserKey::generate();
        let mut config =
            BudListenerConfig::new(keys, vec![BudUser::new("alice", user_key.clone())]);
        let mut h3 = H3ServerConfig::new(tls(), &site.0, AUTH_PATH);
        adjust(&mut config, &mut h3);
        config.appearance = ServerAppearance::H3(h3);
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let tcp = tcp.then(|| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let listener = Arc::new(BudListener::from_h3_sockets(udp, tcp, config).unwrap());
        Self {
            addr: listener.local_addr(),
            tcp: listener.tcp_local_addr(),
            listener,
            public_key,
            user_key,
            _site: site,
        }
    }

    pub(crate) fn shared(&self) -> &Arc<Shared> {
        self.listener.h3()
    }

    /// How often the server has read a message 1 so far.
    pub(crate) fn readings(&self) -> u64 {
        self.shared()
            .counters
            .handshake_reads
            .load(Ordering::Relaxed)
    }

    /// The configuration of a client of `alice`.
    pub(crate) fn connector(&self) -> BudConnectorConfig {
        self.connector_for(self.user_key.clone())
    }

    pub(crate) fn connector_for(&self, user_key: UserKey) -> BudConnectorConfig {
        let mut config = BudConnectorConfig::new(self.addr, self.public_key, user_key);
        config.appearance = ClientAppearance::H3(H3ClientConfig::new(
            SERVER_NAME,
            H3Verify::Pin(pin()),
            AUTH_PATH,
        ));
        config
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.listener.close(0u32.into(), b"");
    }
}

/// A QUIC connection with ALPN `h3` and nothing of HTTP/3 on it yet.
pub(crate) struct Raw {
    pub(crate) connection: Connection,
    _endpoint: quinn::Endpoint,
}

/// Connects to `addr`, or says why not.
pub(crate) async fn raw_with(
    addr: SocketAddr,
    tune: impl FnOnce(&mut quinn::TransportConfig),
) -> Result<Raw, quinn::ConnectionError> {
    let mut transport = quinn::TransportConfig::default();
    tune(&mut transport);
    let config =
        rose_core::quic::build_client_config(&H3Verify::Pin(pin()), &["h3"], transport).unwrap();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let endpoint = quinn::Endpoint::new(
        rose_core::quic::build_endpoint_config(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    let connecting = endpoint.connect_with(config, addr, SERVER_NAME).unwrap();
    let connection = within("the QUIC handshake", connecting).await?;
    Ok(Raw {
        connection,
        _endpoint: endpoint,
    })
}

pub(crate) async fn raw(addr: SocketAddr) -> Raw {
    raw_with(addr, |_| {}).await.expect("connect")
}

/// A response as a client reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reply {
    pub(crate) status: u16,
    pub(crate) fields: Vec<Field>,
    pub(crate) body: Vec<u8>,
}

impl Reply {
    pub(crate) fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
    }

    /// The response without what differs from one second to the next.
    pub(crate) fn undated(mut self) -> Self {
        self.fields.retain(|(name, _)| name != "date");
        self
    }
}

/// How a request ended when it got no response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// The server reset the stream with this code.
    Reset(u64),
    /// The connection is gone.
    Lost(quinn::ConnectionError),
}

/// The frames of a stream that was read to its end: type and payload.
pub(crate) fn frames(mut bytes: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let mut frames = Vec::new();
    while !bytes.is_empty() {
        let (frame_type, used) = crate::config::get_varint(bytes).expect("frame type");
        bytes = &bytes[used..];
        let (len, used) = crate::config::get_varint(bytes).expect("frame length");
        bytes = &bytes[used..];
        frames.push((frame_type, bytes[..len as usize].to_vec()));
        bytes = &bytes[len as usize..];
    }
    frames
}

/// Sends `request`, the bytes of a request stream, and reads the response.
pub(crate) async fn send_raw(connection: &Connection, request: &[u8]) -> Result<Reply, Failure> {
    let response = begin_raw(connection, request).await?;
    response_on(connection, response).await
}

/// Sends `request` on a new stream and returns the stream its response comes on.
/// When this returns the stream is open and the request written: whatever the caller
/// opens next has a higher number.
pub(crate) async fn begin_raw(
    connection: &Connection,
    request: &[u8],
) -> Result<quinn::RecvStream, Failure> {
    let (mut send, recv) = connection.open_bi().await.map_err(Failure::Lost)?;
    // The server may answer, or reset, before it has taken everything.
    let _ = send.write_all(request).await;
    let _ = send.finish();
    Ok(recv)
}

/// Reads the response to a request that [`begin_raw`] sent.
pub(crate) async fn response_on(
    connection: &Connection,
    mut recv: quinn::RecvStream,
) -> Result<Reply, Failure> {
    let lost = |connection: &Connection| {
        Failure::Lost(
            connection
                .close_reason()
                .unwrap_or(quinn::ConnectionError::LocallyClosed),
        )
    };
    let bytes = match within("the response", recv.read_to_end(64 << 20)).await {
        Ok(bytes) => bytes,
        Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(code))) => {
            return Err(Failure::Reset(code.into_inner()));
        }
        Err(quinn::ReadToEndError::Read(quinn::ReadError::ConnectionLost(error))) => {
            return Err(Failure::Lost(error));
        }
        Err(_) => return Err(lost(connection)),
    };
    let mut reply = None::<Reply>;
    for (frame_type, payload) in frames(&bytes) {
        match (frame_type, &mut reply) {
            (FRAME_HEADERS, None) => {
                let fields = codec::decode_field_section(&payload).expect("field section");
                reply = Some(Reply {
                    status: codec::parse_status(&fields).expect("status"),
                    fields,
                    body: Vec::new(),
                });
            }
            (FRAME_DATA, Some(reply)) => reply.body.extend_from_slice(&payload),
            (other, _) => panic!("frame {other:#x} out of place"),
        }
    }
    reply.ok_or_else(|| lost(connection))
}

/// The bytes of a request: a HEADERS frame of `fields`, and a DATA frame of `body`.
pub(crate) fn request_bytes(fields: &[(&str, &str)], body: Option<&[u8]>) -> Vec<u8> {
    let mut request = codec::headers_frame(fields);
    if let Some(body) = body {
        request.extend_from_slice(&codec::frame_header(FRAME_DATA, body.len() as u64));
        request.extend_from_slice(body);
    }
    request
}

/// Sends a request with these fields and this body.
pub(crate) async fn send(
    connection: &Connection,
    fields: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<Reply, Failure> {
    send_raw(connection, &request_bytes(fields, body)).await
}

/// The fields of a request with `method` for `path`.
pub(crate) fn head<'a>(method: &'a str, path: &'a str) -> [(&'a str, &'a str); 4] {
    [
        (":method", method),
        (":scheme", "https"),
        (":authority", SERVER_NAME),
        (":path", path),
    ]
}

pub(crate) async fn get(connection: &Connection, path: &str) -> Reply {
    send(connection, &head("GET", path), None)
        .await
        .expect("a response")
}

pub(crate) async fn post(connection: &Connection, path: &str, body: &[u8]) -> Reply {
    send(connection, &head("POST", path), Some(body))
        .await
        .expect("a response")
}

/// The keying material a message 1 on `connection` is bound to.
pub(crate) fn ekm(connection: &Connection) -> [u8; 32] {
    let mut ekm = [0u8; 32];
    connection
        .export_keying_material(&mut ekm, noise::H3_EXPORTER_LABEL, b"")
        .unwrap();
    ekm
}

/// A message 1 of `user_key` for `connection` and `path`, with the handshake that
/// reads the answer.
pub(crate) fn message1(
    server: &TestServer,
    user_key: &UserKey,
    ekm: &[u8; 32],
    path: &str,
    flags: u16,
) -> (ClientHandshake, Vec<u8>) {
    let binding = Binding::H3 {
        ekm,
        path: path.as_bytes(),
    };
    ClientHandshake::start_with(
        &server.public_key,
        user_key,
        flags,
        binding,
        b"hello",
        crypto::random_array(),
    )
    .unwrap()
}

/// The code a connection was closed with by its peer's application.
pub(crate) async fn closed_with(connection: &Connection) -> u64 {
    match within("the close", connection.closed()).await {
        quinn::ConnectionError::ApplicationClosed(close) => close.error_code.into_inner(),
        other => panic!("closed otherwise: {other}"),
    }
}
