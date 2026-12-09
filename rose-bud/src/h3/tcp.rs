//! The site over HTTPS on the TCP port, as a web server that offers HTTP/3 has it:
//! TLS 1.3 with the certificate of the QUIC side, HTTP/1.1, the same files and the
//! same answers, and an `alt-svc` field that names the UDP port. Nothing of the
//! tunnel is here: a request that is neither GET nor HEAD gets the answer it gets
//! over HTTP/3 from a client that did not authenticate.

use super::codec::MAX_FIELD_SECTION;
use super::server::{Entry, Shared, Slot};
use super::site::{Response, http_date_now};
use crate::{Error, Result};
use rose_core::quic::rustls;
use rose_core::tls::TlsConfig;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// The ALPN protocol of the fallback.
const ALPN: &str = "http/1.1";
/// How long the answer to a client that is being turned away may take to leave, and
/// the client to close after it.
const LAST_WORDS: Duration = Duration::from_secs(2);
/// How much of what a client still sends is taken and dropped while it does.
const LAST_READ: usize = 64 << 10;
/// How long the accept loop waits after an error of `accept` (no descriptors left).
const ACCEPT_PAUSE: Duration = Duration::from_millis(50);

/// Starts serving on `listener`. `udp_port` is the port the `alt-svc` field names.
pub(crate) fn start(
    listener: std::net::TcpListener,
    tls: &TlsConfig,
    shared: Arc<Shared>,
    udp_port: u16,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    // TLS 1.3 only, no early data, no session tickets: what the QUIC side offers.
    let config =
        rose_core::quic::build_rustls_server_config(tls, Some(&[ALPN]), 0).map_err(Error::Core)?;
    listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(listener)?;
    let local_addr = listener.local_addr()?;
    let fallback = Arc::new(Fallback {
        config,
        alt_svc: format!("h3=\":{udp_port}\"; ma=86400"),
        shared,
    });
    Ok((local_addr, tokio::spawn(accept_loop(listener, fallback))))
}

struct Fallback {
    config: Arc<rustls::ServerConfig>,
    alt_svc: String,
    shared: Arc<Shared>,
}

async fn accept_loop(listener: TcpListener, fallback: Arc<Fallback>) {
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            () = fallback.shared.closed() => return,
        };
        let Ok((stream, remote)) = accepted else {
            tokio::time::sleep(ACCEPT_PAUSE).await;
            continue;
        };
        // A connection over the limits is closed unanswered.
        let Entry::Slot(slot) = fallback.shared.tcp_slots.enter(remote.ip(), true) else {
            continue;
        };
        fallback
            .shared
            .counters
            .tcp_connections
            .fetch_add(1, Ordering::Relaxed);
        tokio::spawn(serve(fallback.clone(), stream, slot));
    }
}

/// One connection, for as long as the limits give it.
async fn serve(fallback: Arc<Fallback>, stream: TcpStream, _slot: Slot) {
    let Ok(session) = rustls::ServerConnection::new(fallback.config.clone()) else {
        return;
    };
    let _ = stream.set_nodelay(true);
    let mut tls = TlsStream {
        tcp: stream,
        session,
        wire: Vec::new(),
        torn: false,
    };
    let limits = &fallback.shared.limits;
    let oldest = Instant::now() + limits.max_age;
    // Whether the handshake came to its end, the last thing the server says in it
    // included.
    let mut greeted = false;
    let serving = async {
        // The handshake has its own time, as on the QUIC side. What came with its
        // end is the beginning of the first request.
        let mut buffer = Vec::new();
        match tokio::time::timeout(limits.handshake_timeout, tls.handshake(&mut buffer)).await {
            Ok(Ok(true)) => {
                greeted = true;
                serve_requests(&fallback, &mut tls, buffer).await
            }
            // The client closed, or took too long: closed without a word.
            Ok(Ok(false)) | Err(_) => Ok(()),
            Ok(Err(error)) => Err(error),
        }
    };
    let served = tokio::select! {
        served = tokio::time::timeout_at(oldest, serving) => served,
        () = fallback.shared.closed() => Ok(Ok(())),
    };
    if matches!(served, Ok(Err(_))) {
        // The connection broke, or the client did; an alert went out if there was one.
        return;
    }
    if !greeted || tls.torn {
        // It did not get through the handshake, in its time or before the listener
        // closed. Or its time ended, or the listener closed, in the middle of a
        // record that the connection did not take: nothing more can be said on
        // it. There is nothing to wait for then: the connection is dropped, and
        // its place is free now.
        tls.abandon();
        return;
    }
    // Served to the end, or out of time between two records: closed as TLS closes.
    let _ = tokio::time::timeout(LAST_WORDS, tls.close()).await;
}

/// `rustls` over a TCP stream. `rustls` does no I/O itself: this moves the bytes.
struct TlsStream {
    tcp: TcpStream,
    session: rustls::ServerConnection,
    /// TLS records on their way to the socket.
    wire: Vec<u8>,
    /// Set while records are being written to the socket: a write that was given
    /// up half-way leaves a stream nothing more can be said on.
    torn: bool,
}

impl TlsStream {
    /// Writes out everything TLS has to send.
    async fn flush(&mut self) -> io::Result<()> {
        while self.session.wants_write() {
            self.wire.clear();
            self.session.write_tls(&mut self.wire)?;
            self.torn = true;
            self.tcp.write_all(&self.wire).await?;
            self.torn = false;
        }
        Ok(())
    }

    /// Moves the plaintext TLS holds to `out`. `false` once the client has closed
    /// its direction as TLS closes it; a connection that just ends is an error.
    fn take_plaintext(&mut self, out: &mut Vec<u8>) -> io::Result<bool> {
        let mut chunk = [0u8; 4096];
        loop {
            match self.session.reader().read(&mut chunk) {
                Ok(0) => return Ok(false),
                Ok(len) => out.extend_from_slice(&chunk[..len]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(true),
                Err(error) => return Err(error),
            }
        }
    }

    /// Sends what TLS has to send, waits for bytes from the socket and gives them to
    /// TLS; the plaintext they bring is appended to `out`. `false` when the client
    /// closed its direction as TLS closes it. When what arrives breaks TLS, the
    /// alert that says so is sent before the error is returned.
    async fn feed(&mut self, out: &mut Vec<u8>) -> io::Result<bool> {
        let mut chunk = [0u8; 4096];
        self.flush().await?;
        let len = self.tcp.read(&mut chunk).await?;
        if len == 0 {
            // The connection ended without the alert that closes TLS.
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let mut arrived = &chunk[..len];
        while !arrived.is_empty() {
            if self.session.read_tls(&mut arrived)? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if let Err(error) = self.session.process_new_packets() {
                let _ = self.flush().await;
                return Err(io::Error::new(io::ErrorKind::InvalidData, error));
            }
            // Taken at once: TLS holds only so much plaintext before it refuses to
            // read on.
            if !self.take_plaintext(out)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Completes the TLS handshake. `false` when the client closed its direction
    /// first. A client may send its first request together with the end of its
    /// handshake, and even close behind it: that plaintext is appended to `out`.
    async fn handshake(&mut self, out: &mut Vec<u8>) -> io::Result<bool> {
        while self.session.is_handshaking() && self.feed(out).await? {}
        if self.session.is_handshaking() {
            return Ok(false);
        }
        // What TLS still has to say at the end of a handshake.
        self.flush().await?;
        Ok(true)
    }

    /// Appends plaintext to `out`: what TLS already holds, or else what the next
    /// bytes from the socket bring. `false` when the client closed its direction
    /// and nothing came before that.
    ///
    /// Before it waits for the socket it takes the plaintext TLS already has (a
    /// second request that came with the first).
    async fn read(&mut self, out: &mut Vec<u8>) -> io::Result<bool> {
        let before = out.len();
        loop {
            if !self.take_plaintext(out)? {
                return Ok(out.len() > before);
            }
            if out.len() > before {
                return Ok(true);
            }
            if !self.feed(out).await? {
                return Ok(out.len() > before);
            }
        }
    }

    /// Writes `data`. TLS buffers a bounded amount of plaintext, so a long response
    /// goes through in pieces, each written out before the next is taken.
    async fn write_all(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let taken = self.session.writer().write(data)?;
            if taken == 0 && !self.session.wants_write() {
                // TLS takes nothing and has nothing to send that would make room:
                // trying again would go on for ever, without a pause.
                return Err(io::ErrorKind::WriteZero.into());
            }
            data = &data[taken..];
            self.flush().await?;
        }
        Ok(())
    }

    /// Drops the connection without a word and without waiting. What has arrived
    /// of the client and was not read is read first and dropped: a socket that is
    /// closed with bytes unread resets the connection, and a reset takes with it
    /// what was written before and has not reached the client yet, whole
    /// responses among it.
    fn abandon(self) {
        // No longer tokio's, and still a socket that does not wait.
        let Ok(mut tcp) = self.tcp.into_std() else {
            return;
        };
        let mut dropped = [0u8; 4096];
        let mut left = LAST_READ;
        while left > 0 {
            match tcp.read(&mut dropped) {
                Ok(len) if len > 0 => left = left.saturating_sub(len),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                // The end, nothing more for now, or an error.
                _ => break,
            }
        }
    }

    /// Closes a connection as TLS closes it. Only for one whose handshake is over
    /// and that is not in the middle of a record, where that can still be said:
    /// `serve` drops the others.
    ///
    /// Then it reads on for a moment and drops what comes. A socket that is closed
    /// with bytes unread resets the connection, and a reset can take the response
    /// with it that was just written: the body of a request nobody read is such
    /// bytes. The caller bounds that moment.
    async fn close(&mut self) -> io::Result<()> {
        self.session.send_close_notify();
        self.flush().await?;
        self.tcp.shutdown().await?;
        let mut dropped = [0u8; 4096];
        let mut left = LAST_READ;
        while left > 0 {
            match self.tcp.read(&mut dropped).await? {
                0 => break,
                len => left = left.saturating_sub(len),
            }
        }
        Ok(())
    }
}

/// A request line and the header fields that matter here.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Head {
    pub(crate) method: String,
    pub(crate) target: String,
    /// Whether the connection stays open after the response, as far as the request
    /// has a say: HTTP/1.1 without `connection: close`, and no body.
    pub(crate) keep_alive: bool,
}

/// Parses the head of a request, without the empty line that ends it. `None` for
/// what is no HTTP/1.x request.
pub(crate) fn parse_head(head: &[u8]) -> Option<Head> {
    let head = std::str::from_utf8(head).ok()?;
    let mut lines = head.split("\r\n");
    let mut parts = lines.next()?.split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some()
        || method.is_empty()
        || !method.bytes().all(|b| b.is_ascii_alphabetic())
        || target.is_empty()
        || !target.bytes().all(|b| b.is_ascii_graphic())
    {
        return None;
    }
    let mut keep_alive = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => return None,
    };
    for line in lines {
        let (name, value) = line.split_once(':')?;
        if name.is_empty() || name.bytes().any(|b| !b.is_ascii_graphic()) {
            return None;
        }
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("connection") {
            if value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("close"))
            {
                keep_alive = false;
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            // The body is not read: the connection ends with the response.
            if value != "0" {
                keep_alive = false;
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            keep_alive = false;
        }
    }
    Some(Head {
        method: method.to_owned(),
        target: target.to_owned(),
        keep_alive,
    })
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        301 => "Moved Permanently",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Service Unavailable",
    }
}

/// The head of a response as HTTP/1.1 writes it.
pub(crate) fn response_head(response: &Response, alt_svc: &str, keep_alive: bool) -> Vec<u8> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\n",
        response.status,
        reason(response.status)
    );
    for (name, value) in response.fields(&http_date_now()) {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(&value);
        head.push_str("\r\n");
    }
    head.push_str("alt-svc: ");
    head.push_str(alt_svc);
    head.push_str("\r\nconnection: ");
    head.push_str(if keep_alive { "keep-alive" } else { "close" });
    head.push_str("\r\n\r\n");
    head.into_bytes()
}

fn bad_request() -> Response {
    Response {
        status: 400,
        content_type: "text/html; charset=utf-8",
        body: bytes::Bytes::new(),
        location: None,
        allow: false,
    }
}

/// Where the head of a request ends in `buffer`: behind its empty line. The first
/// `scanned` bytes were looked at before and hold no such line, so the search begins
/// where one could reach into what is new.
fn head_end(buffer: &[u8], scanned: usize) -> Option<usize> {
    let from = scanned.saturating_sub(3).min(buffer.len());
    buffer[from..]
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|at| from + at + 4)
}

/// Serves requests until the client is done, a limit is reached or something
/// breaks. `Ok` asks for a clean close.
///
/// `buffer` holds what the client sent with the end of its handshake. Later it holds
/// what came behind a request: the beginning of the next.
async fn serve_requests(
    fallback: &Fallback,
    tls: &mut TlsStream,
    mut buffer: Vec<u8>,
) -> io::Result<()> {
    let limits = &fallback.shared.limits;
    for served in 1..=limits.max_requests {
        // A connection may be silent between requests for so long, and take so long
        // over one request once it has begun, however the request trickles in.
        let mut deadline = Instant::now() + limits.idle_timeout;
        let mut begun = !buffer.is_empty();
        if begun {
            deadline = Instant::now() + limits.request_timeout;
        }
        // A head that arrives a byte at a time is not read from its start each time.
        let mut scanned = 0;
        let end = loop {
            // A head has so many bytes, its empty line included, whether that line
            // has come or not: one read can bring it together with what is too much.
            let end = head_end(&buffer, scanned);
            if let Some(end) = end.filter(|end| *end <= MAX_FIELD_SECTION) {
                break end;
            }
            scanned = buffer.len();
            if end.is_some() || buffer.len() > MAX_FIELD_SECTION {
                let head = response_head(&bad_request(), &fallback.alt_svc, false);
                return tls.write_all(&head).await;
            }
            match tokio::time::timeout_at(deadline, tls.read(&mut buffer)).await {
                Ok(Ok(true)) => {}
                Ok(Ok(false)) | Err(_) => return Ok(()),
                Ok(Err(error)) => return Err(error),
            }
            if !begun && !buffer.is_empty() {
                begun = true;
                deadline = Instant::now() + limits.request_timeout;
            }
        };
        let head = parse_head(&buffer[..end - 4]);
        buffer.drain(..end);
        let Some(head) = head else {
            let head = response_head(&bad_request(), &fallback.alt_svc, false);
            return tls.write_all(&head).await;
        };
        fallback
            .shared
            .counters
            .requests
            .fetch_add(1, Ordering::Relaxed);
        let (response, body) = match head.method.as_str() {
            "GET" => (fallback.shared.site.get(&head.target), true),
            "HEAD" => (fallback.shared.site.get(&head.target), false),
            _ => (Response::method_not_allowed(), true),
        };
        let keep_alive = head.keep_alive
            && served < limits.max_requests
            && matches!(head.method.as_str(), "GET" | "HEAD");
        tls.write_all(&response_head(&response, &fallback.alt_svc, keep_alive))
            .await?;
        if body {
            tls.write_all(&response.body).await?;
        }
        if !keep_alive {
            return Ok(());
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/h3_tcp.rs"]
mod tests;
