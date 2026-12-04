//! TCP relay over one QUIC bidirectional stream: the copy loops shared by server and
//! client, and the client's stream types.
//!
//! After the request and the response there is no framing at all: stream bytes are TCP
//! bytes. A TCP FIN maps to the end of the QUIC stream direction and back. An error on
//! either side aborts what is still open: the receiving direction is stopped
//! (STOP_SENDING), the sending direction is reset (RESET_STREAM) unless it was already
//! finished, in which case what was sent is still delivered, and the TCP socket is
//! closed locally.

use crate::protocol::{Status, read_tcp_response};
use crate::{Error, Result};
use bytes::{Bytes, BytesMut};
use quinn::VarInt;
use std::any::Any;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::oneshot;

/// Application error code used when a relay is aborted.
pub const STREAM_ABORTED: u32 = 0x01;

/// Size of the buffer a relay reads a QUIC stream into.
const RELAY_BUFFER: usize = 64 * 1024;
/// Size of the first buffer a relay reads a TCP connection into.
const MIN_READ: usize = 16 * 1024;
/// Largest buffer a relay reads a TCP connection into.
const MAX_READ: usize = 256 * 1024;

/// Whatever has to stay alive for as long as a stream is in use.
pub(crate) type KeepAlive = Arc<dyn Any + Send + Sync>;

/// Copies a QUIC stream into a writer until the stream ends, then shuts the writer down
/// (TCP FIN). An error means the relay has to be aborted.
pub(crate) async fn quic_to_writer<W>(
    recv: &mut quinn::RecvStream,
    writer: &mut W,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    // One read gathers every chunk that already arrived, so that a burst of packets
    // costs one write call.
    let mut buffer = vec![0u8; RELAY_BUFFER];
    loop {
        match recv.read(&mut buffer).await {
            Ok(Some(len)) => writer.write_all(&buffer[..len]).await?,
            Ok(None) => return writer.shutdown().await,
            Err(error) => return Err(error.into()),
        }
    }
}

/// Copies a reader into a QUIC stream until the reader ends (TCP FIN), then finishes the
/// stream. An error means the relay has to be aborted.
pub(crate) async fn reader_to_quic<R>(reader: &mut R, send: &mut BudSendStream) -> io::Result<()>
where
    R: AsyncRead + Unpin,
{
    // Bytes are read straight into the buffer that is handed to quinn, which keeps it
    // until the data is acknowledged: no copy between the socket and the send queue.
    // The buffer starts small, so that an idle connection costs little, and grows while
    // reads keep filling it: a busy connection moves up to 256 KiB per system call.
    let mut buffer = BytesMut::new();
    let mut size = MIN_READ;
    loop {
        if buffer.capacity() < size / 2 {
            buffer.reserve(size);
        }
        let read = reader.read_buf(&mut buffer).await?;
        if read == 0 {
            // A stream that the peer already stopped has nothing left to finish.
            let _ = send.finish();
            return Ok(());
        }
        if read >= size / 2 && size < MAX_READ {
            size *= 2;
        }
        send.write_chunk(buffer.split().freeze()).await?;
    }
}

/// Runs both directions of a server-side relay until both ended cleanly or one failed.
///
/// What the destination sends flows towards the client at once. What the client sent
/// is held back until `gate` resolves, and the relay is aborted when it resolves to
/// `false`. On failure the QUIC stream is aborted as the module documentation
/// describes; the caller drops the TCP halves.
pub(crate) async fn relay<R, W, G>(
    send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    mut reader: R,
    mut writer: W,
    gate: G,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    G: Future<Output = bool>,
{
    let mut send = BudSendStream::plain(send);
    let mut outbound_done = false;
    let result = {
        let inbound = async {
            if !gate.await {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "the client did not confirm its first flight",
                ));
            }
            quic_to_writer(&mut recv, &mut writer).await
        };
        let outbound = reader_to_quic(&mut reader, &mut send);
        tokio::pin!(inbound, outbound);
        let mut inbound_done = false;
        loop {
            tokio::select! {
                result = &mut inbound, if !inbound_done => match result {
                    Ok(()) => inbound_done = true,
                    Err(error) => break Err(error),
                },
                result = &mut outbound, if !outbound_done => match result {
                    Ok(()) => outbound_done = true,
                    Err(error) => break Err(error),
                },
            }
            if inbound_done && outbound_done {
                break Ok(());
            }
        }
    };
    if result.is_err() {
        // A direction that was finished stays finished: resetting it now would throw
        // away what the peer has not read yet.
        if !outbound_done {
            send.reset();
        }
        let _ = recv.stop(VarInt::from_u32(STREAM_ABORTED));
    }
    result
}

/// What was written to a stream that was opened before the handshake completed.
///
/// A server may refuse the data of a first flight (0-RTT); QUIC then discards every
/// stream that was opened in it. The bytes written so far are kept until the server's
/// verdict is known, so that the stream can be opened again and brought to the same
/// state without the application noticing. The record cannot grow beyond what QUIC
/// lets a client send before the handshake completed (1 MiB per connection).
#[derive(Default)]
struct EarlyRecord {
    data: Vec<u8>,
    /// The application finished the stream.
    finished: bool,
    /// The application reset the stream: there is nothing to bring back.
    abandoned: bool,
    /// The replay took the record: nothing more may go to the old stream.
    replaying: bool,
}

/// The sending half's view of a stream that may have to be opened again.
struct EarlySend {
    record: Arc<Mutex<EarlyRecord>>,
    /// Resolves once the server's verdict is known: to the new stream when the first
    /// one was discarded.
    replacement: oneshot::Receiver<quinn::SendStream>,
}

/// Opens a stream again after the server refused the first flight it was opened in.
pub(crate) struct EarlyReplay {
    record: Arc<Mutex<EarlyRecord>>,
    send: oneshot::Sender<quinn::SendStream>,
    recv: oneshot::Sender<quinn::RecvStream>,
}

impl EarlyReplay {
    /// Waits for `refused`; when it yields `true`, opens a new stream on `connection`,
    /// repeats on it what was written to the old one and hands it to the stream's
    /// halves. In every other case the halves keep the stream they have.
    pub(crate) async fn run(
        self,
        connection: quinn::Connection,
        refused: impl Future<Output = bool>,
    ) {
        if !refused.await {
            return;
        }
        let data = {
            let mut record = self.record.lock().unwrap_or_else(|e| e.into_inner());
            if record.abandoned {
                return;
            }
            record.replaying = true;
            std::mem::take(&mut record.data)
        };
        let Ok((mut send, recv)) = connection.open_bi().await else {
            return;
        };
        if send.write_all(&data).await.is_err() {
            return;
        }
        // Under the lock, so that a finish or a reset by the application is either seen
        // here or applied to the new stream.
        let record = self.record.lock().unwrap_or_else(|e| e.into_inner());
        if record.abandoned {
            let _ = send.reset(VarInt::from_u32(STREAM_ABORTED));
            return;
        }
        if record.finished {
            let _ = send.finish();
        }
        let _ = self.recv.send(recv);
        // A sending half that is gone finished its stream; dropping does the same.
        let _ = self.send.send(send);
    }
}

fn zero_rtt_rejected(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<quinn::WriteError>())
        .is_some_and(|error| matches!(error, quinn::WriteError::ZeroRttRejected))
}

fn status_error(status: Status) -> io::Error {
    io::Error::new(status.io_error_kind(), Error::Status(status))
}

type HeaderFuture = Pin<Box<dyn Future<Output = (quinn::RecvStream, Result<Status>)> + Send>>;

enum RecvState {
    /// The response has not been read completely yet.
    Header(HeaderFuture),
    /// The response said OK; relayed data follows.
    Open(quinn::RecvStream),
    /// The request failed.
    Failed(Status),
    /// Reading the response failed.
    Broken(io::ErrorKind),
}

/// The receiving half of a relayed TCP connection on the client.
///
/// The server's response (status and padding) is consumed transparently before the
/// first data byte is returned; a status other than OK surfaces as an error.
pub struct BudRecvStream {
    state: RecvState,
    _client: Option<KeepAlive>,
}

impl BudRecvStream {
    fn new(
        mut recv: quinn::RecvStream,
        replacement: Option<oneshot::Receiver<quinn::RecvStream>>,
        client: Option<KeepAlive>,
    ) -> Self {
        Self {
            state: RecvState::Header(Box::pin(async move {
                // A stream of a first flight: the response is read from the stream
                // that replaced it when the server refused the flight. The wait costs
                // nothing otherwise, a response cannot arrive before the handshake.
                if let Some(replacement) = replacement
                    && let Ok(stream) = replacement.await
                {
                    recv = stream;
                }
                let status = read_tcp_response(&mut recv).await;
                (recv, status)
            })),
            _client: client,
        }
    }

    fn poll_status(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<&mut quinn::RecvStream>> {
        if let RecvState::Header(future) = &mut self.state {
            let (recv, status) = ready!(future.as_mut().poll(cx));
            self.state = match status {
                Ok(Status::Ok) => RecvState::Open(recv),
                Ok(status) => RecvState::Failed(status),
                Err(Error::Io(error)) => RecvState::Broken(error.kind()),
                Err(_) => RecvState::Broken(io::ErrorKind::InvalidData),
            };
        }
        Poll::Ready(match &mut self.state {
            RecvState::Open(recv) => Ok(recv),
            RecvState::Failed(status) => Err(status_error(*status)),
            RecvState::Broken(kind) => Err(io::Error::new(*kind, "reading the response failed")),
            RecvState::Header(_) => unreachable!("the response was just consumed"),
        })
    }

    /// Waits for the server's response. `Ok` means the destination is connected;
    /// [`Error::Status`] carries the reason when it is not.
    pub async fn status(&mut self) -> Result<()> {
        match poll_fn(|cx| self.poll_status(cx).map_ok(|_| ())).await {
            Ok(()) => Ok(()),
            Err(error) => Err(match &self.state {
                RecvState::Failed(status) => Error::Status(*status),
                _ => Error::Io(error),
            }),
        }
    }

    /// Reads relayed data; `Ok(None)` is the end of the stream (the destination's FIN).
    pub async fn read(&mut self, buffer: &mut [u8]) -> io::Result<Option<usize>> {
        let recv = poll_fn(|cx| self.poll_status(cx).map_ok(|_| ())).await;
        recv?;
        match &mut self.state {
            RecvState::Open(recv) => recv.read(buffer).await.map_err(Into::into),
            _ => unreachable!("poll_status succeeded"),
        }
    }

    /// Tells the server to stop sending (STOP_SENDING).
    pub fn stop(&mut self) {
        if let RecvState::Open(recv) = &mut self.state {
            let _ = recv.stop(VarInt::from_u32(STREAM_ABORTED));
        }
    }
}

impl AsyncRead for BudRecvStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let recv = ready!(self.poll_status(cx))?;
        Pin::new(recv).poll_read(cx, buf)
    }
}

/// The sending half of a relayed TCP connection on the client.
pub struct BudSendStream {
    inner: quinn::SendStream,
    /// Set until the server's verdict on the first flight this stream was opened in.
    early: Option<EarlySend>,
    _client: Option<KeepAlive>,
}

impl BudSendStream {
    /// A stream that never has to be opened again.
    pub(crate) fn plain(inner: quinn::SendStream) -> Self {
        Self {
            inner,
            early: None,
            _client: None,
        }
    }

    /// Takes over the verdict on the first flight if it is known by now.
    fn settle(&mut self) {
        let Some(early) = &mut self.early else {
            return;
        };
        match early.replacement.try_recv() {
            Ok(stream) => self.replace(stream),
            Err(oneshot::error::TryRecvError::Empty) => {}
            Err(oneshot::error::TryRecvError::Closed) => self.early = None,
        }
    }

    fn replace(&mut self, stream: quinn::SendStream) {
        let mut old = std::mem::replace(&mut self.inner, stream);
        // The old stream is gone on both ends; the reset only matters for a stream
        // that was opened after the server's verdict, and keeps it from being relayed.
        let _ = old.reset(VarInt::from_u32(STREAM_ABORTED));
        self.early = None;
    }

    /// Writes all of `data`.
    pub async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        if self.early.is_none() {
            return self.inner.write_all(data).await.map_err(Into::into);
        }
        AsyncWriteExt::write_all(self, data).await
    }

    /// Writes all of `chunk` without copying it, where that is possible.
    pub(crate) async fn write_chunk(&mut self, chunk: Bytes) -> io::Result<()> {
        if self.early.is_none() {
            return self.inner.write_chunk(chunk).await.map_err(Into::into);
        }
        AsyncWriteExt::write_all(self, &chunk).await
    }

    /// Ends this direction cleanly; the destination sees a TCP FIN.
    pub fn finish(&mut self) -> io::Result<()> {
        self.settle();
        if let Some(early) = &self.early {
            let mut record = early.record.lock().unwrap_or_else(|e| e.into_inner());
            record.finished = true;
            if !record.replaying {
                // A refused first flight makes this fail; the replay finishes the
                // stream that replaces this one.
                let _ = self.inner.finish();
            }
            return Ok(());
        }
        self.inner.finish().map_err(Into::into)
    }

    /// Aborts this direction (RESET_STREAM).
    pub fn reset(&mut self) {
        self.settle();
        if let Some(early) = &self.early {
            early
                .record
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .abandoned = true;
        }
        let _ = self.inner.reset(VarInt::from_u32(STREAM_ABORTED));
    }
}

impl Drop for BudSendStream {
    fn drop(&mut self) {
        // Dropping a QUIC stream finishes it; a stream that is opened again has to end
        // the same way.
        self.settle();
        if let Some(early) = &self.early {
            early
                .record
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .finished = true;
        }
    }
}

impl AsyncWrite for BudSendStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(early) = &mut this.early {
            match Pin::new(&mut early.replacement).poll(cx) {
                Poll::Ready(Ok(stream)) => this.replace(stream),
                Poll::Ready(Err(_)) => this.early = None,
                Poll::Pending => {
                    let mut record = early.record.lock().unwrap_or_else(|e| e.into_inner());
                    if record.replaying {
                        // The verdict wakes this task.
                        return Poll::Pending;
                    }
                    return match AsyncWrite::poll_write(Pin::new(&mut this.inner), cx, buf) {
                        Poll::Ready(Ok(written)) => {
                            record.data.extend_from_slice(&buf[..written]);
                            Poll::Ready(Ok(written))
                        }
                        // The stream was discarded with the first flight: its
                        // replacement is on its way.
                        Poll::Ready(Err(error)) if zero_rtt_rejected(&error) => Poll::Pending,
                        other => other,
                    };
                }
            }
        }
        AsyncWrite::poll_write(Pin::new(&mut this.inner), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.inner), cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.get_mut().finish())
    }
}

/// A TCP connection relayed through the tunnel.
///
/// The stream is usable as soon as it is returned: what is written travels right behind
/// the request, without waiting for the server's response. A stream keeps the outer
/// connection of its [`crate::BudClient`] open for as long as it exists.
pub struct BudStream {
    send: BudSendStream,
    recv: BudRecvStream,
}

impl BudStream {
    pub(crate) fn new(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        client: Option<KeepAlive>,
    ) -> Self {
        Self {
            send: BudSendStream {
                inner: send,
                early: None,
                _client: client.clone(),
            },
            recv: BudRecvStream::new(recv, None, client),
        }
    }

    /// A stream that was opened before the handshake completed. The returned replay
    /// has to be run; see [`EarlyReplay::run`].
    pub(crate) fn early(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        client: Option<KeepAlive>,
    ) -> (Self, EarlyReplay) {
        let record = Arc::new(Mutex::new(EarlyRecord::default()));
        let (send_tx, send_rx) = oneshot::channel();
        let (recv_tx, recv_rx) = oneshot::channel();
        let stream = Self {
            send: BudSendStream {
                inner: send,
                early: Some(EarlySend {
                    record: record.clone(),
                    replacement: send_rx,
                }),
                _client: client.clone(),
            },
            recv: BudRecvStream::new(recv, Some(recv_rx), client),
        };
        let replay = EarlyReplay {
            record,
            send: send_tx,
            recv: recv_tx,
        };
        (stream, replay)
    }

    /// Writes all of `data`; see [`BudSendStream::write_all`].
    pub(crate) async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.send.write_all(data).await
    }

    /// Waits for the server's response; see [`BudRecvStream::status`].
    pub async fn established(&mut self) -> Result<()> {
        self.recv.status().await
    }

    /// Splits the stream into its two directions.
    pub fn into_split(self) -> (BudSendStream, BudRecvStream) {
        (self.send, self.recv)
    }

    /// Relays between this stream and a local connection until both directions ended
    /// or one failed: `reader` feeds the destination, `writer` receives from it.
    ///
    /// Data flows towards the destination while the server's response is still on its
    /// way. A request the server refused ends the relay with [`Error::Status`].
    pub async fn relay<R, W>(self, mut reader: R, mut writer: W) -> Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let Self { mut send, mut recv } = self;
        let mut upload_done = false;
        let result = {
            let upload_done = &mut upload_done;
            let (send, recv) = (&mut send, &mut recv);
            async move {
                // The upload future is created once and polled to completion: dropping
                // it half-way through a write would lose bytes.
                let upload = reader_to_quic(&mut reader, send);
                tokio::pin!(upload);
                let status = loop {
                    tokio::select! {
                        biased;
                        status = recv.status() => break status,
                        result = &mut upload, if !*upload_done => {
                            result?;
                            *upload_done = true;
                        }
                    }
                };
                status?;
                let RecvState::Open(inner) = &mut recv.state else {
                    unreachable!("the status was OK");
                };
                let download = quic_to_writer(inner, &mut writer);
                tokio::pin!(download);
                let mut download_done = false;
                while !(*upload_done && download_done) {
                    tokio::select! {
                        result = &mut upload, if !*upload_done => {
                            result?;
                            *upload_done = true;
                        }
                        result = &mut download, if !download_done => {
                            result?;
                            download_done = true;
                        }
                    }
                }
                Ok::<(), Error>(())
            }
            .await
        };
        if result.is_err() {
            // As on the server: a finished direction is not reset.
            if !upload_done {
                send.reset();
            }
            recv.stop();
        }
        result
    }
}
