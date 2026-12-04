//! TCP relay over one QUIC bidirectional stream: the copy loops shared by server and
//! client, and the client's stream types.
//!
//! After the request and the response there is no framing at all: stream bytes are TCP
//! bytes. A TCP FIN maps to the end of the QUIC stream direction and back; any error on
//! either side aborts both directions (RESET_STREAM and STOP_SENDING towards the peer,
//! closing the TCP socket locally).

use crate::protocol::{Status, read_tcp_response};
use crate::{Error, Result};
use bytes::BytesMut;
use quinn::VarInt;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Application error code used when a relay is aborted.
pub const STREAM_ABORTED: u32 = 0x01;

/// Size of the buffer a relay reads a QUIC stream into.
const RELAY_BUFFER: usize = 64 * 1024;
/// Size of the first buffer a relay reads a TCP connection into.
const MIN_READ: usize = 16 * 1024;
/// Largest buffer a relay reads a TCP connection into.
const MAX_READ: usize = 256 * 1024;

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
pub(crate) async fn reader_to_quic<R>(
    reader: &mut R,
    send: &mut quinn::SendStream,
) -> io::Result<()>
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

/// Runs both directions of a relay until both ended cleanly or one failed. On failure
/// the QUIC stream is reset and stopped; the caller drops the TCP halves.
pub(crate) async fn relay<R, W>(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    mut reader: R,
    mut writer: W,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let result = {
        let inbound = quic_to_writer(&mut recv, &mut writer);
        let outbound = reader_to_quic(&mut reader, &mut send);
        tokio::pin!(inbound, outbound);
        let (mut inbound_done, mut outbound_done) = (false, false);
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
        abort(&mut send, &mut recv);
    }
    result
}

/// Aborts both directions of a stream.
pub(crate) fn abort(send: &mut quinn::SendStream, recv: &mut quinn::RecvStream) {
    let _ = send.reset(VarInt::from_u32(STREAM_ABORTED));
    let _ = recv.stop(VarInt::from_u32(STREAM_ABORTED));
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
}

impl BudRecvStream {
    fn new(mut recv: quinn::RecvStream) -> Self {
        Self {
            state: RecvState::Header(Box::pin(async move {
                let status = read_tcp_response(&mut recv).await;
                (recv, status)
            })),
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
}

impl BudSendStream {
    /// Writes all of `data`.
    pub async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.inner.write_all(data).await.map_err(Into::into)
    }

    /// Ends this direction cleanly; the destination sees a TCP FIN.
    pub fn finish(&mut self) -> io::Result<()> {
        self.inner.finish().map_err(Into::into)
    }

    /// Aborts this direction (RESET_STREAM).
    pub fn reset(&mut self) {
        let _ = self.inner.reset(VarInt::from_u32(STREAM_ABORTED));
    }
}

impl AsyncWrite for BudSendStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.inner), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.inner), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.inner), cx)
    }
}

/// A TCP connection relayed through the tunnel.
///
/// The stream is usable as soon as it is returned: what is written travels right behind
/// the request, without waiting for the server's response.
pub struct BudStream {
    send: BudSendStream,
    recv: BudRecvStream,
}

impl BudStream {
    pub(crate) fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self {
            send: BudSendStream { inner: send },
            recv: BudRecvStream::new(recv),
        }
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
        let Self { send, mut recv } = self;
        let mut send = send.inner;
        let result = async {
            // The upload future is created once and polled to completion: dropping it
            // half-way through a write would lose bytes.
            let upload = reader_to_quic(&mut reader, &mut send);
            tokio::pin!(upload);
            let mut upload_done = false;
            let status = loop {
                tokio::select! {
                    biased;
                    status = recv.status() => break status,
                    result = &mut upload, if !upload_done => {
                        result?;
                        upload_done = true;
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
            while !(upload_done && download_done) {
                tokio::select! {
                    result = &mut upload, if !upload_done => {
                        result?;
                        upload_done = true;
                    }
                    result = &mut download, if !download_done => {
                        result?;
                        download_done = true;
                    }
                }
            }
            Ok::<(), Error>(())
        }
        .await;
        if result.is_err() {
            let _ = send.reset(VarInt::from_u32(STREAM_ABORTED));
            recv.stop();
        }
        result
    }
}
