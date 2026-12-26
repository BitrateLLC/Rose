//! TCP relay over one QUIC bidirectional stream, on the server.
//!
//! After the request and the response there is no framing at all: stream bytes are TCP
//! bytes. A TCP FIN maps to the end of the QUIC stream direction and back. An error on
//! either side aborts what is still open: the receiving direction is stopped
//! (STOP_SENDING), the sending direction is reset (RESET_STREAM) unless it was already
//! finished, in which case what was sent is still delivered, and the TCP socket is
//! closed locally.

use bytes::BytesMut;
use quinn::VarInt;
use std::future::Future;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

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
async fn quic_to_writer<W>(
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
async fn reader_to_quic<R>(reader: &mut R, send: &mut quinn::SendStream) -> io::Result<()>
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
        // quinn lets a write to a cancelled stream wait while the connection's window is
        // used up, so the cancellation is watched here as well.
        let stopped = send.stopped();
        tokio::select! {
            biased;
            written = send.write_chunk(buffer.split().freeze()) => written?,
            _ = stopped => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "the client cancelled the stream",
                ));
            }
        }
    }
}

/// Runs both directions of a server-side relay until both ended cleanly or one failed.
///
/// What the destination sends flows towards the client at once. What the client sent
/// is held back until `gate` resolves, and the relay is aborted when it resolves to
/// `false`. On failure the QUIC stream is aborted as the module documentation
/// describes; the caller drops the TCP halves.
pub(crate) async fn relay<R, W, G>(
    mut send: quinn::SendStream,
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
            let _ = send.reset(VarInt::from_u32(STREAM_ABORTED));
        }
        let _ = recv.stop(VarInt::from_u32(STREAM_ABORTED));
    }
    result
}
