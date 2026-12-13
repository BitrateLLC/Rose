use crate::{Error, Result};
use rose_core::address::{read_v2ray_destination, Destination};
use rose_core::tls::DirectAsyncWrite;
use rose_core::udp::{PacketReader, PacketWriter};
use rose_core::{SpliceEnd, SpliceSink};
use rose_core::Uuid;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[cfg(test)]
#[path = "../tests/unit/protocol.rs"]
mod tests;

pub const PROTOCOL_VERSION: u8 = 0x00;
pub const COMMAND_TCP: u8 = 0x01;
pub const COMMAND_UDP: u8 = 0x02;
pub const COMMAND_MUX: u8 = 0x03;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Command {
    Tcp,
    Udp,
    Mux,
}

impl Command {
    fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            COMMAND_TCP => Ok(Self::Tcp),
            COMMAND_UDP => Ok(Self::Udp),
            COMMAND_MUX => Ok(Self::Mux),
            other => Err(Error::UnsupportedCommand(other)),
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Addons {
    pub flow: String,
    pub seed: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Request {
    pub version: u8,
    pub uuid: Uuid,
    pub addons: Addons,
    pub command: Command,
    pub destination: Option<Destination>,
}

/// Asynchronously reads a VLESS v0 request header from `reader`.
pub(crate) async fn read_request<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Request> {
    let mut head = [0u8; 18];
    reader.read_exact(&mut head).await?;

    let version = head[0];
    if version != PROTOCOL_VERSION {
        return Err(Error::BadVersion(version));
    }

    let mut uuid_bytes = [0u8; 16];
    uuid_bytes.copy_from_slice(&head[1..17]);
    let uuid = Uuid::from_bytes(uuid_bytes);

    let addons_len = head[17] as usize;
    let addons = if addons_len == 0 {
        Addons::default()
    } else {
        let mut addons_buf = vec![0u8; addons_len];
        reader.read_exact(&mut addons_buf).await?;
        decode_addons(&addons_buf)?
    };

    let mut cmd_buf = [0u8; 1];
    reader.read_exact(&mut cmd_buf).await?;
    let command = Command::from_byte(cmd_buf[0])?;

    let destination = match command {
        Command::Tcp | Command::Udp => Some(read_v2ray_destination(reader).await?),
        Command::Mux => None,
    };

    Ok(Request {
        version,
        uuid,
        addons,
        command,
        destination,
    })
}

pub(crate) fn decode_addons(input: &[u8]) -> Result<Addons> {
    let mut addons = Addons::default();
    let mut offset = 0;

    while offset < input.len() {
        let tag = read_varint(input, &mut offset)?;
        let field_number = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        if field_number == 0 {
            return Err(Error::InvalidAddons);
        }

        match wire_type {
            0 => {
                let _ = read_varint(input, &mut offset)?;
            }
            1 => advance(input, &mut offset, 8)?,
            2 => {
                let len = read_varint(input, &mut offset)?;
                let len = usize::try_from(len).map_err(|_| Error::InvalidAddons)?;
                let data = take_slice(input, &mut offset, len)?;
                match field_number {
                    1 => {
                        addons.flow = std::str::from_utf8(data)
                            .map_err(|_| Error::InvalidAddons)?
                            .to_owned();
                    }
                    2 => addons.seed = data.to_vec(),
                    _ => {}
                }
            }
            5 => advance(input, &mut offset, 4)?,
            _ => return Err(Error::InvalidAddons),
        }
    }

    Ok(addons)
}

fn read_varint(input: &[u8], offset: &mut usize) -> Result<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        if *offset >= input.len() {
            return Err(Error::InvalidAddons);
        }
        let byte = input[*offset];
        *offset += 1;
        let low = u64::from(byte & 0x7f);
        if shift == 63 && low > 1 {
            return Err(Error::InvalidAddons);
        }
        value |= low << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
    }
    Err(Error::InvalidAddons)
}

fn advance(input: &[u8], offset: &mut usize, count: usize) -> Result<()> {
    let end = offset.checked_add(count).ok_or(Error::InvalidAddons)?;
    if end > input.len() {
        return Err(Error::InvalidAddons);
    }
    *offset = end;
    Ok(())
}

fn take_slice<'a>(input: &'a [u8], offset: &mut usize, count: usize) -> Result<&'a [u8]> {
    let start = *offset;
    advance(input, offset, count)?;
    Ok(&input[start..*offset])
}

/// Async reader for length-prefixed (`u16 BE`) VLESS UDP datagrams.
pub(crate) struct UdpPacketReader<R> {
    inner: R,
}

impl<R> UdpPacketReader<R> {
    pub fn new(inner: R) -> Self {
        Self { inner }
    }
}

impl<R: AsyncRead + Unpin + Send> PacketReader for UdpPacketReader<R> {
    async fn read_packet(&mut self) -> rose_core::Result<Option<Vec<u8>>> {
        let mut len_buf = [0u8; 2];
        let first = self.inner.read(&mut len_buf[..1]).await?;
        if first == 0 {
            return Ok(None);
        }
        self.inner.read_exact(&mut len_buf[1..]).await?;
        let len = u16::from_be_bytes(len_buf) as usize;
        let mut payload = vec![0u8; len];
        self.inner.read_exact(&mut payload).await?;
        Ok(Some(payload))
    }
}

/// Async writer that lazily prepends the 2-byte VLESS v0 response header
/// (`[0x00, 0x00]`) before the first outgoing payload.
///
/// Like Xray, the header goes out in the same write as the first payload: written on
/// its own over TLS it becomes a lone 2-byte (24-byte on the wire) record, an easy
/// fingerprint.
pub(crate) struct ResponseWriter<W: AsyncWrite + Unpin> {
    inner: W,
    header_sent: bool,
    header_pos: usize,
    /// Header + first payload, still being written to `inner`.
    pending: Vec<u8>,
    pending_pos: usize,
}

/// Cap on how much of the first payload is coalesced with the 2-byte response header,
/// so header + payload fit one 16 KiB TLS record (no trailing tiny record).
const FIRST_WRITE_MAX: usize = 16 * 1024 - 2;

impl<W: AsyncWrite + Unpin> ResponseWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            header_sent: false,
            header_pos: 0,
            pending: Vec::new(),
            pending_pos: 0,
        }
    }

    fn poll_drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_pos < self.pending.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => self.pending_pos += n,
            }
        }
        self.pending = Vec::new();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }

    /// Queues the (rest of the) header followed by `first` as one pending write.
    fn queue_header_with(&mut self, first: &[u8]) {
        let hdr = [PROTOCOL_VERSION, 0x00];
        self.pending.extend_from_slice(&hdr[self.header_pos..]);
        self.pending.extend_from_slice(first);
        self.header_pos = 2;
        self.header_sent = true;
    }

    #[cfg(test)]
    pub async fn ensure_header_written(&mut self) -> io::Result<()> {
        if !self.header_sent {
            self.inner
                .write_all(&[PROTOCOL_VERSION, 0x00][self.header_pos..])
                .await?;
            self.header_pos = 2;
            self.header_sent = true;
        }
        Ok(())
    }

    pub async fn write_udp_packet(&mut self, payload: &[u8]) -> rose_core::Result<()> {
        let len = u16::try_from(payload.len())
            .map_err(|_| rose_core::Error::PayloadTooLarge(payload.len()))?;
        let extra = if self.header_sent {
            0
        } else {
            2 - self.header_pos
        };
        let mut frame = Vec::with_capacity(extra + 2 + payload.len());
        if !self.header_sent {
            frame.extend_from_slice(&[PROTOCOL_VERSION, 0x00][self.header_pos..]);
        }
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(payload);
        self.inner.write_all(&frame).await?;
        self.header_pos = 2;
        self.header_sent = true;
        self.inner.flush().await?;
        Ok(())
    }
}

impl<W: AsyncWrite + Unpin + Send> PacketWriter for ResponseWriter<W> {
    async fn write_packet(&mut self, packet: &[u8]) -> rose_core::Result<()> {
        self.write_udp_packet(packet).await
    }
}

impl<W: DirectAsyncWrite> DirectAsyncWrite for ResponseWriter<W> {
    fn enable_direct_write(&mut self) {
        self.inner.enable_direct_write();
    }
}

impl<W: AsyncWrite + Unpin + SpliceSink> SpliceSink for ResponseWriter<W> {
    fn splice_sink(&self) -> Option<SpliceEnd<'_>> {
        if !self.header_sent || self.pending_pos < self.pending.len() {
            return None;
        }
        self.inner.splice_sink()
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for ResponseWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.poll_drain_pending(cx)?.is_pending() {
            return Poll::Pending;
        }
        if !this.header_sent {
            let take = buf.len().min(FIRST_WRITE_MAX);
            this.queue_header_with(&buf[..take]);
            // Best effort now; anything left is drained by the next write / flush.
            let _ = this.poll_drain_pending(cx)?;
            return Poll::Ready(Ok(take));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.poll_drain_pending(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.header_sent {
            this.queue_header_with(&[]);
        }
        if this.poll_drain_pending(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
