use crate::fallback::{encode_proxy_protocol, Fallback, FallbackMetadata, FallbackTable};
use crate::protocol::{
    read_request_after_hash, read_udp_packet, write_udp_packet, Command, PASSWORD_HASH_LEN,
};
use crate::server::UserStore;
use crate::{Dialer, Error, Result, SessionContext};
use rose_core::{with_optional_timeout, Destination};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::oneshot;

const INITIAL_READ_BUF: usize = 8192;

struct PrefixedReader<R> {
    prefix: Vec<u8>,
    pos: usize,
    inner: R,
}

impl<R> PrefixedReader<R> {
    fn new(prefix: Vec<u8>, start: usize, inner: R) -> Self {
        Self {
            prefix,
            pos: start,
            inner,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for PrefixedReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let n = (this.prefix.len() - this.pos).min(buf.remaining());
            buf.put_slice(&this.prefix[this.pos..this.pos + n]);
            this.pos += n;
            if this.pos == this.prefix.len() {
                // Release initial handshake buffer immediately once drained.
                this.prefix = Vec::new();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve<R, W>(
    metadata: FallbackMetadata,
    mut reader: R,
    writer: W,
    users: &UserStore,
    fallbacks: Option<&FallbackTable>,
    dialer: &dyn Dialer,
    handshake_timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
    udp_idle_timeout: Duration,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let first = with_optional_timeout(handshake_timeout, async {
        read_initial_chunk(&mut reader, fallbacks.is_some()).await
    })
    .await?;

    let matched_user = if first.len() >= PASSWORD_HASH_LEN + 2
        && first[PASSWORD_HASH_LEN] == b'\r'
        && first[PASSWORD_HASH_LEN + 1] == b'\n'
    {
        let mut hash = [0u8; PASSWORD_HASH_LEN];
        hash.copy_from_slice(&first[..PASSWORD_HASH_LEN]);
        users.authenticate(&hash)
    } else {
        None
    };

    let Some(user_name) = matched_user else {
        let Some(table) = fallbacks else {
            return Err(Error::AuthenticationFailed);
        };
        let fb = table
            .resolve(
                metadata.server_name.as_deref(),
                metadata.alpn.as_deref(),
                &first,
            )
            .ok_or(Error::FallbackNotFound)?;
        return run_fallback(fb, &metadata, first, reader, writer, connect_timeout).await;
    };

    let mut prefixed = PrefixedReader::new(first, PASSWORD_HASH_LEN + 2, reader);
    let req = with_optional_timeout(handshake_timeout, read_request_after_hash(&mut prefixed))
        .await?;

    let context = SessionContext {
        peer: metadata.peer,
        user: user_name,
    };

    match req.command {
        Command::Tcp => {
            let target = dialer
                .connect_tcp_metered(&context, &req.destination.to_endpoint())
                .await?;
            relay_tcp(prefixed, writer, target).await
        }
        Command::Udp => relay_udp(&context, dialer, prefixed, writer, udp_idle_timeout).await,
    }
}

/// Checks whether `prefix` can still be a valid Trojan `hex(SHA224) + "\r\n"`
/// prefix (used to short-circuit non-Trojan traffic to fallback with 0 delay
/// while still tolerating fragmented TCP/TLS Trojan handshakes).
fn is_valid_trojan_prefix(prefix: &[u8]) -> bool {
    let hex_len = prefix.len().min(PASSWORD_HASH_LEN);
    if !prefix[..hex_len]
        .iter()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return false;
    }
    if prefix.len() > PASSWORD_HASH_LEN && prefix[PASSWORD_HASH_LEN] != b'\r' {
        return false;
    }
    if prefix.len() > PASSWORD_HASH_LEN + 1 && prefix[PASSWORD_HASH_LEN + 1] != b'\n' {
        return false;
    }
    true
}

async fn read_initial_chunk<R: AsyncRead + Unpin>(
    reader: &mut R,
    has_fallback: bool,
) -> Result<Vec<u8>> {
    if !has_fallback {
        let mut buf = vec![0u8; PASSWORD_HASH_LEN + 2];
        reader.read_exact(&mut buf).await?;
        return Ok(buf);
    }

    let mut acc = Vec::with_capacity(PASSWORD_HASH_LEN + 2);
    let mut tmp = [0u8; INITIAL_READ_BUF];
    while acc.len() < PASSWORD_HASH_LEN + 2 {
        let n = reader.read(&mut tmp).await?;
        if n == 0 {
            if acc.is_empty() {
                return Err(Error::InvalidHeader);
            }
            return Ok(acc);
        }
        acc.extend_from_slice(&tmp[..n]);
        // Non-Trojan traffic (e.g. HTTP "GET / ...") fails on the very first byte
        // and immediately falls back without waiting for more bytes.
        if !is_valid_trojan_prefix(&acc) {
            return Ok(acc);
        }
    }
    Ok(acc)
}

async fn run_fallback<R, W>(
    fb: &Fallback,
    metadata: &FallbackMetadata,
    first: Vec<u8>,
    reader: R,
    mut client_write: W,
    connect_timeout: Option<Duration>,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let dest = &fb.dest;
    let target = with_optional_timeout(connect_timeout, async {
        TcpStream::connect((dest.host.as_str(), dest.port))
            .await
            .map_err(Error::from)
    })
    .await?;
    let (mut target_read, mut target_write) = target.into_split();

    if fb.xver != 0 {
        let header = encode_proxy_protocol(fb.xver, metadata.peer, metadata.local);
        target_write.write_all(&header).await?;
    }
    target_write.write_all(&first).await?;
    target_write.flush().await?;

    let mut client_read = reader;
    let upload = async {
        tokio::io::copy(&mut client_read, &mut target_write).await?;
        let _ = target_write.shutdown().await;
        Ok::<(), Error>(())
    };
    let download = async {
        tokio::io::copy(&mut target_read, &mut client_write).await?;
        let _ = client_write.shutdown().await;
        Ok::<(), Error>(())
    };
    let (u, d) = tokio::join!(upload, download);
    u?;
    d?;
    Ok(())
}

async fn relay_tcp<R, W>(mut client_read: R, mut client_write: W, target: rose_core::MeteredTcpStream) -> Result<()>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let (mut target_read, mut target_write) = target.into_split();
    let upload = async {
        tokio::io::copy(&mut client_read, &mut target_write).await?;
        let _ = target_write.shutdown().await;
        Ok::<(), Error>(())
    };
    let download = async {
        tokio::io::copy(&mut target_read, &mut client_write).await?;
        let _ = client_write.shutdown().await;
        Ok::<(), Error>(())
    };
    let (u, d) = tokio::join!(upload, download);
    u?;
    d?;
    Ok(())
}

/// Full-Cone NAT event-driven Trojan UDP relay using lazy IPv4/IPv6 sockets.
///
/// Tolerates client write half-close (waiting for responses until idle timeout
/// or write failure) and bounds resource lifetime with `idle_timeout`.
async fn relay_udp<R, W>(
    context: &SessionContext,
    dialer: &dyn Dialer,
    mut reader: R,
    mut writer: W,
    idle_timeout: Duration,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let (v4_tx, mut v4_rx) = oneshot::channel::<Arc<UdpSocket>>();
    let (v6_tx, mut v6_rx) = oneshot::channel::<Arc<UdpSocket>>();
    let (activity_tx, mut activity_rx) = tokio::sync::mpsc::unbounded_channel::<()>();

    let upload_fut = async {
        let mut v4: Option<Arc<UdpSocket>> = None;
        let mut v6: Option<Arc<UdpSocket>> = None;
        let mut v4_tx = Some(v4_tx);
        let mut v6_tx = Some(v6_tx);

        while let Some((destination, payload)) = read_udp_packet(&mut reader).await? {
            let _ = activity_tx.send(());
            let endpoint = destination.to_endpoint();
            let Ok(addresses) = dialer.resolve_udp(context, &endpoint).await else {
                continue;
            };
            for address in addresses.into_iter().map(canonical_address) {
                let (slot, tx) = if address.is_ipv4() {
                    (&mut v4, &mut v4_tx)
                } else {
                    (&mut v6, &mut v6_tx)
                };
                let socket = if let Some(existing) = slot.as_ref() {
                    Arc::clone(existing)
                } else {
                    let bind = if address.is_ipv4() {
                        "0.0.0.0:0"
                    } else {
                        "[::]:0"
                    };
                    let Ok(created) = UdpSocket::bind(bind).await else {
                        continue;
                    };
                    let created = Arc::new(created);
                    if let Some(sender) = tx.take() {
                        let _ = sender.send(Arc::clone(&created));
                    }
                    *slot = Some(Arc::clone(&created));
                    created
                };
                if let Ok(sent) = socket.send_to(&payload, address).await {
                    dialer.record_udp(context, sent as u64, 0);
                    break;
                }
            }
        }
        Ok::<(), Error>(())
    };

    let download_fut = async {
        let mut v4: Option<Arc<UdpSocket>> = None;
        let mut v6: Option<Arc<UdpSocket>> = None;
        let mut v4_open = true;
        let mut v6_open = true;
        let mut activity_open = true;
        let mut v4_buf = vec![0u8; 1 << 16];
        let mut v6_buf = vec![0u8; 1 << 16];
        let idle = tokio::time::sleep(idle_timeout);
        tokio::pin!(idle);

        loop {
            tokio::select! {
                _ = &mut idle => return Ok(()),
                msg = activity_rx.recv(), if activity_open => {
                    match msg {
                        Some(()) => idle.as_mut().reset(tokio::time::Instant::now() + idle_timeout),
                        None => {
                            activity_open = false;
                            if v4.is_none() && v6.is_none() && !v4_open && !v6_open {
                                return Ok(());
                            }
                        }
                    }
                }
                res = &mut v4_rx, if v4.is_none() && v4_open => {
                    match res {
                        Ok(sock) => v4 = Some(sock),
                        Err(_) => {
                            v4_open = false;
                            if !activity_open && v6.is_none() && !v6_open {
                                return Ok(());
                            }
                        }
                    }
                }
                res = &mut v6_rx, if v6.is_none() && v6_open => {
                    match res {
                        Ok(sock) => v6 = Some(sock),
                        Err(_) => {
                            v6_open = false;
                            if !activity_open && v4.is_none() && !v4_open {
                                return Ok(());
                            }
                        }
                    }
                }
                res = async { v4.as_ref().expect("v4 bound").recv_from(&mut v4_buf).await }, if v4.is_some() => {
                    idle.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                    if let Ok((len, _)) = &res {
                        dialer.record_udp(context, 0, *len as u64);
                    }
                    handle_udp_recv(res, &v4_buf, &mut writer).await?;
                }
                res = async { v6.as_ref().expect("v6 bound").recv_from(&mut v6_buf).await }, if v6.is_some() => {
                    idle.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                    if let Ok((len, _)) = &res {
                        dialer.record_udp(context, 0, *len as u64);
                    }
                    handle_udp_recv(res, &v6_buf, &mut writer).await?;
                }
                else => return Ok(()),
            }
        }
    };

    tokio::pin!(upload_fut);
    tokio::pin!(download_fut);
    let mut upload_done = false;
    loop {
        tokio::select! {
            res = &mut upload_fut, if !upload_done => {
                // Propagate malformed packet / I/O errors immediately, but on clean
                // client write half-close keep download_fut alive for responses.
                res?;
                upload_done = true;
            }
            res = &mut download_fut => {
                return res;
            }
        }
    }
}

async fn handle_udp_recv<W: AsyncWrite + Unpin>(
    result: io::Result<(usize, SocketAddr)>,
    buf: &[u8],
    writer: &mut W,
) -> Result<()> {
    let (len, source) = match result {
        Ok(pair) => pair,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted
            ) =>
        {
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    if len > crate::protocol::MAX_UDP_PAYLOAD {
        return Ok(());
    }
    let dest = Destination::from(canonical_address(source));
    write_udp_packet(writer, &dest, &buf[..len]).await
}

fn canonical_address(address: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = address {
        if let Some(ip) = v6.ip().to_ipv4_mapped() {
            return SocketAddr::new(ip.into(), v6.port());
        }
    }
    address
}
