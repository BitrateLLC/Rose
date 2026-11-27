use crate::{Error, Result};
use bytes::{Buf, Bytes, BytesMut};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

const MAX_TLS_OBFS_RECORD: usize = 16384;
const CHANNEL_CAP: usize = 64;

/// Server-side `simple-obfs` TLS transport handshake compatible with
/// `sing-box/transport/simple-obfs/tls.go`.
///
/// 1. Reads the client's fake TLS `ClientHello` record and extracts embedded
///    payload from Session Ticket extension (`0x0023`).
/// 2. Sends the exact 102-byte ServerHello (96B) + ChangeCipherSpec (6B) prefix
///    before the first ApplicationData record (`0x17 0x03 0x03 <len> <payload>`),
///    yielding the 105-byte prefix (`96 + 6 + 3`) expected by `simple-obfs` clients.
pub(crate) async fn accept_tls_obfs<IO>(mut io: IO) -> Result<TlsObfsStream>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut header = [0u8; 5];
    io.read_exact(&mut header).await?;
    if header[0] != 0x16 || header[1] != 0x03 {
        return Err(Error::InvalidHandshake(
            "expected TLS handshake record (0x16 0x03)".into(),
        ));
    }
    let rec_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if rec_len > MAX_TLS_OBFS_RECORD + 1024 {
        return Err(Error::InvalidHandshake("ClientHello record too large".into()));
    }
    let mut body = vec![0u8; rec_len];
    io.read_exact(&mut body).await?;

    let initial_payload = extract_session_ticket_payload(&body)
        .ok_or_else(|| Error::InvalidHandshake("missing TLS obfs session ticket extension".into()))?;

    let (mut io_r, mut io_w) = tokio::io::split(io);
    let (in_tx, in_rx) = mpsc::channel::<io::Result<Bytes>>(CHANNEL_CAP);
    let (out_tx, mut out_rx) = mpsc::channel::<Bytes>(CHANNEL_CAP);

    // Reader task: unwraps `0x17 0x03 0x03 <u16 len> <payload>` records
    tokio::spawn(async move {
        loop {
            let mut hdr = [0u8; 5];
            match io_r.read_exact(&mut hdr).await {
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(err) => {
                    let _ = in_tx.send(Err(err)).await;
                    break;
                }
            }
            if hdr[0] != 0x17 || hdr[1] != 0x03 {
                let _ = in_tx
                    .send(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected record type in TLS obfs stream",
                    )))
                    .await;
                break;
            }
            let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            let mut payload = vec![0u8; len];
            if let Err(err) = io_r.read_exact(&mut payload).await {
                let _ = in_tx.send(Err(err)).await;
                break;
            }
            if !payload.is_empty() && in_tx.send(Ok(Bytes::from(payload))).await.is_err() {
                break;
            }
        }
    });

    // Writer task: prepends 96B ServerHello + 6B ChangeCipherSpec on first write, then `0x17 0x03 0x03 <len> <data>`
    tokio::spawn(async move {
        let mut first_response = true;
        let mut frame = BytesMut::with_capacity(128 + MAX_TLS_OBFS_RECORD);
        while let Some(chunk) = out_rx.recv().await {
            if chunk.is_empty() {
                let _ = io_w.shutdown().await;
                break;
            }
            for slice in chunk.chunks(MAX_TLS_OBFS_RECORD) {
                frame.clear();
                if first_response {
                    first_response = false;
                    append_fake_server_hello_and_ccs(&mut frame);
                }
                frame.extend_from_slice(&[0x17, 0x03, 0x03]);
                frame.extend_from_slice(&(slice.len() as u16).to_be_bytes());
                frame.extend_from_slice(slice);
                if io_w.write_all(&frame).await.is_err() {
                    return;
                }
            }
            let _ = io_w.flush().await;
        }
    });

    Ok(TlsObfsStream {
        in_rx,
        in_buf: Bytes::from(initial_payload),
        in_eof: false,
        out_tx,
        reserve: None,
        shutdown_sent: false,
    })
}

fn extract_session_ticket_payload(body: &[u8]) -> Option<Vec<u8>> {
    if body.len() < 4 + 2 + 32 + 1 || body[0] != 0x01 {
        return None;
    }
    let mut pos = 4 + 2 + 32;
    let sid_len = body[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > body.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > body.len() {
        return None;
    }
    let comp_len = body[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > body.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let end = (pos + ext_total).min(body.len());
    while pos + 4 <= end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > end {
            return None;
        }
        if ext_type == 0x0023 {
            return Some(body[pos..pos + ext_len].to_vec());
        }
        pos += ext_len;
    }
    None
}

/// Appends exact 96-byte ServerHello record (5B header + 91B payload) +
/// 6-byte ChangeCipherSpec record (5B header + 1B payload) = 102 bytes.
fn append_fake_server_hello_and_ccs(out: &mut BytesMut) {
    let mut rnd = [0u8; 32];
    let mut sid = [0u8; 32];
    let _ = getrandom::getrandom(&mut rnd);
    let _ = getrandom::getrandom(&mut sid);

    // ServerHello record header: type=0x16, ver=0x0303, len=91 (0x005b) -> total 96 bytes
    out.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x5b]);
    // Handshake ServerHello: type=0x02, len=87 (0x000057), ver=0x0303
    out.extend_from_slice(&[0x02, 0x00, 0x00, 0x57, 0x03, 0x03]);
    out.extend_from_slice(&rnd); // 32 bytes
    out.extend_from_slice(&[32]); // sid_len
    out.extend_from_slice(&sid); // 32 bytes
    out.extend_from_slice(&[0xc0, 0x2f, 0x00]); // cipher suite + compression
    // Extensions length = 15 (0x000f): renegotiation_info(5) + ec_point_formats(6) + session_ticket(4)
    out.extend_from_slice(&[
        0x00, 0x0f, // ext total len = 15
        0xff, 0x01, 0x00, 0x01, 0x00, // renegotiation_info (5)
        0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, // ec_point_formats (6)
        0x00, 0x23, 0x00, 0x00, // session_ticket (4)
    ]);
    // ChangeCipherSpec record: 6 bytes
    out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
}

pub(crate) struct TlsObfsStream {
    in_rx: mpsc::Receiver<io::Result<Bytes>>,
    in_buf: Bytes,
    in_eof: bool,
    out_tx: mpsc::Sender<Bytes>,
    reserve: Option<
        Pin<
            Box<
                dyn Future<
                        Output = std::result::Result<
                            mpsc::OwnedPermit<Bytes>,
                            mpsc::error::SendError<()>,
                        >,
                    > + Send,
            >,
        >,
    >,
    shutdown_sent: bool,
}

impl AsyncRead for TlsObfsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.in_buf.is_empty() {
            let take = self.in_buf.len().min(buf.remaining());
            buf.put_slice(&self.in_buf[..take]);
            self.in_buf.advance(take);
            return Poll::Ready(Ok(()));
        }
        if self.in_eof {
            return Poll::Ready(Ok(()));
        }
        match self.in_rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.in_eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(Err(err))) => {
                self.in_eof = true;
                Poll::Ready(Err(err))
            }
            Poll::Ready(Some(Ok(bytes))) => {
                let take = bytes.len().min(buf.remaining());
                buf.put_slice(&bytes[..take]);
                if take < bytes.len() {
                    self.in_buf = bytes.slice(take..);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for TlsObfsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.shutdown_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tls-obfs writer shut down",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(fut) = self.reserve.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(permit)) => {
                    self.reserve = None;
                    permit.send(Bytes::copy_from_slice(buf));
                    return Poll::Ready(Ok(buf.len()));
                }
                Poll::Ready(Err(_)) => {
                    self.reserve = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "tls-obfs connection closed",
                    )));
                }
            }
        }
        match self.out_tx.clone().try_reserve_owned() {
            Ok(permit) => {
                permit.send(Bytes::copy_from_slice(buf));
                Poll::Ready(Ok(buf.len()))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tls-obfs connection closed",
            ))),
            Err(mpsc::error::TrySendError::Full(_)) => {
                let mut fut = Box::pin(self.out_tx.clone().reserve_owned());
                match fut.as_mut().poll(cx) {
                    Poll::Pending => {
                        self.reserve = Some(fut);
                        Poll::Pending
                    }
                    Poll::Ready(Ok(permit)) => {
                        permit.send(Bytes::copy_from_slice(buf));
                        Poll::Ready(Ok(buf.len()))
                    }
                    Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "tls-obfs connection closed",
                    ))),
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shutdown_sent {
            return Poll::Ready(Ok(()));
        }
        if let Some(fut) = self.reserve.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(permit)) => {
                    self.reserve = None;
                    self.shutdown_sent = true;
                    permit.send(Bytes::new());
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(_)) => {
                    self.reserve = None;
                    self.shutdown_sent = true;
                    return Poll::Ready(Ok(()));
                }
            }
        }
        match self.out_tx.clone().try_reserve_owned() {
            Ok(permit) => {
                self.shutdown_sent = true;
                permit.send(Bytes::new());
                Poll::Ready(Ok(()))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.shutdown_sent = true;
                Poll::Ready(Ok(()))
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                let mut fut = Box::pin(self.out_tx.clone().reserve_owned());
                match fut.as_mut().poll(cx) {
                    Poll::Pending => {
                        self.reserve = Some(fut);
                        Poll::Pending
                    }
                    Poll::Ready(Ok(permit)) => {
                        self.shutdown_sent = true;
                        permit.send(Bytes::new());
                        Poll::Ready(Ok(()))
                    }
                    Poll::Ready(Err(_)) => {
                        self.shutdown_sent = true;
                        Poll::Ready(Ok(()))
                    }
                }
            }
        }
    }
}
