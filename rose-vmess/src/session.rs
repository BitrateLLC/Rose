use crate::chunk::{ChunkReader, ChunkWriter};
use crate::protocol::{encode_aead_response_header, read_aead_request, Command, ReplayGuard};
use crate::server::UserStore;
use crate::{Dialer, Error, Result, SessionContext};
use rose_core::xudp::{self, MuxOptions, XudpRegistry};
use rose_core::{
    packetaddr, relay_tcp_with_timeouts, udp, with_optional_timeout, BehaviorSeedDrainer,
    RelayTimeouts,
};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_UDP_DATAGRAM: usize = 16 * 1024;

struct CountingReader<'a, R> {
    inner: &'a mut R,
    bytes_read: &'a mut usize,
}

impl<R: AsyncRead + Unpin> AsyncRead for CountingReader<'_, R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let delta = buf.filled().len().saturating_sub(before);
            *self.bytes_read = self.bytes_read.saturating_add(delta);
        }
        res
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve<R, W>(
    peer: Option<SocketAddr>,
    mut reader: R,
    writer: W,
    users: &UserStore,
    replay_guard: &ReplayGuard,
    dialer: &dyn Dialer,
    xudp_registry: Arc<XudpRegistry>,
    behavior_seed: Option<u64>,
    max_time_diff: Duration,
    handshake_timeout: Option<Duration>,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let user_snapshot = users.snapshot();
    let mut handshake_bytes_read = 0usize;
    let req = {
        let mut counting = CountingReader {
            inner: &mut reader,
            bytes_read: &mut handshake_bytes_read,
        };
        with_optional_timeout(
            handshake_timeout,
            read_aead_request(&mut counting, &user_snapshot, replay_guard, max_time_diff),
        )
        .await
    };
    let req = match req {
        Ok(req) => req,
        Err(err) => {
            if let Some(seed) = behavior_seed
                && matches!(
                    err,
                    Error::AuthenticationFailed
                        | Error::ReplayDetected
                        | Error::InvalidHeader
                        | Error::BadVersion(_)
                        | Error::UnsupportedSecurity(_)
                        | Error::UnsupportedCommand(_)
                )
            {
                let mut drainer = BehaviorSeedDrainer::new(seed);
                drainer.acknowledge(handshake_bytes_read);
                drainer.drain(&mut reader, handshake_timeout).await;
            }
            return Err(err);
        }
    };

    let (resp_key, resp_iv) = req.derive_response_keys();
    let resp_hdr = encode_aead_response_header(&resp_key, &resp_iv, req.response_header)?;

    let chunk_reader = ChunkReader::new(
        reader,
        req.security,
        req.options,
        &req.body_key,
        req.body_iv,
    )?;
    let chunk_writer = ChunkWriter::new(
        writer,
        resp_hdr,
        req.security,
        req.options,
        &resp_key,
        resp_iv,
        (&req.body_key, req.body_iv),
    )?;

    let context = SessionContext {
        peer,
        user: req.user_name,
    };

    match req.command {
        Command::Tcp => {
            let destination = req.destination.ok_or(Error::InvalidHeader)?;
            let target = dialer
                .connect_tcp_metered(&context, &destination.to_endpoint())
                .await?;
            let (target_read, target_write) = target.into_split();
            relay_tcp_with_timeouts(
                chunk_reader,
                chunk_writer,
                target_read,
                target_write,
                RelayTimeouts::default(),
            )
            .await?;
            Ok(())
        }
        Command::Udp => {
            let destination = req.destination.ok_or(Error::InvalidHeader)?;
            if destination.address.as_domain() == Some(packetaddr::SEQ_PACKET_MAGIC_ADDRESS) {
                packetaddr::relay(
                    MAX_UDP_DATAGRAM,
                    &context,
                    dialer,
                    chunk_reader,
                    chunk_writer,
                )
                .await?;
            } else {
                udp::relay_single_destination(
                    &destination,
                    MAX_UDP_DATAGRAM,
                    &context,
                    dialer,
                    chunk_reader,
                    chunk_writer,
                )
                .await?;
            }
            Ok(())
        }
        Command::Mux => {
            xudp::relay_mux(
                &context,
                dialer,
                chunk_reader,
                chunk_writer,
                MuxOptions {
                    allow_tcp: true,
                    registry: Some(xudp_registry),
                },
            )
            .await?;
            Ok(())
        }
    }
}
