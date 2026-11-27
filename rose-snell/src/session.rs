use crate::policy::UserStore;
use crate::protocol::{
    encode_error_reply, error_reply, ProtocolVersion, Request, COMMAND_CONNECT_V2, COMMAND_PING,
    COMMAND_UDP, NON_REUSABLE_EOF_CODE, NON_REUSABLE_EOF_MESSAGE, REMOTE_EOF_CODE,
    REMOTE_EOF_MESSAGE, REPLY_PONG, REPLY_TUNNEL, WAITING_DISCARD_LIMIT,
};
use crate::{Dialer, Error, Result, SessionContext};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;

pub(crate) trait InboundRecords: Send {
    fn next_record(&mut self) -> impl Future<Output = Result<Option<Vec<u8>>>> + Send;
    fn transport_ended(&self) -> bool;
    fn logical_eof(&self) -> bool;
    fn next_tunnel(&mut self);
}

pub(crate) trait OutboundRecords: Send {
    /// Writes a single discrete record (control reply, UDP datagram, or zero-chunk).
    fn send_record<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> impl Future<Output = Result<()>> + Send + 'a;
    /// Writes stream payload, splitting across records according to framing/shaping rules.
    fn send_stream<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> impl Future<Output = Result<()>> + Send + 'a;
    /// Half-closes the outbound write stream.
    fn shutdown(&mut self) -> impl Future<Output = Result<()>> + Send;
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve<R, W>(
    peer: Option<SocketAddr>,
    mut reader: R,
    mut writer: W,
    mut initial_record: Option<Vec<u8>>,
    users: &UserStore,
    dialer: &dyn Dialer,
    version: ProtocolVersion,
    max_packet: usize,
) -> Result<()>
where
    R: InboundRecords,
    W: OutboundRecords,
{
    let mut first = true;
    let mut reusable = false;
    loop {
        let record = match initial_record.take() {
            Some(record) => record,
            None => match reader.next_record().await? {
                Some(record) => record,
                None => {
                    return if !first {
                        Ok(())
                    } else {
                        Err(Error::InvalidRequest)
                    };
                }
            },
        };
        first = false;
        let (request, early) = Request::decode_prefix(&record)?;
        if request.command == COMMAND_PING {
            return writer.send_record(&[REPLY_PONG]).await;
        }
        let user = users.authenticate(&request.client_id)?;
        let context = SessionContext { peer, user };
        if request.command == COMMAND_UDP {
            if version == ProtocolVersion::V6 && !early.is_empty() {
                return Err(Error::InvalidRequest);
            }
            writer.send_record(&[REPLY_TUNNEL]).await?;
            return crate::udp::relay(
                max_packet,
                version == ProtocolVersion::V6,
                &context,
                dialer,
                reader,
                writer,
            )
            .await;
        }
        reusable |= request.command == COMMAND_CONNECT_V2;
        let destination = request.destination.ok_or(Error::InvalidRequest)?;
        let target = match dialer
            .connect_tcp(&context, &destination)
            .await
            .map_err(Error::from)
        {
            Ok(target) => target,
            Err(error) => {
                let (code, message) = error_reply(&error);
                let _ = writer.send_record(&encode_error_reply(code, message)).await;
                let _ = writer.shutdown().await;
                return Err(error);
            }
        };
        let keep_alive =
            relay_tcp(target, &mut reader, &mut writer, early, reusable, version).await?;
        if !keep_alive || !reusable || reader.transport_ended() {
            return Ok(());
        }
        // A zero-length record closes a logical stream, not the AEAD context.
        reader.next_tunnel();
    }
}

enum DownloadOutcome {
    CleanEof,
    ServerAborted,
}

async fn relay_tcp<R: InboundRecords, W: OutboundRecords>(
    target: TcpStream,
    reader: &mut R,
    writer: &mut W,
    early: &[u8],
    reusable: bool,
    version: ProtocolVersion,
) -> Result<bool> {
    let (mut target_read, mut target_write) = target.into_split();
    let aborted = {
        let upload_fut = copy_upload(reader, early, &mut target_write, reusable);
        let download_fut = copy_download(&mut target_read, writer, reusable, version);
        tokio::pin!(upload_fut);
        tokio::pin!(download_fut);

        let mut upload_done = false;
        let mut download_outcome: Option<DownloadOutcome> = None;
        let mut server_aborted = false;

        loop {
            tokio::select! {
                res = &mut upload_fut, if !upload_done => {
                    res?;
                    upload_done = true;
                    if download_outcome.is_some() {
                        break;
                    }
                }
                res = &mut download_fut, if download_outcome.is_none() => {
                    let outcome = res?;
                    if matches!(outcome, DownloadOutcome::ServerAborted) {
                        server_aborted = true;
                        break;
                    }
                    download_outcome = Some(outcome);
                    if upload_done {
                        break;
                    }
                }
            }
        }
        server_aborted
    };

    if aborted {
        return Ok(false);
    }
    Ok(reusable && reader.logical_eof() && !reader.transport_ended())
}

async fn copy_upload<R: InboundRecords>(
    reader: &mut R,
    early: &[u8],
    target_write: &mut OwnedWriteHalf,
    reusable: bool,
) -> Result<()> {
    let mut draining = false;
    let mut discarded = 0usize;

    if !early.is_empty() {
        if let Err(error) = target_write.write_all(early).await {
            if reusable {
                draining = true;
                discarded += early.len();
                if discarded >= WAITING_DISCARD_LIMIT {
                    return Err(Error::TooMuchDataAfterEnd);
                }
            } else {
                return Err(error.into());
            }
        }
    }

    while let Some(chunk) = reader.next_record().await? {
        if draining {
            discarded += chunk.len();
            if discarded >= WAITING_DISCARD_LIMIT {
                return Err(Error::TooMuchDataAfterEnd);
            }
            continue;
        }
        if let Err(error) = target_write.write_all(&chunk).await {
            if reusable {
                // Target closed or reset early; drain remaining client records
                // until the logical zero-chunk so the tunnel can still be reused.
                draining = true;
                discarded += chunk.len();
                if discarded >= WAITING_DISCARD_LIMIT {
                    return Err(Error::TooMuchDataAfterEnd);
                }
            } else {
                return Err(error.into());
            }
        }
    }

    if reusable && reader.transport_ended() && !reader.logical_eof() {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    if !draining {
        let _ = target_write.shutdown().await;
    }
    Ok(())
}

async fn copy_download<W: OutboundRecords>(
    target_read: &mut OwnedReadHalf,
    writer: &mut W,
    reusable: bool,
    version: ProtocolVersion,
) -> Result<DownloadOutcome> {
    let mut buffer = [0u8; 16 * 1024];
    let mut reply_written = false;
    loop {
        let count = target_read.read(&mut buffer).await?;
        if count == 0 {
            break;
        }
        if !reply_written {
            let mut first = Vec::with_capacity(1 + count);
            first.push(REPLY_TUNNEL);
            first.extend_from_slice(&buffer[..count]);
            writer.send_stream(&first).await?;
            reply_written = true;
        } else {
            writer.send_stream(&buffer[..count]).await?;
        }
    }
    if !reply_written {
        if reusable {
            let _ = writer
                .send_record(&encode_error_reply(REMOTE_EOF_CODE, REMOTE_EOF_MESSAGE))
                .await;
        } else if version == ProtocolVersion::V5 {
            let _ = writer
                .send_record(&encode_error_reply(
                    NON_REUSABLE_EOF_CODE,
                    NON_REUSABLE_EOF_MESSAGE,
                ))
                .await;
        }
        let _ = writer.shutdown().await;
        return Ok(DownloadOutcome::ServerAborted);
    }
    if reusable {
        writer.send_record(&[]).await?;
    } else {
        let _ = writer.shutdown().await;
    }
    Ok(DownloadOutcome::CleanEof)
}
