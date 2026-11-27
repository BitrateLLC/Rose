use crate::chunk::{ChunkReader, ChunkWriter};
use crate::protocol::{encode_aead_response_header, read_aead_request, Command, ReplayGuard};
use crate::server::UserStore;
use crate::{Dialer, Error, Result, SessionContext};
use rose_core::{packetaddr, udp, with_optional_timeout, xudp};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_UDP_DATAGRAM: usize = 16 * 1024;

pub(crate) async fn serve<R, W>(
    peer: Option<SocketAddr>,
    mut reader: R,
    writer: W,
    users: &UserStore,
    replay_guard: &ReplayGuard,
    dialer: &dyn Dialer,
    max_time_diff: Duration,
    handshake_timeout: Option<Duration>,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let user_snapshot = users.snapshot();
    let req = with_optional_timeout(
        handshake_timeout,
        read_aead_request(&mut reader, &user_snapshot, replay_guard, max_time_diff),
    )
    .await?;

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
    )?;

    let context = SessionContext {
        peer,
        user: req.user_name,
    };

    match req.command {
        Command::Tcp => {
            let destination = req.destination.ok_or(Error::InvalidHeader)?;
            let target = dialer
                .connect_tcp(&context, &destination.to_endpoint())
                .await?;
            relay_tcp(chunk_reader, chunk_writer, target).await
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
            xudp::relay(&context, dialer, chunk_reader, chunk_writer).await?;
            Ok(())
        }
    }
}

async fn relay_tcp<R, W>(
    mut reader: ChunkReader<R>,
    mut writer: ChunkWriter<W>,
    target: TcpStream,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (mut target_read, mut target_write) = target.into_split();

    let upload_fut = async {
        tokio::io::copy(&mut reader, &mut target_write).await?;
        let _ = target_write.shutdown().await;
        Ok::<(), Error>(())
    };

    let download_fut = async {
        tokio::io::copy(&mut target_read, &mut writer).await?;
        writer.finish().await?;
        let _ = writer.shutdown().await;
        Ok::<(), Error>(())
    };

    let (up_res, down_res) = tokio::join!(upload_fut, download_fut);
    down_res?;
    up_res?;
    Ok(())
}
