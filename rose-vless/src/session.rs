use crate::protocol::{read_request, Command, ResponseWriter, UdpPacketReader};
use crate::server::UserStore;
use crate::vision::{VisionReader, VisionState, VisionWriter, FLOW_VISION};
use crate::{Dialer, Error, Result, SessionContext};
use rose_core::tls::{DirectAsyncRead, DirectAsyncWrite};
use rose_core::{packetaddr, udp, with_optional_timeout, xudp, Destination};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Serves a plain (non-TLS or externally wrapped) async VLESS session.
pub(crate) async fn serve_plain<R, W>(
    peer: Option<SocketAddr>,
    mut reader: R,
    writer: W,
    users: &UserStore,
    dialer: &dyn Dialer,
    handshake_timeout: Option<Duration>,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let request = with_optional_timeout(handshake_timeout, read_request(&mut reader)).await?;
    let user = users.authenticate(&request.uuid)?;

    validate_flow(request.command, &user.flow, &request.addons.flow)?;
    if request.command == Command::Tcp && user.flow == FLOW_VISION {
        return Err(Error::VisionRequiresTls);
    }

    let context = SessionContext {
        peer,
        user: user.name,
    };
    let response = ResponseWriter::new(writer);

    match request.command {
        Command::Tcp => {
            let destination = request.destination.ok_or(Error::InvalidRequest)?;
            let target = dialer
                .connect_tcp_metered(&context, &destination.to_endpoint())
                .await?;
            relay_tcp_plain(reader, response, target).await
        }
        Command::Udp => {
            let destination = request.destination.ok_or(Error::InvalidRequest)?;
            serve_udp(&destination, &context, dialer, reader, response).await
        }
        Command::Mux => {
            xudp::relay(&context, dialer, reader, response).await?;
            Ok(())
        }
    }
}

/// Serves an async TLS 1.3 / REALITY VLESS session with full `xtls-rprx-vision`
/// padding and raw-socket direct-copy support.
pub(crate) async fn serve_tls<R, W>(
    peer: Option<SocketAddr>,
    mut reader: R,
    writer: W,
    users: &UserStore,
    dialer: &dyn Dialer,
    handshake_timeout: Option<Duration>,
) -> Result<()>
where
    R: DirectAsyncRead,
    W: DirectAsyncWrite,
{
    let request = with_optional_timeout(handshake_timeout, read_request(&mut reader)).await?;
    let user = users.authenticate(&request.uuid)?;

    validate_flow(request.command, &user.flow, &request.addons.flow)?;

    let context = SessionContext {
        peer,
        user: user.name,
    };
    let response = ResponseWriter::new(writer);

    match request.command {
        Command::Tcp => {
            let destination = request.destination.ok_or(Error::InvalidRequest)?;
            let target = dialer
                .connect_tcp_metered(&context, &destination.to_endpoint())
                .await?;
            if user.flow == FLOW_VISION {
                let state = VisionState::new(user.uuid);
                let vision_reader = VisionReader::new(reader, Arc::clone(&state));
                let vision_writer = VisionWriter::new(response, state);
                relay_tcp_vision(vision_reader, vision_writer, target).await
            } else {
                relay_tcp_plain(reader, response, target).await
            }
        }
        Command::Udp => {
            let destination = request.destination.ok_or(Error::InvalidRequest)?;
            serve_udp(&destination, &context, dialer, reader, response).await
        }
        Command::Mux => {
            xudp::relay(&context, dialer, reader, response).await?;
            Ok(())
        }
    }
}

fn validate_flow(command: Command, expected: &str, actual: &str) -> Result<()> {
    match command {
        Command::Tcp => {
            if actual != expected {
                return Err(Error::FlowMismatch {
                    expected: expected.to_owned(),
                    actual: actual.to_owned(),
                });
            }
        }
        Command::Udp | Command::Mux => {
            if !actual.is_empty() && actual != expected {
                return Err(Error::FlowMismatch {
                    expected: expected.to_owned(),
                    actual: actual.to_owned(),
                });
            }
        }
    }
    Ok(())
}

async fn serve_udp<R, W>(
    destination: &Destination,
    context: &SessionContext,
    dialer: &dyn Dialer,
    reader: R,
    response: ResponseWriter<W>,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let pkt_reader = UdpPacketReader::new(reader);
    if destination.address.as_domain() == Some(packetaddr::SEQ_PACKET_MAGIC_ADDRESS) {
        packetaddr::relay(u16::MAX as usize, context, dialer, pkt_reader, response).await?;
    } else {
        udp::relay_single_destination(
            destination,
            u16::MAX as usize,
            context,
            dialer,
            pkt_reader,
            response,
        )
        .await?;
    }
    Ok(())
}

async fn relay_tcp_plain<R, W>(
    mut reader: R,
    mut response: ResponseWriter<W>,
    target: rose_core::MeteredTcpStream,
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
        tokio::io::copy(&mut target_read, &mut response).await?;
        response.ensure_header_written().await?;
        response.flush().await?;
        let _ = response.shutdown().await;
        Ok::<(), Error>(())
    };

    let (up_res, down_res) = tokio::join!(upload_fut, download_fut);
    down_res?;
    up_res?;
    Ok(())
}

async fn relay_tcp_vision<R, W>(
    mut reader: VisionReader<R>,
    mut writer: VisionWriter<ResponseWriter<W>>,
    target: rose_core::MeteredTcpStream,
) -> Result<()>
where
    R: DirectAsyncRead,
    W: DirectAsyncWrite,
{
    let (mut target_read, mut target_write) = target.into_split();

    let upload_fut = async {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            target_write.write_all(&buf[..n]).await?;
        }
        let _ = target_write.shutdown().await;
        Ok::<(), Error>(())
    };

    let download_fut = async {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = target_read.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n]).await?;
        }
        writer.inner_mut().ensure_header_written().await?;
        let _ = writer.shutdown().await;
        Ok::<(), Error>(())
    };

    let (up_res, down_res) = tokio::join!(upload_fut, download_fut);
    down_res?;
    up_res?;
    Ok(())
}
