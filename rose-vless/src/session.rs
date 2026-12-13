use crate::protocol::{read_request, Command, ResponseWriter, UdpPacketReader};
use crate::server::UserStore;
use crate::vision::{VisionReader, VisionState, VisionWriter, FLOW_VISION};
use crate::{Dialer, Error, Result, SessionContext};
use rose_core::tls::{DirectAsyncRead, DirectAsyncWrite};
use rose_core::xudp::{self, MuxOptions, XudpRegistry};
use rose_core::{
    packetaddr, relay_tcp_with_splice, relay_tcp_with_timeouts, udp, with_optional_timeout,
    Destination, RelayTimeouts, SpliceSink, SpliceSource,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};

/// Serves a plain (non-TLS or externally wrapped) async VLESS session.
pub(crate) async fn serve_plain<R, W>(
    peer: Option<SocketAddr>,
    mut reader: R,
    writer: W,
    users: &UserStore,
    dialer: &dyn Dialer,
    xudp_registry: Arc<XudpRegistry>,
    handshake_timeout: Option<Duration>,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let request = with_optional_timeout(handshake_timeout, read_request(&mut reader)).await?;
    let user = users.authenticate(&request.uuid)?;

    validate_flow(request.command, &user.flow, &request.addons.flow)?;
    if request.addons.flow == FLOW_VISION
        || (request.command == Command::Tcp && user.flow == FLOW_VISION)
    {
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
            let (target_read, target_write) = target.into_split();
            relay_tcp_with_timeouts(
                reader,
                response,
                target_read,
                target_write,
                RelayTimeouts::default(),
            )
            .await?;
            Ok(())
        }
        Command::Udp => {
            let destination = request.destination.ok_or(Error::InvalidRequest)?;
            serve_udp(&destination, &context, dialer, reader, response).await
        }
        Command::Mux => {
            xudp::relay_mux(
                &context,
                dialer,
                reader,
                response,
                MuxOptions {
                    allow_tcp: user.flow != FLOW_VISION,
                    registry: Some(xudp_registry),
                },
            )
            .await?;
            Ok(())
        }
    }
}

/// Serves an async TLS 1.3 / REALITY VLESS session with full `xtls-rprx-vision`
/// padding and raw-socket direct-copy support (including Vision-wrapped Mux/XUDP).
pub(crate) async fn serve_tls<R, W>(
    peer: Option<SocketAddr>,
    mut reader: R,
    writer: W,
    users: &UserStore,
    dialer: &dyn Dialer,
    xudp_registry: Arc<XudpRegistry>,
    handshake_timeout: Option<Duration>,
) -> Result<()>
where
    R: DirectAsyncRead + SpliceSource,
    W: DirectAsyncWrite + SpliceSink,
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
            let (target_read, target_write) = target.into_split();
            if user.flow == FLOW_VISION {
                let state = VisionState::new(user.uuid);
                let vision_reader = VisionReader::new(reader, Arc::clone(&state));
                let vision_writer = VisionWriter::new(response, state);
                // Once both sides reach direct copy, each direction moves to splice(2).
                relay_tcp_with_splice(
                    vision_reader,
                    vision_writer,
                    target_read,
                    target_write,
                    RelayTimeouts::default(),
                )
                .await?;
            } else {
                relay_tcp_with_timeouts(
                    reader,
                    response,
                    target_read,
                    target_write,
                    RelayTimeouts::default(),
                )
                .await?;
            }
            Ok(())
        }
        Command::Udp => {
            let destination = request.destination.ok_or(Error::InvalidRequest)?;
            serve_udp(&destination, &context, dialer, reader, response).await
        }
        Command::Mux => {
            let options = MuxOptions {
                allow_tcp: user.flow != FLOW_VISION,
                registry: Some(xudp_registry),
            };
            if request.addons.flow == FLOW_VISION {
                let state = VisionState::new(user.uuid);
                let vision_reader =
                    VisionReader::new_with_direct(reader, Arc::clone(&state), false);
                let vision_writer = VisionWriter::new_with_direct(response, state, false);
                xudp::relay_mux(&context, dialer, vision_reader, vision_writer, options).await?;
            } else {
                xudp::relay_mux(&context, dialer, reader, response, options).await?;
            }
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
        Command::Udp => {
            // Xray-core / sing-box reject Vision flow on raw UDP; clients use Mux/XUDP instead.
            if !actual.is_empty() {
                return Err(Error::FlowMismatch {
                    expected: String::new(),
                    actual: actual.to_owned(),
                });
            }
        }
        Command::Mux => {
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
