use crate::policy::{Dialer, SessionContext};
use crate::{Destination, Error, Result};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use tokio::net::UdpSocket;

/// Async reader yielding discrete framed UDP datagrams (returning `Ok(None)` on EOF).
pub trait PacketReader: Send {
    fn read_packet(&mut self) -> impl Future<Output = Result<Option<Vec<u8>>>> + Send;
}

/// Async writer sending discrete framed UDP datagrams.
pub trait PacketWriter: Send {
    fn write_packet<'a>(
        &'a mut self,
        packet: &'a [u8],
    ) -> impl Future<Output = Result<()>> + Send + 'a;
}

/// Canonicalizes IPv4-mapped IPv6 addresses to IPv4.
pub fn canonical_address(address: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = address {
        if let Some(ip) = v6.ip().to_ipv4_mapped() {
            return SocketAddr::new(ip.into(), v6.port());
        }
    }
    address
}

/// Relays raw datagrams for a single fixed UDP destination (e.g. native VLESS
/// or VMess UDP `0x02` without `packetaddr`) using a connected Tokio `UdpSocket`.
pub async fn relay_single_destination<R, W>(
    destination: &Destination,
    max_packet: usize,
    context: &SessionContext,
    dialer: &dyn Dialer,
    mut reader: R,
    mut writer: W,
) -> Result<()>
where
    R: PacketReader,
    W: PacketWriter,
{
    let endpoint = destination.to_endpoint();
    let addresses = dialer.resolve_udp(context, &endpoint).await?;
    let target = canonical_address(
        *addresses
            .first()
            .ok_or_else(|| Error::InvalidEndpoint(destination.to_string()))?,
    );
    let bind = match target.ip() {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(target).await?;

    let upload_fut = async {
        while let Some(payload) = reader.read_packet().await? {
            if payload.len() > max_packet {
                return Err(Error::PayloadTooLarge(payload.len()));
            }
            if let Ok(sent) = socket.send(&payload).await {
                dialer.record_udp(context, sent as u64, 0);
            }
        }
        Ok::<(), Error>(())
    };

    let download_fut = async {
        let mut buf = vec![0u8; 1 << 16];
        loop {
            match socket.recv(&mut buf).await {
                Ok(len) => {
                    if len <= max_packet {
                        dialer.record_udp(context, 0, len as u64);
                        writer.write_packet(&buf[..len]).await?;
                    }
                }
                Err(err) if is_ignorable_udp_error(&err) => continue,
                Err(err) => return Err(Error::Io(err)),
            }
        }
    };

    tokio::select! {
        res = upload_fut => res,
        res = download_fut => res,
    }
}

pub(crate) fn is_ignorable_udp_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted
    )
}
