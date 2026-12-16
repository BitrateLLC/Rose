use crate::policy::{Dialer, SessionContext};
use crate::udp::{canonical_address, is_ignorable_udp_error, PacketReader, PacketWriter};
use crate::{Endpoint, Error, Result};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

#[cfg(test)]
#[path = "../tests/unit/packetaddr.rs"]
mod tests;

/// Magic domain sent by V2Ray 5+ and sing-box clients when `packet_encoding = "packetaddr"`.
pub const SEQ_PACKET_MAGIC_ADDRESS: &str = "sp.packet-addr.v2fly.arpa";

pub const ADDR_TYPE_IPV4: u8 = 0x01;
pub const ADDR_TYPE_IPV6: u8 = 0x02;

/// Decodes one `packetaddr` datagram (`ATYP + IP + Port(2B BE) + Payload`).
pub fn decode_packet(datagram: &[u8]) -> Result<(SocketAddr, &[u8])> {
    let (&addr_type, rest) = datagram.split_first().ok_or(Error::InvalidPacketAddr)?;
    match addr_type {
        ADDR_TYPE_IPV4 => {
            if rest.len() < 6 {
                return Err(Error::InvalidPacketAddr);
            }
            let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            Ok((SocketAddr::new(IpAddr::V4(ip), port), &rest[6..]))
        }
        ADDR_TYPE_IPV6 => {
            if rest.len() < 18 {
                return Err(Error::InvalidPacketAddr);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rest[..16]);
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            Ok((
                SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port),
                &rest[18..],
            ))
        }
        other => Err(Error::InvalidAddressType(other)),
    }
}

/// Encodes one `packetaddr` datagram (`ATYP + IP + Port(2B BE) + Payload`) into `out`.
pub fn encode_packet(address: SocketAddr, payload: &[u8], out: &mut Vec<u8>) {
    let address = canonical_address(address);
    match address.ip() {
        IpAddr::V4(ip) => {
            out.reserve(1 + 4 + 2 + payload.len());
            out.push(ADDR_TYPE_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.reserve(1 + 16 + 2 + payload.len());
            out.push(ADDR_TYPE_IPV6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&address.port().to_be_bytes());
    out.extend_from_slice(payload);
}

/// Relays `packetaddr`-encoded UDP packets using one lazily bound shared
/// unconnected Tokio `UdpSocket` per address family (Full-Cone NAT).
pub async fn relay<R, W>(
    max_packet: usize,
    context: &SessionContext,
    dialer: &dyn Dialer,
    reader: R,
    writer: W,
) -> Result<()>
where
    R: PacketReader,
    W: PacketWriter,
{
    relay_with(
        max_packet,
        context,
        dialer,
        reader,
        writer,
        decode_packet_endpoint,
        encode_packet,
    )
    .await
}

fn decode_packet_endpoint(datagram: &[u8]) -> Result<(Endpoint, &[u8])> {
    decode_packet(datagram).map(|(address, payload)| (Endpoint::from(address), payload))
}

/// Splits one framed datagram into its destination and payload.
pub(crate) type DecodeDatagram = fn(&[u8]) -> Result<(Endpoint, &[u8])>;
/// Frames one reply from `source` into `out`.
pub(crate) type EncodeDatagram = fn(SocketAddr, &[u8], &mut Vec<u8>);

/// [`relay`] for any datagram framing that carries a destination per packet.
pub(crate) async fn relay_with<R, W>(
    max_packet: usize,
    context: &SessionContext,
    dialer: &dyn Dialer,
    mut reader: R,
    mut writer: W,
    decode: DecodeDatagram,
    encode: EncodeDatagram,
) -> Result<()>
where
    R: PacketReader,
    W: PacketWriter,
{
    let (v4_tx, mut v4_rx) = oneshot::channel::<Arc<UdpSocket>>();
    let (v6_tx, mut v6_rx) = oneshot::channel::<Arc<UdpSocket>>();

    let timer = crate::udp::UdpSessionTimer::default();
    let upload_fut = async {
        let mut v4: Option<Arc<UdpSocket>> = None;
        let mut v6: Option<Arc<UdpSocket>> = None;
        let mut v4_tx = Some(v4_tx);
        let mut v6_tx = Some(v6_tx);

        while let Some(datagram) = reader.read_packet().await? {
            if datagram.len() > max_packet {
                return Err(Error::PayloadTooLarge(datagram.len()));
            }
            let (endpoint, payload) = decode(&datagram)?;
            timer.touch();
            // Policy or resolution failures drop only this datagram.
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
                if let Ok(sent) = socket.send_to(payload, address).await {
                    crate::wait_udp_rate_limit(dialer.record_udp(context, sent as u64, 0)).await;
                    break;
                }
            }
        }
        // Keep relaying late replies; `timer` ends the session. Dropping the socket
        // senders lets the downlink finish at once if no socket was ever bound.
        drop((v4_tx, v6_tx));
        timer.finish_uplink();
        std::future::pending::<()>().await;
        Ok::<(), Error>(())
    };

    let download_fut = async {
        let mut v4: Option<Arc<UdpSocket>> = None;
        let mut v6: Option<Arc<UdpSocket>> = None;
        let mut v4_open = true;
        let mut v6_open = true;
        let mut v4_buf = vec![0u8; 1 << 16];
        let mut v6_buf = vec![0u8; 1 << 16];
        let mut encoded = Vec::new();

        loop {
            tokio::select! {
                res = &mut v4_rx, if v4.is_none() && v4_open => {
                    match res {
                        Ok(sock) => v4 = Some(sock),
                        Err(_) => v4_open = false,
                    }
                }
                res = &mut v6_rx, if v6.is_none() && v6_open => {
                    match res {
                        Ok(sock) => v6 = Some(sock),
                        Err(_) => v6_open = false,
                    }
                }
                res = async { v4.as_ref().expect("v4 socket bound").recv_from(&mut v4_buf).await }, if v4.is_some() => {
                    if let Ok((len, _)) = &res {
                        timer.touch();
                        crate::wait_udp_rate_limit(dialer.record_udp(context, 0, *len as u64)).await;
                    }
                    handle_recv(res, &v4_buf, max_packet, encode, &mut encoded, &mut writer).await?;
                }
                res = async { v6.as_ref().expect("v6 socket bound").recv_from(&mut v6_buf).await }, if v6.is_some() => {
                    if let Ok((len, _)) = &res {
                        timer.touch();
                        crate::wait_udp_rate_limit(dialer.record_udp(context, 0, *len as u64)).await;
                    }
                    handle_recv(res, &v6_buf, max_packet, encode, &mut encoded, &mut writer).await?;
                }
                else => return Ok(()),
            }
        }
    };

    tokio::select! {
        res = upload_fut => res,
        res = download_fut => res,
        () = timer.expired() => Ok(()),
    }
}

async fn handle_recv<W: PacketWriter>(
    result: io::Result<(usize, SocketAddr)>,
    datagram: &[u8],
    max_packet: usize,
    encode: EncodeDatagram,
    encoded: &mut Vec<u8>,
    writer: &mut W,
) -> Result<()> {
    let (len, source) = match result {
        Ok(pair) => pair,
        Err(err) if is_ignorable_udp_error(&err) => return Ok(()),
        Err(err) => return Err(Error::Io(err)),
    };
    encoded.clear();
    encode(source, &datagram[..len], encoded);
    if encoded.len() <= max_packet {
        writer.write_packet(encoded).await?;
    }
    Ok(())
}
