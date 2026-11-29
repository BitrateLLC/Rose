// SPDX-License-Identifier: GPL-3.0-or-later
// Wire format adapted from SagerNet/sing-snell, Copyright (C) 2022 nekohasekai
// <contact-sagernet@sekai.icu>, GPL-3.0-or-later. See address.go,
// snellv5/packet.go, and snellv6/packet.go at:
// https://github.com/SagerNet/sing-snell/tree/6dfe590430a8606dd314df961af87e715695eb91

use crate::session::{InboundRecords, OutboundRecords};
use crate::{Dialer, Endpoint, Error, Result, SessionContext};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

const FORWARD: u8 = 0x01;
const IPV4: u8 = 0x04;
const IPV6: u8 = 0x06;

/// Relays one datagram per record after the caller has sent the tunnel ACK.
///
/// Uses one shared unconnected `tokio::net::UdpSocket` per address family
/// (IPv4 and IPv6, bound lazily), providing Full-Cone NAT semantics and
/// zero-thread async event-driven receives.
pub(crate) async fn relay<R, W>(
    max_record: usize,
    strict_family: bool,
    context: &SessionContext,
    dialer: &dyn Dialer,
    mut reader: R,
    mut writer: W,
) -> Result<()>
where
    R: InboundRecords,
    W: OutboundRecords,
{
    let (v4_tx, mut v4_rx) = oneshot::channel::<Arc<UdpSocket>>();
    let (v6_tx, mut v6_rx) = oneshot::channel::<Arc<UdpSocket>>();

    let upload_fut = async {
        let mut v4: Option<Arc<UdpSocket>> = None;
        let mut v6: Option<Arc<UdpSocket>> = None;
        let mut v4_tx = Some(v4_tx);
        let mut v6_tx = Some(v6_tx);

        while let Some(record) = reader.next_record().await? {
            let Some((destination, data)) = parse_request(&record, max_record, strict_family)?
            else {
                continue;
            };
            let endpoint = match destination {
                Destination::Literal(addr) => Endpoint::from(addr),
                Destination::Host(host, port) => Endpoint::new(host, port),
            };
            // Resolution or policy failures drop only this datagram.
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
                if let Ok(sent) = socket.send_to(data, address).await {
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
        // Full-size buffers avoid mistaking a truncated UDP datagram for one
        // that fits a Snell record.
        let mut v4_buf = vec![0u8; 1 << 16];
        let mut v6_buf = vec![0u8; 1 << 16];
        let mut record = Vec::new();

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
                        dialer.record_udp(context, 0, *len as u64);
                    }
                    handle_recv(res, &v4_buf, max_record, &mut record, &mut writer).await?;
                }
                res = async { v6.as_ref().expect("v6 socket bound").recv_from(&mut v6_buf).await }, if v6.is_some() => {
                    if let Ok((len, _)) = &res {
                        dialer.record_udp(context, 0, *len as u64);
                    }
                    handle_recv(res, &v6_buf, max_record, &mut record, &mut writer).await?;
                }
                else => return Ok(()),
            }
        }
    };

    tokio::select! {
        res = upload_fut => res,
        res = download_fut => res,
    }
}

async fn handle_recv<W: OutboundRecords>(
    result: io::Result<(usize, SocketAddr)>,
    datagram: &[u8],
    max_record: usize,
    record: &mut Vec<u8>,
    writer: &mut W,
) -> Result<()> {
    let (length, source) = match result {
        Ok(pair) => pair,
        // Windows reports ICMP Port Unreachable as WSAECONNRESET on unconnected
        // UDP sockets; ignore it so the tunnel stays alive.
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
    record.clear();
    encode_source(source, record);
    if record.len() + length <= max_record {
        record.extend_from_slice(&datagram[..length]);
        writer.send_record(record).await?;
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum Destination<'a> {
    Literal(SocketAddr),
    Host(&'a str, u16),
}

fn parse_request(
    record: &[u8],
    max_record: usize,
    strict_family: bool,
) -> Result<Option<(Destination<'_>, &[u8])>> {
    if record.len() > max_record {
        return Err(Error::PayloadTooLarge(record.len()));
    }
    let (&command, body) = record.split_first().ok_or(Error::InvalidRequest)?;
    if command != FORWARD {
        return Err(Error::UnsupportedCommand(command));
    }
    let (&length, body) = body.split_first().ok_or(Error::InvalidRequest)?;
    let (destination, data) = if length == 0 {
        let (&family, body) = body.split_first().ok_or(Error::InvalidRequest)?;
        let (ip, body) = match family {
            IPV4 => {
                let (octets, rest) = take::<4>(body)?;
                (IpAddr::from(octets), rest)
            }
            IPV6 => {
                let (octets, rest) = take::<16>(body)?;
                (IpAddr::from(octets), rest)
            }
            _ => {
                if strict_family {
                    return Err(Error::InvalidRequest);
                }
                // snell-server v5 consumes the unknown family byte without
                // aborting the UDP tunnel.
                return Ok(None);
            }
        };
        let (port, data) = take::<2>(body)?;
        (
            Destination::Literal(SocketAddr::new(ip, u16::from_be_bytes(port))),
            data,
        )
    } else {
        let (host, body) = body
            .split_at_checked(length as usize)
            .ok_or(Error::InvalidRequest)?;
        let host = std::str::from_utf8(host).map_err(|_| Error::InvalidRequest)?;
        let (port, data) = take::<2>(body)?;
        (Destination::Host(host, u16::from_be_bytes(port)), data)
    };
    Ok(Some((destination, data)))
}

fn take<const N: usize>(input: &[u8]) -> Result<([u8; N], &[u8])> {
    let (head, tail) = input.split_at_checked(N).ok_or(Error::InvalidRequest)?;
    Ok((head.try_into().map_err(|_| Error::InvalidRequest)?, tail))
}

fn canonical_address(address: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = address {
        if let Some(ip) = v6.ip().to_ipv4_mapped() {
            return SocketAddr::new(ip.into(), v6.port());
        }
    }
    address
}

fn encode_source(address: SocketAddr, record: &mut Vec<u8>) {
    match canonical_address(address).ip() {
        IpAddr::V4(ip) => {
            record.push(IPV4);
            record.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            record.push(IPV6);
            record.extend_from_slice(&ip.octets());
        }
    }
    record.extend_from_slice(&address.port().to_be_bytes());
}

#[cfg(test)]
#[path = "../tests/unit/udp.rs"]
mod tests;
