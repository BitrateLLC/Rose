// SPDX-License-Identifier: GPL-3.0-or-later
// Wire format adapted from SagerNet/sing-snell, Copyright (C) 2022 nekohasekai
// <contact-sagernet@sekai.icu>, GPL-3.0-or-later. See address.go,
// snellv5/packet.go, and snellv6/packet.go at:
// https://github.com/SagerNet/sing-snell/tree/6dfe590430a8606dd314df961af87e715695eb91

use crate::session::{InboundRecords, OutboundRecords};
use crate::{Dialer, Endpoint, Error, Result, SessionContext};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, Mutex};
use tokio::task::JoinSet;

const FORWARD: u8 = 0x01;
const IPV4: u8 = 0x04;
const IPV6: u8 = 0x06;

const MAX_INFLIGHT_DNS_DISPATCH: usize = 64;
const DNS_RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
const UDP_TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

struct SharedUdpSockets {
    closed: bool,
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
    v4_tx: Option<oneshot::Sender<Arc<UdpSocket>>>,
    v6_tx: Option<oneshot::Sender<Arc<UdpSocket>>>,
}

impl SharedUdpSockets {
    async fn get_or_bind(&mut self, is_v4: bool) -> Option<Arc<UdpSocket>> {
        if self.closed {
            return None;
        }
        let (slot, tx, bind) = if is_v4 {
            (&mut self.v4, &mut self.v4_tx, "0.0.0.0:0")
        } else {
            (&mut self.v6, &mut self.v6_tx, "[::]:0")
        };
        if let Some(existing) = slot.as_ref() {
            return Some(Arc::clone(existing));
        }
        let created = Arc::new(UdpSocket::bind(bind).await.ok()?);
        if let Some(sender) = tx.take() {
            let _ = sender.send(Arc::clone(&created));
        }
        *slot = Some(Arc::clone(&created));
        Some(created)
    }

    fn close(&mut self) {
        self.closed = true;
        self.v4 = None;
        self.v6 = None;
        self.v4_tx = None;
        self.v6_tx = None;
    }
}

async fn send_to_addresses(
    sockets: &Arc<Mutex<SharedUdpSockets>>,
    dialer: &dyn Dialer,
    context: &SessionContext,
    addresses: Vec<SocketAddr>,
    payload: &[u8],
) {
    for address in addresses.into_iter().map(canonical_address) {
        let socket = {
            let mut guard = sockets.lock().await;
            guard.get_or_bind(address.is_ipv4()).await
        };
        let Some(socket) = socket else {
            continue;
        };
        if let Ok(sent) = socket.send_to(payload, address).await {
            rose_core::wait_udp_rate_limit(dialer.record_udp(context, sent as u64, 0)).await;
            break;
        }
    }
}

/// Relays one datagram per record after the caller has sent the tunnel ACK.
///
/// Uses one shared unconnected `tokio::net::UdpSocket` per address family
/// (IPv4 and IPv6, bound lazily), non-blocking bounded DNS dispatch so a slow
/// domain lookup never stalls the tunnel, and idle timeout reclamation.
pub(crate) async fn relay<R, W>(
    max_record: usize,
    strict_family: bool,
    context: &SessionContext,
    dialer: Arc<dyn Dialer>,
    mut reader: R,
    mut writer: W,
) -> Result<()>
where
    R: InboundRecords,
    W: OutboundRecords,
{
    let (v4_tx, mut v4_rx) = oneshot::channel::<Arc<UdpSocket>>();
    let (v6_tx, mut v6_rx) = oneshot::channel::<Arc<UdpSocket>>();
    let sockets = Arc::new(Mutex::new(SharedUdpSockets {
        closed: false,
        v4: None,
        v6: None,
        v4_tx: Some(v4_tx),
        v6_tx: Some(v6_tx),
    }));
    let epoch = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let mut dns_tasks: JoinSet<()> = JoinSet::new();

    let upload_sockets = Arc::clone(&sockets);
    let upload_dialer = Arc::clone(&dialer);
    let upload_activity = Arc::clone(&last_activity_ms);
    let result = {
        let upload_fut = async {
            while let Some(record) = reader.next_record().await? {
                upload_activity.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
                let Some((destination, data)) = parse_request(&record, max_record, strict_family)?
                else {
                    continue;
                };
                match destination {
                    Destination::Literal(addr) => {
                        let endpoint = Endpoint::from(addr);
                        // Policy/ACL evaluation on literal IP is instant (no DNS).
                        let Ok(addresses) = upload_dialer.resolve_udp(context, &endpoint).await
                        else {
                            continue;
                        };
                        send_to_addresses(
                            &upload_sockets,
                            upload_dialer.as_ref(),
                            context,
                            addresses,
                            data,
                        )
                        .await;
                    }
                    Destination::Host(host, port) => {
                        // Reap completed DNS dispatch tasks and bound concurrent lookups.
                        while dns_tasks.try_join_next().is_some() {}
                        if dns_tasks.len() >= MAX_INFLIGHT_DNS_DISPATCH {
                            continue;
                        }
                        let endpoint = Endpoint::new(host, port);
                        let payload = data.to_vec();
                        let sock_ref = Arc::clone(&upload_sockets);
                        let dialer_ref = Arc::clone(&upload_dialer);
                        let ctx_owned = context.clone();
                        let activity_ref = Arc::clone(&upload_activity);
                        dns_tasks.spawn(async move {
                            let Ok(Ok(addresses)) = tokio::time::timeout(
                                DNS_RESOLVE_TIMEOUT,
                                dialer_ref.resolve_udp(&ctx_owned, &endpoint),
                            )
                            .await
                            else {
                                return;
                            };
                            activity_ref
                                .store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
                            send_to_addresses(
                                &sock_ref,
                                dialer_ref.as_ref(),
                                &ctx_owned,
                                addresses,
                                &payload,
                            )
                            .await;
                        });
                    }
                }
            }
            // On clean upload EOF, let bounded in-flight DNS dispatches finish sending
            // instead of aborting them prematurely.
            while dns_tasks.join_next().await.is_some() {}
            // Nothing was ever sent, so no reply can arrive: skip the grace period.
            {
                let guard = upload_sockets.lock().await;
                if guard.v4.is_none() && guard.v6.is_none() {
                    return Ok(());
                }
            }
            // Then keep relaying late replies until the downlink has been idle for the
            // grace period (Xray `downlinkOnly`), rather than cutting them off at once.
            upload_activity.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
            loop {
                let now_ms = epoch.elapsed().as_millis() as u64;
                let idle = Duration::from_millis(
                    now_ms.saturating_sub(upload_activity.load(Ordering::Relaxed)),
                );
                if idle >= rose_core::udp::UDP_DOWNLINK_GRACE {
                    break;
                }
                tokio::time::sleep(rose_core::udp::UDP_DOWNLINK_GRACE - idle).await;
            }
            Ok::<(), Error>(())
        };

        let download_dialer = Arc::clone(&dialer);
        let download_activity = Arc::clone(&last_activity_ms);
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
            let mut idle_tick = tokio::time::interval(Duration::from_secs(15));
            idle_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    _ = idle_tick.tick() => {
                        let now_ms = epoch.elapsed().as_millis() as u64;
                        let last_ms = download_activity.load(Ordering::Relaxed);
                        if Duration::from_millis(now_ms.saturating_sub(last_ms)) >= UDP_TUNNEL_IDLE_TIMEOUT {
                            return Ok(());
                        }
                    }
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
                            download_activity.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
                            rose_core::wait_udp_rate_limit(download_dialer.record_udp(context, 0, *len as u64)).await;
                        }
                        handle_recv(res, &v4_buf, max_record, &mut record, &mut writer).await?;
                    }
                    res = async { v6.as_ref().expect("v6 socket bound").recv_from(&mut v6_buf).await }, if v6.is_some() => {
                        if let Ok((len, _)) = &res {
                            download_activity.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
                            rose_core::wait_udp_rate_limit(download_dialer.record_udp(context, 0, *len as u64)).await;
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
    };

    // Deterministically close shared sockets and abort+join any remaining DNS tasks
    // before returning so no post-close bind/send can outlive the tunnel or connection permit.
    sockets.lock().await.close();
    dns_tasks.shutdown().await;
    result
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
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::NetworkUnreachable
                    | io::ErrorKind::HostUnreachable
                    | io::ErrorKind::Interrupted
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
    if let SocketAddr::V6(v6) = address
        && let Some(ip) = v6.ip().to_ipv4_mapped()
    {
        return SocketAddr::new(ip.into(), v6.port());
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
