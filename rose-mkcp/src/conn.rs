use crate::segment::{Segment, DATA_SEGMENT_OVERHEAD, OPT_CLOSE};
use bytes::{Buf, Bytes};
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

const CHANNEL_CAP: usize = 128;

pub(crate) struct ConnParams {
    pub(crate) conv: u16,
    pub(crate) peer: SocketAddr,
    pub(crate) mtu: usize,
    pub(crate) tti: Duration,
    pub(crate) rcv_wnd: u32,
    pub(crate) snd_wnd: u32,
    pub(crate) idle_timeout: Duration,
}

/// Reliable bidirectional byte stream backed by an Xray-core mKCP session.
pub struct MkcpStream {
    reader: MkcpReader,
    writer: MkcpWriter,
    peer: SocketAddr,
    conv: u16,
}

pub struct MkcpReader {
    rx: mpsc::Receiver<Bytes>,
    buf: Bytes,
    eof: bool,
}

pub struct MkcpWriter {
    tx: mpsc::Sender<Bytes>,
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

impl MkcpStream {
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    pub fn conv(&self) -> u16 {
        self.conv
    }

    pub fn into_split(self) -> (MkcpReader, MkcpWriter) {
        (self.reader, self.writer)
    }
}

struct InFlightSeg {
    number: u32,
    payload: Bytes,
    transmit: u32,
    timeout_ms: u32,
}

pub(crate) fn spawn_kcp_session<F, G>(
    params: ConnParams,
    send_packet: F,
    on_close: G,
) -> (MkcpStream, mpsc::Sender<Vec<Segment>>)
where
    F: Fn(SocketAddr, Vec<u8>) + Send + Sync + 'static,
    G: FnOnce() + Send + 'static,
{
    let (seg_tx, mut seg_rx) = mpsc::channel::<Vec<Segment>>(256);
    let (app_in_tx, app_in_rx) = mpsc::channel::<Bytes>(CHANNEL_CAP);
    let (app_out_tx, mut app_out_rx) = mpsc::channel::<Bytes>(CHANNEL_CAP);

    let conv = params.conv;
    let peer = params.peer;
    let mss = params.mtu.saturating_sub(DATA_SEGMENT_OVERHEAD).max(64);

    tokio::spawn(async move {
        let start = Instant::now();
        let mut last_incoming = Instant::now();
        let mut last_ping = Instant::now();

        let mut srtt: u32 = 0;
        let mut rtt_var: u32 = 0;
        let mut rto: u32 = 100;
        let min_rto: u32 = params.tti.as_millis().max(20) as u32;

        // Receiving state
        let mut rcv_nxt: u32 = 0;
        let mut rcv_buf: BTreeMap<u32, Bytes> = BTreeMap::new();
        let mut ack_pending: Vec<(u32, u32)> = Vec::new();
        let mut peer_closed = false;

        // Sending state
        let mut snd_nxt: u32 = 0;
        let mut snd_una: u32 = 0;
        let mut rmt_wnd: u32 = params.rcv_wnd.max(32);
        let mut snd_queue: VecDeque<InFlightSeg> = VecDeque::new();
        let mut local_closed = false;

        let mut tick = tokio::time::interval(params.tti.max(Duration::from_millis(10)));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let mut pkt_buf = Vec::with_capacity(params.mtu);

        loop {
            tokio::select! {
                maybe_segs = seg_rx.recv() => {
                    let Some(segs) = maybe_segs else {
                        break;
                    };
                    last_incoming = Instant::now();
                    let now_ms = start.elapsed().as_millis() as u32;
                    for seg in segs {
                        match seg {
                            Segment::Data { opt, timestamp, number, sending_next: _, payload, .. } => {
                                if (opt & OPT_CLOSE) != 0 {
                                    peer_closed = true;
                                }
                                let offset = number.wrapping_sub(rcv_nxt);
                                if offset < params.rcv_wnd {
                                    if ack_pending.len() < (params.rcv_wnd as usize).saturating_mul(2) {
                                        ack_pending.push((number, timestamp));
                                    }
                                    rcv_buf.entry(number).or_insert(payload);
                                    while let Some(data) = rcv_buf.remove(&rcv_nxt) {
                                        rcv_nxt = rcv_nxt.wrapping_add(1);
                                        if !data.is_empty() && app_in_tx.send(data).await.is_err() {
                                            local_closed = true;
                                        }
                                    }
                                } else if rcv_nxt.wrapping_sub(number) < 0x7fff_ffff {
                                    // Duplicate old segment: still ACK it so peer advances
                                    if ack_pending.len() < (params.rcv_wnd as usize).saturating_mul(2) {
                                        ack_pending.push((number, timestamp));
                                    }
                                }
                            }
                            Segment::Ack { opt, receiving_window, receiving_next, timestamp, numbers, .. } => {
                                if (opt & OPT_CLOSE) != 0 {
                                    peer_closed = true;
                                }
                                if receiving_window.wrapping_sub(rmt_wnd) < 0x7fff_ffff {
                                    rmt_wnd = receiving_window;
                                }
                                if timestamp > 0 && now_ms.wrapping_sub(timestamp) < 0x7fff_ffff {
                                    let rtt = now_ms.wrapping_sub(timestamp);
                                    if srtt == 0 {
                                        srtt = rtt;
                                        rtt_var = rtt / 2;
                                    } else {
                                        let delta = srtt.abs_diff(rtt);
                                        rtt_var = (3 * rtt_var + delta) / 4;
                                        srtt = ((7 * srtt + rtt) / 8).max(min_rto);
                                    }
                                    rto = (srtt + (4 * rtt_var).max(min_rto)).clamp(min_rto, 10_000) * 5 / 4;
                                }
                                // Clear all segments < receiving_next
                                while let Some(front) = snd_queue.front() {
                                    if receiving_next.wrapping_sub(front.number) > 0
                                        && receiving_next.wrapping_sub(front.number) < 0x7fff_ffff
                                    {
                                        snd_queue.pop_front();
                                    } else {
                                        break;
                                    }
                                }
                                if !numbers.is_empty() {
                                    let mut max_ack = 0u32;
                                    let mut has_max = false;
                                    for num in numbers {
                                        if !has_max || num.wrapping_sub(max_ack) < 0x7fff_ffff {
                                            max_ack = num;
                                            has_max = true;
                                        }
                                        if let Some(pos) = snd_queue.iter().position(|s| s.number == num) {
                                            snd_queue.remove(pos);
                                        }
                                    }
                                    // Fast ACK acceleration for skipped segments
                                    if has_max {
                                        for seg in snd_queue.iter_mut() {
                                            if seg.transmit > 0
                                                && max_ack.wrapping_sub(seg.number) > 0
                                                && max_ack.wrapping_sub(seg.number) < 0x7fff_ffff
                                            {
                                                seg.timeout_ms = seg.timeout_ms.saturating_sub(rto / 3);
                                            }
                                        }
                                    }
                                }
                                snd_una = snd_queue.front().map_or(snd_nxt, |s| s.number);
                            }
                            Segment::Terminate { .. } => {
                                peer_closed = true;
                                break;
                            }
                            Segment::Ping { opt, .. } => {
                                if (opt & OPT_CLOSE) != 0 {
                                    peer_closed = true;
                                }
                            }
                        }
                    }

                    // Flush immediate ACKs
                    if !ack_pending.is_empty() {
                        flush_acks(
                            conv,
                            peer,
                            rcv_nxt,
                            params.rcv_wnd,
                            local_closed,
                            &mut ack_pending,
                            &mut pkt_buf,
                            &send_packet,
                        );
                    }
                    if peer_closed && rcv_buf.is_empty() && snd_queue.is_empty() {
                        break;
                    }
                }
                maybe_out = app_out_rx.recv(), if !local_closed && (snd_queue.len() as u32) < params.snd_wnd => {
                    match maybe_out {
                        None => {
                            local_closed = true;
                        }
                        Some(chunk) if chunk.is_empty() => {
                            local_closed = true;
                        }
                        Some(mut chunk) => {
                            while !chunk.is_empty() {
                                let take = chunk.len().min(mss);
                                let part = chunk.split_to(take);
                                let number = snd_nxt;
                                snd_nxt = snd_nxt.wrapping_add(1);
                                snd_queue.push_back(InFlightSeg {
                                    number,
                                    payload: part,
                                    transmit: 0,
                                    timeout_ms: 0,
                                });
                            }
                            // Flush immediately for low latency
                            let now_ms = start.elapsed().as_millis() as u32;
                            flush_data(
                                conv,
                                peer,
                                now_ms,
                                rto,
                                snd_una,
                                rmt_wnd,
                                local_closed,
                                params.mtu,
                                &mut snd_queue,
                                &mut pkt_buf,
                                &send_packet,
                            );
                        }
                    }
                }
                _ = tick.tick() => {
                    let now = Instant::now();
                    if now.saturating_duration_since(last_incoming) >= params.idle_timeout {
                        break;
                    }
                    let now_ms = start.elapsed().as_millis() as u32;

                    if !ack_pending.is_empty() {
                        flush_acks(
                            conv,
                            peer,
                            rcv_nxt,
                            params.rcv_wnd,
                            local_closed,
                            &mut ack_pending,
                            &mut pkt_buf,
                            &send_packet,
                        );
                    }

                    flush_data(
                        conv,
                        peer,
                        now_ms,
                        rto,
                        snd_una,
                        rmt_wnd,
                        local_closed,
                        params.mtu,
                        &mut snd_queue,
                        &mut pkt_buf,
                        &send_packet,
                    );

                    if local_closed && snd_queue.is_empty() {
                        pkt_buf.clear();
                        Segment::Terminate {
                            conv,
                            opt: OPT_CLOSE,
                            sending_next: snd_una,
                            receiving_next: rcv_nxt,
                            peer_rto: rto,
                        }
                        .encode(&mut pkt_buf);
                        send_packet(peer, pkt_buf.clone());
                        break;
                    }

                    if now.saturating_duration_since(last_ping) >= Duration::from_secs(5) {
                        last_ping = now;
                        pkt_buf.clear();
                        Segment::Ping {
                            conv,
                            opt: if local_closed { OPT_CLOSE } else { 0 },
                            sending_next: snd_una,
                            receiving_next: rcv_nxt,
                            peer_rto: rto,
                        }
                        .encode(&mut pkt_buf);
                        send_packet(peer, pkt_buf.clone());
                    }
                }
            }
        }
        on_close();
    });

    let stream = MkcpStream {
        reader: MkcpReader {
            rx: app_in_rx,
            buf: Bytes::new(),
            eof: false,
        },
        writer: MkcpWriter {
            tx: app_out_tx,
            reserve: None,
            shutdown_sent: false,
        },
        peer,
        conv,
    };
    (stream, seg_tx)
}

#[allow(clippy::too_many_arguments)]
fn flush_acks<F: Fn(SocketAddr, Vec<u8>)>(
    conv: u16,
    peer: SocketAddr,
    rcv_nxt: u32,
    rcv_wnd: u32,
    local_closed: bool,
    ack_pending: &mut Vec<(u32, u32)>,
    pkt_buf: &mut Vec<u8>,
    send_packet: &F,
) {
    let opt = if local_closed { OPT_CLOSE } else { 0 };
    for chunk in ack_pending.chunks(100) {
        let mut latest_ts = 0u32;
        let mut numbers = Vec::with_capacity(chunk.len());
        for &(num, ts) in chunk {
            numbers.push(num);
            if ts.wrapping_sub(latest_ts) < 0x7fff_ffff {
                latest_ts = ts;
            }
        }
        pkt_buf.clear();
        Segment::Ack {
            conv,
            opt,
            receiving_window: rcv_nxt.wrapping_add(rcv_wnd),
            receiving_next: rcv_nxt,
            timestamp: latest_ts,
            numbers,
        }
        .encode(pkt_buf);
        send_packet(peer, pkt_buf.clone());
    }
    ack_pending.clear();
}

#[allow(clippy::too_many_arguments)]
fn flush_data<F: Fn(SocketAddr, Vec<u8>)>(
    conv: u16,
    peer: SocketAddr,
    now_ms: u32,
    rto: u32,
    snd_una: u32,
    rmt_wnd: u32,
    local_closed: bool,
    mtu: usize,
    snd_queue: &mut VecDeque<InFlightSeg>,
    pkt_buf: &mut Vec<u8>,
    send_packet: &F,
) {
    let opt = if local_closed { OPT_CLOSE } else { 0 };
    pkt_buf.clear();
    for seg in snd_queue.iter_mut() {
        if seg.number.wrapping_sub(rmt_wnd) < 0x7fff_ffff {
            break;
        }
        let due = seg.transmit == 0 || now_ms.wrapping_sub(seg.timeout_ms) < 0x7fff_ffff;
        if !due {
            continue;
        }
        let seg_size = DATA_SEGMENT_OVERHEAD + seg.payload.len();
        if !pkt_buf.is_empty() && pkt_buf.len() + seg_size > mtu {
            send_packet(peer, pkt_buf.clone());
            pkt_buf.clear();
        }
        seg.transmit = seg.transmit.saturating_add(1);
        seg.timeout_ms = now_ms.wrapping_add(rto);
        Segment::Data {
            conv,
            opt,
            timestamp: now_ms,
            number: seg.number,
            sending_next: snd_una,
            payload: seg.payload.clone(),
        }
        .encode(pkt_buf);
    }
    if !pkt_buf.is_empty() {
        send_packet(peer, pkt_buf.clone());
        pkt_buf.clear();
    }
}

impl AsyncRead for MkcpReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.buf.is_empty() {
            let take = self.buf.len().min(buf.remaining());
            buf.put_slice(&self.buf[..take]);
            self.buf.advance(take);
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(bytes)) => {
                let take = bytes.len().min(buf.remaining());
                buf.put_slice(&bytes[..take]);
                if take < bytes.len() {
                    self.buf = bytes.slice(take..);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for MkcpWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.shutdown_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mkcp writer shut down",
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
                        "mkcp session closed",
                    )));
                }
            }
        }
        match self.tx.clone().try_reserve_owned() {
            Ok(permit) => {
                permit.send(Bytes::copy_from_slice(buf));
                Poll::Ready(Ok(buf.len()))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mkcp session closed",
            ))),
            Err(mpsc::error::TrySendError::Full(_)) => {
                let mut fut = Box::pin(self.tx.clone().reserve_owned());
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
                        "mkcp session closed",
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
        match self.tx.clone().try_reserve_owned() {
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
                let mut fut = Box::pin(self.tx.clone().reserve_owned());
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

impl AsyncRead for MkcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for MkcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}
