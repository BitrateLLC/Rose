use crate::segment::{Segment, ACK_NUMBER_LIMIT, DATA_SEGMENT_OVERHEAD, OPT_CLOSE};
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
const INITIAL_REMOTE_WINDOW: u32 = 32;
const MAX_RTT_SAMPLE_MS: u64 = 10_000;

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

/// In-flight `Sender::reserve_owned` future parked across `poll_write` calls.
type ReserveFuture = Pin<
    Box<
        dyn Future<Output = std::result::Result<mpsc::OwnedPermit<Bytes>, mpsc::error::SendError<()>>>
            + Send,
    >,
>;

pub struct MkcpWriter {
    tx: Option<mpsc::Sender<Bytes>>,
    max_write_chunk: usize,
    reserve: Option<ReserveFuture>,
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

pub(crate) fn spawn_kcp_session<F, Fut, G>(
    params: ConnParams,
    send_packet: F,
    on_close: G,
) -> (MkcpStream, mpsc::Sender<Vec<Segment>>)
where
    F: Fn(SocketAddr, Vec<u8>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
    G: FnOnce() + Send + 'static,
{
    let (seg_tx, mut seg_rx) = mpsc::channel::<Vec<Segment>>(256);
    let (app_in_tx_raw, app_in_rx) = mpsc::channel::<Bytes>(CHANNEL_CAP);
    let (app_out_tx, mut app_out_rx) = mpsc::channel::<Bytes>(CHANNEL_CAP);

    let conv = params.conv;
    let peer = params.peer;
    let mss = params.mtu.saturating_sub(DATA_SEGMENT_OVERHEAD).max(64);
    let max_write_chunk = mss.saturating_mul(4).clamp(1024, 16 * 1024);
    let max_rcv_bytes = (params.rcv_wnd as usize).saturating_mul(params.mtu);
    let max_ack_per_seg = (params.mtu.saturating_sub(17) / 4).clamp(1, ACK_NUMBER_LIMIT);

    tokio::spawn(async move {
        let start = Instant::now();
        let mut last_incoming = Instant::now();
        let mut last_ping = Instant::now();

        let mut srtt: u64 = 0;
        let mut rtt_var: u64 = 0;
        let mut rto: u32 = 100;
        // When our own RTT samples last set `rto`; the peer's value only counts after 3s
        // without one, as in Xray-core.
        let mut rto_sampled_at: Option<Instant> = None;
        let min_rto: u64 = (params.tti.as_millis() as u64).clamp(20, MAX_RTT_SAMPLE_MS);

        // Receiving state (decoupled from app_in_tx via ready_queue so the event loop NEVER deadlocks)
        let mut app_in_tx = Some(app_in_tx_raw);
        let mut rcv_nxt: u32 = 0;
        let mut rcv_buf: BTreeMap<u32, Bytes> = BTreeMap::new();
        let mut rcv_buffered_bytes: usize = 0;
        let mut ready_queue: VecDeque<Bytes> = VecDeque::new();
        let mut ack_pending: Vec<(u32, u32)> = Vec::new();
        let mut advertised_zero_wnd = false;
        let mut peer_closed = false;
        let mut peer_terminated = false;

        // Sending state
        let mut snd_nxt: u32 = 0;
        let mut snd_una: u32 = 0;
        let mut rmt_wnd: u32 = INITIAL_REMOTE_WINDOW;
        let mut rmt_ack_una: u32 = 0;
        let mut rmt_wnd_seen = false;
        let mut cwnd: u32 = INITIAL_REMOTE_WINDOW;
        let mut snd_queue: VecDeque<InFlightSeg> = VecDeque::new();
        let mut local_closed = false;
        let mut close_sent = false;
        let mut local_fully_dropped_at: Option<Instant> = None;
        let mut last_zwp = Instant::now();

        let mut tick = tokio::time::interval(params.tti.max(Duration::from_millis(10)));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let mut pkt_buf = Vec::with_capacity(params.mtu);

        loop {
            // Detect if local MkcpReader was dropped without waiting for ready_queue traffic
            if app_in_tx.as_ref().is_some_and(|tx| tx.is_closed()) {
                ready_queue.clear();
                rcv_buf.clear();
                rcv_buffered_bytes = 0;
                app_in_tx = None;
            }
            // Proactively detect MkcpWriter drop even when snd_queue is full (prevents zombie sessions!)
            let writer_dropped = local_closed || app_out_rx.is_closed();
            if !local_closed && app_out_rx.is_closed() && app_out_rx.is_empty() {
                local_closed = true;
            }
            // Non-blocking drain of ready_queue into app_in_tx
            if let Some(tx) = &app_in_tx {
                while let Some(front) = ready_queue.front() {
                    match tx.try_send(front.clone()) {
                        Ok(()) => {
                            let popped = ready_queue.pop_front().unwrap();
                            rcv_buffered_bytes = rcv_buffered_bytes.saturating_sub(popped.len());
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => break,
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            ready_queue.clear();
                            rcv_buf.clear();
                            rcv_buffered_bytes = 0;
                            app_in_tx = None;
                            break;
                        }
                    }
                }
            }
            // Half-close read side ONLY once peer sends authoritative Segment::Terminate
            // (matching Xray-core's StatePeerTerminating) and all buffered data has been delivered.
            // OPT_CLOSE on Ping/Ack only sets peer_closed without closing app_in_tx, preventing
            // tail truncation when Xray-core sends Ack(OPT_CLOSE) or Ping(OPT_CLOSE, snd_una).
            if peer_terminated && ready_queue.is_empty() && rcv_buf.is_empty() {
                drop(app_in_tx);
                break;
            }
            // Deferred close: only notify peer after all queued outbound Data has been ACKed.
            // Xray-core has no half-close: OPT_CLOSE alone parks it in StatePeerClosed,
            // where its reader never sees EOF, so send Terminate as Xray does once its
            // own send queue is empty.
            if local_closed && !close_sent && snd_queue.is_empty() {
                close_sent = true;
                pkt_buf.clear();
                Segment::Terminate {
                    conv,
                    opt: OPT_CLOSE,
                    sending_next: snd_una,
                    receiving_next: rcv_nxt,
                    peer_rto: rto,
                }
                .encode(&mut pkt_buf);
                send_packet(peer, pkt_buf.clone()).await;
            }
            // If BOTH local reader and writer are dropped (MkcpStream dropped), exit once snd_queue drains
            // (and start bounded drain timer immediately even if snd_queue is full!).
            if writer_dropped && app_in_tx.is_none() {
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
                    send_packet(peer, pkt_buf.clone()).await;
                    break;
                }
                local_fully_dropped_at.get_or_insert_with(Instant::now);
            }

            let effective_rcv_wnd = calc_effective_rcv_wnd(
                params.rcv_wnd,
                ready_queue.len(),
                rcv_buffered_bytes,
                max_rcv_bytes,
            );
            // If we previously advertised a zero receive window and now have room again, promptly notify peer
            if advertised_zero_wnd && effective_rcv_wnd > 0 {
                advertised_zero_wnd = false;
                pkt_buf.clear();
                Segment::Ack {
                    conv,
                    opt: if local_closed && snd_queue.is_empty() {
                        OPT_CLOSE
                    } else {
                        0
                    },
                    receiving_window: rcv_nxt.wrapping_add(effective_rcv_wnd),
                    receiving_next: rcv_nxt,
                    timestamp: 0,
                    numbers: Vec::new(),
                }
                .encode(&mut pkt_buf);
                send_packet(peer, pkt_buf.clone()).await;
            }

            let can_deliver_ready = !ready_queue.is_empty() && app_in_tx.is_some();
            let can_read_app_out =
                !local_closed && (snd_queue.len() as u32) < params.snd_wnd;

            tokio::select! {
                // Deliver backpressured ready_queue items as soon as MkcpReader consumes without blocking ARQ!
                permit_res = async { app_in_tx.as_ref().unwrap().clone().reserve_owned().await }, if can_deliver_ready => {
                    match permit_res {
                        Ok(permit) => {
                            if let Some(chunk) = ready_queue.pop_front() {
                                rcv_buffered_bytes = rcv_buffered_bytes.saturating_sub(chunk.len());
                                permit.send(chunk);
                            }
                        }
                        Err(_) => {
                            ready_queue.clear();
                            rcv_buf.clear();
                            rcv_buffered_bytes = 0;
                            app_in_tx = None;
                        }
                    }
                }
                maybe_segs = seg_rx.recv() => {
                    let Some(segs) = maybe_segs else {
                        break;
                    };
                    last_incoming = Instant::now();
                    let now_ms = start.elapsed().as_millis() as u32;
                    let prev_snd_una = snd_una;
                    let mut send_terminate_reply = false;
                    let mut reply_window_ack = false;

                    for seg in segs {
                        match seg {
                            Segment::Data { opt, timestamp, number, sending_next: _, payload, .. } => {
                                if (opt & OPT_CLOSE) != 0 {
                                    peer_closed = true;
                                }
                                let cur_wnd = calc_effective_rcv_wnd(
                                    params.rcv_wnd,
                                    ready_queue.len(),
                                    rcv_buffered_bytes,
                                    max_rcv_bytes,
                                );
                                let offset = number.wrapping_sub(rcv_nxt);
                                // Out-of-order segments can fill the byte budget while
                                // nothing is ready for the application to free it. The
                                // missing head segment is then always taken (at most one
                                // segment over budget), or the stream would stall for good.
                                let unblocks_head = offset == 0 && ready_queue.is_empty();
                                if offset < cur_wnd || unblocks_head {
                                    let accepted = match rcv_buf.entry(number) {
                                        std::collections::btree_map::Entry::Occupied(_) => true,
                                        std::collections::btree_map::Entry::Vacant(slot) => {
                                            // Only store after the byte-budget check.
                                            if unblocks_head
                                                || rcv_buffered_bytes.saturating_add(payload.len())
                                                    <= max_rcv_bytes
                                            {
                                                rcv_buffered_bytes += payload.len();
                                                slot.insert(payload);
                                                true
                                            } else {
                                                false
                                            }
                                        }
                                    };
                                    // ONLY ACK segments actually stored in rcv_buf (never ACK dropped segments!)
                                    if accepted
                                        && ack_pending.len() < (params.rcv_wnd as usize).saturating_mul(2)
                                    {
                                        ack_pending.push((number, timestamp));
                                    }
                                    while let Some(data) = rcv_buf.remove(&rcv_nxt) {
                                        rcv_nxt = rcv_nxt.wrapping_add(1);
                                        if data.is_empty() {
                                            continue;
                                        }
                                        if app_in_tx.is_some() {
                                            ready_queue.push_back(data);
                                        } else {
                                            rcv_buffered_bytes = rcv_buffered_bytes.saturating_sub(data.len());
                                        }
                                    }
                                } else if rcv_nxt.wrapping_sub(number) > 0
                                    && rcv_nxt.wrapping_sub(number) < 0x7fff_ffff
                                {
                                    // Duplicate already-delivered old segment: still ACK so peer advances
                                    if ack_pending.len() < (params.rcv_wnd as usize).saturating_mul(2) {
                                        ack_pending.push((number, timestamp));
                                    }
                                }
                            }
                            Segment::Ack { opt, receiving_window, receiving_next, timestamp, numbers, .. } => {
                                if (opt & OPT_CLOSE) != 0 {
                                    peer_closed = true;
                                }
                                // Monotonic window update: reject stale out-of-order ACKs so a reopened
                                // window cannot be overwritten back to 0 by an older reordered ACK!
                                let rcv_adv = receiving_next.wrapping_sub(rmt_ack_una);
                                if !rmt_wnd_seen || (rcv_adv > 0 && rcv_adv < 0x7fff_ffff) {
                                    rmt_ack_una = receiving_next;
                                    rmt_wnd = receiving_window;
                                    rmt_wnd_seen = true;
                                } else if receiving_next == rmt_ack_una
                                    && receiving_window.wrapping_sub(rmt_wnd) < 0x7fff_ffff
                                {
                                    rmt_wnd = receiving_window;
                                }
                                if timestamp > 0 {
                                    let rtt = now_ms.wrapping_sub(timestamp) as u64;
                                    if rtt < MAX_RTT_SAMPLE_MS {
                                        if srtt == 0 {
                                            srtt = rtt;
                                            rtt_var = rtt / 2;
                                        } else {
                                            let delta = srtt.abs_diff(rtt);
                                            rtt_var = (3 * rtt_var + delta) / 4;
                                            srtt = ((7 * srtt + rtt) / 8).max(min_rto);
                                        }
                                        let base = srtt + (4 * rtt_var).max(min_rto);
                                        rto = ((base.clamp(min_rto, MAX_RTT_SAMPLE_MS) * 5) / 4) as u32;
                                        rto_sampled_at = Some(Instant::now());
                                    }
                                }
                                clear_acked_below(&mut snd_queue, receiving_next);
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
                                    if has_max {
                                        // Xray HandleFastAck: pull retransmit deadlines of segments
                                        // older than the highest ACK forward by rto/3. The send clock
                                        // wraps, so subtract with wrapping arithmetic.
                                        for seg in snd_queue.iter_mut() {
                                            if seg.transmit > 0
                                                && max_ack.wrapping_sub(seg.number) > 0
                                                && max_ack.wrapping_sub(seg.number) < 0x7fff_ffff
                                            {
                                                seg.timeout_ms = seg.timeout_ms.wrapping_sub(rto / 3);
                                            }
                                        }
                                    }
                                }
                                snd_una = snd_queue.front().map_or(snd_nxt, |s| s.number);
                            }
                            Segment::Ping { opt, receiving_next, peer_rto, .. } => {
                                if (opt & OPT_CLOSE) != 0 {
                                    peer_closed = true;
                                }
                                let rcv_adv = receiving_next.wrapping_sub(rmt_ack_una);
                                if rcv_adv > 0 && rcv_adv < 0x7fff_ffff {
                                    rmt_ack_una = receiving_next;
                                }
                                clear_acked_below(&mut snd_queue, receiving_next);
                                snd_una = snd_queue.front().map_or(snd_nxt, |s| s.number);
                                if peer_rto > 0
                                    && (peer_rto as u64) < MAX_RTT_SAMPLE_MS
                                    && rto_sampled_at
                                        .is_none_or(|t| t.elapsed() >= Duration::from_secs(3))
                                {
                                    rto = peer_rto.max(min_rto as u32);
                                }
                                // Reply with current receive window ACK so Zero-Window Probes always recover!
                                reply_window_ack = true;
                            }
                            Segment::Terminate { receiving_next, .. } => {
                                clear_acked_below(&mut snd_queue, receiving_next);
                                snd_una = snd_queue.front().map_or(snd_nxt, |s| s.number);
                                peer_closed = true;
                                peer_terminated = true;
                                send_terminate_reply = true;
                                break;
                            }
                        }
                    }

                    if send_terminate_reply {
                        pkt_buf.clear();
                        Segment::Terminate {
                            conv,
                            opt: OPT_CLOSE,
                            sending_next: snd_una,
                            receiving_next: rcv_nxt,
                            peer_rto: rto,
                        }
                        .encode(&mut pkt_buf);
                        send_packet(peer, pkt_buf.clone()).await;
                    }

                    // Flush immediate ACKs using freshly recomputed receive window
                    if !ack_pending.is_empty() {
                        let ack_wnd = calc_effective_rcv_wnd(
                            params.rcv_wnd,
                            ready_queue.len(),
                            rcv_buffered_bytes,
                            max_rcv_bytes,
                        );
                        if ack_wnd == 0 {
                            advertised_zero_wnd = true;
                        }
                        let pkts = build_ack_packets(
                            conv,
                            rcv_nxt,
                            ack_wnd,
                            local_closed && snd_queue.is_empty(),
                            max_ack_per_seg,
                            &mut ack_pending,
                            &mut pkt_buf,
                        );
                        for p in pkts {
                            send_packet(peer, p).await;
                        }
                    } else if reply_window_ack && !send_terminate_reply {
                        let ack_wnd = calc_effective_rcv_wnd(
                            params.rcv_wnd,
                            ready_queue.len(),
                            rcv_buffered_bytes,
                            max_rcv_bytes,
                        );
                        if ack_wnd == 0 {
                            advertised_zero_wnd = true;
                        }
                        pkt_buf.clear();
                        Segment::Ack {
                            conv,
                            opt: if local_closed && snd_queue.is_empty() {
                                OPT_CLOSE
                            } else {
                                0
                            },
                            receiving_window: rcv_nxt.wrapping_add(ack_wnd),
                            receiving_next: rcv_nxt,
                            timestamp: 0,
                            numbers: Vec::new(),
                        }
                        .encode(&mut pkt_buf);
                        send_packet(peer, pkt_buf.clone()).await;
                    }

                    // Xray-core interop: when snd_una advanced and send queue is now empty,
                    // immediately send a Ping carrying the new snd_una so Xray clears its ACK list
                    // instead of flooding ACKs every 20ms for 5 seconds!
                    if snd_una != prev_snd_una && snd_queue.is_empty() {
                        let opt_close = local_closed;
                        if opt_close {
                            close_sent = true;
                        }
                        pkt_buf.clear();
                        Segment::Ping {
                            conv,
                            opt: if opt_close { OPT_CLOSE } else { 0 },
                            sending_next: snd_una,
                            receiving_next: rcv_nxt,
                            peer_rto: rto,
                        }
                        .encode(&mut pkt_buf);
                        send_packet(peer, pkt_buf.clone()).await;
                    }
                }
                maybe_out = app_out_rx.recv(), if can_read_app_out => {
                    match maybe_out {
                        None => {
                            local_closed = true;
                            // Defer OPT_CLOSE Ping until snd_queue drains so OPT_CLOSE cannot overtake Data!
                            if snd_queue.is_empty() && !close_sent {
                                close_sent = true;
                                pkt_buf.clear();
                                Segment::Ping {
                                    conv,
                                    opt: OPT_CLOSE,
                                    sending_next: snd_una,
                                    receiving_next: rcv_nxt,
                                    peer_rto: rto,
                                }
                                .encode(&mut pkt_buf);
                                send_packet(peer, pkt_buf.clone()).await;
                            }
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
                            let now_ms = start.elapsed().as_millis() as u32;
                            // Immediate send path: congestion window only adapts on the
                            // periodic flush, so app writes cannot inflate it without ACKs.
                            let (pkts, _) = build_data_packets(
                                conv,
                                now_ms,
                                rto,
                                snd_una,
                                rmt_wnd,
                                cwnd,
                                false,
                                params.mtu,
                                &mut snd_queue,
                                &mut pkt_buf,
                            );
                            for p in pkts {
                                send_packet(peer, p).await;
                            }
                        }
                    }
                }
                _ = tick.tick() => {
                    let now = Instant::now();
                    if now.saturating_duration_since(last_incoming) >= params.idle_timeout
                        || local_fully_dropped_at.is_some_and(|t| {
                            now.saturating_duration_since(t) >= params.idle_timeout
                        })
                    {
                        break;
                    }
                    let now_ms = start.elapsed().as_millis() as u32;

                    if !ack_pending.is_empty() {
                        let ack_wnd = calc_effective_rcv_wnd(
                            params.rcv_wnd,
                            ready_queue.len(),
                            rcv_buffered_bytes,
                            max_rcv_bytes,
                        );
                        if ack_wnd == 0 {
                            advertised_zero_wnd = true;
                        }
                        let pkts = build_ack_packets(
                            conv,
                            rcv_nxt,
                            ack_wnd,
                            local_closed && snd_queue.is_empty(),
                            max_ack_per_seg,
                            &mut ack_pending,
                            &mut pkt_buf,
                        );
                        for p in pkts {
                            send_packet(peer, p).await;
                        }
                    }

                    let (pkts, loss_rate) = build_data_packets(
                        conv,
                        now_ms,
                        rto,
                        snd_una,
                        rmt_wnd,
                        cwnd,
                        false,
                        params.mtu,
                        &mut snd_queue,
                        &mut pkt_buf,
                    );
                    if let Some(rate) = loss_rate {
                        cwnd = adjust_cwnd_for_loss(cwnd, rate, params.snd_wnd);
                    }
                    for p in pkts {
                        send_packet(peer, p).await;
                    }

                    // Zero-Window Probe (ZWP): if outbound Data is stalled behind a zero remote window,
                    // periodically send a Ping to elicit a fresh window-update Ack (prevents deadlock if
                    // a single window-reopen Ack was lost or reordered).
                    if let Some(front) = snd_queue.front()
                        && front.number.wrapping_sub(rmt_wnd) < 0x7fff_ffff
                    {
                        let zwp_interval = Duration::from_millis((rto as u64).clamp(100, 1000));
                        if now.saturating_duration_since(last_zwp) >= zwp_interval {
                            last_zwp = now;
                            pkt_buf.clear();
                            Segment::Ping {
                                conv,
                                opt: 0,
                                sending_next: snd_una,
                                receiving_next: rcv_nxt,
                                peer_rto: rto,
                            }
                            .encode(&mut pkt_buf);
                            send_packet(peer, pkt_buf.clone()).await;
                        }
                    }

                    // Only send Terminate & exit when BOTH directions are closed and completely flushed!
                    if local_closed
                        && peer_closed
                        && snd_queue.is_empty()
                        && ready_queue.is_empty()
                        && rcv_buf.is_empty()
                    {
                        pkt_buf.clear();
                        Segment::Terminate {
                            conv,
                            opt: OPT_CLOSE,
                            sending_next: snd_una,
                            receiving_next: rcv_nxt,
                            peer_rto: rto,
                        }
                        .encode(&mut pkt_buf);
                        send_packet(peer, pkt_buf.clone()).await;
                        break;
                    }

                    if now.saturating_duration_since(last_ping) >= Duration::from_secs(5) {
                        last_ping = now;
                        pkt_buf.clear();
                        if local_closed && snd_queue.is_empty() {
                            // Repeat Terminate in case the first one was lost.
                            close_sent = true;
                            Segment::Terminate {
                                conv,
                                opt: OPT_CLOSE,
                                sending_next: snd_una,
                                receiving_next: rcv_nxt,
                                peer_rto: rto,
                            }
                            .encode(&mut pkt_buf);
                        } else {
                            Segment::Ping {
                                conv,
                                opt: 0,
                                sending_next: snd_una,
                                receiving_next: rcv_nxt,
                                peer_rto: rto,
                            }
                            .encode(&mut pkt_buf);
                        }
                        send_packet(peer, pkt_buf.clone()).await;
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
            tx: Some(app_out_tx),
            max_write_chunk,
            reserve: None,
        },
        peer,
        conv,
    };
    (stream, seg_tx)
}

fn calc_effective_rcv_wnd(
    rcv_wnd: u32,
    ready_len: usize,
    rcv_buffered_bytes: usize,
    max_rcv_bytes: usize,
) -> u32 {
    if rcv_buffered_bytes >= max_rcv_bytes {
        0
    } else {
        rcv_wnd.saturating_sub(ready_len as u32)
    }
}

fn clear_acked_below(snd_queue: &mut VecDeque<InFlightSeg>, receiving_next: u32) {
    while let Some(front) = snd_queue.front() {
        let diff = receiving_next.wrapping_sub(front.number);
        if diff > 0 && diff < 0x7fff_ffff {
            snd_queue.pop_front();
        } else {
            break;
        }
    }
}

fn build_ack_packets(
    conv: u16,
    rcv_nxt: u32,
    rcv_wnd: u32,
    opt_close: bool,
    max_ack_per_seg: usize,
    ack_pending: &mut Vec<(u32, u32)>,
    pkt_buf: &mut Vec<u8>,
) -> Vec<Vec<u8>> {
    let opt = if opt_close { OPT_CLOSE } else { 0 };
    let mut out = Vec::new();
    for chunk in ack_pending.chunks(max_ack_per_seg) {
        let mut latest_ts: Option<u32> = None;
        let mut numbers = Vec::with_capacity(chunk.len());
        for &(num, ts) in chunk {
            numbers.push(num);
            match latest_ts {
                None => latest_ts = Some(ts),
                Some(cur) if ts.wrapping_sub(cur) < 0x7fff_ffff => latest_ts = Some(ts),
                _ => {}
            }
        }
        pkt_buf.clear();
        Segment::Ack {
            conv,
            opt,
            receiving_window: rcv_nxt.wrapping_add(rcv_wnd),
            receiving_next: rcv_nxt,
            timestamp: latest_ts.unwrap_or(0),
            numbers,
        }
        .encode(pkt_buf);
        out.push(pkt_buf.clone());
    }
    ack_pending.clear();
    out
}

const MIN_CWND: u32 = 16;

/// Xray `SendingWorker.OnPacketLoss`: shrink to 3/4 at >=15% loss, grow by 1/4 at <=5%,
/// keeping the window within `[16, 2 * snd_wnd]` (clamped to `snd_wnd` below 16).
pub(crate) fn adjust_cwnd_for_loss(cwnd: u32, loss_rate: u32, snd_wnd: u32) -> u32 {
    let next = if loss_rate >= 15 {
        cwnd.saturating_mul(3) / 4
    } else if loss_rate <= 5 {
        cwnd.saturating_add(cwnd / 4)
    } else {
        cwnd
    };
    let upper = snd_wnd.saturating_mul(2).max(1);
    next.clamp(MIN_CWND.min(upper), upper)
}

/// Flushes due segments (Xray `SendingWindow.Flush`). Returns the packets plus, when anything
/// was sent, the retransmission rate in percent of the send window.
#[allow(clippy::too_many_arguments)]
fn build_data_packets(
    conv: u16,
    now_ms: u32,
    rto: u32,
    snd_una: u32,
    rmt_wnd: u32,
    cwnd: u32,
    opt_close: bool,
    mtu: usize,
    snd_queue: &mut VecDeque<InFlightSeg>,
    pkt_buf: &mut Vec<u8>,
) -> (Vec<Vec<u8>>, Option<u32>) {
    let opt = if opt_close { OPT_CLOSE } else { 0 };
    let mut out = Vec::new();
    let mut lost = 0u32;
    let mut new_sent = 0u32;
    let mut in_flight: u32 = snd_queue.iter().filter(|s| s.transmit > 0).count() as u32;
    let mut sent_this_round = 0u32;
    pkt_buf.clear();
    for seg in snd_queue.iter_mut() {
        if sent_this_round >= cwnd {
            break;
        }
        if seg.number.wrapping_sub(rmt_wnd) < 0x7fff_ffff {
            break;
        }
        let is_new = seg.transmit == 0;
        if is_new {
            if in_flight >= cwnd {
                break;
            }
        } else if now_ms.wrapping_sub(seg.timeout_ms) >= 0x7fff_ffff {
            continue;
        }
        if is_new {
            new_sent += 1;
        } else {
            lost += 1;
        }
        let seg_size = DATA_SEGMENT_OVERHEAD + seg.payload.len();
        if !pkt_buf.is_empty() && pkt_buf.len() + seg_size > mtu {
            out.push(pkt_buf.clone());
            pkt_buf.clear();
        }
        // Exponential RTO backoff on repeated retransmits (capped at 10s)
        let backoff_shift = seg.transmit.min(4);
        let eff_rto = ((rto as u64) << backoff_shift).min(MAX_RTT_SAMPLE_MS) as u32;
        seg.transmit = seg.transmit.saturating_add(1);
        seg.timeout_ms = now_ms.wrapping_add(eff_rto);
        if is_new {
            in_flight += 1;
        }
        sent_this_round += 1;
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
        out.push(pkt_buf.clone());
        pkt_buf.clear();
    }
    // Unlike Xray (which needs new sends), also sample when only retransmissions went
    // out, so a fully congested window (no room for new data) can still shrink.
    let loss_rate = ((new_sent > 0 || lost > 0) && !snd_queue.is_empty())
        .then(|| lost.saturating_mul(100) / snd_queue.len() as u32);
    (out, loss_rate)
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
        let Some(tx) = self.tx.clone() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mkcp writer shut down",
            )));
        };
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(self.max_write_chunk);
        if let Some(fut) = self.reserve.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(permit)) => {
                    self.reserve = None;
                    permit.send(Bytes::copy_from_slice(&buf[..n]));
                    return Poll::Ready(Ok(n));
                }
                Poll::Ready(Err(_)) => {
                    self.reserve = None;
                    self.tx = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "mkcp session closed",
                    )));
                }
            }
        }
        match tx.clone().try_reserve_owned() {
            Ok(permit) => {
                permit.send(Bytes::copy_from_slice(&buf[..n]));
                Poll::Ready(Ok(n))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.tx = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mkcp session closed",
                )))
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                let mut fut = Box::pin(tx.reserve_owned());
                match fut.as_mut().poll(cx) {
                    Poll::Pending => {
                        self.reserve = Some(fut);
                        Poll::Pending
                    }
                    Poll::Ready(Ok(permit)) => {
                        permit.send(Bytes::copy_from_slice(&buf[..n]));
                        Poll::Ready(Ok(n))
                    }
                    Poll::Ready(Err(_)) => {
                        self.tx = None;
                        Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "mkcp session closed",
                        )))
                    }
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Drop sender cleanly without blocking on a full channel; KCP task sends OPT_CLOSE & flushes.
        self.reserve = None;
        self.tx = None;
        Poll::Ready(Ok(()))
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
