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
/// Received packets waiting for the session task; a full channel drops them.
const SEGMENT_CHANNEL_CAP: usize = 1024;
/// Packets handled together, so a burst is acknowledged once instead of packet by packet.
const MAX_PACKETS_PER_BATCH: usize = 64;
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
    payload: Bytes,
    transmit: u32,
    sent_ms: u32,
    timeout_ms: u32,
    acked: bool,
}

/// The sending half of the ARQ: every queued segment from the oldest unacknowledged one
/// (`una`) up to the next number to assign (`nxt`). Segments stay in place until everything
/// before them is acknowledged too, so a number maps straight to its index.
struct SendWindow {
    queue: VecDeque<InFlightSeg>,
    una: u32,
    /// First segment that has never been transmitted.
    unsent: u32,
    nxt: u32,
    /// Transmitted and not yet acknowledged.
    in_flight: u32,
    cwnd: u32,
    max_len: u32,
    /// What happened since the congestion window was last adjusted.
    round: SendRound,
}

#[derive(Default)]
struct SendRound {
    sent: u32,
    retransmitted: u32,
    acked: u32,
    /// New data had to wait for the congestion window.
    cwnd_limited: bool,
}

/// `a` comes before `b` in the wrapping sequence or millisecond clock.
fn before(a: u32, b: u32) -> bool {
    a != b && b.wrapping_sub(a) < 0x7fff_ffff
}

impl SendWindow {
    fn new(max_len: u32) -> Self {
        Self {
            queue: VecDeque::new(),
            una: 0,
            unsent: 0,
            nxt: 0,
            in_flight: 0,
            cwnd: INITIAL_REMOTE_WINDOW,
            max_len,
            round: SendRound::default(),
        }
    }

    fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    fn has_room(&self) -> bool {
        (self.queue.len() as u32) < self.max_len
    }

    fn push(&mut self, payload: Bytes) {
        self.queue.push_back(InFlightSeg {
            payload,
            transmit: 0,
            sent_ms: 0,
            timeout_ms: 0,
            acked: false,
        });
        self.nxt = self.nxt.wrapping_add(1);
    }

    fn pop_front(&mut self) {
        if let Some(seg) = self.queue.pop_front() {
            if !seg.acked {
                self.in_flight -= 1;
                self.round.acked += 1;
            }
            self.una = self.una.wrapping_add(1);
        }
    }

    /// The peer has everything before `receiving_next`. A number beyond what was ever sent
    /// is not a valid acknowledgement and is ignored.
    fn ack_below(&mut self, receiving_next: u32) {
        let count = receiving_next.wrapping_sub(self.una);
        if count <= self.unsent.wrapping_sub(self.una) {
            for _ in 0..count {
                self.pop_front();
            }
        }
    }

    fn ack(&mut self, number: u32) {
        let index = number.wrapping_sub(self.una);
        if index >= self.unsent.wrapping_sub(self.una) {
            return;
        }
        let seg = &mut self.queue[index as usize];
        if !seg.acked {
            seg.acked = true;
            seg.payload = Bytes::new();
            self.in_flight -= 1;
            self.round.acked += 1;
        }
        while self.queue.front().is_some_and(|seg| seg.acked) {
            self.pop_front();
        }
    }

    /// Xray `HandleFastAck`: a segment overtaken by `max_ack` is due `rto / 3` earlier. Only
    /// segments last sent no later than the acknowledged one (`timestamp`) count as overtaken,
    /// or one lost segment would be sent again for every ACK that arrives within a round trip.
    fn fast_ack(&mut self, max_ack: u32, timestamp: u32, rto: u32) {
        if !before(self.una, max_ack) {
            return;
        }
        let overtaken = max_ack
            .wrapping_sub(self.una)
            .min(self.unsent.wrapping_sub(self.una));
        for seg in self.queue.iter_mut().take(overtaken as usize) {
            if !seg.acked && !before(timestamp, seg.sent_ms) {
                seg.timeout_ms = seg.timeout_ms.wrapping_sub(rto / 3);
            }
        }
    }

    /// Transmits queued data as far as the remote and congestion windows allow.
    fn send_new(&mut self, rmt_wnd: u32, clock: SendClock, out: &mut PacketBatch<'_>) {
        while self.unsent != self.nxt && before(self.unsent, rmt_wnd) {
            if self.in_flight >= self.cwnd {
                self.round.cwnd_limited = true;
                break;
            }
            let index = self.unsent.wrapping_sub(self.una) as usize;
            self.unsent = self.unsent.wrapping_add(1);
            self.in_flight += 1;
            self.transmit(index, clock, out);
        }
    }

    /// Repeats segments whose retransmission timer has run out, at most one congestion
    /// window's worth.
    fn retransmit_due(&mut self, clock: SendClock, out: &mut PacketBatch<'_>) {
        let transmitted = self.unsent.wrapping_sub(self.una) as usize;
        let mut budget = self.cwnd;
        for index in 0..transmitted {
            let seg = &self.queue[index];
            if seg.acked || before(clock.now_ms, seg.timeout_ms) {
                continue;
            }
            self.round.retransmitted += 1;
            self.transmit(index, clock, out);
            budget -= 1;
            if budget == 0 {
                break;
            }
        }
    }

    fn transmit(&mut self, index: usize, clock: SendClock, out: &mut PacketBatch<'_>) {
        let seg = &mut self.queue[index];
        // Exponential RTO backoff on repeated retransmits (capped at 10s)
        let backoff_shift = seg.transmit.min(4);
        let eff_rto = ((clock.rto as u64) << backoff_shift).min(MAX_RTT_SAMPLE_MS) as u32;
        seg.transmit = seg.transmit.saturating_add(1);
        seg.sent_ms = clock.now_ms;
        seg.timeout_ms = clock.now_ms.wrapping_add(eff_rto);
        self.round.sent += 1;
        out.push(
            self.una.wrapping_add(index as u32),
            self.una,
            clock.now_ms,
            &seg.payload,
        );
    }

    /// Adapts the congestion window to what was sent since the last call, whether from here
    /// or right after a write or an ACK. It grows only while the peer keeps acknowledging and
    /// the window is what holds data back, so writes alone cannot inflate it.
    fn end_round(&mut self) {
        let round = std::mem::take(&mut self.round);
        if round.sent == 0 {
            // Keep waiting for the outcome of a full window.
            self.round.acked = round.acked;
            self.round.cwnd_limited = round.cwnd_limited;
            return;
        }
        let loss_rate = round.retransmitted * 100 / round.sent;
        if loss_rate <= 5 && (round.acked == 0 || !round.cwnd_limited) {
            return;
        }
        self.cwnd = adjust_cwnd_for_loss(self.cwnd, loss_rate, self.max_len);
    }
}

#[derive(Clone, Copy)]
struct SendClock {
    now_ms: u32,
    rto: u32,
}

/// Packs data segments into packets of at most `mtu` bytes.
struct PacketBatch<'a> {
    conv: u16,
    mtu: usize,
    packets: &'a mut Vec<Vec<u8>>,
}

impl PacketBatch<'_> {
    fn push(&mut self, number: u32, sending_next: u32, timestamp: u32, payload: &Bytes) {
        let size = DATA_SEGMENT_OVERHEAD + payload.len();
        if self
            .packets
            .last()
            .is_none_or(|packet| packet.len() + size > self.mtu)
        {
            self.packets.push(Vec::with_capacity(self.mtu.max(size)));
        }
        let packet = self.packets.last_mut().expect("a packet was just added");
        Segment::Data {
            conv: self.conv,
            opt: 0,
            timestamp,
            number,
            sending_next,
            payload: payload.clone(),
        }
        .encode(packet);
    }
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
    let (seg_tx, mut seg_rx) = mpsc::channel::<Vec<Segment>>(SEGMENT_CHANNEL_CAP);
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
        let mut snd = SendWindow::new(params.snd_wnd);
        let mut data_packets: Vec<Vec<u8>> = Vec::new();
        let mut rmt_wnd: u32 = INITIAL_REMOTE_WINDOW;
        let mut rmt_ack_una: u32 = 0;
        let mut rmt_wnd_seen = false;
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
            if local_closed && !close_sent && snd.is_empty() {
                close_sent = true;
                pkt_buf.clear();
                Segment::Terminate {
                    conv,
                    opt: OPT_CLOSE,
                    sending_next: snd.una,
                    receiving_next: rcv_nxt,
                    peer_rto: rto,
                }
                .encode(&mut pkt_buf);
                send_packet(peer, pkt_buf.clone()).await;
            }
            // If BOTH local reader and writer are dropped (MkcpStream dropped), exit once snd_queue drains
            // (and start bounded drain timer immediately even if snd_queue is full!).
            if writer_dropped && app_in_tx.is_none() {
                if local_closed && snd.is_empty() {
                    pkt_buf.clear();
                    Segment::Terminate {
                        conv,
                        opt: OPT_CLOSE,
                        sending_next: snd.una,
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
                    opt: if local_closed && snd.is_empty() {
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
            let can_read_app_out = !local_closed && snd.has_room();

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
                    let Some(mut segs) = maybe_segs else {
                        break;
                    };
                    for _ in 1..MAX_PACKETS_PER_BATCH {
                        let Ok(more) = seg_rx.try_recv() else {
                            break;
                        };
                        segs.extend(more);
                    }
                    last_incoming = Instant::now();
                    let now_ms = start.elapsed().as_millis() as u32;
                    let prev_snd_una = snd.una;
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
                                snd.ack_below(receiving_next);
                                if !numbers.is_empty() {
                                    let mut max_ack = 0u32;
                                    let mut has_max = false;
                                    for num in numbers {
                                        if !has_max || num.wrapping_sub(max_ack) < 0x7fff_ffff {
                                            max_ack = num;
                                            has_max = true;
                                        }
                                        snd.ack(num);
                                    }
                                    if has_max {
                                        snd.fast_ack(max_ack, timestamp, rto);
                                    }
                                }
                            }
                            Segment::Ping { opt, receiving_next, peer_rto, .. } => {
                                if (opt & OPT_CLOSE) != 0 {
                                    peer_closed = true;
                                }
                                let rcv_adv = receiving_next.wrapping_sub(rmt_ack_una);
                                if rcv_adv > 0 && rcv_adv < 0x7fff_ffff {
                                    rmt_ack_una = receiving_next;
                                }
                                snd.ack_below(receiving_next);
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
                                snd.ack_below(receiving_next);
                                peer_closed = true;
                                peer_terminated = true;
                                // Data that arrived in the same batch still counts.
                                send_terminate_reply = true;
                            }
                        }
                    }

                    if send_terminate_reply {
                        pkt_buf.clear();
                        Segment::Terminate {
                            conv,
                            opt: OPT_CLOSE,
                            sending_next: snd.una,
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
                            local_closed && snd.is_empty(),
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
                            opt: if local_closed && snd.is_empty() {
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

                    // The ACKs may have made room for more data; do not wait for the next flush.
                    let clock = SendClock { now_ms, rto };
                    snd.send_new(
                        rmt_wnd,
                        clock,
                        &mut PacketBatch { conv, mtu: params.mtu, packets: &mut data_packets },
                    );
                    for p in data_packets.drain(..) {
                        send_packet(peer, p).await;
                    }

                    // Xray-core interop: when snd_una advanced and send queue is now empty,
                    // immediately send a Ping carrying the new snd_una so Xray clears its ACK list
                    // instead of flooding ACKs every 20ms for 5 seconds!
                    if snd.una != prev_snd_una && snd.is_empty() {
                        let opt_close = local_closed;
                        if opt_close {
                            close_sent = true;
                        }
                        pkt_buf.clear();
                        Segment::Ping {
                            conv,
                            opt: if opt_close { OPT_CLOSE } else { 0 },
                            sending_next: snd.una,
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
                            if snd.is_empty() && !close_sent {
                                close_sent = true;
                                pkt_buf.clear();
                                Segment::Ping {
                                    conv,
                                    opt: OPT_CLOSE,
                                    sending_next: snd.una,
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
                                snd.push(part);
                            }
                            // Send right away; retransmissions and the congestion window are
                            // left to the periodic flush.
                            let clock = SendClock {
                                now_ms: start.elapsed().as_millis() as u32,
                                rto,
                            };
                            snd.send_new(
                                rmt_wnd,
                                clock,
                                &mut PacketBatch { conv, mtu: params.mtu, packets: &mut data_packets },
                            );
                            for p in data_packets.drain(..) {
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
                            local_closed && snd.is_empty(),
                            max_ack_per_seg,
                            &mut ack_pending,
                            &mut pkt_buf,
                        );
                        for p in pkts {
                            send_packet(peer, p).await;
                        }
                    }

                    let clock = SendClock { now_ms, rto };
                    let mut batch =
                        PacketBatch { conv, mtu: params.mtu, packets: &mut data_packets };
                    snd.retransmit_due(clock, &mut batch);
                    snd.send_new(rmt_wnd, clock, &mut batch);
                    snd.end_round();
                    for p in data_packets.drain(..) {
                        send_packet(peer, p).await;
                    }

                    // Zero-Window Probe (ZWP): if outbound Data is stalled behind a zero remote window,
                    // periodically send a Ping to elicit a fresh window-update Ack (prevents deadlock if
                    // a single window-reopen Ack was lost or reordered).
                    if !snd.is_empty() && !before(snd.una, rmt_wnd) {
                        let zwp_interval = Duration::from_millis((rto as u64).clamp(100, 1000));
                        if now.saturating_duration_since(last_zwp) >= zwp_interval {
                            last_zwp = now;
                            pkt_buf.clear();
                            Segment::Ping {
                                conv,
                                opt: 0,
                                sending_next: snd.una,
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
                        && snd.is_empty()
                        && ready_queue.is_empty()
                        && rcv_buf.is_empty()
                    {
                        pkt_buf.clear();
                        Segment::Terminate {
                            conv,
                            opt: OPT_CLOSE,
                            sending_next: snd.una,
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
                        if local_closed && snd.is_empty() {
                            // Repeat Terminate in case the first one was lost.
                            close_sent = true;
                            Segment::Terminate {
                                conv,
                                opt: OPT_CLOSE,
                                sending_next: snd.una,
                                receiving_next: rcv_nxt,
                                peer_rto: rto,
                            }
                            .encode(&mut pkt_buf);
                        } else {
                            Segment::Ping {
                                conv,
                                opt: 0,
                                sending_next: snd.una,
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

#[cfg(test)]
#[path = "../tests/unit/conn.rs"]
mod tests;
