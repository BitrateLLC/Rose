// SPDX-License-Identifier: GPL-3.0-or-later
//
// Async min-heap packet reassembly queue and stream-up bridge adapted from
// Xray-core (transport/internet/splithttp/upload_queue.go).

use crate::{Error, Result};
use bytes::Bytes;
use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, VecDeque};
use std::io;
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

const STREAM_QUEUE_CAPACITY: usize = 64;

#[derive(Debug, Eq, PartialEq)]
struct OrderedPacket {
    seq: u64,
    payload: Bytes,
}

impl Ord for OrderedPacket {
    fn cmp(&self, other: &Self) -> Ordering {
        self.seq.cmp(&other.seq)
    }
}

impl PartialOrd for OrderedPacket {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

struct QueueState {
    closed: bool,
    stream_attached: bool,
    stream_eof: bool,
    stream_chunks: VecDeque<io::Result<Bytes>>,
    heap: BinaryHeap<Reverse<OrderedPacket>>,
    next_seq: u64,
    overflowed: bool,
    max_packets: usize,
}

struct QueueInner {
    state: Mutex<QueueState>,
    data_notify: Notify,
    space_notify: Notify,
    close_notify: Notify,
}

/// Shared upload queue backing a single XHTTP session (`stream-up` or `packet-up`).
#[derive(Clone)]
pub(crate) struct UploadQueue {
    inner: Arc<QueueInner>,
}

/// Exclusive handle held by an active `stream-up` request to feed chunks into
/// its session's [`UploadQueue`].
pub(crate) struct StreamUpWriter {
    inner: Arc<QueueInner>,
}

impl UploadQueue {
    pub(crate) fn new(max_packets: usize) -> Self {
        Self {
            inner: Arc::new(QueueInner {
                state: Mutex::new(QueueState {
                    closed: false,
                    stream_attached: false,
                    stream_eof: false,
                    stream_chunks: VecDeque::new(),
                    heap: BinaryHeap::new(),
                    next_seq: 0,
                    overflowed: false,
                    max_packets: max_packets.max(1),
                }),
                data_notify: Notify::new(),
                space_notify: Notify::new(),
                close_notify: Notify::new(),
            }),
        }
    }

    /// Attaches a `stream-up` request body to this queue. Fails with
    /// [`Error::StreamConflict`] if a stream reader is already attached.
    pub(crate) fn attach_stream(&self) -> Result<StreamUpWriter> {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.closed {
            return Err(Error::QueueClosed);
        }
        if state.stream_attached {
            return Err(Error::StreamConflict);
        }
        state.stream_attached = true;
        Ok(StreamUpWriter {
            inner: Arc::clone(&self.inner),
        })
    }

    /// Pushes a sequenced `packet-up` payload into the reassembly queue.
    pub(crate) async fn push_packet(&self, seq: u64, payload: Bytes) -> Result<()> {
        loop {
            let notified = self.inner.space_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            {
                let mut state = self
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if state.closed {
                    return Err(Error::QueueClosed);
                }
                if state.stream_attached {
                    return Err(Error::StreamConflict);
                }
                if state.overflowed {
                    return Err(Error::PacketQueueOverflow);
                }
                if seq < state.next_seq {
                    return Ok(());
                }
                if state.heap.len() < state.max_packets * 2 {
                    state.heap.push(Reverse(OrderedPacket { seq, payload }));
                    drop(state);
                    self.inner.data_notify.notify_waiters();
                    return Ok(());
                }
            }

            notified.await;
        }
    }

    /// Reads the next in-order chunk (`Ok(None)` on clean EOF/close).
    pub(crate) async fn next_chunk(&self) -> io::Result<Option<Bytes>> {
        loop {
            let notified = self.inner.data_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            {
                let mut state = self
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());

                if state.stream_attached {
                    if let Some(chunk) = state.stream_chunks.pop_front() {
                        drop(state);
                        self.inner.space_notify.notify_one();
                        return chunk.map(Some);
                    }
                    if state.stream_eof || state.closed {
                        return Ok(None);
                    }
                } else {
                    if state.overflowed {
                        return Err(io::Error::other("packet queue is too large"));
                    }
                    while let Some(Reverse(top)) = state.heap.peek() {
                        if top.seq < state.next_seq {
                            state.heap.pop();
                            continue;
                        }
                        if top.seq == state.next_seq {
                            let packet = state.heap.pop().expect("peeked packet").0;
                            state.next_seq = packet.seq.saturating_add(1);
                            if !packet.payload.is_empty() {
                                drop(state);
                                self.inner.space_notify.notify_one();
                                return Ok(Some(packet.payload));
                            }
                            continue;
                        }
                        if state.heap.len() > state.max_packets {
                            state.overflowed = true;
                            drop(state);
                            self.inner.space_notify.notify_waiters();
                            return Err(io::Error::other("packet queue is too large"));
                        }
                        break;
                    }
                    if state.closed {
                        return Ok(None);
                    }
                }
            }

            notified.await;
        }
    }

    pub(crate) fn close(&self) {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.closed = true;
        drop(state);
        self.inner.data_notify.notify_waiters();
        self.inner.space_notify.notify_waiters();
        self.inner.close_notify.notify_waiters();
    }
}

impl StreamUpWriter {
    pub(crate) async fn push(&self, chunk: io::Result<Bytes>) -> Result<()> {
        loop {
            let notified = self.inner.space_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            {
                let mut state = self
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if state.closed {
                    return Err(Error::QueueClosed);
                }
                if state.stream_chunks.len() < STREAM_QUEUE_CAPACITY {
                    state.stream_chunks.push_back(chunk);
                    drop(state);
                    self.inner.data_notify.notify_waiters();
                    return Ok(());
                }
            }

            notified.await;
        }
    }

    pub(crate) async fn wait_closed(&self) {
        loop {
            let notified = self.inner.close_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            {
                let state = self
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if state.closed {
                    return;
                }
            }

            notified.await;
        }
    }
}

impl Drop for StreamUpWriter {
    fn drop(&mut self) {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.stream_eof = true;
        drop(state);
        self.inner.data_notify.notify_waiters();
    }
}

#[cfg(test)]
#[path = "../tests/unit/upload_queue.rs"]
mod tests;
