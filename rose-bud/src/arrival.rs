//! Where a datagram arrived, kept from the moment the socket let it through until a
//! packet of it was authenticated.
//!
//! A datagram passes the socket's filter without a key (sections 8 and 8.2 of
//! `PROTOCOL.md`), so that it arrived on a port says nothing yet: anybody can send
//! a recorded or made-up datagram to any port with any source address written on
//! it. What it says counts once a packet of the datagram was decrypted, and that
//! happens elsewhere: the socket is read by the endpoint's task, a packet is
//! decrypted by the task of its connection, and quinn passes nothing along with
//! the bytes. So the socket leaves a note here under the last sixteen bytes of the
//! packet, its authentication tag, and the key that opens the packet takes the note
//! back out (`crate::packet`).
//!
//! The table has a fixed size and never allocates after it was made. Notes are
//! found by a keyed hash of the tag, and the key is the table's own, so that
//! somebody who reads a tag on the path cannot tell where its note lies, nor make a
//! datagram whose note lands on that of another.

use crate::crypto::TAG_LEN;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Notes of one bucket.
const WAYS: usize = 4;

#[derive(Clone, Copy)]
struct Slot<V> {
    /// The hash of the tag with its lowest bit set; 0: no note.
    fingerprint: u64,
    /// When the note was left, in whatever the user of the table counts.
    stamp: u16,
    value: V,
}

#[derive(Clone, Copy)]
struct Bucket<V> {
    slots: [Slot<V>; WAYS],
    /// The slot that goes next when all are taken.
    cursor: u8,
}

/// A part of the table with a lock of its own.
type Shard<V> = Mutex<Box<[Bucket<V>]>>;

/// Notes of type `V` under authentication tags.
pub(crate) struct ArrivalTable<V> {
    hasher: RandomState,
    /// Every shard has the same number of buckets.
    shards: Box<[Shard<V>]>,
    shard_mask: usize,
    bucket_mask: usize,
    /// Slots that hold a note.
    pending: AtomicUsize,
}

impl<V: Copy> ArrivalTable<V> {
    /// A table of `shards` times `buckets` buckets of four notes each; both numbers
    /// are powers of two. `blank` fills the slots that hold no note.
    pub(crate) fn new(shards: usize, buckets: usize, blank: V) -> Self {
        debug_assert!(shards.is_power_of_two() && buckets.is_power_of_two());
        let bucket = Bucket {
            slots: [Slot {
                fingerprint: 0,
                stamp: 0,
                value: blank,
            }; WAYS],
            cursor: 0,
        };
        Self {
            hasher: RandomState::new(),
            shards: (0..shards)
                .map(|_| Mutex::new(vec![bucket; buckets].into_boxed_slice()))
                .collect(),
            shard_mask: shards - 1,
            bucket_mask: buckets - 1,
            pending: AtomicUsize::new(0),
        }
    }

    /// The fingerprint of `tag`, its shard and its bucket there. The three come from
    /// different bits of one hash.
    fn place(&self, tag: &[u8; TAG_LEN]) -> (u64, usize, usize) {
        let hash = self.hasher.hash_one(tag);
        (
            hash | 1,
            (hash >> 48) as usize & self.shard_mask,
            (hash >> 32) as usize & self.bucket_mask,
        )
    }

    /// Leaves `value` under `tag`, unless a note is there already: the first arrival
    /// of a packet is the one that counts, and a copy of the datagram that comes
    /// later, before the packet was decrypted, must not put its own port in place of
    /// it. In a full bucket the slots give way in turn, one for each note that
    /// finds the bucket full: that is the note left longest ago as long as the
    /// bucket stays full, and need not be once a slot was read and taken again.
    pub(crate) fn insert(&self, tag: &[u8; TAG_LEN], value: V, stamp: u16) {
        let (fingerprint, shard, bucket) = self.place(tag);
        let mut shard = self.shards[shard].lock().unwrap_or_else(|e| e.into_inner());
        let bucket = &mut shard[bucket];
        if bucket
            .slots
            .iter()
            .any(|slot| slot.fingerprint == fingerprint)
        {
            return;
        }
        let note = Slot {
            fingerprint,
            stamp,
            value,
        };
        match bucket.slots.iter_mut().find(|slot| slot.fingerprint == 0) {
            Some(slot) => {
                *slot = note;
                self.pending.fetch_add(1, Ordering::Relaxed);
            }
            None => {
                bucket.slots[usize::from(bucket.cursor) % WAYS] = note;
                bucket.cursor = (bucket.cursor + 1) % WAYS as u8;
            }
        }
    }

    /// Takes the note under `tag` out: a note is read once.
    pub(crate) fn take(&self, tag: &[u8; TAG_LEN]) -> Option<V> {
        let (fingerprint, shard, bucket) = self.place(tag);
        let mut shard = self.shards[shard].lock().unwrap_or_else(|e| e.into_inner());
        let slot = shard[bucket]
            .slots
            .iter_mut()
            .find(|slot| slot.fingerprint == fingerprint)?;
        slot.fingerprint = 0;
        self.pending.fetch_sub(1, Ordering::Relaxed);
        Some(slot.value)
    }

    /// How many notes wait. Exact when nothing else runs; whoever only asks whether
    /// there are any reads it without a lock.
    pub(crate) fn pending(&self) -> usize {
        self.pending.load(Ordering::Relaxed)
    }

    /// Drops the notes that were left at least `age` before `now` (both as `stamp`
    /// counts, around the end of its range as well): the packet of such a note was
    /// never decrypted, and never will be. Returns how many went.
    pub(crate) fn expire(&self, now: u16, age: u16) -> usize {
        let mut gone = 0;
        for shard in &self.shards {
            let mut shard = shard.lock().unwrap_or_else(|e| e.into_inner());
            let mut here = 0;
            for slot in shard.iter_mut().flat_map(|bucket| bucket.slots.iter_mut()) {
                if slot.fingerprint != 0 && now.wrapping_sub(slot.stamp) >= age {
                    slot.fingerprint = 0;
                    here += 1;
                }
            }
            if here > 0 {
                self.pending.fetch_sub(here, Ordering::Relaxed);
                gone += here;
            }
        }
        gone
    }
}

/// Calls `note` with the authentication tag of every packet of an unmasked datagram
/// whose arrival may count once it was decrypted: Handshake packets and the 1-RTT
/// packet. Not an Initial packet, which anybody with the server public key can
/// make, and not a 0-RTT packet, which is the same again when its first flight is
/// sent again (section 9 of `PROTOCOL.md`: a server that lost its table of first
/// flights takes one twice).
pub(crate) fn each_tag(datagram: &[u8], mut note: impl FnMut(&[u8; TAG_LEN])) {
    use crate::wire::{FIXED_BIT, LongHeader, LongType};
    let mut rest = datagram;
    while let Some(first) = rest.first() {
        if first & 0x80 == 0 {
            // A 1-RTT packet has no length: it is the rest of the datagram. What
            // has no fixed bit is no packet (padding behind the last one).
            if first & FIXED_BIT != 0
                && let Some(tag) = rest.last_chunk::<TAG_LEN>()
            {
                note(tag);
            }
            return;
        }
        let Some(header) = LongHeader::parse(rest) else {
            return;
        };
        // A Retry packet has no length either, and nothing behind it.
        if header.packet_len == 0 {
            return;
        }
        let packet = &rest[..header.packet_len];
        if header.ty == LongType::Handshake
            && packet.len() >= header.pn_offset + TAG_LEN
            && let Some(tag) = packet.last_chunk::<TAG_LEN>()
        {
            note(tag);
        }
        rest = &rest[header.packet_len..];
    }
}

#[cfg(test)]
#[path = "../tests/unit/arrival.rs"]
mod tests;
