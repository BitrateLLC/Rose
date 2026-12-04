//! Congestion control for the outer connection: quinn's Cubic, this crate's BBR
//! ([`crate::bbr`]) and Brutal, a fixed-rate controller in the spirit of Hysteria's.
//!
//! # Brutal inside quinn
//!
//! Hysteria's Brutal sends at `target / ack_rate` through its own pacer and keeps a
//! window of `2 * target * rtt / ack_rate` so that the window never interferes. quinn's
//! controller interface has one output, the congestion window; its pacer is derived
//! from that window (it refills at `1.25 * window / smoothed_rtt`) and cannot be set.
//! A window sized like Hysteria's would therefore let quinn send at up to twice the
//! target. This controller instead makes the window the limit:
//!
//! ```text
//! window = max(10 packets, target * smoothed_rtt / ack_rate + 1 packet)
//! ```
//!
//! With that window quinn keeps about `target / ack_rate * smoothed_rtt` bytes in
//! flight, i.e. it sends at about `target / ack_rate`. The extra packet is there
//! because quinn stops sending as soon as less than one full packet of the window is
//! free, so one packet of every window is never used. The pacer's 1.25 factor is not
//! compensated, on purpose: the pacer only spreads each window over 80 % of a round
//! trip and is never the limit, so scaling the window by 0.8 would lower the rate by
//! 20 % instead of correcting anything.
//!
//! Consequences, all inherent to the window-only interface:
//!
//! * The real rate is about `target * rtt / (rtt + ack delay)`: a little low, because
//!   bytes stay in flight until their acknowledgement arrives while the smoothed
//!   round-trip time excludes the peer's acknowledgement delay. Over a relay that adds
//!   a 40 ms round trip the tests measure 85 to 95 % of the target.
//! * The 10 packet floor is there so that low rates on short paths do not degrade to
//!   stop-and-wait. Where `target * rtt` is below ten packets (very small round-trip
//!   times, e.g. a LAN or loopback) the floor is the window and the rate is no longer
//!   limited by the target.
//! * The acknowledged fraction is computed in bytes, not packets, because quinn reports
//!   losses in bytes.

use quinn::congestion::{Controller, ControllerFactory, CubicConfig};
use quinn_proto::RttEstimator;
use std::any::Any;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Seconds of acknowledgement history behind the ack rate.
const SLOT_COUNT: usize = 5;
/// The ack rate is taken as 1 until this many packets worth of bytes were observed.
const MIN_SAMPLE_PACKETS: u64 = 50;
/// The ack rate is never taken to be lower than this.
const MIN_ACK_RATE: f64 = 0.8;
/// The window never drops below this many packets.
const MIN_WINDOW_PACKETS: u64 = 10;

/// The congestion control algorithm of an outer connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CongestionControl {
    /// quinn's Cubic (RFC 8312). It takes every loss for congestion and shrinks its
    /// window, which makes it slow on paths that lose packets for other reasons.
    Cubic,
    /// This crate's BBR ([`crate::bbr`]): it follows the measured delivery rate and
    /// does not slow down for loss that is not congestion. The default.
    ///
    /// It is not quinn's BBR, which sends about twice what the path carries through
    /// quinn's own pacer; see the module documentation of [`crate::bbr`].
    #[default]
    Bbr,
    /// A fixed target rate with loss compensation; see the module documentation.
    Brutal,
}

impl fmt::Display for CongestionControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Cubic => "cubic",
            Self::Bbr => "bbr",
            Self::Brutal => "brutal",
        })
    }
}

impl FromStr for CongestionControl {
    type Err = crate::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "cubic" => Ok(Self::Cubic),
            "bbr" => Ok(Self::Bbr),
            "brutal" => Ok(Self::Brutal),
            _ => Err(crate::Error::Config(
                "congestion control must be cubic, bbr or brutal",
            )),
        }
    }
}

/// A controller factory as quinn's transport configuration takes it.
pub type SharedControllerFactory = Arc<dyn ControllerFactory + Send + Sync + 'static>;

/// The factory for quinn's Cubic.
pub fn cubic_factory() -> SharedControllerFactory {
    Arc::new(CubicConfig::default())
}

/// The factory for this crate's BBR, [`crate::bbr::Bbr`].
pub fn bbr_factory() -> SharedControllerFactory {
    Arc::new(crate::bbr::BbrFactory)
}

/// State of one connection's Brutal controller that outlives the controller itself.
#[derive(Debug)]
struct BrutalShared {
    /// Target rate in bytes per second.
    rate: AtomicU64,
    /// The latest ack rate in thousandths, for observers.
    ack_rate_permille: AtomicU32,
}

/// Creates the Brutal controllers of one connection.
///
/// quinn builds a fresh controller whenever the connection moves to a new path. The
/// target rate lives in state owned by this factory, so a rebuilt controller continues
/// with the same rate, and the rate can be changed while the connection runs through a
/// [`BrutalHandle`]. Use one factory per connection.
#[derive(Debug)]
pub struct BrutalFactory {
    shared: Arc<BrutalShared>,
}

impl BrutalFactory {
    /// A factory whose controllers aim at `bytes_per_second`.
    pub fn new(bytes_per_second: u64) -> Arc<Self> {
        Arc::new(Self {
            shared: Arc::new(BrutalShared {
                rate: AtomicU64::new(bytes_per_second),
                ack_rate_permille: AtomicU32::new(1000),
            }),
        })
    }

    /// A handle to read and change the target rate.
    pub fn handle(&self) -> BrutalHandle {
        BrutalHandle {
            shared: self.shared.clone(),
        }
    }
}

impl ControllerFactory for BrutalFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Brutal::new(self.shared.clone(), now, current_mtu))
    }
}

/// Reads and changes the target rate of a connection's Brutal controller.
#[derive(Clone, Debug)]
pub struct BrutalHandle {
    shared: Arc<BrutalShared>,
}

impl BrutalHandle {
    /// The target rate in bytes per second.
    pub fn rate(&self) -> u64 {
        self.shared.rate.load(Ordering::Relaxed)
    }

    /// Changes the target rate. Takes effect with the next packet.
    pub fn set_rate(&self, bytes_per_second: u64) {
        self.shared.rate.store(bytes_per_second, Ordering::Relaxed);
    }

    /// The fraction of sent bytes that was acknowledged over the last seconds, between
    /// 0.8 and 1.
    pub fn ack_rate(&self) -> f64 {
        f64::from(self.shared.ack_rate_permille.load(Ordering::Relaxed)) / 1000.0
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Slot {
    /// The second (since the controller was built) this slot counts, plus one; zero
    /// marks an unused slot.
    stamp: u64,
    acked: u64,
    lost: u64,
}

/// The Brutal congestion controller. See the module documentation.
#[derive(Clone, Debug)]
pub struct Brutal {
    shared: Arc<BrutalShared>,
    mtu: u64,
    epoch: Instant,
    slots: [Slot; SLOT_COUNT],
    ack_rate: f64,
    smoothed_rtt: Option<Duration>,
}

impl Brutal {
    fn new(shared: Arc<BrutalShared>, now: Instant, mtu: u16) -> Self {
        Self {
            shared,
            mtu: u64::from(mtu),
            epoch: now,
            slots: [Slot::default(); SLOT_COUNT],
            ack_rate: 1.0,
            smoothed_rtt: None,
        }
    }

    /// The target rate in bytes per second.
    pub fn target_rate(&self) -> u64 {
        self.shared.rate.load(Ordering::Relaxed)
    }

    /// The acknowledged fraction currently used, between 0.8 and 1.
    pub fn ack_rate(&self) -> f64 {
        self.ack_rate
    }

    fn floor(&self) -> u64 {
        MIN_WINDOW_PACKETS * self.mtu
    }

    fn second(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.epoch).as_secs()
    }

    fn record(&mut self, now: Instant, acked: u64, lost: u64) {
        let second = self.second(now);
        let slot = &mut self.slots[(second % SLOT_COUNT as u64) as usize];
        if slot.stamp != second + 1 {
            *slot = Slot {
                stamp: second + 1,
                acked: 0,
                lost: 0,
            };
        }
        slot.acked += acked;
        slot.lost += lost;
    }

    /// Bytes sent at some earlier time were acknowledged; `rtt` is the smoothed
    /// round-trip time after this acknowledgement.
    fn acked(&mut self, now: Instant, bytes: u64, rtt: Duration) {
        self.smoothed_rtt = Some(rtt);
        self.record(now, bytes, 0);
    }

    /// Bytes were declared lost.
    fn lost(&mut self, now: Instant, bytes: u64) {
        self.record(now, 0, bytes);
        self.update_ack_rate(now);
    }

    fn update_ack_rate(&mut self, now: Instant) {
        let second = self.second(now);
        let (mut acked, mut lost) = (0u64, 0u64);
        for slot in &self.slots {
            // Unused slots and slots older than the window do not count.
            if slot.stamp == 0 || slot.stamp + (SLOT_COUNT as u64) <= second + 1 {
                continue;
            }
            acked += slot.acked;
            lost += slot.lost;
        }
        let total = acked + lost;
        self.ack_rate = if total < MIN_SAMPLE_PACKETS * self.mtu {
            1.0
        } else {
            (acked as f64 / total as f64).max(MIN_ACK_RATE)
        };
        self.shared
            .ack_rate_permille
            .store((self.ack_rate * 1000.0).round() as u32, Ordering::Relaxed);
    }
}

impl Controller for Brutal {
    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.acked(now, bytes, rtt.get());
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        _in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        self.update_ack_rate(now);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        // ECN marks arrive with zero lost bytes and do not slow Brutal down.
        if lost_bytes > 0 {
            self.lost(now, lost_bytes);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu);
    }

    fn window(&self) -> u64 {
        let floor = self.floor();
        let Some(rtt) = self.smoothed_rtt else {
            return floor;
        };
        let window = self.target_rate() as f64 * rtt.as_secs_f64() / self.ack_rate;
        // One packet on top: quinn never fills the last packet of a window. The
        // conversion from a float saturates, the addition has to as well.
        (window as u64).saturating_add(self.mtu).max(floor)
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.floor()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Which controller a connection currently runs, found by inspecting
/// [`quinn::Connection::congestion_state`].
pub fn controller_kind(connection: &quinn::Connection) -> Option<CongestionControl> {
    let state = connection.congestion_state().into_any();
    if state.is::<Brutal>() {
        Some(CongestionControl::Brutal)
    } else if state.is::<crate::bbr::Bbr>() {
        Some(CongestionControl::Bbr)
    } else if state.is::<quinn::congestion::Cubic>() {
        Some(CongestionControl::Cubic)
    } else {
        None
    }
}

#[cfg(test)]
#[path = "../tests/unit/congestion.rs"]
mod tests;
