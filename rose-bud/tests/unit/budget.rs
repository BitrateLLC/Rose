use super::*;

const MIB: usize = 1 << 20;

#[test]
fn the_queue_holds_75_ms_of_the_sending_rate() {
    // 1.25 MB/s (a window of 125 kB at 100 ms): 75 ms are 93750 bytes.
    let limit = queue_limit(125_000, Duration::from_millis(100), 1200, MIB);
    assert_eq!(limit, 93_750);
    // Ten times the rate, ten times the queue, up to the size of the buffer.
    let limit = queue_limit(1_250_000, Duration::from_millis(100), 1200, MIB);
    assert_eq!(limit, 937_500);
    let limit = queue_limit(12_500_000, Duration::from_millis(100), 1200, MIB);
    assert_eq!(limit, MIB);
}

#[test]
fn the_queue_always_holds_32_datagrams() {
    // 100 kB/s: 75 ms would be six packets, too few for a burst of an application.
    let limit = queue_limit(10_000, Duration::from_millis(100), 1200, MIB);
    assert_eq!(limit, 32 * 1200);
    // ... unless the buffer itself is smaller.
    let limit = queue_limit(10_000, Duration::from_millis(100), 1200, 10_000);
    assert_eq!(limit, 10_000);
}

#[test]
fn an_unknown_round_trip_time_does_not_limit() {
    assert_eq!(queue_limit(12_000, Duration::ZERO, 1200, MIB), MIB);
}
