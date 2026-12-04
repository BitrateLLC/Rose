use super::*;

const MTU: u16 = 1200;

fn brutal(rate: u64, now: Instant) -> (Brutal, BrutalHandle) {
    let factory = BrutalFactory::new(rate);
    let handle = factory.handle();
    (Brutal::new(factory.shared.clone(), now, MTU), handle)
}

#[test]
fn names_round_trip() {
    for control in [
        CongestionControl::Cubic,
        CongestionControl::Bbr,
        CongestionControl::Brutal,
    ] {
        assert_eq!(
            control.to_string().parse::<CongestionControl>().unwrap(),
            control
        );
    }
    assert!("reno".parse::<CongestionControl>().is_err());
    assert_eq!(CongestionControl::default(), CongestionControl::Bbr);
}

#[test]
fn window_is_rate_times_rtt_plus_one_packet() {
    let now = Instant::now();
    let (mut controller, _) = brutal(1_000_000, now);
    // Before any round-trip sample: the floor of ten packets.
    assert_eq!(controller.window(), 12_000);
    assert_eq!(controller.initial_window(), 12_000);
    controller.acked(now, 1200, Duration::from_millis(100));
    assert_eq!(controller.window(), 100_000 + 1200);
    controller.acked(now, 1200, Duration::from_millis(250));
    assert_eq!(controller.window(), 250_000 + 1200);
}

#[test]
fn window_has_a_floor_of_ten_packets() {
    let now = Instant::now();
    let (mut controller, handle) = brutal(100_000, now);
    // 100 kB/s over 20 ms is 2000 bytes: far below ten packets.
    controller.acked(now, 1200, Duration::from_millis(20));
    assert_eq!(controller.window(), 12_000);
    controller.on_mtu_update(1400);
    assert_eq!(controller.window(), 14_000);
    // A zero rate never yields a zero window.
    handle.set_rate(0);
    assert_eq!(controller.window(), 14_000);
}

#[test]
fn rate_changes_take_effect_at_once() {
    let now = Instant::now();
    let (mut controller, handle) = brutal(1_000_000, now);
    controller.acked(now, 1200, Duration::from_millis(100));
    handle.set_rate(4_000_000);
    assert_eq!(handle.rate(), 4_000_000);
    assert_eq!(controller.target_rate(), 4_000_000);
    assert_eq!(controller.window(), 400_000 + 1200);
}

#[test]
fn ack_rate_needs_fifty_packets_of_samples() {
    let now = Instant::now();
    let (mut controller, handle) = brutal(1_000_000, now);
    // 39 packets acknowledged and 10 lost: 49 packets, not enough yet.
    for _ in 0..39 {
        controller.acked(now, 1200, Duration::from_millis(100));
    }
    controller.lost(now, 10 * 1200);
    assert_eq!(controller.ack_rate(), 1.0);
    assert_eq!(controller.window(), 100_000 + 1200);
    // One more acknowledged packet completes the sample: 40 of 50.
    controller.acked(now, 1200, Duration::from_millis(100));
    controller.update_ack_rate(now);
    assert!((controller.ack_rate() - 0.8).abs() < 1e-9);
    assert_eq!(controller.window(), 125_000 + 1200);
    assert!((handle.ack_rate() - 0.8).abs() < 1e-9);
}

#[test]
fn ack_rate_compensates_loss_in_bytes() {
    let now = Instant::now();
    let (mut controller, _) = brutal(1_000_000, now);
    for _ in 0..90 {
        controller.acked(now, 1200, Duration::from_millis(100));
    }
    // quinn reports a batch of lost packets as one number of bytes.
    controller.lost(now, 10 * 1200);
    assert!((controller.ack_rate() - 0.9).abs() < 1e-9);
    assert_eq!(controller.window(), 111_111 + 1200);
}

#[test]
fn ack_rate_is_clamped_at_eighty_percent() {
    let now = Instant::now();
    let (mut controller, _) = brutal(1_000_000, now);
    for _ in 0..50 {
        controller.acked(now, 1200, Duration::from_millis(100));
    }
    controller.lost(now, 50 * 1200);
    assert_eq!(controller.ack_rate(), MIN_ACK_RATE);
    assert_eq!(controller.window(), 125_000 + 1200);
}

#[test]
fn ack_rate_window_slides() {
    let start = Instant::now();
    let (mut controller, _) = brutal(1_000_000, start);
    for _ in 0..80 {
        controller.acked(start, 1200, Duration::from_millis(100));
    }
    controller.lost(start, 20 * 1200);
    assert!((controller.ack_rate() - 0.8).abs() < 1e-9);

    // Four seconds later the loss still counts.
    let later = start + Duration::from_secs(4);
    for _ in 0..100 {
        controller.acked(later, 1200, Duration::from_millis(100));
    }
    controller.update_ack_rate(later);
    assert!((controller.ack_rate() - 0.9).abs() < 1e-9);

    // After five seconds it has left the window.
    let later = start + Duration::from_secs(5);
    controller.update_ack_rate(later);
    assert_eq!(controller.ack_rate(), 1.0);

    // Much later nothing is left at all, and too few new samples mean no estimate.
    let much_later = start + Duration::from_secs(60);
    controller.lost(much_later, 5 * 1200);
    assert_eq!(controller.ack_rate(), 1.0);
}

#[test]
fn slots_are_reused_without_mixing_seconds() {
    let start = Instant::now();
    let (mut controller, _) = brutal(1_000_000, start);
    controller.lost(start, 100 * 1200);
    // Same slot index, five seconds later: the old content must not leak in.
    let later = start + Duration::from_secs(SLOT_COUNT as u64);
    for _ in 0..100 {
        controller.acked(later, 1200, Duration::from_millis(100));
    }
    controller.update_ack_rate(later);
    assert_eq!(controller.ack_rate(), 1.0);
}

#[test]
fn congestion_signals_without_loss_are_ignored() {
    let now = Instant::now();
    let (mut controller, _) = brutal(1_000_000, now);
    for _ in 0..100 {
        controller.acked(now, 1200, Duration::from_millis(100));
    }
    // An ECN mark: zero lost bytes.
    controller.on_congestion_event(now, now, false, 0);
    controller.on_end_acks(now, 0, false, None);
    assert_eq!(controller.ack_rate(), 1.0);
    // Persistent congestion does not collapse the window either.
    controller.on_congestion_event(now, now, true, 1200);
    assert!(controller.window() >= 100_000);
}

#[test]
fn rebuilt_controllers_share_the_rate() {
    let now = Instant::now();
    let factory = BrutalFactory::new(2_000_000);
    let handle = factory.handle();
    let first = factory.clone().build(now, MTU);
    handle.set_rate(3_000_000);
    // quinn builds a new controller when the path changes.
    let second = factory.clone().build(now, 1400);
    let first = first
        .into_any()
        .downcast::<Brutal>()
        .expect("a Brutal controller");
    let second = second
        .into_any()
        .downcast::<Brutal>()
        .expect("a Brutal controller");
    assert_eq!(first.target_rate(), 3_000_000);
    assert_eq!(second.target_rate(), 3_000_000);
    assert_eq!(second.window(), 14_000);

    // A clone (quinn clones the controller for `congestion_state`) follows too.
    let cloned = first.clone_box();
    handle.set_rate(1);
    let cloned = cloned
        .into_any()
        .downcast::<Brutal>()
        .expect("a Brutal controller");
    assert_eq!(cloned.target_rate(), 1);
}

#[test]
fn stock_factories_build_their_controllers() {
    let now = Instant::now();
    assert!(
        cubic_factory()
            .build(now, MTU)
            .into_any()
            .is::<quinn::congestion::Cubic>()
    );
    assert!(
        bbr_factory()
            .build(now, MTU)
            .into_any()
            .is::<crate::bbr::Bbr>()
    );
}

#[test]
fn window_arithmetic_does_not_overflow() {
    let now = Instant::now();
    let (mut controller, handle) = brutal(u64::MAX, now);
    controller.acked(now, 1200, Duration::from_secs(10));
    assert_eq!(controller.window(), u64::MAX);
    handle.set_rate(u64::MAX - 1);
    assert_eq!(controller.window(), u64::MAX);
}
