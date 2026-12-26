use super::*;

const RTO: u32 = 300;

/// Sends whatever the windows allow and returns the numbers that went out.
fn send(window: &mut SendWindow, now_ms: u32, retransmit: bool) -> Vec<u32> {
    let clock = SendClock { now_ms, rto: RTO };
    let mut packets = Vec::new();
    let mut batch = PacketBatch {
        conv: 1,
        mtu: 1350,
        packets: &mut packets,
    };
    if retransmit {
        window.retransmit_due(clock, &mut batch);
    }
    window.send_new(u32::MAX / 4, clock, &mut batch);
    packets
        .iter()
        .flat_map(|packet| crate::segment::parse_segments(packet, 64))
        .filter_map(|segment| match segment {
            Segment::Data { number, .. } => Some(number),
            _ => None,
        })
        .collect()
}

fn filled(count: u32) -> SendWindow {
    let mut window = SendWindow::new(2048);
    for _ in 0..count {
        window.push(Bytes::from_static(b"data"));
    }
    window
}

#[test]
fn the_congestion_window_opens_while_acknowledgements_arrive() {
    let mut window = filled(2000);
    assert_eq!(send(&mut window, 0, true).len() as u32, INITIAL_REMOTE_WINDOW);
    for tick in 1..=20 {
        window.ack_below(window.unsent);
        send(&mut window, tick * 50, true);
        window.end_round();
    }
    assert!(window.cwnd > 8 * INITIAL_REMOTE_WINDOW, "stuck at {}", window.cwnd);
}

#[test]
fn the_congestion_window_does_not_grow_without_acknowledgements() {
    let mut window = filled(2000);
    for tick in 0..5 {
        send(&mut window, tick, true);
        window.end_round();
    }
    assert_eq!(window.cwnd, INITIAL_REMOTE_WINDOW);
}

#[test]
fn an_overtaken_segment_is_repeated_early_and_only_once_per_round_trip() {
    let mut window = filled(10);
    assert_eq!(send(&mut window, 0, true).len(), 10);
    for number in 1..10 {
        window.ack(number);
    }
    for _ in 0..3 {
        window.fast_ack(10, 0, RTO);
    }
    assert_eq!(send(&mut window, 10, true), [0]);
    // ACKs for segments sent before the repeat say nothing about the repeat.
    window.fast_ack(10, 0, RTO);
    assert_eq!(send(&mut window, 20, true), [] as [u32; 0]);
    window.ack(0);
    assert!(window.is_empty() && window.in_flight == 0);
}

#[test]
fn acknowledgements_for_data_never_sent_are_ignored() {
    let mut window = filled(100);
    let sent = send(&mut window, 0, true).len() as u32;
    window.ack_below(sent + 1);
    window.ack(sent);
    window.ack(u32::MAX);
    assert_eq!((window.una, window.in_flight), (0, sent));
}

#[test]
fn numbers_may_wrap_around() {
    let mut window = SendWindow::new(2048);
    (window.una, window.unsent, window.nxt) = (u32::MAX - 1, u32::MAX - 1, u32::MAX - 1);
    for _ in 0..4 {
        window.push(Bytes::from_static(b"data"));
    }
    let clock = SendClock { now_ms: u32::MAX, rto: RTO };
    let mut packets = Vec::new();
    let mut batch = PacketBatch { conv: 1, mtu: 1350, packets: &mut packets };
    window.send_new(100, clock, &mut batch);
    assert_eq!(window.in_flight, 4);
    window.ack(0);
    assert_eq!(window.una, u32::MAX - 1);
    window.ack_below(2);
    assert!(window.is_empty() && window.in_flight == 0);
}
