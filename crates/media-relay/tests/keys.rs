//! Key presses seen in the media: a leg's RTP events (RFC
//! 4733) are reported once each, when the key is released, and pass on to
//! the peer as before.

use media_relay::{Decision, Event, Table, Timing};
use std::net::SocketAddr;

const TIMING: Timing = Timing {
    rebind_after_ms: 2_000,
    media_timeout_ms: 60_000,
};

const A_PHONE: &str = "192.0.2.10:4000";
const B_PHONE: &str = "198.51.100.20:5000";

fn address(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// A, whose events are payload type 101 on a clock of 8 kHz, relayed to B.
struct Bridge {
    table: Table,
    a: usize,
    sequence: u16,
    now: u64,
    forwarded: usize,
}

impl Bridge {
    fn new() -> Self {
        let mut table = Table::new(TIMING);
        let a = table.add(1, 0xaaaa_0000, 1_000, 50_000, [1; 12], 0);
        let b = table.add(2, 0xbbbb_0000, 2_000, 90_000, [2; 12], 0);
        table.bridge(a, b);
        table.set_clock_rate(a, 8_000);
        table.set_clock_rate(b, 8_000);
        table.set_event_payload_type(a, Some(101), true);
        let mut bridge = Self {
            table,
            a,
            sequence: 0,
            now: 0,
            forwarded: 0,
        };
        let mut events = Vec::new();
        let mut first = [0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x22, 0x22, 0xff];
        bridge
            .table
            .process(b, address(B_PHONE), &mut first, 13, 0, 0, &mut events);
        bridge
    }

    /// A sends a packet; the key presses the relay reports for it.
    fn send(&mut self, payload_type: u8, timestamp: u32, payload: &[u8]) -> Vec<(u8, u32)> {
        self.sequence += 1;
        self.now += 20;
        let mut packet = vec![0x80, payload_type];
        packet.extend_from_slice(&self.sequence.to_be_bytes());
        packet.extend_from_slice(&timestamp.to_be_bytes());
        packet.extend_from_slice(&0x1111u32.to_be_bytes());
        packet.extend_from_slice(payload);
        let length = packet.len();
        let mut events = Vec::new();
        let decision = self.table.process(
            self.a,
            address(A_PHONE),
            &mut packet,
            length,
            self.now,
            self.now * 1_000_000,
            &mut events,
        );
        if matches!(decision, Decision::Forward { .. }) {
            self.forwarded += 1;
        }
        events
            .into_iter()
            .filter_map(|event| match event {
                Event::Key {
                    leg,
                    event,
                    held_ms,
                } => {
                    assert_eq!(leg, 1);
                    Some((event, held_ms))
                }
                _ => None,
            })
            .collect()
    }

    fn audio(&mut self, timestamp: u32) -> Vec<(u8, u32)> {
        self.send(0, timestamp, &[0xff; 160])
    }

    /// An event packet: the key, whether it is released, and how long it
    /// has been held so far, in units of the clock.
    fn event(&mut self, timestamp: u32, key: u8, end: bool, units: u16) -> Vec<(u8, u32)> {
        let [high, low] = units.to_be_bytes();
        self.send(
            101,
            timestamp,
            &[key, if end { 0x8a } else { 0x0a }, high, low],
        )
    }

    /// A whole key press as a phone sends it: packets every 20 ms while
    /// held, and the end three times. Returns all that was reported.
    fn press(&mut self, timestamp: u32, key: u8, milliseconds: u16) -> Vec<(u8, u32)> {
        let mut reported = Vec::new();
        for held in (20..milliseconds).step_by(20) {
            reported.extend(self.event(timestamp, key, false, 8 * held));
        }
        for _ in 0..3 {
            reported.extend(self.event(timestamp, key, true, 8 * milliseconds));
        }
        reported
    }
}

#[test]
fn a_key_press_is_reported_once_when_the_key_is_released() {
    let mut bridge = Bridge::new();
    bridge.audio(160);
    assert_eq!(bridge.press(320, 5, 100), [(5, 100)]);
    // Every packet of it went on to the peer as before.
    assert_eq!(bridge.forwarded, 1 + 4 + 3);
    // The next key, and the star.
    bridge.audio(1_600);
    assert_eq!(bridge.press(1_760, 10, 240), [(10, 240)]);
    assert_eq!(bridge.table.counters.keys, 2);
}

#[test]
fn a_key_whose_end_was_lost_is_reported_by_what_follows() {
    // Audio follows a key press whose three end packets were all lost.
    let mut bridge = Bridge::new();
    assert!(bridge.event(320, 7, false, 160).is_empty());
    assert!(bridge.event(320, 7, false, 320).is_empty());
    assert_eq!(bridge.audio(800), [(7, 40)]);
    // Late packets of that key change nothing.
    assert!(bridge.event(320, 7, true, 480).is_empty());
    assert!(bridge.audio(960).is_empty());

    // The next key follows at once.
    let mut bridge = Bridge::new();
    assert!(bridge.event(320, 7, false, 160).is_empty());
    assert_eq!(bridge.event(1_000, 8, false, 160), [(7, 20)]);
    assert_eq!(bridge.event(1_000, 8, true, 320), [(8, 40)]);
}

#[test]
fn a_key_held_longer_than_one_event_can_say_is_one_key_press() {
    // At 8 kHz an event's duration ends at 65,535 units, 8.2 s; a key
    // held on is carried on in a new event that starts where it ended.
    let mut bridge = Bridge::new();
    assert!(bridge.event(1_000, 3, false, 60_000).is_empty());
    assert!(bridge.event(1_000, 3, false, 65_535).is_empty());
    assert!(bridge.event(66_535, 3, false, 8_000).is_empty());
    assert_eq!(bridge.event(66_535, 3, true, 14_465), [(3, 10_000)]);
}

#[test]
fn what_is_not_a_key_is_not_reported() {
    let mut bridge = Bridge::new();
    // An event that is no key (a tone, number 36).
    assert!(bridge.event(320, 36, true, 800).is_empty());
    // A packet too short to be an event.
    assert!(bridge.send(101, 640, &[5, 0x8a]).is_empty());
    // An older event's packet after a newer one.
    assert_eq!(bridge.event(2_000, 1, true, 800), [(1, 100)]);
    assert!(bridge.event(1_000, 2, true, 800).is_empty());
    // A leg that was not told its number for events reports none.
    let mut bridge = Bridge::new();
    bridge.table.set_event_payload_type(bridge.a, None, true);
    assert!(bridge.press(320, 5, 100).is_empty());
}

#[test]
fn a_flood_of_key_presses_is_bounded() {
    // A thousand keys in half a second: no more than 20 are reported,
    // the rest counted.
    let mut bridge = Bridge::new();
    let mut reported = 0;
    for n in 0..1_000u32 {
        bridge.now = u64::from(n / 2);
        reported += bridge.event(1_000 + 8 * n, (n % 10) as u8, true, 8).len();
    }
    assert_eq!(reported, 20);
    assert_eq!(
        bridge.table.counters.keys + bridge.table.counters.keys_dropped,
        1_000
    );
}

/// Where the peer has no telephone events, a leg's events end at the
/// relay: the key is reported, and nothing of it is sent on.
#[test]
fn events_the_peer_cannot_take_end_here() {
    let mut bridge = Bridge::new();
    bridge
        .table
        .set_event_payload_type(bridge.a, Some(101), false);
    bridge.audio(160);
    assert_eq!(bridge.press(320, 5, 100), [(5, 100)]);
    assert_eq!(bridge.forwarded, 1);
    bridge.audio(1_600);
    assert_eq!(bridge.forwarded, 2);
}

/// A key press of our own making toward a leg: the event's last packet,
/// three times, in our stream to it, which goes on after it without a
/// number used twice.
#[test]
fn a_key_press_is_sent_as_events_toward_a_leg() {
    let mut bridge = Bridge::new();
    // A's audio is relayed to B, in our stream toward B.
    let relayed = |bridge: &mut Bridge, timestamp: u32| -> u16 {
        bridge.sequence += 1;
        let mut packet = vec![0x80, 0];
        packet.extend_from_slice(&bridge.sequence.to_be_bytes());
        packet.extend_from_slice(&timestamp.to_be_bytes());
        packet.extend_from_slice(&0x1111u32.to_be_bytes());
        packet.extend_from_slice(&[0xff; 160]);
        let length = packet.len();
        let decision = bridge.table.process(
            bridge.a,
            address(A_PHONE),
            &mut packet,
            length,
            0,
            0,
            &mut Vec::new(),
        );
        assert!(matches!(decision, Decision::Forward { .. }));
        u16::from_be_bytes([packet[2], packet[3]])
    };
    let before = relayed(&mut bridge, 160);
    // B is slot 1; its number for events is 96, its clock 8 kHz.
    let mut sequences = Vec::new();
    for round in 0..3 {
        let mut buffer = [0u8; 64];
        let (to, length) = bridge
            .table
            .write_key(1, 96, 5, 160, round == 0, &mut buffer, 0)
            .expect("B was heard");
        assert_eq!(to, address(B_PHONE));
        assert_eq!(length, 16);
        // Marked on the first; B's number; key 5, ended, 160 ms as 1,280.
        assert_eq!(buffer[1], if round == 0 { 0x80 | 96 } else { 96 });
        assert_eq!(buffer[12], 5);
        assert_eq!(buffer[13] & 0x80, 0x80);
        assert_eq!(u16::from_be_bytes([buffer[14], buffer[15]]), 1_280);
        assert_eq!(buffer[8..12], 0xbbbb_0000u32.to_be_bytes());
        sequences.push(u16::from_be_bytes([buffer[2], buffer[3]]));
    }
    assert_eq!(sequences, [before + 1, before + 2, before + 3]);
    assert_eq!(relayed(&mut bridge, 320), before + 4);
    assert_eq!(bridge.table.counters.keys_sent, 1);
    // A leg never heard has nowhere to send it.
    assert!(bridge
        .table
        .write_key(bridge.a + 5, 96, 5, 160, true, &mut [0u8; 64], 0)
        .is_none());
}
