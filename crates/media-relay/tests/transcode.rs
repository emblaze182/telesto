//! A leg's transcode stage, with simulated time: A-law arriving on one leg
//! leaves as µ-law toward the other, by way of linear audio.

use audio::g711::{alaw_to_linear, linear_to_alaw, linear_to_mulaw, mulaw_to_linear};
use media_relay::{
    parse, payload_length, Codec, Decision, DropReason, Table, Timing, Transcode, Transcoder,
    Wishes,
};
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

fn rtp(payload_type: u8, sequence: u16, timestamp: u32, ssrc: u32, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x80, payload_type];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&timestamp.to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

/// A tone as A-law bytes, `samples` long, starting at sample `from`.
fn alaw_tone(from: usize, samples: usize) -> Vec<u8> {
    (from..from + samples)
        .map(|n| {
            let value = 8_000.0 * (2.0 * std::f64::consts::PI * 400.0 * n as f64 / 8_000.0).sin();
            linear_to_alaw(value as i16)
        })
        .collect()
}

/// What the stage must make of A-law bytes: each through linear to µ-law.
fn as_mulaw(alaw: &[u8]) -> Vec<u8> {
    alaw.iter()
        .map(|&byte| linear_to_mulaw(alaw_to_linear(byte)))
        .collect()
}

/// A, which sends A-law as payload type 8 and events as 101, bridged to
/// B, which takes µ-law as 0 and events as 96. Both at 8 kHz.
struct Bridge {
    table: Table,
    a: usize,
    b: usize,
}

impl Bridge {
    fn new() -> Self {
        let mut table = Table::new(TIMING);
        let a = table.add(1, 0xaaaa_0000, 1_000, 50_000, [1; 12], 0);
        let b = table.add(2, 0xbbbb_0000, 2_000, 90_000, [2; 12], 0);
        table.bridge(a, b);
        for slot in [a, b] {
            table.set_clock_rate(slot, 8_000);
        }
        table.map_payload_types(a, &[(8, 0), (101, 96)]);
        table.map_payload_types(b, &[(0, 8), (96, 101)]);
        table.set_transcode(
            a,
            Some(Box::new(Transcoder::new(Transcode {
                from: Codec::Pcma,
                from_payload_type: 8,
                to: Codec::Pcmu,
                to_payload_type: 0,
                event_payload_type: Some(101),
                to_wishes: Wishes::default(),
            }))),
        );
        table.set_transcode(
            b,
            Some(Box::new(Transcoder::new(Transcode {
                from: Codec::Pcmu,
                from_payload_type: 0,
                to: Codec::Pcma,
                to_payload_type: 8,
                event_payload_type: Some(96),
                to_wishes: Wishes::default(),
            }))),
        );
        let mut bridge = Self { table, a, b };
        // B latches with a packet of its own, so A's audio has where to go.
        let mut first = rtp(0, 1, 160, 0x2222, &[0xff; 160]);
        bridge.send(bridge.b, B_PHONE, &mut first, 0);
        bridge
    }

    fn send(&mut self, slot: usize, from: &str, packet: &mut Vec<u8>, now: u64) -> Decision {
        let length = packet.len();
        // Room for whatever the stage writes.
        packet.resize(length + 400, 0);
        let mut events = Vec::new();
        let decision = self.table.process(
            slot,
            address(from),
            packet,
            length,
            now,
            now * 1_000_000,
            &mut events,
        );
        if let Decision::Forward { length, .. } = decision {
            packet.truncate(length);
        }
        decision
    }

    /// A sends `payload` as A-law; what B is sent, if anything.
    fn a_sends(&mut self, sequence: u16, timestamp: u32, payload: &[u8]) -> Option<Vec<u8>> {
        let mut packet = rtp(8, sequence, timestamp, 0x1111, payload);
        match self.send(self.a, A_PHONE, &mut packet, u64::from(timestamp) / 8) {
            Decision::Forward { slot, to, .. } => {
                assert_eq!((slot, to), (self.b, address(B_PHONE)));
                Some(packet)
            }
            Decision::Held => None,
            other => panic!("{other:?}"),
        }
    }
}

/// A 20 ms packet of A-law leaves as a 20 ms packet of µ-law: every byte
/// through linear audio, in a stream of ours.
#[test]
fn a_law_arrives_and_mu_law_leaves() {
    let mut bridge = Bridge::new();
    let mut last = None;
    for n in 0..5u32 {
        let alaw = alaw_tone(n as usize * 160, 160);
        let sent = bridge
            .a_sends(10 + n as u16, 4_000 + n * 160, &alaw)
            .expect("a whole frame leaves at once");
        let header = parse(&sent).unwrap();
        assert_eq!(header.payload_type, 0);
        assert_eq!(header.ssrc, 0xbbbb_0000);
        assert_eq!(header.marker, n == 0, "only the first starts a talkspurt");
        assert_eq!(payload_length(&sent), 160);
        assert_eq!(&sent[12..], &as_mulaw(&alaw)[..]);
        if let Some((sequence, timestamp)) = last {
            assert_eq!(header.sequence, sequence + 1);
            assert_eq!(header.timestamp, timestamp + 160);
        } else {
            // Our stream toward B goes on from where it started.
            assert_eq!(header.sequence, 2_000);
            assert_eq!(header.timestamp, 90_000 + 160);
        }
        last = Some((header.sequence, header.timestamp));
    }
    assert_eq!(bridge.table.counters.transcoded, 5);
}

/// The other way at the same time: µ-law from B leaves as A-law toward A.
#[test]
fn each_way_has_its_own_stage() {
    let mut bridge = Bridge::new();
    bridge.a_sends(10, 4_000, &alaw_tone(0, 160)).unwrap();
    let mulaw: Vec<u8> = (0..160)
        .map(|n| linear_to_mulaw(n * 150 - 12_000))
        .collect();
    let mut packet = rtp(0, 2, 320, 0x2222, &mulaw);
    let decision = bridge.send(bridge.b, B_PHONE, &mut packet, 40);
    assert!(
        matches!(decision, Decision::Forward { slot, .. } if slot == bridge.a),
        "{decision:?}"
    );
    let header = parse(&packet).unwrap();
    assert_eq!((header.payload_type, header.ssrc), (8, 0xaaaa_0000));
    let wanted: Vec<u8> = mulaw
        .iter()
        .map(|&byte| linear_to_alaw(mulaw_to_linear(byte)))
        .collect();
    assert_eq!(&packet[12..], &wanted[..]);
}

/// Packets of 10 ms: nothing leaves until a frame is whole, and then one
/// packet of 20 ms, timed from the first of its samples.
#[test]
fn short_packets_are_gathered_into_frames() {
    let mut bridge = Bridge::new();
    let first = alaw_tone(0, 80);
    let second = alaw_tone(80, 80);
    assert!(bridge.a_sends(10, 4_000, &first).is_none());
    let sent = bridge
        .a_sends(11, 4_080, &second)
        .expect("the frame is whole");
    assert_eq!(payload_length(&sent), 160);
    let whole = [first, second].concat();
    assert_eq!(&sent[12..], &as_mulaw(&whole)[..]);
    let start = parse(&sent).unwrap().timestamp;
    // The next pair is one frame later.
    assert!(bridge.a_sends(12, 4_160, &alaw_tone(160, 80)).is_none());
    let next = bridge.a_sends(13, 4_240, &alaw_tone(240, 80)).unwrap();
    assert_eq!(parse(&next).unwrap().timestamp, start + 160);
}

/// A packet of 40 ms leaves as one packet of 40 ms: two frames, joined.
#[test]
fn a_long_packet_leaves_as_one() {
    let mut bridge = Bridge::new();
    let alaw = alaw_tone(0, 320);
    let sent = bridge.a_sends(10, 4_000, &alaw).unwrap();
    assert_eq!(payload_length(&sent), 320);
    assert_eq!(&sent[12..], &as_mulaw(&alaw)[..]);
    let start = parse(&sent).unwrap().timestamp;
    let next = bridge.a_sends(11, 4_320, &alaw_tone(320, 160)).unwrap();
    assert_eq!(parse(&next).unwrap().timestamp, start + 320);
}

/// A packet lost on the way in is the same gap on the way out: the next
/// one keeps its place in time, and the sequence goes on by one, so the
/// peer sees a pause, not a loss it must ask about.
#[test]
fn a_gap_on_the_way_in_is_the_same_gap_on_the_way_out() {
    let mut bridge = Bridge::new();
    let first = bridge.a_sends(10, 4_000, &alaw_tone(0, 160)).unwrap();
    // Sequence 11, at 4,160, never arrives.
    let third = bridge.a_sends(12, 4_320, &alaw_tone(320, 160)).unwrap();
    let (first, third) = (parse(&first).unwrap(), parse(&third).unwrap());
    assert_eq!(third.timestamp, first.timestamp + 320);
    assert_eq!(third.sequence, first.sequence + 1);
}

/// A packet older than what was decoded is dropped: a decoder cannot go
/// back. A repeat of the last one is such a packet.
#[test]
fn a_late_packet_is_dropped() {
    let mut bridge = Bridge::new();
    bridge.a_sends(10, 4_000, &alaw_tone(0, 160)).unwrap();
    bridge.a_sends(12, 4_320, &alaw_tone(320, 160)).unwrap();
    for (sequence, timestamp) in [(11u16, 4_160u32), (12, 4_320)] {
        let mut late = rtp(8, sequence, timestamp, 0x1111, &alaw_tone(160, 160));
        let decision = bridge.send(bridge.a, A_PHONE, &mut late, 600);
        assert_eq!(decision, Decision::Drop(DropReason::Late));
    }
    assert_eq!(bridge.table.counters.transcode_dropped, 2);
    // The stream goes on.
    assert!(bridge.a_sends(13, 4_480, &alaw_tone(480, 160)).is_some());
}

/// Half a frame held when the arriving stream pauses does not join what
/// comes after the pause.
#[test]
fn what_is_held_does_not_join_audio_after_a_pause() {
    let mut bridge = Bridge::new();
    assert!(bridge.a_sends(10, 4_000, &alaw_tone(0, 80)).is_none());
    // A second later, a whole frame.
    let alaw = alaw_tone(8_000, 160);
    let sent = bridge.a_sends(11, 12_000, &alaw).unwrap();
    assert_eq!(&sent[12..], &as_mulaw(&alaw)[..]);
}

/// A telephone event passes as it is, with B's payload type for events,
/// in the same sequence as the audio and at its place in time.
#[test]
fn a_telephone_event_passes_in_the_same_stream() {
    let mut bridge = Bridge::new();
    let audio = bridge.a_sends(10, 4_000, &alaw_tone(0, 160)).unwrap();
    let audio = parse(&audio).unwrap();
    // Digit 5, volume 10, 400 timestamp units so far.
    let event = [5u8, 10, 0x01, 0x90];
    let mut packet = rtp(101, 11, 4_160, 0x1111, &event);
    packet[1] |= 0x80;
    let decision = bridge.send(bridge.a, A_PHONE, &mut packet, 520);
    assert!(matches!(decision, Decision::Forward { .. }), "{decision:?}");
    let header = parse(&packet).unwrap();
    assert_eq!(header.payload_type, 96);
    assert!(header.marker);
    assert_eq!(header.sequence, audio.sequence + 1);
    assert_eq!(header.timestamp, audio.timestamp + 160);
    assert_eq!(&packet[12..], &event, "both sides count in 8 kHz");
    // Audio after the event goes on in the same sequence.
    let after = bridge.a_sends(12, 4_560, &alaw_tone(560, 160)).unwrap();
    assert_eq!(parse(&after).unwrap().sequence, audio.sequence + 2);
}

/// When the phone starts a new stream (another SSRC, after its source
/// fell silent), ours goes on one frame later and says so with the marker.
#[test]
fn a_new_arriving_stream_continues_ours() {
    let mut bridge = Bridge::new();
    let before = bridge.a_sends(10, 4_000, &alaw_tone(0, 160)).unwrap();
    let before = parse(&before).unwrap();
    let mut packet = rtp(8, 500, 777_000, 0x3333, &alaw_tone(0, 160));
    // Long after, so the new source and SSRC may take over.
    let decision = bridge.send(bridge.a, A_PHONE, &mut packet, 10_000);
    assert!(matches!(decision, Decision::Forward { .. }), "{decision:?}");
    let after = parse(&packet).unwrap();
    assert!(after.marker);
    assert_eq!(after.sequence, before.sequence + 1);
    assert_eq!(after.timestamp, before.timestamp + 160);
}

/// A leg with no stage relays as before: the payload is not touched.
#[test]
fn a_leg_without_a_stage_relays_untouched() {
    let mut bridge = Bridge::new();
    bridge.table.set_transcode(bridge.a, None);
    let alaw = alaw_tone(0, 160);
    let sent = bridge.a_sends(10, 4_000, &alaw).unwrap();
    assert_eq!(&sent[12..], &alaw[..]);
    assert_eq!(bridge.table.counters.transcoded, 0);
}
