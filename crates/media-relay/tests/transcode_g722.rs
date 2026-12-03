//! The transcode stage with G.722 on one side: wideband at
//! 16 kHz on a clock that says 8,000. With G.711 on the other side the
//! audio is converted between 8 and 16 kHz on the way; with Opus on the
//! other side it stays at 16 kHz, and Opus is wideband.

use audio::g711::{alaw_to_linear, linear_to_alaw};
use audio::{g722, Decode, Encode};
use media_relay::{parse, Codec, Decision, Table, Timing, Transcode, Transcoder, Wishes};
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

/// A tone of 400 Hz at `rate`, `samples` long, starting at sample `from`.
fn tone(rate: usize, from: usize, samples: usize) -> Vec<i16> {
    (from..from + samples)
        .map(|n| {
            (8_000.0 * (2.0 * std::f64::consts::PI * 400.0 * n as f64 / rate as f64).sin()) as i16
        })
        .collect()
}

fn power(pcm: &[i16]) -> f64 {
    pcm.iter()
        .map(|&s| f64::from(s) * f64::from(s))
        .sum::<f64>()
        / pcm.len().max(1) as f64
}

/// A with one codec, B with G.722 as payload type 9 on a clock of 8,000.
struct Bridge {
    table: Table,
    a: usize,
    b: usize,
}

impl Bridge {
    fn new(a_codec: Codec, a_number: u8, a_clock: u32) -> Self {
        let mut table = Table::new(TIMING);
        let a = table.add(1, 0xaaaa_0000, 1_000, 50_000, [1; 12], 0);
        let b = table.add(2, 0xbbbb_0000, 2_000, 90_000, [2; 12], 0);
        table.bridge(a, b);
        table.set_clock_rate(a, a_clock);
        table.set_clock_rate(b, 8_000);
        table.map_payload_types(a, &[(a_number, 9)]);
        table.map_payload_types(b, &[(9, a_number)]);
        let stage = |from, from_payload_type, to, to_payload_type| {
            Some(Box::new(Transcoder::new(Transcode {
                from,
                from_payload_type,
                to,
                to_payload_type,
                event_payload_type: None,
                to_wishes: Wishes::default(),
            })))
        };
        table.set_transcode(a, stage(a_codec, a_number, Codec::G722, 9));
        table.set_transcode(b, stage(Codec::G722, 9, a_codec, a_number));
        Self { table, a, b }
    }

    /// A packet from one side; what the other is sent, if anything.
    fn send(&mut self, from_a: bool, mut packet: Vec<u8>, now: u64) -> Option<Vec<u8>> {
        let (slot, from) = if from_a {
            (self.a, A_PHONE)
        } else {
            (self.b, B_PHONE)
        };
        let length = packet.len();
        packet.resize(length + 1_500, 0);
        let decision = self.table.process(
            slot,
            address(from),
            &mut packet,
            length,
            now,
            now * 1_000_000,
            &mut Vec::new(),
        );
        match decision {
            Decision::Forward { length, .. } => {
                packet.truncate(length);
                Some(packet)
            }
            _ => None,
        }
    }
}

/// What a side heard, as its packets: the timestamp and the payload.
type Heard = Vec<(u32, Vec<u8>)>;

/// Each side sends a tone for a second; what the other side heard, as its
/// packets: the timestamp and the payload.
fn both_ways(bridge: &mut Bridge, a: (u8, u32, &dyn Fn(u32) -> Vec<u8>)) -> (Heard, Heard) {
    let mut encoder = g722::Encoder::new();
    let (mut at_b, mut at_a) = (Vec::new(), Vec::new());
    for n in 0..50u32 {
        // B's G.722: 320 samples in 160 bytes, 160 units of its clock.
        let mut coded = [0u8; 160];
        encoder
            .encode_frames(&tone(16_000, 320 * n as usize, 320), &mut coded)
            .unwrap();
        let now = u64::from(20 * n);
        if let Some(sent) = bridge.send(false, rtp(9, n as u16, 160 * n, 0x2222, &coded), now) {
            at_a.push((parse(&sent).unwrap().timestamp, sent[12..].to_vec()));
        }
        let (number, step, payload) = a;
        if let Some(sent) = bridge.send(
            true,
            rtp(number, n as u16, step * n, 0x1111, &payload(n)),
            now,
        ) {
            assert_eq!(parse(&sent).unwrap().payload_type, 9);
            at_b.push((parse(&sent).unwrap().timestamp, sent[12..].to_vec()));
        }
    }
    (at_a, at_b)
}

/// Every packet 20 ms on from the one before, on a clock of `step` units.
fn steady(packets: &[(u32, Vec<u8>)], step: u32) {
    for pair in packets.windows(2) {
        assert_eq!(pair[1].0.wrapping_sub(pair[0].0), step);
    }
}

#[test]
fn g711_and_g722_are_transcoded_with_the_rate_converted() {
    let mut bridge = Bridge::new(Codec::Pcma, 8, 8_000);
    let alaw = |n: u32| -> Vec<u8> {
        tone(8_000, 160 * n as usize, 160)
            .iter()
            .map(|&sample| linear_to_alaw(sample))
            .collect()
    };
    let (at_a, at_b) = both_ways(&mut bridge, (8, 160, &alaw));
    // B's first packet came before A had sent, so A's side was not yet
    // known: 49 of its 50 reach A.
    assert_eq!((at_a.len(), at_b.len()), (49, 50));

    // Toward B: G.722, 160 bytes for 20 ms, 160 units on.
    steady(&at_b, 160);
    let mut decoder = g722::Decoder::new();
    let mut heard = Vec::new();
    for (_, payload) in &at_b {
        assert_eq!(payload.len(), 160);
        let mut pcm = [0i16; 320];
        assert_eq!(decoder.decode(payload, &mut pcm), Ok(320));
        heard.extend_from_slice(&pcm);
    }
    let ratio = power(&heard[3_200..]) / power(&tone(16_000, 0, 6_400));
    assert!((0.8..1.25).contains(&ratio), "toward G.722: {ratio}");

    // Toward A: A-law, 160 bytes for 20 ms, 160 units on.
    steady(&at_a, 160);
    let heard: Vec<i16> = at_a
        .iter()
        .flat_map(|(_, payload)| payload.iter().map(|&byte| alaw_to_linear(byte)))
        .collect();
    assert_eq!(heard.len(), 49 * 160);
    let ratio = power(&heard[1_600..]) / power(&tone(8_000, 0, 3_200));
    assert!((0.8..1.25).contains(&ratio), "toward G.711: {ratio}");
}

#[test]
fn opus_and_g722_are_transcoded_at_16_khz() {
    let mut bridge = Bridge::new(Codec::Opus, 111, 48_000);
    let encoder = std::cell::RefCell::new(opus::Encoder::new(opus::silk::Rate::Hz16000, 24_000));
    let from_opus = |n: u32| -> Vec<u8> {
        let mut packet = [0u8; 1_276];
        let length = encoder
            .borrow_mut()
            .encode(&tone(16_000, 320 * n as usize, 320), &mut packet);
        packet[..length].to_vec()
    };
    let (at_a, at_b) = both_ways(&mut bridge, (111, 960, &from_opus));
    assert_eq!((at_a.len(), at_b.len()), (49, 50));

    // Toward B: G.722 on its clock.
    steady(&at_b, 160);
    let mut decoder = g722::Decoder::new();
    let mut heard = Vec::new();
    for (_, payload) in &at_b {
        let mut pcm = [0i16; 320];
        assert_eq!(decoder.decode(payload, &mut pcm), Ok(320));
        heard.extend_from_slice(&pcm);
    }
    let ratio = power(&heard[3_200..]) / power(&tone(16_000, 0, 6_400));
    assert!((0.7..1.4).contains(&ratio), "toward G.722: {ratio}");

    // Toward A: Opus on its clock of 48 kHz, wideband: SILK at 16 kHz
    // in 20 ms is the first byte's configuration 9.
    steady(&at_a, 960);
    let mut decoder = opus::Decoder::new(opus::silk::Output::Hz16000);
    let mut heard = Vec::new();
    for (_, payload) in &at_a {
        assert_eq!(payload[0] >> 3, 9, "wideband");
        let mut pcm = [0i16; 320];
        assert_eq!(decoder.decode(payload, &mut pcm), Ok(320));
        heard.extend_from_slice(&pcm);
    }
    let ratio = power(&heard[3_200..]) / power(&tone(16_000, 0, 6_400));
    assert!((0.7..1.4).contains(&ratio), "toward Opus: {ratio}");
}

#[test]
fn a_gap_in_g722_is_the_same_gap_on_the_other_side() {
    // G.722 conceals nothing by itself here: a lost packet is passed on
    // as a gap, 160 units of its clock for 320 samples.
    let mut bridge = Bridge::new(Codec::Pcma, 8, 8_000);
    let silence = [linear_to_alaw(0); 160];
    bridge.send(true, rtp(8, 0, 0, 0x1111, &silence), 0);
    let mut encoder = g722::Encoder::new();
    let mut timestamps = Vec::new();
    for n in (0..20u32).filter(|&n| n != 10) {
        let mut coded = [0u8; 160];
        encoder
            .encode_frames(&tone(16_000, 320 * n as usize, 320), &mut coded)
            .unwrap();
        let sent = bridge
            .send(
                false,
                rtp(9, n as u16, 160 * n, 0x2222, &coded),
                u64::from(20 * n),
            )
            .unwrap();
        timestamps.push(parse(&sent).unwrap().timestamp);
    }
    let steps: Vec<u32> = timestamps
        .windows(2)
        .map(|pair| pair[1].wrapping_sub(pair[0]))
        .collect();
    assert_eq!(steps.iter().filter(|&&step| step == 320).count(), 1);
    assert_eq!(steps.iter().filter(|&&step| step == 160).count(), 17);
}
