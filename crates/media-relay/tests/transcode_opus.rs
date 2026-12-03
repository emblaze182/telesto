//! The transcode stage with Opus on one side: A-law at
//! 8 kHz on leg A, Opus on leg B, each way through linear audio at 8 kHz.

use audio::g711::{alaw_to_linear, linear_to_alaw};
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

/// A tone of 400 Hz at 8 kHz, `samples` long, starting at sample `from`.
fn tone(from: usize, samples: usize) -> Vec<i16> {
    (from..from + samples)
        .map(|n| (8_000.0 * (2.0 * std::f64::consts::PI * 400.0 * n as f64 / 8_000.0).sin()) as i16)
        .collect()
}

fn alaw(pcm: &[i16]) -> Vec<u8> {
    pcm.iter().map(|&sample| linear_to_alaw(sample)).collect()
}

/// The mean power of samples.
fn power(pcm: &[i16]) -> f64 {
    pcm.iter()
        .map(|&s| f64::from(s) * f64::from(s))
        .sum::<f64>()
        / pcm.len().max(1) as f64
}

/// A sends A-law as payload type 8 on a clock of 8 kHz; B takes Opus as
/// payload type 111 on its clock of 48 kHz.
struct Bridge {
    table: Table,
    a: usize,
    b: usize,
}

impl Bridge {
    fn new() -> Self {
        Self::with(Wishes::default())
    }

    /// With what the Opus side wishes of our encoder.
    fn with(wishes: Wishes) -> Self {
        let mut table = Table::new(TIMING);
        let a = table.add(1, 0xaaaa_0000, 1_000, 50_000, [1; 12], 0);
        let b = table.add(2, 0xbbbb_0000, 2_000, 90_000, [2; 12], 0);
        table.bridge(a, b);
        table.set_clock_rate(a, 8_000);
        table.set_clock_rate(b, 48_000);
        table.map_payload_types(a, &[(8, 111)]);
        table.map_payload_types(b, &[(111, 8)]);
        table.set_transcode(
            a,
            Some(Box::new(Transcoder::new(Transcode {
                from: Codec::Pcma,
                from_payload_type: 8,
                to: Codec::Opus,
                to_payload_type: 111,
                event_payload_type: None,
                to_wishes: wishes,
            }))),
        );
        table.set_transcode(
            b,
            Some(Box::new(Transcoder::new(Transcode {
                from: Codec::Opus,
                from_payload_type: 111,
                to: Codec::Pcma,
                to_payload_type: 8,
                event_payload_type: None,
                to_wishes: Wishes::default(),
            }))),
        );
        let mut bridge = Self { table, a, b };
        // Each side latches with a packet of its own.
        let mut encoder = opus::Encoder::new(opus::silk::Rate::Hz8000, 16_000);
        bridge.b_sends(&mut encoder, 1, 0, &[0; 160]);
        bridge.a_sends(1, 0, &alaw(&[0; 160]));
        bridge
    }

    fn send(&mut self, slot: usize, from: &str, packet: &mut Vec<u8>, now: u64) -> Decision {
        let length = packet.len();
        packet.resize(length + 1_500, 0);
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

    /// A sends A-law; what B is sent, if anything.
    fn a_sends(&mut self, sequence: u16, timestamp: u32, payload: &[u8]) -> Option<Vec<u8>> {
        let mut packet = rtp(8, sequence, timestamp, 0x1111, payload);
        match self.send(self.a, A_PHONE, &mut packet, u64::from(timestamp) / 8) {
            Decision::Forward { slot, to, .. } => {
                assert_eq!((slot, to), (self.b, address(B_PHONE)));
                Some(packet)
            }
            _ => None,
        }
    }

    /// B sends `pcm` as one Opus packet; what A is sent, if anything.
    fn b_sends(
        &mut self,
        encoder: &mut opus::Encoder,
        sequence: u16,
        timestamp: u32,
        pcm: &[i16],
    ) -> Option<Vec<u8>> {
        let mut payload = [0u8; 1_276];
        let length = encoder.encode(pcm, &mut payload);
        let mut packet = rtp(111, sequence, timestamp, 0x2222, &payload[..length]);
        match self.send(self.b, B_PHONE, &mut packet, u64::from(timestamp) / 48) {
            Decision::Forward { slot, to, .. } => {
                assert_eq!((slot, to), (self.a, address(A_PHONE)));
                Some(packet)
            }
            _ => None,
        }
    }
}

#[test]
fn a_law_arrives_and_opus_leaves() {
    let mut bridge = Bridge::new();
    let mut decoder = opus::Decoder::new(opus::silk::Output::Hz8000);
    let mut heard = Vec::new();
    let mut last: Option<(u16, u32)> = None;
    for n in 0..50u32 {
        let pcm = tone(160 * n as usize, 160);
        let sent = bridge
            .a_sends(2 + n as u16, 160 * (1 + n), &alaw(&pcm))
            .expect("a packet for each packet");
        let header = parse(&sent).unwrap();
        assert_eq!(header.payload_type, 111);
        // One packet up in sequence, 20 ms on at 48 kHz.
        if let Some((sequence, timestamp)) = last {
            assert_eq!(header.sequence, sequence.wrapping_add(1));
            assert_eq!(header.timestamp, timestamp.wrapping_add(960));
        }
        last = Some((header.sequence, header.timestamp));
        let mut out = [0i16; 160];
        assert_eq!(decoder.decode(&sent[12..], &mut out), Ok(160));
        heard.extend_from_slice(&out);
    }
    // The tone comes through at about its power.
    let ratio = power(&heard[1_600..]) / power(&tone(0, 6_400));
    assert!((0.7..1.4).contains(&ratio), "power ratio {ratio}");
}

#[test]
fn opus_arrives_and_a_law_leaves() {
    let mut bridge = Bridge::new();
    let mut encoder = opus::Encoder::new(opus::silk::Rate::Hz8000, 16_000);
    let mut heard = Vec::new();
    let mut last: Option<(u16, u32)> = None;
    for n in 0..50u32 {
        let pcm = tone(160 * n as usize, 160);
        let sent = bridge
            .b_sends(&mut encoder, 2 + n as u16, 960 * (1 + n), &pcm)
            .expect("a packet for each packet");
        let header = parse(&sent).unwrap();
        assert_eq!(header.payload_type, 8);
        assert_eq!(sent.len(), 12 + 160);
        if let Some((sequence, timestamp)) = last {
            assert_eq!(header.sequence, sequence.wrapping_add(1));
            assert_eq!(header.timestamp, timestamp.wrapping_add(160));
        }
        last = Some((header.sequence, header.timestamp));
        heard.extend(sent[12..].iter().map(|&byte| alaw_to_linear(byte)));
    }
    let ratio = power(&heard[1_600..]) / power(&tone(0, 6_400));
    assert!((0.7..1.4).contains(&ratio), "power ratio {ratio}");
}

#[test]
fn a_long_packet_leaves_as_one_opus_packet() {
    // 60 ms is one Opus frame of 60 ms; 100 ms is five frames of 20 ms in
    // one packet; 120 ms is two frames of 60 ms.
    for milliseconds in [40u32, 60, 80, 100, 120] {
        let mut bridge = Bridge::new();
        let mut decoder = opus::Decoder::new(opus::silk::Output::Hz8000);
        let samples = 8 * milliseconds;
        let mut timestamp = 160;
        let mut last = None;
        for n in 0..10u32 {
            let pcm = tone((samples * n) as usize, samples as usize);
            let sent = bridge
                .a_sends(2 + n as u16, timestamp, &alaw(&pcm))
                .expect("one packet for one packet");
            timestamp += samples;
            let header = parse(&sent).unwrap();
            if let Some(last) = last {
                assert_eq!(header.timestamp, last + 48 * milliseconds);
            }
            last = Some(header.timestamp);
            let mut out = [0i16; 960];
            assert_eq!(
                decoder.decode(&sent[12..], &mut out),
                Ok(samples as usize),
                "{milliseconds} ms"
            );
            if n >= 5 {
                let ratio = power(&out[..samples as usize]) / power(&tone(0, 800));
                assert!((0.6..1.5).contains(&ratio), "{milliseconds} ms: {ratio}");
            }
        }
    }
}

#[test]
fn short_packets_are_gathered_into_opus_frames() {
    // 10 ms packets: every second one completes a frame.
    let mut bridge = Bridge::new();
    let mut sent = 0;
    for n in 0..20u32 {
        let pcm = tone(80 * n as usize, 80);
        if bridge
            .a_sends(2 + n as u16, 160 + 80 * n, &alaw(&pcm))
            .is_some()
        {
            sent += 1;
        }
    }
    assert_eq!(sent, 10);
}

/// B's Opus stream with every `lose`-th packet lost on the way; what A is
/// sent for each packet that came: its timestamp and its samples.
fn b_to_a_with_loss(copies: bool, lose: u32) -> Vec<(u32, Vec<i16>)> {
    let mut bridge = Bridge::new();
    let mut encoder = opus::Encoder::new(opus::silk::Rate::Hz8000, 24_000);
    encoder.send_copies(copies);
    let mut heard = Vec::new();
    for n in 0..60u32 {
        let pcm = tone(160 * n as usize, 160);
        let mut payload = [0u8; 1_276];
        let length = encoder.encode(&pcm, &mut payload);
        if n % lose == lose - 1 {
            continue;
        }
        let mut packet = rtp(111, 2 + n as u16, 960 * (1 + n), 0x2222, &payload[..length]);
        let now = u64::from(960 * (1 + n)) / 48;
        if let Decision::Forward { .. } = bridge.send(bridge.b, B_PHONE, &mut packet, now) {
            let header = parse(&packet).unwrap();
            let pcm = packet[12..]
                .iter()
                .map(|&byte| alaw_to_linear(byte))
                .collect();
            heard.push((header.timestamp, pcm));
        }
    }
    heard
}

/// A lost Opus packet leaves no hole toward the G.711 side: the packet
/// after it brings the lost time too, made up by the decoder, and our
/// stream's timestamps go on without a gap.
#[test]
fn a_lost_opus_packet_is_made_up_for_the_g711_side() {
    for copies in [false, true] {
        let heard = b_to_a_with_loss(copies, 5);
        assert_eq!(heard.len(), 48);
        let mut next = heard[0].0;
        let mut doubles = 0;
        let (mut made_up, mut count) = (0.0, 0);
        for (number, (timestamp, pcm)) in heard.iter().enumerate() {
            assert_eq!(*timestamp, next, "packet {number}, copies {copies}");
            next = timestamp.wrapping_add(pcm.len() as u32);
            if pcm.len() == 320 {
                doubles += 1;
                if number > 10 {
                    made_up += power(&pcm[..160]);
                    count += 1;
                }
            } else {
                assert_eq!(pcm.len(), 160);
            }
        }
        // Twelve are lost; the last has no packet after it.
        assert_eq!(doubles, 11);
        // What was made up is a tone like the one lost: carried on by
        // concealment, or decoded from the next packet's copy.
        let ratio = made_up / f64::from(count) / power(&tone(0, 800));
        assert!((0.3..1.6).contains(&ratio), "copies {copies}: {ratio}");
    }
}

/// With a copy in the next packet, what is made up is the lost frame
/// itself, not a guess: nearer to it than concealment comes.
#[test]
fn a_copy_in_the_next_packet_gives_the_lost_frame_back() {
    // A tone that glides, so that carrying the last sound on is wrong.
    let glide = |from: usize| -> Vec<i16> {
        (from..from + 160)
            .map(|n| {
                let time = n as f64 / 8_000.0;
                let turn = 2.0 * std::f64::consts::PI * (300.0 + 400.0 * time) * time;
                (8_000.0 * turn.sin()) as i16
            })
            .collect()
    };
    let mut errors = [0f64; 2];
    for (copies, error) in [false, true].into_iter().zip(&mut errors) {
        let mut bridge = Bridge::new();
        let mut encoder = opus::Encoder::new(opus::silk::Rate::Hz8000, 24_000);
        encoder.send_copies(copies);
        for n in 0..60u32 {
            let pcm = glide(160 * n as usize);
            let mut payload = [0u8; 1_276];
            let length = encoder.encode(&pcm, &mut payload);
            if n % 5 == 4 {
                continue;
            }
            let mut packet = rtp(111, 2 + n as u16, 960 * (1 + n), 0x2222, &payload[..length]);
            let now = u64::from(960 * (1 + n)) / 48;
            let Decision::Forward { .. } = bridge.send(bridge.b, B_PHONE, &mut packet, now) else {
                continue;
            };
            if packet.len() == 12 + 320 && n > 10 {
                // The lost frame, against its spectrum's neighbourhood:
                // by power in the right band, here simply by the zero
                // crossings, which follow the tone's pitch.
                let made: Vec<i16> = packet[12..172].iter().map(|&b| alaw_to_linear(b)).collect();
                let crossings = |pcm: &[i16]| {
                    pcm.windows(2)
                        .filter(|pair| (pair[0] < 0) != (pair[1] < 0))
                        .count() as f64
                };
                let lost = glide(160 * (n as usize - 1));
                *error += (crossings(&made) - crossings(&lost)).abs();
            }
        }
    }
    assert!(errors[1] < errors[0], "{errors:?}");
}

/// The other way a loss stays a loss: G.711 has nothing to make a lost
/// packet up with, so the Opus side is sent the gap and its own decoder
/// conceals it, which it does better than we could.
#[test]
fn a_lost_g711_packet_is_a_gap_for_the_opus_side() {
    let mut bridge = Bridge::new();
    let mut timestamps = Vec::new();
    for n in 0..20u32 {
        if n == 10 {
            continue;
        }
        let pcm = tone(160 * n as usize, 160);
        let sent = bridge
            .a_sends(2 + n as u16, 160 * (1 + n), &alaw(&pcm))
            .unwrap();
        timestamps.push(parse(&sent).unwrap().timestamp);
    }
    let steps: Vec<u32> = timestamps
        .windows(2)
        .map(|pair| pair[1].wrapping_sub(pair[0]))
        .collect();
    assert_eq!(steps.iter().filter(|&&step| step == 1_920).count(), 1);
    assert_eq!(steps.iter().filter(|&&step| step == 960).count(), 17);
}

/// A pause is not a loss: packets that follow one another in number but
/// not in time (the sender left a pause unsent) leave the same pause.
#[test]
fn a_pause_in_an_opus_stream_stays_a_pause() {
    let mut bridge = Bridge::new();
    let mut encoder = opus::Encoder::new(opus::silk::Rate::Hz8000, 16_000);
    let first = bridge.b_sends(&mut encoder, 2, 960, &tone(0, 160)).unwrap();
    // The next in number, 200 ms on.
    let second = bridge
        .b_sends(&mut encoder, 3, 960 * 11, &tone(160, 160))
        .unwrap();
    let (first, second) = (parse(&first).unwrap(), parse(&second).unwrap());
    assert_eq!(second.timestamp.wrapping_sub(first.timestamp), 1_600);
    assert_eq!(second.sequence, first.sequence.wrapping_add(1));
}

/// An Opus side that wishes pauses unsent gets none: after 200 ms of
/// silence most packets are held back, our timestamps go on through the
/// pause, and the first packet after it starts a talkspurt.
#[test]
fn a_pause_is_left_unsent_where_the_opus_side_wishes_it() {
    let silent = |wishes: Wishes| {
        let mut bridge = Bridge::with(wishes);
        let mut sent = Vec::new();
        for n in 0..125u32 {
            // Half a second of tone, a second and a half of silence, tone.
            let pcm = if (25..100).contains(&n) {
                vec![0i16; 160]
            } else {
                tone(160 * n as usize, 160)
            };
            if let Some(packet) = bridge.a_sends(2 + n as u16, 160 * (1 + n), &alaw(&pcm)) {
                let header = parse(&packet).unwrap();
                sent.push((n, header.timestamp, header.marker));
            }
        }
        sent
    };
    assert_eq!(silent(Wishes::default()).len(), 125);
    let sent = silent(Wishes {
        pauses_unsent: true,
        ..Wishes::default()
    });
    let in_pause = sent
        .iter()
        .filter(|(n, _, _)| (25..100).contains(n))
        .count();
    assert!(in_pause <= 20, "{in_pause} packets in the pause");
    // Timestamps follow the arriving ones whatever was held back.
    let first = sent[0];
    for &(n, timestamp, _) in &sent {
        assert_eq!(timestamp.wrapping_sub(first.1), 960 * (n - first.0));
    }
    // The tone after the pause starts a talkspurt.
    let after = sent.iter().find(|(n, _, _)| *n >= 100).unwrap();
    assert!(after.2, "{after:?}");
}

/// The Opus side's limit on the bitrate holds our encoder under it.
#[test]
fn the_opus_sides_bitrate_limit_is_kept() {
    let bytes = |wishes: Wishes| {
        let mut bridge = Bridge::with(wishes);
        (0..100u32)
            .filter_map(|n| {
                let pcm = tone(160 * n as usize, 160);
                bridge.a_sends(2 + n as u16, 160 * (1 + n), &alaw(&pcm))
            })
            .skip(50)
            .map(|packet| packet.len() - 12)
            .sum::<usize>()
    };
    // Over the last second: 16 kbit/s as we choose, and 8 as told.
    let (ours, limited) = (
        bytes(Wishes::default()),
        bytes(Wishes {
            max_bitrate: Some(8_000),
            ..Wishes::default()
        }),
    );
    assert!((1_500..2_500).contains(&ours), "{ours} bytes");
    assert!((700..1_250).contains(&limited), "{limited} bytes");
}

/// A receiver report from B about our stream toward it (RFC 3550 6.4.2):
/// `lost` of 256 packets since its last.
fn report_from_b(lost: u8) -> Vec<u8> {
    let mut packet = vec![0x81, 201, 0, 7];
    packet.extend_from_slice(&0x2222u32.to_be_bytes());
    packet.extend_from_slice(&0xbbbb_0000u32.to_be_bytes());
    packet.push(lost);
    packet.extend_from_slice(&[0; 3 + 4 + 4 + 4 + 4]);
    packet
}

/// Whether an Opus packet of one SILK frame carries a low-rate copy.
fn carries_a_copy(payload: &[u8]) -> bool {
    let mut range = opus::RangeDecoder::new(&payload[1..]);
    range.decode_bit_logp(1);
    range.decode_bit_logp(1)
}

/// The Opus side reports that it loses packets: where it said it can use
/// copies, the packets toward it carry them from then on, until it
/// reports none lost.
#[test]
fn copies_are_sent_while_the_opus_side_reports_loss() {
    for can_use in [true, false] {
        let mut bridge = Bridge::with(Wishes {
            copies: can_use,
            ..Wishes::default()
        });
        let mut copies = Vec::new();
        for n in 0..150u32 {
            if n == 50 || n == 100 {
                let mut report = report_from_b(if n == 50 { 26 } else { 0 });
                bridge.send(bridge.b, B_PHONE, &mut report, u64::from(n) * 20);
            }
            let pcm = tone(160 * n as usize, 160);
            let sent = bridge
                .a_sends(2 + n as u16, 160 * (1 + n), &alaw(&pcm))
                .unwrap();
            copies.push(carries_a_copy(&sent[12..]));
        }
        assert!(copies[..51].iter().all(|&copy| !copy));
        let during = copies[52..100].iter().filter(|&&copy| copy).count();
        if can_use {
            assert!(during > 40, "{during} with copies");
        } else {
            assert_eq!(during, 0);
        }
        assert!(copies[101..].iter().all(|&copy| !copy));
    }
}
