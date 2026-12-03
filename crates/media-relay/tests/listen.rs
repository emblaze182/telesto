//! The listening tap of a leg: what arrives on the leg is decoded
//! for a stage that hears it, here a detector of tone sequences, and its
//! reports are passed up, while the packets go on to the peer untouched.

use audio::{Encode, Rate};
use media_relay::{
    Change, Codec, Decision, Event, Listen, Table, Tap, Timing, Transcode, Transcoder, MOST_STAGES,
};
use std::net::SocketAddr;
use tones::{Detector, Sequence};

const TIMING: Timing = Timing {
    rebind_after_ms: 2_000,
    media_timeout_ms: 60_000,
};

const A_PHONE: &str = "192.0.2.10:4000";
const B_PHONE: &str = "198.51.100.20:5000";

/// Ten digits and a tone for a digit said twice.
const SET: [f32; 11] = [
    1981.0, 1124.0, 1197.0, 1275.0, 1358.0, 1446.0, 1540.0, 1640.0, 1747.0, 1860.0, 2110.0,
];

fn address(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// `tones` of the set one after the other, 100 ms each, at `hertz`, with
/// 300 ms of a quiet line before and after.
fn sequence(tones: &[usize], hertz: usize) -> Vec<i16> {
    let quiet = hertz * 3 / 10;
    let mut pcm = vec![0i16; quiet];
    let mut phase = 0f32;
    for &tone in tones {
        for _ in 0..hertz / 10 {
            phase += 2.0 * core::f32::consts::PI * SET[tone] / hertz as f32;
            pcm.push((8_000.0 * phase.sin()) as i16);
        }
    }
    pcm.resize(pcm.len() + quiet, 0);
    let mut seed = 3u32;
    for sample in &mut pcm {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *sample += ((seed >> 16) as i16) >> 10;
    }
    pcm
}

fn some(tones: &[usize]) -> Vec<Option<u8>> {
    tones.iter().map(|&tone| Some(tone as u8)).collect()
}

/// A tone detector as stage 7 on the audio `payload_type` names.
fn listen(codec: Codec, payload_type: u8) -> Change {
    Tap::Stage(
        Listen {
            codec,
            payload_type,
            send_payload_type: payload_type,
        },
        7,
        Box::new(Detector::new(&SET, 100)),
    )
    .prepare()
}

/// A, relayed to B, with a tap on what A sends.
struct Tapped {
    table: Table,
    a: usize,
    b: usize,
    sequence: u16,
    timestamp: u32,
    now: u64,
    forwarded: usize,
    /// What B was sent last.
    last: Vec<u8>,
}

impl Tapped {
    fn new(codec: Codec, payload_type: u8, clock: u32) -> Self {
        let mut table = Table::new(TIMING);
        let a = table.add(1, 0xaaaa_0000, 1_000, 50_000, [1; 12], 0);
        let b = table.add(2, 0xbbbb_0000, 2_000, 90_000, [2; 12], 0);
        table.bridge(a, b);
        table.set_clock_rate(a, clock);
        table.set_clock_rate(b, clock);
        table.set_listen(a, listen(codec, payload_type));
        let mut tapped = Self {
            table,
            a,
            b,
            sequence: 0,
            timestamp: 7_000,
            now: 0,
            forwarded: 0,
            last: Vec::new(),
        };
        let mut events = Vec::new();
        let mut first = [0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x22, 0x22, 0xff];
        tapped
            .table
            .process(b, address(B_PHONE), &mut first, 13, 0, 0, &mut events);
        tapped
    }

    /// A sends a packet of `units` of its clock; `sent` says whether it
    /// arrives. Returns the sequences reported for it.
    fn send(
        &mut self,
        payload_type: u8,
        payload: &[u8],
        units: u32,
        sent: bool,
    ) -> Vec<Vec<Option<u8>>> {
        self.sequence += 1;
        self.now += 20;
        let timestamp = self.timestamp;
        self.timestamp += units;
        if !sent {
            return Vec::new();
        }
        let mut packet = vec![0x80, payload_type];
        packet.extend_from_slice(&self.sequence.to_be_bytes());
        packet.extend_from_slice(&timestamp.to_be_bytes());
        packet.extend_from_slice(&0x1111u32.to_be_bytes());
        packet.extend_from_slice(payload);
        let length = packet.len();
        packet.resize(1_500, 0);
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
        if let Decision::Forward { length, .. } = decision {
            self.forwarded += 1;
            self.last = packet[..length].to_vec();
        }
        events
            .into_iter()
            .filter_map(|event| match event {
                Event::Heard { leg, stage, report } => {
                    assert_eq!((leg, stage), (1, 7));
                    Some(Sequence::from_report(report.bytes()).tones().to_vec())
                }
                _ => None,
            })
            .collect()
    }

    /// A sends `pcm` at 8 kHz as µ-law, in packets of 20 ms; `sent` says
    /// which arrive.
    fn mulaw(&mut self, pcm: &[i16], sent: &dyn Fn(usize) -> bool) -> Vec<Vec<Option<u8>>> {
        let mut heard = Vec::new();
        let mut payload = [0u8; 160];
        for (number, frame) in pcm.chunks_exact(160).enumerate() {
            audio::Mulaw.encode(frame, &mut payload).unwrap();
            heard.extend(self.send(0, &payload, 160, sent(number)));
        }
        heard
    }
}

#[test]
fn a_sequence_on_a_relayed_leg_is_reported_and_the_packets_pass_untouched() {
    let tones = [1, 2, 10, 4, 0];
    let mut tapped = Tapped::new(Codec::Pcmu, 0, 8_000);
    let pcm = sequence(&tones, 8_000);
    let heard = tapped.mulaw(&pcm, &|_| true);
    assert_eq!(heard, [some(&tones)]);
    assert_eq!(tapped.forwarded, pcm.len() / 160);
    // The last packet as B got it: A's payload, to the byte.
    let mut payload = [0u8; 160];
    audio::Mulaw
        .encode(&pcm[pcm.len() - 160..], &mut payload)
        .unwrap();
    assert_eq!(tapped.last[12..], payload);
    assert_eq!(tapped.table.counters.heard, 1);
}

#[test]
fn a_lost_packet_in_a_tone_leaves_the_sequence_as_it_was() {
    let tones = [3, 3, 7, 9, 5, 0];
    let mut tapped = Tapped::new(Codec::Pcmu, 0, 8_000);
    // 300 ms quiet is packets 0 to 14; the third tone is 25 to 29.
    let heard = tapped.mulaw(&sequence(&tones, 8_000), &|number| number != 27);
    assert_eq!(heard, [some(&tones)]);
}

#[test]
fn a_tone_lost_whole_is_reported_as_missing_in_its_place() {
    let tones = [1, 2, 3, 4, 5];
    let mut tapped = Tapped::new(Codec::Pcmu, 0, 8_000);
    let heard = tapped.mulaw(&sequence(&tones, 8_000), &|number| {
        !(25..30).contains(&number)
    });
    assert_eq!(heard, [vec![Some(1), Some(2), None, Some(4), Some(5)]]);
}

#[test]
fn a_pause_left_unsent_after_the_last_tone_ends_the_sequence() {
    let tones = [4, 5, 6];
    let mut tapped = Tapped::new(Codec::Pcmu, 0, 8_000);
    // 15 packets quiet, 15 of tones; then nothing for a second, as a
    // sender does that leaves pauses unsent.
    let pcm = sequence(&tones, 8_000);
    let heard = tapped.mulaw(&pcm[..30 * 160], &|_| true);
    assert!(heard.is_empty());
    tapped.timestamp += 8_000;
    let heard = tapped.mulaw(&[0i16; 160], &|_| true);
    assert_eq!(heard, [some(&tones)]);
}

#[test]
fn a_sequence_through_opus_is_heard_with_a_packet_lost() {
    let tones = [8, 1, 10, 6, 2];
    let mut tapped = Tapped::new(Codec::Opus, 111, 48_000);
    let mut encoder = media_relay::OpusEncoder::new(Rate::Hz8000, 16_000);
    let mut payload = [0u8; 400];
    let mut heard = Vec::new();
    for (number, frame) in sequence(&tones, 8_000).chunks_exact(160).enumerate() {
        let length = Encode::encode(&mut encoder, frame, &mut payload).unwrap();
        heard.extend(tapped.send(111, &payload[..length], 960, number != 22));
    }
    assert_eq!(heard, [some(&tones)]);
}

#[test]
fn a_sequence_through_g722_is_heard() {
    let tones = [0, 9, 5, 5, 1];
    let mut tapped = Tapped::new(Codec::G722, 9, 8_000);
    let mut encoder = audio::g722::Encoder::new();
    let mut payload = [0u8; 160];
    let mut heard = Vec::new();
    for frame in sequence(&tones, 16_000).chunks_exact(320) {
        let length = encoder.encode(frame, &mut payload).unwrap();
        heard.extend(tapped.send(9, &payload[..length], 160, true));
    }
    assert_eq!(heard, [some(&tones)]);
}

#[test]
fn a_leg_that_is_transcoded_is_heard_too() {
    let tones = [2, 4, 6, 8, 10];
    let mut tapped = Tapped::new(Codec::Pcmu, 0, 8_000);
    tapped.table.set_transcode(
        tapped.a,
        Some(Box::new(Transcoder::new(Transcode {
            from: Codec::Pcmu,
            from_payload_type: 0,
            to: Codec::Pcma,
            to_payload_type: 8,
            event_payload_type: None,
            to_wishes: Default::default(),
        }))),
    );
    let heard = tapped.mulaw(&sequence(&tones, 8_000), &|_| true);
    assert_eq!(heard, [some(&tones)]);
    assert_eq!(tapped.last[1] & 0x7f, 8);
}

#[test]
fn a_leg_with_no_peer_is_heard() {
    let tones = [7, 7, 7];
    let mut tapped = Tapped::new(Codec::Pcmu, 0, 8_000);
    tapped.table.remove(tapped.b);
    let heard = tapped.mulaw(&sequence(&tones, 8_000), &|_| true);
    assert_eq!(heard, [some(&tones)]);
    assert_eq!(tapped.forwarded, 0);
    // Heard is where its packets end, as in a call the node answered
    // itself: none is counted as lost for want of a peer.
    assert_eq!(tapped.table.counters.no_peer, 0);
}

#[test]
fn other_payload_types_and_speech_report_nothing() {
    let mut tapped = Tapped::new(Codec::Pcmu, 0, 8_000);
    // The tones under another number are not the tap's audio.
    let mut payload = [0u8; 160];
    for frame in sequence(&[1, 2, 3], 8_000).chunks_exact(160) {
        audio::Mulaw.encode(frame, &mut payload).unwrap();
        assert!(tapped.send(96, &payload, 160, true).is_empty());
    }
    // Noise, loud.
    let mut seed = 9u32;
    let noise: Vec<i16> = (0..16_000)
        .map(|_| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            ((seed >> 16) as i16) >> 2
        })
        .collect();
    assert!(tapped.mulaw(&noise, &|_| true).is_empty());
    assert_eq!(tapped.table.counters.heard, 0);
}

/// The leg's stages follow to the audio `payload_type` now names.
fn follow(codec: Codec, payload_type: u8) -> Change {
    Tap::Follow(Listen {
        codec,
        payload_type,
        send_payload_type: payload_type,
    })
    .prepare()
}

#[test]
fn a_tap_follows_the_legs_audio_to_a_new_number_with_what_its_stage_has_heard() {
    let tones = [1, 2, 3, 4, 5];
    let pcm = sequence(&tones, 8_000);
    let mut tapped = Tapped::new(Codec::Pcmu, 0, 8_000);
    let mut payload = [0u8; 160];
    let mut heard = Vec::new();
    for (number, frame) in pcm.chunks_exact(160).enumerate() {
        // In the middle of the sequence the leg's audio moves from
        // number 0 to 96, as after a re-offer; told twice, the second
        // time changing nothing.
        if number == 25 {
            tapped.table.set_listen(tapped.a, follow(Codec::Pcmu, 96));
            tapped.table.set_listen(tapped.a, follow(Codec::Pcmu, 96));
        }
        audio::Mulaw.encode(frame, &mut payload).unwrap();
        let payload_type = if number < 25 { 0 } else { 96 };
        heard.extend(tapped.send(payload_type, &payload, 160, true));
    }
    assert_eq!(heard, [some(&tones)]);
}

#[test]
fn a_tap_taken_away_hears_no_more_and_a_leg_with_none_follows_nothing() {
    let pcm = sequence(&[1, 2, 3, 4, 5], 8_000);
    let mut tapped = Tapped::new(Codec::Pcmu, 0, 8_000);
    tapped.table.set_listen(tapped.a, Tap::Stop.prepare());
    assert!(tapped.mulaw(&pcm, &|_| true).is_empty());
    tapped.table.set_listen(tapped.a, follow(Codec::Pcmu, 0));
    assert!(tapped.mulaw(&pcm, &|_| true).is_empty());
}

/// A stage of another kind: it counts what it is given and reports the
/// counts every second of audio.
struct Counts {
    samples: u32,
    concealed: u32,
}

impl audio::Stage for Counts {
    fn hear(&mut self, pcm: &[i16], concealed: bool) -> Option<audio::Report> {
        self.samples += pcm.len() as u32;
        if concealed {
            self.concealed += pcm.len() as u32;
        }
        (self.samples >= 8_000).then(|| {
            let report = [self.samples.to_be_bytes(), self.concealed.to_be_bytes()].concat();
            self.samples = 0;
            self.concealed = 0;
            audio::Report::new(&report)
        })
    }
}

fn counts(number: u32) -> Change {
    Tap::Stage(
        Listen {
            codec: Codec::Pcmu,
            payload_type: 0,
            send_payload_type: 0,
        },
        number,
        Box::new(Counts {
            samples: 0,
            concealed: 0,
        }),
    )
    .prepare()
}

#[test]
fn any_stage_is_given_the_audio_with_its_holes_marked_and_its_report_passed_up() {
    let mut tapped = Tapped::new(Codec::Pcmu, 0, 8_000);
    tapped.table.set_listen(tapped.a, Tap::Stop.prepare());
    tapped.table.set_listen(tapped.a, counts(3));
    // A second of audio in 50 packets, of which three do not arrive.
    let mut reports = Vec::new();
    for number in 0..51 {
        let sequence = tapped.sequence + 1;
        tapped.now += 20;
        let mut packet = vec![0x80, 0];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&tapped.timestamp.to_be_bytes());
        packet.extend_from_slice(&0x1111u32.to_be_bytes());
        packet.extend_from_slice(&[0xff; 160]);
        tapped.sequence = sequence;
        tapped.timestamp += 160;
        if [7, 8, 30].contains(&number) {
            continue;
        }
        let mut events = Vec::new();
        tapped.table.process(
            tapped.a,
            address(A_PHONE),
            &mut packet,
            172,
            tapped.now,
            0,
            &mut events,
        );
        reports.extend(events.into_iter().filter_map(|event| match event {
            Event::Heard { stage, report, .. } => Some((stage, report.bytes().to_vec())),
            _ => None,
        }));
    }
    assert_eq!(
        reports,
        [(3, [8_000u32.to_be_bytes(), 480u32.to_be_bytes()].concat())]
    );
}

/// Every report of a leg as the relay passes it up: the stage's number
/// and its bytes.
fn all_heard(tapped: &mut Tapped, pcm: &[i16]) -> Vec<(u32, Vec<u8>)> {
    let mut heard = Vec::new();
    let mut payload = [0u8; 160];
    for frame in pcm.chunks_exact(160) {
        audio::Mulaw.encode(frame, &mut payload).unwrap();
        tapped.sequence += 1;
        tapped.now += 20;
        let mut packet = vec![0x80, 0];
        packet.extend_from_slice(&tapped.sequence.to_be_bytes());
        packet.extend_from_slice(&tapped.timestamp.to_be_bytes());
        packet.extend_from_slice(&0x1111u32.to_be_bytes());
        packet.extend_from_slice(&payload);
        tapped.timestamp += 160;
        let mut events = Vec::new();
        tapped.table.process(
            tapped.a,
            address(A_PHONE),
            &mut packet,
            172,
            tapped.now,
            0,
            &mut events,
        );
        heard.extend(events.into_iter().filter_map(|event| match event {
            Event::Heard { stage, report, .. } => Some((stage, report.bytes().to_vec())),
            _ => None,
        }));
    }
    heard
}

/// Several tools on one leg: each stage is given the same audio
/// and reports under its own number; one taken away leaves the others;
/// one of a number that is there takes that one's place; and a leg has
/// room for `MOST_STAGES`.
#[test]
fn several_stages_hear_one_leg_each_under_its_own_number() {
    let tones = [1usize, 2, 3, 4, 5];
    // One second: the counting stages report once, the detector once.
    let mut pcm = sequence(&tones, 8_000);
    pcm.truncate(8_000);
    let second = [8_000u32.to_be_bytes(), 0u32.to_be_bytes()].concat();
    let sequence_heard: Vec<u8> = tones.iter().map(|&tone| tone as u8).collect();

    let mut tapped = Tapped::new(Codec::Pcmu, 0, 8_000);
    tapped.table.set_listen(tapped.a, counts(3));
    let mut heard = all_heard(&mut tapped, &pcm);
    heard.sort();
    assert_eq!(heard, [(3, second.clone()), (7, sequence_heard.clone())]);

    // The detector goes; the counting stage hears on.
    tapped.table.set_listen(tapped.a, Tap::Remove(7).prepare());
    assert_eq!(all_heard(&mut tapped, &pcm), [(3, second.clone())]);

    // A new stage under 3 starts counting anew, in the old one's place.
    all_heard(&mut tapped, &pcm[..4_000]);
    tapped.table.set_listen(tapped.a, counts(3));
    assert!(all_heard(&mut tapped, &pcm[..4_000]).is_empty());
    assert_eq!(all_heard(&mut tapped, &pcm[..4_000]), [(3, second.clone())]);

    // Room for four: a fifth is not taken in.
    for number in 10..10 + MOST_STAGES as u32 {
        tapped.table.set_listen(tapped.a, counts(number));
    }
    let mut numbers: Vec<u32> = all_heard(&mut tapped, &pcm)
        .into_iter()
        .map(|(stage, _)| stage)
        .collect();
    numbers.sort();
    assert_eq!(numbers, [3, 10, 11, 12]);

    // The last one taken away takes the tap with it.
    for number in [3, 10, 11, 12] {
        tapped
            .table
            .set_listen(tapped.a, Tap::Remove(number).prepare());
    }
    assert!(all_heard(&mut tapped, &pcm).is_empty());
}

/// All of a leg's stages follow its audio to a new number.
#[test]
fn every_stage_follows_the_legs_audio() {
    let mut tapped = Tapped::new(Codec::Pcmu, 0, 8_000);
    tapped.table.set_listen(tapped.a, counts(3));
    tapped.table.set_listen(tapped.a, follow(Codec::Pcmu, 96));
    let mut reports = Vec::new();
    for _ in 0..50 {
        let mut events = Vec::new();
        tapped.sequence += 1;
        let mut packet = vec![0x80, 96];
        packet.extend_from_slice(&tapped.sequence.to_be_bytes());
        packet.extend_from_slice(&tapped.timestamp.to_be_bytes());
        packet.extend_from_slice(&0x1111u32.to_be_bytes());
        packet.extend_from_slice(&[0xff; 160]);
        tapped.timestamp += 160;
        tapped.table.process(
            tapped.a,
            address(A_PHONE),
            &mut packet,
            172,
            20,
            0,
            &mut events,
        );
        reports.extend(events.into_iter().filter_map(|event| match event {
            Event::Heard { stage, .. } => Some(stage),
            _ => None,
        }));
    }
    assert_eq!(reports, [3]);
}
