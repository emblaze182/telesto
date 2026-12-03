//! The sending half of a leg's tap: a stage's own audio
//! goes toward the leg's remote side in our stream to it, every 20 ms
//! while the stage has some. What the leg's peer sends for that time is
//! mixed into it, or left out for a stage that wants the line to
//! itself.

use audio::{Decode, Rate, Report, Stage};
use media_relay::{Codec, Decision, Listen, Table, Tap, Timing};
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

/// A stage that sends a tone: told a number of frames and a level in
/// hundreds, it sends that many frames of 1 kHz at that level.
struct Says {
    frames: u8,
    level: f32,
    phase: usize,
    alone: bool,
}

impl Says {
    /// One that has the line to itself while it sends.
    fn new() -> Box<Self> {
        Box::new(Self {
            frames: 0,
            level: 0.0,
            phase: 0,
            alone: true,
        })
    }

    /// One whose audio is mixed into what passes.
    fn mixing() -> Box<Self> {
        let mut says = Self::new();
        says.alone = false;
        says
    }
}

impl Stage for Says {
    fn hear(&mut self, _: &[i16], _: bool) -> Option<Report> {
        None
    }
    fn speaks(&self) -> bool {
        true
    }
    fn speak(&mut self, pcm: &mut [i16]) -> bool {
        if self.frames == 0 {
            return false;
        }
        self.frames -= 1;
        for sample in pcm {
            let turn = 2.0 * core::f32::consts::PI * 1_000.0 * self.phase as f32 / 8_000.0;
            *sample = (self.level * turn.sin()) as i16;
            self.phase += 1;
        }
        true
    }
    fn alone(&self) -> bool {
        self.alone
    }
    fn tell(&mut self, word: &[u8]) {
        self.frames = word[0];
        self.level = f32::from(word[1]) * 100.0;
    }
}

/// A stage that only listens.
struct Deaf;

impl Stage for Deaf {
    fn hear(&mut self, _: &[i16], _: bool) -> Option<Report> {
        None
    }
}

fn audio(codec: Codec, payload_type: u8, send_payload_type: u8) -> Listen {
    Listen {
        codec,
        payload_type,
        send_payload_type,
    }
}

/// A, bridged to B, with a stage that sends as stage 1 of A's tap.
struct Line {
    table: Table,
    a: usize,
    b: usize,
    now: u64,
    buffer: Vec<u8>,
}

impl Line {
    fn new(codec: Codec, numbers: (u8, u8), clock: u32) -> Self {
        let mut table = Table::new(TIMING);
        let a = table.add(1, 0xaaaa_0000, 1_000, 50_000, [1; 12], 0);
        let b = table.add(2, 0xbbbb_0000, 2_000, 90_000, [2; 12], 0);
        table.bridge(a, b);
        table.set_clock_rate(a, clock);
        table.set_clock_rate(b, clock);
        table.set_listen(
            a,
            Tap::Stage(audio(codec, numbers.0, numbers.1), 1, Says::new()).prepare(),
        );
        Self {
            table,
            a,
            b,
            now: 0,
            buffer: vec![0; 1_500],
        }
    }

    /// A packet of 20 ms of µ-law silence from one of the phones; what
    /// the relay does with it, and the packet as it would leave.
    fn phone_sends(&mut self, slot: usize, sequence: u16) -> (Decision, Vec<u8>) {
        self.phone_sends_as(slot, sequence, 0, &[0xff; 160])
    }

    /// The same with a payload type and payload of the test's choice.
    fn phone_sends_as(
        &mut self,
        slot: usize,
        sequence: u16,
        payload_type: u8,
        payload: &[u8],
    ) -> (Decision, Vec<u8>) {
        let (phone, ssrc) = if slot == self.a {
            (A_PHONE, 0x1111u32)
        } else {
            (B_PHONE, 0x2222)
        };
        let mut packet = vec![0x80, payload_type];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&(u32::from(sequence) * 160).to_be_bytes());
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet.extend_from_slice(payload);
        let length = packet.len();
        packet.resize(400, 0);
        let decision = self.table.process(
            slot,
            address(phone),
            &mut packet,
            length,
            self.now,
            0,
            &mut Vec::new(),
        );
        let length = match decision {
            Decision::Forward { length, .. } => length,
            _ => 0,
        };
        packet.truncate(length);
        (decision, packet)
    }

    fn tell(&mut self, number: u32, frames: u8, level: u8) {
        self.table.set_listen(
            self.a,
            Tap::Tell(number, Box::new([frames, level])).prepare(),
        );
    }

    /// 20 ms on: what A's tap sends toward A, if anything.
    fn tick(&mut self) -> Option<Vec<u8>> {
        self.now += 20;
        assert_eq!(self.table.speakers(), [self.a]);
        let (to, length) =
            self.table
                .speak(self.a, &mut self.buffer, self.now, self.now * 1_000_000)?;
        assert_eq!(to, address(A_PHONE));
        Some(self.buffer[..length].to_vec())
    }
}

fn sequence(packet: &[u8]) -> u16 {
    u16::from_be_bytes([packet[2], packet[3]])
}

fn timestamp(packet: &[u8]) -> u32 {
    u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]])
}

/// The level of a sound: the root of its mean square.
fn level(pcm: &[i16]) -> f64 {
    (pcm.iter()
        .map(|&s| f64::from(s) * f64::from(s))
        .sum::<f64>()
        / pcm.len() as f64)
        .sqrt()
}

#[test]
fn a_stages_audio_goes_toward_its_leg_every_20_ms_in_our_stream() {
    let mut line = Line::new(Codec::Pcmu, (0, 0), 8_000);
    // Nothing goes toward a leg whose remote side has not been heard,
    // and the stage keeps what it has.
    line.tell(1, 5, 80);
    assert!(line.tick().is_none());
    line.phone_sends(line.a, 1);

    let packets: Vec<Vec<u8>> = (0..5).map(|_| line.tick().expect("audio")).collect();
    assert!(line.tick().is_none(), "the stage has said all it had");
    for (place, packet) in packets.iter().enumerate() {
        assert_eq!(packet.len(), 172);
        assert_eq!(packet[0], 0x80);
        assert_eq!(packet[1] & 0x7f, 0);
        assert_eq!(packet[1] & 0x80 != 0, place == 0, "marked on the first");
        assert_eq!(packet[8..12], 0xaaaa_0000u32.to_be_bytes());
        assert_eq!(sequence(packet), sequence(&packets[0]) + place as u16);
        assert_eq!(
            timestamp(packet),
            timestamp(&packets[0]) + 160 * place as u32
        );
    }
    // The tone, at its level: 8,000 at the peak.
    let mut pcm = [0i16; 160];
    audio::Mulaw.decode(&packets[2][12..], &mut pcm).unwrap();
    let heard = level(&pcm);
    assert!((5_300.0..6_000.0).contains(&heard), "{heard}");
    assert_eq!(line.table.counters.spoken, 5);
}

#[test]
fn while_a_tap_sends_the_peers_audio_is_held_and_follows_on_after() {
    let mut line = Line::new(Codec::Pcmu, (0, 0), 8_000);
    line.phone_sends(line.a, 1);
    let (decision, before) = line.phone_sends(line.b, 1);
    assert!(matches!(decision, Decision::Forward { .. }));

    line.tell(1, 3, 80);
    let mut ours = Vec::new();
    for round in 0..3u16 {
        ours.push(line.tick().expect("audio"));
        let (decision, _) = line.phone_sends(line.b, 2 + round);
        assert_eq!(decision, Decision::Held, "the stage has the leg");
    }
    assert_eq!(sequence(&ours[0]), sequence(&before) + 1);
    assert!(line.tick().is_none());
    // One more of the peer's is held, then its audio passes again,
    // marked, in the next place of our stream and later in its time.
    assert_eq!(line.phone_sends(line.b, 5).0, Decision::Held);
    assert!(line.tick().is_none());
    let (decision, after) = line.phone_sends(line.b, 6);
    assert!(matches!(decision, Decision::Forward { .. }));
    assert_eq!(sequence(&after), sequence(&ours[2]) + 1);
    assert!(after[1] & 0x80 != 0, "marked");
    assert_eq!(timestamp(&after), timestamp(&ours[2]) + 160);
    let (_, next) = line.phone_sends(line.b, 7);
    assert_eq!(sequence(&next), sequence(&after) + 1);
    assert_eq!(next[1] & 0x80, 0);
    assert_eq!(line.table.counters.held_for_speech, 4);
    // What A sends reaches B all the while.
    assert!(matches!(
        line.phone_sends(line.a, 2).0,
        Decision::Forward { .. }
    ));
}

#[test]
fn what_two_stages_send_is_added_up() {
    let mut line = Line::new(Codec::Pcmu, (0, 0), 8_000);
    line.phone_sends(line.a, 1);
    line.table.set_listen(
        line.a,
        Tap::Stage(audio(Codec::Pcmu, 0, 0), 2, Says::new()).prepare(),
    );
    line.table.set_listen(
        line.a,
        Tap::Stage(audio(Codec::Pcmu, 0, 0), 3, Box::new(Deaf)).prepare(),
    );
    line.tell(1, 2, 40);
    line.tell(2, 1, 40);
    let mut pcm = [0i16; 160];
    // Both, in step: twice the level of one. Then the one that goes on.
    audio::Mulaw
        .decode(&line.tick().unwrap()[12..], &mut pcm)
        .unwrap();
    let both = level(&pcm);
    audio::Mulaw
        .decode(&line.tick().unwrap()[12..], &mut pcm)
        .unwrap();
    let one = level(&pcm);
    assert!((1.9..2.1).contains(&(both / one)), "{both} {one}");
    assert!(line.tick().is_none());
}

#[test]
fn a_tap_sends_in_the_legs_codec_under_the_number_the_leg_takes() {
    // Opus: the leg sends 111 and takes 96; 20 ms are 960 on its clock.
    let mut line = Line::new(Codec::Opus, (111, 96), 48_000);
    let mut first = vec![0x80, 111, 0, 1, 0, 0, 0, 0, 0, 0, 0x11, 0x11, 0x08];
    first.resize(100, 0);
    line.table.process(
        line.a,
        address(A_PHONE),
        &mut first,
        13,
        0,
        0,
        &mut Vec::new(),
    );
    line.tell(1, 25, 80);
    let packets: Vec<Vec<u8>> = (0..25).map(|_| line.tick().expect("audio")).collect();
    let mut decoder = media_relay::OpusDecoder::new(Rate::Hz8000);
    let mut pcm = [0i16; 160];
    let mut heard = 0.0;
    for (place, packet) in packets.iter().enumerate() {
        assert_eq!(packet[1] & 0x7f, 96);
        assert_eq!(
            timestamp(packet),
            timestamp(&packets[0]) + 960 * place as u32
        );
        assert_eq!(decoder.decode(&packet[12..], &mut pcm), Ok(160));
        heard = level(&pcm);
    }
    assert!((4_000.0..7_000.0).contains(&heard), "{heard}");

    // G.722: 16 kHz audio on a clock of 8,000.
    let mut line = Line::new(Codec::G722, (9, 9), 8_000);
    let mut first = vec![0x80, 9, 0, 1, 0, 0, 0, 0, 0, 0, 0x11, 0x11];
    first.resize(200, 0);
    line.table.process(
        line.a,
        address(A_PHONE),
        &mut first,
        172,
        0,
        0,
        &mut Vec::new(),
    );
    line.tell(1, 10, 80);
    let mut decoder = audio::g722::Decoder::new();
    let mut wide = [0i16; 320];
    let mut last = 0;
    for place in 0..10 {
        let packet = line.tick().expect("audio");
        assert_eq!((packet.len(), packet[1] & 0x7f), (172, 9));
        if place > 0 {
            assert_eq!(timestamp(&packet), last + 160);
        }
        last = timestamp(&packet);
        assert_eq!(decoder.decode(&packet[12..], &mut wide), Ok(320));
    }
    let heard = level(&wide);
    assert!((5_000.0..6_200.0).contains(&heard), "{heard}");
}

#[test]
fn a_tap_whose_stages_only_listen_is_not_asked_and_one_taken_away_sends_no_more() {
    let mut table = Table::new(TIMING);
    let a = table.add(1, 1, 0, 0, [1; 12], 0);
    table.set_listen(
        a,
        Tap::Stage(audio(Codec::Pcmu, 0, 0), 1, Box::new(Deaf)).prepare(),
    );
    assert!(table.speakers().is_empty());
    // A stage that sends joins it, and the tap follows the leg to
    // another number with its sender.
    table.set_listen(
        a,
        Tap::Stage(audio(Codec::Pcmu, 0, 0), 2, Says::new()).prepare(),
    );
    assert_eq!(table.speakers(), [a]);
    table.set_listen(a, Tap::Follow(audio(Codec::Pcmu, 96, 97)).prepare());
    assert_eq!(table.speakers(), [a]);
    table.set_listen(a, Tap::Stop.prepare());
    assert!(table.speakers().is_empty());
    // A tap of listeners that follows gets no sender.
    table.set_listen(
        a,
        Tap::Stage(audio(Codec::Pcmu, 0, 0), 1, Box::new(Deaf)).prepare(),
    );
    table.set_listen(a, Tap::Follow(audio(Codec::Pcmu, 96, 97)).prepare());
    assert!(table.speakers().is_empty());
    // And a leg that goes takes its place in the list with it.
    table.set_listen(
        a,
        Tap::Stage(audio(Codec::Pcmu, 96, 97), 2, Says::new()).prepare(),
    );
    table.remove(a);
    assert!(table.speakers().is_empty());
}

/// 20 ms of a tone at 8 kHz, as µ-law.
fn mulaw_tone(hertz: f32, from: usize, peak: f32) -> Vec<u8> {
    (from..from + 160)
        .map(|n| {
            let turn = 2.0 * core::f32::consts::PI * hertz * n as f32 / 8_000.0;
            audio::g711::linear_to_mulaw((peak * turn.sin()) as i16)
        })
        .collect()
}

/// How much of a sound is a tone of `hertz`: its level if it were that
/// tone alone.
fn level_at(pcm: &[i16], hertz: f32) -> f64 {
    let (mut real, mut imaginary) = (0f64, 0f64);
    for (n, &sample) in pcm.iter().enumerate() {
        let turn = 2.0 * std::f64::consts::PI * f64::from(hertz) * n as f64 / 8_000.0;
        real += f64::from(sample) * turn.cos();
        imaginary += f64::from(sample) * turn.sin();
    }
    (real * real + imaginary * imaginary).sqrt() / pcm.len() as f64 * std::f64::consts::SQRT_2
}

/// In a bridge a stage's audio is mixed into what passes: while
/// the stage sends 1 kHz toward A and B sends A 500 Hz, A gets both in
/// one stream, a packet every 20 ms; the last of B's audio that waited
/// follows the stage's last, and then B's packets pass again as they
/// are. Telephone events from B pass all the while.
#[test]
fn in_a_bridge_a_stages_audio_is_mixed_into_what_passes() {
    let mut line = Line::new(Codec::Pcmu, (0, 0), 8_000);
    line.table.set_listen(
        line.a,
        Tap::Stage(audio(Codec::Pcmu, 0, 0), 1, Says::mixing()).prepare(),
    );
    line.phone_sends(line.a, 1);
    let (_, before) = line.phone_sends_as(line.b, 1, 0, &mulaw_tone(500.0, 0, 4_000.0));
    assert_eq!(before.len(), 172);

    line.tell(1, 10, 40);
    let mut sent = Vec::new();
    for round in 0..10usize {
        sent.push(line.tick().expect("audio"));
        let payload = mulaw_tone(500.0, 160 * (1 + round), 4_000.0);
        let (decision, _) = line.phone_sends_as(line.b, 2 + round as u16, 0, &payload);
        assert_eq!(decision, Decision::Held, "mixed in, not passed as it is");
        // An event from B is not audio, and passes.
        if round == 4 {
            let (decision, event) = line.phone_sends_as(line.b, 100, 101, &[5, 0x8a, 0, 160]);
            assert!(matches!(decision, Decision::Forward { .. }));
            assert_eq!(event[1] & 0x7f, 101);
        }
    }
    // The first packet is the stage alone; from the second on B's audio
    // of the 20 ms before is in it, at its level.
    let mut pcm = [0i16; 160];
    audio::Mulaw.decode(&sent[0][12..], &mut pcm).unwrap();
    assert!(level_at(&pcm, 500.0) < 100.0);
    for packet in &sent[2..] {
        audio::Mulaw.decode(&packet[12..], &mut pcm).unwrap();
        let (stage, peer) = (level_at(&pcm, 1_000.0), level_at(&pcm, 500.0));
        assert!((2_600.0..3_000.0).contains(&stage), "{stage}");
        assert!((2_600.0..3_000.0).contains(&peer), "{peer}");
    }
    // The stage is done. What waited of B's audio leaves with the next
    // tick, unmarked, in the same stream.
    let last = line.tick().expect("the peer's audio that waited");
    assert_eq!(last[1] & 0x80, 0);
    audio::Mulaw.decode(&last[12..], &mut pcm).unwrap();
    assert!(level_at(&pcm, 1_000.0) < 100.0);
    assert!((2_600.0..3_000.0).contains(&level_at(&pcm, 500.0)));
    // Sequence numbers ran on through the stage's packets, the event
    // and this one.
    assert_eq!(sequence(&last), sequence(&before) + 12);
    assert!(line.tick().is_none());
    line.now += 20;
    let (decision, after) = line.phone_sends_as(line.b, 12, 0, &mulaw_tone(500.0, 0, 4_000.0));
    assert!(matches!(decision, Decision::Forward { .. }));
    assert_eq!(sequence(&after), sequence(&last) + 1);
    assert_eq!(after[12..], mulaw_tone(500.0, 0, 4_000.0)[..]);
}

/// The same on a transcoded call: B sends A-law, A takes µ-law, and what
/// B sends is mixed in as A would have got it.
#[test]
fn on_a_transcoded_call_the_peers_audio_is_mixed_in_too() {
    use media_relay::{Transcode, Transcoder};
    let mut line = Line::new(Codec::Pcmu, (0, 0), 8_000);
    line.table.set_listen(
        line.a,
        Tap::Stage(audio(Codec::Pcmu, 0, 0), 1, Says::mixing()).prepare(),
    );
    line.table.set_transcode(
        line.b,
        Some(Box::new(Transcoder::new(Transcode {
            from: Codec::Pcma,
            from_payload_type: 8,
            to: Codec::Pcmu,
            to_payload_type: 0,
            event_payload_type: None,
            to_wishes: Default::default(),
        }))),
    );
    let alaw = |from: usize| -> Vec<u8> {
        mulaw_tone(500.0, from, 4_000.0)
            .iter()
            .map(|&byte| audio::g711::linear_to_alaw(audio::g711::mulaw_to_linear(byte)))
            .collect()
    };
    line.phone_sends(line.a, 1);
    let (decision, _) = line.phone_sends_as(line.b, 1, 8, &alaw(0));
    assert!(matches!(decision, Decision::Forward { .. }));
    line.tell(1, 6, 40);
    let mut sent = Vec::new();
    for round in 0..6usize {
        sent.push(line.tick().expect("audio"));
        let (decision, _) =
            line.phone_sends_as(line.b, 2 + round as u16, 8, &alaw(160 * (1 + round)));
        assert_eq!(decision, Decision::Held);
    }
    let mut pcm = [0i16; 160];
    audio::Mulaw.decode(&sent[4][12..], &mut pcm).unwrap();
    let (stage, peer) = (level_at(&pcm, 1_000.0), level_at(&pcm, 500.0));
    assert!((2_600.0..3_000.0).contains(&stage), "{stage}");
    assert!((2_500.0..3_000.0).contains(&peer), "{peer}");
    // After the stage, B's audio is transcoded toward A again, marked.
    line.tick();
    line.tick();
    line.now += 20;
    let (decision, after) = line.phone_sends_as(line.b, 8, 8, &alaw(0));
    assert!(matches!(decision, Decision::Forward { .. }));
    assert_eq!(after[1], 0x80, "µ-law, marked");
}

/// Both legs of a bridge at once: a stage on each leg sends
/// toward its own side, mixed into what the other side says. A gets its
/// stage's tone and B's voice, B gets its stage's tone and A's voice,
/// neither gets its own voice back, and the two taps do not disturb each
/// other. Then one of the two is told again alone: only its side gets a
/// tone, and the other side's audio passes as it is.
#[test]
fn stages_on_both_legs_of_a_bridge_each_send_toward_their_own_side() {
    let mut line = Line::new(Codec::Pcmu, (0, 0), 8_000);
    let (a, b) = (line.a, line.b);
    for slot in [line.a, line.b] {
        line.table.set_listen(
            slot,
            Tap::Stage(audio(Codec::Pcmu, 0, 0), 1, Says::mixing()).prepare(),
        );
    }
    assert_eq!(line.table.speakers(), [line.a, line.b]);
    // A talks at 500 Hz, B at 700 Hz.
    let voice = |hertz: f32, round: usize| mulaw_tone(hertz, 160 * round, 4_000.0);
    line.phone_sends_as(line.a, 1, 0, &voice(500.0, 0));
    line.phone_sends_as(line.b, 1, 0, &voice(700.0, 0));

    let tell = |line: &mut Line, slot: usize, frames: u8| {
        line.table
            .set_listen(slot, Tap::Tell(1, Box::new([frames, 40])).prepare());
    };
    // 20 ms on: what each side's tap sends toward it, if anything.
    let tick = |line: &mut Line| -> [Option<Vec<u8>>; 2] {
        line.now += 20;
        [(line.a, A_PHONE), (line.b, B_PHONE)].map(|(slot, phone)| {
            let (to, length) =
                line.table
                    .speak(slot, &mut line.buffer, line.now, line.now * 1_000_000)?;
            assert_eq!(to, address(phone));
            Some(line.buffer[..length].to_vec())
        })
    };
    let levels = |packet: &[u8]| -> [f64; 3] {
        let mut pcm = [0i16; 160];
        audio::Mulaw.decode(&packet[12..], &mut pcm).unwrap();
        [1_000.0, 500.0, 700.0].map(|hertz| level_at(&pcm, hertz))
    };
    let there = |level: f64| (2_500.0..3_100.0).contains(&level);
    let absent = |level: f64| level < 150.0;

    tell(&mut line, a, 8);
    tell(&mut line, b, 8);
    let mut last = [Vec::new(), Vec::new()];
    for round in 0..8usize {
        let [to_a, to_b] = tick(&mut line);
        last = [to_a.expect("toward A"), to_b.expect("toward B")];
        for (slot, hertz) in [(line.a, 500.0), (line.b, 700.0)] {
            let (decision, _) =
                line.phone_sends_as(slot, 2 + round as u16, 0, &voice(hertz, 1 + round));
            assert_eq!(decision, Decision::Held, "mixed in on the other side");
        }
    }
    // Toward A: the tone and B's voice, none of A's own. Toward B the
    // other way round. Each in its own stream.
    let [tone, own, other] = levels(&last[0]);
    assert!(
        there(tone) && absent(own) && there(other),
        "{tone} {own} {other}"
    );
    let [tone, other, own] = levels(&last[1]);
    assert!(
        there(tone) && absent(own) && there(other),
        "{tone} {own} {other}"
    );
    assert_eq!(last[0][8..12], 0xaaaa_0000u32.to_be_bytes());
    assert_eq!(last[1][8..12], 0xbbbb_0000u32.to_be_bytes());

    // Let both run out: the audio that waited leaves, then nothing.
    let waited = tick(&mut line);
    assert!(waited.iter().all(Option::is_some));
    assert_eq!(tick(&mut line), [None, None]);
    line.now += 20;

    // Now A's side alone: a tone toward A with B's voice in it; toward
    // B nothing of ours, and A's voice passes to B as A sent it.
    tell(&mut line, a, 4);
    for round in 0..4usize {
        let [to_a, to_b] = tick(&mut line);
        assert!(to_b.is_none(), "nothing of ours toward B");
        let to_a = to_a.expect("toward A");
        let payload = voice(500.0, 20 + round);
        let (decision, passed) = line.phone_sends_as(line.a, 20 + round as u16, 0, &payload);
        assert!(matches!(decision, Decision::Forward { .. }));
        assert_eq!(passed[12..], payload[..], "A's voice as it was sent");
        let (decision, _) =
            line.phone_sends_as(line.b, 20 + round as u16, 0, &voice(700.0, 20 + round));
        assert_eq!(decision, Decision::Held);
        if round == 3 {
            let [tone, own, other] = levels(&to_a);
            assert!(
                there(tone) && absent(own) && there(other),
                "{tone} {own} {other}"
            );
        }
    }
}
