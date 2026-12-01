//! The listening tap of a leg: the audio that
//! arrives on the leg is decoded once for the stages that hear it
//! (`audio::Stage`), and the packets go on as they would have. The relay
//! decodes and keeps time; what is listened for, and how, is each
//! stage's, which whoever asks for it brings along. What a stage reports
//! is passed up as it is, with the stage's number (`Event::Heard`).
//!
//! payload → decoder → linear audio at 8 kHz → each stage
//!
//! - **It also sends**. A stage may have audio of its own for the
//!   leg's remote side. Every 20 ms each stage of a tap that can send is
//!   asked for its next 20 ms; what they give is added up, encoded in the
//!   leg's codec and sent toward the leg in our stream to it.
//! - **In a bridge it is mixed in.** While a tap sends, what the leg's
//!   peer sends toward it does not pass as it is: it is decoded, waits
//!   for the tap's next 20 ms, at most that long, and is added to the
//!   stages' audio. A stage that needs the line to itself says so
//!   (`Stage::alone`), and the peer's audio is left out for that time.
//!   What the peer sent toward the leg is taken as the leg gets it, in
//!   the leg's codec, so on a transcoded call it is decoded a second
//!   time; that is paid only while a tap sends.
//! - **Several tools on one leg.** A leg's tap has up to `MOST_STAGES`
//!   stages, each known by a number its owner chose. They are given the
//!   same audio, one after the other; the decoder runs once.
//!
//! - **It touches nothing.** The tap reads a packet before the leg's own
//!   way with it, relayed or transcoded, and changes neither the packet
//!   nor when it leaves. A leg with no tap pays one test.
//! - **Its own decoder,** at the cheapest rate the codec has, also on a
//!   leg that is transcoded: one way to hear, whatever else the leg does.
//! - **Time that is missing is said to be missing.** Up to 120 ms before
//!   a packet are made up, by the decoder where it can, and the stages are
//!   told they were: a lost packet, or a pause a sender left unsent. What
//!   is missing beyond that is given as up to 100 ms of quiet, so a
//!   stage's time runs on without the whole of a long pause being fed.
//! - **A packet out of order is not heard:** it is late, and its time was
//!   made up already.
//!
//! A stage hears only when a packet comes: with a sender that leaves
//! pauses unsent, what ended before a pause is heard to have ended with
//! the next packet.

use crate::rtp::Header;
use crate::transcode::{Codec, Wishes};
use audio::{Decode, Downsampler, Encode, Rate, Report, Stage, Upsampler};

/// The audio of a leg's tap: the leg's codec, the payload type the leg
/// sends it with, and the payload type we send it to the leg with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listen {
    pub codec: Codec,
    pub payload_type: u8,
    pub send_payload_type: u8,
}

/// The most stages one leg's tap has.
pub const MOST_STAGES: usize = 4;

/// What to do with a leg's tap.
pub enum Tap {
    /// This stage, under this number, hears this audio. A stage of the
    /// same number on the leg is replaced; one more than `MOST_STAGES`
    /// is dropped. Where the leg's tap heard other audio, all its stages
    /// hear this from now on.
    Stage(Listen, u32, Box<dyn Stage>),
    /// The leg's stages hear this audio from now on, as after the leg
    /// changed its codec or payload type. Nothing on a leg with no tap.
    Follow(Listen),
    /// The stage of this number hears no more. The tap goes with its
    /// last stage.
    Remove(u32),
    /// A word for the stage of this number, from whoever gave it
    /// (`Stage::tell`).
    Tell(u32, Box<[u8]>),
    /// No tap.
    Stop,
}

impl Tap {
    /// Makes what the media core needs, off the media core: a decoder
    /// takes time and memory to make.
    pub fn prepare(self) -> Change {
        Change(match self {
            Tap::Stage(spec, number, stage) => {
                let mut tap = Listener::new(spec, stage.speaks());
                tap.stages.push((number, stage));
                Prepared::Stage(Box::new(tap))
            }
            // Whether a stage in place sends is known only there: an
            // encoder goes along, and is dropped where none does.
            Tap::Follow(spec) => Prepared::Follow(Box::new(Listener::new(spec, true))),
            Tap::Remove(number) => Prepared::Remove(number),
            Tap::Tell(number, word) => Prepared::Tell(number, word),
            Tap::Stop => Prepared::Stop,
        })
    }
}

/// A `Tap` made ready for the media core.
pub struct Change(Prepared);

enum Prepared {
    Stage(Box<Listener>),
    Follow(Box<Listener>),
    Remove(u32),
    Tell(u32, Box<[u8]>),
    Stop,
}

impl Change {
    /// Carries the change out on a leg's tap.
    pub(crate) fn apply(self, tap: &mut Option<Box<Listener>>) {
        match (self.0, tap.as_mut()) {
            (Prepared::Stage(mut new), Some(old)) => {
                let own = std::mem::take(&mut new.stages);
                if old.spec == new.spec {
                    for (number, stage) in own {
                        old.put(number, stage);
                    }
                    if old.speaker.is_none() {
                        old.speaker = new.speaker.take();
                    }
                } else {
                    // The leg's audio is other audio now: the new
                    // decoder, and every stage that was there.
                    new.stages = std::mem::take(&mut old.stages);
                    for (number, stage) in own {
                        new.put(number, stage);
                    }
                    *tap = Some(new);
                }
            }
            (Prepared::Stage(new), None) => *tap = Some(new),
            (Prepared::Follow(mut new), Some(old)) => {
                if old.spec != new.spec {
                    new.stages = std::mem::take(&mut old.stages);
                    if old.speaker.is_none() {
                        new.speaker = None;
                    }
                    *tap = Some(new);
                }
            }
            (Prepared::Tell(number, word), Some(old)) => {
                if let Some((_, stage)) = old.stages.iter_mut().find(|(known, _)| *known == number)
                {
                    stage.tell(&word);
                }
            }
            (Prepared::Remove(number), Some(old)) => {
                old.stages.retain(|(stage, _)| *stage != number);
                if old.stages.is_empty() {
                    *tap = None;
                }
            }
            (Prepared::Stop, _) => *tap = None,
            (Prepared::Follow(_) | Prepared::Remove(_) | Prepared::Tell(..), None) => {}
        }
    }
}

/// The most samples one packet may decode to: 120 ms at 16 kHz.
const MOST_DECODED: usize = 1_920;
/// The most time made up before a packet, and the most quiet after it,
/// in tens of milliseconds.
const MOST_MADE_UP: usize = 12;
const MOST_QUIET: usize = 10;

/// One leg's tap: its decoder's state, and the stages that hear, each
/// with its number.
pub struct Listener {
    pub(crate) spec: Listen,
    decoder: Box<dyn Decode + Send>,
    /// For a codec whose linear audio is at 16 kHz.
    down: Option<Downsampler>,
    stages: Vec<(u32, Box<dyn Stage>)>,
    /// For what the stages send toward the leg, if any of them can.
    speaker: Option<Speaker>,
    /// What each stage reported for the packet being heard: its last
    /// report, if it gave more than one.
    reports: [Option<Report>; MOST_STAGES],
    pcm: [i16; MOST_DECODED],
    /// The arriving stream, the sequence number of its last packet heard,
    /// and the timestamp after the last sample heard.
    ssrc: Option<u32>,
    last_sequence: u16,
    next_in: u32,
}

/// What a tap needs to send: the leg's encoder, and room for 20 ms from
/// one stage, from all of them added up, and at 16 kHz for a codec that
/// takes that.
struct Speaker {
    encoder: Box<dyn Encode + Send>,
    up: Option<Upsampler>,
    /// For what the peer sends toward the leg while the tap sends: its
    /// decoder, the audio of it that waits for the next 20 ms, and
    /// whether a stage has the line to itself.
    peer_decoder: Box<dyn Decode + Send>,
    peer_down: Option<Downsampler>,
    peer: [i16; 3 * FRAME],
    peer_held: usize,
    alone: bool,
    one: [i16; FRAME],
    all: [i16; FRAME],
    wide: [i16; 2 * FRAME],
}

/// 20 ms at 8 kHz.
const FRAME: usize = 160;

impl Listener {
    fn new(spec: Listen, speaks: bool) -> Self {
        let rate = spec.codec.own_rate().unwrap_or(Rate::Hz8000);
        let decoder = spec.codec.decoder(rate);
        Self {
            speaker: speaks.then(|| Speaker {
                encoder: spec.codec.encoder(rate, Wishes::default()),
                up: (rate == Rate::Hz16000).then(Upsampler::new),
                peer_decoder: spec.codec.decoder(rate),
                peer_down: (rate == Rate::Hz16000).then(Downsampler::new),
                peer: [0; 3 * FRAME],
                peer_held: 0,
                alone: false,
                one: [0; FRAME],
                all: [0; FRAME],
                wide: [0; 2 * FRAME],
            }),
            down: (decoder.rate() == Rate::Hz16000).then(Downsampler::new),
            // Room for all, so none is made on the media core.
            stages: Vec::with_capacity(MOST_STAGES),
            reports: [None; MOST_STAGES],
            decoder,
            spec,
            pcm: [0; MOST_DECODED],
            ssrc: None,
            last_sequence: 0,
            next_in: 0,
        }
    }

    /// Takes a stage in, in the place of one of the same number if there
    /// is one. One more than there is room for is dropped.
    fn put(&mut self, number: u32, stage: Box<dyn Stage>) {
        if let Some(place) = self.stages.iter_mut().find(|(known, _)| *known == number) {
            place.1 = stage;
        } else if self.stages.len() < MOST_STAGES {
            self.stages.push((number, stage));
        }
    }

    /// Whether a stage of this tap may send.
    pub(crate) fn speaks(&self) -> bool {
        self.speaker.is_some()
    }

    /// Takes in what the leg's peer sent toward the leg while the tap
    /// sends: a payload in the leg's codec. It waits to be mixed into
    /// the tap's next 20 ms; where more waits than three such, the
    /// oldest goes. Left out where a stage has the line to itself.
    pub(crate) fn peer_audio(&mut self, payload: &[u8]) {
        let Some(speaker) = self.speaker.as_mut().filter(|speaker| !speaker.alone) else {
            return;
        };
        let Ok(decoded) = speaker.peer_decoder.decode(payload, &mut self.pcm) else {
            return;
        };
        let mut narrow = [0i16; FRAME];
        let step = if speaker.peer_down.is_some() {
            2 * FRAME
        } else {
            decoded.max(1)
        };
        for wide in self.pcm[..decoded].chunks(step) {
            let pcm = match speaker.peer_down.as_mut() {
                None => wide,
                Some(down) => match down.process(wide, &mut narrow) {
                    Some(samples) => &narrow[..samples],
                    None => continue,
                },
            };
            // The newest audio is kept.
            let pcm = &pcm[pcm.len().saturating_sub(speaker.peer.len())..];
            let over = (speaker.peer_held + pcm.len()).saturating_sub(speaker.peer.len());
            speaker.peer.copy_within(over..speaker.peer_held, 0);
            speaker.peer_held -= over;
            speaker.peer[speaker.peer_held..speaker.peer_held + pcm.len()].copy_from_slice(pcm);
            speaker.peer_held += pcm.len();
        }
    }

    /// The next 20 ms toward the leg: what the stages have to send,
    /// added up, with what waits of the peer's audio mixed in, encoded
    /// into `out` as one payload. Returns its length, and whether a
    /// stage gave audio: without, it is the last of the peer's audio
    /// that waited. `None` when there is nothing to send now.
    pub(crate) fn speak(&mut self, out: &mut [u8]) -> Option<(usize, bool)> {
        let speaker = self.speaker.as_mut()?;
        let (mut any, mut alone) = (false, false);
        for (_, stage) in &mut self.stages {
            if !stage.speak(&mut speaker.one) {
                continue;
            }
            alone |= stage.alone();
            if any {
                for (sum, &sample) in speaker.all.iter_mut().zip(&speaker.one) {
                    *sum = sum.saturating_add(sample);
                }
            } else {
                speaker.all = speaker.one;
                any = true;
            }
        }
        if any {
            speaker.alone = alone;
        } else if speaker.peer_held == 0 {
            return None;
        } else {
            speaker.all = [0; FRAME];
        }
        if speaker.alone {
            speaker.peer_held = 0;
        }
        // The oldest 20 ms of the peer's audio, or what there is of it.
        let mixed = speaker.peer_held.min(FRAME);
        for (sum, &sample) in speaker.all.iter_mut().zip(&speaker.peer[..mixed]) {
            *sum = sum.saturating_add(sample);
        }
        speaker.peer.copy_within(mixed..speaker.peer_held, 0);
        speaker.peer_held -= mixed;
        let written = match speaker.up.as_mut() {
            None => speaker.encoder.encode(&speaker.all, out),
            Some(up) => {
                up.process(&speaker.all, &mut speaker.wide)?;
                speaker.encoder.encode(&speaker.wide, out)
            }
        };
        let written = written.ok().filter(|&written| written > 0)?;
        Some((written, any))
    }

    /// Hears one packet of the leg's audio, on a clock of `clock` Hz, and
    /// gives `report` what each stage reports for it, with the stage's
    /// number.
    pub(crate) fn hear(
        &mut self,
        header: &Header,
        payload: &[u8],
        clock: u32,
        mut report: impl FnMut(u32, Report),
    ) {
        self.listen(header, payload, clock);
        for (place, heard) in self.reports.iter_mut().enumerate() {
            if let (Some(heard), Some((number, _))) = (heard.take(), self.stages.get(place)) {
                report(*number, heard);
            }
        }
    }

    fn listen(&mut self, header: &Header, payload: &[u8], clock: u32) {
        let hertz = u64::from(self.decoder.rate().hertz());
        let clock = u64::from(clock.max(1));
        if self.ssrc != Some(header.ssrc) {
            self.ssrc = Some(header.ssrc);
            self.next_in = header.timestamp;
        } else {
            let behind = header.timestamp.wrapping_sub(self.next_in) as i32;
            if behind < 0 {
                return;
            }
            // Time missing before this packet, in the decoder's samples.
            let gap = (u64::from(behind as u32) * hertz / clock) as usize;
            let ten = (hertz / 100) as usize;
            let made_up = gap.min(MOST_MADE_UP * ten);
            if made_up > 0 {
                // A lost packet the decoder may know more of: a copy in
                // this one, or the sound before carried on.
                let lost = header.sequence.wrapping_sub(self.last_sequence) > 1;
                let pcm = &mut self.pcm[..made_up];
                let whole = gap == made_up && gap.is_multiple_of(ten);
                if !(lost && whole && self.decoder.recover(payload, pcm) == made_up) {
                    pcm.fill(0);
                }
                self.give(made_up, true);
            }
            let quiet = (gap - made_up).min(MOST_QUIET * ten);
            if quiet > 0 {
                self.pcm[..quiet].fill(0);
                self.give(quiet, false);
            }
        }
        self.last_sequence = header.sequence;
        // A payload that cannot be read leaves its time missing.
        let Ok(decoded) = self.decoder.decode(payload, &mut self.pcm) else {
            return;
        };
        self.next_in = header
            .timestamp
            .wrapping_add((decoded as u64 * clock / hertz) as u32);
        self.give(decoded, false);
    }

    /// Gives the first `count` samples held to every stage, at 8 kHz.
    fn give(&mut self, count: usize, concealed: bool) {
        let mut narrow = [0i16; 160];
        let step = if self.down.is_some() {
            320
        } else {
            count.max(1)
        };
        for wide in self.pcm[..count].chunks(step) {
            let pcm = match self.down.as_mut() {
                None => wide,
                Some(down) => match down.process(wide, &mut narrow) {
                    Some(samples) => &narrow[..samples],
                    None => continue,
                },
            };
            for ((_, stage), report) in self.stages.iter_mut().zip(&mut self.reports) {
                if let Some(heard) = stage.hear(pcm, concealed) {
                    *report = Some(heard);
                }
            }
        }
    }
}
