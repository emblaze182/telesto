//! A module that hears sequences of tones in the audio of calls: selective calling, where one tone follows another from a known
//! set, each of a known length, with no gap.
//!
//! - `Detector` is the detection, a stage on a stream's linear audio
//!   (`audio::Stage`). It is made for audio that came over a network.
//! - `Sender` makes such sequences, and `Line` is the two as one stage:
//!   it hears a leg's sequences and sends the ones it is told toward
//!   the leg (`Stage::tell`: one byte a tone, its place in the set, or
//!   `PAUSE`).
//! - `Tones` is the module (`signal::Module`), and what it offers other
//!   modules and scripts under the name `tones`. It does
//!   nothing until it is asked. Whoever asks says which leg of which
//!   call, which tones and how long each lasts; the module puts a `Line`
//!   on that leg, tells whoever asked each sequence it hears there, and
//!   sends the sequences it is asked to.
//!
//! - `Tone` is a tone toward a leg, as a tone string in TGML says it
//!   (`tgml`): groups of frequencies mixed, their times on and off, their
//!   level and how it changes, and repeats. `Play` is the module that
//!   plays one on a leg when a script or module asks, under the name
//!   `play`, and never by itself.
//!
//! The detection lives here and nowhere else: the media side decodes and
//! hands the audio over, and knows nothing of tones.

#![forbid(unsafe_code)]

mod detector;
mod play;
mod sender;
pub mod tgml;

pub use detector::{Detector, Sequence, MOST_IN_SEQUENCE, MOST_TONES};
pub use play::{tone_word, Play, Tone, PLAY};
pub use sender::{Sender, MOST_QUEUED, PAUSE};

use audio::{Report, Stage};

/// In what a `Line` is told: from here on it sends alone, or mixed into
/// what passes in a bridge.
pub const ALONE: u8 = 0xfe;
pub const MIXED: u8 = 0xfd;

/// A detector and a sender of tone sequences as one stage on a leg: it
/// reports what it hears from the leg, and sends what it is told.
pub struct Line {
    detector: Detector,
    sender: Sender,
    alone: bool,
}

impl Line {
    /// For the tones of `hertz`, each lasting `tone_ms`.
    pub fn new(hertz: &[f32], tone_ms: usize) -> Self {
        Self {
            detector: Detector::new(hertz, tone_ms),
            sender: Sender::new(hertz, tone_ms),
            alone: false,
        }
    }

    /// The same stage, but while it sends in a bridge, what the other
    /// leg sends is left out: the tones go out alone. Without this they
    /// are mixed into what passes.
    pub fn alone(mut self) -> Self {
        self.alone = true;
        self
    }
}

impl Stage for Line {
    fn hear(&mut self, pcm: &[i16], concealed: bool) -> Option<Report> {
        self.detector.hear(pcm, concealed)
    }

    fn speaks(&self) -> bool {
        true
    }

    fn speak(&mut self, pcm: &mut [i16]) -> bool {
        self.sender.fill(pcm)
    }

    fn alone(&self) -> bool {
        self.alone
    }

    /// The tones to send next: one byte each, its place in the set, or
    /// `PAUSE`. `ALONE` and `MIXED` among them say how it sends in a
    /// bridge from now on.
    fn tell(&mut self, word: &[u8]) {
        for &byte in word {
            match byte {
                ALONE => self.alone = true,
                MIXED => self.alone = false,
                tone => self.sender.queue(&[tone]),
            }
        }
    }
}

use signal::{Actions, Kind, Module, Signal, Verdict};

/// The name other modules reach this one by (`Actions::word`).
pub const NAME: &str = "tones";

/// The module: tone sequences for whoever asks.
///
/// A word to it is a line of text for one leg of one call, which the
/// word names:
///
/// - `listen MS HZ HZ ...`: listen on the leg for sequences of these
///   tones, at most `MOST_TONES`, each `MS` milliseconds long. Each
///   sequence heard comes back as the word `heard T T ...`, the tones by
///   their place in the set, from 0, and `-` for one that was lost on
///   the way. Asked again for a leg, the new set takes the old one's
///   place, and whoever asked last is told.
/// - `send T T ...`: send these tones of the set toward the leg, mixed
///   into what passes if the leg is in a bridge; `-` is a pause as long
///   as a tone. `send alone T T ...` leaves the other leg's audio out
///   while it sends. The leg must be listened to.
/// - `stop`: no more of either.
///
/// What it cannot read or do comes back as `error ...`. `listen_word`,
/// `send_word` and `heard_of` write and read these words.
#[derive(Default)]
pub struct Tones {
    /// The legs it has a stage on, each with the module that asked.
    asked: Vec<(u64, usize, usize)>,
}

impl Tones {
    pub fn new() -> Self {
        Self::default()
    }

    /// Carries out one word, or says why not.
    fn word(
        &mut self,
        call: u64,
        leg: usize,
        asker: usize,
        word: &str,
        actions: &mut Actions,
    ) -> Result<(), &'static str> {
        let mut parts = word.split_ascii_whitespace();
        let place = self
            .asked
            .iter()
            .position(|&(known, on, _)| (known, on) == (call, leg));
        match parts.next() {
            Some("listen") => {
                let tone_ms: usize = parts
                    .next()
                    .and_then(|ms| ms.parse().ok())
                    .filter(|ms| (40..=200).contains(ms))
                    .ok_or("error listen: a tone lasts 40 to 200 ms")?;
                let hertz = parts
                    .map(|hertz| {
                        hertz
                            .parse::<f32>()
                            .ok()
                            .filter(|hertz| (300.0..3_400.0).contains(hertz))
                    })
                    .collect::<Option<Vec<f32>>>()
                    .filter(|set| (1..=MOST_TONES).contains(&set.len()))
                    .ok_or("error listen: 1 to 18 tones between 300 and 3400 Hz")?;
                actions.listen(call, leg, Box::new(Line::new(&hertz, tone_ms)));
                match place {
                    Some(place) => self.asked[place].2 = asker,
                    None => {
                        // The call's end is told to its followers.
                        actions.follow(call);
                        self.asked.push((call, leg, asker));
                    }
                }
            }
            Some("send") => {
                place.ok_or("error send: listen first")?;
                let mut tones = Vec::new();
                for part in parts {
                    tones.push(match part {
                        "alone" if tones.is_empty() => ALONE,
                        "-" => PAUSE,
                        tone => tone
                            .parse::<u8>()
                            .ok()
                            .filter(|&tone| usize::from(tone) < MOST_TONES)
                            .ok_or("error send: a tone is its place in the set, or -")?,
                    });
                }
                if tones.first() != Some(&ALONE) {
                    tones.insert(0, MIXED);
                }
                actions.tell(call, leg, &tones);
            }
            Some("stop") => {
                if let Some(place) = place {
                    self.asked.swap_remove(place);
                    actions.stop_listening(call, leg);
                }
            }
            _ => return Err("error: listen, send or stop"),
        }
        Ok(())
    }
}

impl Module for Tones {
    fn kinds(&self) -> &[Kind] {
        &[]
    }

    fn name(&self) -> &str {
        NAME
    }

    fn signal(&mut self, signal: &Signal<'_>, actions: &mut Actions) -> Verdict {
        match signal.kind {
            Kind::Word => {
                let Some(asker) = signal.module else {
                    return Verdict::NotMine;
                };
                let done = match (signal.call, signal.leg, core::str::from_utf8(signal.body)) {
                    (Some(call), Some(leg), Ok(word)) => self.word(call, leg, asker, word, actions),
                    _ => Err("error: a line of text for a leg of a call"),
                };
                if let Err(why) = done {
                    actions.word_back(asker, signal.call, signal.leg, why.as_bytes());
                }
            }
            Kind::Heard => {
                let asker = self
                    .asked
                    .iter()
                    .find(|&&(call, leg, _)| (Some(call), Some(leg)) == (signal.call, signal.leg));
                if let (Some(&(_, _, asker)), Some(report)) = (asker, signal.heard) {
                    let word = heard_word(&Sequence::from_report(report));
                    actions.word_back(asker, signal.call, signal.leg, word.as_bytes());
                }
            }
            Kind::CallEnded => {
                self.asked.retain(|&(call, _, _)| Some(call) != signal.call);
            }
            _ => {}
        }
        Verdict::NotMine
    }
}

/// The word that asks the module to listen for the tones of `hertz`,
/// each `tone_ms` long.
pub fn listen_word(hertz: &[f32], tone_ms: usize) -> String {
    let mut word = format!("listen {tone_ms}");
    for hertz in hertz {
        word.push_str(&format!(" {hertz}"));
    }
    word
}

/// The word that asks the module to send `tones`, each by its place in
/// the set or `None` for a pause; `alone` leaves the other leg's audio
/// out meanwhile.
pub fn send_word(tones: &[Option<u8>], alone: bool) -> String {
    let mut word = String::from(if alone { "send alone" } else { "send" });
    for tone in tones {
        match tone {
            Some(tone) => word.push_str(&format!(" {tone}")),
            None => word.push_str(" -"),
        }
    }
    word
}

/// The word that tells of a sequence heard.
fn heard_word(sequence: &Sequence) -> String {
    send_word(sequence.tones(), false).replacen("send", "heard", 1)
}

/// Reads the module's word of a sequence heard: its tones, `None` for
/// one that was lost. `None` if the word is another.
pub fn heard_of(word: &[u8]) -> Option<Vec<Option<u8>>> {
    let mut parts = core::str::from_utf8(word).ok()?.split_ascii_whitespace();
    if parts.next() != Some("heard") {
        return None;
    }
    parts
        .map(|part| match part {
            "-" => Some(None),
            tone => tone.parse().ok().map(Some),
        })
        .collect()
}
