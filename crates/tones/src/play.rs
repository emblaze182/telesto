//! A tone at the command of a script or module: one to four frequencies
//! together, on a cadence of on and off times repeated, or without a
//! pause. Nothing here plays by itself: a tone is put on a leg when a
//! script or module asks for it, and taken off when it asks again.

use audio::stage::HEARD_HERTZ;
use audio::{Report, Stage};
use signal::{Actions, Kind, Module, Signal, Verdict};

/// The name other modules reach `Play` by (`Actions::word`).
pub const PLAY: &str = "play";
/// The most frequencies of one tone.
pub const MOST_HERTZ: usize = 4;
/// The most on and off times of a cadence: four of each.
pub const MOST_CADENCE: usize = 8;

/// The peak of each frequency: about 18 dB under full scale.
const LEVEL: f32 = 4_000.0;
const PER_MS: usize = HEARD_HERTZ as usize / 1_000;
const TURN: f32 = 2.0 * core::f32::consts::PI;

/// A tone as a stage on a leg: it hears nothing and sends the tone,
/// and quiet in its pauses, until it is taken off.
pub struct Tone {
    /// For each frequency, how far it turns in a sample, and where it is.
    turns: [f32; MOST_HERTZ],
    phases: [f32; MOST_HERTZ],
    hertz: usize,
    /// The on and off times in samples, in turn; none for a tone with no
    /// pause.
    cadence: [usize; MOST_CADENCE],
    times: usize,
    /// The time it is in, and its samples left.
    at: usize,
    left: usize,
}

impl Tone {
    /// The frequencies of `hertz` together, on `cadence_ms`: on and off
    /// times in milliseconds, in turn, repeated; none for a tone with no
    /// pause. What is beyond `MOST_HERTZ` and `MOST_CADENCE` is left
    /// out, a last time with no pair too, and each time is held to 10 to
    /// 10,000 ms.
    pub fn new(hertz: &[f32], cadence_ms: &[usize]) -> Self {
        let mut turns = [0.0; MOST_HERTZ];
        let count = hertz.len().min(MOST_HERTZ);
        for (turn, &hertz) in turns.iter_mut().zip(&hertz[..count]) {
            *turn = TURN * hertz / HEARD_HERTZ as f32;
        }
        let times = cadence_ms.len().min(MOST_CADENCE) & !1;
        let mut cadence = [0; MOST_CADENCE];
        for (time, &ms) in cadence.iter_mut().zip(&cadence_ms[..times]) {
            *time = ms.clamp(10, 10_000) * PER_MS;
        }
        Self {
            turns,
            phases: [0.0; MOST_HERTZ],
            hertz: count,
            cadence,
            times,
            at: 0,
            left: cadence[0],
        }
    }
}

impl Stage for Tone {
    fn hear(&mut self, _pcm: &[i16], _concealed: bool) -> Option<Report> {
        None
    }

    fn speaks(&self) -> bool {
        true
    }

    fn speak(&mut self, pcm: &mut [i16]) -> bool {
        for sample in pcm {
            if self.times > 0 && self.left == 0 {
                self.at = (self.at + 1) % self.times;
                self.left = self.cadence[self.at];
                // Each time on begins where the waves are at nought.
                self.phases = [0.0; MOST_HERTZ];
            }
            *sample = if self.at.is_multiple_of(2) {
                let mut sum = 0.0;
                for (phase, turn) in self.phases.iter_mut().zip(&self.turns).take(self.hertz) {
                    sum += phase.sin();
                    *phase += turn;
                    if *phase > TURN {
                        *phase -= TURN;
                    }
                }
                (LEVEL * sum) as i16
            } else {
                0
            };
            if self.times > 0 {
                self.left -= 1;
            }
        }
        true
    }
}

/// The module: a tone toward a leg for whoever asks.
///
/// A word to it is a line of text for one leg of one call, which the
/// word names:
///
/// - `tone HZ[,HZ...] [ON OFF ...]`: play this tone toward the leg, in
///   place of one it plays there already: one to four frequencies from
///   300 to 3400 Hz together, and pairs of on and off times, at most
///   four, each 10 to 10,000 ms; with none, it never pauses. In a bridge
///   it is mixed into what passes.
/// - `quiet`: no more tone on the leg.
///
/// What it cannot read comes back as `error ...`. A leg whose codec the
/// node cannot encode gets no tone. `tone_word` writes the first word.
#[derive(Default)]
pub struct Play;

impl Play {
    pub fn new() -> Self {
        Self
    }
}

/// Carries out one word, or says why not.
fn play(call: u64, leg: usize, word: &str, actions: &mut Actions) -> Result<(), &'static str> {
    let mut parts = word.split_ascii_whitespace();
    match parts.next() {
        Some("tone") => {
            let hertz = parts
                .next()
                .and_then(|list| {
                    list.split(',')
                        .map(|hertz| {
                            hertz
                                .parse::<f32>()
                                .ok()
                                .filter(|hertz| (300.0..=3_400.0).contains(hertz))
                        })
                        .collect::<Option<Vec<f32>>>()
                })
                .filter(|hertz| hertz.len() <= MOST_HERTZ)
                .ok_or(
                    "error tone: one to four frequencies from 300 to 3400 Hz, with commas between",
                )?;
            let cadence = parts
                .map(|ms| {
                    ms.parse::<usize>()
                        .ok()
                        .filter(|ms| (10..=10_000).contains(ms))
                })
                .collect::<Option<Vec<usize>>>()
                .filter(|times| times.len().is_multiple_of(2) && times.len() <= MOST_CADENCE)
                .ok_or(
                    "error tone: on and off times in pairs, at most four, each 10 to 10000 ms",
                )?;
            actions.listen(call, leg, Box::new(Tone::new(&hertz, &cadence)));
        }
        Some("quiet") => actions.stop_listening(call, leg),
        _ => return Err("error: tone or quiet"),
    }
    Ok(())
}

impl Module for Play {
    fn kinds(&self) -> &[Kind] {
        &[]
    }

    fn name(&self) -> &str {
        PLAY
    }

    fn signal(&mut self, signal: &Signal<'_>, actions: &mut Actions) -> Verdict {
        if signal.kind != Kind::Word {
            return Verdict::NotMine;
        }
        let Some(asker) = signal.module else {
            return Verdict::NotMine;
        };
        let done = match (signal.call, signal.leg, core::str::from_utf8(signal.body)) {
            (Some(call), Some(leg), Ok(word)) => play(call, leg, word, actions),
            _ => Err("error: a line of text for a leg of a call"),
        };
        if let Err(why) = done {
            actions.word_back(asker, signal.call, signal.leg, why.as_bytes());
        }
        Verdict::NotMine
    }
}

/// The word that asks the module to play the frequencies of `hertz`
/// together, on `cadence_ms`.
pub fn tone_word(hertz: &[f32], cadence_ms: &[usize]) -> String {
    let hertz: Vec<String> = hertz.iter().map(|hertz| hertz.to_string()).collect();
    let mut word = format!("tone {}", hertz.join(","));
    for ms in cadence_ms {
        word.push_str(&format!(" {ms}"));
    }
    word
}
