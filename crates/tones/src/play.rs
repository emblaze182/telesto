//! A tone at the command of a script or module, as a tone string in TGML
//! says it (`crate::tgml`). Nothing here plays by itself: a tone is put
//! on a leg when a script or module asks for it, and taken off when it
//! asks again or the tone is over.

use crate::tgml::{self, Step, Tones};
use audio::stage::HEARD_HERTZ;
use audio::{Report, Stage};
use signal::{Actions, Kind, Module, Signal, Verdict};

/// The name other modules reach `Play` by (`Actions::word`).
pub const PLAY: &str = "play";

const PER_MS: usize = HEARD_HERTZ as usize / 1_000;
const TURN: f32 = 2.0 * core::f32::consts::PI;

/// A tone as a stage on a leg: it hears nothing and sends the tone, and
/// silence in its pauses, until it is over or taken off.
pub struct Tone {
    steps: Vec<Step>,
    /// How often the whole is played: `L=` times the loops; `None` for
    /// ever.
    passes: Option<u64>,
    /// Where it is: the pass, the step, and how often that step has
    /// played in this pass.
    pass: u64,
    step: usize,
    repeat: u32,
    /// Samples of the step left on, then off.
    on: usize,
    off: usize,
    /// For each frequency of the group playing, how far it turns in a
    /// sample, and where it is.
    turns: Vec<f32>,
    phases: Vec<f32>,
    /// The group's level now, and as a peak.
    level_db: f32,
    gain: f32,
    /// How the level changes: every so many samples, by so many dB, and
    /// the samples left until the next change.
    change: Option<(usize, f32)>,
    until_change: usize,
    done: bool,
}

impl Tone {
    /// `tones` played `loops` times, or for ever with `None`.
    pub fn new(tones: Tones, loops: Option<u32>) -> Self {
        let most = tones
            .steps
            .iter()
            .map(|step| match step {
                Step::Tone { hertz, .. } => hertz.len(),
                Step::Wait { .. } => 0,
            })
            .max()
            .unwrap_or(0);
        let mut tone = Self {
            passes: loops.map(|loops| u64::from(tones.times) * u64::from(loops)),
            steps: tones.steps,
            pass: 0,
            step: 0,
            repeat: 0,
            on: 0,
            off: 0,
            turns: Vec::with_capacity(most),
            phases: Vec::with_capacity(most),
            level_db: 0.0,
            gain: 0.0,
            change: None,
            until_change: 0,
            done: false,
        };
        tone.begin();
        tone
    }

    /// The step it is at, from its start.
    fn begin(&mut self) {
        self.turns.clear();
        self.phases.clear();
        self.change = None;
        match &self.steps[self.step] {
            Step::Tone {
                on_ms,
                off_ms,
                hertz,
                level_db,
                change,
                ..
            } => {
                self.on = *on_ms as usize * PER_MS;
                self.off = *off_ms as usize * PER_MS;
                // Each time on begins where the waves are at nought.
                self.turns
                    .extend(hertz.iter().map(|hertz| TURN * hertz / HEARD_HERTZ as f32));
                self.phases.resize(hertz.len(), 0.0);
                self.level_db = *level_db;
                self.gain = gain_of(self.level_db);
                if let Some(change) = change {
                    let every = (change.every_ms as usize * PER_MS).max(1);
                    self.change = Some((every, change.step_db));
                    self.until_change = every;
                }
            }
            Step::Wait { ms } => {
                self.on = 0;
                self.off = *ms as usize * PER_MS;
            }
        }
    }

    /// On to what comes after the step it has played.
    fn advance(&mut self) {
        let times = match &self.steps[self.step] {
            Step::Tone { times, .. } => *times,
            Step::Wait { .. } => 1,
        };
        self.repeat += 1;
        if self.repeat >= times {
            self.repeat = 0;
            self.step += 1;
            if self.step == self.steps.len() {
                self.step = 0;
                self.pass += 1;
                if self.passes.is_some_and(|passes| self.pass >= passes) {
                    self.done = true;
                    return;
                }
            }
        }
        self.begin();
    }
}

/// The peak of a frequency at `level_db` relative to 0 dBm0.
fn gain_of(level_db: f32) -> f32 {
    tgml::DBM0_PEAK * 10f32.powf(level_db / 20.0)
}

impl Stage for Tone {
    fn hear(&mut self, _pcm: &[i16], _concealed: bool) -> Option<Report> {
        None
    }

    fn speaks(&self) -> bool {
        true
    }

    fn speak(&mut self, pcm: &mut [i16]) -> bool {
        if self.done {
            return false;
        }
        // In runs: of the time on up to the next change of level, or of
        // the time off.
        let mut at = 0;
        while at < pcm.len() {
            // A tone string has some length, so a pass ends.
            while self.on == 0 && self.off == 0 && !self.done {
                self.advance();
            }
            if self.done {
                pcm[at..].fill(0);
                break;
            }
            if self.on > 0 {
                let mut run = (pcm.len() - at).min(self.on);
                if self.change.is_some() {
                    run = run.min(self.until_change);
                }
                let gain = self.gain;
                for sample in &mut pcm[at..at + run] {
                    let mut sum = 0.0;
                    for (phase, turn) in self.phases.iter_mut().zip(&self.turns) {
                        sum += phase.sin();
                        *phase += turn;
                        if *phase > TURN {
                            *phase -= TURN;
                        }
                    }
                    // A float cast saturates: a level above full scale
                    // clips.
                    *sample = (gain * sum) as i16;
                }
                self.on -= run;
                at += run;
                if let Some((every, step_db)) = self.change {
                    self.until_change -= run;
                    if self.until_change == 0 {
                        self.until_change = every;
                        self.level_db += step_db;
                        self.gain = gain_of(self.level_db);
                    }
                }
            } else {
                let run = (pcm.len() - at).min(self.off);
                pcm[at..at + run].fill(0);
                self.off -= run;
                at += run;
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
/// - `tone LOOPS TGML`: play the tone string `TGML` toward the leg,
///   `LOOPS` times, or for ever with `-1`, in place of one it plays there
///   already. In a bridge it is mixed into what passes.
/// - `quiet`: no more tone on the leg.
///
/// What it cannot read comes back as `error ...`, with where in the tone
/// string. A leg whose codec the node cannot encode gets no tone.
/// `tone_word` writes the first word.
#[derive(Default)]
pub struct Play;

impl Play {
    pub fn new() -> Self {
        Self
    }
}

/// Carries out one word, or says why not.
fn play(call: u64, leg: usize, word: &str, actions: &mut Actions) -> Result<(), String> {
    if word.trim() == "quiet" {
        actions.stop_listening(call, leg);
        return Ok(());
    }
    let asked = word
        .strip_prefix("tone")
        .filter(|rest| rest.starts_with(char::is_whitespace))
        .and_then(|rest| rest.trim_start().split_once(char::is_whitespace));
    let Some((loops, text)) = asked else {
        return Err("error: tone LOOPS TGML, or quiet".into());
    };
    let loops = match loops.parse::<i64>() {
        Ok(-1) => None,
        Ok(loops) => match u32::try_from(loops) {
            Ok(loops) if loops > 0 => Some(loops),
            _ => return Err("error tone: LOOPS is 1 or more, or -1 for ever".into()),
        },
        Err(_) => return Err("error tone: LOOPS is 1 or more, or -1 for ever".into()),
    };
    let tones = tgml::read(text).map_err(|wrong| format!("error tone: {wrong}"))?;
    actions.listen(call, leg, Box::new(Tone::new(tones, loops)));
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
            _ => Err("error: a line of text for a leg of a call".into()),
        };
        if let Err(why) = done {
            actions.word_back(asker, signal.call, signal.leg, why.as_bytes());
        }
        Verdict::NotMine
    }
}

/// The word that asks the module to play the tone string `tgml`, `loops`
/// times, or for ever with `None`.
pub fn tone_word(tgml: &str, loops: Option<u32>) -> String {
    format!("tone {} {tgml}", loops.map_or(-1, i64::from))
}
