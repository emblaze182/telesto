//! A detector of tone sequences on the linear audio: one tone
//! after another from a known set, each of a known length, with no gap,
//! as selective calling sends them.
//!
//! It is made for audio that came over a network:
//!
//! - **It is told what was concealed.** A frame that a decoder made up
//!   for a lost packet is not evidence of anything, so it is not heard.
//! - **A tone is decided over its whole length, not at its edges.** The
//!   sound is labelled every 10 ms; when a sequence has ended, the labels
//!   are cut into tones of the known length at the cut that fits them
//!   best, and each tone is what most of its labels say. A hole of 20 or
//!   40 ms in a tone then leaves it the same tone, and a sequence whose
//!   beginning was lost is still cut at the right places.
//!
//! The sequence is given out once it is over, 100 ms after its last tone.
//! Nothing is allocated while it listens.
//!
//! The audio is 8 kHz. Which tones, and how long each lasts, is the
//! caller's to say.
//!
//! It is a stage that hears a stream (`Stage`): given to the media side
//! for a call's leg, it reports each sequence as one byte a tone
//! (`Sequence::from_report`).

use audio::{Report, Stage};

/// The audio's rate: the tones of such sets lie under 4 kHz.
const HERTZ: f32 = 8_000.0;
/// A label is given every 10 ms, over the 30 ms that begin there: long
/// enough to tell tones 70 Hz apart, short against a tone.
const HOP: usize = 80;
const WINDOW: usize = 3 * HOP;
/// The most tones a set may have, and the most tones of one sequence.
pub const MOST_TONES: usize = 18;
pub const MOST_IN_SEQUENCE: usize = 18;
/// The filters run side by side: the set's, and two that are idle, so
/// they go four at a time.
const FILTERS: usize = 20;
/// The most labels kept of one sequence: its tones at 200 ms each.
const MOST_LABELS: usize = MOST_IN_SEQUENCE * 20;

/// What 30 ms of sound are.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Label {
    /// No tone of the set.
    Quiet,
    /// Not known: made up by a decoder, in part or in whole.
    Unknown,
    /// A tone that holds most of the power.
    Tone(u8),
    /// A tone that holds less of it, as one does that a codec has not
    /// yet found its way back to after a loss, or where two tones meet.
    /// It counts half.
    Faint(u8),
}

/// A sequence that was heard: its tones by their place in the set, in
/// order. `None` stands for a tone of which nothing was heard, because
/// all of it was lost on the way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sequence {
    tones: [Option<u8>; MOST_IN_SEQUENCE],
    count: usize,
}

/// In a report, the byte of a tone of which nothing was heard.
const MISSING: u8 = 0xff;

impl Sequence {
    pub fn tones(&self) -> &[Option<u8>] {
        &self.tones[..self.count]
    }

    /// The sequence as a stage's report: one byte a tone, its place in
    /// the set, and `0xff` for a tone of which nothing was heard.
    pub fn report(&self) -> Report {
        let mut bytes = [MISSING; MOST_IN_SEQUENCE];
        for (byte, tone) in bytes.iter_mut().zip(self.tones()) {
            *byte = tone.unwrap_or(MISSING);
        }
        Report::new(&bytes[..self.count])
    }

    /// Reads a sequence back from the bytes of a detector's report.
    pub fn from_report(bytes: &[u8]) -> Self {
        let mut sequence = Self {
            tones: [None; MOST_IN_SEQUENCE],
            count: bytes.len().min(MOST_IN_SEQUENCE),
        };
        for (tone, &byte) in sequence.tones.iter_mut().zip(bytes) {
            *tone = (byte != MISSING).then_some(byte);
        }
        sequence
    }
}

impl Stage for Detector {
    fn hear(&mut self, pcm: &[i16], concealed: bool) -> Option<Report> {
        self.listen(pcm, concealed)
            .map(|sequence| sequence.report())
    }
}

/// A detector for one stream.
pub struct Detector {
    /// For each tone of the set, twice the cosine of its turn a sample.
    turns: [f32; FILTERS],
    tones: usize,
    /// Labels to a tone: its length in steps of 10 ms.
    per_tone: usize,
    /// The share of a window's power a tone must hold to be that tone,
    /// and to be it faintly; and the least power a window must have.
    share: f32,
    faint_share: f32,
    least_power: f32,
    /// The last 30 ms, of which the oldest 10 ms are dropped each step,
    /// and for each of its three parts whether it was concealed.
    window: [i16; WINDOW],
    concealed: [bool; 3],
    /// Samples of the next 10 ms taken in so far.
    filled: usize,
    /// The labels of the sequence being heard, from its first tone on,
    /// and the steps without a tone since its last.
    labels: [Label; MOST_LABELS],
    count: usize,
    quiet: usize,
}

impl Detector {
    /// A detector for the tones of `hertz`, each lasting `tone_ms`, a
    /// whole number of tens. At most `MOST_TONES` tones are taken.
    pub fn new(hertz: &[f32], tone_ms: usize) -> Self {
        let mut turns = [0f32; FILTERS];
        let tones = hertz.len().min(MOST_TONES);
        for (turn, &hertz) in turns.iter_mut().zip(hertz) {
            *turn = 2.0 * (2.0 * core::f32::consts::PI * hertz / HERTZ).cos();
        }
        Self {
            turns,
            tones,
            per_tone: (tone_ms / 10).clamp(4, 20),
            share: 0.6,
            faint_share: 0.35,
            // About -44 dB of full scale.
            least_power: 200.0 * 200.0,
            window: [0; WINDOW],
            concealed: [false; 3],
            filled: 0,
            labels: [Label::Quiet; MOST_LABELS],
            count: 0,
            quiet: 0,
        }
    }

    /// Takes in audio at 8 kHz, of any length. `concealed` says a decoder
    /// made it up for a packet that did not come. Returns a sequence if
    /// one ended in this audio; a second one cannot end in the same call
    /// unless the audio is longer than a tone.
    pub fn listen(&mut self, pcm: &[i16], concealed: bool) -> Option<Sequence> {
        let mut heard = None;
        for &sample in pcm {
            self.window[2 * HOP + self.filled] = sample;
            self.filled += 1;
            if self.filled == HOP {
                self.filled = 0;
                self.concealed[2] = concealed;
                let label = self.label();
                if let Some(sequence) = self.step(label) {
                    heard = Some(sequence);
                }
                self.window.copy_within(HOP.., 0);
                self.concealed.copy_within(1.., 0);
            }
        }
        heard
    }

    /// What the window is.
    fn label(&self) -> Label {
        if self.concealed.contains(&true) {
            return Label::Unknown;
        }
        let energy: f32 = self
            .window
            .iter()
            .map(|&sample| f32::from(sample) * f32::from(sample))
            .sum();
        if energy < self.least_power * WINDOW as f32 {
            return Label::Quiet;
        }
        // The power at each tone's frequency, by a filter of two values
        // that rings at it (Goertzel). All the filters take each sample
        // together: one filter waits for its own last value, and side by
        // side they do not wait for each other.
        let (mut a, mut b) = ([0f32; FILTERS], [0f32; FILTERS]);
        for &sample in &self.window {
            let sample = f32::from(sample);
            for tone in 0..FILTERS {
                let next = sample + self.turns[tone] * a[tone] - b[tone];
                b[tone] = a[tone];
                a[tone] = next;
            }
        }
        let mut best = (0f32, 0u8);
        for tone in 0..self.tones {
            let power =
                a[tone] * a[tone] + b[tone] * b[tone] - self.turns[tone] * a[tone] * b[tone];
            if power > best.0 {
                best = (power, tone as u8);
            }
        }
        // A tone alone in the window holds half its energy times its
        // length there.
        let alone = energy * WINDOW as f32 / 2.0;
        if best.0 > self.share * alone {
            Label::Tone(best.1)
        } else if best.0 > self.faint_share * alone {
            Label::Faint(best.1)
        } else {
            Label::Quiet
        }
    }

    /// Takes in one label, and gives the sequence if it has just ended.
    fn step(&mut self, label: Label) -> Option<Sequence> {
        if self.count == 0 {
            // A sequence begins with a tone.
            if matches!(label, Label::Tone(_)) {
                self.labels[0] = label;
                self.count = 1;
                self.quiet = 0;
            }
            return None;
        }
        if self.count < MOST_LABELS {
            self.labels[self.count] = label;
            self.count += 1;
        }
        match label {
            Label::Tone(_) => self.quiet = 0,
            Label::Quiet => self.quiet += 1,
            // What was lost, or is a tone only faintly, is neither a
            // tone for sure nor the end.
            Label::Unknown | Label::Faint(_) => {}
        }
        // Over after 100 ms without a tone, or when no more can be kept.
        if self.quiet < 10 && self.count < MOST_LABELS {
            return None;
        }
        let sequence = self.cut();
        self.count = 0;
        self.quiet = 0;
        (sequence.count > 0).then_some(sequence)
    }

    /// Cuts the labels into tones, at the cut that fits them best: the
    /// first tone may have begun up to nearly its whole length before its
    /// first label, if its beginning was lost.
    fn cut(&self) -> Sequence {
        let labels = &self.labels[..self.count];
        let per_tone = self.per_tone;
        // The tones of the labels when the first tone began `before`
        // steps before the first label, and how well that fits: the
        // labels that agree with their tone, less those that do not.
        let cut_at = |before: usize| -> (i32, Sequence) {
            let mut sequence = Sequence {
                tones: [None; MOST_IN_SEQUENCE],
                count: 0,
            };
            let mut fit = 0i32;
            let mut last_heard = 0;
            for slot in 0..MOST_IN_SEQUENCE {
                // The slot's steps, but for its first and its last, whose
                // windows reach into the tones beside it.
                let from = (slot * per_tone + 1).saturating_sub(before);
                let to = ((slot + 1) * per_tone).saturating_sub(before + 1);
                if from >= labels.len() {
                    break;
                }
                let mut votes = [0i32; MOST_TONES];
                let (mut known, mut unknown) = (0, 0);
                for &label in &labels[from..to.min(labels.len())] {
                    match label {
                        Label::Tone(tone) => {
                            votes[usize::from(tone)] += 2;
                            known += 2;
                        }
                        Label::Faint(tone) => {
                            votes[usize::from(tone)] += 1;
                            known += 1;
                        }
                        Label::Quiet => known += 2,
                        Label::Unknown => unknown += 1,
                    }
                }
                let (tone, most) = votes
                    .iter()
                    .enumerate()
                    .max_by_key(|&(_, &votes)| votes)
                    .map_or((0, 0), |(tone, &votes)| (tone, votes));
                // A tone is one that most of what was heard of it says:
                // two labels at least, or less where part of it was lost.
                let enough = most >= 4 || (most >= 1 && unknown > 0);
                if enough && 2 * most > known {
                    sequence.tones[slot] = Some(tone as u8);
                    last_heard = slot + 1;
                    fit += 2 * most - known;
                } else if known > 0 && unknown == 0 {
                    // Heard whole, and no tone: the sequence ended before.
                    fit -= most;
                    break;
                } else if slot == 0 {
                    // A sequence begins with a tone that was heard: a
                    // cut that needs one before it is no cut.
                    return (i32::MIN, sequence);
                } else {
                    // Lost in part or in whole, and what is left of it
                    // says nothing: perhaps a tone. A decoder is not
                    // itself again at once after a loss.
                    fit -= most;
                }
            }
            sequence.count = last_heard;
            (fit, sequence)
        };
        (0..per_tone)
            .map(cut_at)
            // The best fit; of equal ones the first, which assumes least.
            .fold(None, |best: Option<(i32, Sequence)>, cut| match best {
                Some(best) if best.0 >= cut.0 => Some(best),
                _ => Some(cut),
            })
            .map_or(
                Sequence {
                    tones: [None; MOST_IN_SEQUENCE],
                    count: 0,
                },
                |(_, sequence)| sequence,
            )
    }
}
