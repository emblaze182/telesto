//! Data carried in a call's audio as shifts between tones (FSK): a sender that turns symbols into sound and a receiver that
//! turns sound back into symbols, for any set of two to four tones and
//! any rate of symbols, at 8 kHz.
//!
//! A symbol is the number of a tone, sent for one symbol's time; the
//! sound goes from tone to tone without a break in its wave. What the
//! symbols mean, and where a frame of them begins and ends, is the
//! layer's above: a line that idles on one tone with a start and a stop
//! bit, or a pattern that marks a frame. Neither is here.
//!
//! **The receiver** measures, at every sample, how much of the last
//! symbol's time of sound lies at each tone, takes the strongest, and
//! sets its clock by the moments the strongest tone changes. It needs
//! no word of when the sender began. It says when the signal is there
//! and when it has gone (`GONE`).
//!
//! **Limits.** With few samples a symbol (above about 600 symbols a
//! second) the tones cannot be told from noise by their share of the
//! sound, so loud noise is given out as symbols; a frame's check must
//! turn them away. The signal is known to be there only after about a
//! symbol's time or 4 ms of it, whichever is longer, so a sender begins
//! with a few symbols that carry nothing.

#![forbid(unsafe_code)]

/// The rate of the sound, in samples a second.
pub const HERTZ: f64 = 8_000.0;

/// The most tones a scheme has.
pub const MOST_TONES: usize = 4;

/// Given out by the receiver in place of a symbol: the signal has gone.
pub const GONE: u8 = 0xff;

/// A scheme: its tones in Hz, by their numbers, and its symbols a
/// second.
#[derive(Clone, Debug, PartialEq)]
pub struct Scheme {
    tones: Vec<f32>,
    rate: f32,
}

impl Scheme {
    /// `None` for fewer than two tones or more than `MOST_TONES`, a tone
    /// outside 100 to 3,800 Hz, or a rate outside 10 to 2,400 symbols a
    /// second.
    pub fn new(tones: &[f32], rate: f32) -> Option<Self> {
        let fits = (2..=MOST_TONES).contains(&tones.len())
            && tones.iter().all(|tone| (100.0..=3_800.0).contains(tone))
            && (10.0..=2_400.0).contains(&rate);
        fits.then(|| Self {
            tones: tones.to_vec(),
            rate,
        })
    }

    pub fn tones(&self) -> &[f32] {
        &self.tones
    }

    pub fn rate(&self) -> f32 {
        self.rate
    }

    /// Samples in one symbol; seldom a whole number.
    fn per_symbol(&self) -> f64 {
        HERTZ / f64::from(self.rate)
    }
}

/// Turns symbols into sound.
pub struct Sender {
    /// How far the wave turns with each sample, for each tone.
    steps: Vec<f64>,
    per_symbol: f64,
    amplitude: f64,
    phase: f64,
    /// The part of a sample the last symbol ran over.
    over: f64,
}

impl Sender {
    /// `amplitude` is the peak of the wave: 8,000 is about 12 dB under
    /// full scale.
    pub fn new(scheme: &Scheme, amplitude: i16) -> Self {
        Self {
            steps: scheme
                .tones
                .iter()
                .map(|&tone| std::f64::consts::TAU * f64::from(tone) / HERTZ)
                .collect(),
            per_symbol: scheme.per_symbol(),
            amplitude: f64::from(amplitude),
            phase: 0.0,
            over: 0.0,
        }
    }

    /// Adds the sound of `symbols` to `out`. A symbol that is no tone's
    /// number is sent as tone 0. The wave goes on from where the last
    /// call left it, so symbols may come in any portions.
    pub fn send(&mut self, symbols: &[u8], out: &mut Vec<i16>) {
        for &symbol in symbols {
            let step = self
                .steps
                .get(usize::from(symbol))
                .unwrap_or(&self.steps[0]);
            // Symbols are as long as they should be on average.
            let length = self.per_symbol - self.over;
            let samples = length.ceil();
            self.over = samples - length;
            for _ in 0..samples as usize {
                self.phase += step;
                out.push((self.amplitude * self.phase.sin()) as i16);
            }
            self.phase %= std::f64::consts::TAU;
        }
    }
}

/// What the receiver keeps for one tone: a wave of the tone to measure
/// the sound against, and the sum of the products over the last symbol's
/// time.
struct Tone {
    turn: (f64, f64),
    wave: (f64, f64),
    products: Vec<(f32, f32)>,
    sum: (f64, f64),
}

/// The quietest sound that can be a signal: a mean square of this, about
/// 50 dB under full scale.
const FLOOR: f64 = 10_000.0;

/// Turns sound back into symbols.
pub struct Receiver {
    tones: Vec<Tone>,
    /// The squares of the last symbol's time of samples, and their sum.
    squares: Vec<f32>,
    power: f64,
    /// Where the next sample goes in the rings.
    at: usize,
    /// Samples since the sums were last added up afresh.
    since_fresh: usize,
    per_symbol: f64,
    /// The share of the sound at the tones, smoothed, and how fast it
    /// follows; and the share above which a signal is there.
    share: f64,
    follow: f64,
    enough: f64,
    there: bool,
    /// The strongest tone at the last sample.
    strongest: usize,
    /// Samples until the next symbol is read.
    until: f64,
    /// Changes of tone the clock was set by, since the signal came.
    changes: u32,
}

impl Receiver {
    pub fn new(scheme: &Scheme) -> Self {
        let per_symbol = scheme.per_symbol();
        let window = (per_symbol.round() as usize).max(4);
        // Noise spreads over all frequencies: its share at our tones.
        let of_noise = (2.0 * scheme.tones.len() as f64 / window as f64).min(0.8);
        Self {
            tones: scheme
                .tones
                .iter()
                .map(|&tone| {
                    let angle = std::f64::consts::TAU * f64::from(tone) / HERTZ;
                    Tone {
                        turn: (angle.cos(), angle.sin()),
                        wave: (1.0, 0.0),
                        products: vec![(0.0, 0.0); window],
                        sum: (0.0, 0.0),
                    }
                })
                .collect(),
            squares: vec![0.0; window],
            power: 0.0,
            at: 0,
            since_fresh: 0,
            per_symbol,
            share: 0.0,
            follow: 1.0 / window.max(32) as f64,
            enough: (1.0 + of_noise) / 2.0,
            there: false,
            strongest: 0,
            until: 0.0,
            changes: 0,
        }
    }

    /// Whether a signal is there now.
    pub fn there(&self) -> bool {
        self.there
    }

    /// Hears `pcm` and adds to `out` the symbols read in it, and `GONE`
    /// once where the signal went.
    pub fn hear(&mut self, pcm: &[i16], out: &mut Vec<u8>) {
        let window = self.squares.len();
        for &sample in pcm {
            let sample = f64::from(sample);
            let square = sample * sample;
            self.power += square - f64::from(self.squares[self.at]);
            self.squares[self.at] = square as f32;
            let mut strongest = (0, 0.0f64);
            let mut at_tones = 0.0;
            for (number, tone) in self.tones.iter_mut().enumerate() {
                let (cos, sin) = tone.wave;
                tone.wave = (
                    cos * tone.turn.0 - sin * tone.turn.1,
                    sin * tone.turn.0 + cos * tone.turn.1,
                );
                let product = ((sample * cos) as f32, (sample * sin) as f32);
                let old = std::mem::replace(&mut tone.products[self.at], product);
                tone.sum.0 += f64::from(product.0) - f64::from(old.0);
                tone.sum.1 += f64::from(product.1) - f64::from(old.1);
                let energy = tone.sum.0 * tone.sum.0 + tone.sum.1 * tone.sum.1;
                at_tones += energy;
                if energy > strongest.1 {
                    strongest = (number, energy);
                }
            }
            self.at = (self.at + 1) % window;
            self.since_fresh += 1;
            if self.since_fresh == 4_096 {
                self.fresh();
            }
            // A pure tone that fills the window has all of the power.
            let power = self.power.max(0.0);
            let share = if power >= FLOOR * window as f64 {
                (at_tones / (power * window as f64 / 2.0)).min(1.5)
            } else {
                0.0
            };
            self.share += (share - self.share) * self.follow;
            if !self.there {
                if self.share >= self.enough {
                    self.there = true;
                    self.strongest = strongest.0;
                    self.until = self.per_symbol / 2.0;
                    self.changes = 0;
                }
                continue;
            }
            if self.share < self.enough * 0.6 {
                self.there = false;
                out.push(GONE);
                continue;
            }
            if strongest.0 != self.strongest {
                self.strongest = strongest.0;
                // The strongest tone changes when half the window is in
                // the new symbol: the symbol is read half its time on.
                let early = self.until - self.per_symbol / 2.0;
                let by = if self.changes == 0 { 1.0 } else { 0.25 };
                self.until -= early * by;
                self.changes += 1;
            }
            self.until -= 1.0;
            if self.until <= 0.0 {
                self.until += self.per_symbol;
                out.push(self.strongest as u8);
            }
        }
    }

    /// Adds the sums up afresh from what is kept, and brings the waves
    /// back to their length, so small errors do not gather over hours.
    fn fresh(&mut self) {
        self.since_fresh = 0;
        self.power = self.squares.iter().map(|&square| f64::from(square)).sum();
        for tone in &mut self.tones {
            tone.sum = tone.products.iter().fold((0.0, 0.0), |sum, &(re, im)| {
                (sum.0 + f64::from(re), sum.1 + f64::from(im))
            });
            let length = (tone.wave.0 * tone.wave.0 + tone.wave.1 * tone.wave.1).sqrt();
            tone.wave = (tone.wave.0 / length, tone.wave.1 / length);
        }
    }
}
