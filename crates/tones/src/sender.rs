//! A sender of tone sequences: the tones of a set one after the other,
//! each of the set's length, with no gap and no jump where one tone
//! becomes the next.

use crate::detector::MOST_TONES;

/// The most tones that wait to be sent.
pub const MOST_QUEUED: usize = 64;
/// In what is to be sent, a pause as long as a tone.
pub const PAUSE: u8 = 0xff;
/// The level of a tone: its peak, about 12 dB under full scale.
const LEVEL: f32 = 8_000.0;
const HERTZ: f32 = 8_000.0;

/// A sender for one stream.
pub struct Sender {
    /// For each tone of the set, how far it turns in a sample.
    turns: [f32; MOST_TONES],
    tones: usize,
    /// Samples to a tone.
    per_tone: usize,
    /// What waits to be sent, the place of the one being sent, and the
    /// samples of it still to come.
    queue: [u8; MOST_QUEUED],
    queued: usize,
    at: usize,
    left: usize,
    phase: f32,
}

impl Sender {
    /// A sender for the tones of `hertz`, each lasting `tone_ms`.
    pub fn new(hertz: &[f32], tone_ms: usize) -> Self {
        let mut turns = [0f32; MOST_TONES];
        for (turn, &hertz) in turns.iter_mut().zip(hertz) {
            *turn = 2.0 * core::f32::consts::PI * hertz / HERTZ;
        }
        Self {
            turns,
            tones: hertz.len().min(MOST_TONES),
            per_tone: tone_ms.clamp(40, 200) * 8,
            queue: [0; MOST_QUEUED],
            queued: 0,
            at: 0,
            left: 0,
            phase: 0.0,
        }
    }

    /// Adds tones to send after those that wait: each by its place in
    /// the set, or `PAUSE`. One that is no tone of the set, and what does
    /// not fit, is left out.
    pub fn queue(&mut self, tones: &[u8]) {
        if self.at == self.queued {
            // All sent: begin anew.
            self.at = 0;
            self.queued = 0;
        }
        for &tone in tones {
            let known = tone == PAUSE || usize::from(tone) < self.tones;
            if known && self.queued < MOST_QUEUED {
                self.queue[self.queued] = tone;
                self.queued += 1;
            }
        }
    }

    /// Fills `pcm` with what is next to send, and quiet after the last
    /// tone. Returns whether there was anything.
    pub fn fill(&mut self, pcm: &mut [i16]) -> bool {
        if self.at == self.queued {
            return false;
        }
        for sample in pcm {
            if self.left == 0 && self.at < self.queued {
                self.left = self.per_tone;
            }
            if self.at == self.queued {
                *sample = 0;
                continue;
            }
            let tone = self.queue[self.at];
            *sample = if tone == PAUSE {
                0
            } else {
                self.phase += self.turns[usize::from(tone)];
                if self.phase > 2.0 * core::f32::consts::PI {
                    self.phase -= 2.0 * core::f32::consts::PI;
                }
                (LEVEL * self.phase.sin()) as i16
            };
            self.left -= 1;
            if self.left == 0 {
                self.at += 1;
            }
        }
        true
    }
}
