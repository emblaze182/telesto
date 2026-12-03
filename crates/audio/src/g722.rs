//! G.722 (ITU-T G.722, RFC 3551 4.5.2): speech at 16 kHz in 64 kbit/s,
//! one byte for every two samples.
//!
//! The sound is split into two halves of its band, each at 8 kHz, and each
//! half is coded as the difference from what a predictor expects, with a
//! step that follows the signal: six bits for the lower half, two for the
//! upper.
//!
//! - **The arithmetic is fixed by the standard** in whole numbers, so a
//!   decoder's output is the same everywhere, bit for bit. This one is
//!   checked against another implementation on recorded payloads.
//! - **Encoder and decoder share the predictor** (`Band`): the encoder
//!   runs the decoder's steps on what it sends, so both stay alike.
//! - **A lost payload** is concealed with silence, and the predictors
//!   are left as they are. G.722 has concealment of its own in its
//!   appendices, not built here.
//!
//! Its RTP clock is 8,000 although it samples at 16,000, an old mistake
//! that RFC 3551 keeps: a timestamp counts pairs of samples.

use crate::codec::{Decode, DecodeError, Encode, EncodeError};
use crate::Rate;

/// The filter that splits the band in two and joins it again: 24 taps,
/// the same read from either end. Every second sample goes through the
/// even taps and the others through the odd ones, so it is kept as those
/// two halves of 12, each over a line of its own.
const EVEN_TAPS: [i16; 12] = [3, -11, 12, 32, -210, 951, 3876, -805, 362, -156, 53, -11];
const ODD_TAPS: [i16; 12] = [-11, 53, -156, 362, -805, 3876, 951, -210, 32, 12, -11, 3];

/// The last 12 values of every second sample, oldest first.
#[derive(Clone, Copy)]
struct Line([i16; 12]);

impl Line {
    /// Takes in a value and gives the line through `taps`.
    #[inline]
    fn push(&mut self, value: i16, taps: &[i16; 12]) -> i32 {
        self.0.copy_within(1.., 0);
        self.0[11] = value;
        self.0
            .iter()
            .zip(taps)
            .map(|(&value, &tap)| i32::from(value) * i32::from(tap))
            .sum()
    }
}

/// The lower half's quantiser: where one step ends and the next begins,
/// for a step size of one (table 16 of the standard).
const LEVELS: [i32; 30] = [
    0, 35, 72, 110, 150, 190, 233, 276, 323, 370, 422, 473, 530, 587, 650, 714, 786, 858, 940,
    1023, 1121, 1219, 1339, 1458, 1612, 1765, 1980, 2195, 2557, 2919,
];
/// The six-bit code of each step, for a difference below zero and for one
/// at or above it.
const CODE_BELOW: [u8; 31] = [
    0, 63, 62, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11,
    10, 9, 8, 7, 6, 5, 4,
];
const CODE_ABOVE: [u8; 31] = [
    0, 61, 60, 59, 58, 57, 56, 55, 54, 53, 52, 51, 50, 49, 48, 47, 46, 45, 44, 43, 42, 41, 40, 39,
    38, 37, 36, 35, 34, 33, 32,
];

/// What a six-bit code of the lower half stands for, for the output.
const VALUE_6: [i32; 64] = [
    -136, -136, -136, -136, -24808, -21904, -19008, -16704, -14984, -13512, -12280, -11192, -10232,
    -9360, -8576, -7856, -7192, -6576, -6000, -5456, -4944, -4464, -4008, -3576, -3168, -2776,
    -2400, -2032, -1688, -1360, -1040, -728, 24808, 21904, 19008, 16704, 14984, 13512, 12280,
    11192, 10232, 9360, 8576, 7856, 7192, 6576, 6000, 5456, 4944, 4464, 4008, 3576, 3168, 2776,
    2400, 2032, 1688, 1360, 1040, 728, 432, 136, -432, -136,
];
/// What its upper four bits stand for, for the predictor: both sides
/// follow these four bits alone, so that the two bits below may be put to
/// another use on the way.
const VALUE_4: [i32; 16] = [
    0, -20456, -12896, -8968, -6288, -4240, -2584, -1200, 20456, 12896, 8968, 6288, 4240, 2584,
    1200, 0,
];
/// What a two-bit code of the upper half stands for.
const VALUE_2: [i32; 4] = [-7408, -1616, 7408, 1616];

/// How the step's logarithm moves with each code: the lower half by its
/// four bits, the upper by its two.
const STEP_MOVE_LOW: [i32; 16] = [
    -60, 3042, 1198, 538, 334, 172, 58, -30, 3042, 1198, 538, 334, 172, 58, -30, -60,
];
const STEP_MOVE_HIGH: [i32; 4] = [798, -214, 798, -214];
/// Two to the power of a 32nd, times 2,048: the step size from its
/// logarithm.
const POWER: [i32; 32] = [
    2048, 2093, 2139, 2186, 2233, 2282, 2332, 2383, 2435, 2489, 2543, 2599, 2656, 2714, 2774, 2834,
    2896, 2960, 3025, 3091, 3158, 3228, 3298, 3371, 3444, 3520, 3597, 3676, 3756, 3838, 3922, 4008,
];

fn saturate(value: i32) -> i32 {
    value.clamp(-32_768, 32_767)
}

/// One half of the band: its predictor and its step size. The same on
/// both sides of a call.
#[derive(Clone, Copy)]
struct Band {
    /// What the predictor expects next, and the part of it that comes
    /// from the differences alone.
    expected: i32,
    from_differences: i32,
    /// The last two outputs, newest first, doubled and held to 16 bits,
    /// as the predictor weighs them.
    outputs: [i32; 2],
    /// Whether each of the last two partial outputs (the part from the
    /// differences, with its difference) was below zero, newest first.
    /// Only their signs are ever asked.
    partial_below: [bool; 2],
    /// The two weights on the outputs, and the six on the differences.
    poles: [i32; 3],
    /// Six are used; eight are kept, the last two at nothing, so that
    /// the work on them is two whole steps of four for the processor.
    zeros: [i32; 8],
    /// The last differences, newest first, doubled and held to 16 bits,
    /// as the predictor weighs them. Their signs are the differences'.
    doubled: [i32; 8],
    /// The step size and its logarithm.
    step_log: i32,
    step: i32,
}

impl Band {
    const fn new(step: i32) -> Self {
        Self {
            expected: 0,
            from_differences: 0,
            outputs: [0; 2],
            partial_below: [false; 2],
            poles: [0; 3],
            zeros: [0; 8],
            doubled: [0; 8],
            step_log: 0,
            step,
        }
    }

    /// Moves the step size by what a code says: `move_by` from its table,
    /// `most` the largest logarithm, `shift` the scale of this half.
    fn scale(&mut self, move_by: i32, most: i32, shift: i32) {
        self.step_log = (((self.step_log * 127) >> 7) + move_by).clamp(0, most);
        let power = POWER[((self.step_log >> 6) & 31) as usize];
        let down = shift - (self.step_log >> 11);
        self.step = if down < 0 {
            power << -down
        } else {
            power >> down
        } << 2;
    }

    /// Takes in a difference as both sides know it, and makes the next
    /// expectation: the standard's adaptive predictor, two weights on the
    /// past outputs and six on the past differences, each moved a little
    /// by the signs of what just happened.
    fn follow(&mut self, difference: i32) {
        // This sample's output, doubled; and the sign of its partial
        // output, which holding it to 16 bits would not change.
        let output = saturate(2 * (self.expected + difference));
        let below = self.from_differences + difference < 0;
        let [below_1, below_2] = self.partial_below;

        // The second weight on the outputs.
        let first = saturate(self.poles[1] << 2);
        let towards = if below == below_1 { -first } else { first }.min(32_767);
        let mut second = if below == below_2 { 128 } else { -128 };
        second += towards >> 7;
        second += (self.poles[2] * 32_512) >> 15;
        let second = second.clamp(-12_288, 12_288);

        // The first, held within what keeps the predictor stable. Neither
        // the limit nor the weight before it is held can leave 16 bits:
        // the second weight is within 12,288 and the first within 15,360.
        let nudge = if below == below_1 { 192 } else { -192 };
        let limit = 15_360 - second;
        let first = (nudge + ((self.poles[1] * 32_640) >> 15)).clamp(-limit, limit);

        // The six weights on the differences: each a little towards the
        // sign its difference shares with the new one, or away from it.
        // The last two of the eight get no nudge and so stay at nothing.
        let nudge = if difference == 0 { 0 } else { 128 };
        let nudges = [nudge, nudge, nudge, nudge, nudge, nudge, 0, 0];
        let past = self.doubled;
        let mut zeros = self.zeros;
        for ((zero, &past), &nudge) in zeros.iter_mut().zip(&past).zip(&nudges) {
            // All ones where the signs differ: `nudge` then turns round.
            let flip = (past ^ difference) >> 31;
            let towards = (nudge ^ flip) - flip;
            // Within 16 bits by itself: a weight of 16 bits, less a
            // 256th, and 128 at most to it.
            *zero = towards + ((*zero * 32_640) >> 15);
        }
        self.zeros = zeros;

        // Everything moves on by one. The eight are written as they are
        // read, as a whole: a value written alone and then read as part
        // of the eight holds the processor up.
        let doubled = [
            saturate(2 * difference),
            past[0],
            past[1],
            past[2],
            past[3],
            past[4],
            past[5],
            past[6],
        ];
        self.doubled = doubled;
        let before = self.outputs[0];
        self.outputs = [output, before];
        self.partial_below = [below, below_1];
        self.poles[1] = first;
        self.poles[2] = second;

        // The next expectation. The part from the outputs stays within
        // 16 bits by itself, with weights as small as these.
        let from_outputs = ((first * output) >> 15) + ((second * before) >> 15);
        let from_differences: i32 = zeros
            .iter()
            .zip(&doubled)
            .map(|(&zero, &doubled)| (zero * doubled) >> 15)
            .sum();
        self.from_differences = saturate(from_differences);
        self.expected = saturate(from_outputs + self.from_differences);
    }
}

/// The two halves as a call begins: the standard's first step sizes.
const fn halves() -> [Band; 2] {
    [Band::new(32), Band::new(8)]
}

/// A G.722 decoder.
#[derive(Clone)]
pub struct Decoder {
    bands: [Band; 2],
    /// The last sums and the last differences of the two halves, for
    /// joining them.
    sums: Line,
    differences: Line,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder {
    pub const fn new() -> Self {
        Self {
            bands: halves(),
            sums: Line([0; 12]),
            differences: Line([0; 12]),
        }
    }

    /// One byte to two samples.
    fn byte(&mut self, code: u8) -> [i16; 2] {
        let low_code = usize::from(code & 0x3f);
        let high_code = usize::from(code >> 6);
        let [low, high] = &mut self.bands;

        // The lower half: the output from all six bits, the predictor
        // from the upper four.
        let low_out =
            (low.expected + ((low.step * VALUE_6[low_code]) >> 15)).clamp(-16_384, 16_383);
        let four = low_code >> 2;
        let difference = (low.step * VALUE_4[four]) >> 15;
        low.scale(STEP_MOVE_LOW[four], 18_432, 8);
        low.follow(difference);

        // The upper half.
        let difference = (high.step * VALUE_2[high_code]) >> 15;
        let high_out = (difference + high.expected).clamp(-16_384, 16_383);
        high.scale(STEP_MOVE_HIGH[high_code], 22_528, 10);
        high.follow(difference);

        // The halves joined: their difference through the odd taps gives
        // the first sample, their sum through the even taps the second.
        // Both fit 16 bits: each half is held within 15.
        let first = self
            .differences
            .push((low_out - high_out) as i16, &ODD_TAPS);
        let second = self.sums.push((low_out + high_out) as i16, &EVEN_TAPS);
        [saturate(first >> 11) as i16, saturate(second >> 11) as i16]
    }
}

impl Decode for Decoder {
    fn rate(&self) -> Rate {
        Rate::Hz16000
    }

    fn decode(&mut self, payload: &[u8], out: &mut [i16]) -> Result<usize, DecodeError> {
        let out = out
            .get_mut(..2 * payload.len())
            .ok_or(DecodeError::OutputTooSmall)?;
        for (pair, &code) in out.chunks_exact_mut(2).zip(payload) {
            pair.copy_from_slice(&self.byte(code));
        }
        Ok(2 * payload.len())
    }

    fn conceal(&mut self, out: &mut [i16]) -> usize {
        out.fill(0);
        out.len()
    }
}

/// A G.722 encoder.
#[derive(Clone)]
pub struct Encoder {
    bands: [Band; 2],
    /// The last samples, every second one in each, for splitting them
    /// into the two halves.
    first: Line,
    second: Line,
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Encoder {
    pub const fn new() -> Self {
        Self {
            bands: halves(),
            first: Line([0; 12]),
            second: Line([0; 12]),
        }
    }

    /// Two samples to one byte.
    fn pair(&mut self, pair: [i16; 2]) -> u8 {
        // The split: every second sample through the even taps and the
        // others through the odd ones; their sum is the lower half and
        // their difference the upper.
        let odd = self.first.push(pair[0], &EVEN_TAPS);
        let even = self.second.push(pair[1], &ODD_TAPS);
        let low_in = (even + odd) >> 14;
        let high_in = (even - odd) >> 14;
        let [low, high] = &mut self.bands;

        // The lower half: the step the difference falls in, by size.
        let difference = saturate(low_in - low.expected);
        let size = if difference >= 0 {
            difference
        } else {
            -(difference + 1)
        };
        // The levels rise, so the first one above the size is found by
        // halving: five looks in place of up to thirty. Measured against
        // counting all levels and against halving with no branch, on
        // sound that does not repeat, this is the fastest of the three.
        let above = |at: usize| size < (LEVELS[at] * low.step) >> 12;
        let (mut from, mut to) = (1, 30);
        while from < to {
            let middle = (from + to) / 2;
            if above(middle) {
                to = middle;
            } else {
                from = middle + 1;
            }
        }
        let step = from;
        let low_code = if difference < 0 {
            CODE_BELOW[step]
        } else {
            CODE_ABOVE[step]
        };
        // From here on as the decoder goes.
        let four = usize::from(low_code >> 2);
        let known = (low.step * VALUE_4[four]) >> 15;
        low.scale(STEP_MOVE_LOW[four], 18_432, 8);
        low.follow(known);

        // The upper half: two steps a side.
        let difference = saturate(high_in - high.expected);
        let size = if difference >= 0 {
            difference
        } else {
            -(difference + 1)
        };
        let outer = size >= (564 * high.step) >> 12;
        let high_code: u8 = match (difference < 0, outer) {
            (true, true) => 0,
            (true, false) => 1,
            (false, true) => 2,
            (false, false) => 3,
        };
        let known = (high.step * VALUE_2[usize::from(high_code)]) >> 15;
        high.scale(STEP_MOVE_HIGH[usize::from(high_code)], 22_528, 10);
        high.follow(known);

        (high_code << 6) | low_code
    }
}

impl Encode for Encoder {
    fn rate(&self) -> Rate {
        Rate::Hz16000
    }

    fn encode(&mut self, pcm: &[i16], out: &mut [u8]) -> Result<usize, EncodeError> {
        self.encode_frames(pcm, out)
    }

    /// A byte for every two samples, whatever the frames.
    fn encode_frames(&mut self, pcm: &[i16], out: &mut [u8]) -> Result<usize, EncodeError> {
        if !pcm.len().is_multiple_of(2) {
            return Err(EncodeError::BadFrame);
        }
        let out = out
            .get_mut(..pcm.len() / 2)
            .ok_or(EncodeError::OutputTooSmall)?;
        for (byte, pair) in out.iter_mut().zip(pcm.chunks_exact(2)) {
            *byte = self.pair([pair[0], pair[1]]);
        }
        Ok(pcm.len() / 2)
    }
}
