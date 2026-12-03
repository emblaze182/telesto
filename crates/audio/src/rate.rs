//! Conversion between 8 and 16 kHz, by a factor of two either way.
//!
//! One low-pass filter serves both: a half-band filter of 63 taps (a sinc
//! under a Kaiser window, β 5.65), flat to 3.4 kHz within 0.1 dB and 67 dB
//! down from 4.6 kHz. Half of a half-band filter's taps are zero and the
//! middle one is a half, so a sample costs 32 multiplications going down,
//! and every second sample going up is a plain copy.
//!
//! The taps are fixed 15-bit integers, and all arithmetic is in integers,
//! so the output is the same on every CPU. Each converter keeps the tail
//! of what it was given, so audio handed over in frames comes out exactly
//! as if it had been handed over whole. Each delays the audio by 31
//! samples at 16 kHz, a little under 2 ms.

/// The filter's length; its middle tap is `TAPS / 2`.
const TAPS: usize = 63;

/// The taps at even places, first half, in units of 2^-15; the second half
/// mirrors it. With the middle tap of one half they add up to one.
const HALF: [i32; 16] = [
    -7, 17, -32, 55, -87, 131, -190, 268, -369, 502, -680, 930, -1306, 1951, -3395, 10404,
];

/// The tap at even place `2 * index`, `index` from 0 to 31.
const fn even_tap(index: usize) -> i32 {
    if index < 16 {
        HALF[index]
    } else {
        HALF[31 - index]
    }
}

fn clamp(value: i32) -> i16 {
    value.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16
}

/// The most samples one call converts: 20 ms at 16 kHz.
const MOST: usize = crate::MAX_FRAME;

/// 16 kHz to 8 kHz.
#[derive(Clone, Debug)]
pub struct Downsampler {
    /// The last `TAPS - 1` samples given.
    history: [i16; TAPS - 1],
}

impl Default for Downsampler {
    fn default() -> Self {
        Self {
            history: [0; TAPS - 1],
        }
    }
}

impl Downsampler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Converts `input`, an even number of samples at 16 kHz and at most
    /// 20 ms, into half as many at 8 kHz, and returns how many. `None`
    /// when `input` is odd or too long, or `out` too short.
    pub fn process(&mut self, input: &[i16], out: &mut [i16]) -> Option<usize> {
        let count = input.len() / 2;
        if !input.len().is_multiple_of(2) || input.len() > MOST || out.len() < count {
            return None;
        }
        let mut buffer = [0i16; TAPS - 1 + MOST];
        let total = TAPS - 1 + input.len();
        buffer[..TAPS - 1].copy_from_slice(&self.history);
        buffer[TAPS - 1..total].copy_from_slice(input);
        for (n, sample) in out[..count].iter_mut().enumerate() {
            // The newest sample under the filter is buffer[2n + TAPS - 1].
            let window = &buffer[2 * n..2 * n + TAPS];
            let mut sum = i32::from(window[TAPS / 2]) << 14;
            for index in 0..32 {
                sum += even_tap(index) * i32::from(window[2 * index]);
            }
            *sample = clamp((sum + (1 << 14)) >> 15);
        }
        self.history
            .copy_from_slice(&buffer[total - (TAPS - 1)..total]);
        Some(count)
    }
}

/// 8 kHz to 16 kHz.
#[derive(Clone, Debug)]
pub struct Upsampler {
    /// The last 31 samples given.
    history: [i16; TAPS / 2],
}

impl Default for Upsampler {
    fn default() -> Self {
        Self {
            history: [0; TAPS / 2],
        }
    }
}

impl Upsampler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Converts `input`, at most 20 ms at 8 kHz, into twice as many
    /// samples at 16 kHz, and returns how many. `None` when `input` is too
    /// long or `out` too short.
    pub fn process(&mut self, input: &[i16], out: &mut [i16]) -> Option<usize> {
        const KEPT: usize = TAPS / 2;
        let count = input.len() * 2;
        if input.len() > MOST / 2 || out.len() < count {
            return None;
        }
        let mut buffer = [0i16; KEPT + MOST / 2];
        let total = KEPT + input.len();
        buffer[..KEPT].copy_from_slice(&self.history);
        buffer[KEPT..total].copy_from_slice(input);
        for m in 0..input.len() {
            // Between the samples given, zeros are thought; the filter,
            // at twice its gain, fills them. Its even taps meet the given
            // samples at even places of the output.
            let mut sum = 0i32;
            for index in 0..32 {
                sum += even_tap(index) * i32::from(buffer[KEPT + m - index]);
            }
            out[2 * m] = clamp((sum + (1 << 13)) >> 14);
            // At odd places only the middle tap meets one: a copy.
            out[2 * m + 1] = buffer[KEPT + m - 15];
        }
        self.history.copy_from_slice(&buffer[total - KEPT..total]);
        Some(count)
    }
}
