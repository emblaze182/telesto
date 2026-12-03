//! G.711 (ITU-T G.711, RFC 3551 4.5.14): 8 kHz, one byte a sample, in
//! A-law (PCMA) or µ-law (PCMU).
//!
//! Both laws are a sign, a three-bit segment and four bits within the
//! segment. Decoding is a table of 256 samples per law, made when the
//! program is built. Encoding finds the segment from the highest set bit,
//! with no loop and no table.
//!
//! A lost payload is concealed with silence. G.711 has no concealment of
//! its own (its Appendix I is a separate algorithm, not built here).

use crate::codec::{Decode, DecodeError, Encode, EncodeError};
use crate::Rate;

/// Which of the two laws.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Law {
    /// PCMA, payload type 8.
    A,
    /// PCMU, payload type 0.
    Mu,
}

/// µ-law's bias, added before the segment is found (G.711 table 2), for
/// 16-bit samples; a quarter of it for the 14 bits the law is defined on.
const MU_BIAS: i32 = 0x84;
/// The largest 14-bit magnitude µ-law can carry, before the bias.
const MU_CLIP: i32 = 8_159;

/// The sample a µ-law byte stands for.
pub const fn mulaw_to_linear(byte: u8) -> i16 {
    let byte = !byte;
    let segment = ((byte >> 4) & 7) as i32;
    let step = (byte & 0x0f) as i32;
    let magnitude = (((step << 3) + MU_BIAS) << segment) - MU_BIAS;
    if byte & 0x80 != 0 {
        -magnitude as i16
    } else {
        magnitude as i16
    }
}

/// The µ-law byte for a sample. The law is defined on 14 bits: the
/// sample's top 14, taken before its sign, as the common implementations
/// take them, so that ours gives their bytes.
pub const fn linear_to_mulaw(sample: i16) -> u8 {
    let sample = (sample as i32) >> 2;
    let (sign, magnitude) = if sample < 0 {
        (0x80, -sample)
    } else {
        (0, sample)
    };
    let magnitude = if magnitude > MU_CLIP {
        MU_CLIP
    } else {
        magnitude
    } + (MU_BIAS >> 2);
    // The clip and the bias together are one past the last step: it is
    // that last step.
    let magnitude = if magnitude > 0x1fff {
        0x1fff
    } else {
        magnitude
    };
    // With the bias, the highest set bit is bit 5 to 12: segments 0 to 7.
    let segment = 26 - (magnitude as u32).leading_zeros() as i32;
    let step = (magnitude >> (segment + 1)) & 0x0f;
    !((sign | (segment << 4) | step) as u8)
}

/// The sample an A-law byte stands for.
pub const fn alaw_to_linear(byte: u8) -> i16 {
    let byte = byte ^ 0x55;
    let segment = ((byte >> 4) & 7) as i32;
    let step = (byte & 0x0f) as i32;
    // Segment 0 has no leading one; the others do.
    let magnitude = if segment == 0 {
        (step << 4) + 8
    } else {
        ((step << 4) + 0x108) << (segment - 1)
    };
    if byte & 0x80 != 0 {
        magnitude as i16
    } else {
        -magnitude as i16
    }
}

/// The A-law byte for a sample.
pub const fn linear_to_alaw(sample: i16) -> u8 {
    let sample = sample as i32;
    // A-law has no zero: a negative sample is coded as its complement.
    let (sign, magnitude) = if sample < 0 {
        (0, !sample)
    } else {
        (0x80, sample)
    };
    // 12 bits of magnitude.
    let magnitude = magnitude >> 4;
    let code = if magnitude < 32 {
        // Segments 0 and 1 share one step size.
        magnitude
    } else {
        // The highest set bit is bit 5 to 10: segments 2 to 7.
        let segment = 28 - (magnitude as u32).leading_zeros() as i32;
        (segment << 4) | ((magnitude >> (segment - 1)) & 0x0f)
    };
    ((sign | code) as u8) ^ 0x55
}

const fn table(law: Law) -> [i16; 256] {
    let mut table = [0i16; 256];
    let mut byte = 0;
    while byte < 256 {
        table[byte] = match law {
            Law::A => alaw_to_linear(byte as u8),
            Law::Mu => mulaw_to_linear(byte as u8),
        };
        byte += 1;
    }
    table
}

static ALAW: [i16; 256] = table(Law::A);
static MULAW: [i16; 256] = table(Law::Mu);

fn decode(table: &[i16; 256], payload: &[u8], out: &mut [i16]) -> Result<usize, DecodeError> {
    let out = out
        .get_mut(..payload.len())
        .ok_or(DecodeError::OutputTooSmall)?;
    for (sample, &byte) in out.iter_mut().zip(payload) {
        *sample = table[usize::from(byte)];
    }
    Ok(payload.len())
}

fn encode(law: fn(i16) -> u8, pcm: &[i16], out: &mut [u8]) -> Result<usize, EncodeError> {
    let out = out
        .get_mut(..pcm.len())
        .ok_or(EncodeError::OutputTooSmall)?;
    for (byte, &sample) in out.iter_mut().zip(pcm) {
        *byte = law(sample);
    }
    Ok(pcm.len())
}

/// A-law, PCMA. It holds no state: one value decodes and encodes.
#[derive(Clone, Copy, Debug, Default)]
pub struct Alaw;

/// µ-law, PCMU. It holds no state: one value decodes and encodes.
#[derive(Clone, Copy, Debug, Default)]
pub struct Mulaw;

impl Decode for Alaw {
    fn rate(&self) -> Rate {
        Rate::Hz8000
    }
    fn decode(&mut self, payload: &[u8], out: &mut [i16]) -> Result<usize, DecodeError> {
        decode(&ALAW, payload, out)
    }
    fn conceal(&mut self, out: &mut [i16]) -> usize {
        out.fill(0);
        out.len()
    }
}

impl Encode for Alaw {
    fn rate(&self) -> Rate {
        Rate::Hz8000
    }
    fn encode(&mut self, pcm: &[i16], out: &mut [u8]) -> Result<usize, EncodeError> {
        encode(linear_to_alaw, pcm, out)
    }
    /// A sample is a byte, whatever the frames.
    fn encode_frames(&mut self, pcm: &[i16], out: &mut [u8]) -> Result<usize, EncodeError> {
        encode(linear_to_alaw, pcm, out)
    }
}

impl Decode for Mulaw {
    fn rate(&self) -> Rate {
        Rate::Hz8000
    }
    fn decode(&mut self, payload: &[u8], out: &mut [i16]) -> Result<usize, DecodeError> {
        decode(&MULAW, payload, out)
    }
    fn conceal(&mut self, out: &mut [i16]) -> usize {
        out.fill(0);
        out.len()
    }
}

impl Encode for Mulaw {
    fn rate(&self) -> Rate {
        Rate::Hz8000
    }
    fn encode(&mut self, pcm: &[i16], out: &mut [u8]) -> Result<usize, EncodeError> {
        encode(linear_to_mulaw, pcm, out)
    }
    /// A sample is a byte, whatever the frames.
    fn encode_frames(&mut self, pcm: &[i16], out: &mut [u8]) -> Result<usize, EncodeError> {
        encode(linear_to_mulaw, pcm, out)
    }
}
