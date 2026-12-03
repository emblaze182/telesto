//! Linear audio: the common form between codecs.
//!
//! Transcoding never converts one codec to another directly. A codec
//! decodes to signed linear samples and encodes from them, so a new codec
//! needs only its decoder and its encoder, and detectors and other audio
//! stages can sit on the linear audio in between.
//!
//! - **The form:** 16-bit signed samples, one channel, at 8 or 16 kHz
//!   (`Rate`), handled in frames of 20 ms (`Rate::frame`): 160 or 320
//!   samples.
//! - **A codec** is a `Decode` and an `Encode` (`codec`). They read no
//!   clock and do no I/O; buffers are the caller's, so nothing is allocated
//!   per packet.
//! - **G.711** (`g711`), A-law and µ-law, is the first codec on it.
//! - **G.722** (`g722`), wideband at 16 kHz, is the second.
//! - **Rate conversion** between 8 and 16 kHz is in `rate`: a transcoded
//!   call runs at one rate and converts at most once.
//!
//! Opus comes from a crate of its own and is put behind the same two
//! traits where it is used (`media_relay::OpusDecoder`, `OpusEncoder`).

#![forbid(unsafe_code)]

pub mod codec;
pub mod g711;
pub mod g722;
pub mod rate;
pub mod stage;

pub use codec::{Decode, DecodeError, Encode, EncodeError};
pub use g711::{Alaw, Law, Mulaw};
pub use rate::{Downsampler, Upsampler};
pub use stage::{Report, Stage};

/// The length of a frame of linear audio, in milliseconds.
pub const FRAME_MS: u32 = 20;

/// The most samples a frame of linear audio holds: 20 ms at 16 kHz.
pub const MAX_FRAME: usize = 320;

/// The sampling rate of linear audio.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Rate {
    Hz8000,
    Hz16000,
}

impl Rate {
    pub const fn hertz(self) -> u32 {
        match self {
            Rate::Hz8000 => 8_000,
            Rate::Hz16000 => 16_000,
        }
    }

    /// The samples of one 20 ms frame.
    pub const fn frame(self) -> usize {
        match self {
            Rate::Hz8000 => 160,
            Rate::Hz16000 => 320,
        }
    }

    pub const fn from_hertz(hertz: u32) -> Option<Self> {
        match hertz {
            8_000 => Some(Rate::Hz8000),
            16_000 => Some(Rate::Hz16000),
            _ => None,
        }
    }
}
