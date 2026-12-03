//! What a codec is to the linear audio: a decoder to it and an encoder
//! from it.

use crate::Rate;

/// Why a payload could not be decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The payload is not one the codec can read.
    BadPayload,
    /// `out` cannot hold the samples the payload gives.
    OutputTooSmall,
}

/// Why a frame could not be encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodeError {
    /// Not a whole number of the encoder's frames.
    BadFrame,
    /// `out` cannot hold the payload.
    OutputTooSmall,
}

/// Decodes a codec's payloads to linear audio.
pub trait Decode {
    /// The rate of the samples it gives.
    fn rate(&self) -> Rate;

    /// Decodes one payload, as one RTP packet carries it, into `out`, and
    /// returns the samples written. A payload may hold more or less than
    /// 20 ms; framing is the caller's.
    fn decode(&mut self, payload: &[u8], out: &mut [i16]) -> Result<usize, DecodeError>;

    /// Fills `out` for a payload that never came, as well as the codec can
    /// conceal it, and returns the samples written: `out.len()`.
    fn conceal(&mut self, out: &mut [i16]) -> usize;

    /// Makes up the audio lost just before the payload `next`, which has
    /// arrived and is decoded after this: `out` is as long as what was
    /// lost. Returns the samples written, `out.len()`, or 0 where the
    /// codec has nothing better to give than the gap itself, which is
    /// then left for the far end to conceal. As given here it is 0. A
    /// codec that conceals well, or whose payloads carry a copy of the
    /// payload before, gives its own.
    fn recover(&mut self, _next: &[u8], _out: &mut [i16]) -> usize {
        0
    }
}

/// Encodes linear audio to a codec's payloads.
pub trait Encode {
    /// The rate of the samples it takes.
    fn rate(&self) -> Rate;

    /// Encodes `pcm`, one frame of 20 ms at `rate`, into `out`, and returns
    /// the payload's length. Zero means nothing is to be sent for this
    /// frame, as a codec with DTX may decide.
    fn encode(&mut self, pcm: &[i16], out: &mut [u8]) -> Result<usize, EncodeError>;

    /// Tells the encoder what the far side reports lost of what we send
    /// it, as RTCP gives it: the share of packets since its last report,
    /// in 256ths. A codec that can protect its stream against loss may
    /// act on it; as given here nothing is done.
    fn expect_loss(&mut self, _lost: u8) {}

    /// Encodes `pcm`, one or more whole frames of 20 ms, into `out` as
    /// the payload of one packet, and returns its length; zero means no
    /// packet is to be sent. As given here the frames' payloads follow
    /// one another, which is right for a codec whose payloads can be
    /// joined end to end, as G.711's can. A codec that frames its packets
    /// itself, as Opus does, gives its own.
    fn encode_frames(&mut self, pcm: &[i16], out: &mut [u8]) -> Result<usize, EncodeError> {
        let frame = self.rate().frame();
        if pcm.is_empty() || !pcm.len().is_multiple_of(frame) {
            return Err(EncodeError::BadFrame);
        }
        let mut written = 0;
        for pcm in pcm.chunks_exact(frame) {
            let room = out.get_mut(written..).ok_or(EncodeError::OutputTooSmall)?;
            written += self.encode(pcm, room)?;
        }
        Ok(written)
    }
}
