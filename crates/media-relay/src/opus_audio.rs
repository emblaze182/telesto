//! Opus behind the linear audio's two traits: the codec's own decoder and
//! encoder, as transcoding uses them.

use audio::{Decode, DecodeError, Encode, EncodeError, Rate};

/// The codec's output at a rate of the linear audio.
fn output(rate: Rate) -> opus::silk::Output {
    match rate {
        Rate::Hz8000 => opus::silk::Output::Hz8000,
        Rate::Hz16000 => opus::silk::Output::Hz16000,
    }
}

/// An Opus decoder to the linear audio at one rate: one channel, which
/// reads past what cannot be heard at that rate.
pub struct OpusDecoder {
    decoder: opus::Decoder,
    rate: Rate,
}

impl OpusDecoder {
    pub fn new(rate: Rate) -> Self {
        Self {
            decoder: opus::Decoder::new(output(rate)),
            rate,
        }
    }
}

impl Decode for OpusDecoder {
    fn rate(&self) -> Rate {
        self.rate
    }

    fn decode(&mut self, payload: &[u8], out: &mut [i16]) -> Result<usize, DecodeError> {
        self.decoder
            .decode(payload, out)
            .map_err(|error| match error {
                opus::DecodeError::BadPacket => DecodeError::BadPayload,
                opus::DecodeError::OutputTooSmall => DecodeError::OutputTooSmall,
            })
    }

    fn conceal(&mut self, out: &mut [i16]) -> usize {
        self.decoder.conceal(out)
    }

    /// The low-rate copy in `next` where it has one, concealment for the
    /// rest.
    fn recover(&mut self, next: &[u8], out: &mut [i16]) -> usize {
        self.decoder.recover(next, out)
    }
}

/// An Opus encoder from the linear audio at one rate: narrowband from
/// 8 kHz, wideband from 16 kHz. Each packet holds the 20 ms frames it is
/// given, framed as Opus frames them.
pub struct OpusEncoder {
    encoder: opus::Encoder,
    rate: Rate,
}

impl OpusEncoder {
    pub fn new(rate: Rate, bitrate: u32) -> Self {
        let silk = match rate {
            Rate::Hz8000 => opus::silk::Rate::Hz8000,
            Rate::Hz16000 => opus::silk::Rate::Hz16000,
        };
        Self {
            encoder: opus::Encoder::new(silk, bitrate),
            rate,
        }
    }

    /// The codec's encoder, for what it offers beyond the trait: pauses
    /// left unsent, copies against loss.
    pub fn codec(&mut self) -> &mut opus::Encoder {
        &mut self.encoder
    }
}

impl Encode for OpusEncoder {
    fn rate(&self) -> Rate {
        self.rate
    }

    fn encode(&mut self, pcm: &[i16], out: &mut [u8]) -> Result<usize, EncodeError> {
        self.encode_frames(pcm, out)
    }

    fn expect_loss(&mut self, lost: u8) {
        self.encoder.expect_loss(lost);
    }

    fn encode_frames(&mut self, pcm: &[i16], out: &mut [u8]) -> Result<usize, EncodeError> {
        self.encoder
            .encode_packet(pcm, out)
            .map_err(|error| match error {
                opus::EncodeError::BadFrame => EncodeError::BadFrame,
                opus::EncodeError::OutputTooSmall => EncodeError::OutputTooSmall,
            })
    }
}
