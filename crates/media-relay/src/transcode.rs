//! The transcode stage of a leg: audio
//! arriving on a leg in one codec leaves toward its peer in another, by
//! way of linear audio.
//!
//! payload → decoder → linear frames of 20 ms → (8 ↔ 16 kHz) → encoder →
//! payload
//!
//! - **Framing.** A packet may carry more or less than 20 ms. What is
//!   decoded waits until a whole frame is there; every whole frame is
//!   encoded, and the frames of one arriving packet leave in one packet.
//!   G.711's payloads are joined end to end; Opus makes one packet of
//!   them, of one frame or of several.
//! - **The rate of the linear audio** is the codec's own where it has
//!   one: 8 kHz for G.711, 16 kHz for G.722. Opus has several and takes
//!   the other side's, decoding to it and encoding from it directly.
//!   Between G.711 and G.722 the audio is converted once, on its way from
//!   the decoder to the encoder.
//! - **Time.** The stream toward the peer is ours: its own sequence
//!   numbers, one up for each packet sent, and timestamps on the peer's
//!   clock that follow the arriving timestamps, so a pause or a loss on
//!   the way in is the same pause on the way out, and the peer conceals it
//!   as it would have. A packet older than what was already decoded is
//!   dropped: a codec's decoder cannot go back.
//! - **Everything else on the leg**, such as telephone events (RFC 4733),
//!   passes with its payload type mapped, in the same sequence and on the
//!   same clock; an event's duration is rescaled when the clocks differ.
//!
//! - **A lost packet** is known by a number missing in the sequence. A
//!   decoder that can make the lost time up does so when the next packet
//!   comes: Opus decodes the copy that packet carries of the one before,
//!   or carries the last sound on. The peer is then sent both in one
//!   packet, one packet late, and hears no hole. A decoder that cannot,
//!   as G.711's, leaves the gap for the peer's own decoder to conceal. A
//!   gap in time alone is a pause and stays one.
//!
//! Not built: a jitter buffer (a packet that comes out of order is late
//! and dropped, and what was made up for it stands), and stages between
//! decoder and encoder. A leg's listening tap (`listen`) has a decoder
//! of its own.

use crate::opus_audio::{OpusDecoder, OpusEncoder};
use audio::{g722, Alaw, Decode, Downsampler, Encode, Mulaw, Rate, Upsampler, MAX_FRAME};

/// The codecs the stage can decode and encode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Codec {
    Pcma,
    Pcmu,
    Opus,
    G722,
}

/// The bits a second our Opus encoder is asked for, by the linear audio's
/// rate, where the peer sets no lower limit; and the least it is asked
/// for whatever the peer says (RFC 7587 gives 6 kbit/s as the least).
const OPUS_BITRATE: [u32; 2] = [16_000, 24_000];
const OPUS_LEAST_BITRATE: u32 = 6_000;

impl Codec {
    /// The one rate of linear audio the codec has, if it has but one.
    pub(crate) fn own_rate(self) -> Option<Rate> {
        match self {
            Codec::Pcma | Codec::Pcmu => Some(Rate::Hz8000),
            Codec::G722 => Some(Rate::Hz16000),
            Codec::Opus => None,
        }
    }

    pub(crate) fn decoder(self, rate: Rate) -> Box<dyn Decode + Send> {
        match self {
            Codec::Pcma => Box::new(Alaw),
            Codec::Pcmu => Box::new(Mulaw),
            Codec::G722 => Box::new(g722::Decoder::new()),
            Codec::Opus => Box::new(OpusDecoder::new(rate)),
        }
    }

    pub(crate) fn encoder(self, rate: Rate, wishes: Wishes) -> Box<dyn Encode + Send> {
        match self {
            Codec::Pcma => Box::new(Alaw),
            Codec::Pcmu => Box::new(Mulaw),
            Codec::G722 => Box::new(g722::Encoder::new()),
            Codec::Opus => {
                let ours = OPUS_BITRATE[usize::from(rate == Rate::Hz16000)];
                let bitrate = wishes
                    .max_bitrate
                    .map_or(ours, |most| most.clamp(OPUS_LEAST_BITRATE, ours));
                let mut encoder = OpusEncoder::new(rate, bitrate);
                encoder.codec().leave_pauses_unsent(wishes.pauses_unsent);
                encoder.codec().copies_on_loss(wishes.copies);
                Box::new(encoder)
            }
        }
    }
}

/// What the side we encode for wishes of our encoder, as its SDP says
/// (RFC 7587 6.1 for Opus). A codec with no such choices heeds none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wishes {
    /// The most bits a second it wants to receive (`maxaveragebitrate`).
    pub max_bitrate: Option<u32>,
    /// It would have pauses left unsent (`usedtx`).
    pub pauses_unsent: bool,
    /// It can use a low-rate copy of a lost packet from the next one
    /// (`useinbandfec`). Copies are sent while it reports loss.
    pub copies: bool,
}

/// What a leg's transcode stage does: the payload type of the audio that
/// arrives and its codec, the codec and payload type toward the peer with
/// the peer's wishes, and the payload type of telephone events on the way
/// in, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transcode {
    pub from: Codec,
    pub from_payload_type: u8,
    pub to: Codec,
    pub to_payload_type: u8,
    pub event_payload_type: Option<u8>,
    pub to_wishes: Wishes,
}

enum Convert {
    None,
    Up(Upsampler),
    Down(Downsampler),
}

/// The most linear samples one packet may decode to: 120 ms at 16 kHz.
const MOST_DECODED: usize = 1_920;

/// One leg's stage, with its codecs' state. Made off the media core, like
/// a leg's SRTP keys, and handed to it whole.
pub struct Transcoder {
    pub(crate) spec: Transcode,
    decoder: Box<dyn Decode + Send>,
    encoder: Box<dyn Encode + Send>,
    convert: Convert,
    /// Decoded samples at the decoder's rate that do not fill a frame yet.
    pub(crate) pcm: Vec<i16>,
    /// One frame at the encoder's rate, after conversion, and the frames
    /// of one packet together.
    frame: [i16; MAX_FRAME],
    frames: Vec<i16>,
    /// The arriving stream the timestamps below belong to.
    pub(crate) from_ssrc: Option<u32>,
    /// The arriving timestamp after the last sample decoded, and the
    /// sequence number of the last packet decoded.
    pub(crate) next_in: u32,
    pub(crate) last_sequence: Option<u16>,
    /// An arriving timestamp and the timestamp toward the peer that goes
    /// with it. Moved on with every frame sent, so differences stay small.
    pub(crate) base_in: u32,
    pub(crate) base_out: u32,
    /// The next packet sent starts a talkspurt for the peer.
    pub(crate) mark: bool,
}

impl Transcoder {
    pub fn new(spec: Transcode) -> Self {
        // A codec with one rate sets the rate for a codec with several.
        let decoder = spec.from.decoder(
            spec.from
                .own_rate()
                .or(spec.to.own_rate())
                .unwrap_or(Rate::Hz16000),
        );
        let encoder = spec
            .to
            .encoder(spec.to.own_rate().unwrap_or(decoder.rate()), spec.to_wishes);
        let convert = match (decoder.rate(), encoder.rate()) {
            (Rate::Hz8000, Rate::Hz16000) => Convert::Up(Upsampler::new()),
            (Rate::Hz16000, Rate::Hz8000) => Convert::Down(Downsampler::new()),
            _ => Convert::None,
        };
        Self {
            spec,
            decoder,
            encoder,
            convert,
            pcm: Vec::with_capacity(MOST_DECODED + MAX_FRAME),
            frame: [0; MAX_FRAME],
            frames: Vec::with_capacity(MOST_DECODED + MAX_FRAME),
            from_ssrc: None,
            next_in: 0,
            last_sequence: None,
            base_in: 0,
            base_out: 0,
            mark: false,
        }
    }

    /// The rates of the linear audio out of the decoder and into the
    /// encoder.
    pub(crate) fn rates(&self) -> (Rate, Rate) {
        (self.decoder.rate(), self.encoder.rate())
    }

    /// Decodes `payload` after what is held, and returns the samples it
    /// gave. `None` when the codec cannot read it.
    pub(crate) fn decode(&mut self, payload: &[u8]) -> Option<usize> {
        let held = self.pcm.len();
        self.pcm.resize(held + MOST_DECODED, 0);
        let decoded = self.decoder.decode(payload, &mut self.pcm[held..]);
        self.pcm.truncate(held + decoded.unwrap_or(0));
        decoded.ok()
    }

    /// Has the decoder make up `samples` lost just before `payload`,
    /// behind what is held, and returns the samples it gave: all of them,
    /// or none where the gap is better left to the peer.
    pub(crate) fn recover(&mut self, payload: &[u8], samples: usize) -> usize {
        let held = self.pcm.len();
        self.pcm.resize(held + samples, 0);
        let made = self.decoder.recover(payload, &mut self.pcm[held..]);
        self.pcm.truncate(held + made);
        made
    }

    /// What the side we encode for reports lost of our stream, in 256ths
    /// of the packets since its last report.
    pub(crate) fn heard_loss(&mut self, lost: u8) {
        self.encoder.expect_loss(lost);
    }

    /// Encodes every whole frame held into `out` as one payload, and
    /// returns the frames taken and the bytes written; no bytes where the
    /// codec sends nothing for them. `None` when the frames cannot be
    /// encoded or `out` is too short; the frames are gone either way.
    pub(crate) fn encode(&mut self, out: &mut [u8]) -> Option<(usize, usize)> {
        let frame = self.decoder.rate().frame();
        let frames = self.pcm.len() / frame;
        if frames == 0 {
            return Some((0, 0));
        }
        let mut failed = false;
        let written = if matches!(self.convert, Convert::None) {
            self.encoder.encode_frames(&self.pcm[..frames * frame], out)
        } else {
            self.frames.clear();
            for pcm in self.pcm[..frames * frame].chunks_exact(frame) {
                let converted = match &mut self.convert {
                    Convert::None => None,
                    Convert::Up(up) => up.process(pcm, &mut self.frame),
                    Convert::Down(down) => down.process(pcm, &mut self.frame),
                };
                match converted {
                    Some(count) => self.frames.extend_from_slice(&self.frame[..count]),
                    None => failed = true,
                }
            }
            self.encoder.encode_frames(&self.frames, out)
        };
        self.pcm.drain(..frames * frame);
        match written {
            Ok(written) if !failed => Some((frames, written)),
            _ => None,
        }
    }
}
