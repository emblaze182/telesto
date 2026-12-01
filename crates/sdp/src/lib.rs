//! SDP for telesto's SIP legs. SDP exists only
//! inside the SIP leg; the call core sees a neutral stream description.
//!
//! - **Parsing on demand** (`parse`): one pass checks size limits and the
//!   structure; values are read when asked for, borrowing from the input.
//! - **Audio formats** telesto handles: Opus (`opus/48000/2`, RFC 7587),
//!   PCMU and PCMA (RFC 3551, static types allowed without `a=rtpmap`) and
//!   telephone-event (RFC 4733). Others are skipped.
//! - **SDES keys** (RFC 4568) for `AES_CM_128_HMAC_SHA1_80` and `_32`, with an
//!   optional lifetime. Lines with an MKI, several keys or session parameters
//!   are not usable.
//! - **Writing** our offers and answers, with `a=rtcp-mux` on every offer.
//! - **Offer/answer checks** that do not depend on routing policy:
//!   `accept_crypto` for an offered stream and `answered_crypto` for an
//!   answer to our offer.

#![forbid(unsafe_code)]

mod base64;
mod media;
mod parse;
mod write;

pub use media::{Codec, Crypto, CryptoError, Format};
pub use parse::{parse, Direction, Error, Limits, Media, Origin, Sdp, MAX_MEDIA};
pub use write::{write, Audio, Description, Stream, WriteFormat};

/// Why an offered or answered stream cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A protocol other than `RTP/AVP` or `RTP/SAVP`.
    Protocol,
    /// `RTP/SAVP` with no crypto line telesto can use.
    NoUsableKey,
    /// An answer whose crypto line is missing, repeated, or names a tag and
    /// suite that were not offered.
    KeyNotOffered,
    /// An answer that sends with our own key, which RFC 4568 7.1.2 forbids,
    /// as it would reuse the keystream.
    SameKey,
}

/// The crypto line to accept from an offered stream: the first usable one,
/// as RFC 4568 5.1.2 asks. `None` for a plain `RTP/AVP` stream, whose crypto
/// lines, if any, are not used.
pub fn accept_crypto(media: &Media) -> Result<Option<Crypto>, Refusal> {
    match media.proto() {
        "RTP/AVP" => Ok(None),
        "RTP/SAVP" => media
            .crypto()
            .find_map(Result::ok)
            .map(Some)
            .ok_or(Refusal::NoUsableKey),
        _ => Err(Refusal::Protocol),
    }
}

/// The key the answerer will send with, from the answer to an offer in which
/// we sent `offered` (RFC 4568 5.1.3): exactly one crypto line, echoing the
/// tag and suite of the one offered. `None` if we offered plain RTP and the
/// answer is plain too.
pub fn answered_crypto(
    offered: Option<&Crypto>,
    answer: &Media,
) -> Result<Option<Crypto>, Refusal> {
    let expected = if offered.is_some() {
        "RTP/SAVP"
    } else {
        "RTP/AVP"
    };
    if answer.proto() != expected {
        return Err(Refusal::Protocol);
    }
    let Some(offered) = offered else {
        return Ok(None);
    };
    let mut lines = answer.crypto();
    let line = lines.next().ok_or(Refusal::KeyNotOffered)?;
    if lines.next().is_some() {
        return Err(Refusal::KeyNotOffered);
    }
    let line = line.map_err(|_| Refusal::NoUsableKey)?;
    if line.tag != offered.tag || line.suite != offered.suite {
        return Err(Refusal::KeyNotOffered);
    }
    if line.key == offered.key {
        return Err(Refusal::SameKey);
    }
    Ok(Some(line))
}
