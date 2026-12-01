//! Writing the SDP telesto sends: one session, with one `m=` line per
//! offered stream, in RFC 8866 order.

use crate::media::{Codec, Crypto};
use crate::parse::Direction;
use std::fmt::Write as _;
use std::net::IpAddr;

/// A description to write.
pub struct Description<'a> {
    /// The `o=` session ID and version. The version must rise by one with
    /// each changed description in a session (RFC 3264 8).
    pub session_id: u64,
    pub version: u64,
    /// Our media address, also used in `o=`.
    pub address: IpAddr,
    pub media: &'a [Stream<'a>],
}

/// One `m=` line and its attributes.
pub enum Stream<'a> {
    /// An audio stream we take part in.
    Audio(Audio<'a>),
    /// A stream we refuse, or that was removed: port zero, with the offer's
    /// media type, protocol and first format (RFC 3264 6 and 8.2).
    Refused {
        kind: &'a str,
        proto: &'a str,
        format: &'a str,
    },
}

pub struct Audio<'a> {
    pub port: u16,
    /// The formats, in our order of preference.
    pub formats: &'a [WriteFormat<'a>],
    pub direction: Direction,
    /// Always set when we offer. An answer sets it only if the offer
    /// had it (RFC 5761 5.1.1).
    pub rtcp_mux: bool,
    /// Our key, with the protocol `RTP/SAVP`; `None` for `RTP/AVP`.
    pub crypto: Option<Crypto>,
    pub ptime: Option<u32>,
    pub maxptime: Option<u32>,
}

/// One format to write.
#[derive(Clone, Copy, Debug)]
pub struct WriteFormat<'a> {
    pub payload_type: u8,
    pub codec: Codec,
    /// The clock rate; for telephone-event, that of the audio it goes with.
    pub clock_rate: u32,
    pub fmtp: Option<&'a str>,
}

/// Writes `description` as SDP with CRLF line ends.
pub fn write(description: &Description, out: &mut String) {
    let (family, address) = match description.address {
        IpAddr::V4(address) => ("IP4", address.to_string()),
        IpAddr::V6(address) => ("IP6", address.to_string()),
    };
    // Writing to a String cannot fail.
    let _ = write!(
        out,
        "v=0\r\no=- {} {} IN {family} {address}\r\ns=-\r\nc=IN {family} {address}\r\nt=0 0\r\n",
        description.session_id, description.version
    );
    for stream in description.media {
        match stream {
            Stream::Refused {
                kind,
                proto,
                format,
            } => {
                let _ = write!(out, "m={kind} 0 {proto} {format}\r\n");
            }
            Stream::Audio(audio) => write_audio(audio, out),
        }
    }
}

fn write_audio(audio: &Audio, out: &mut String) {
    let proto = if audio.crypto.is_some() {
        "RTP/SAVP"
    } else {
        "RTP/AVP"
    };
    let _ = write!(out, "m=audio {} {proto}", audio.port);
    for format in audio.formats {
        let _ = write!(out, " {}", format.payload_type);
    }
    out.push_str("\r\n");
    for format in audio.formats {
        let (name, clock, channels) = format.codec.rtpmap(format.clock_rate);
        let _ = write!(out, "a=rtpmap:{} {name}/{clock}", format.payload_type);
        if let Some(channels) = channels {
            let _ = write!(out, "/{channels}");
        }
        out.push_str("\r\n");
        if let Some(fmtp) = format.fmtp {
            let _ = write!(out, "a=fmtp:{} {fmtp}\r\n", format.payload_type);
        }
    }
    if let Some(ptime) = audio.ptime {
        let _ = write!(out, "a=ptime:{ptime}\r\n");
    }
    if let Some(maxptime) = audio.maxptime {
        let _ = write!(out, "a=maxptime:{maxptime}\r\n");
    }
    let _ = write!(out, "a={}\r\n", audio.direction.name());
    if audio.rtcp_mux {
        out.push_str("a=rtcp-mux\r\n");
    }
    if let Some(crypto) = &audio.crypto {
        out.push_str("a=crypto:");
        crypto.write(out);
        out.push_str("\r\n");
    }
}
