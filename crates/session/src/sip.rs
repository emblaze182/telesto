//! The SIP leg's side of offer and answer: SDP in, neutral descriptions out,
//! and the reverse. One `SipMedia` per SIP leg.
//!
//! - Every `m=` line of an offer keeps its place. Streams telesto cannot
//!   use (video for now, other protocols, unusable keys) come out refused and
//!   are answered with port 0 (RFC 3264 6).
//! - The answer echoes the offered crypto tag (RFC 4568), and sets
//!   `a=rtcp-mux` only where the offer had it (RFC 5761 5.1.1). Our offers
//!   always carry it.
//! - A re-offer with the same `o=` version is a refresh, such as a session
//!   timer re-INVITE, and gets our last SDP again with no work.
//!
//! **Not here yet:** late offer (INVITE with no SDP) and re-offers that change
//! media.

use crate::stream::{Cause, Codec, Description, Direction, Format, Kind, Srtp, Stream};
use sdp::{Crypto, Limits};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// The SDP side of one SIP leg.
pub struct SipMedia {
    session_id: u64,
    /// Our `o=` version, raised with each changed description we send.
    version: u64,
    /// One entry per `m=` line of the current exchange.
    lines: Vec<Line>,
    /// The `o=` session ID and version of the last SDP the remote side sent.
    remote_origin: Option<(u64, u64)>,
    /// The last SDP we sent, for refreshes.
    last_sent: String,
    limits: Limits,
}

/// What we keep of one `m=` line.
struct Line {
    /// The offer's media type, protocol and first format, to refuse it.
    kind: Box<str>,
    proto: Box<str>,
    format: Box<str>,
    /// The crypto line on our side of the exchange: the offer's tag to echo,
    /// or what we offered.
    tag: u32,
    offered: Option<Crypto>,
    /// Whether the offer carried `a=rtcp-mux`.
    rtcp_mux: bool,
}

/// What became of a re-offer within the dialog.
#[derive(Debug, PartialEq, Eq)]
pub enum Reoffer<'a> {
    /// The same `o=` version as before: answer with this SDP.
    Unchanged(&'a str),
    /// New media. Not handled yet; answer `488`.
    Changed,
}

impl SipMedia {
    /// `session_id` goes in our `o=` line, and should differ per leg.
    pub fn new(session_id: u64) -> Self {
        Self {
            session_id,
            version: 1,
            lines: Vec::new(),
            remote_origin: None,
            last_sent: String::new(),
            limits: Limits::default(),
        }
    }

    /// Reads an offer. Each `m=` line becomes one stream, refused if it
    /// cannot be used.
    pub fn read_offer(&mut self, body: &[u8]) -> Result<Description, Cause> {
        let sdp = sdp::parse(body, &self.limits).map_err(|_| Cause::NotAcceptable)?;
        let origin = sdp.origin();
        self.remote_origin = Some((origin.session_id, origin.version));
        self.lines.clear();
        let mut description = Description::default();
        for media in sdp.all_media() {
            let first = media.formats().next().unwrap_or("0");
            let mut line = Line {
                kind: media.kind().into(),
                proto: media.proto().into(),
                format: first.into(),
                tag: 1,
                offered: None,
                rtcp_mux: media.rtcp_mux(),
            };
            let stream = offered_stream(&media).map(|(stream, crypto)| {
                if let Some(crypto) = crypto {
                    line.tag = crypto.tag;
                }
                stream
            });
            let stream = stream.unwrap_or_else(|| Stream::refused(kind_of(media.kind())));
            self.lines.push(line);
            description.streams.push(stream);
        }
        Ok(description)
    }

    /// Writes our answer to the offer last read. `answer` holds one stream
    /// per offered `m=` line; a stream with no formats or no address is
    /// refused with port 0.
    pub fn write_answer(&mut self, answer: &Description) -> &str {
        let lines = &self.lines;
        let streams = answer.streams.iter().enumerate().map(|(index, stream)| {
            let line = lines.get(index);
            let crypto = stream.srtp.map(|srtp| Crypto {
                tag: line.map_or(1, |line| line.tag),
                suite: srtp.suite,
                key: srtp.key,
                lifetime: None,
            });
            (stream, line, crypto, line.is_some_and(|line| line.rtcp_mux))
        });
        let text = write(self.session_id, self.version, streams);
        self.keep(text)
    }

    /// Writes our offer to the remote side of an outgoing leg. Every stream
    /// is offered with `a=rtcp-mux`, keyed if it has SRTP.
    pub fn write_offer(&mut self, offer: &Description) -> &str {
        self.lines.clear();
        for stream in &offer.streams {
            let first = stream.formats.first().map_or(0, |format| format.number);
            self.lines.push(Line {
                kind: "audio".into(),
                proto: if stream.srtp.is_some() {
                    "RTP/SAVP".into()
                } else {
                    "RTP/AVP".into()
                },
                format: first.to_string().into(),
                tag: 1,
                offered: stream.srtp.map(|srtp| Crypto {
                    tag: 1,
                    suite: srtp.suite,
                    key: srtp.key,
                    lifetime: None,
                }),
                rtcp_mux: true,
            });
        }
        let lines = &self.lines;
        let streams = offer
            .streams
            .iter()
            .zip(lines)
            .map(|(stream, line)| (stream, Some(line), line.offered, true));
        let text = write(self.session_id, self.version, streams);
        self.keep(text)
    }

    /// Keeps `text` as the last SDP sent. The `o=` version rises by one when
    /// the description changed, and stays when it did not (RFC 3264 8).
    fn keep(&mut self, text: String) -> &str {
        if !self.last_sent.is_empty() && text != self.last_sent {
            let old = format!("o=- {} {} ", self.session_id, self.version);
            self.version += 1;
            let new = format!("o=- {} {} ", self.session_id, self.version);
            self.last_sent = text.replacen(&old, &new, 1);
        } else {
            self.last_sent = text;
        }
        &self.last_sent
    }

    /// Reads the answer to our offer. A stream whose answer cannot be used,
    /// such as one with the wrong key, comes out refused. A different number
    /// of `m=` lines than offered fails the whole answer (RFC 3264 6).
    pub fn read_answer(&mut self, body: &[u8]) -> Result<Description, Cause> {
        let sdp = sdp::parse(body, &self.limits).map_err(|_| Cause::NotAcceptable)?;
        if sdp.media_count() != self.lines.len() {
            return Err(Cause::NotAcceptable);
        }
        let origin = sdp.origin();
        self.remote_origin = Some((origin.session_id, origin.version));
        let mut description = Description::default();
        for (media, line) in sdp.all_media().zip(&mut self.lines) {
            line.rtcp_mux = media.rtcp_mux();
            let stream = answered_stream(&media, line.offered.as_ref())
                .unwrap_or_else(|| Stream::refused(kind_of(media.kind())));
            description.streams.push(stream);
        }
        Ok(description)
    }

    /// Checks a re-offer within the dialog against the last SDP the remote
    /// side sent.
    pub fn reoffer(&self, body: &[u8]) -> Result<Reoffer<'_>, Cause> {
        let sdp = sdp::parse(body, &self.limits).map_err(|_| Cause::NotAcceptable)?;
        let origin = sdp.origin();
        if self.remote_origin == Some((origin.session_id, origin.version))
            && !self.last_sent.is_empty()
        {
            Ok(Reoffer::Unchanged(&self.last_sent))
        } else {
            Ok(Reoffer::Changed)
        }
    }

    /// The last SDP we sent.
    pub fn last_sent(&self) -> &str {
        &self.last_sent
    }
}

/// An offered `m=` line as a stream, with the crypto line accepted from it.
/// `None` if telesto cannot use it.
fn offered_stream(media: &sdp::Media) -> Option<(Stream, Option<Crypto>)> {
    if kind_of(media.kind()) != Kind::Audio || media.port() == 0 {
        return None;
    }
    let crypto = sdp::accept_crypto(media).ok()?;
    let stream = stream_of(media, crypto.as_ref())?;
    Some((stream, crypto))
}

/// An answered `m=` line as a stream, if usable.
fn answered_stream(media: &sdp::Media, offered: Option<&Crypto>) -> Option<Stream> {
    if media.port() == 0 {
        return None;
    }
    let crypto = sdp::answered_crypto(offered, media).ok()?;
    stream_of(media, crypto.as_ref())
}

fn stream_of(media: &sdp::Media, crypto: Option<&Crypto>) -> Option<Stream> {
    let formats: Vec<Format> = media
        .audio_formats()
        .map(|format| Format {
            number: format.payload_type,
            codec: codec_of(format.codec),
            clock_rate: format.clock_rate,
            params: format.fmtp.map(Box::from),
        })
        .collect();
    if formats.is_empty() {
        return None;
    }
    let address = SocketAddr::new(media.address()?, media.port());
    Some(Stream {
        kind: Kind::Audio,
        direction: direction_of(media.direction()),
        formats,
        address: Some(address),
        srtp: crypto.map(|crypto| Srtp {
            suite: crypto.suite,
            key: crypto.key,
        }),
        rtcp: media.rtcp_mux(),
        ptime: media.ptime(),
        maxptime: media.maxptime(),
    })
}

/// Writes one SDP. Each item is a stream, its line, our crypto line and
/// whether to write `a=rtcp-mux`.
fn write<'a>(
    session_id: u64,
    version: u64,
    items: impl Iterator<Item = (&'a Stream, Option<&'a Line>, Option<Crypto>, bool)>,
) -> String {
    let items: Vec<_> = items.collect();
    let formats: Vec<Vec<sdp::WriteFormat>> = items
        .iter()
        .map(|(stream, ..)| {
            stream
                .formats
                .iter()
                .map(|format| sdp::WriteFormat {
                    payload_type: format.number,
                    codec: sdp_codec(format.codec),
                    clock_rate: format.clock_rate,
                    fmtp: format.params.as_deref(),
                })
                .collect()
        })
        .collect();
    let mut address = None;
    let media: Vec<sdp::Stream> = items
        .iter()
        .zip(&formats)
        .map(|((stream, line, crypto, rtcp_mux), formats)| {
            match (stream.address, stream.formats.is_empty()) {
                (Some(local), false) => {
                    address.get_or_insert(local.ip());
                    sdp::Stream::Audio(sdp::Audio {
                        port: local.port(),
                        formats,
                        direction: sdp_direction(stream.direction),
                        rtcp_mux: *rtcp_mux,
                        crypto: *crypto,
                        ptime: stream.ptime,
                        maxptime: stream.maxptime,
                    })
                }
                _ => sdp::Stream::Refused {
                    kind: line.map_or("audio", |line| &*line.kind),
                    proto: line.map_or("RTP/AVP", |line| &*line.proto),
                    format: line.map_or("0", |line| &*line.format),
                },
            }
        })
        .collect();
    let mut out = String::with_capacity(256 + 160 * media.len());
    sdp::write(
        &sdp::Description {
            session_id,
            version,
            address: address.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            media: &media,
        },
        &mut out,
    );
    out
}

fn kind_of(name: &str) -> Kind {
    match name {
        "audio" => Kind::Audio,
        "video" => Kind::Video,
        _ => Kind::Other,
    }
}

fn codec_of(codec: sdp::Codec) -> Codec {
    match codec {
        sdp::Codec::Opus => Codec::Opus,
        sdp::Codec::Pcmu => Codec::Pcmu,
        sdp::Codec::Pcma => Codec::Pcma,
        sdp::Codec::G722 => Codec::G722,
        sdp::Codec::TelephoneEvent => Codec::TelephoneEvent,
    }
}

fn sdp_codec(codec: Codec) -> sdp::Codec {
    match codec {
        Codec::Opus => sdp::Codec::Opus,
        Codec::Pcmu => sdp::Codec::Pcmu,
        Codec::Pcma => sdp::Codec::Pcma,
        Codec::G722 => sdp::Codec::G722,
        Codec::TelephoneEvent => sdp::Codec::TelephoneEvent,
    }
}

fn direction_of(direction: sdp::Direction) -> Direction {
    match direction {
        sdp::Direction::SendRecv => Direction::SendRecv,
        sdp::Direction::SendOnly => Direction::SendOnly,
        sdp::Direction::RecvOnly => Direction::RecvOnly,
        sdp::Direction::Inactive => Direction::Inactive,
    }
}

fn sdp_direction(direction: Direction) -> sdp::Direction {
    match direction {
        Direction::SendRecv => sdp::Direction::SendRecv,
        Direction::SendOnly => sdp::Direction::SendOnly,
        Direction::RecvOnly => sdp::Direction::RecvOnly,
        Direction::Inactive => sdp::Direction::Inactive,
    }
}

/// The cause for a final SIP error response.
pub fn cause_of_status(status: u16) -> Cause {
    match status {
        486 | 600 => Cause::Busy,
        408 | 480 => Cause::NoAnswer,
        404 | 484 | 604 => Cause::Unreachable,
        487 => Cause::Cancelled,
        488 | 606 => Cause::NotAcceptable,
        503 => Cause::Overload,
        500 => Cause::Internal,
        _ => Cause::Rejected,
    }
}

/// The final SIP response for a cause, when a call ends before an answer.
pub fn status_of_cause(cause: Cause) -> (u16, &'static str) {
    match cause {
        Cause::Normal | Cause::Rejected => (403, "Forbidden"),
        Cause::Busy => (486, "Busy Here"),
        Cause::NoAnswer => (480, "Temporarily Unavailable"),
        Cause::Unreachable => (404, "Not Found"),
        Cause::Cancelled => (487, "Request Terminated"),
        Cause::NotAcceptable => (488, "Not Acceptable Here"),
        Cause::MediaTimeout => (408, "Request Timeout"),
        Cause::Overload | Cause::Congestion | Cause::Shutdown => (503, "Service Unavailable"),
        Cause::Internal => (500, "Server Internal Error"),
    }
}
