//! The neutral stream description of the leg contract. SDP exists only inside the SIP leg; MoQT legs will fill the
//! same types from their own messages.

use srtp::{MasterKey, Suite};
use std::net::SocketAddr;

/// What a stream carries. Only audio is relayed for now; video is refused
/// until it is built, but it keeps its place in the description.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Audio,
    Video,
    Other,
}

/// Which way media flows, from the point of view of the side that wrote the
/// description (RFC 3264 5.1 for SIP).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    SendRecv,
    SendOnly,
    RecvOnly,
    Inactive,
}

impl Direction {
    /// The direction of an answer to an offer with this direction, when the
    /// answerer does all the offer allows (RFC 3264 6.1).
    pub fn answer(self) -> Self {
        match self {
            Direction::SendOnly => Direction::RecvOnly,
            Direction::RecvOnly => Direction::SendOnly,
            other => other,
        }
    }
}

/// The codecs telesto handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    Opus,
    Pcmu,
    Pcma,
    /// G.722 at 64 kbit/s: 16 kHz audio on a clock that says 8,000.
    G722,
    /// RFC 4733 events, at the clock rate of the audio they go with.
    TelephoneEvent,
}

/// One format of a stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Format {
    /// The number the leg's wire uses for this format: the RTP payload type
    /// for SIP. The relay maps numbers between legs.
    pub number: u8,
    pub codec: Codec,
    pub clock_rate: u32,
    /// The receive parameters of whoever wrote the description, as written
    /// (`a=fmtp` for SIP). For Opus all of them are receive-only (RFC 7587),
    /// so in relay mode they pass unchanged to the other side.
    pub params: Option<Box<str>>,
}

/// SDES keying for one stream: the key the writer of the description sends
/// with.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Srtp {
    pub suite: Suite,
    pub key: MasterKey,
}

impl std::fmt::Debug for Srtp {
    /// Never prints the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Srtp")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

/// One media stream of a leg.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stream {
    pub kind: Kind,
    pub direction: Direction,
    /// Formats in order of preference. Empty means the stream is refused or
    /// was removed; it keeps its place, so stream positions stay aligned.
    pub formats: Vec<Format>,
    /// Where the writer receives this stream.
    pub address: Option<SocketAddr>,
    pub srtp: Option<Srtp>,
    /// Whether the writer takes RTCP on the media port (RFC 5761). Without
    /// it, no RTCP is sent toward that side.
    pub rtcp: bool,
    pub ptime: Option<u32>,
    pub maxptime: Option<u32>,
}

impl Stream {
    /// A refused stream of this kind.
    pub fn refused(kind: Kind) -> Self {
        Self {
            kind,
            direction: Direction::Inactive,
            formats: Vec::new(),
            address: None,
            srtp: None,
            rtcp: false,
            ptime: None,
            maxptime: None,
        }
    }

    /// Audio that can be relayed now.
    pub fn is_active_audio(&self) -> bool {
        self.kind == Kind::Audio && !self.formats.is_empty() && self.address.is_some()
    }

    /// The clock rate of the first audio format, which the relay uses for
    /// RTCP timing.
    pub fn audio_clock(&self) -> Option<u32> {
        self.formats
            .iter()
            .find(|format| format.codec != Codec::TelephoneEvent)
            .map(|format| format.clock_rate)
    }
}

/// All streams of one offer or answer, in order. A call may hold any number
/// of streams per leg.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Description {
    pub streams: Vec<Stream>,
}

/// Why a leg or a call ended, independent of protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    Normal,
    Busy,
    NoAnswer,
    Unreachable,
    Rejected,
    /// The caller gave up before an answer.
    Cancelled,
    /// No shared codec or usable stream.
    NotAcceptable,
    MediaTimeout,
    /// The far side is overloaded: its own `503`.
    Overload,
    /// This node is out of media ports or queue space. Unlike
    /// `Overload`, the caller is told to retry later, like a busy core.
    Congestion,
    /// This node is stopping: its drain ran out of time. Like
    /// `Congestion`, a caller not yet answered is told to retry later.
    Shutdown,
    Internal,
}
