//! Checking and reading an SDP description (RFC 8866), on demand: one pass
//! checks the limits and the structure and records where each media
//! description starts; values are read only when asked for, and borrow from
//! the input.

use std::net::IpAddr;

/// Limits checked before anything is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The whole description, in bytes. The same as the SIP body limit.
    pub max_size: usize,
    pub max_line: usize,
    pub max_lines: usize,
    pub max_media: usize,
    /// Formats listed on one `m=` line.
    pub max_formats: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_size: 32 * 1024,
            max_line: 4 * 1024,
            max_lines: 512,
            max_media: MAX_MEDIA,
            max_formats: 32,
        }
    }
}

/// The most media descriptions any description may hold.
pub const MAX_MEDIA: usize = 16;

/// Why a description was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    TooLarge,
    /// Not UTF-8, a line without `=`, a type letter SDP does not define, or
    /// a missing or misplaced `v=`, `o=` or `s=`.
    Malformed,
    /// An `m=` line that cannot be read.
    BadMedia,
    /// An `o=` line that cannot be read.
    BadOrigin,
}

/// A checked description. Values are read from it on demand.
#[derive(Clone, Copy, Debug)]
pub struct Sdp<'a> {
    text: &'a str,
    /// Byte offsets where each media description starts, and the end.
    starts: [usize; MAX_MEDIA + 1],
    media: usize,
}

/// Checks `bytes` as an SDP description: the limits, UTF-8, `v=0`, `o=` and
/// `s=` first, and type letters RFC 8866 defines. Lines may end in CRLF or a
/// bare LF, which RFC 8866 section 5 asks parsers to accept. The order of the
/// other lines is not checked: nothing read here depends on it, so a check
/// would only refuse descriptions over their order alone.
pub fn parse<'a>(bytes: &'a [u8], limits: &Limits) -> Result<Sdp<'a>, Error> {
    if bytes.len() > limits.max_size {
        return Err(Error::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Malformed)?;
    let mut starts = [0usize; MAX_MEDIA + 1];
    let mut media = 0;
    let mut count = 0;
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let start = offset;
        offset += line.len();
        let content = trim_end(line);
        if content.is_empty() {
            continue;
        }
        count += 1;
        if count > limits.max_lines || content.len() > limits.max_line {
            return Err(Error::TooLarge);
        }
        let kind = line_type(content).ok_or(Error::Malformed)?;
        let expected = match count {
            1 => Some(('v', "0")),
            2 => Some(('o', "")),
            3 => Some(('s', "")),
            _ => None,
        };
        if let Some((want, value)) = expected {
            if kind != want || (!value.is_empty() && &content[2..] != value) {
                return Err(Error::Malformed);
            }
        }
        if !"vosiuepcbtrzkam".contains(kind) {
            return Err(Error::Malformed);
        }
        if kind == 'o' {
            origin_fields(&content[2..]).ok_or(Error::BadOrigin)?;
        }
        if kind == 'm' {
            if media == limits.max_media {
                return Err(Error::TooLarge);
            }
            let fields = media_fields(&content[2..]).ok_or(Error::BadMedia)?;
            if fields.3.split(' ').count() > limits.max_formats {
                return Err(Error::TooLarge);
            }
            starts[media] = start;
            media += 1;
        }
    }
    if count < 3 {
        return Err(Error::Malformed);
    }
    starts[media] = text.len();
    Ok(Sdp {
        text,
        starts,
        media,
    })
}

fn trim_end(line: &str) -> &str {
    line.trim_end_matches('\n').trim_end_matches('\r')
}

/// The type letter of a `<type>=<value>` line.
fn line_type(line: &str) -> Option<char> {
    let bytes = line.as_bytes();
    (bytes.len() >= 2 && bytes[1] == b'=' && bytes[0].is_ascii_lowercase())
        .then_some(bytes[0] as char)
}

/// `<media> <port>[/<count>] <proto> <fmt> ...`
fn media_fields(value: &str) -> Option<(&str, u16, &str, &str)> {
    let mut parts = value.splitn(4, ' ');
    let kind = parts.next().filter(|kind| !kind.is_empty())?;
    let port = parts.next()?;
    let port = port.split('/').next()?.parse().ok()?;
    let proto = parts.next().filter(|proto| !proto.is_empty())?;
    let formats = parts.next().filter(|formats| !formats.trim().is_empty())?;
    Some((kind, port, proto, formats.trim()))
}

/// `<username> <sess-id> <sess-version> <nettype> <addrtype> <address>`
fn origin_fields(value: &str) -> Option<Origin<'_>> {
    let mut parts = value.split(' ');
    let username = parts.next()?;
    let session_id = parts.next()?.parse().ok()?;
    let version = parts.next()?.parse().ok()?;
    let network = parts.next()?;
    let address_type = parts.next()?;
    let address = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    Some(Origin {
        username,
        session_id,
        version,
        network,
        address_type,
        address,
    })
}

/// The `o=` line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Origin<'a> {
    pub username: &'a str,
    pub session_id: u64,
    pub version: u64,
    pub network: &'a str,
    pub address_type: &'a str,
    pub address: &'a str,
}

/// Stream direction (RFC 3264 section 5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    SendRecv,
    SendOnly,
    RecvOnly,
    Inactive,
}

impl Direction {
    pub fn name(self) -> &'static str {
        match self {
            Direction::SendRecv => "sendrecv",
            Direction::SendOnly => "sendonly",
            Direction::RecvOnly => "recvonly",
            Direction::Inactive => "inactive",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "sendrecv" => Some(Direction::SendRecv),
            "sendonly" => Some(Direction::SendOnly),
            "recvonly" => Some(Direction::RecvOnly),
            "inactive" => Some(Direction::Inactive),
            _ => None,
        }
    }

    /// The direction an answer takes for this offered direction, when the
    /// answerer is willing to do everything the offer allows (RFC 3264 6.1).
    pub fn answer(self) -> Self {
        match self {
            Direction::SendRecv => Direction::SendRecv,
            Direction::SendOnly => Direction::RecvOnly,
            Direction::RecvOnly => Direction::SendOnly,
            Direction::Inactive => Direction::Inactive,
        }
    }
}

impl<'a> Sdp<'a> {
    pub fn text(&self) -> &'a str {
        self.text
    }

    fn session(&self) -> &'a str {
        // With no media, starts[0] is the end of the text.
        &self.text[..self.starts[0]]
    }

    pub fn origin(&self) -> Origin<'a> {
        let line = lines(self.session())
            .find(|line| line.starts_with("o="))
            .expect("checked");
        origin_fields(&line[2..]).expect("checked")
    }

    /// The session-level connection address, if any.
    pub fn connection(&self) -> Option<IpAddr> {
        value(self.session(), 'c').and_then(connection_address)
    }

    /// The value of the first session-level attribute named `name`: `Some("")`
    /// for a flag attribute.
    pub fn attribute(&self, name: &str) -> Option<&'a str> {
        attribute(self.session(), name)
    }

    pub fn media_count(&self) -> usize {
        self.media
    }

    pub fn media(&self, index: usize) -> Option<Media<'a>> {
        (index < self.media).then(|| Media {
            text: &self.text[self.starts[index]..self.starts[index + 1]],
            session: self.session(),
        })
    }

    pub fn all_media(&self) -> impl Iterator<Item = Media<'a>> + '_ {
        (0..self.media).filter_map(move |index| self.media(index))
    }
}

/// One media description, with the session level for defaults.
#[derive(Clone, Copy, Debug)]
pub struct Media<'a> {
    text: &'a str,
    session: &'a str,
}

impl<'a> Media<'a> {
    fn fields(&self) -> (&'a str, u16, &'a str, &'a str) {
        let first = lines(self.text).next().expect("starts with m=");
        media_fields(&first[2..]).expect("checked")
    }

    /// `audio`, `video`, and so on.
    pub fn kind(&self) -> &'a str {
        self.fields().0
    }

    pub fn port(&self) -> u16 {
        self.fields().1
    }

    /// `RTP/AVP`, `RTP/SAVP`, and so on.
    pub fn proto(&self) -> &'a str {
        self.fields().2
    }

    /// The formats on the `m=` line, in order of preference.
    pub fn formats(&self) -> impl Iterator<Item = &'a str> {
        self.fields()
            .3
            .split(' ')
            .filter(|format| !format.is_empty())
    }

    /// The connection address: the media level's, else the session level's.
    pub fn address(&self) -> Option<IpAddr> {
        value(self.text, 'c')
            .or_else(|| value(self.session, 'c'))
            .and_then(connection_address)
    }

    /// The first media-level attribute named `name`; `Some("")` for a flag.
    pub fn attribute(&self, name: &str) -> Option<&'a str> {
        attribute(self.text, name)
    }

    /// Every media-level attribute named `name`, in order.
    pub fn attributes<'n>(&self, name: &'n str) -> impl Iterator<Item = &'a str> + 'n
    where
        'a: 'n,
    {
        lines(self.text).filter_map(move |line| attribute_value(line, name))
    }

    /// The direction: media level, else session level, else sendrecv.
    pub fn direction(&self) -> Direction {
        let find = |text: &str| {
            lines(text)
                .filter_map(|line| line.strip_prefix("a="))
                .find_map(Direction::from_name)
        };
        find(self.text)
            .or_else(|| find(self.session))
            .unwrap_or(Direction::SendRecv)
    }

    /// Whether `a=rtcp-mux` is present (RFC 5761 5.1.1).
    pub fn rtcp_mux(&self) -> bool {
        self.attribute("rtcp-mux").is_some()
    }

    /// `a=ptime`, in ms.
    pub fn ptime(&self) -> Option<u32> {
        self.attribute("ptime")?.trim().parse().ok()
    }

    /// `a=maxptime`, in ms.
    pub fn maxptime(&self) -> Option<u32> {
        self.attribute("maxptime")?.trim().parse().ok()
    }

    /// The `a=rtpmap` value for a payload type: `<encoding>/<clock>[/<channels>]`.
    pub fn rtpmap(&self, payload_type: &str) -> Option<&'a str> {
        self.attributes("rtpmap")
            .find_map(|value| for_format(value, payload_type))
    }

    /// The `a=fmtp` parameters for a payload type.
    pub fn fmtp(&self, payload_type: &str) -> Option<&'a str> {
        self.attributes("fmtp")
            .find_map(|value| for_format(value, payload_type))
    }
}

/// Splits `<format> <rest>` and returns `rest` if the format matches.
fn for_format<'a>(value: &'a str, format: &str) -> Option<&'a str> {
    let (first, rest) = value.split_once(' ')?;
    (first == format).then(|| rest.trim())
}

fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.split('\n')
        .map(|line| line.trim_end_matches('\r'))
        .filter(|line| !line.is_empty())
}

fn value(text: &str, kind: char) -> Option<&str> {
    lines(text).find_map(|line| {
        let mut chars = line.chars();
        (chars.next() == Some(kind) && chars.next() == Some('=')).then(|| &line[2..])
    })
}

fn attribute<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    lines(text).find_map(|line| attribute_value(line, name))
}

/// `a=<name>` gives `""`, `a=<name>:<value>` gives `value`.
fn attribute_value<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let rest = line.strip_prefix("a=")?.strip_prefix(name)?;
    if rest.is_empty() {
        Some("")
    } else {
        rest.strip_prefix(':')
    }
}

/// `IN IP4 <address>` or `IN IP6 <address>`. Multicast forms with a TTL or
/// count are not read.
fn connection_address(value: &str) -> Option<IpAddr> {
    let mut parts = value.split(' ');
    if parts.next()? != "IN" {
        return None;
    }
    let family = parts.next()?;
    let address: IpAddr = parts.next()?.parse().ok()?;
    match (family, address) {
        ("IP4", IpAddr::V4(_)) | ("IP6", IpAddr::V6(_)) => Some(address),
        _ => None,
    }
}
