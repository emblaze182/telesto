use crate::header::{HeaderId, KNOWN};
use crate::parse::header_line_end;
use crate::text::{list_values, params, split_header_line, trim};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartLine<'a> {
    Request { method: &'a [u8], uri: &'a [u8] },
    Response { code: u16, reason: &'a [u8] },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RPort {
    Absent,
    /// Present with no value, so the server fills it in (RFC 3581).
    Requested,
    Value(u16),
}

/// The top Via value. Other Via values stay unparsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Via<'a> {
    pub transport: &'a [u8],
    pub host: &'a [u8],
    pub port: Option<u16>,
    pub branch: Option<&'a [u8]>,
    pub received: Option<&'a [u8]>,
    pub rport: RPort,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CSeq<'a> {
    pub number: u32,
    pub method: &'a [u8],
}

/// A parsed message. It borrows from the buffer it was parsed from.
pub struct Message<'a> {
    pub start_line: StartLine<'a>,
    pub top_via: Via<'a>,
    pub from_tag: Option<&'a [u8]>,
    pub to_tag: Option<&'a [u8]>,
    pub call_id: &'a [u8],
    pub cseq: CSeq<'a>,
    pub max_forwards: Option<u8>,
    pub content_length: Option<usize>,
    /// First value of the first Route header.
    pub top_route: Option<&'a [u8]>,
    pub body: &'a [u8],
    /// The validated header lines. Other headers are found by scanning these
    /// when asked for, because most messages never ask.
    pub(crate) headers: &'a [u8],
    pub(crate) header_count: usize,
    /// Where the first line of each recognized header starts in `headers`,
    /// or `ABSENT`. The parser reads every name once anyway, so a lookup
    /// starts at the right line, and one for a missing header ends at once.
    pub(crate) first: [u32; KNOWN],
}

pub(crate) const ABSENT: u32 = u32::MAX;

/// One header line. A folded value keeps its line breaks as they arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header<'a> {
    pub id: HeaderId,
    pub name: &'a [u8],
    pub value: &'a [u8],
}

impl Header<'_> {
    /// Finds a `;name=value` parameter in the value, for headers shaped like Via.
    pub fn param(&self, name: &[u8]) -> Option<&[u8]> {
        let semicolon = memchr::memchr(b';', self.value)?;
        params(&self.value[semicolon..])
            .find(|(found, _)| found.eq_ignore_ascii_case(name))
            .and_then(|(_, value)| value)
            .map(trim)
    }
}

/// Iterator over the headers of a message, in the order they arrived.
pub struct Headers<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Headers<'a> {
    type Item = Header<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        // These lines passed validation during parsing.
        let (line_end, next_line) = header_line_end(self.rest, 0).ok()?;
        let (name, value) = split_header_line(&self.rest[..line_end])?;
        self.rest = &self.rest[next_line..];
        Some(Header {
            id: HeaderId::from_name(name),
            name,
            value,
        })
    }
}

impl<'a> Message<'a> {
    pub fn is_request(&self) -> bool {
        matches!(self.start_line, StartLine::Request { .. })
    }

    pub fn headers(&self) -> Headers<'a> {
        Headers { rest: self.headers }
    }

    /// The header lines from the first with this identity on: all of them
    /// for `Other`, none if the header is missing.
    fn lines_from(&self, id: HeaderId) -> &'a [u8] {
        let Some(index) = id.index() else {
            return self.headers;
        };
        match self.first[index] {
            ABSENT => &[],
            start => &self.headers[start as usize..],
        }
    }

    /// Every header line with this identity, in order.
    pub fn headers_of(&self, id: HeaderId) -> impl Iterator<Item = Header<'a>> {
        Headers {
            rest: self.lines_from(id),
        }
        .filter(move |header| header.id == id)
    }

    /// First header with this identity.
    pub fn header(&self, id: HeaderId) -> Option<Header<'a>> {
        self.headers_of(id).next()
    }

    /// Every value of a list header, across all its header lines, in order.
    pub fn header_values(&self, id: HeaderId) -> impl Iterator<Item = &'a [u8]> {
        self.headers_of(id)
            .flat_map(|header| list_values(header.value))
    }

    /// First header with this name, in full form. Use this for unrecognized
    /// headers, and `header` for recognized ones, which also match compact form.
    pub fn header_named(&self, name: &[u8]) -> Option<Header<'a>> {
        let id = HeaderId::from_name(name);
        if id == HeaderId::Other {
            self.headers()
                .find(|header| header.name.eq_ignore_ascii_case(name))
        } else {
            self.header(id)
        }
    }

    pub fn header_count(&self) -> usize {
        self.header_count
    }
}
