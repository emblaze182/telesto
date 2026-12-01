use crate::error::{ErrorKind, ParseError};
use crate::header::{HeaderId, KNOWN};
use crate::limits::Limits;
use crate::message::{CSeq, Message, RPort, StartLine, Via, ABSENT};
use crate::text::{
    count_list_values, first_list_value, is_lws, is_token, params, parse_decimal,
    split_header_line, tag_of, trim,
};

const SIP_VERSION: &[u8] = b"SIP/2.0";
const MAX_CSEQ: u64 = 0x7FFF_FFFF;

/// One step of reading a byte stream.
#[allow(clippy::large_enum_variant)] // Returned by value and read at once.
pub enum StreamItem<'a> {
    Message {
        message: Message<'a>,
        consumed: usize,
    },
    /// Double CRLF: a keepalive ping, which is answered with a single CRLF.
    KeepAlivePing { consumed: usize },
    /// A single CRLF: a keepalive pong, or padding between messages.
    KeepAlivePong { consumed: usize },
    /// A message refused for a fault that leaves the stream's framing
    /// intact: its Content-Length could still be read, so the stream goes
    /// on after its `consumed` bytes. `error.reply(Framing::Stream)` says
    /// how to answer it.
    Refused { error: ParseError, consumed: usize },
    /// More bytes are needed.
    Incomplete,
}

/// Parses one complete UDP datagram.
pub fn parse_datagram<'a>(buffer: &'a [u8], limits: &Limits) -> Result<Message<'a>, ParseError> {
    let max = limits.max_datagram;
    if buffer.len() > max {
        // Look at the part within the limit, only to learn whether a reply can
        // be addressed.
        return Err(match parse_head(&buffer[..max], limits) {
            Ok((message, _)) => ParseError {
                kind: ErrorKind::TooLarge,
                top_via_ok: true,
                is_request: message.is_request(),
            },
            Err(error) => ParseError {
                kind: ErrorKind::TooLarge,
                ..error
            },
        });
    }

    let (mut message, head_end) = parse_head(buffer, limits)?;
    let available = buffer.len() - head_end;
    let error = |kind| ParseError {
        kind,
        top_via_ok: true,
        is_request: message.is_request(),
    };
    let length = match message.content_length {
        Some(length) if length > available => {
            return Err(error(ErrorKind::BodyShorterThanContentLength));
        }
        Some(length) => length,
        // RFC 3261 18.3: with no Content-Length, the body runs to the datagram end.
        None => available,
    };
    if length > limits.max_body {
        return Err(error(ErrorKind::BodyTooLarge));
    }
    message.body = &buffer[head_end..head_end + length];
    Ok(message)
}

/// Reads the next item from the start of a stream buffer. The caller removes
/// `consumed` bytes, and calls again.
pub fn parse_stream<'a>(buffer: &'a [u8], limits: &Limits) -> Result<StreamItem<'a>, ParseError> {
    if buffer.starts_with(b"\r\n\r\n") {
        return Ok(StreamItem::KeepAlivePing { consumed: 4 });
    }
    if buffer.starts_with(b"\r\n") {
        return Ok(StreamItem::KeepAlivePong { consumed: 2 });
    }

    let max = limits.max_stream_message;
    let too_large = ParseError {
        kind: ErrorKind::TooLarge,
        top_via_ok: false,
        is_request: false,
    };
    let Some(blank_line) = memchr::memmem::find(buffer, b"\r\n\r\n") else {
        return if buffer.len() > max {
            Err(too_large)
        } else {
            Ok(StreamItem::Incomplete)
        };
    };
    let head_end = blank_line + 4;
    if head_end > max {
        return Err(too_large);
    }

    let (mut message, head_end) = match parse_head(&buffer[..head_end], limits) {
        Ok(parsed) => parsed,
        Err(error) => return refused(buffer, head_end, error, limits),
    };
    let error = |kind| ParseError {
        kind,
        top_via_ok: true,
        is_request: message.is_request(),
    };
    // RFC 3261 7.5: Content-Length is always present on a stream.
    let length = message
        .content_length
        .ok_or_else(|| error(ErrorKind::MissingContentLength))?;
    if length > limits.max_body {
        return Err(error(ErrorKind::BodyTooLarge));
    }
    let total = head_end + length;
    if total > max {
        return Err(error(ErrorKind::TooLarge));
    }
    if buffer.len() < total {
        return Ok(StreamItem::Incomplete);
    }
    message.body = &buffer[head_end..total];
    Ok(StreamItem::Message {
        message,
        consumed: total,
    })
}

/// A head the parser refused: when the fault leaves the framing intact and
/// one Content-Length can be read, the message is skipped whole once all
/// of it is here; otherwise the error stands, and the stream must close.
fn refused<'a>(
    buffer: &'a [u8],
    head_end: usize,
    error: ParseError,
    limits: &Limits,
) -> Result<StreamItem<'a>, ParseError> {
    if error.reply(crate::error::Framing::Stream) == crate::error::Reply::CloseConnection {
        return Err(error);
    }
    let Some(length) = stream_length(&buffer[..head_end]) else {
        return Err(error);
    };
    if length > limits.max_body || head_end + length > limits.max_stream_message {
        return Err(error);
    }
    if buffer.len() < head_end + length {
        return Ok(StreamItem::Incomplete);
    }
    Ok(StreamItem::Refused {
        error,
        consumed: head_end + length,
    })
}

/// The Content-Length of a head the parser refused, by a scan of its lines
/// that reads nothing else: `None` unless every Content-Length line (or
/// `l`) gives the same plain number.
fn stream_length(head: &[u8]) -> Option<usize> {
    let mut length = None;
    for line in head.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if matches!(line.first(), Some(b' ' | b'\t')) {
            continue;
        }
        let Some(colon) = memchr::memchr(b':', line) else {
            continue;
        };
        let name = trim(&line[..colon]);
        if !name.eq_ignore_ascii_case(b"content-length") && !name.eq_ignore_ascii_case(b"l") {
            continue;
        }
        let value = parse_decimal(trim(&line[colon + 1..]), u32::MAX.into())? as usize;
        if length.is_some_and(|earlier| earlier != value) {
            return None;
        }
        length = Some(value);
    }
    length
}

/// Tracks what is known so far, so that any failure can say so.
struct Context {
    top_via_ok: bool,
    is_request: bool,
    /// A request with an unsupported version keeps parsing, so that the top Via
    /// can be read and a 505 can be addressed.
    unsupported_version: bool,
    /// The first broken header met before the top Via: the scan goes on
    /// only to read the Via, so the refusal can be answered whatever the
    /// order of the headers.
    deferred: Option<ErrorKind>,
}

impl Context {
    fn fail(&self, kind: ErrorKind) -> ParseError {
        ParseError {
            kind,
            top_via_ok: self.top_via_ok,
            is_request: self.is_request,
        }
    }

    /// A broken header value: refused at once once the top Via is read,
    /// else noted and refused when the Via has been looked for. The first
    /// fault is the one reported.
    fn refuse(&mut self, kind: ErrorKind) -> Result<(), ParseError> {
        let first = *self.deferred.get_or_insert(kind);
        if self.top_via_ok {
            return Err(self.fail(first));
        }
        Ok(())
    }
}

/// Finds the end of the header line starting at `start`, including any folded
/// lines. Returns where its content ends, and where the next line starts.
pub(crate) fn header_line_end(buffer: &[u8], start: usize) -> Result<(usize, usize), ErrorKind> {
    let mut position = start;
    loop {
        let Some(newline) = memchr::memchr(b'\n', &buffer[position..]) else {
            return Err(ErrorKind::UnterminatedHeaders);
        };
        let newline = position + newline;
        if newline == position || buffer[newline - 1] != b'\r' {
            return Err(ErrorKind::BadHeader);
        }
        position = newline + 1;
        if !matches!(buffer.get(position), Some(b' ' | b'\t')) {
            return Ok((newline - 1, position));
        }
    }
}

/// Parses the start line and headers. Returns the message with an empty body,
/// and the position where the body starts.
fn parse_head<'a>(buffer: &'a [u8], limits: &Limits) -> Result<(Message<'a>, usize), ParseError> {
    let mut context = Context {
        top_via_ok: false,
        is_request: false,
        unsupported_version: false,
        deferred: None,
    };

    // RFC 3261 7.5: ignore CRLF before the start line.
    let mut position = 0;
    while buffer[position..].starts_with(b"\r\n") {
        position += 2;
    }

    let Some(newline) = memchr::memchr(b'\n', &buffer[position..]) else {
        return Err(context.fail(ErrorKind::NotSip));
    };
    let newline = position + newline;
    if newline == position || buffer[newline - 1] != b'\r' {
        return Err(context.fail(ErrorKind::NotSip));
    }
    let start_line = parse_start_line(&buffer[position..newline - 1], limits, &mut context)?;
    position = newline + 1;

    let headers_start = position;
    let mut header_count = 0;

    let mut top_via = None;
    let mut from_tag = None;
    let mut to_tag = None;
    let mut seen_from = false;
    let mut seen_to = false;
    let mut call_id = None;
    let mut cseq = None;
    let mut max_forwards = None;
    let mut content_length = None;
    let mut top_route = None;
    let mut via_values = 0;
    let mut route_values = 0;
    let mut first = [ABSENT; KNOWN];

    let head_end = loop {
        let rest = &buffer[position..];
        if rest.starts_with(b"\r\n") {
            break position + 2;
        }
        if rest.is_empty() {
            return Err(context.fail(ErrorKind::UnterminatedHeaders));
        }
        if matches!(rest[0], b' ' | b'\t') && header_count == 0 {
            return Err(context.fail(ErrorKind::BadHeader));
        }

        let line_start = position;
        let (line_end, next_line) =
            header_line_end(buffer, line_start).map_err(|kind| context.fail(kind))?;
        position = next_line;
        let line = &buffer[line_start..line_end];
        if line.len() > limits.max_header_line {
            return Err(context.fail(ErrorKind::HeaderLineTooLong));
        }

        let Some((name, value)) = split_header_line(line) else {
            return Err(context.fail(ErrorKind::BadHeader));
        };
        if header_count >= limits.max_headers {
            return Err(context.fail(ErrorKind::TooManyHeaders));
        }
        header_count += 1;

        let id = HeaderId::from_name(name);
        if let Some(index) = id.index() {
            if first[index] == ABSENT {
                first[index] = (line_start - headers_start) as u32;
            }
        }
        match id {
            HeaderId::Via => {
                via_values += count_list_values(value);
                if via_values > limits.max_via_values {
                    return Err(context.fail(ErrorKind::TooManyVia));
                }
                if top_via.is_none() {
                    let via = parse_via(first_list_value(value))
                        .ok_or_else(|| context.fail(ErrorKind::BadVia))?;
                    top_via = Some(via);
                    context.top_via_ok = true;
                    if let Some(kind) = context.deferred {
                        return Err(context.fail(kind));
                    }
                }
            }
            HeaderId::From => {
                if seen_from {
                    context.refuse(ErrorKind::DuplicateHeader)?;
                }
                seen_from = true;
                match tag_of(value) {
                    Some(tag) => from_tag = tag,
                    None => context.refuse(ErrorKind::BadFrom)?,
                }
            }
            HeaderId::To => {
                if seen_to {
                    context.refuse(ErrorKind::DuplicateHeader)?;
                }
                seen_to = true;
                match tag_of(value) {
                    Some(tag) => to_tag = tag,
                    None => context.refuse(ErrorKind::BadTo)?,
                }
            }
            HeaderId::CallId => {
                if call_id.is_some() {
                    context.refuse(ErrorKind::DuplicateHeader)?;
                } else if value.len() > limits.max_call_id {
                    context.refuse(ErrorKind::CallIdTooLong)?;
                } else if value.is_empty() || value.iter().any(|byte| is_lws(*byte)) {
                    context.refuse(ErrorKind::BadCallId)?;
                } else {
                    call_id = Some(value);
                }
            }
            HeaderId::CSeq => {
                if cseq.is_some() {
                    context.refuse(ErrorKind::DuplicateHeader)?;
                }
                match parse_cseq(value) {
                    Some(value) => cseq = Some(value),
                    None => context.refuse(ErrorKind::BadCSeq)?,
                }
            }
            HeaderId::MaxForwards => {
                if max_forwards.is_some() {
                    context.refuse(ErrorKind::DuplicateHeader)?;
                }
                match parse_decimal(value, 255) {
                    Some(hops) => max_forwards = Some(hops as u8),
                    None => context.refuse(ErrorKind::BadMaxForwards)?,
                }
            }
            HeaderId::ContentLength => {
                match parse_decimal(value, usize::MAX as u64) {
                    // A second value that disagrees could smuggle a message.
                    Some(length)
                        if content_length.is_some_and(|earlier| earlier != length as usize) =>
                    {
                        context.refuse(ErrorKind::BadContentLength)?
                    }
                    Some(length) => content_length = Some(length as usize),
                    None => context.refuse(ErrorKind::BadContentLength)?,
                }
            }
            HeaderId::Route => {
                route_values += count_list_values(value);
                if route_values > limits.max_route_values {
                    return Err(context.fail(ErrorKind::TooManyRoute));
                }
                if top_route.is_none() {
                    top_route = Some(first_list_value(value));
                }
            }
            _ => {}
        }
    };

    if let Some(kind) = context.deferred {
        return Err(context.fail(kind));
    }
    let top_via = top_via.ok_or_else(|| context.fail(ErrorKind::MissingVia))?;
    if context.unsupported_version {
        return Err(context.fail(ErrorKind::UnsupportedVersion));
    }
    if !seen_from {
        return Err(context.fail(ErrorKind::MissingFrom));
    }
    if !seen_to {
        return Err(context.fail(ErrorKind::MissingTo));
    }
    let call_id = call_id.ok_or_else(|| context.fail(ErrorKind::MissingCallId))?;
    let cseq = cseq.ok_or_else(|| context.fail(ErrorKind::MissingCSeq))?;
    if let StartLine::Request { method, .. } = start_line {
        if cseq.method != method {
            return Err(context.fail(ErrorKind::BadCSeq));
        }
    }

    Ok((
        Message {
            start_line,
            top_via,
            from_tag,
            to_tag,
            call_id,
            cseq,
            max_forwards,
            content_length,
            top_route,
            body: &[],
            headers: &buffer[headers_start..head_end - 2],
            header_count,
            first,
        },
        head_end,
    ))
}

fn parse_start_line<'a>(
    line: &'a [u8],
    limits: &Limits,
    context: &mut Context,
) -> Result<StartLine<'a>, ParseError> {
    let starts_with_sip = line.len() >= 4 && line[..4].eq_ignore_ascii_case(b"SIP/");
    if starts_with_sip {
        return parse_status_line(line, context);
    }

    // METHOD SP URI SP VERSION. The URI has no spaces, so this splits exactly.
    let Some(first_space) = memchr::memchr(b' ', line) else {
        return Err(context.fail(ErrorKind::NotSip));
    };
    let Some(last_space) = memchr::memrchr(b' ', line) else {
        return Err(context.fail(ErrorKind::NotSip));
    };
    let version = &line[last_space + 1..];
    if version.len() < 4 || !version[..4].eq_ignore_ascii_case(b"SIP/") {
        return Err(context.fail(ErrorKind::NotSip));
    }
    context.is_request = true;

    context.unsupported_version = !version.eq_ignore_ascii_case(SIP_VERSION);
    let method = &line[..first_space];
    if first_space == last_space || !is_token(method) {
        return Err(context.fail(ErrorKind::BadStartLine));
    }
    let uri = &line[first_space + 1..last_space];
    if uri.len() > limits.max_uri {
        return Err(context.fail(ErrorKind::UriTooLong));
    }
    let bad_uri_byte = |byte: &u8| byte.is_ascii_control() || is_lws(*byte) || *byte == b'<';
    if !uri.contains(&b':') || uri.iter().any(bad_uri_byte) {
        return Err(context.fail(ErrorKind::BadStartLine));
    }
    Ok(StartLine::Request { method, uri })
}

/// SIP/2.0 SP CODE SP REASON. Assumes the line starts with `SIP/`.
fn parse_status_line<'a>(
    line: &'a [u8],
    context: &mut Context,
) -> Result<StartLine<'a>, ParseError> {
    let Some(space) = memchr::memchr(b' ', line) else {
        return Err(context.fail(ErrorKind::BadStartLine));
    };
    if !line[..space].eq_ignore_ascii_case(SIP_VERSION) {
        return Err(context.fail(ErrorKind::UnsupportedVersion));
    }
    let rest = &line[space + 1..];
    let (digits, reason) = match memchr::memchr(b' ', rest) {
        Some(space) => (&rest[..space], &rest[space + 1..]),
        None => return Err(context.fail(ErrorKind::BadStartLine)),
    };
    if digits.len() != 3 {
        return Err(context.fail(ErrorKind::BadStartLine));
    }
    let code = parse_decimal(digits, 699)
        .filter(|code| *code >= 100)
        .ok_or_else(|| context.fail(ErrorKind::BadStartLine))?;
    Ok(StartLine::Response {
        code: code as u16,
        reason,
    })
}

/// Reads `SIP/2.0/UDP host:port;params`. Whitespace is allowed around the
/// slashes and the host, as RFC 3261's LWS rules allow it.
fn parse_via(value: &[u8]) -> Option<Via<'_>> {
    let (protocol, rest) = split_once(value, b'/')?;
    if !trim(protocol).eq_ignore_ascii_case(b"SIP") {
        return None;
    }
    let (version, rest) = split_once(rest, b'/')?;
    if trim(version) != b"2.0" {
        return None;
    }

    let rest = trim(rest);
    let split = rest.iter().position(|byte| is_lws(*byte))?;
    let transport = &rest[..split];
    if !is_token(transport) {
        return None;
    }
    let rest = trim(&rest[split..]);

    let (sent_by, via_params) = match memchr::memchr(b';', rest) {
        Some(semicolon) => (trim(&rest[..semicolon]), &rest[semicolon..]),
        None => (rest, &rest[rest.len()..]),
    };
    let (host, port) = parse_host_port(sent_by)?;

    let mut via = Via {
        transport,
        host,
        port,
        branch: None,
        received: None,
        rport: RPort::Absent,
    };
    for (name, param) in params(via_params) {
        if name.eq_ignore_ascii_case(b"branch") {
            via.branch = Some(param.filter(|value| !value.is_empty())?);
        } else if name.eq_ignore_ascii_case(b"received") {
            via.received = param;
        } else if name.eq_ignore_ascii_case(b"rport") {
            via.rport = match param {
                None => RPort::Requested,
                Some(port) => RPort::Value(parse_decimal(port, 65_535)? as u16),
            };
        }
    }
    Some(via)
}

fn split_once(bytes: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let at = memchr::memchr(separator, bytes)?;
    Some((&bytes[..at], &bytes[at + 1..]))
}

fn parse_host_port(sent_by: &[u8]) -> Option<(&[u8], Option<u16>)> {
    let (host, after_host) = if sent_by.first() == Some(&b'[') {
        // IPv6 reference: the host keeps its brackets.
        let close = memchr::memchr(b']', sent_by)?;
        (&sent_by[..=close], &sent_by[close + 1..])
    } else {
        match memchr::memchr(b':', sent_by) {
            Some(colon) => (&sent_by[..colon], &sent_by[colon..]),
            None => (sent_by, &sent_by[sent_by.len()..]),
        }
    };
    let host = trim(host);
    if host.is_empty() || host.iter().any(|byte| is_lws(*byte)) {
        return None;
    }

    let after_host = trim(after_host);
    if after_host.is_empty() {
        return Some((host, None));
    }
    let digits = trim(after_host.strip_prefix(b":")?);
    let port = parse_decimal(digits, 65_535)? as u16;
    Some((host, Some(port)))
}

/// Reads `NUMBER METHOD`.
fn parse_cseq(value: &[u8]) -> Option<CSeq<'_>> {
    let split = value.iter().position(|byte| is_lws(*byte))?;
    let number = parse_decimal(&value[..split], MAX_CSEQ)? as u32;
    let method = trim(&value[split..]);
    is_token(method).then_some(CSeq { number, method })
}
