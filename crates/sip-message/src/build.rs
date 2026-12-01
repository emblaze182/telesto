//! Builds SIP messages.
//!
//! Generated headers use full names. A response copies Via, From, To, Call-ID
//! and CSeq from its request as raw bytes, as RFC 3261 8.2.6.2 requires, so
//! values the peer sent come back exactly as they were. The one change is
//! to the top Via, which says where the request came from (`received`, and
//! `rport` when asked; RFC 3261 18.2.1, RFC 3581 4).

use crate::header::HeaderId;
use crate::message::{Message, RPort};
use crate::text::{find_top_level, params, trim, trim_end};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};

/// Writes one message: a start line, then headers, then `finish` adds
/// Content-Length and the body.
pub struct Writer {
    buffer: Vec<u8>,
}

impl Writer {
    /// Starts a request.
    pub fn request(method: &[u8], uri: &[u8]) -> Self {
        let mut buffer = Vec::with_capacity(512);
        buffer.extend_from_slice(method);
        buffer.push(b' ');
        buffer.extend_from_slice(uri);
        buffer.extend_from_slice(b" SIP/2.0\r\n");
        Self { buffer }
    }

    /// Starts a response with no headers.
    pub fn response(code: u16, reason: &[u8]) -> Self {
        let mut buffer = Vec::with_capacity(512);
        // Writing to a Vec cannot fail.
        let _ = write!(buffer, "SIP/2.0 {code} ");
        buffer.extend_from_slice(reason);
        buffer.extend_from_slice(b"\r\n");
        Self { buffer }
    }

    /// Starts a response to `request`, which came from `source`, copying
    /// every Via, From, To, Call-ID and CSeq. The top Via gets `received`
    /// with the source address, and `rport` with its port if the request
    /// asked for it. `to_tag` is added to To if the request's To has no tag,
    /// as a response that creates a dialog needs (RFC 3261 8.2.6.2).
    pub fn response_to(
        request: &Message<'_>,
        source: SocketAddr,
        code: u16,
        reason: &[u8],
        to_tag: Option<&[u8]>,
    ) -> Self {
        let mut writer = Self::response(code, reason);
        writer.copy_via(request, source);
        writer.copy(request, HeaderId::From);
        if let Some(to) = request.header(HeaderId::To) {
            match to_tag {
                Some(tag) if request.to_tag.is_none() => {
                    writer.header_parts("To", &[to.value, b";tag=", tag]);
                }
                _ => {
                    writer.header("To", to.value);
                }
            }
        }
        writer.copy(request, HeaderId::CallId);
        writer.copy(request, HeaderId::CSeq);
        writer
    }

    /// Starts a response whose header lines were prepared once, with
    /// `headers`, so a request answered several times is parsed only once.
    pub fn response_with(code: u16, reason: &[u8], headers: &[u8]) -> Self {
        let mut writer = Self::response(code, reason);
        writer.buffer.extend_from_slice(headers);
        writer
    }

    /// The header lines written so far, without the start line.
    pub fn headers(&self) -> &[u8] {
        let start = self
            .buffer
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(0, |end| end + 1);
        &self.buffer[start..]
    }

    /// Adds one header line.
    pub fn header(&mut self, name: &str, value: &[u8]) -> &mut Self {
        self.header_parts(name, &[value])
    }

    /// Adds one header line whose value is the parts joined, which saves the
    /// caller from building the value first.
    pub fn header_parts(&mut self, name: &str, parts: &[&[u8]]) -> &mut Self {
        self.buffer.extend_from_slice(name.as_bytes());
        self.buffer.extend_from_slice(b": ");
        for part in parts {
            self.buffer.extend_from_slice(part);
        }
        self.buffer.extend_from_slice(b"\r\n");
        self
    }

    /// Copies every line of one header from `message`, in order, under its full
    /// name. A folded value keeps its line breaks, which is still valid SIP.
    pub fn copy(&mut self, message: &Message<'_>, id: HeaderId) -> &mut Self {
        for header in message.headers_of(id) {
            let name = id
                .full_name()
                .unwrap_or_else(|| std::str::from_utf8(header.name).unwrap_or("X"));
            self.header(name, header.value);
        }
        self
    }

    /// Copies every Via line. In the first value of the first line, which
    /// is the sender's, `received` and `rport` are replaced by what we saw:
    /// the address the request came from always, and its port if the
    /// sender asked with `rport`. Values the sender wrote there itself are
    /// dropped. Everything else is copied as it was.
    fn copy_via(&mut self, request: &Message<'_>, source: SocketAddr) {
        let mut lines = request.headers_of(HeaderId::Via);
        let Some(top) = lines.next() else {
            return;
        };
        let value = top.value;
        let end = find_top_level(value, b',').unwrap_or(value.len());
        let (first, rest) = value.split_at(end);
        let (sent_by, own) = match find_top_level(first, b';') {
            Some(semicolon) => first.split_at(semicolon),
            None => (first, &first[first.len()..]),
        };
        self.buffer.extend_from_slice(b"Via: ");
        self.buffer.extend_from_slice(trim_end(sent_by));
        for (name, param) in params(own) {
            if name.eq_ignore_ascii_case(b"received") || name.eq_ignore_ascii_case(b"rport") {
                continue;
            }
            self.buffer.push(b';');
            self.buffer.extend_from_slice(name);
            if let Some(param) = param {
                self.buffer.push(b'=');
                self.buffer.extend_from_slice(param);
            }
        }
        // An IPv4 peer seen on an IPv6 socket is an IPv4 peer. IPv6 goes
        // without brackets (RFC 3261 25.1).
        let ip = match source.ip() {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            ip => ip,
        };
        let _ = write!(self.buffer, ";received={ip}");
        if request.top_via.rport != RPort::Absent {
            let _ = write!(self.buffer, ";rport={}", source.port());
        }
        if !rest.is_empty() {
            self.buffer.push(b' ');
            self.buffer.extend_from_slice(trim(rest));
        }
        self.buffer.extend_from_slice(b"\r\n");
        for header in lines {
            self.header("Via", header.value);
        }
    }

    /// Adds Content-Length, the blank line and the body, and returns the bytes.
    /// A body needs a Content-Type header, which the caller adds.
    pub fn finish(mut self, body: &[u8]) -> Vec<u8> {
        let _ = write!(self.buffer, "Content-Length: {}\r\n\r\n", body.len());
        self.buffer.extend_from_slice(body);
        self.buffer
    }
}

/// A response to a request the parser refused, from
/// its raw bytes: the Via, From, To, Call-ID and CSeq lines as they came,
/// folded lines whole and in their order, with `to_tag` added to a To that
/// has no tag of its own. No `received`: the response goes back to where
/// the datagram came from. `None` when no Via line is there to address it,
/// or the header lines cannot be framed before one is found.
pub fn error_response(buffer: &[u8], code: u16, reason: &[u8], to_tag: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(512);
    let _ = write!(out, "SIP/2.0 {code} ");
    out.extend_from_slice(reason);
    out.extend_from_slice(b"\r\n");
    let mut position = memchr::memchr(b'\n', buffer)? + 1;
    let mut via = false;
    while position < buffer.len() && !buffer[position..].starts_with(b"\r\n") {
        let Ok((line_end, next)) = crate::parse::header_line_end(buffer, position) else {
            break;
        };
        let line = &buffer[position..line_end];
        position = next;
        let Some((name, value)) = crate::text::split_header_line(line) else {
            continue;
        };
        let id = HeaderId::from_name(name);
        if !matches!(
            id,
            HeaderId::Via | HeaderId::From | HeaderId::To | HeaderId::CallId | HeaderId::CSeq
        ) {
            continue;
        }
        via |= id == HeaderId::Via;
        out.extend_from_slice(line);
        if id == HeaderId::To && !matches!(crate::text::tag_of(value), Some(Some(_))) {
            out.extend_from_slice(b";tag=");
            out.extend_from_slice(to_tag);
        }
        out.extend_from_slice(b"\r\n");
    }
    via.then(|| {
        out.extend_from_slice(b"Content-Length: 0\r\n\r\n");
        out
    })
}
