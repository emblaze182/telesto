//! Small helpers for SIP text: whitespace, tokens, parameters and lists.

/// Whitespace inside a header value. CR and LF appear only in folded lines.
pub(crate) fn is_lws(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

pub(crate) fn trim(mut bytes: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = bytes {
        if !is_lws(*first) {
            break;
        }
        bytes = rest;
    }
    trim_end(bytes)
}

pub(crate) fn trim_end(mut bytes: &[u8]) -> &[u8] {
    while let [rest @ .., last] = bytes {
        if !is_lws(*last) {
            break;
        }
        bytes = rest;
    }
    bytes
}

/// SIP token characters, as a table so that the check costs one load per byte.
const TOKEN: [bool; 256] = {
    let mut table = [false; 256];
    let mut byte = 0;
    while byte < 256 {
        let c = byte as u8;
        table[byte] = c.is_ascii_alphanumeric()
            || matches!(
                c,
                b'-' | b'.' | b'!' | b'%' | b'*' | b'_' | b'+' | b'`' | b'\'' | b'~'
            );
        byte += 1;
    }
    table
};

pub(crate) fn is_token(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|byte| TOKEN[*byte as usize])
}

/// Splits a header line into its name and value in one pass, checking the name
/// on the way. None if the name is empty or invalid, or there is no colon.
pub(crate) fn split_header_line(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let name_end = line.iter().position(|byte| !TOKEN[*byte as usize])?;
    if name_end == 0 {
        return None;
    }
    let mut colon = name_end;
    while is_lws(*line.get(colon)?) {
        colon += 1;
    }
    (line[colon] == b':').then(|| (&line[..name_end], trim(&line[colon + 1..])))
}

pub(crate) fn parse_decimal(bytes: &[u8], max: u64) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 20 {
        return None;
    }
    let mut value: u64 = 0;
    for byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(byte - b'0'))?;
    }
    (value <= max).then_some(value)
}

/// Position after a quoted string that starts at `start`. None if unterminated.
fn skip_quoted(bytes: &[u8], start: usize) -> Option<usize> {
    let mut index = start + 1;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            b'"' => return Some(index + 1),
            _ => index += 1,
        }
    }
    None
}

/// Finds `target` outside quotes and angle brackets.
pub(crate) fn find_top_level(bytes: &[u8], target: u8) -> Option<usize> {
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => index = skip_quoted(bytes, index)?,
            b'<' => index += memchr::memchr(b'>', &bytes[index..])? + 1,
            byte if byte == target => return Some(index),
            _ => index += 1,
        }
    }
    None
}

/// Number of comma-separated values in a list header. Commas in a Date-like
/// value would count too, so use this only for Via and Route.
pub(crate) fn count_list_values(bytes: &[u8]) -> usize {
    // Almost every value has no comma at all, so check that first.
    if memchr::memchr(b',', bytes).is_none() {
        return 1;
    }
    let mut count = 1;
    let mut rest = bytes;
    while let Some(comma) = find_top_level(rest, b',') {
        count += 1;
        rest = &rest[comma + 1..];
    }
    count
}

/// The first value of a list header.
pub(crate) fn first_list_value(bytes: &[u8]) -> &[u8] {
    match find_top_level(bytes, b',') {
        Some(comma) => trim(&bytes[..comma]),
        None => trim(bytes),
    }
}

/// The header parameters of a name-addr or addr-spec value, such as From or To.
/// In the `<...>` form, `;` inside the brackets belongs to the URI. None if the
/// value has an unterminated quote or bracket.
pub(crate) fn name_addr_params(value: &[u8]) -> Option<&[u8]> {
    let mut index = 0;
    while index < value.len() {
        match value[index] {
            b'"' => index = skip_quoted(value, index)?,
            b'<' => {
                let close = index + memchr::memchr(b'>', &value[index..])?;
                return Some(&value[close + 1..]);
            }
            b';' => return Some(&value[index..]),
            _ => index += 1,
        }
    }
    Some(&[])
}

/// Walks `;name=value` parameters. Yields the name and the value, if any.
pub(crate) struct Params<'a> {
    rest: &'a [u8],
}

pub(crate) fn params(bytes: &[u8]) -> Params<'_> {
    Params { rest: bytes }
}

impl<'a> Iterator for Params<'a> {
    type Item = (&'a [u8], Option<&'a [u8]>);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.rest.is_empty() {
                return None;
            }
            let (part, rest) = match find_top_level(self.rest, b';') {
                Some(semicolon) => (&self.rest[..semicolon], &self.rest[semicolon + 1..]),
                None => (self.rest, &self.rest[self.rest.len()..]),
            };
            self.rest = rest;
            let part = trim(part);
            if part.is_empty() {
                continue;
            }
            return Some(match memchr::memchr(b'=', part) {
                Some(equals) => (trim(&part[..equals]), Some(trim(&part[equals + 1..]))),
                None => (part, None),
            });
        }
    }
}

/// The `tag` parameter of a From or To value. The outer None means the value is
/// malformed, and the inner None means it has no tag.
pub fn tag_of(value: &[u8]) -> Option<Option<&[u8]>> {
    for (name, tag) in params(name_addr_params(value)?) {
        if name.eq_ignore_ascii_case(b"tag") {
            return match tag {
                Some(tag) if is_token(tag) => Some(Some(tag)),
                _ => None,
            };
        }
    }
    Some(None)
}

/// Iterator over the values of a comma-separated list header, such as
/// Record-Route or Contact. Commas inside quotes or angle brackets do not split.
pub struct ListValues<'a> {
    rest: Option<&'a [u8]>,
}

/// The values of a list header, trimmed, skipping empty ones.
pub fn list_values(bytes: &[u8]) -> ListValues<'_> {
    ListValues { rest: Some(bytes) }
}

impl<'a> Iterator for ListValues<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let rest = self.rest?;
            let (value, after) = match find_top_level(rest, b',') {
                Some(comma) => (&rest[..comma], Some(&rest[comma + 1..])),
                None => (rest, None),
            };
            self.rest = after;
            let value = trim(value);
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
}

/// The URI in a name-addr (`"Name" <sip:x>;tag=y`) or addr-spec (`sip:x;tag=y`)
/// value. In the addr-spec form, everything after `;` is a header parameter
/// (RFC 3261 20.10). None if the value is empty or has an unterminated quote or
/// bracket.
pub fn uri_of(value: &[u8]) -> Option<&[u8]> {
    let value = trim(value);
    let mut index = 0;
    while index < value.len() {
        match value[index] {
            b'"' => index = skip_quoted(value, index)?,
            b'<' => {
                let close = index + memchr::memchr(b'>', &value[index..])?;
                return Some(trim(&value[index + 1..close]));
            }
            _ => index += 1,
        }
    }
    let end = memchr::memchr(b';', value).unwrap_or(value.len());
    let uri = trim(&value[..end]);
    (!uri.is_empty()).then_some(uri)
}
