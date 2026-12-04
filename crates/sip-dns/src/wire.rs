//! The DNS message format (RFC 1035 4) for what telesto asks and reads:
//! A, AAAA, CNAME, SRV (RFC 2782), NAPTR (RFC 3403), and the SOA a
//! negative answer carries (RFC 2308). Questions carry EDNS (RFC 6891),
//! so that answers up to `PAYLOAD` bytes come over UDP.
//!
//! - **Names** are kept in lower case without the last dot, and only as
//!   hosts and services spell them: letters, digits, `-` and `_`, labels
//!   of 1 to 63, 253 characters in all. A record whose name is anything
//!   else is passed over.
//! - **Compression** (RFC 1035 4.1.4) is read, never written: a pointer
//!   must lead to an earlier place, a name follows at most `MOST_JUMPS`
//!   of them, and it may not be longer than 255 bytes as sent, so a
//!   message cannot make the reader go round in circles.
//! - **What is kept**: the answer and authority sections, records of
//!   class IN and of the types above. The additional section is not read:
//!   addresses are asked for themselves, never taken from beside another
//!   answer.

use std::net::{Ipv4Addr, Ipv6Addr};

pub const A: u16 = 1;
pub const CNAME: u16 = 5;
pub const SOA: u16 = 6;
pub const AAAA: u16 = 28;
pub const SRV: u16 = 33;
pub const NAPTR: u16 = 35;
pub const OPT: u16 = 41;

const CLASS_IN: u16 = 1;

/// The largest answer we take over UDP, said in every question's OPT:
/// it fits an IPv6 packet of 1280 bytes without fragments.
pub const PAYLOAD: u16 = 1232;

const NOERROR: u8 = 0;
const NXDOMAIN: u8 = 3;

/// Pointers one name may follow.
const MOST_JUMPS: usize = 64;

/// Aliases followed from the name asked to its records.
const MOST_ALIASES: usize = 8;

/// A domain name, in lower case, without its last dot; empty for the
/// root.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name(Box<str>);

impl Name {
    /// From text, with or without its last dot; `None` where it is not a
    /// name as hosts and services spell them.
    pub fn new(text: &str) -> Option<Self> {
        let text = text.strip_suffix('.').unwrap_or(text);
        if text.is_empty() {
            return Some(Self::root());
        }
        let labels: Vec<&[u8]> = text.split('.').map(str::as_bytes).collect();
        Self::from_labels(&labels)
    }

    fn from_labels(labels: &[&[u8]]) -> Option<Self> {
        let mut text = String::new();
        for label in labels {
            if label.is_empty()
                || label.len() > 63
                || !label
                    .iter()
                    .all(|&byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            {
                return None;
            }
            if !text.is_empty() {
                text.push('.');
            }
            text.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
        }
        (text.len() <= 253).then(|| Self(text.into()))
    }

    pub fn root() -> Self {
        Self("".into())
    }

    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn write(&self, out: &mut Vec<u8>) {
        if !self.is_root() {
            for label in self.0.split('.') {
                out.push(label.len() as u8);
                out.extend_from_slice(label.as_bytes());
            }
        }
        out.push(0);
    }
}

impl std::fmt::Display for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A message that does not follow the format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

/// What telesto reads of a message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Message {
    pub id: u16,
    /// QR: an answer, not a question.
    pub response: bool,
    /// TC: cut to fit; ask again over TCP. Only the header is read.
    pub truncated: bool,
    pub rcode: u8,
    pub question: Option<(Name, u16)>,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub name: Name,
    pub ttl: u32,
    pub data: Data,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Data {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(Name),
    Srv(Srv),
    Naptr(Naptr),
    /// Only its MINIMUM, which with its TTL says how long a negative
    /// answer is kept (RFC 2308 5).
    Soa {
        minimum: u32,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Srv {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub target: Name,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Naptr {
    pub order: u16,
    pub preference: u16,
    pub flags: Box<str>,
    pub services: Box<str>,
    pub regexp: Box<str>,
    pub replacement: Name,
}

/// What an answer says for its question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The records of the type asked, at the name or where its aliases
    /// lead, for the lowest TTL on the way (RFC 2181 5.2).
    Records { ttl: u32, records: Vec<Data> },
    /// There are none: for as long as the zone's SOA says, or, without
    /// one, not to be kept (RFC 2308 5).
    Nothing { ttl: Option<u32> },
    /// The server could not say: a failure, a refusal, an answer cut
    /// short, aliases that go on too long.
    Failed,
}

impl Data {
    pub fn rtype(&self) -> u16 {
        match self {
            Self::A(_) => A,
            Self::Aaaa(_) => AAAA,
            Self::Cname(_) => CNAME,
            Self::Srv(_) => SRV,
            Self::Naptr(_) => NAPTR,
            Self::Soa { .. } => SOA,
        }
    }
}

/// A question for `name`'s records of `rtype`, recursion desired, with
/// EDNS saying `PAYLOAD`.
pub fn query(id: u16, name: &Name, rtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + name.0.len());
    out.extend_from_slice(&id.to_be_bytes());
    // RD only.
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    for count in [1u16, 0, 0, 1] {
        out.extend_from_slice(&count.to_be_bytes());
    }
    name.write(&mut out);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    // OPT (RFC 6891 6.1.2): the root, our payload size as its class, no
    // extended code, version 0, no flags, no options.
    out.push(0);
    out.extend_from_slice(&OPT.to_be_bytes());
    out.extend_from_slice(&PAYLOAD.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    out
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], Malformed> {
        let end = self.at.checked_add(count).ok_or(Malformed)?;
        let taken = self.bytes.get(self.at..end).ok_or(Malformed)?;
        self.at = end;
        Ok(taken)
    }

    fn u8(&mut self) -> Result<u8, Malformed> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, Malformed> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, Malformed> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// A name here, compressed or not; `None` inside where it is not one
    /// we keep. The reader moves past it, not past where it points.
    fn name(&mut self) -> Result<Option<Name>, Malformed> {
        let mut at = self.at;
        let mut after = None;
        let mut labels: Vec<&[u8]> = Vec::new();
        let mut length = 0usize;
        let mut jumps = 0;
        loop {
            let first = *self.bytes.get(at).ok_or(Malformed)?;
            match first & 0xc0 {
                0x00 if first == 0 => {
                    after.get_or_insert(at + 1);
                    break;
                }
                0x00 => {
                    let size = usize::from(first);
                    let label = self.bytes.get(at + 1..at + 1 + size).ok_or(Malformed)?;
                    length += size + 1;
                    if length > 255 {
                        return Err(Malformed);
                    }
                    labels.push(label);
                    at += 1 + size;
                }
                0xc0 => {
                    let low = *self.bytes.get(at + 1).ok_or(Malformed)?;
                    let target = (usize::from(first & 0x3f) << 8) | usize::from(low);
                    after.get_or_insert(at + 2);
                    jumps += 1;
                    if target >= at || jumps > MOST_JUMPS {
                        return Err(Malformed);
                    }
                    at = target;
                }
                // Extended and binary labels: no longer in use.
                _ => return Err(Malformed),
            }
        }
        self.at = after.unwrap_or(at + 1);
        if labels.is_empty() {
            return Ok(Some(Name::root()));
        }
        Ok(Name::from_labels(&labels))
    }

    /// A character-string, `None` where it is not ASCII.
    fn text(&mut self) -> Result<Option<Box<str>>, Malformed> {
        let size = usize::from(self.u8()?);
        let bytes = self.take(size)?;
        Ok(bytes
            .is_ascii()
            .then(|| String::from_utf8_lossy(bytes).into()))
    }

    /// A record here, or `None` for one telesto does not keep.
    fn record(&mut self) -> Result<Option<Record>, Malformed> {
        let name = self.name()?;
        let rtype = self.u16()?;
        let class = self.u16()?;
        let ttl = self.u32()?;
        let size = usize::from(self.u16()?);
        let start = self.at;
        let end = start + size;
        self.take(size)?;
        let mut data = Reader {
            bytes: &self.bytes[..end],
            at: start,
        };
        let Some(name) = name.filter(|_| class == CLASS_IN) else {
            return Ok(None);
        };
        let data = match rtype {
            A if size == 4 => {
                let bytes = data.take(4)?;
                Data::A(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
            }
            AAAA if size == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(data.take(16)?);
                Data::Aaaa(Ipv6Addr::from(octets))
            }
            CNAME => match data.name()? {
                Some(target) => Data::Cname(target),
                None => return Ok(None),
            },
            SRV => {
                let priority = data.u16()?;
                let weight = data.u16()?;
                let port = data.u16()?;
                match data.name()? {
                    Some(target) => Data::Srv(Srv {
                        priority,
                        weight,
                        port,
                        target,
                    }),
                    None => return Ok(None),
                }
            }
            NAPTR => {
                let order = data.u16()?;
                let preference = data.u16()?;
                // ASCII, all three (RFC 3403 4.1).
                let flags = data.text()?;
                let services = data.text()?;
                let regexp = data.text()?;
                match (flags, services, regexp, data.name()?) {
                    (Some(flags), Some(services), Some(regexp), Some(replacement)) => {
                        Data::Naptr(Naptr {
                            order,
                            preference,
                            flags,
                            services,
                            regexp,
                            replacement,
                        })
                    }
                    _ => return Ok(None),
                }
            }
            SOA => {
                data.name()?;
                data.name()?;
                for _ in 0..4 {
                    data.u32()?;
                }
                Data::Soa {
                    minimum: data.u32()?,
                }
            }
            _ => return Ok(None),
        };
        Ok(Some(Record { name, ttl, data }))
    }
}

/// Reads a message. A truncated one is read only as far as its header
/// and question.
pub fn parse(bytes: &[u8]) -> Result<Message, Malformed> {
    let mut reader = Reader { bytes, at: 0 };
    let id = reader.u16()?;
    let flags = reader.u16()?;
    let questions = reader.u16()?;
    let answers = reader.u16()?;
    let authority = reader.u16()?;
    reader.u16()?;
    let mut message = Message {
        id,
        response: flags & 0x8000 != 0,
        truncated: flags & 0x0200 != 0,
        rcode: (flags & 0x000f) as u8,
        ..Message::default()
    };
    if questions > 1 {
        return Err(Malformed);
    }
    if questions == 1 {
        match reader.name() {
            Ok(name) => {
                let rtype = reader.u16()?;
                reader.u16()?;
                message.question = name.map(|name| (name, rtype));
            }
            Err(_) if message.truncated => return Ok(message),
            Err(error) => return Err(error),
        }
    }
    if message.truncated {
        return Ok(message);
    }
    for _ in 0..answers {
        if let Some(record) = reader.record()? {
            message.answers.push(record);
        }
    }
    for _ in 0..authority {
        if let Some(record) = reader.record()? {
            message.authority.push(record);
        }
    }
    Ok(message)
}

/// Writes a message, without compression: for answers in tests and fuzz
/// seeds.
pub fn encode(message: &Message) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&message.id.to_be_bytes());
    let flags = (u16::from(message.response) << 15)
        | (u16::from(message.truncated) << 9)
        | 0x0100
        | (u16::from(message.response) << 7)
        | u16::from(message.rcode & 0x0f);
    out.extend_from_slice(&flags.to_be_bytes());
    for count in [
        usize::from(message.question.is_some()),
        message.answers.len(),
        message.authority.len(),
        0,
    ] {
        out.extend_from_slice(&(count as u16).to_be_bytes());
    }
    if let Some((name, rtype)) = &message.question {
        name.write(&mut out);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
    }
    for record in message.answers.iter().chain(&message.authority) {
        record.name.write(&mut out);
        out.extend_from_slice(&record.data.rtype().to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&record.ttl.to_be_bytes());
        let mut data = Vec::new();
        match &record.data {
            Data::A(address) => data.extend_from_slice(&address.octets()),
            Data::Aaaa(address) => data.extend_from_slice(&address.octets()),
            Data::Cname(target) => target.write(&mut data),
            Data::Srv(srv) => {
                for value in [srv.priority, srv.weight, srv.port] {
                    data.extend_from_slice(&value.to_be_bytes());
                }
                srv.target.write(&mut data);
            }
            Data::Naptr(naptr) => {
                data.extend_from_slice(&naptr.order.to_be_bytes());
                data.extend_from_slice(&naptr.preference.to_be_bytes());
                for text in [&naptr.flags, &naptr.services, &naptr.regexp] {
                    data.push(text.len() as u8);
                    data.extend_from_slice(text.as_bytes());
                }
                naptr.replacement.write(&mut data);
            }
            Data::Soa { minimum } => {
                Name::root().write(&mut data);
                Name::root().write(&mut data);
                for value in [1u32, 3600, 600, 86_400, *minimum] {
                    data.extend_from_slice(&value.to_be_bytes());
                }
            }
        }
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(&data);
    }
    out
}

impl Message {
    /// Whether this answers our question `id` for `name`'s `rtype`
    /// (RFC 5452 9.1, with the server it came from, which the caller
    /// checks).
    pub fn answers_query(&self, id: u16, name: &Name, rtype: u16) -> bool {
        self.response
            && self.id == id
            && self
                .question
                .as_ref()
                .is_some_and(|(asked, asked_type)| asked == name && *asked_type == rtype)
    }

    /// What this says for `name`'s records of `rtype`.
    pub fn outcome(&self, name: &Name, rtype: u16) -> Outcome {
        if self.truncated || !matches!(self.rcode, NOERROR | NXDOMAIN) {
            return Outcome::Failed;
        }
        let mut current = name;
        let mut ttl = u32::MAX;
        if self.rcode == NOERROR {
            let mut aliases = 0;
            loop {
                let records: Vec<&Record> = self
                    .answers
                    .iter()
                    .filter(|record| &record.name == current && record.data.rtype() == rtype)
                    .collect();
                if !records.is_empty() {
                    let lowest = records.iter().map(|record| record.ttl).min().unwrap_or(0);
                    return Outcome::Records {
                        ttl: ttl.min(lowest),
                        records: records
                            .into_iter()
                            .map(|record| record.data.clone())
                            .collect(),
                    };
                }
                let alias = self.answers.iter().find_map(|record| match &record.data {
                    Data::Cname(target) if &record.name == current => Some((target, record.ttl)),
                    _ => None,
                });
                let Some((target, alias_ttl)) = alias else {
                    break;
                };
                aliases += 1;
                if aliases > MOST_ALIASES {
                    return Outcome::Failed;
                }
                ttl = ttl.min(alias_ttl);
                current = target;
            }
        }
        let soa = self.authority.iter().find_map(|record| match record.data {
            Data::Soa { minimum } => Some(record.ttl.min(minimum)),
            _ => None,
        });
        Outcome::Nothing { ttl: soa }
    }
}
