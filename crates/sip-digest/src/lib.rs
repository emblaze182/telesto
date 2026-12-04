//! Digest authentication as a SIP client: reads the challenges of a 401
//! or 407 and answers them (RFC 3261 22, RFC 7616, RFC 8760).
//!
//! It does no I/O and draws nothing at random: the caller gives the
//! client nonce, so every answer can be checked against the RFCs' own.
//! What is answered, and how, is the caller's `Policy`: the algorithms
//! and their order, the qop, the realm, and whether the user goes hashed.
//!
//! Each challenge is answered once, with a fresh client nonce, so its
//! nonce count is always 1.
//!
//! RFC 7616 3.9.2 prints its SHA-512-256 example with SHA-512 cut to 256
//! bits. That is not SHA-512/256, which FIPS 180-4 starts from values of
//! its own; this crate uses SHA-512/256 itself, as the algorithm's name
//! says.
#![forbid(unsafe_code)]

use md5::Digest as _;

/// A hash function of digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Md5,
    Sha256,
    Sha512_256,
}

impl Hash {
    /// `data`'s hash in lowercase hexadecimal, as digest writes it.
    pub fn hex(self, data: &[u8]) -> String {
        match self {
            Self::Md5 => hex(&md5::Md5::digest(data)),
            Self::Sha256 => hex(ring::digest::digest(&ring::digest::SHA256, data).as_ref()),
            Self::Sha512_256 => hex(ring::digest::digest(&ring::digest::SHA512_256, data).as_ref()),
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    text
}

/// An algorithm: a hash, and whether it is its session form (`-sess`),
/// whose A1 takes in both nonces (RFC 7616 3.4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Algorithm {
    pub hash: Hash,
    pub session: bool,
}

impl Algorithm {
    pub const MD5: Self = Self::plain(Hash::Md5);
    pub const SHA_256: Self = Self::plain(Hash::Sha256);
    pub const SHA_512_256: Self = Self::plain(Hash::Sha512_256);

    /// Every algorithm RFC 8760 names for SIP.
    pub const ALL: [Self; 6] = [
        Self::MD5,
        Self::session(Hash::Md5),
        Self::SHA_256,
        Self::session(Hash::Sha256),
        Self::SHA_512_256,
        Self::session(Hash::Sha512_256),
    ];

    const fn plain(hash: Hash) -> Self {
        Self {
            hash,
            session: false,
        }
    }

    const fn session(hash: Hash) -> Self {
        Self {
            hash,
            session: true,
        }
    }

    /// The algorithm of this name, in any case.
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|algorithm| algorithm.name().eq_ignore_ascii_case(name))
    }

    pub fn name(self) -> &'static str {
        match (self.hash, self.session) {
            (Hash::Md5, false) => "MD5",
            (Hash::Md5, true) => "MD5-sess",
            (Hash::Sha256, false) => "SHA-256",
            (Hash::Sha256, true) => "SHA-256-sess",
            (Hash::Sha512_256, false) => "SHA-512-256",
            (Hash::Sha512_256, true) => "SHA-512-256-sess",
        }
    }
}

/// The quality of protection an answer has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Qop {
    /// The method and URI are covered.
    Auth,
    /// The body too.
    AuthInt,
    /// No qop: RFC 2069's form, for a challenge that offers none, as
    /// many servers still send.
    Nothing,
}

impl Qop {
    /// `auth`, `auth-int` or `none`.
    pub fn named(name: &str) -> Option<Self> {
        Some(match name {
            "auth" => Self::Auth,
            "auth-int" => Self::AuthInt,
            "none" => Self::Nothing,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Auth => "auth",
            Self::AuthInt => "auth-int",
            Self::Nothing => "none",
        }
    }
}

/// One challenge, from a WWW-Authenticate or Proxy-Authenticate value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    pub realm: String,
    pub nonce: String,
    pub opaque: Option<String>,
    /// MD5 where the challenge names none.
    pub algorithm: Algorithm,
    /// The qop offered that we know, in its order; empty where it offers
    /// none.
    pub qop: Vec<Qop>,
    /// The nonce was stale: the credentials were right.
    pub stale: bool,
    /// The user may go hashed (RFC 7616 3.4.4).
    pub userhash: bool,
}

/// The most parameters a challenge is read with.
const MOST_PARAMETERS: usize = 32;

impl Challenge {
    /// Reads one header value. `None` where it is not Digest, lacks its
    /// realm or nonce, or cannot be understood: an algorithm we do not
    /// know, a qop offered of which we know none, a value with a control
    /// character, or bad syntax. A UAC ignores what it does not
    /// understand (RFC 8760 2.4).
    pub fn read(value: &[u8]) -> Option<Self> {
        let mut rest = trim_start(value);
        let scheme_end = rest
            .iter()
            .position(|&byte| byte == b' ' || byte == b'\t')
            .unwrap_or(rest.len());
        if !rest[..scheme_end].eq_ignore_ascii_case(b"Digest") {
            return None;
        }
        rest = &rest[scheme_end..];
        let mut realm = None;
        let mut nonce = None;
        let mut opaque = None;
        let mut algorithm = Some(Algorithm::MD5);
        let mut qop = None;
        let mut stale = false;
        let mut userhash = false;
        let mut count = 0;
        loop {
            rest = skip(rest, b" \t,");
            if rest.is_empty() {
                break;
            }
            count += 1;
            if count > MOST_PARAMETERS {
                return None;
            }
            let name_end = rest
                .iter()
                .position(|&byte| matches!(byte, b'=' | b' ' | b'\t' | b','))
                .unwrap_or(rest.len());
            let name = &rest[..name_end];
            rest = trim_start(&rest[name_end..]);
            if name.is_empty() || rest.first() != Some(&b'=') {
                return None;
            }
            rest = trim_start(&rest[1..]);
            let (value, after) = value_of(rest)?;
            rest = after;
            let value = String::from_utf8(value).ok()?;
            if value
                .bytes()
                .any(|byte| byte.is_ascii_control() && byte != b'\t')
            {
                return None;
            }
            let lower = name.to_ascii_lowercase();
            // The first of each counts.
            match lower.as_slice() {
                b"realm" if realm.is_none() => realm = Some(value),
                b"nonce" if nonce.is_none() => nonce = Some(value),
                b"opaque" if opaque.is_none() => opaque = Some(value),
                b"algorithm" => algorithm = Algorithm::named(&value),
                b"qop" if qop.is_none() => {
                    qop = Some(
                        value
                            .split(',')
                            .filter_map(|each| match each.trim() {
                                "auth" => Some(Qop::Auth),
                                "auth-int" => Some(Qop::AuthInt),
                                _ => None,
                            })
                            .collect::<Vec<_>>(),
                    )
                }
                b"stale" => stale = value.eq_ignore_ascii_case("true"),
                b"userhash" => userhash = value.eq_ignore_ascii_case("true"),
                _ => {}
            }
        }
        // A qop offered of which none is known cannot be answered.
        if qop.as_ref().is_some_and(Vec::is_empty) {
            return None;
        }
        Some(Self {
            realm: realm?,
            nonce: nonce?,
            opaque,
            algorithm: algorithm?,
            qop: qop.unwrap_or_default(),
            stale,
            userhash,
        })
    }
}

fn trim_start(bytes: &[u8]) -> &[u8] {
    skip(bytes, b" \t")
}

fn skip<'a>(bytes: &'a [u8], these: &[u8]) -> &'a [u8] {
    let start = bytes
        .iter()
        .position(|byte| !these.contains(byte))
        .unwrap_or(bytes.len());
    &bytes[start..]
}

/// A token or a quoted string, unquoted, and what follows it.
fn value_of(bytes: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    if bytes.first() != Some(&b'"') {
        let end = bytes
            .iter()
            .position(|&byte| matches!(byte, b',' | b' ' | b'\t'))
            .unwrap_or(bytes.len());
        return Some((bytes[..end].to_vec(), &bytes[end..]));
    }
    let mut value = Vec::new();
    let mut at = 1;
    loop {
        match *bytes.get(at)? {
            b'"' => return Some((value, &bytes[at + 1..])),
            b'\\' => {
                value.push(*bytes.get(at + 1)?);
                at += 2;
            }
            byte => {
                value.push(byte);
                at += 1;
            }
        }
    }
}

/// What is answered, and how: the operator's per trunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// The algorithms answered, the one first here of those offered
    /// taken; empty for any of them, the challenger's topmost first, as
    /// RFC 8760 2.4 asks unless a local policy says otherwise.
    pub algorithms: Vec<Algorithm>,
    /// The qop answered, the first here of those offered taken;
    /// `Qop::Nothing` answers a challenge that offers none.
    pub qop: Vec<Qop>,
    /// Only this realm is answered; `None` for any.
    pub realm: Option<String>,
    /// The user goes hashed where the challenge allows it. SIP does not
    /// name it (RFC 8760), so it is off unless the operator says.
    pub userhash: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            algorithms: Vec::new(),
            qop: vec![Qop::Auth, Qop::AuthInt, Qop::Nothing],
            realm: None,
            userhash: false,
        }
    }
}

/// A challenge to answer, and how.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Choice<'c> {
    pub challenge: &'c Challenge,
    pub qop: Qop,
    pub userhash: bool,
}

/// The user and password for a realm.
#[derive(Clone, Copy, Debug)]
pub struct Credentials<'a> {
    pub user: &'a str,
    pub password: &'a str,
}

/// The request a challenge is answered for, as it goes again.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    pub method: &'a str,
    /// The Request-URI.
    pub uri: &'a str,
    pub body: &'a [u8],
}

/// The challenges of one response to answer, as `policy` allows: for
/// each realm, in the order the response first names it, the one the
/// policy prefers, and its qop. Each realm gets an answer of its own
/// (RFC 3261 22.3).
pub fn choose<'c>(challenges: &'c [Challenge], policy: &Policy) -> Vec<Choice<'c>> {
    let mut chosen: Vec<(Choice<'c>, usize)> = Vec::new();
    for challenge in challenges {
        if policy
            .realm
            .as_ref()
            .is_some_and(|realm| *realm != challenge.realm)
        {
            continue;
        }
        let rank = if policy.algorithms.is_empty() {
            Some(0)
        } else {
            policy
                .algorithms
                .iter()
                .position(|&algorithm| algorithm == challenge.algorithm)
        };
        let Some(rank) = rank else { continue };
        let Some(qop) = policy.qop.iter().copied().find(|&qop| match qop {
            // A session algorithm takes a client nonce, which goes only
            // with a qop (RFC 2617 3.2.2).
            Qop::Nothing => challenge.qop.is_empty() && !challenge.algorithm.session,
            qop => challenge.qop.contains(&qop),
        }) else {
            continue;
        };
        let choice = Choice {
            challenge,
            qop,
            userhash: policy.userhash && challenge.userhash,
        };
        match chosen
            .iter_mut()
            .find(|(other, _)| other.challenge.realm == challenge.realm)
        {
            // The first of equal rank stays: the topmost.
            Some(entry) if rank < entry.1 => *entry = (choice, rank),
            Some(_) => {}
            None => chosen.push((choice, rank)),
        }
    }
    chosen.into_iter().map(|(choice, _)| choice).collect()
}

/// The Authorization or Proxy-Authorization value that answers `choice`
/// for `request`, with `cnonce` as the client nonce (RFC 7616 3.4).
pub fn answer(
    choice: &Choice<'_>,
    credentials: &Credentials<'_>,
    request: &Request<'_>,
    cnonce: &str,
) -> String {
    const NC: &str = "00000001";
    let challenge = choice.challenge;
    let algorithm = challenge.algorithm;
    let h = |data: &str| algorithm.hash.hex(data.as_bytes());
    let mut a1 = h(&format!(
        "{}:{}:{}",
        credentials.user, challenge.realm, credentials.password
    ));
    if algorithm.session {
        a1 = h(&format!("{a1}:{}:{cnonce}", challenge.nonce));
    }
    let a2 = match choice.qop {
        Qop::AuthInt => h(&format!(
            "{}:{}:{}",
            request.method,
            request.uri,
            algorithm.hash.hex(request.body)
        )),
        Qop::Auth | Qop::Nothing => h(&format!("{}:{}", request.method, request.uri)),
    };
    let response = match choice.qop {
        Qop::Nothing => h(&format!("{a1}:{}:{a2}", challenge.nonce)),
        qop => h(&format!(
            "{a1}:{}:{NC}:{cnonce}:{}:{a2}",
            challenge.nonce,
            qop.name()
        )),
    };
    let user = if choice.userhash {
        h(&format!("{}:{}", credentials.user, challenge.realm))
    } else {
        credentials.user.to_string()
    };
    // In RFC 7616 3.9's order.
    let mut value = format!(
        "Digest username={}, realm={}, uri={}, algorithm={}, nonce={}",
        quoted(&user),
        quoted(&challenge.realm),
        quoted(request.uri),
        algorithm.name(),
        quoted(&challenge.nonce)
    );
    if choice.qop != Qop::Nothing {
        value.push_str(&format!(
            ", nc={NC}, cnonce={}, qop={}",
            quoted(cnonce),
            choice.qop.name()
        ));
    }
    value.push_str(&format!(", response=\"{response}\""));
    if let Some(opaque) = &challenge.opaque {
        value.push_str(&format!(", opaque={}", quoted(opaque)));
    }
    if choice.userhash {
        value.push_str(", userhash=true");
    }
    value
}

/// A quoted string, with `"` and `\` escaped.
fn quoted(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for character in text.chars() {
        if character == '"' || character == '\\' {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    quoted.push('"');
    quoted
}
