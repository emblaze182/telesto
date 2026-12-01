//! What an audio stream offers, in terms independent of SDP: codecs with
//! their payload types and parameters (RFC 3551, RFC 7587, RFC 4733), and SDES
//! keys (RFC 4568).

use crate::base64;
use crate::parse::Media;
use srtp::{MasterKey, Suite};

/// The codecs telesto handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    Opus,
    Pcmu,
    Pcma,
    /// G.722 at 64 kbit/s: 16 kHz audio on a clock that says 8,000 (RFC
    /// 3551 4.5.2).
    G722,
    /// RFC 4733 events, at the clock rate of the stream's audio.
    TelephoneEvent,
}

impl Codec {
    /// The `a=rtpmap` encoding name and default clock rate and channels.
    pub fn rtpmap(self, clock_rate: u32) -> (&'static str, u32, Option<u8>) {
        match self {
            Codec::Opus => ("opus", 48_000, Some(2)),
            Codec::Pcmu => ("PCMU", 8_000, None),
            Codec::Pcma => ("PCMA", 8_000, None),
            Codec::G722 => ("G722", 8_000, None),
            Codec::TelephoneEvent => ("telephone-event", clock_rate, None),
        }
    }
}

/// One format of a stream: a payload type and what it carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Format<'a> {
    pub payload_type: u8,
    pub codec: Codec,
    pub clock_rate: u32,
    /// The `a=fmtp` parameters, as written.
    pub fmtp: Option<&'a str>,
}

impl<'a> Media<'a> {
    /// The formats telesto can handle, in the offer's order of preference.
    /// Others are skipped. Opus must be `opus/48000/2` (RFC 7587 7); PCMU and
    /// PCMA and G.722 may rely on their static payload types 0, 8 and 9
    /// (RFC 3551).
    pub fn audio_formats(&self) -> impl Iterator<Item = Format<'a>> + '_ {
        // One pass each for the rtpmap and fmtp lines of all formats,
        // instead of a pass over the section per format and attribute.
        let by_format = |name| -> Vec<(&'a str, &'a str)> {
            self.attributes(name)
                .filter_map(|value| {
                    let (format, rest) = value.split_once(' ')?;
                    Some((format, rest.trim()))
                })
                .collect()
        };
        let rtpmaps = by_format("rtpmap");
        let fmtps = by_format("fmtp");
        let find = |list: &[(&'a str, &'a str)], format: &str| {
            list.iter()
                .find(|(listed, _)| *listed == format)
                .map(|(_, value)| *value)
        };
        self.formats().filter_map(move |format| {
            let payload_type: u8 = format.parse().ok().filter(|pt| *pt < 128)?;
            let (codec, clock_rate) = match find(&rtpmaps, format) {
                Some(map) => {
                    let mut parts = map.split('/');
                    let name = parts.next()?;
                    let clock: u32 = parts.next()?.parse().ok()?;
                    let channels = parts.next();
                    if name.eq_ignore_ascii_case("opus") {
                        (clock == 48_000 && channels == Some("2"))
                            .then_some((Codec::Opus, clock))?
                    } else if name.eq_ignore_ascii_case("PCMU") && clock == 8_000 {
                        (Codec::Pcmu, clock)
                    } else if name.eq_ignore_ascii_case("PCMA") && clock == 8_000 {
                        (Codec::Pcma, clock)
                    } else if name.eq_ignore_ascii_case("G722") && clock == 8_000 {
                        (Codec::G722, clock)
                    } else if name.eq_ignore_ascii_case("telephone-event") {
                        (Codec::TelephoneEvent, clock)
                    } else {
                        return None;
                    }
                }
                None => match payload_type {
                    0 => (Codec::Pcmu, 8_000),
                    8 => (Codec::Pcma, 8_000),
                    9 => (Codec::G722, 8_000),
                    _ => return None,
                },
            };
            Some(Format {
                payload_type,
                codec,
                clock_rate,
                fmtp: find(&fmtps, format),
            })
        })
    }

    /// The `a=crypto` lines, in order of preference (RFC 4568 5.1.1).
    pub fn crypto(&self) -> impl Iterator<Item = Result<Crypto, CryptoError>> + 'a {
        self.attributes("crypto").map(Crypto::parse)
    }
}

/// One `a=crypto` line, for the suites the `srtp` crate implements.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Crypto {
    pub tag: u32,
    pub suite: Suite,
    pub key: MasterKey,
    /// The key's lifetime in packets, if one was given (RFC 4568 6.1).
    pub lifetime: Option<u64>,
}

impl std::fmt::Debug for Crypto {
    /// Never prints the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Crypto")
            .field("tag", &self.tag)
            .field("suite", &self.suite)
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

/// Why a crypto line cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoError {
    /// Does not follow the grammar of RFC 4568 section 9.
    Malformed,
    /// A suite the `srtp` crate does not implement.
    UnknownSuite,
    /// More than one key, or a key with an MKI, which the `srtp` crate does
    /// not support.
    Mki,
    /// Session parameters, such as KDR or UNENCRYPTED_SRTP, which are not
    /// supported.
    SessionParameters,
    /// A lifetime of zero, or above the suite's 2^48 packets.
    Lifetime,
}

/// The largest lifetime RFC 4568 allows for the AES_CM suites.
const MAX_LIFETIME: u64 = 1 << 48;

impl Crypto {
    /// Reads `<tag> <suite> inline:<key||salt>[|<lifetime>][|<mki>:<length>]
    /// [<session params>]`.
    pub fn parse(value: &str) -> Result<Self, CryptoError> {
        let mut parts = value.split(' ').filter(|part| !part.is_empty());
        let tag = parts.next().ok_or(CryptoError::Malformed)?;
        if tag.is_empty() || tag.len() > 9 || !tag.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CryptoError::Malformed);
        }
        let tag: u32 = tag.parse().map_err(|_| CryptoError::Malformed)?;
        let suite = parts.next().ok_or(CryptoError::Malformed)?;
        // Suite names are case-insensitive (RFC 4568 4).
        let suite = [Suite::AesCm128HmacSha1_80, Suite::AesCm128HmacSha1_32]
            .into_iter()
            .find(|known| known.name().eq_ignore_ascii_case(suite))
            .ok_or(CryptoError::UnknownSuite)?;
        let key_params = parts.next().ok_or(CryptoError::Malformed)?;
        if parts.next().is_some() {
            return Err(CryptoError::SessionParameters);
        }
        if key_params.contains(';') {
            return Err(CryptoError::Mki);
        }
        let inline = key_params
            .get(..7)
            .filter(|method| method.eq_ignore_ascii_case("inline:"))
            .map(|_| &key_params[7..])
            .ok_or(CryptoError::Malformed)?;
        let mut fields = inline.split('|');
        let encoded = fields.next().ok_or(CryptoError::Malformed)?;
        let mut bytes = [0u8; 30];
        if base64::decode(encoded, &mut bytes) != Some(30) {
            return Err(CryptoError::Malformed);
        }
        let mut lifetime = None;
        for field in fields {
            if field.contains(':') {
                return Err(CryptoError::Mki);
            }
            if lifetime.is_some() {
                return Err(CryptoError::Malformed);
            }
            lifetime = Some(parse_lifetime(field)?);
        }
        Ok(Self {
            tag,
            suite,
            key: MasterKey::from_bytes(&bytes),
            lifetime,
        })
    }

    /// The line's value, `<tag> <suite> inline:<key||salt>`, with no lifetime
    /// or MKI.
    pub fn write(&self, out: &mut String) {
        out.push_str(&self.tag.to_string());
        out.push(' ');
        out.push_str(self.suite.name());
        out.push_str(" inline:");
        let mut bytes = [0u8; 30];
        bytes[..16].copy_from_slice(&self.key.key);
        bytes[16..].copy_from_slice(&self.key.salt);
        base64::encode(&bytes, out);
    }
}

/// A decimal lifetime, or `2^<n>`, with no leading zeroes.
fn parse_lifetime(field: &str) -> Result<u64, CryptoError> {
    let digits = |text: &str| {
        !text.is_empty()
            && text.bytes().all(|b| b.is_ascii_digit())
            && !(text.len() > 1 && text.starts_with('0'))
    };
    let lifetime = if let Some(power) = field.strip_prefix("2^") {
        if !digits(power) {
            return Err(CryptoError::Malformed);
        }
        let power: u32 = power.parse().map_err(|_| CryptoError::Lifetime)?;
        1u64.checked_shl(power)
            .filter(|_| power < 64)
            .ok_or(CryptoError::Lifetime)?
    } else {
        if !digits(field) {
            return Err(CryptoError::Malformed);
        }
        field.parse().map_err(|_| CryptoError::Lifetime)?
    };
    if lifetime == 0 || lifetime > MAX_LIFETIME {
        return Err(CryptoError::Lifetime);
    }
    Ok(lifetime)
}
