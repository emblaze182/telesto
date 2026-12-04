//! Whom a certificate names, for SIP: RFC 5922 7.1 and 7.2.
//!
//! - **The SIP domain identities** of a certificate are the hosts of the
//!   `sip:` URIs without a user part in its subjectAltName; only where
//!   it has none, its DNS names there; only where it has no
//!   subjectAltName at all, the common name of its subject. A `sips:`
//!   URI, one with a user, and an IP address are none (7.1).
//! - **Compared** whole, case ignored, as DNS names: no wildcard
//!   matches anything but itself and no suffix matches (7.2), so
//!   `*.example.com` names only `*.example.com`.
//!
//! The certificate's chain and dates are checked elsewhere (`streams`);
//! this reads only what it names. The reader takes the DER that the TLS
//! library has already taken as a certificate, and gives up, naming
//! nothing, on anything it does not expect.

/// The SIP domain identities `certificate` (DER) carries, in lower
/// case, as RFC 5922 7.1 finds them.
pub fn sip_domains(certificate: &[u8]) -> Vec<String> {
    let Some(parts) = read(certificate) else {
        return Vec::new();
    };
    let mut uris = Vec::new();
    let mut dns = Vec::new();
    if let Some(names) = parts.alt_names {
        let mut rest = names;
        while let Some((tag, content, after)) = element(rest) {
            rest = after;
            match tag {
                // uniformResourceIdentifier
                0x86 => {
                    if let Some(domain) = sip_uri_host(content) {
                        uris.push(domain);
                    }
                }
                // dNSName
                0x82 => {
                    if let Some(domain) = dns_name(content) {
                        dns.push(domain);
                    }
                }
                _ => {}
            }
        }
        return if uris.is_empty() { dns } else { uris };
    }
    // No subjectAltName: the subject's common name, where it is a DNS
    // name (7.1 step 2).
    parts.common_name.and_then(dns_name).into_iter().collect()
}

/// Whether `domain` is one of `domains` (RFC 5922 7.2).
pub fn is_for(domains: &[String], domain: &str) -> bool {
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    !domain.is_empty() && domains.iter().any(|name| name.eq_ignore_ascii_case(domain))
}

/// What is read of a certificate: its subjectAltName's names, if it has
/// the extension, and its subject's common name.
struct Parts<'a> {
    alt_names: Option<&'a [u8]>,
    common_name: Option<&'a [u8]>,
}

/// subjectAltName, 2.5.29.17.
const ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
/// commonName, 2.5.4.3.
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

fn read(certificate: &[u8]) -> Option<Parts<'_>> {
    let (0x30, certificate, _) = element(certificate)? else {
        return None;
    };
    let (0x30, mut tbs, _) = element(certificate)? else {
        return None;
    };
    // version [0], if there.
    if let Some((0xa0, _, after)) = element(tbs) {
        tbs = after;
    }
    // serialNumber, signature, issuer, validity.
    for expected in [0x02, 0x30, 0x30, 0x30] {
        let (tag, _, after) = element(tbs)?;
        if tag != expected {
            return None;
        }
        tbs = after;
    }
    let (0x30, subject, after) = element(tbs)? else {
        return None;
    };
    // subjectPublicKeyInfo.
    let (0x30, _, mut rest) = element(after)? else {
        return None;
    };
    let mut alt_names = None;
    while let Some((tag, content, after)) = element(rest) {
        rest = after;
        // extensions [3]: a SEQUENCE of Extension.
        if tag != 0xa3 {
            continue;
        }
        let (0x30, mut extensions, _) = element(content)? else {
            return None;
        };
        while let Some((0x30, extension, after)) = element(extensions) {
            extensions = after;
            let (0x06, oid, mut fields) = element(extension)? else {
                return None;
            };
            // critical, if there.
            if let Some((0x01, _, after)) = element(fields) {
                fields = after;
            }
            let (0x04, value, _) = element(fields)? else {
                return None;
            };
            if oid == ALT_NAME {
                let (0x30, names, _) = element(value)? else {
                    return None;
                };
                alt_names = Some(names);
            }
        }
    }
    Some(Parts {
        alt_names,
        common_name: common_name(subject),
    })
}

/// The common name in a Name: its SETs of attributes, the first commonName
/// as a UTF8String, PrintableString or IA5String.
fn common_name(mut name: &[u8]) -> Option<&[u8]> {
    while let Some((0x31, mut set, after)) = element(name) {
        name = after;
        while let Some((0x30, attribute, after)) = element(set) {
            set = after;
            let (0x06, oid, value) = element(attribute)? else {
                return None;
            };
            if oid == COMMON_NAME {
                let (tag, text, _) = element(value)?;
                return matches!(tag, 0x0c | 0x13 | 0x16).then_some(text);
            }
        }
    }
    None
}

/// One DER element: its tag, its content, and what follows it. Only
/// one-byte tags and lengths of at most four bytes.
fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let first = *input.get(1)?;
    let (length, header) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let bytes = input.get(2..2 + count)?;
        let length = bytes
            .iter()
            .fold(0usize, |length, &byte| (length << 8) | usize::from(byte));
        (length, 2 + count)
    };
    let end = header.checked_add(length)?;
    Some((tag, input.get(header..end)?, input.get(end..)?))
}

/// The host of a `sip:` URI with no user part, where it is a DNS name.
fn sip_uri_host(uri: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(uri).ok()?;
    let (scheme, rest) = text.split_once(':')?;
    if !scheme.eq_ignore_ascii_case("sip") || rest.contains('@') {
        return None;
    }
    let host = rest.split([':', ';', '?']).next()?;
    dns_name(host.as_bytes())
}

/// A DNS name as certificates spell one, lower case, without its last
/// dot; a leading `*` label is kept, to match only itself.
fn dns_name(name: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(name).ok()?;
    let text = text.strip_suffix('.').unwrap_or(text);
    let valid = !text.is_empty()
        && text.len() <= 253
        && text.split('.').enumerate().all(|(index, label)| {
            (index == 0 && label == "*")
                || (!label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'))
        });
    valid.then(|| text.to_ascii_lowercase())
}
