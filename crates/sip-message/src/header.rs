/// Headers the parser recognizes, in full or compact form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderId {
    Via,
    From,
    To,
    CallId,
    CSeq,
    MaxForwards,
    ContentLength,
    Route,
    RecordRoute,
    Contact,
    ContentType,
    Require,
    Supported,
    SessionExpires,
    MinSe,
    Other,
}

/// How many headers the parser recognizes: every `HeaderId` but `Other`.
pub(crate) const KNOWN: usize = HeaderId::Other as usize;

impl HeaderId {
    /// A slot for each recognized header, for the index of first lines.
    pub(crate) fn index(self) -> Option<usize> {
        (self != Self::Other).then_some(self as usize)
    }

    /// The full name, as telesto writes it. None for `Other`.
    pub fn full_name(self) -> Option<&'static str> {
        Some(match self {
            Self::Via => "Via",
            Self::From => "From",
            Self::To => "To",
            Self::CallId => "Call-ID",
            Self::CSeq => "CSeq",
            Self::MaxForwards => "Max-Forwards",
            Self::ContentLength => "Content-Length",
            Self::Route => "Route",
            Self::RecordRoute => "Record-Route",
            Self::Contact => "Contact",
            Self::ContentType => "Content-Type",
            Self::Require => "Require",
            Self::Supported => "Supported",
            Self::SessionExpires => "Session-Expires",
            Self::MinSe => "Min-SE",
            Self::Other => return None,
        })
    }

    pub fn from_name(name: &[u8]) -> Self {
        let is = |full: &[u8]| name.eq_ignore_ascii_case(full);
        match name.len() {
            1 => match name[0].to_ascii_lowercase() {
                b'v' => Self::Via,
                b'f' => Self::From,
                b't' => Self::To,
                b'i' => Self::CallId,
                b'l' => Self::ContentLength,
                b'm' => Self::Contact,
                b'c' => Self::ContentType,
                b'k' => Self::Supported,
                b'x' => Self::SessionExpires,
                _ => Self::Other,
            },
            2 if is(b"to") => Self::To,
            3 if is(b"via") => Self::Via,
            4 if is(b"from") => Self::From,
            4 if is(b"cseq") => Self::CSeq,
            5 if is(b"route") => Self::Route,
            6 if is(b"min-se") => Self::MinSe,
            7 if is(b"call-id") => Self::CallId,
            7 if is(b"contact") => Self::Contact,
            7 if is(b"require") => Self::Require,
            9 if is(b"supported") => Self::Supported,
            12 if is(b"max-forwards") => Self::MaxForwards,
            12 if is(b"record-route") => Self::RecordRoute,
            12 if is(b"content-type") => Self::ContentType,
            14 if is(b"content-length") => Self::ContentLength,
            15 if is(b"session-expires") => Self::SessionExpires,
            _ => Self::Other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_known_name_is_found_in_any_case_and_compact_form() {
        let all = [
            HeaderId::Via,
            HeaderId::From,
            HeaderId::To,
            HeaderId::CallId,
            HeaderId::CSeq,
            HeaderId::Contact,
            HeaderId::MaxForwards,
            HeaderId::ContentLength,
            HeaderId::ContentType,
            HeaderId::Route,
            HeaderId::RecordRoute,
            HeaderId::Require,
            HeaderId::Supported,
            HeaderId::SessionExpires,
            HeaderId::MinSe,
        ];
        for id in all {
            let name = id.full_name().expect("a known header has a name");
            assert_eq!(HeaderId::from_name(name.as_bytes()), id, "{name}");
            let upper = name.to_ascii_uppercase();
            assert_eq!(HeaderId::from_name(upper.as_bytes()), id, "{upper}");
            let lower = name.to_ascii_lowercase();
            assert_eq!(HeaderId::from_name(lower.as_bytes()), id, "{lower}");
        }
        for (compact, id) in [
            ("v", HeaderId::Via),
            ("F", HeaderId::From),
            ("t", HeaderId::To),
            ("i", HeaderId::CallId),
            ("l", HeaderId::ContentLength),
            ("m", HeaderId::Contact),
            ("c", HeaderId::ContentType),
            ("k", HeaderId::Supported),
            ("x", HeaderId::SessionExpires),
        ] {
            assert_eq!(HeaderId::from_name(compact.as_bytes()), id, "{compact}");
        }
        for other in [
            "", "Q", "Toe", "Contacts", "Call-ID2", "Calls-I", "Allow", "Contect",
        ] {
            assert_eq!(
                HeaderId::from_name(other.as_bytes()),
                HeaderId::Other,
                "{other:?}"
            );
        }
    }
}
