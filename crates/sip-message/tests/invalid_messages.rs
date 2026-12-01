//! Messages the parser must refuse, why, and what should happen to each.
//! The cases are written for this project, guided by the kinds of problem in
//! RFC 4475. They are not copied from any other SIP stack's tests.

mod common;

use common::*;
use sip_message::{parse_datagram, ErrorKind, Framing, Limits, ParseError, Reply};

fn refuse(bytes: &[u8]) -> ParseError {
    match parse_datagram(bytes, &Limits::default()) {
        Ok(_) => panic!("accepted: {}", String::from_utf8_lossy(bytes)),
        Err(error) => error,
    }
}

fn assert_kind(bytes: &[u8], kind: ErrorKind) {
    assert_eq!(
        refuse(bytes).kind,
        kind,
        "{}",
        String::from_utf8_lossy(bytes)
    );
}

#[test]
fn garbage_is_not_sip_and_gets_no_reply() {
    for bytes in [
        &b""[..],
        b"\r\n\r\n",
        b"random bytes with no line end",
        b"\x00\x01\x02\xff\xfe\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
    ] {
        let error = refuse(bytes);
        assert_eq!(error.kind, ErrorKind::NotSip);
        assert_eq!(error.reply(Framing::Datagram), Reply::Drop);
    }
}

#[test]
fn bad_start_lines() {
    for line in [
        "INVITE  sip:bob@example.com SIP/2.0",
        "INVITE sip:bob@example.com  SIP/2.0",
        "INVITE sip:bob example.com SIP/2.0",
        "INVITE <sip:bob@example.com> SIP/2.0",
        "INVITE nocolon SIP/2.0",
        "INV ITE sip:bob@example.com SIP/2.0",
        "IN(VITE sip:bob@example.com SIP/2.0",
    ] {
        let bytes = invite_replacing(REQUEST_LINE, Some(line));
        assert_kind(&bytes, ErrorKind::BadStartLine);
    }
}

#[test]
fn bad_status_lines() {
    for line in [
        "SIP/2.0 99 Too low",
        "SIP/2.0 700 Too high",
        "SIP/2.0 2000 Too long",
        "SIP/2.0 2x0 Letters",
        "SIP/2.0 200",
    ] {
        let bytes = message(&[line, VIA, FROM, TO, CALL_ID, CSEQ]);
        assert_kind(&bytes, ErrorKind::BadStartLine);
    }
}

#[test]
fn unsupported_version_gets_505() {
    let bytes = invite_replacing(REQUEST_LINE, Some("INVITE sip:bob@example.com SIP/7.0"));
    let error = refuse(&bytes);
    assert_eq!(error.kind, ErrorKind::UnsupportedVersion);
    assert!(error.top_via_ok);
    assert_eq!(error.reply(Framing::Datagram), Reply::VersionNotSupported);
}

#[test]
fn unsupported_version_with_no_via_cannot_get_a_reply() {
    let bytes = message(&[
        "INVITE sip:bob@example.com SIP/7.0",
        FROM,
        TO,
        CALL_ID,
        CSEQ,
    ]);
    assert_eq!(refuse(&bytes).reply(Framing::Datagram), Reply::Drop);
}

#[test]
fn response_with_an_unsupported_version_is_dropped() {
    let bytes = message(&["SIP/7.0 200 OK", VIA, FROM, TO, CALL_ID, CSEQ]);
    let error = refuse(&bytes);
    assert_eq!(error.kind, ErrorKind::UnsupportedVersion);
    assert_eq!(error.reply(Framing::Datagram), Reply::Drop);
}

#[test]
fn missing_required_headers() {
    for (line, kind) in [
        (VIA, ErrorKind::MissingVia),
        (FROM, ErrorKind::MissingFrom),
        (TO, ErrorKind::MissingTo),
        (CALL_ID, ErrorKind::MissingCallId),
        (CSEQ, ErrorKind::MissingCSeq),
    ] {
        assert_kind(&invite_replacing(line, None), kind);
    }
}

#[test]
fn no_via_means_no_reply_is_possible() {
    let error = refuse(&invite_replacing(VIA, None));
    assert!(!error.top_via_ok);
    assert_eq!(error.reply(Framing::Datagram), Reply::Drop);
}

#[test]
fn other_missing_header_with_a_good_via_gets_400() {
    let error = refuse(&invite_replacing(CALL_ID, None));
    assert!(error.top_via_ok);
    assert!(error.is_request);
    assert_eq!(error.reply(Framing::Datagram), Reply::BadRequest);
}

#[test]
fn broken_response_never_gets_a_reply() {
    let bytes = message(&["SIP/2.0 200 OK", VIA, FROM, TO, CSEQ]);
    let error = refuse(&bytes);
    assert_eq!(error.kind, ErrorKind::MissingCallId);
    assert_eq!(error.reply(Framing::Datagram), Reply::Drop);
}

#[test]
fn bad_via_values() {
    for via in [
        "Via: SIP/1.0/UDP a.example.com;branch=z9hG4bK1",
        "Via: HTTP/2.0/UDP a.example.com;branch=z9hG4bK1",
        "Via: SIP/2.0/UDP",
        "Via: SIP/2.0/UDP ;branch=z9hG4bK1",
        "Via: SIP/2.0/UDP a.example.com:notaport;branch=z9hG4bK1",
        "Via: SIP/2.0/UDP a.example.com:70000;branch=z9hG4bK1",
        "Via: SIP/2.0/UDP [2001:db8::1;branch=z9hG4bK1",
        "Via: SIP/2.0/UDP a.example.com;branch=",
        "Via: SIP/2.0/UDP a.example.com;rport=notaport",
    ] {
        let bytes = invite_replacing(VIA, Some(via));
        assert_kind(&bytes, ErrorKind::BadVia);
    }
}

#[test]
fn bad_from_and_to() {
    for (old, new, kind) in [
        (
            FROM,
            "From: \"unterminated <sip:a@example.com>",
            ErrorKind::BadFrom,
        ),
        (FROM, "From: <sip:a@example.com;tag=x", ErrorKind::BadFrom),
        (FROM, "From: <sip:a@example.com>;tag=", ErrorKind::BadFrom),
        (TO, "To: <sip:a@example.com>;tag=bad tag", ErrorKind::BadTo),
    ] {
        assert_kind(&invite_replacing(old, Some(new)), kind);
    }
}

#[test]
fn bad_call_id() {
    for value in ["Call-ID:", "Call-ID: two words"] {
        assert_kind(
            &invite_replacing(CALL_ID, Some(value)),
            ErrorKind::BadCallId,
        );
    }
}

#[test]
fn bad_cseq() {
    for value in [
        "CSeq: INVITE",
        "CSeq: 1",
        "CSeq: x INVITE",
        "CSeq: -1 INVITE",
        "CSeq: 2147483648 INVITE",
        "CSeq: 99999999999999999999999 INVITE",
        "CSeq: 1 INVITE extra",
    ] {
        assert_kind(&invite_replacing(CSEQ, Some(value)), ErrorKind::BadCSeq);
    }
}

#[test]
fn cseq_method_must_match_the_request() {
    assert_kind(
        &invite_replacing(CSEQ, Some("CSeq: 1 BYE")),
        ErrorKind::BadCSeq,
    );
}

#[test]
fn bad_max_forwards() {
    for value in [
        "Max-Forwards: 256",
        "Max-Forwards: -1",
        "Max-Forwards: many",
    ] {
        assert_kind(&invite_with(&[value]), ErrorKind::BadMaxForwards);
    }
}

#[test]
fn bad_content_length() {
    for value in ["Content-Length: -1", "Content-Length: ten"] {
        assert_kind(&invite_with(&[value]), ErrorKind::BadContentLength);
    }
}

#[test]
fn conflicting_content_length_is_refused() {
    // Two different lengths are how messages get smuggled past a proxy.
    assert_kind(
        &invite_with(&["Content-Length: 0", "Content-Length: 5"]),
        ErrorKind::BadContentLength,
    );
}

#[test]
fn body_shorter_than_content_length() {
    let mut bytes = invite_with(&["Content-Length: 100"]);
    bytes.extend_from_slice(b"short");
    assert_kind(&bytes, ErrorKind::BodyShorterThanContentLength);
}

#[test]
fn duplicate_single_value_headers() {
    for extra in [FROM, TO, CALL_ID, CSEQ, "Max-Forwards: 1"] {
        let bytes = if extra.starts_with("Max") {
            invite_with(&["Max-Forwards: 1", extra])
        } else {
            invite_with(&[extra])
        };
        assert_kind(&bytes, ErrorKind::DuplicateHeader);
    }
}

#[test]
fn malformed_header_lines() {
    for bytes in [
        b"INVITE sip:b@example.com SIP/2.0\r\nNoColonHere\r\n\r\n".to_vec(),
        b"INVITE sip:b@example.com SIP/2.0\r\n: novalue\r\n\r\n".to_vec(),
        b"INVITE sip:b@example.com SIP/2.0\r\nBad Name: value\r\n\r\n".to_vec(),
        b"INVITE sip:b@example.com SIP/2.0\r\n folded: first\r\n\r\n".to_vec(),
        b"INVITE sip:b@example.com SIP/2.0\r\nBareLF: value\n\r\n".to_vec(),
    ] {
        assert_kind(&bytes, ErrorKind::BadHeader);
    }
}

#[test]
fn headers_with_no_blank_line() {
    let mut bytes = invite_with(&[]);
    bytes.truncate(bytes.len() - 2);
    assert_kind(&bytes, ErrorKind::UnterminatedHeaders);
}

#[test]
fn limits_are_enforced() {
    // Each limit is tested alone, so that a normal message passes the others.
    let refused = |limits: Limits, bytes: Vec<u8>| {
        parse_datagram(&bytes, &limits)
            .err()
            .map(|error| error.kind)
    };
    let defaults = Limits::default();

    assert_eq!(
        refused(
            Limits {
                max_headers: 7,
                ..defaults
            },
            invite_with(&["A: 1", "B: 2", "C: 3"])
        ),
        Some(ErrorKind::TooManyHeaders)
    );
    assert_eq!(
        refused(
            Limits {
                max_uri: 10,
                ..defaults
            },
            invite_with(&[])
        ),
        Some(ErrorKind::UriTooLong)
    );
    assert_eq!(
        refused(
            Limits {
                max_call_id: 8,
                ..defaults
            },
            invite_with(&[])
        ),
        Some(ErrorKind::CallIdTooLong)
    );
    let long = format!("X-Long: {}", "x".repeat(100));
    assert_eq!(
        refused(
            Limits {
                max_header_line: 90,
                ..defaults
            },
            invite_with(&[&long])
        ),
        Some(ErrorKind::HeaderLineTooLong)
    );
    assert_eq!(
        refused(
            Limits { max_via_values: 2, ..defaults },
            invite_with(&[
                "Via: SIP/2.0/UDP a.example.com;branch=z9hG4bK2, SIP/2.0/UDP b.example.com;branch=z9hG4bK3",
            ])
        ),
        Some(ErrorKind::TooManyVia)
    );
    assert_eq!(
        refused(
            Limits {
                max_route_values: 1,
                ..defaults
            },
            invite_with(&["Route: <sip:a.example.com>, <sip:b.example.com>"])
        ),
        Some(ErrorKind::TooManyRoute)
    );
    let mut large_body = invite_with(&[]);
    large_body.extend_from_slice(b"12345");
    assert_eq!(
        refused(
            Limits {
                max_body: 4,
                ..defaults
            },
            large_body
        ),
        Some(ErrorKind::BodyTooLarge)
    );
}

#[test]
fn too_many_headers_at_the_default_limit() {
    let lines: Vec<String> = (0..200).map(|index| format!("X-{index}: v")).collect();
    let extra: Vec<&str> = lines.iter().map(String::as_str).collect();
    let limits = Limits {
        max_header_line: 8192,
        ..Limits::default()
    };
    let bytes = invite_with(&extra);
    assert_eq!(
        parse_datagram(&bytes, &limits).err().map(|e| e.kind),
        Some(ErrorKind::TooManyHeaders)
    );
}

#[test]
fn oversized_datagram_with_a_good_via_gets_513() {
    let mut bytes = invite_with(&[]);
    bytes.resize(Limits::default().max_datagram + 1, b'x');
    let error = refuse(&bytes);
    assert_eq!(error.kind, ErrorKind::TooLarge);
    assert_eq!(error.reply(Framing::Datagram), Reply::MessageTooLarge);
}

#[test]
fn oversized_datagram_with_no_via_is_dropped() {
    let bytes = vec![b'x'; Limits::default().max_datagram + 1];
    let error = refuse(&bytes);
    assert_eq!(error.kind, ErrorKind::TooLarge);
    assert_eq!(error.reply(Framing::Datagram), Reply::Drop);
}

/// Header order changes nothing: a broken header before the top Via is
/// still refused for what it is, and the Via after it is still read, so
/// the refusal can be answered (RFC 4475 3.1.2.6).
#[test]
fn a_broken_header_before_the_via_still_lets_the_via_be_read() {
    let broken = b"INVITE sip:user@example.com SIP/2.0\r\n\
To: \"Mr. J. User <sip:j.user@example.com>\r\n\
i: x@example.com\r\ni: y@example.com\r\n\
Via: SIP/2.0/UDP 192.0.2.59:5050;branch=z9hG4bKk1\r\n\
From: <sip:a@example.com>;tag=fa\r\nCall-ID: z\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\n\
Content-Length: 0\r\n\r\n";
    let error = refuse(broken);
    assert_eq!((error.kind, error.top_via_ok), (ErrorKind::BadTo, true));
    assert_eq!(error.reply(Framing::Datagram), Reply::BadRequest);
    // With no Via anywhere, still no reply.
    let no_via = b"OPTIONS sip:u@example.com SIP/2.0\r\nTo: \"open\r\nContent-Length: 0\r\n\r\n";
    let error = refuse(no_via);
    assert_eq!((error.kind, error.top_via_ok), (ErrorKind::BadTo, false));
}

/// A request may pass 70 hops, as Max-Forwards allows, so 70 Via values
/// are read and 71 are too many (RFC 4475 3.1.1.7 has 30).
#[test]
fn seventy_via_values_are_read_and_seventy_one_are_too_many() {
    let message = |vias: usize| {
        let mut text = String::from("OPTIONS sip:u@example.com SIP/2.0\r\n");
        for n in 0..vias {
            text.push_str(&format!(
                "Via: SIP/2.0/UDP h{n}.example.com;branch=z9hG4bK{n}\r\n"
            ));
        }
        text.push_str(
            "From: <sip:a@example.com>;tag=a\r\nTo: <sip:u@example.com>\r\nCall-ID: v\r\n\
CSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n",
        );
        text.into_bytes()
    };
    assert!(parse_datagram(&message(70), &Limits::default()).is_ok());
    assert_eq!(refuse(&message(71)).kind, ErrorKind::TooManyVia);
}
