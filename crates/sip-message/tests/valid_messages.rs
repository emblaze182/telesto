//! Messages the parser must accept, and what it must read from them.

mod common;

use common::*;
use sip_message::{parse_datagram, HeaderId, Limits, RPort, StartLine};

fn limits() -> Limits {
    Limits::default()
}

#[test]
fn reads_a_realistic_invite() {
    let bytes = realistic_invite();
    let message = parse_datagram(&bytes, &limits()).unwrap();

    assert_eq!(
        message.start_line,
        StartLine::Request {
            method: b"INVITE",
            uri: b"sip:bob@example.com"
        }
    );
    assert_eq!(message.top_via.host, b"192.0.2.1");
    assert_eq!(message.top_via.port, Some(5060));
    assert_eq!(message.top_via.transport, b"UDP");
    assert_eq!(message.top_via.branch, Some(&b"z9hG4bKproxy1"[..]));
    assert_eq!(message.from_tag, Some(&b"from1"[..]));
    assert_eq!(message.to_tag, None);
    assert_eq!(message.call_id, b"call-1@192.0.2.10");
    assert_eq!(message.cseq.number, 1);
    assert_eq!(message.cseq.method, b"INVITE");
    assert_eq!(message.max_forwards, Some(69));
    assert!(message.body.starts_with(b"v=0"));
    assert_eq!(message.body.len(), message.content_length.unwrap());
}

#[test]
fn reads_a_response() {
    let bytes = message(&[
        "SIP/2.0 200 OK",
        VIA,
        FROM,
        "To: <sip:bob@example.com>;tag=to9",
        CALL_ID,
        CSEQ,
    ]);
    let parsed = parse_datagram(&bytes, &limits()).unwrap();
    assert_eq!(
        parsed.start_line,
        StartLine::Response {
            code: 200,
            reason: b"OK"
        }
    );
    assert_eq!(parsed.to_tag, Some(&b"to9"[..]));
    assert!(!parsed.is_request());
}

#[test]
fn accepts_an_empty_reason_phrase() {
    let bytes = message(&["SIP/2.0 180 ", VIA, FROM, TO, CALL_ID, CSEQ]);
    let parsed = parse_datagram(&bytes, &limits()).unwrap();
    assert_eq!(
        parsed.start_line,
        StartLine::Response {
            code: 180,
            reason: b""
        }
    );
}

#[test]
fn accepts_compact_header_names_in_any_case() {
    let bytes = message(&[
        REQUEST_LINE,
        "v: SIP/2.0/TCP host.example.com;branch=z9hG4bKcompact",
        "f: <sip:a@example.com>;tag=f1",
        "T: <sip:b@example.com>",
        "i: compact-id",
        "cSeQ: 7 INVITE",
        "L: 0",
    ]);
    let parsed = parse_datagram(&bytes, &limits()).unwrap();
    assert_eq!(parsed.top_via.host, b"host.example.com");
    assert_eq!(parsed.top_via.port, None);
    assert_eq!(parsed.call_id, b"compact-id");
    assert_eq!(parsed.cseq.number, 7);
    assert_eq!(parsed.content_length, Some(0));
}

#[test]
fn accepts_folded_headers() {
    let bytes = message(&[
        REQUEST_LINE,
        VIA,
        "From: \"Alice\"\r\n  <sip:alice@example.com>\r\n\t;tag=folded",
        TO,
        CALL_ID,
        "CSeq:\r\n 1\r\n INVITE",
    ]);
    let parsed = parse_datagram(&bytes, &limits()).unwrap();
    assert_eq!(parsed.from_tag, Some(&b"folded"[..]));
    assert_eq!(parsed.cseq.number, 1);
    assert_eq!(parsed.cseq.method, b"INVITE");
}

#[test]
fn ignores_blank_lines_before_the_start_line() {
    let mut bytes = b"\r\n\r\n".to_vec();
    bytes.extend_from_slice(&invite_with(&[]));
    assert!(parse_datagram(&bytes, &limits()).is_ok());
}

#[test]
fn tag_inside_a_quote_or_uri_is_not_the_tag() {
    let bytes = invite_replacing(
        FROM,
        Some("From: \"a;tag=fake\" <sip:a@example.com;tag=alsofake>;tag=real"),
    );
    let parsed = parse_datagram(&bytes, &limits()).unwrap();
    assert_eq!(parsed.from_tag, Some(&b"real"[..]));
}

#[test]
fn addr_spec_form_takes_tag_as_a_header_parameter() {
    let bytes = invite_replacing(TO, Some("To: sip:bob@example.com;tag=plain"));
    let parsed = parse_datagram(&bytes, &limits()).unwrap();
    assert_eq!(parsed.to_tag, Some(&b"plain"[..]));
}

#[test]
fn tag_name_is_case_insensitive() {
    let bytes = invite_replacing(TO, Some("To: <sip:bob@example.com>;TAG=upper"));
    let parsed = parse_datagram(&bytes, &limits()).unwrap();
    assert_eq!(parsed.to_tag, Some(&b"upper"[..]));
}

#[test]
fn reads_rport_forms() {
    let parsed_rport = |via: &str| {
        let bytes = invite_replacing(VIA, Some(via));
        parse_datagram(&bytes, &limits()).unwrap().top_via.rport
    };
    assert_eq!(
        parsed_rport("Via: SIP/2.0/UDP a.example.com;branch=z9hG4bK1"),
        RPort::Absent
    );
    assert_eq!(
        parsed_rport("Via: SIP/2.0/UDP a.example.com;branch=z9hG4bK1;rport"),
        RPort::Requested
    );
    assert_eq!(
        parsed_rport("Via: SIP/2.0/UDP a.example.com;rport=9988;branch=z9hG4bK1"),
        RPort::Value(9988)
    );
}

#[test]
fn reads_ipv6_hosts() {
    let bytes = invite_replacing(
        VIA,
        Some("Via: SIP/2.0/UDP [2001:db8::1]:5062;branch=z9hG4bK6;received=[2001:db8::2]"),
    );
    let parsed = parse_datagram(&bytes, &limits()).unwrap();
    assert_eq!(parsed.top_via.host, b"[2001:db8::1]");
    assert_eq!(parsed.top_via.port, Some(5062));
    assert_eq!(parsed.top_via.received, Some(&b"[2001:db8::2]"[..]));
}

#[test]
fn accepts_whitespace_inside_via() {
    let bytes = invite_replacing(
        VIA,
        Some("Via: SIP / 2.0 / UDP  first.example.com:4000 ;branch=z9hG4bKspace"),
    );
    let parsed = parse_datagram(&bytes, &limits()).unwrap();
    assert_eq!(parsed.top_via.host, b"first.example.com");
    assert_eq!(parsed.top_via.port, Some(4000));
    assert_eq!(parsed.top_via.branch, Some(&b"z9hG4bKspace"[..]));
}

#[test]
fn takes_the_first_of_several_via_values() {
    let bytes = invite_replacing(
        VIA,
        Some("Via: SIP/2.0/UDP one.example.com;branch=z9hG4bK1, SIP/2.0/UDP two.example.com;branch=z9hG4bK2"),
    );
    let parsed = parse_datagram(&bytes, &limits()).unwrap();
    assert_eq!(parsed.top_via.host, b"one.example.com");
}

#[test]
fn reads_the_first_route_value() {
    let bytes = invite_with(&[
        "Route: <sip:first.example.com;lr>, <sip:second.example.com;lr>",
        "Route: <sip:third.example.com;lr>",
    ]);
    let parsed = parse_datagram(&bytes, &limits()).unwrap();
    assert_eq!(parsed.top_route, Some(&b"<sip:first.example.com;lr>"[..]));
}

#[test]
fn finds_other_headers_on_demand() {
    let bytes = realistic_invite();
    let parsed = parse_datagram(&bytes, &limits()).unwrap();

    let contact = parsed.header(HeaderId::Contact).unwrap();
    assert_eq!(contact.value, b"<sip:alice@192.0.2.10:5060>");
    let agent = parsed.header_named(b"user-agent").unwrap();
    assert_eq!(agent.value, b"telesto-test/1.0");
    assert!(parsed.header_named(b"X-Not-There").is_none());
    assert_eq!(parsed.headers().count(), parsed.header_count());
}

#[test]
fn compact_and_full_names_find_the_same_header() {
    let bytes = invite_with(&["m: <sip:alice@192.0.2.10>"]);
    let parsed = parse_datagram(&bytes, &limits()).unwrap();
    assert!(parsed.header_named(b"Contact").is_some());
    assert!(parsed.header(HeaderId::Contact).is_some());
}

#[test]
fn reads_a_header_parameter_on_demand() {
    let bytes = realistic_invite();
    let parsed = parse_datagram(&bytes, &limits()).unwrap();
    let via = parsed.header(HeaderId::Via).unwrap();
    assert_eq!(via.param(b"BRANCH"), Some(&b"z9hG4bKproxy1"[..]));
    assert_eq!(via.param(b"nothing"), None);
}

#[test]
fn body_runs_to_the_end_with_no_content_length() {
    let mut bytes = invite_with(&[]);
    bytes.extend_from_slice(b"body bytes");
    let parsed = parse_datagram(&bytes, &limits()).unwrap();
    assert_eq!(parsed.body, b"body bytes");
}

#[test]
fn extra_bytes_past_content_length_are_ignored() {
    let mut bytes = invite_with(&["Content-Length: 4"]);
    bytes.extend_from_slice(b"bodyEXTRA");
    let parsed = parse_datagram(&bytes, &limits()).unwrap();
    assert_eq!(parsed.body, b"body");
}

#[test]
fn accepts_unknown_methods_and_schemes() {
    let bytes = message(&[
        "NEWMETHOD tel:+15551234 SIP/2.0",
        VIA,
        FROM,
        TO,
        CALL_ID,
        "CSeq: 1 NEWMETHOD",
    ]);
    assert!(parse_datagram(&bytes, &limits()).is_ok());
}

#[test]
fn repeated_equal_content_length_is_accepted() {
    let bytes = invite_with(&["Content-Length: 0", "l: 0"]);
    assert_eq!(
        parse_datagram(&bytes, &limits()).unwrap().content_length,
        Some(0)
    );
}
