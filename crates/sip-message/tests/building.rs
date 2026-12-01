//! Message building, list values and URIs in name-addr values.

use sip_message::{
    error_response, list_values, parse_datagram, uri_of, HeaderId, Limits, RPort, Writer,
};
use std::net::SocketAddr;

fn source() -> SocketAddr {
    "203.0.113.7:61000".parse().unwrap()
}

const INVITE: &str = "INVITE sip:b@example.com SIP/2.0\r\n\
    Via: SIP/2.0/UDP proxy.example.com;branch=z9hG4bKp1\r\n\
    v: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKa1\r\n\
    f: \"Alice, A.\" <sip:a@example.com>;tag=fa\r\n\
    t: <sip:b@example.com>\r\n\
    i: call-1\r\n\
    CSeq: 7 INVITE\r\n\
    Record-Route: <sip:p1.example.com;lr>, <sip:p2.example.com;lr>\r\n\
    Record-Route: <sip:p3.example.com;lr>\r\n\
    Contact: <sip:a@192.0.2.1:5060;transport=udp>\r\n\
    Content-Length: 0\r\n\r\n";

#[test]
fn response_copies_request_headers_and_adds_the_to_tag() {
    let request = parse_datagram(INVITE.as_bytes(), &Limits::default()).unwrap();
    let mut writer = Writer::response_to(&request, source(), 180, b"Ringing", Some(b"tb"));
    writer.copy(&request, HeaderId::RecordRoute);
    let bytes = writer.finish(b"");
    let text = String::from_utf8(bytes.clone()).unwrap();

    assert!(text.starts_with("SIP/2.0 180 Ringing\r\n"));
    // Every Via, in order, under its full name.
    let via_first = text
        .find("Via: SIP/2.0/UDP proxy.example.com;branch=z9hG4bKp1;received=203.0.113.7\r\n")
        .unwrap();
    // Only the top Via is the sender's.
    let via_second = text
        .find("Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKa1\r\n")
        .unwrap();
    assert!(via_first < via_second);
    assert!(text.contains("From: \"Alice, A.\" <sip:a@example.com>;tag=fa\r\n"));
    assert!(text.contains("To: <sip:b@example.com>;tag=tb\r\n"));
    assert!(text.contains("Call-ID: call-1\r\n"));
    assert!(text.contains("CSeq: 7 INVITE\r\n"));
    assert_eq!(text.matches("Record-Route: ").count(), 2);
    assert!(text.ends_with("Content-Length: 0\r\n\r\n"));

    // What we build, we can parse.
    let response = parse_datagram(&bytes, &Limits::default()).unwrap();
    assert_eq!(response.to_tag, Some(&b"tb"[..]));
    assert_eq!(response.from_tag, Some(&b"fa"[..]));
    assert_eq!(response.header_values(HeaderId::RecordRoute).count(), 3);
}

#[test]
fn response_keeps_an_existing_to_tag() {
    let text = INVITE.replace("t: <sip:b@example.com>", "t: <sip:b@example.com>;tag=old");
    let request = parse_datagram(text.as_bytes(), &Limits::default()).unwrap();
    let bytes = Writer::response_to(&request, source(), 200, b"OK", Some(b"new")).finish(b"");
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.contains("To: <sip:b@example.com>;tag=old\r\n"));
    assert!(!text.contains("new"));
}

#[test]
fn request_with_body_has_the_right_length() {
    let mut writer = Writer::request(b"INFO", b"sip:b@example.com");
    writer
        .header("Via", b"SIP/2.0/UDP 192.0.2.1;branch=z9hG4bKx")
        .header("From", b"<sip:a@example.com>;tag=1")
        .header("To", b"<sip:b@example.com>;tag=2")
        .header("Call-ID", b"c")
        .header("CSeq", b"2 INFO")
        .header("Content-Type", b"text/plain");
    let bytes = writer.finish(b"hello");
    let message = parse_datagram(&bytes, &Limits::default()).unwrap();
    assert_eq!(message.body, b"hello");
    assert_eq!(message.content_length, Some(5));
}

#[test]
fn list_values_split_only_outside_quotes_and_brackets() {
    let values: Vec<&[u8]> =
        list_values(b" \"A, B\" <sip:a@x;p=1,2>;q=1 , <sip:b@y> ,, sip:c@z ").collect();
    assert_eq!(
        values,
        vec![
            &b"\"A, B\" <sip:a@x;p=1,2>;q=1"[..],
            &b"<sip:b@y>"[..],
            &b"sip:c@z"[..],
        ]
    );
}

#[test]
fn uri_of_handles_both_forms() {
    assert_eq!(
        uri_of(b"\"Bob <boss>\" <sip:b@example.com;lr>;tag=1"),
        Some(&b"sip:b@example.com;lr"[..])
    );
    // In the addr-spec form, ";tag" belongs to the header, not the URI.
    assert_eq!(
        uri_of(b"sip:b@example.com;tag=1"),
        Some(&b"sip:b@example.com"[..])
    );
    assert_eq!(uri_of(b"  "), None);
    assert_eq!(uri_of(b"<sip:unterminated"), None);
}

/// The top Via of a response says where the request came from: `received`
/// always (RFC 3261 18.2.1), and `rport` with the port if
/// the sender asked for it (RFC 3581 4). What the sender put there itself is
/// replaced; every other parameter and every other Via stays as it was.
#[test]
fn the_top_via_of_a_response_gets_received_and_rport() {
    let cases = [
        (
            "Via: SIP/2.0/UDP 10.0.0.1:5060;rport;branch=z9hG4bKr\r\n",
            "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKr;received=203.0.113.7;rport=61000\r\n",
        ),
        // Values the sender wrote itself are not trusted.
        (
            "Via: SIP/2.0/UDP 10.0.0.1;branch=z9hG4bKr;received=1.2.3.4;rport=9\r\n",
            "Via: SIP/2.0/UDP 10.0.0.1;branch=z9hG4bKr;received=203.0.113.7;rport=61000\r\n",
        ),
        // Two values on one line: only the first is the sender's. A quoted
        // parameter may hold a comma or a semicolon.
        (
            "Via: SIP/2.0/UDP a.example;branch=z9hG4bKq;x=\"p;q,r\" , SIP/2.0/UDP b.example;branch=z9hG4bKb;rport\r\n",
            "Via: SIP/2.0/UDP a.example;branch=z9hG4bKq;x=\"p;q,r\";received=203.0.113.7 , SIP/2.0/UDP b.example;branch=z9hG4bKb;rport\r\n",
        ),
    ];
    for (via, expected) in cases {
        let text = INVITE.replace(
            "Via: SIP/2.0/UDP proxy.example.com;branch=z9hG4bKp1\r\n",
            via,
        );
        let request = parse_datagram(text.as_bytes(), &Limits::default()).unwrap();
        let bytes = Writer::response_to(&request, source(), 100, b"Trying", None).finish(b"");
        let response = String::from_utf8(bytes.clone()).unwrap();
        assert!(response.contains(expected), "{response}");
        let parsed = parse_datagram(&bytes, &Limits::default()).unwrap();
        assert_eq!(parsed.top_via.received, Some(&b"203.0.113.7"[..]));
    }

    // IPv6 is written without brackets (RFC 3261 25.1 `received`); an IPv4
    // peer seen on an IPv6 socket is written as IPv4.
    let text = INVITE.replace(
        "Via: SIP/2.0/UDP proxy.example.com;branch=z9hG4bKp1\r\n",
        "Via: SIP/2.0/UDP [2001:db8::1];branch=z9hG4bK6;rport\r\n",
    );
    let request = parse_datagram(text.as_bytes(), &Limits::default()).unwrap();
    for (source, expected) in [
        ("[2001:db8::9]:5062", "received=2001:db8::9;rport=5062\r\n"),
        (
            "[::ffff:198.51.100.4]:5070",
            "received=198.51.100.4;rport=5070\r\n",
        ),
    ] {
        let bytes = Writer::response_to(&request, source.parse().unwrap(), 100, b"Trying", None)
            .finish(b"");
        let response = String::from_utf8(bytes.clone()).unwrap();
        assert!(response.contains(expected), "{response}");
        let parsed = parse_datagram(&bytes, &Limits::default()).unwrap();
        assert!(matches!(parsed.top_via.rport, RPort::Value(_)));
    }
}

/// A request the parser refused still gets its answer addressed: the
/// lines that name the transaction are copied as they came, folded lines
/// too, in their order, and the To gets our tag. Nothing else is copied.
#[test]
fn an_error_response_copies_what_names_the_request_as_it_came() {
    let refused = b"INVITE sip:b@example.com SIP/2.0\r\n\
To: \"Mr. J. User <sip:j.user@example.com>\r\n\
v: SIP/2.0/UDP 192.0.2.59:5050;branch=z9hG4bKk1,\r\n SIP/2.0/UDP 192.0.2.60;branch=z9hG4bKk2\r\n\
Max-Forwards: 70\r\n\
i: refused.1@example.com\r\n\
CSeq: 8 INVITE\r\n\
f: <sip:a@example.com>;tag=fa\r\n\
Contact: <sip:a@192.0.2.59>\r\n\
Content-Length: 0\r\n\r\n";
    let bytes = error_response(refused, 400, b"Bad Request", b"ours").unwrap();
    assert_eq!(
        String::from_utf8(bytes).unwrap(),
        "SIP/2.0 400 Bad Request\r\n\
To: \"Mr. J. User <sip:j.user@example.com>;tag=ours\r\n\
v: SIP/2.0/UDP 192.0.2.59:5050;branch=z9hG4bKk1,\r\n SIP/2.0/UDP 192.0.2.60;branch=z9hG4bKk2\r\n\
i: refused.1@example.com\r\n\
CSeq: 8 INVITE\r\n\
f: <sip:a@example.com>;tag=fa\r\n\
Content-Length: 0\r\n\r\n"
    );
    // A To with its tag keeps it; a message with no header lines at all
    // gets no response.
    let tagged = b"OPTIONS sip:b@example.com SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bKx\r\n\
To: <sip:b@example.com>;tag=theirs\r\nContent-Length: five\r\n\r\n";
    let text =
        String::from_utf8(error_response(tagged, 400, b"Bad Request", b"ours").unwrap()).unwrap();
    assert!(
        text.contains("To: <sip:b@example.com>;tag=theirs\r\n"),
        "{text}"
    );
    assert!(error_response(b"garbage", 400, b"Bad Request", b"ours").is_none());
}
