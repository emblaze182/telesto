//! Messages shared by the saved tests.
#![allow(dead_code)]

/// Builds a message from lines, adding CRLF after each and the blank line.
pub fn message(lines: &[&str]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for line in lines {
        bytes.extend_from_slice(line.as_bytes());
        bytes.extend_from_slice(b"\r\n");
    }
    bytes.extend_from_slice(b"\r\n");
    bytes
}

pub const VIA: &str = "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bKabc123;rport";
pub const FROM: &str = "From: \"Alice\" <sip:alice@example.com>;tag=from1";
pub const TO: &str = "To: <sip:bob@example.com>";
pub const CALL_ID: &str = "Call-ID: call-1@192.0.2.10";
pub const CSEQ: &str = "CSeq: 1 INVITE";
pub const REQUEST_LINE: &str = "INVITE sip:bob@example.com SIP/2.0";

/// A valid INVITE, with `extra` header lines added.
pub fn invite_with(extra: &[&str]) -> Vec<u8> {
    let mut lines = vec![REQUEST_LINE, VIA, FROM, TO, CALL_ID, CSEQ];
    lines.extend_from_slice(extra);
    message(&lines)
}

/// A valid INVITE with one header line replaced, or removed if `new` is None.
pub fn invite_replacing(old: &str, new: Option<&str>) -> Vec<u8> {
    let mut lines = vec![];
    for line in [REQUEST_LINE, VIA, FROM, TO, CALL_ID, CSEQ] {
        if line == old {
            lines.extend(new);
        } else {
            lines.push(line);
        }
    }
    message(&lines)
}

/// A realistic call setup with SDP, used to exercise the whole parser.
pub fn realistic_invite() -> Vec<u8> {
    let body = "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n\
                m=audio 40000 RTP/AVP 111 0 101\r\na=rtpmap:111 opus/48000/2\r\n\
                a=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/48000\r\n";
    let length = format!("Content-Length: {}", body.len());
    let mut bytes = message(&[
        REQUEST_LINE,
        "Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKproxy1",
        VIA,
        "Max-Forwards: 69",
        "Record-Route: <sip:192.0.2.1;lr>",
        FROM,
        TO,
        CALL_ID,
        CSEQ,
        "Contact: <sip:alice@192.0.2.10:5060>",
        "Allow: INVITE, ACK, CANCEL, BYE, OPTIONS, UPDATE",
        "Supported: timer, replaces",
        "User-Agent: telesto-test/1.0",
        "Content-Type: application/sdp",
        &length,
    ]);
    bytes.extend_from_slice(body.as_bytes());
    bytes
}
