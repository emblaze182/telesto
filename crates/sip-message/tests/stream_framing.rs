//! Reading messages from a byte stream, as arrives from TCP or the proxy.

mod common;

use common::*;
use sip_message::{parse_stream, ErrorKind, Framing, Limits, Reply, StreamItem};

fn with_body(body: &str) -> Vec<u8> {
    let length = format!("Content-Length: {}", body.len());
    let mut bytes = invite_with(&[&length]);
    bytes.extend_from_slice(body.as_bytes());
    bytes
}

#[test]
fn reads_one_complete_message() {
    let bytes = with_body("hello");
    match parse_stream(&bytes, &Limits::default()).unwrap() {
        StreamItem::Message { message, consumed } => {
            assert_eq!(message.body, b"hello");
            assert_eq!(consumed, bytes.len());
        }
        _ => panic!("expected a message"),
    }
}

#[test]
fn reports_incomplete_at_every_split_point() {
    let bytes = with_body("hello");
    for split in 1..bytes.len() {
        match parse_stream(&bytes[..split], &Limits::default()) {
            Ok(StreamItem::Incomplete) => {}
            _ => panic!("split at {split} was not incomplete"),
        }
    }
}

#[test]
fn reads_messages_one_after_another() {
    let mut bytes = with_body("first");
    bytes.extend_from_slice(&with_body("second"));
    let limits = Limits::default();

    let mut position = 0;
    let mut bodies: Vec<Vec<u8>> = vec![];
    while position < bytes.len() {
        match parse_stream(&bytes[position..], &limits).unwrap() {
            StreamItem::Message { message, consumed } => {
                bodies.push(message.body.to_vec());
                position += consumed;
            }
            _ => panic!("expected a message"),
        }
    }
    assert_eq!(bodies, vec![b"first".to_vec(), b"second".to_vec()]);
}

#[test]
fn recognizes_keepalives() {
    let limits = Limits::default();
    assert!(matches!(
        parse_stream(b"\r\n\r\n", &limits),
        Ok(StreamItem::KeepAlivePing { consumed: 4 })
    ));
    assert!(matches!(
        parse_stream(b"\r\n", &limits),
        Ok(StreamItem::KeepAlivePong { consumed: 2 })
    ));
}

#[test]
fn content_length_is_required_on_a_stream() {
    let bytes = invite_with(&[]);
    let error = parse_stream(&bytes, &Limits::default()).err().unwrap();
    assert_eq!(error.kind, ErrorKind::MissingContentLength);
    assert_eq!(error.reply(Framing::Stream), Reply::CloseConnection);
}

#[test]
fn endless_headers_close_the_connection() {
    let limits = Limits::default();
    let bytes = vec![b'x'; limits.max_stream_message + 1];
    let error = parse_stream(&bytes, &limits).err().unwrap();
    assert_eq!(error.kind, ErrorKind::TooLarge);
    assert_eq!(error.reply(Framing::Stream), Reply::CloseConnection);
}

#[test]
fn huge_content_length_is_refused_without_waiting_for_it() {
    let bytes = invite_with(&["Content-Length: 10000000"]);
    let error = parse_stream(&bytes, &Limits::default()).err().unwrap();
    assert_eq!(error.kind, ErrorKind::BodyTooLarge);
    assert_eq!(error.reply(Framing::Stream), Reply::CloseConnection);
}

#[test]
fn a_bad_header_on_a_stream_can_get_400_and_stay_open() {
    let bytes = invite_replacing(CSEQ, Some("CSeq: broken"));
    let error = parse_stream(&bytes, &Limits::default()).err().unwrap();
    assert_eq!(error.kind, ErrorKind::BadCSeq);
    assert_eq!(error.reply(Framing::Stream), Reply::BadRequest);
}

/// A bad header in a message whose length is still known: the message is
/// refused and skipped, and the next one on the stream is read.
#[test]
fn a_refused_message_with_a_length_is_skipped() {
    let mut first = invite_replacing(CSEQ, Some("CSeq: broken"));
    // Into the head, before its blank line.
    let at = first.len() - 2;
    first.splice(at..at, b"l: 4\r\n".iter().copied());
    first.extend_from_slice(b"body");
    let mut bytes = first.clone();
    bytes.extend_from_slice(&with_body("next"));
    let limits = Limits::default();
    match parse_stream(&bytes, &limits).unwrap() {
        StreamItem::Refused { error, consumed } => {
            assert_eq!(error.kind, ErrorKind::BadCSeq);
            assert_eq!(error.reply(Framing::Stream), Reply::BadRequest);
            assert_eq!(consumed, first.len());
        }
        _ => panic!("expected a refused message"),
    }
    match parse_stream(&bytes[first.len()..], &limits).unwrap() {
        StreamItem::Message { message, .. } => assert_eq!(message.body, b"next"),
        _ => panic!("expected the next message"),
    }
    // Until all of its body is here, it waits like any other.
    assert!(matches!(
        parse_stream(&first[..first.len() - 1], &limits),
        Ok(StreamItem::Incomplete)
    ));
}

/// Two Content-Length values that differ: the framing cannot be trusted.
#[test]
fn a_refused_message_with_two_lengths_is_not_skipped() {
    let mut bytes = invite_replacing(CSEQ, Some("CSeq: broken"));
    let at = bytes.len() - 2;
    bytes.splice(at..at, b"Content-Length: 0\r\nl: 4\r\n".iter().copied());
    bytes.extend_from_slice(b"body");
    assert!(parse_stream(&bytes, &Limits::default()).is_err());
}
