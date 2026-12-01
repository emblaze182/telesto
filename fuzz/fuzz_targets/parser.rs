//! The SIP parser on any bytes: as a datagram and as a stream, every value
//! it reads lazily read too, and a refusal answered as the core would.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sip_message::{error_response, parse_datagram, parse_stream, Framing, Limits, StreamItem};

fuzz_target!(|data: &[u8]| {
    let limits = Limits::default();
    match parse_datagram(data, &limits) {
        Ok(message) => {
            for header in message.headers() {
                let _ = header.param(b"tag");
            }
            assert!(message.body.len() <= data.len());
        }
        Err(error) => {
            let _ = error.reply(Framing::Datagram);
            if let Some(response) = error_response(data, 400, b"Bad Request", b"t") {
                // A status line, whole header lines, and an end: what a
                // request without From or To lacks, its answer lacks too.
                assert!(response.starts_with(b"SIP/2.0 400 Bad Request\r\n"));
                assert!(response.ends_with(b"Content-Length: 0\r\n\r\n"));
                // One blank line, the last: no header line ended early.
                assert_eq!(response.windows(4).filter(|w| w == b"\r\n\r\n").count(), 1);
            }
        }
    }
    match parse_stream(data, &limits) {
        Ok(StreamItem::Message { consumed, .. }) => assert!(consumed <= data.len()),
        // Skipped whole: something, and no more than is there; and it can
        // be answered, as the core does.
        Ok(StreamItem::Refused { error, consumed }) => {
            assert!(consumed > 0 && consumed <= data.len());
            assert_ne!(
                error.reply(Framing::Stream),
                sip_message::Reply::CloseConnection
            );
            let _ = error_response(&data[..consumed], 400, b"Bad Request", b"t");
        }
        _ => {}
    }
});
