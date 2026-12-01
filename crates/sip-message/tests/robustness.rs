//! The parser must never panic, whatever it is given. These tests are repeatable
//! because they use a fixed seed. Longer fuzzing can be added on top of them.

mod common;

use common::*;
use sip_message::{parse_datagram, parse_stream, Limits, StreamItem};

/// A small deterministic random number generator.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }
}

/// Reads everything the parser exposes, so lazy positions get used too.
fn use_all_of(bytes: &[u8], limits: &Limits) {
    if let Ok(message) = parse_datagram(bytes, limits) {
        for header in message.headers() {
            assert!(header.name.len() <= bytes.len());
            let _ = header.param(b"tag");
        }
    }
    if let Ok(StreamItem::Message { message, consumed }) = parse_stream(bytes, limits) {
        assert!(consumed <= bytes.len());
        assert_eq!(message.headers().count(), message.header_count());
    }
}

const INTERESTING: &[u8] = b"\r\n \t:;,<>\"\\=/@[]\x00\xff";

#[test]
fn mutated_messages_never_panic() {
    let limits = Limits::default();
    let original = realistic_invite();
    let mut random = XorShift(0x5EED_1234_ABCD_0001);

    for _ in 0..200_000 {
        let mut bytes = original.clone();
        for _ in 0..=random.below(8) {
            let at = random.below(bytes.len());
            match random.below(4) {
                0 => bytes[at] = INTERESTING[random.below(INTERESTING.len())],
                1 => bytes[at] = random.next() as u8,
                2 => {
                    bytes.remove(at);
                }
                _ => bytes.insert(at, INTERESTING[random.below(INTERESTING.len())]),
            }
            if bytes.is_empty() {
                bytes.push(b'x');
            }
        }
        use_all_of(&bytes, &limits);
    }
}

#[test]
fn random_bytes_never_panic() {
    let limits = Limits::default();
    let mut random = XorShift(0x5EED_1234_ABCD_0002);

    for _ in 0..200_000 {
        let length = random.below(256);
        let bytes: Vec<u8> = (0..length)
            .map(|_| {
                if random.below(2) == 0 {
                    INTERESTING[random.below(INTERESTING.len())]
                } else {
                    random.next() as u8
                }
            })
            .collect();
        use_all_of(&bytes, &limits);
    }
}

#[test]
fn every_truncation_never_panics() {
    let limits = Limits::default();
    let original = realistic_invite();
    for length in 0..=original.len() {
        use_all_of(&original[..length], &limits);
    }
}

#[test]
fn a_very_large_message_keeps_valid_positions() {
    let limits = Limits {
        max_datagram: usize::MAX,
        max_body: usize::MAX,
        max_header_line: usize::MAX,
        ..Limits::default()
    };
    let padding = "p".repeat(100_000);
    let long = format!("X-Pad: {padding}");
    let mut bytes = invite_with(&[&long, "X-After: found"]);
    bytes.resize(bytes.len() + 100_000, b'b');

    let message = parse_datagram(&bytes, &limits).unwrap();
    assert_eq!(message.header_named(b"X-After").unwrap().value, b"found");
    assert_eq!(message.body.len(), 100_000);
}
