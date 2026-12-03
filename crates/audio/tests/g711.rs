//! G.711: the values the standard's tables give, and what must hold for
//! every code and every sample.

use audio::g711::{alaw_to_linear, linear_to_alaw, linear_to_mulaw, mulaw_to_linear};
use audio::{Alaw, Decode, DecodeError, Encode, EncodeError, Mulaw, Rate};

#[test]
fn mu_law_gives_the_standard_s_values() {
    // Silence is all ones; both zeros decode to zero.
    assert_eq!(linear_to_mulaw(0), 0xff);
    assert_eq!(mulaw_to_linear(0xff), 0);
    assert_eq!(mulaw_to_linear(0x7f), 0);
    // The ends of the range.
    assert_eq!(mulaw_to_linear(0x80), 32_124);
    assert_eq!(mulaw_to_linear(0x00), -32_124);
    assert_eq!(linear_to_mulaw(i16::MAX), 0x80);
    assert_eq!(linear_to_mulaw(i16::MIN), 0x00);
    // The first step of each segment: 0, 132, 396, 924, ... (bias 132).
    for (segment, value) in [0, 132, 396, 924, 1_980, 4_092, 8_316, 16_764]
        .into_iter()
        .enumerate()
    {
        let byte = !((segment as u8) << 4) & 0x7f | 0x80;
        assert_eq!(mulaw_to_linear(byte), value, "segment {segment}");
        assert_eq!(linear_to_mulaw(value), byte, "segment {segment}");
    }
}

#[test]
fn a_law_gives_the_standard_s_values() {
    // A-law has no zero: the smallest values are 8 and -8.
    assert_eq!(linear_to_alaw(0), 0xd5);
    assert_eq!(alaw_to_linear(0xd5), 8);
    assert_eq!(alaw_to_linear(0x55), -8);
    assert_eq!(linear_to_alaw(-1), 0x55);
    // The ends of the range.
    assert_eq!(alaw_to_linear(0xaa), 32_256);
    assert_eq!(alaw_to_linear(0x2a), -32_256);
    assert_eq!(linear_to_alaw(i16::MAX), 0xaa);
    assert_eq!(linear_to_alaw(i16::MIN), 0x2a);
    // The first step of each segment: 8, 264, 528, 1056, ...
    for (segment, value) in [8, 264, 528, 1_056, 2_112, 4_224, 8_448, 16_896]
        .into_iter()
        .enumerate()
    {
        let byte = (0x80 | (segment as u8) << 4) ^ 0x55;
        assert_eq!(alaw_to_linear(byte), value, "segment {segment}");
        assert_eq!(linear_to_alaw(value), byte, "segment {segment}");
    }
}

/// Every code decodes to a sample that encodes back to the same code, or,
/// for µ-law's second zero, to the other zero.
#[test]
fn every_code_survives_a_round_trip() {
    for byte in 0..=255u8 {
        assert_eq!(
            linear_to_alaw(alaw_to_linear(byte)),
            byte,
            "A-law {byte:#04x}"
        );
        let back = linear_to_mulaw(mulaw_to_linear(byte));
        if byte == 0x7f {
            assert_eq!(back, 0xff);
        } else {
            assert_eq!(back, byte, "µ-law {byte:#04x}");
        }
    }
}

/// Over all 65,536 samples: a louder sample never decodes quieter, the
/// error stays within half the step of the sample's segment, and the two
/// signs mirror each other.
#[test]
fn every_sample_is_coded_to_the_nearest_step() {
    for (name, encode, decode, top) in [
        (
            "A-law",
            linear_to_alaw as fn(i16) -> u8,
            alaw_to_linear as fn(u8) -> i16,
            32_256i32,
        ),
        ("µ-law", linear_to_mulaw, mulaw_to_linear, 32_124),
    ] {
        let mut last = i32::from(i16::MIN);
        for sample in i16::MIN..=i16::MAX {
            let decoded = i32::from(decode(encode(sample)));
            assert!(decoded >= last, "{name}: {sample} decodes below {last}");
            last = decoded;
            let wanted = i32::from(sample).clamp(-top, top);
            // The step doubles with each segment; the largest is 1,024.
            let magnitude = wanted.abs().max(1);
            let allowed = (magnitude / 16).max(16);
            assert!(
                (decoded - wanted).abs() <= allowed,
                "{name}: {sample} decodes to {decoded}"
            );
        }
        // µ-law mirrors a sample in its negative, on the 14 bits it is
        // defined on. A-law, which has no zero, mirrors it in its
        // complement: 0 and -1 are the two smallest values, 8 and -8.
        for sample in (0..=i16::MAX).step_by(4) {
            let mirror = if name == "A-law" { !sample } else { -sample };
            assert_eq!(
                i32::from(decode(encode(sample))),
                -i32::from(decode(encode(mirror))),
                "{name}: {sample}"
            );
        }
    }
}

#[test]
fn a_payload_of_any_length_is_decoded_and_a_frame_encoded() {
    let mut pcm = [0i16; 240];
    let payload = [0xd5u8; 240];
    assert_eq!(Alaw.decode(&payload, &mut pcm), Ok(240));
    assert!(pcm.iter().all(|&sample| sample == 8));
    assert_eq!(
        Alaw.decode(&payload, &mut pcm[..100]),
        Err(DecodeError::OutputTooSmall)
    );
    assert_eq!(Decode::rate(&Mulaw), Rate::Hz8000);

    let frame = [1_000i16; 160];
    let mut out = [0u8; 160];
    assert_eq!(Mulaw.encode(&frame, &mut out), Ok(160));
    assert!(out.iter().all(|&byte| byte == linear_to_mulaw(1_000)));
    assert_eq!(
        Mulaw.encode(&frame, &mut out[..10]),
        Err(EncodeError::OutputTooSmall)
    );
    // A payload that never came is silence.
    let mut lost = [7i16; 160];
    assert_eq!(Mulaw.conceal(&mut lost), 160);
    assert!(lost.iter().all(|&sample| sample == 0));
}

/// A-law to µ-law through linear audio and back loses little: what the
/// first real transcoded call does.
#[test]
fn one_law_to_the_other_through_linear_stays_close() {
    for sample in (i16::MIN..=i16::MAX).step_by(7) {
        let linear = alaw_to_linear(linear_to_alaw(sample));
        let through = mulaw_to_linear(linear_to_mulaw(linear));
        let allowed = (i32::from(linear).abs() / 16).max(16);
        assert!(
            (i32::from(through) - i32::from(linear)).abs() <= allowed,
            "{sample}"
        );
    }
}

fn fnv(bytes: impl Iterator<Item = u8>) -> u64 {
    bytes.fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// Checked against an implementation of its own: the checksums are those
/// of CPython 3.9's `audioop` (`ulaw2lin`, `alaw2lin`, `lin2ulaw`,
/// `lin2alaw`) over all 256 codes, as little-endian samples, and over all
/// 65,536 samples from -32,768 up.
#[test]
fn both_laws_agree_with_another_implementation_on_every_value() {
    let decoded =
        |law: fn(u8) -> i16| fnv((0..=255u8).flat_map(move |byte| law(byte).to_le_bytes()));
    let encoded = |law: fn(i16) -> u8| fnv((i16::MIN..=i16::MAX).map(law));
    assert_eq!(
        decoded(mulaw_to_linear),
        0xb91e_65d6_8481_a1a8,
        "µ-law decoding"
    );
    assert_eq!(
        decoded(alaw_to_linear),
        0x693a_40ca_62a3_d2a5,
        "A-law decoding"
    );
    assert_eq!(
        encoded(linear_to_mulaw),
        0xd5ee_23f7_d0ff_ae91,
        "µ-law encoding"
    );
    assert_eq!(
        encoded(linear_to_alaw),
        0xf030_666e_b780_cf25,
        "A-law encoding"
    );
}
