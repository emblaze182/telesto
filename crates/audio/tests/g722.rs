//! Our G.722 against another implementation's: the fixtures were
//! made with ffmpeg (`scripts/g722_fixture.sh`; its version is in
//! `fixtures/g722-made-by.txt`). G.722's arithmetic is
//! fixed by the standard, so both ways must agree to the bit.

use audio::g722::{Decoder, Encoder};
use audio::{Decode, DecodeError, Encode, EncodeError, Rate};

fn pcm(bytes: &[u8]) -> Vec<i16> {
    bytes
        .chunks_exact(2)
        .map(|pair| i16::from_le_bytes([pair[0], pair[1]]))
        .collect()
}

/// Where two runs of samples first differ, for a failure that says more
/// than "not equal".
fn first_difference<T: PartialEq + Copy + core::fmt::Debug>(ours: &[T], theirs: &[T]) -> String {
    match ours.iter().zip(theirs).position(|(a, b)| a != b) {
        Some(at) => format!(
            "at {at} of {}: ours {:?}, theirs {:?}",
            theirs.len(),
            &ours[at..(at + 6).min(ours.len())],
            &theirs[at..(at + 6).min(theirs.len())]
        ),
        None => format!("lengths {} and {}", ours.len(), theirs.len()),
    }
}

#[test]
fn what_another_encoder_made_is_decoded_as_another_decoder_decodes_it() {
    let coded = include_bytes!("fixtures/g722.bin");
    let wanted = pcm(include_bytes!("fixtures/g722-out.pcm"));
    let mut decoder = Decoder::new();
    assert_eq!(Decode::rate(&decoder), Rate::Hz16000);
    let mut out = vec![0i16; 2 * coded.len()];
    // In packets of 20 ms, as they come.
    let mut written = 0;
    for packet in coded.chunks(160) {
        written += decoder.decode(packet, &mut out[written..]).unwrap();
    }
    assert_eq!(written, wanted.len());
    assert!(out == wanted, "{}", first_difference(&out, &wanted));
}

#[test]
fn bytes_of_any_value_are_decoded_as_another_decoder_decodes_them() {
    let coded = include_bytes!("fixtures/g722-any.bin");
    let wanted = pcm(include_bytes!("fixtures/g722-any.pcm"));
    // Every value a byte has is among them.
    let mut seen = [false; 256];
    for &byte in coded.iter() {
        seen[usize::from(byte)] = true;
    }
    assert!(seen.iter().all(|&seen| seen));
    let mut out = vec![0i16; 2 * coded.len()];
    assert_eq!(Decoder::new().decode(coded, &mut out), Ok(wanted.len()));
    assert!(out == wanted, "{}", first_difference(&out, &wanted));
}

#[test]
fn sound_is_encoded_as_another_encoder_encodes_it() {
    let sound = pcm(include_bytes!("fixtures/g722-in.pcm"));
    let wanted = include_bytes!("fixtures/g722.bin");
    let mut encoder = Encoder::new();
    assert_eq!(Encode::rate(&encoder), Rate::Hz16000);
    let mut out = vec![0u8; sound.len() / 2];
    let mut written = 0;
    for frame in sound.chunks(320) {
        written += encoder.encode_frames(frame, &mut out[written..]).unwrap();
    }
    assert_eq!(written, wanted.len());
    assert!(out == wanted, "{}", first_difference(&out, wanted));
    // Every code the encoder can make is among them: 60 of the lower
    // half's 64, and the upper half's four.
    let low: std::collections::BTreeSet<u8> = out.iter().map(|byte| byte & 0x3f).collect();
    let high: std::collections::BTreeSet<u8> = out.iter().map(|byte| byte >> 6).collect();
    assert_eq!((low.len(), high.len()), (60, 4));
}

#[test]
fn a_voice_comes_back_as_it_went_in() {
    // The first 0.8 s of the fixture is the voice-like part.
    let sound = pcm(include_bytes!("fixtures/g722-in.pcm"));
    let voice = &sound[..12_800];
    let mut coded = vec![0u8; voice.len() / 2];
    Encoder::new().encode_frames(voice, &mut coded).unwrap();
    let mut back = vec![0i16; voice.len()];
    Decoder::new().decode(&coded, &mut back).unwrap();
    // The two filters delay the sound by some samples: the delay at
    // which it comes back best, and how well.
    let ratio_at = |delay: usize| {
        let (mut power, mut noise) = (0f64, 0f64);
        for at in 1_000..voice.len() - 40 {
            let wanted = f64::from(voice[at]);
            power += wanted * wanted;
            noise += (wanted - f64::from(back[at + delay])).powi(2);
        }
        10.0 * (power / noise).log10()
    };
    let (delay, ratio) = (0..40)
        .map(|delay| (delay, ratio_at(delay)))
        .max_by(|a, b| a.1.total_cmp(&b.1))
        .unwrap();
    println!("delay {delay} samples, {ratio:.1} dB");
    assert!(ratio > 25.0, "{ratio:.1} dB at {delay}");
}

#[test]
fn what_cannot_be_coded_is_refused_and_a_lost_packet_is_silence() {
    let mut encoder = Encoder::new();
    let mut out = [0u8; 160];
    assert_eq!(
        encoder.encode_frames(&[0; 321], &mut out),
        Err(EncodeError::BadFrame)
    );
    assert_eq!(
        encoder.encode_frames(&[0; 322], &mut out),
        Err(EncodeError::OutputTooSmall)
    );
    assert_eq!(encoder.encode(&[0; 320], &mut out), Ok(160));
    let mut decoder = Decoder::new();
    let mut pcm = [1i16; 320];
    assert_eq!(
        decoder.decode(&[0; 161], &mut pcm),
        Err(DecodeError::OutputTooSmall)
    );
    assert_eq!(decoder.conceal(&mut pcm), 320);
    assert!(pcm.iter().all(|&sample| sample == 0));
}
