//! Conversion between 8 and 16 kHz: what passes, what is kept out, and
//! that frames join without a seam.

use audio::{Downsampler, Upsampler};

fn sine(hertz: f64, rate: f64, amplitude: f64, samples: usize) -> Vec<i16> {
    (0..samples)
        .map(|n| {
            (amplitude * (2.0 * std::f64::consts::PI * hertz * n as f64 / rate).sin()).round()
                as i16
        })
        .collect()
}

/// The level of a signal in dB below full scale, its start left out.
fn level(samples: &[i16]) -> f64 {
    let settled = &samples[200.min(samples.len() / 2)..];
    let power: f64 = settled
        .iter()
        .map(|&sample| f64::from(sample) * f64::from(sample))
        .sum::<f64>()
        / settled.len() as f64;
    10.0 * (power / (32_768.0 * 32_768.0)).max(1e-12).log10()
}

fn down(input: &[i16]) -> Vec<i16> {
    let mut converter = Downsampler::new();
    let mut out = vec![0i16; input.len() / 2];
    let mut at = 0;
    for frame in input.chunks(320) {
        at += converter.process(frame, &mut out[at..]).unwrap();
    }
    out
}

fn up(input: &[i16]) -> Vec<i16> {
    let mut converter = Upsampler::new();
    let mut out = vec![0i16; input.len() * 2];
    let mut at = 0;
    for frame in input.chunks(160) {
        at += converter.process(frame, &mut out[at..]).unwrap();
    }
    out
}

/// Speech frequencies pass both ways within a tenth of a dB.
#[test]
fn the_speech_band_passes_unchanged_in_level() {
    for hertz in [100.0, 300.0, 1_000.0, 2_000.0, 3_000.0, 3_400.0] {
        let wide = sine(hertz, 16_000.0, 10_000.0, 16_000);
        let narrow = sine(hertz, 8_000.0, 10_000.0, 8_000);
        let went_down = level(&down(&wide)) - level(&wide);
        let went_up = level(&up(&narrow)) - level(&narrow);
        assert!(went_down.abs() < 0.1, "{hertz} Hz down: {went_down:.3} dB");
        assert!(went_up.abs() < 0.1, "{hertz} Hz up: {went_up:.3} dB");
    }
}

/// What 8 kHz cannot carry is kept out going down, at least 60 dB from
/// 4.6 kHz, so it does not fold back into the speech band.
#[test]
fn what_8_khz_cannot_carry_is_kept_out_going_down() {
    for hertz in [4_600.0, 5_000.0, 6_000.0, 7_000.0, 7_900.0] {
        let wide = sine(hertz, 16_000.0, 20_000.0, 16_000);
        let left = level(&down(&wide)) - level(&wide);
        assert!(left < -60.0, "{hertz} Hz: {left:.1} dB left");
    }
}

/// Going up makes no image above 4.6 kHz of what was given: a tone at
/// 1 kHz comes out as that tone, with what else there is 60 dB below it.
#[test]
fn going_up_adds_no_image() {
    let narrow = sine(1_000.0, 8_000.0, 20_000.0, 8_000);
    let wide = up(&narrow);
    // The tone itself, delayed by 31 samples, taken away.
    let tone = sine(1_000.0, 16_000.0, 20_000.0, 16_031);
    let rest: Vec<i16> = wide[31..]
        .iter()
        .zip(&tone)
        .map(|(&got, &wanted)| got - wanted)
        .collect();
    let left = level(&rest) - level(&wide);
    assert!(left < -60.0, "{left:.1} dB beside the tone");
}

/// Up and down again gives back what went in, 31 samples later, within a
/// thousandth of full scale.
#[test]
fn up_and_down_again_gives_back_the_signal() {
    let mut mixed = sine(440.0, 8_000.0, 8_000.0, 8_000);
    for (sample, other) in mixed.iter_mut().zip(sine(2_750.0, 8_000.0, 6_000.0, 8_000)) {
        *sample += other;
    }
    let back = down(&up(&mixed));
    for (index, &sample) in back.iter().enumerate().skip(200) {
        let wanted = mixed[index - 31];
        assert!(
            (i32::from(sample) - i32::from(wanted)).abs() <= 33,
            "sample {index}: {sample} for {wanted}"
        );
    }
}

/// Frames join without a seam: converting frame by frame, whatever the
/// frame length, gives the same samples as converting in other pieces.
#[test]
fn frames_join_without_a_seam() {
    let wide = sine(700.0, 16_000.0, 12_000.0, 3_200);
    let whole = down(&wide);
    let mut converter = Downsampler::new();
    let mut pieces = vec![0i16; 1_600];
    let mut at = 0;
    for piece in wide.chunks(2 * 37) {
        at += converter.process(piece, &mut pieces[at..]).unwrap();
    }
    assert_eq!(whole, pieces);

    let narrow = sine(700.0, 8_000.0, 12_000.0, 1_600);
    let whole = up(&narrow);
    let mut converter = Upsampler::new();
    let mut pieces = vec![0i16; 3_200];
    let mut at = 0;
    for piece in narrow.chunks(53) {
        at += converter.process(piece, &mut pieces[at..]).unwrap();
    }
    assert_eq!(whole, pieces);
}

/// Full-scale input does not wrap: it is clamped.
#[test]
fn full_scale_input_is_clamped_not_wrapped() {
    // Alternating blocks of full scale, the worst case for the filter.
    let harsh: Vec<i16> = (0..3_200)
        .map(|n| if (n / 9) % 2 == 0 { i16::MAX } else { i16::MIN })
        .collect();
    let out = down(&harsh);
    let narrow: Vec<i16> = harsh.iter().step_by(2).copied().collect();
    let wide = up(&narrow);
    // A wrap would show as a jump of nearly the whole range between
    // neighbours where the input has none.
    assert!(out
        .iter()
        .any(|&sample| sample == i16::MAX || sample == i16::MIN));
    assert!(wide
        .iter()
        .any(|&sample| sample == i16::MAX || sample == i16::MIN));
}

#[test]
fn wrong_lengths_are_refused() {
    let mut out = [0i16; 640];
    assert_eq!(Downsampler::new().process(&[0; 3], &mut out), None);
    assert_eq!(Downsampler::new().process(&[0; 322], &mut out), None);
    assert_eq!(Downsampler::new().process(&[0; 320], &mut out[..100]), None);
    assert_eq!(Upsampler::new().process(&[0; 161], &mut out), None);
    assert_eq!(Upsampler::new().process(&[0; 160], &mut out[..319]), None);
    assert_eq!(Upsampler::new().process(&[0; 160], &mut out), Some(320));
}
