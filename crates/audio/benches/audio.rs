//! The cost of the linear audio's own work, for one 20 ms frame: G.711
//! and G.722 each way, and conversion between 8 and 16 kHz.
//!
//! Run with `cargo bench -p audio`.

use audio::{Alaw, Decode, Downsampler, Encode, Mulaw, Upsampler};
use criterion::{black_box, Criterion};
use std::time::Duration;

fn main() {
    let mut criterion = Criterion::default()
        .measurement_time(Duration::from_secs(3))
        .configure_from_args();
    // Speech-like: two tones, so every segment of the laws is met.
    let narrow: Vec<i16> = (0..160)
        .map(|n| {
            let t = n as f64 / 8_000.0;
            (9_000.0 * (2.0 * std::f64::consts::PI * 440.0 * t).sin()
                + 4_000.0 * (2.0 * std::f64::consts::PI * 2_100.0 * t).sin()) as i16
        })
        .collect();
    let wide: Vec<i16> = (0..320)
        .map(|n| {
            let t = n as f64 / 16_000.0;
            (9_000.0 * (2.0 * std::f64::consts::PI * 440.0 * t).sin()
                + 4_000.0 * (2.0 * std::f64::consts::PI * 5_100.0 * t).sin()) as i16
        })
        .collect();
    let mut payload = [0u8; 160];
    let mut pcm = [0i16; 320];

    criterion.bench_function("g711/encode_alaw_20ms", |bencher| {
        bencher.iter(|| Alaw.encode(black_box(&narrow), &mut payload))
    });
    criterion.bench_function("g711/encode_mulaw_20ms", |bencher| {
        bencher.iter(|| Mulaw.encode(black_box(&narrow), &mut payload))
    });
    Alaw.encode(&narrow, &mut payload).unwrap();
    criterion.bench_function("g711/decode_alaw_20ms", |bencher| {
        bencher.iter(|| Alaw.decode(black_box(&payload), &mut pcm))
    });
    criterion.bench_function("g711/decode_mulaw_20ms", |bencher| {
        bencher.iter(|| Mulaw.decode(black_box(&payload), &mut pcm))
    });
    let mut down = Downsampler::new();
    // G.722 over a second of sound that does not repeat (a voice-like
    // part with noise in it), 50 frames: a frame said again and again
    // would let the processor learn the encoder's choices by heart.
    let mut seed = 1u32;
    let second: Vec<i16> = (0..16_000)
        .map(|n| {
            let t = n as f64 / 16_000.0;
            let pitch = 120.0 + 30.0 * (2.0 * std::f64::consts::PI * 0.8 * t).sin();
            let turn = 2.0 * std::f64::consts::PI * pitch * t;
            let voice: f64 = (1..=20)
                .map(|k| (f64::from(k) * turn).sin() / f64::from(k))
                .sum();
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (5_000.0 * voice) as i16 + ((seed >> 16) as i16 >> 5)
        })
        .collect();
    let mut coded = vec![0u8; 8_000];
    let mut back = vec![0i16; 16_000];
    let mut g722_encoder = audio::g722::Encoder::new();
    criterion.bench_function("g722/encode_50_frames", |bencher| {
        bencher.iter(|| g722_encoder.encode_frames(black_box(&second), &mut coded))
    });
    let mut g722_decoder = audio::g722::Decoder::new();
    criterion.bench_function("g722/decode_50_frames", |bencher| {
        bencher.iter(|| g722_decoder.decode(black_box(&coded), &mut back))
    });

    criterion.bench_function("rate/16k_to_8k_20ms", |bencher| {
        bencher.iter(|| down.process(black_box(&wide), &mut pcm))
    });
    let mut up = Upsampler::new();
    criterion.bench_function("rate/8k_to_16k_20ms", |bencher| {
        bencher.iter(|| up.process(black_box(&narrow), &mut pcm))
    });
    criterion.final_summary();
}
