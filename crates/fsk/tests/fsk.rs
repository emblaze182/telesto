//! Symbols sent as shifts between tones are read back, whatever the set
//! of tones and the rate, through noise and G.711; and what is no signal
//! gives none.

use audio::g711::{alaw_to_linear, linear_to_alaw, linear_to_mulaw, mulaw_to_linear};
use fsk::{Receiver, Scheme, Sender, GONE};

/// Symbols that follow no pattern, each below `tones`.
fn symbols(count: usize, tones: u8, mut seed: u32) -> Vec<u8> {
    (0..count)
        .map(|_| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            ((seed >> 16) % u32::from(tones)) as u8
        })
        .collect()
}

/// Sends `data` after a run-in that carries nothing, with quiet before
/// and after, through `line`, and returns what the receiver read.
fn through(scheme: &Scheme, data: &[u8], line: impl Fn(&mut [i16])) -> Vec<u8> {
    let mut sender = Sender::new(scheme, 8_000);
    let mut pcm = vec![0i16; 800];
    let run_in: Vec<u8> = (0..24).map(|n| n % 2).collect();
    sender.send(&run_in, &mut pcm);
    sender.send(data, &mut pcm);
    pcm.resize(pcm.len() + 1_600, 0);
    line(&mut pcm);
    let mut receiver = Receiver::new(scheme);
    let mut read = Vec::new();
    // In packets of 20 ms, as a tap gives them.
    for packet in pcm.chunks(160) {
        receiver.hear(packet, &mut read);
    }
    read
}

/// Where `data` is in what was read, if it is there whole.
fn found(read: &[u8], data: &[u8]) -> bool {
    read.windows(data.len()).any(|window| window == data)
}

fn noise(pcm: &mut [i16], shift: u32) {
    let mut seed = 5u32;
    for sample in pcm {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *sample = sample.saturating_add(((seed >> 16) as i16) >> shift);
    }
}

#[test]
fn symbols_are_read_back_at_any_rate_and_with_two_to_four_tones() {
    for (tones, rate) in [
        (&[1_650.0f32, 1_850.0][..], 300.0f32),
        (&[1_300.0, 2_100.0], 1_200.0),
        (&[1_200.0, 2_200.0], 1_200.0),
        (&[1_000.0, 1_400.0, 1_800.0], 300.0),
        (&[900.0, 1_500.0, 2_100.0], 600.0),
        (&[800.0, 1_300.0, 1_800.0, 2_300.0], 400.0),
        (&[1_070.0, 1_270.0], 110.0),
    ] {
        let scheme = Scheme::new(tones, rate).unwrap();
        let data = symbols(600, tones.len() as u8, 1);
        let read = through(&scheme, &data, |_| {});
        assert!(found(&read, &data), "{tones:?} at {rate}");
        // The signal went once, at its end, and nothing came after.
        assert_eq!(read.last(), Some(&GONE), "{tones:?} at {rate}");
        assert_eq!(read.iter().filter(|&&symbol| symbol == GONE).count(), 1);
    }
}

#[test]
fn symbols_come_through_noise_and_g711() {
    for (tones, rate) in [
        (&[1_650.0f32, 1_850.0][..], 300.0f32),
        (&[1_300.0, 2_100.0], 1_200.0),
        (&[1_000.0, 1_400.0, 1_800.0], 300.0),
    ] {
        let scheme = Scheme::new(tones, rate).unwrap();
        let data = symbols(600, tones.len() as u8, 2);
        // Noise about 26 dB under the signal, then A-law and µ-law.
        let read = through(&scheme, &data, |pcm| {
            noise(pcm, 5);
            for sample in pcm {
                let alaw = alaw_to_linear(linear_to_alaw(*sample));
                *sample = mulaw_to_linear(linear_to_mulaw(alaw));
            }
        });
        assert!(found(&read, &data), "{tones:?} at {rate}");
    }
}

#[test]
fn quiet_and_faint_sound_are_no_signal() {
    let scheme = Scheme::new(&[1_650.0, 1_850.0], 300.0).unwrap();
    let mut receiver = Receiver::new(&scheme);
    let mut read = Vec::new();
    receiver.hear(&[0i16; 8_000], &mut read);
    // The scheme's own tone, far too faint.
    let mut faint = Vec::new();
    Sender::new(&scheme, 40).send(&[0; 300], &mut faint);
    receiver.hear(&faint, &mut read);
    assert!(read.is_empty());
    assert!(!receiver.there());
}

#[test]
fn noise_and_other_tones_are_no_signal_where_a_symbol_is_long_enough() {
    let scheme = Scheme::new(&[1_650.0, 1_850.0], 300.0).unwrap();
    let mut receiver = Receiver::new(&scheme);
    let mut read = Vec::new();
    let mut pcm = vec![0i16; 16_000];
    noise(&mut pcm, 2);
    receiver.hear(&pcm, &mut read);
    // A loud tone that is none of the scheme's.
    let other = Scheme::new(&[700.0, 2_600.0], 50.0).unwrap();
    let mut sound = Vec::new();
    Sender::new(&other, 8_000).send(&[0, 1, 0, 1, 0, 1], &mut sound);
    receiver.hear(&sound, &mut read);
    assert!(read.is_empty(), "{read:?}");
}

#[test]
fn a_signal_that_comes_again_is_read_again() {
    let scheme = Scheme::new(&[1_000.0, 1_400.0, 1_800.0], 300.0).unwrap();
    let mut sender = Sender::new(&scheme, 8_000);
    let mut receiver = Receiver::new(&scheme);
    let mut read = Vec::new();
    let run_in: Vec<u8> = (0..24).map(|n| n % 2).collect();
    for seed in [3, 4] {
        let data = symbols(90, 3, seed);
        let mut pcm = Vec::new();
        sender.send(&run_in, &mut pcm);
        sender.send(&data, &mut pcm);
        pcm.resize(pcm.len() + 1_600, 0);
        read.clear();
        receiver.hear(&pcm, &mut read);
        assert!(found(&read, &data));
        assert_eq!(read.last(), Some(&GONE));
        assert!(!receiver.there());
    }
}

#[test]
fn a_scheme_that_cannot_be_is_refused() {
    assert!(Scheme::new(&[1_000.0], 300.0).is_none());
    assert!(Scheme::new(&[1_000.0; 5], 300.0).is_none());
    assert!(Scheme::new(&[1_000.0, 4_200.0], 300.0).is_none());
    assert!(Scheme::new(&[1_000.0, 1_400.0], 5_000.0).is_none());
    assert!(Scheme::new(&[1_000.0, 1_400.0], 0.0).is_none());
    let scheme = Scheme::new(&[1_000.0, 1_400.0], 300.0).unwrap();
    assert_eq!(
        (scheme.tones(), scheme.rate()),
        (&[1_000.0, 1_400.0][..], 300.0)
    );
}
