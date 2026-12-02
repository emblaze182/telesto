//! A tone at the command of a script or module: one to four
//! frequencies together, on a cadence of on and off times or without a
//! pause (`tones::Tone`), put on a leg by the module `play`
//! (`tones::Play`) when it is asked, and taken off again.

use audio::Stage;
use signal::{Action, Actions, Kind, Module, Signal, SignalId, To};
use tones::{tone_word, Play, Tone};

/// The power of `pcm` at `hertz`, by one bin of a Goertzel filter.
fn power_at(pcm: &[i16], hertz: f64) -> f64 {
    let coefficient = 2.0 * (2.0 * std::f64::consts::PI * hertz / 8_000.0).cos();
    let (mut one, mut two) = (0.0, 0.0);
    for &sample in pcm {
        let next = f64::from(sample) + coefficient * one - two;
        two = one;
        one = next;
    }
    (one * one + two * two - coefficient * one * two) / (pcm.len() as f64).powi(2)
}

/// What a stage sends in `frames` turns of 20 ms.
fn spoken(stage: &mut dyn Stage, frames: usize) -> Vec<i16> {
    let mut pcm = Vec::new();
    for _ in 0..frames {
        let mut frame = [1i16; 160];
        assert!(stage.speak(&mut frame), "a tone always has audio to send");
        pcm.extend_from_slice(&frame);
    }
    pcm
}

/// A tone of 425 Hz, 100 ms on and 60 ms off, as `stage` plays it.
fn plays_425_on_100_off_60(stage: &mut dyn Stage) {
    assert!(stage.speaks());
    assert_eq!(stage.hear(&[0; 160], false), None);
    // 100 ms on is 800 samples, 60 ms off 480: two times round and part
    // of a third.
    let pcm = spoken(stage, 20);
    for (from, to) in [(0, 800), (1_280, 2_080), (2_560, 3_200)] {
        let on = &pcm[from..to];
        assert!(
            power_at(on, 425.0) > 100.0 * power_at(on, 1_000.0),
            "on from {from}"
        );
        let peak = on.iter().map(|sample| sample.unsigned_abs()).max().unwrap();
        assert!((3_800..=4_000).contains(&peak), "peak {peak}");
    }
    for (from, to) in [(800, 1_280), (2_080, 2_560)] {
        assert!(
            pcm[from..to].iter().all(|&sample| sample == 0),
            "off from {from}"
        );
    }
}

#[test]
fn a_tone_plays_on_its_cadence_and_is_silent_between() {
    plays_425_on_100_off_60(&mut Tone::new(&[425.0], &[100, 60]));
}

#[test]
fn a_tone_of_two_frequencies_has_both_and_one_without_cadence_never_pauses() {
    let mut tone = Tone::new(&[440.0, 480.0], &[]);
    let pcm = spoken(&mut tone, 100);
    for second in pcm.chunks(800) {
        assert!(power_at(second, 440.0) > 100.0 * power_at(second, 1_000.0));
        assert!(power_at(second, 480.0) > 100.0 * power_at(second, 1_000.0));
    }
    // No 20 ms is quiet, in two seconds.
    for frame in pcm.chunks(160) {
        assert!(frame.iter().any(|&sample| sample.unsigned_abs() > 1_000));
    }
    let peak = pcm
        .iter()
        .map(|sample| sample.unsigned_abs())
        .max()
        .unwrap();
    assert!(peak <= 8_000, "peak {peak}");
}

#[test]
fn a_cadence_of_several_times_goes_round_them_in_turn() {
    // 40 on, 20 off, 60 on, 80 off: 320, 160, 480 and 640 samples.
    let mut tone = Tone::new(&[600.0], &[40, 20, 60, 80]);
    let pcm = spoken(&mut tone, 20);
    let quiet = |from: usize, to: usize| pcm[from..to].iter().all(|&sample| sample == 0);
    let loud = |from: usize, to: usize| power_at(&pcm[from..to], 600.0) > 1_000_000.0;
    assert!(loud(0, 320) && quiet(320, 480) && loud(480, 960) && quiet(960, 1_600));
    assert!(loud(1_600, 1_920) && quiet(1_920, 2_080) && loud(2_080, 2_560));
}

fn signal<'a>(call: Option<u64>, leg: Option<usize>, body: &'a [u8]) -> Signal<'a> {
    Signal {
        id: SignalId(1),
        kind: Kind::Word,
        call,
        leg,
        passed_on: false,
        cause: None,
        from: b"",
        to: b"",
        content_type: b"",
        body,
        wire_id: b"",
        code: None,
        key: None,
        heard: None,
        module: Some(7),
    }
}

/// What the module wants done for a word from module 7 for leg 1 of call
/// 42.
fn asked(module: &mut Play, word: &str) -> Vec<Action> {
    let mut actions = Actions::default();
    module.signal(&signal(Some(42), Some(1), word.as_bytes()), &mut actions);
    actions.take()
}

#[test]
fn it_has_a_name_and_does_nothing_until_asked() {
    let module = Play::new();
    assert_eq!(module.name(), "play");
    assert!(module.kinds().is_empty());
}

#[test]
fn asked_for_a_tone_it_puts_one_on_the_leg_and_takes_it_off_when_asked() {
    let mut module = Play::new();
    let word = tone_word(&[425.0], &[100, 60]);
    assert_eq!(word, "tone 425 100 60");
    let mut actions = asked(&mut module, &word);
    match actions.as_mut_slice() {
        [Action::Listen {
            call: 42,
            leg: 1,
            stage: Some(stage),
        }] => plays_425_on_100_off_60(stage.0.as_mut()),
        other => panic!("{other:?}"),
    }
    assert_eq!(tone_word(&[440.0, 480.0], &[]), "tone 440,480");
    assert!(matches!(
        &asked(&mut module, "tone 440,480")[..],
        [Action::Listen {
            call: 42,
            leg: 1,
            stage: Some(_)
        }]
    ));
    assert!(matches!(
        &asked(&mut module, "quiet")[..],
        [Action::Listen {
            call: 42,
            leg: 1,
            stage: None
        }]
    ));
}

#[test]
fn a_word_it_cannot_carry_out_is_answered_with_why() {
    let mut module = Play::new();
    for word in [
        "tone",
        "tone 425 100",
        "tone 120",
        "tone 3600",
        "tone 425,abc",
        "tone 400,500,600,700,800",
        "tone 425 5 60",
        "tone 425 100 60000",
        "tone 425 100 100 100 100 100 100 100 100 100 100",
        "hum",
    ] {
        let actions = asked(&mut module, word);
        match &actions[..] {
            [Action::Word {
                to: To::Module(7),
                call: Some(42),
                leg: Some(1),
                body,
            }] => assert!(body.starts_with(b"error"), "{word}"),
            other => panic!("{word}: {other:?}"),
        }
    }
    // A word for no leg.
    let mut actions = Actions::default();
    module.signal(&signal(Some(42), None, b"quiet"), &mut actions);
    assert!(matches!(
        &actions.take()[..],
        [Action::Word { to: To::Module(7), body, .. }] if body.starts_with(b"error")
    ));
}
