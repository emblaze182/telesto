//! A tone at the command of a script or module, written in TGML: tone
//! groups `%(on,off,hertz,...)` and the modifiers before them, read by
//! `tones::tgml`, played by the stage `tones::Tone` and put on a leg by
//! the module `play` (`tones::Play`) when it is asked.

use audio::Stage;
use signal::{Action, Actions, Kind, Module, Signal, SignalId, To};
use tones::tgml::{self, Step};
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

fn peak(pcm: &[i16]) -> u16 {
    pcm.iter()
        .map(|sample| sample.unsigned_abs())
        .max()
        .unwrap_or(0)
}

/// What a stage sends in `frames` turns of 20 ms; a turn it has nothing
/// for is silence.
fn spoken(stage: &mut dyn Stage, frames: usize) -> Vec<i16> {
    let mut pcm = Vec::new();
    for _ in 0..frames {
        let mut frame = [1i16; 160];
        if !stage.speak(&mut frame) {
            frame = [0; 160];
        }
        pcm.extend_from_slice(&frame);
    }
    pcm
}

fn tone(text: &str, loops: Option<u32>) -> Tone {
    Tone::new(tgml::read(text).unwrap(), loops)
}

fn loud(pcm: &[i16], hertz: f64) -> bool {
    power_at(pcm, hertz) > 100.0 * power_at(pcm, 1_777.0) && peak(pcm) > 1_000
}

fn quiet(pcm: &[i16]) -> bool {
    pcm.iter().all(|&sample| sample == 0)
}

#[test]
fn the_tones_of_the_documentation_are_read() {
    for text in [
        "%(10000,0,350,440)",
        "%(2000,4000,440,480)",
        "%(274,0,913.8);%(274,0,1370.6);%(380,0,1776.7)",
        "v=-7;%(100,0,941.0,1477.0);v=-7;>=2;+=.1;%(1400,0,350,440)",
        "%(400,200,400,450);%(400,2000,400,450)",
        "%(1000,0,350,440)",
    ] {
        assert!(tgml::read(text).is_ok(), "{text}");
    }
    let tones = tgml::read("v=-7;%(100,0,941.0,1477.0);>=2;+=.1;%(1400,0,350,440)").unwrap();
    assert_eq!(tones.times, 1);
    match &tones.steps[..] {
        [Step::Tone {
            on_ms: 100,
            off_ms: 0,
            hertz: first,
            level_db: first_level,
            change: None,
            times: 1,
        }, Step::Tone {
            on_ms: 1_400,
            hertz: second,
            level_db: second_level,
            change: Some(change),
            ..
        }] => {
            assert_eq!((*first_level, *second_level), (-7.0, -7.0));
            assert_eq!(first, &[941.0, 1_477.0]);
            assert_eq!(second, &[350.0, 440.0]);
            assert_eq!((change.every_ms, change.step_db), (2, -0.1));
        }
        other => panic!("{other:?}"),
    }
    // Without `v=`, the level is the default; spaces and line ends
    // between statements are nothing.
    let tones = tgml::read(" %(100, 0, 425) ;\n w=30 ;").unwrap();
    assert!(matches!(
        &tones.steps[..],
        [Step::Tone { level_db, .. }, Step::Wait { ms: 30 }] if *level_db == tgml::DEFAULT_LEVEL
    ));
}

#[test]
fn a_string_that_cannot_be_played_says_what_and_where() {
    for (text, at) in [
        ("", 0),
        (";;", 0),
        ("%(100,100)", 0),
        ("%(100,100,0)", 0),
        ("%(100,100,4000)", 0),
        ("%(-5,100,425)", 0),
        ("%(100,100,425", 0),
        ("%(0,0,425)", 0),
        ("%(100,0,425);x=3", 13),
        ("v=loud;%(100,0,425)", 0),
        ("%(100,0,425);l=0;%(100,0,425)", 13),
        ("L=0;%(100,0,425)", 0),
        ("+=-1;%(100,0,425)", 0),
        ("123", 0),
    ] {
        match tgml::read(text) {
            Err(wrong) => {
                assert_eq!(wrong.at, at, "{text}: {wrong}");
                assert!(!wrong.why.is_empty());
            }
            Ok(tones) => panic!("{text}: {tones:?}"),
        }
    }
    let long = "%(100,0,425);".repeat(400);
    assert!(tgml::read(&long).is_err(), "longer than a tone needs");
}

#[test]
fn a_tone_group_plays_its_time_on_and_its_time_off_then_ends() {
    // 100 ms on is 800 samples, 60 ms off 480; played once.
    let mut stage = tone("%(100,60,425)", Some(1));
    assert!(stage.speaks());
    assert_eq!(stage.hear(&[0; 160], false), None);
    let pcm = spoken(&mut stage, 10);
    assert!(loud(&pcm[..800], 425.0));
    assert!(quiet(&pcm[800..1_600]), "off, then over");
    let mut frame = [1i16; 160];
    assert!(!stage.speak(&mut frame), "nothing more to send");
}

#[test]
fn the_level_is_in_db_relative_to_0_dbm0_and_minus_15_without_v() {
    let at_default = peak(&spoken(&mut tone("%(100,0,1000)", None), 5));
    let expected = tgml::DBM0_PEAK * 10f32.powf(tgml::DEFAULT_LEVEL / 20.0);
    assert!(
        (f32::from(at_default) - expected).abs() < 40.0,
        "{at_default} {expected}"
    );
    let louder = peak(&spoken(&mut tone("v=-9;%(100,0,1000)", None), 5));
    let ratio = f32::from(louder) / f32::from(at_default);
    assert!((ratio - 10f32.powf(6.0 / 20.0)).abs() < 0.02, "{ratio}");
    let at_zero = peak(&spoken(&mut tone("v=0;%(100,0,1000)", None), 5));
    assert!((f32::from(at_zero) - tgml::DBM0_PEAK).abs() < 40.0);
}

#[test]
fn frequencies_of_one_group_are_mixed_and_for_ever_never_ends() {
    let mut stage = tone("%(1000,0,440,480)", None);
    let pcm = spoken(&mut stage, 200);
    for part in pcm.chunks(800) {
        assert!(power_at(part, 440.0) > 100.0 * power_at(part, 1_777.0));
        assert!(power_at(part, 480.0) > 100.0 * power_at(part, 1_777.0));
    }
    for frame in pcm.chunks(160) {
        assert!(peak(frame) > 1_000, "no pause in four seconds");
    }
}

#[test]
fn l_repeats_the_next_group_and_l_capital_and_loops_repeat_all() {
    // 600 Hz three times (40 on, 20 off), then 1000 Hz once.
    let pcm = spoken(&mut tone("l=3;%(40,20,600);%(100,0,1000)", Some(1)), 20);
    for pass in 0..3 {
        let from = pass * 480;
        assert!(loud(&pcm[from..from + 320], 600.0), "pass {pass}");
        assert!(quiet(&pcm[from + 320..from + 480]), "pass {pass}");
    }
    assert!(loud(&pcm[1_440..2_240], 1_000.0));
    assert!(quiet(&pcm[2_240..]));

    // Two groups with a wait between, the whole twice by L, and that
    // twice by the loops: four times, then over.
    let all = "L=2;%(50,0,600);w=30;%(50,0,1000)";
    let pcm = spoken(&mut tone(all, Some(2)), 40);
    let one = 400 + 240 + 400;
    for pass in 0..4 {
        let from = pass * one;
        assert!(loud(&pcm[from..from + 400], 600.0), "pass {pass}");
        assert!(quiet(&pcm[from + 400..from + 640]), "pass {pass}");
        assert!(loud(&pcm[from + 640..from + one], 1_000.0), "pass {pass}");
    }
    assert!(quiet(&pcm[4 * one..]));
}

#[test]
fn d_cuts_the_time_on_of_the_groups_after_it() {
    let pcm = spoken(&mut tone("%(100,0,1000);d=50;%(200,100,600)", Some(1)), 30);
    assert!(loud(&pcm[..800], 1_000.0), "before d=, as written");
    assert!(loud(&pcm[800..1_200], 600.0));
    assert!(quiet(&pcm[1_200..]), "50 ms on, then its 100 ms off");
}

#[test]
fn a_level_falls_or_rises_in_steps_while_a_group_plays() {
    // 1 dB down every 10 ms, from 0 dBm0.
    let pcm = spoken(&mut tone("v=0;>=10;+=1;%(500,0,1000)", Some(1)), 25);
    let db =
        |from: usize| 20.0 * (f32::from(peak(&pcm[from..from + 80])) / tgml::DBM0_PEAK).log10();
    assert!(db(0).abs() < 0.1, "{}", db(0));
    assert!((db(800) + 10.0).abs() < 0.2, "{}", db(800));
    assert!((db(2_400) + 30.0).abs() < 0.2, "{}", db(2_400));
    // Each group starts again at its level.
    let pcm = spoken(&mut tone("v=-20;<=10;+=2;l=2;%(100,0,1000)", Some(1)), 10);
    let db =
        |from: usize| 20.0 * (f32::from(peak(&pcm[from..from + 80])) / tgml::DBM0_PEAK).log10();
    assert!((db(0) + 20.0).abs() < 0.1);
    assert!((db(720) + 2.0).abs() < 0.2, "{}", db(720));
    assert!((db(800) + 20.0).abs() < 0.1, "again from its level");
    // `c=` and `r=` are read and change nothing: a stage's audio is one
    // channel at the rate of what it hears.
    assert!(tgml::read("c=1;r=8000;%(100,0,425)").is_ok());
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
        secure: false,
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
    let word = tone_word("%(100,60,425)", Some(1));
    assert_eq!(word, "tone 1 %(100,60,425)");
    let mut actions = asked(&mut module, &word);
    match actions.as_mut_slice() {
        [Action::Listen {
            call: 42,
            leg: 1,
            stage: Some(stage),
        }] => {
            let pcm = spoken(stage.0.as_mut(), 10);
            assert!(loud(&pcm[..800], 425.0) && quiet(&pcm[800..]));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        tone_word("%(2000,4000,440,480)", None),
        "tone -1 %(2000,4000,440,480)"
    );
    assert!(matches!(
        &asked(&mut module, "tone -1 %(2000,4000,440,480)")[..],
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
        "tone 1",
        "tone 0 %(100,0,425)",
        "tone -2 %(100,0,425)",
        "tone x %(100,0,425)",
        "tone 1 %(100,0,9000)",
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
