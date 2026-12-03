//! The module (`tones::Tones`) and what it offers under its name: asked
//! with a word, it puts a stage on a leg, tells whoever asked what the
//! stage hears, and sends what it is asked to.

use signal::{Action, Actions, Kind, Module, Signal, SignalId, To, Verdict};
use tones::{heard_of, listen_word, send_word, Tones, ALONE, MIXED, PAUSE};

fn signal<'a>(kind: Kind, call: Option<u64>, leg: Option<usize>, body: &'a [u8]) -> Signal<'a> {
    Signal {
        id: SignalId(1),
        kind,
        call,
        leg,
        passed_on: false,
        cause: None,
        from: b"",
        to: b"",
        secure: false,
        content_type: b"",
        body: if kind == Kind::Word { body } else { b"" },
        wire_id: b"",
        code: None,
        key: None,
        heard: (kind == Kind::Heard).then_some(body),
        module: (kind == Kind::Word).then_some(7),
    }
}

/// What the module wants done for a word from module 7 for leg 1 of call
/// 42.
fn asked(module: &mut Tones, word: &str) -> Vec<Action> {
    let mut actions = Actions::default();
    let verdict = module.signal(
        &signal(Kind::Word, Some(42), Some(1), word.as_bytes()),
        &mut actions,
    );
    assert_eq!(verdict, Verdict::NotMine);
    actions.take()
}

/// The words the module sends back, each with whom it is for.
fn words(actions: &[Action]) -> Vec<(usize, String)> {
    actions
        .iter()
        .map(|action| match action {
            Action::Word {
                to: To::Module(place),
                call: Some(42),
                leg: Some(1),
                body,
            } => (*place, String::from_utf8_lossy(body).into_owned()),
            other => panic!("{other:?}"),
        })
        .collect()
}

#[test]
fn it_has_a_name_and_does_nothing_until_asked() {
    let module = Tones::new();
    assert_eq!(module.name(), "tones");
    assert!(module.kinds().is_empty());
}

#[test]
fn asked_to_listen_it_puts_a_stage_on_the_leg_and_tells_the_asker_what_it_hears() {
    let mut module = Tones::new();
    let word = listen_word(&[1124.0, 1197.5, 1275.0], 70);
    assert_eq!(word, "listen 70 1124 1197.5 1275");
    let actions = asked(&mut module, &word);
    assert!(
        matches!(
            &actions[..],
            [
                Action::Listen {
                    call: 42,
                    leg: 1,
                    stage: Some(_)
                },
                Action::Follow(42)
            ]
        ),
        "{actions:?}"
    );

    // What its stage reports goes back to module 7 as a word.
    let mut actions = Actions::default();
    module.signal(
        &signal(Kind::Heard, Some(42), Some(1), &[2, 0xff, 0]),
        &mut actions,
    );
    let back = words(&actions.take());
    assert_eq!(back, [(7, "heard 2 - 0".to_string())]);
    assert_eq!(
        heard_of(back[0].1.as_bytes()),
        Some(vec![Some(2), None, Some(0)])
    );
    assert_eq!(heard_of(b"error x"), None);

    // A report for a leg nobody asked about is nobody's.
    let mut actions = Actions::default();
    module.signal(&signal(Kind::Heard, Some(42), Some(0), &[1]), &mut actions);
    assert!(actions.is_empty());

    // Asked again for the leg, a new stage takes the place, with no
    // second following of the call.
    let actions = asked(&mut module, "listen 100 1000 2000");
    assert!(
        matches!(&actions[..], [Action::Listen { .. }]),
        "{actions:?}"
    );
}

#[test]
fn asked_to_send_it_tells_its_stage_mixed_or_alone() {
    let mut module = Tones::new();
    // Not before it listens on the leg.
    let back = words(&asked(&mut module, "send 1 2"));
    assert_eq!(back, [(7, "error send: listen first".to_string())]);

    asked(&mut module, "listen 100 1124 1197 1275");
    let told = |actions: Vec<Action>| match &actions[..] {
        [Action::Tell {
            call: 42,
            leg: 1,
            word,
        }] => word.clone(),
        other => panic!("{other:?}"),
    };
    let word = send_word(&[Some(2), None, Some(0)], false);
    assert_eq!(word, "send 2 - 0");
    assert_eq!(told(asked(&mut module, &word)), [MIXED, 2, PAUSE, 0]);
    let word = send_word(&[Some(1), Some(1)], true);
    assert_eq!(word, "send alone 1 1");
    assert_eq!(told(asked(&mut module, &word)), [ALONE, 1, 1]);
}

#[test]
fn asked_to_stop_or_when_the_call_ends_it_lets_go_of_the_leg() {
    let mut module = Tones::new();
    asked(&mut module, "listen 100 1124 1197");
    let actions = asked(&mut module, "stop");
    assert!(
        matches!(
            &actions[..],
            [Action::Listen {
                call: 42,
                leg: 1,
                stage: None
            }]
        ),
        "{actions:?}"
    );
    // Stopped twice is stopped; and nothing is heard for the leg after.
    assert!(asked(&mut module, "stop").is_empty());
    let mut actions = Actions::default();
    module.signal(&signal(Kind::Heard, Some(42), Some(1), &[1]), &mut actions);
    assert!(actions.is_empty());

    // The call ends: what it knew of the call is gone.
    asked(&mut module, "listen 100 1124 1197");
    module.signal(&signal(Kind::CallEnded, Some(42), None, b""), &mut actions);
    module.signal(&signal(Kind::Heard, Some(42), Some(1), &[1]), &mut actions);
    assert!(actions.is_empty());
    let back = words(&asked(&mut module, "send 1"));
    assert_eq!(back, [(7, "error send: listen first".to_string())]);
}

#[test]
fn what_it_cannot_read_comes_back_as_an_error() {
    let mut module = Tones::new();
    for (word, error) in [
        ("", "error: listen, send or stop"),
        ("dance", "error: listen, send or stop"),
        ("listen", "error listen: a tone lasts 40 to 200 ms"),
        ("listen 20 1000", "error listen: a tone lasts 40 to 200 ms"),
        (
            "listen 100",
            "error listen: 1 to 18 tones between 300 and 3400 Hz",
        ),
        (
            "listen 100 1000 x",
            "error listen: 1 to 18 tones between 300 and 3400 Hz",
        ),
        (
            "listen 100 50",
            "error listen: 1 to 18 tones between 300 and 3400 Hz",
        ),
    ] {
        assert_eq!(
            words(&asked(&mut module, word)),
            [(7, error.to_string())],
            "{word}"
        );
    }
    let nineteen = listen_word(&[1000.0; 19], 100);
    assert_eq!(words(&asked(&mut module, &nineteen)).len(), 1);
    let eighteen = listen_word(&[1000.0; 18], 100);
    assert!(matches!(
        &asked(&mut module, &eighteen)[..],
        [Action::Listen { .. }, _]
    ));
    for word in ["send 1 x", "send 18", "send 1 alone"] {
        assert_eq!(
            words(&asked(&mut module, word)),
            [(
                7,
                "error send: a tone is its place in the set, or -".to_string()
            )],
            "{word}"
        );
    }
    // A word that names no leg, or is no text.
    let mut actions = Actions::default();
    module.signal(&signal(Kind::Word, Some(42), None, b"stop"), &mut actions);
    module.signal(
        &signal(Kind::Word, Some(42), Some(1), &[0xff, 0xfe]),
        &mut actions,
    );
    assert_eq!(actions.take().len(), 2);
}
