//! A script replaced while the node runs: new calls take the new
//! version, calls in progress keep the one they started with, a version
//! is let go when its last call ends, and one that does not load changes
//! nothing.

use script::{Latest, Scripts, Version};
use signal::{Actions, Key, Kind, Module, Signal, SignalId};
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Instant;

fn signal(kind: Kind, call: Option<u64>) -> Signal<'static> {
    Signal {
        id: SignalId(1),
        kind,
        call,
        leg: Some(0),
        passed_on: false,
        cause: None,
        from: b"",
        to: b"",
        secure: false,
        content_type: b"",
        body: b"",
        wire_id: b"",
        code: None,
        key: None,
        heard: None,
        module: None,
    }
}

fn version(text: &str, id: &str) -> Version {
    Version::new("test.lua", text, id)
}

/// The module of one core, and the lines its scripts log.
fn module(latest: &Arc<Latest>) -> (Scripts, Rc<RefCell<Vec<String>>>) {
    let lines = Rc::new(RefCell::new(Vec::new()));
    let sink = lines.clone();
    let module = Scripts::with_log(
        latest.clone(),
        Box::new(move |line| sink.borrow_mut().push(line.to_string())),
    )
    .unwrap();
    (module, lines)
}

fn tell(module: &mut Scripts, signal: &Signal<'_>) {
    module.signal(signal, &mut Actions::default());
}

fn started(module: &mut Scripts, call: u64) {
    let mut started = signal(Kind::CallStarted, Some(call));
    (started.from, started.to) = (b"sip:alice@a", b"sip:4100@b");
    tell(module, &started);
}

fn key(module: &mut Scripts, call: u64, key: u8) {
    let mut pressed = signal(Kind::Key, Some(call));
    pressed.key = Some(Key { key, held_ms: 80 });
    tell(module, &pressed);
}

fn ended(module: &mut Scripts, call: u64) {
    tell(module, &signal(Kind::CallEnded, Some(call)));
}

/// A turn of the core, where a new version is taken.
fn turn(module: &mut Scripts) {
    module.poll(Instant::now(), &mut Actions::default());
}

const WAITS: &str = r#"
    function on_call(call)
      log("NAME " .. call.id)
      local what, key = call:wait()
      log("NAME " .. call.id .. " " .. what .. " " .. key)
    end
"#;

#[test]
fn new_calls_take_a_new_version_and_calls_in_progress_keep_theirs() {
    let latest = Arc::new(Latest::new(version(&WAITS.replace("NAME", "one"), "v1")).unwrap());
    let (mut module, lines) = module(&latest);
    started(&mut module, 42);
    latest
        .offer(version(&WAITS.replace("NAME", "two"), "v2"))
        .unwrap();
    assert_eq!(latest.id(), "v2");
    turn(&mut module);
    started(&mut module, 43);
    assert_eq!(module.versions(), 2);
    key(&mut module, 42, b'1');
    key(&mut module, 43, b'2');
    assert_eq!(
        *lines.borrow(),
        ["one 42", "two 43", "one 42 key 1", "two 43 key 2"]
    );
    // The older version goes with its last call; the newest stays.
    ended(&mut module, 42);
    assert_eq!(module.versions(), 1);
    ended(&mut module, 43);
    assert_eq!(module.versions(), 1);
    assert_eq!(module.errors(), 0);
}

#[test]
fn a_version_that_does_not_load_is_refused_and_changes_nothing() {
    let latest = Arc::new(Latest::new(version(&WAITS.replace("NAME", "one"), "v1")).unwrap());
    let (mut module, lines) = module(&latest);
    let refused = latest
        .offer(version("function on_call(call)\n", "v2"))
        .unwrap_err();
    assert!(refused.contains("test.lua"), "{refused}");
    // One whose top level fails, or never ends, alike.
    assert!(latest
        .offer(version("error('no')", "v3"))
        .unwrap_err()
        .contains("no"));
    assert!(latest
        .offer(version("while true do end", "v4"))
        .unwrap_err()
        .contains("too many steps"));
    assert_eq!(latest.id(), "v1");
    turn(&mut module);
    started(&mut module, 44);
    assert_eq!(*lines.borrow(), ["one 44"]);
    assert_eq!(module.versions(), 1);
    // Nor does the first version start a node if it does not load.
    assert!(Latest::new(version("function (", "v0")).is_err());
}

#[test]
fn a_call_keeps_the_version_whose_handlers_saw_it_start() {
    let ends =
        |name: &str| format!(r#"function on_call_ended(call) log("{name} ended " .. call) end"#);
    let latest = Arc::new(Latest::new(version(&ends("one"), "v1")).unwrap());
    let (mut module, lines) = module(&latest);
    started(&mut module, 42);
    latest.offer(version(&ends("two"), "v2")).unwrap();
    turn(&mut module);
    started(&mut module, 43);
    ended(&mut module, 42);
    ended(&mut module, 43);
    assert_eq!(*lines.borrow(), ["one ended 42", "two ended 43"]);
    assert_eq!(module.versions(), 1);
}

/// The core asks a module once for the kinds it wants, so the module
/// wants every kind a version could handle: a new version may handle
/// more than the first.
#[test]
fn a_new_version_may_handle_what_the_first_did_not() {
    let latest = Arc::new(Latest::new(version("function on_word() end", "v1")).unwrap());
    let (mut module, lines) = module(&latest);
    assert_eq!(
        module.kinds(),
        [
            Kind::CallStarted,
            Kind::CallAnswered,
            Kind::CallEnded,
            Kind::Key,
            Kind::CalleeAnswered,
            Kind::CalleeEnded,
            Kind::CalleeProgress,
        ]
    );
    assert_eq!(module.name(), "script");
    latest
        .offer(version(
            r#"function on_call(call) log("two " .. call.id) end"#,
            "v2",
        ))
        .unwrap();
    turn(&mut module);
    started(&mut module, 42);
    assert_eq!(*lines.borrow(), ["two 42"]);
}

#[test]
fn a_word_about_no_call_goes_to_the_newest_version() {
    let words = |name: &str| {
        format!(
            r#"function on_word(from, call, leg, text) log("{name} " .. tostring(call) .. " " .. text) end"#
        )
    };
    let latest = Arc::new(Latest::new(version(&words("one"), "v1")).unwrap());
    let (mut module, lines) = module(&latest);
    started(&mut module, 42);
    latest.offer(version(&words("two"), "v2")).unwrap();
    turn(&mut module);
    let mut word = signal(Kind::Word, None);
    (word.from, word.body, word.module) = (b"tones", b"hi", Some(1));
    tell(&mut module, &word);
    word.call = Some(42);
    tell(&mut module, &word);
    assert_eq!(*lines.borrow(), ["two nil hi", "one 42 hi"]);
}

/// Each core loads a new version once, on its next turn, however many
/// turns follow.
#[test]
fn each_core_loads_a_new_version_once() {
    let latest = Arc::new(Latest::new(version("", "v1")).unwrap());
    let (mut first, first_lines) = module(&latest);
    let (mut second, second_lines) = module(&latest);
    latest.offer(version(r#"log("loaded")"#, "v2")).unwrap();
    for _ in 0..3 {
        turn(&mut first);
        turn(&mut second);
    }
    assert_eq!(*first_lines.borrow(), ["loaded"]);
    assert_eq!(*second_lines.borrow(), ["loaded"]);
    // A version offered twice before a core's turn is loaded once.
    latest.offer(version(r#"log("three")"#, "v3")).unwrap();
    latest.offer(version(r#"log("four")"#, "v4")).unwrap();
    turn(&mut first);
    turn(&mut first);
    assert_eq!(*first_lines.borrow(), ["loaded", "four"]);
}

/// A call that starts after a version was taken gets it, even before the
/// core's next turn.
#[test]
fn a_call_after_the_offer_gets_the_new_version_before_the_next_turn() {
    let says = |name: &str| format!(r#"function on_call(call) log("{name} " .. call.id) end"#);
    let latest = Arc::new(Latest::new(version(&says("one"), "v1")).unwrap());
    let (mut module, lines) = module(&latest);
    latest.offer(version(&says("two"), "v2")).unwrap();
    started(&mut module, 42);
    assert_eq!(*lines.borrow(), ["two 42"]);
}
