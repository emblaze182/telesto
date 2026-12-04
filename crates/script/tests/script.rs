//! The script module: a script's handlers are called for what happens on
//! calls, what it asks for is carried out, and a script that misbehaves
//! is stopped without harm.

use script::Script;
use signal::{Action, Actions, Cause, Key, Kind, Module, Signal, SignalId, Target, To, Verdict};
use std::cell::RefCell;
use std::rc::Rc;

fn signal(kind: Kind) -> Signal<'static> {
    Signal {
        id: SignalId(1),
        kind,
        call: Some(42),
        leg: Some(1),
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

/// A script, and the lines it logs.
fn load(source: &str) -> (Script, Rc<RefCell<Vec<String>>>) {
    let lines = Rc::new(RefCell::new(Vec::new()));
    let sink = lines.clone();
    let script = Script::load_with_log(
        source,
        "test.lua",
        Box::new(move |line| sink.borrow_mut().push(line.to_string())),
    )
    .unwrap();
    (script, lines)
}

/// The words a script asked for with one signal.
fn words(
    script: &mut Script,
    signal: &Signal<'_>,
) -> Vec<(String, Option<u64>, Option<usize>, String)> {
    let mut actions = Actions::default();
    assert_eq!(script.signal(signal, &mut actions), Verdict::NotMine);
    actions
        .take()
        .into_iter()
        .map(|action| match action {
            Action::Word {
                to: To::Name(to),
                call,
                leg,
                body,
            } => (to, call, leg, String::from_utf8(body).unwrap()),
            other => panic!("{other:?}"),
        })
        .collect()
}

#[test]
fn each_handler_is_called_with_what_happened() {
    let (mut script, lines) = load(
        r#"
        function on_call_started(call, from, to) log("started " .. call .. " " .. from .. " " .. to) end
        function on_call_answered(call, leg) log("answered " .. call .. " " .. leg) end
        function on_call_ended(call, cause) log("ended " .. call .. " " .. cause) end
        function on_key(call, leg, key, held_ms) log("key " .. call .. " " .. leg .. " " .. key .. " " .. held_ms) end
        function on_word(from, call, leg, text) log("word " .. from .. " " .. tostring(call) .. " " .. tostring(leg) .. " " .. text) end
        "#,
    );
    assert_eq!(script.name(), "script");
    // Words come to it without being named as a kind.
    assert_eq!(
        script.kinds(),
        [
            Kind::CallStarted,
            Kind::CallAnswered,
            Kind::CallEnded,
            Kind::Key
        ]
    );
    let mut actions = Actions::default();
    let mut started = signal(Kind::CallStarted);
    (started.from, started.to) = (b"sip:alice@a", b"sip:4100@b");
    script.signal(&started, &mut actions);
    script.signal(&signal(Kind::CallAnswered), &mut actions);
    let mut key = signal(Kind::Key);
    key.key = Some(Key {
        key: b'#',
        held_ms: 120,
    });
    script.signal(&key, &mut actions);
    let mut word = signal(Kind::Word);
    (word.from, word.body, word.module) = (b"tones", b"heard 2 - 0", Some(3));
    script.signal(&word, &mut actions);
    (word.call, word.leg) = (None, None);
    script.signal(&word, &mut actions);
    let mut ended = signal(Kind::CallEnded);
    ended.cause = Some(Cause::NoAnswer);
    script.signal(&ended, &mut actions);
    // A kind it has no handler for is nothing to it.
    script.signal(&signal(Kind::Info), &mut actions);
    assert_eq!(
        *lines.borrow(),
        [
            "started 42 sip:alice@a sip:4100@b",
            "answered 42 1",
            "key 42 1 # 120",
            "word tones 42 1 heard 2 - 0",
            "word tones nil nil heard 2 - 0",
            "ended 42 no_answer",
        ]
    );
    assert!(actions.is_empty());
    assert_eq!(script.errors(), 0);
}

#[test]
fn a_script_asks_only_for_the_kinds_it_handles() {
    let (script, _) = load("function on_key() end");
    assert_eq!(script.kinds(), [Kind::Key]);
    let (script, _) = load("function on_word() end  on_key = 5");
    assert!(script.kinds().is_empty());
}

/// The use it is for: a script has a leg listened to for tones by the
/// tones module, and answers a sequence it is told of with another.
#[test]
fn a_script_uses_another_module_by_words() {
    let (mut script, _) = load(
        r#"
        local set = "1124 1197 1275 1358"
        function on_call_answered(call, leg)
          word("tones", call, 0, "listen 100 " .. set)
        end
        function on_word(from, call, leg, text)
          if from == "tones" and text == "heard 0 1 2" then
            word("tones", call, leg, "send alone 3 3")
            word("tones", call, leg, "stop")
          end
        end
        "#,
    );
    assert_eq!(
        words(&mut script, &signal(Kind::CallAnswered)),
        [(
            "tones".to_string(),
            Some(42),
            Some(0),
            "listen 100 1124 1197 1275 1358".to_string()
        )]
    );
    let mut heard = signal(Kind::Word);
    (heard.from, heard.leg, heard.body) = (b"tones", Some(0), b"heard 0 1 2");
    assert_eq!(
        words(&mut script, &heard),
        [
            (
                "tones".to_string(),
                Some(42),
                Some(0),
                "send alone 3 3".to_string()
            ),
            ("tones".to_string(), Some(42), Some(0), "stop".to_string()),
        ]
    );
    heard.body = b"heard 2 2";
    assert!(words(&mut script, &heard).is_empty());
}

#[test]
fn a_script_keeps_what_it_knows_between_events() {
    let (mut script, lines) = load(
        r#"
        local keys = {}
        function on_key(call, leg, key)
          keys[call] = (keys[call] or "") .. key
          if #keys[call] == 3 then log(keys[call]) keys[call] = nil end
        end
        "#,
    );
    let mut actions = Actions::default();
    for pressed in *b"42#7" {
        let mut key = signal(Kind::Key);
        key.key = Some(Key {
            key: pressed,
            held_ms: 0,
        });
        script.signal(&key, &mut actions);
    }
    assert_eq!(*lines.borrow(), ["42#"]);
}

#[test]
fn a_script_has_no_way_out_of_its_box() {
    let (_, lines) = load(
        r#"
        for _, name in ipairs({"io", "os", "debug", "package", "require", "load", "loadstring",
                               "dofile", "loadfile", "collectgarbage", "coroutine"}) do
          if _G[name] ~= nil then log("has " .. name) end
        end
        log(string.upper("ok") .. " " .. math.floor(2.5) .. " " .. table.concat({1, 2}, ","))
        "#,
    );
    assert_eq!(*lines.borrow(), ["OK 2 1,2"]);
}

#[test]
fn a_script_that_cannot_be_loaded_says_why() {
    let error = Script::load("function on_key(", "bad.lua").err().unwrap();
    assert!(error.starts_with("bad.lua: "), "{error}");
    let error = Script::load("error('no good')", "bad.lua").err().unwrap();
    assert!(error.contains("no good"), "{error}");
    // One that never ends at its top level is stopped too.
    let error = Script::load("while true do end", "bad.lua").err().unwrap();
    assert!(error.contains("too many steps"), "{error}");
}

#[test]
fn a_handler_that_fails_or_never_ends_is_stopped_and_the_next_event_handled() {
    let (mut script, lines) = load(
        r#"
        local calls = 0
        function on_call_answered(call, leg)
          calls = calls + 1
          if calls == 1 then
            word("tones", call, leg, "stop")
            error("oops")
          elseif calls == 2 then
            while true do end
          elseif calls == 3 then
            local hog = {}
            while true do hog[#hog + 1] = string.rep("x", 1000000) end
          end
          log("fine " .. calls)
        end
        "#,
    );
    let answered = signal(Kind::CallAnswered);
    // What it asked for before it failed is still carried out.
    assert_eq!(words(&mut script, &answered).len(), 1);
    assert!(words(&mut script, &answered).is_empty());
    assert!(words(&mut script, &answered).is_empty());
    assert!(words(&mut script, &answered).is_empty());
    let lines = lines.borrow();
    assert_eq!(lines.len(), 4, "{lines:?}");
    assert!(lines[0].contains("oops"), "{lines:?}");
    assert!(lines[1].contains("too many steps"), "{lines:?}");
    assert!(lines[2].contains("memory"), "{lines:?}");
    assert_eq!(lines[3], "fine 4");
    assert_eq!(script.errors(), 3);
}

/// A script is the far end of a call: it answers the call
/// itself when it starts, is told the answer with no leg, and hangs up.
#[test]
fn a_script_answers_a_call_itself_and_hangs_up() {
    let (mut script, lines) = load(
        r##"
        function on_call_started(call, from, to)
          if to:find("4200") then answer(call) end
        end
        function on_call_answered(call, leg)
          log("answered " .. call .. " by " .. tostring(leg))
        end
        function on_key(call, leg, key, held_ms)
          if key == "#" then hangup(call) end
          hangup(-1)
        end
        "##,
    );
    let wanted = |script: &mut Script, signal: &Signal<'_>| {
        let mut actions = Actions::default();
        script.signal(signal, &mut actions);
        actions.take()
    };
    let started = Signal {
        to: b"sip:4200@node",
        leg: Some(0),
        ..signal(Kind::CallStarted)
    };
    assert!(matches!(
        wanted(&mut script, &started)[..],
        [Action::AnswerCall(42)]
    ));
    let other = Signal {
        to: b"sip:4100@node",
        ..started
    };
    assert!(wanted(&mut script, &other).is_empty());

    let answered = Signal {
        leg: None,
        ..signal(Kind::CallAnswered)
    };
    assert!(wanted(&mut script, &answered).is_empty());
    assert_eq!(*lines.borrow(), ["answered 42 by nil"]);

    let key = |key| Signal {
        leg: Some(0),
        key: Some(Key { key, held_ms: 80 }),
        ..signal(Kind::Key)
    };
    assert!(wanted(&mut script, &key(b'5')).is_empty());
    assert!(matches!(
        wanted(&mut script, &key(b'#'))[..],
        [Action::EndCall(42, Cause::Normal)]
    ));
    assert_eq!(script.errors(), 0);
}

// ---- A script for a call, which runs from top to bottom and waits ----

use std::time::{Duration, Instant};

/// The first example: the node is the far
/// end of a call and runs a protocol of tone sequences on it.
const FAR_END: &str = r#"
    function on_call(call)
      if call.to.user ~= "4200" then return end

      local caller = call:answer()
      local tones = caller:tool("tones", {
        set = {1981, 1124, 1197, 1275, 1358, 1446, 1540, 1640, 1747, 1860, 2110},
        tone_ms = 100,
      })

      local id = tones:hear(5000)
      if not id then return call:hangup("no_answer") end

      log("unit " .. id .. " called from " .. call.from.user)
      tones:send("9 9 2")

      local status = tones:hear(3000)
      if status == "4 7 1" then
        tones:send("0 0 0")
      end
      call:hangup()
    end
"#;

/// What a script asked for, in short.
#[derive(Debug, PartialEq)]
enum Did {
    Answer(u64),
    Hangup(u64, Cause),
    Dial(u64, String),
    GiveUp(u64, Cause),
    Hold(u64),
    Route(u64),
    Word(String, Option<usize>, String),
}

fn did(actions: &mut Actions) -> Vec<Did> {
    actions
        .take()
        .into_iter()
        .map(|action| match action {
            Action::AnswerCall(call) => Did::Answer(call),
            Action::EndCall(call, cause) => Did::Hangup(call, cause),
            // Several targets, with spaces between.
            Action::Dial { call, targets } => Did::Dial(
                call,
                targets.iter().map(shown).collect::<Vec<_>>().join(" "),
            ),
            Action::EndCallee(call, cause) => Did::GiveUp(call, cause),
            Action::HoldCall(call) => Did::Hold(call),
            Action::RouteCall(call) => Did::Route(call),
            Action::Word {
                to: To::Name(to),
                leg,
                body,
                ..
            } => Did::Word(to, leg, String::from_utf8(body).unwrap()),
            other => panic!("{other:?}"),
        })
        .collect()
}

/// A target as a test reads it: its URI, or `route`, and its options
/// in braces where it has any.
fn shown(target: &Target) -> String {
    let uri = target.uri.clone().unwrap_or_else(|| "route".into());
    let mut options: Vec<String> = [
        ("ring", target.options.ring),
        ("response", target.options.response),
        ("connect", target.options.connect),
    ]
    .into_iter()
    .filter_map(|(name, time)| Some(format!("{name}={}", time?.as_millis())))
    .collect();
    if let Some(names) = target.options.names {
        options.push(format!("names={names}"));
    }
    if let Some(tls) = target.options.tls {
        options.push(format!("tls={tls:?}"));
    }
    if let Some(name) = &target.tls_domain {
        options.push(format!("tls_domain={name}"));
    }
    match options.is_empty() {
        true => uri,
        false => format!("{uri}{{{}}}", options.join(",")),
    }
}

/// A script with a call to 4200 from 17 that it has just been told of.
struct Calling {
    script: Script,
    lines: Rc<RefCell<Vec<String>>>,
    now: Instant,
}

impl Calling {
    fn new(source: &str) -> Self {
        let (script, lines) = load(source);
        let mut calling = Self {
            script,
            lines,
            now: Instant::now(),
        };
        calling.after(0);
        calling
    }

    fn signal(&mut self, signal: &Signal<'_>) -> Vec<Did> {
        let mut actions = Actions::default();
        self.script.signal(signal, &mut actions);
        did(&mut actions)
    }

    fn start(&mut self, to: &'static [u8]) -> Vec<Did> {
        self.signal(&Signal {
            from: b"sip:17@192.0.2.7",
            to,
            leg: Some(0),
            ..signal(Kind::CallStarted)
        })
    }

    /// The node answered.
    fn answered(&mut self) -> Vec<Did> {
        self.signal(&Signal {
            leg: None,
            ..signal(Kind::CallAnswered)
        })
    }

    /// The tones module says something of the caller's leg.
    fn tones(&mut self, text: &'static str) -> Vec<Did> {
        self.signal(&Signal {
            from: b"tones",
            body: text.as_bytes(),
            leg: Some(0),
            module: Some(0),
            ..signal(Kind::Word)
        })
    }

    fn ended(&mut self) -> Vec<Did> {
        self.signal(&Signal {
            cause: Some(Cause::Normal),
            leg: Some(0),
            ..signal(Kind::CallEnded)
        })
    }

    /// The core's turn, this many milliseconds on.
    fn after(&mut self, ms: u64) -> Vec<Did> {
        self.now += Duration::from_millis(ms);
        let mut actions = Actions::default();
        self.script.poll(self.now, &mut actions);
        did(&mut actions)
    }
}

fn to_tones(text: &str) -> Did {
    Did::Word("tones".into(), Some(0), text.into())
}

#[test]
fn a_script_runs_a_call_from_top_to_bottom_and_waits_where_it_waits() {
    let mut c = Calling::new(FAR_END);
    assert_eq!(c.start(b"sip:4200@node"), [Did::Answer(42)]);
    // It waits for the answer, then has the caller listened to and
    // waits for a sequence.
    assert_eq!(c.after(1_000), []);
    assert_eq!(
        c.answered(),
        [to_tones(
            "listen 100 1981 1124 1197 1275 1358 1446 1540 1640 1747 1860 2110"
        )]
    );
    assert_eq!(c.after(4_000), []);
    // The unit's number comes: it is acknowledged, alone on the line,
    // and the script goes on when the three tones are sent.
    assert_eq!(c.tones("heard 3 5 8"), [to_tones("send alone 9 9 2")]);
    assert_eq!(*c.lines.borrow(), ["unit 3 5 8 called from 17"]);
    assert_eq!(c.after(200), []);
    assert_eq!(c.after(200), []);
    // The status, the last word, and the hangup after it is sent.
    assert_eq!(c.tones("heard 4 7 1"), [to_tones("send alone 0 0 0")]);
    assert_eq!(c.after(200), []);
    assert_eq!(c.after(200), [Did::Hangup(42, Cause::Normal)]);
    assert_eq!(c.ended(), []);
    assert_eq!(c.after(10_000), []);
    assert_eq!(c.script.errors(), 0);
    assert_eq!(c.script.running(), 0);
}

#[test]
fn a_wait_ends_when_its_time_is_up() {
    let mut c = Calling::new(FAR_END);
    c.start(b"sip:4200@node");
    c.answered();
    assert_eq!(c.after(4_900), []);
    // Nothing heard in 5 s: the script hangs up.
    assert_eq!(c.after(200), [Did::Hangup(42, Cause::NoAnswer)]);
    assert_eq!(c.script.running(), 0);

    // Another status than the one looked for: hung up without a word.
    let mut c = Calling::new(FAR_END);
    c.start(b"sip:4200@node");
    c.answered();
    c.tones("heard 1 2 3");
    c.after(400);
    assert_eq!(c.tones("heard 6 6 6"), [Did::Hangup(42, Cause::Normal)]);
}

#[test]
fn a_call_the_script_leaves_alone_goes_its_way() {
    let mut c = Calling::new(FAR_END);
    assert_eq!(c.start(b"sip:4100@node"), []);
    assert_eq!(c.script.running(), 0);
    // A callee answered it: nothing of the script's.
    let answered = Signal {
        leg: Some(1),
        ..signal(Kind::CallAnswered)
    };
    assert_eq!(c.signal(&answered), []);
    assert_eq!(c.ended(), []);
}

#[test]
fn what_is_heard_while_the_script_does_something_else_is_kept_for_it() {
    let mut c = Calling::new(FAR_END);
    c.start(b"sip:4200@node");
    c.answered();
    c.tones("heard 3 5 8");
    // The status comes while the acknowledgement is still being sent.
    assert_eq!(c.tones("heard 4 7 1"), []);
    assert_eq!(c.after(400), [to_tones("send alone 0 0 0")]);
    assert_eq!(c.after(400), [Did::Hangup(42, Cause::Normal)]);
}

#[test]
fn a_call_that_ends_takes_its_script_with_it() {
    let mut c = Calling::new(FAR_END);
    c.start(b"sip:4200@node");
    c.answered();
    assert_eq!(c.script.running(), 1);
    assert_eq!(c.ended(), []);
    assert_eq!(c.script.running(), 0);
    // Its wait's time comes and nothing happens.
    assert_eq!(c.after(6_000), []);
    assert_eq!(c.tones("heard 3 5 8"), []);
    assert_eq!(c.script.errors(), 0);
}

#[test]
fn a_call_the_node_answered_is_hung_up_when_its_script_ends_or_fails() {
    // The script forgets to hang up.
    let mut c = Calling::new(
        r#"
        function on_call(call)
          local caller = call:answer()
          call:sleep(300)
        end
        "#,
    );
    assert_eq!(c.start(b"sip:1@node"), [Did::Answer(42)]);
    assert_eq!(c.answered(), []);
    assert_eq!(c.after(200), []);
    assert_eq!(c.after(200), [Did::Hangup(42, Cause::Normal)]);

    // The script fails after the answer.
    let mut c = Calling::new(
        r#"
        function on_call(call)
          call:answer()
          local nothing = nil
          nothing.field = 1
        end
        "#,
    );
    c.start(b"sip:1@node");
    assert_eq!(c.answered(), [Did::Hangup(42, Cause::Normal)]);
    assert_eq!(c.script.errors(), 1);
    // The script's name and the line.
    assert!(
        c.lines.borrow()[0].contains("test.lua\"]:5:"),
        "{:?}",
        c.lines
    );

    // One that never ends is stopped, and the next call is handled.
    let mut c = Calling::new(
        r#"
        function on_call(call)
          if call.to.user == "loop" then while true do end end
          call:answer()
        end
        "#,
    );
    assert_eq!(c.start(b"sip:loop@node"), []);
    assert_eq!(c.script.errors(), 1);
    assert_eq!(c.start(b"sip:1@node"), [Did::Answer(42)]);
}

#[test]
fn a_call_has_its_parties_and_a_script_cannot_wait_outside_a_call() {
    let mut c = Calling::new(
        r#"
        function on_call(call)
          log(call.id .. " " .. call.from.user .. " " .. call.from.host .. " " .. call.to.uri)
          log(tostring(coroutine))
          log(tostring(call:alive()))
        end
        "#,
    );
    c.start(b"sip:4200@node");
    assert_eq!(
        *c.lines.borrow(),
        ["42 17 192.0.2.7 sip:4200@node", "nil", "true"]
    );
}

/// `call.secure`: the call came to a `sips:` URI over TLS.
#[test]
fn a_call_says_whether_it_came_securely() {
    let mut c = Calling::new(
        r#"
        function on_call(call)
          log(call.to.uri .. " " .. tostring(call.secure))
        end
        "#,
    );
    c.start(b"sip:4200@node");
    c.signal(&Signal {
        from: b"sip:17@192.0.2.7",
        to: b"sips:4200@node",
        leg: Some(0),
        secure: true,
        ..signal(Kind::CallStarted)
    });
    assert_eq!(
        *c.lines.borrow(),
        ["sip:4200@node false", "sips:4200@node true"]
    );
}

// ---- The second example: keys, and whatever comes next ----

const PIN: &str = r##"
    function on_call(call)
      local caller = call:answer()
      local pin, last = "", nil

      while call:alive() do
        local what, value, leg = call:wait(10000)
        if what == "key" then
          last = leg
          if value == "#" then break end
          pin = pin .. value
        elseif what == "timeout" then
          return call:hangup("no_answer")
        end
      end

      if pin == "1234" then
        log("verified, the last key on leg " .. tostring(last))
        call:hangup()
      else
        call:hangup("rejected")
      end
    end
"##;

impl Calling {
    fn key(&mut self, key: u8) -> Vec<Did> {
        self.signal(&Signal {
            leg: Some(0),
            key: Some(Key { key, held_ms: 80 }),
            ..signal(Kind::Key)
        })
    }
}

#[test]
fn a_script_waits_for_whatever_comes_next_and_collects_keys() {
    let mut c = Calling::new(PIN);
    c.start(b"sip:4200@node");
    assert_eq!(c.answered(), []);
    for key in *b"1234" {
        assert_eq!(c.after(2_000), []);
        assert_eq!(c.key(key), []);
    }
    assert_eq!(c.key(b'#'), [Did::Hangup(42, Cause::Normal)]);
    assert_eq!(*c.lines.borrow(), ["verified, the last key on leg 0"]);

    // A wrong number is turned away with its cause.
    let mut c = Calling::new(PIN);
    c.start(b"sip:4200@node");
    c.answered();
    c.key(b'9');
    assert_eq!(c.key(b'#'), [Did::Hangup(42, Cause::Rejected)]);

    // No key for 10 s after the last one.
    let mut c = Calling::new(PIN);
    c.start(b"sip:4200@node");
    c.answered();
    c.after(9_000);
    c.key(b'1');
    assert_eq!(c.after(9_000), []);
    assert_eq!(c.after(2_000), [Did::Hangup(42, Cause::NoAnswer)]);
    assert_eq!(c.script.errors(), 0);
}

#[test]
fn keys_and_words_that_come_while_the_script_is_busy_wait_for_it_in_order() {
    let mut c = Calling::new(
        r#"
        function on_call(call)
          call:answer()
          call:sleep(1000)
          for n = 1, 4 do
            local what, value, leg, from = call:wait(500)
            log(what .. " " .. tostring(value) .. " " .. tostring(leg) .. " " .. tostring(from))
          end
          call:hangup("busy")
        end
        "#,
    );
    c.start(b"sip:1@node");
    c.answered();
    c.key(b'7');
    c.tones("heard 1 2 3");
    c.key(b'*');
    assert_eq!(c.after(1_100), []);
    assert_eq!(c.after(600), [Did::Hangup(42, Cause::Busy)]);
    assert_eq!(
        *c.lines.borrow(),
        [
            "key 7 0 nil",
            "heard 1 2 3 0 nil",
            "key * 0 nil",
            "timeout nil nil nil"
        ]
    );
}

/// The second example whole: the caller is asked for a number, and the
/// right one is noted in the call's record and passed on to a desk; the
/// script goes on when that is over.
const DESK: &str = r##"
    function on_call(call)
      local caller = call:answer()
      local pin = ""

      while call:alive() do
        local what, value = call:wait(10000)
        if what == "key" then
          if value == "#" then break end
          pin = pin .. value
        elseif what == "timeout" then
          return call:hangup("no_answer")
        end
      end

      if pin == "1234" then
        call:set("verified", "yes")
        local talked, why = call:bridge("sip:desk@192.0.2.10")
        log("bridge: " .. tostring(talked) .. " " .. why .. ", verified " .. call:get("verified"))
        if not talked then call:hangup(why) end
      else
        call:hangup("rejected")
      end
    end
"##;

impl Calling {
    fn pin(&mut self) -> Vec<Did> {
        self.start(b"sip:4200@node");
        self.answered();
        for key in *b"1234" {
            self.key(key);
        }
        self.key(b'#')
    }

    fn callee(&mut self, kind: Kind, cause: Option<Cause>) -> Vec<Did> {
        self.signal(&Signal {
            leg: Some(1),
            cause,
            ..signal(kind)
        })
    }
}

#[test]
fn a_script_notes_a_variable_and_passes_the_call_on() {
    let mut c = Calling::new(DESK);
    assert_eq!(
        c.pin(),
        [
            Did::Word("records".into(), None, "set verified yes".into()),
            Did::Dial(42, "sip:desk@192.0.2.10".into()),
        ]
    );
    // The desk answers, they talk, the desk hangs up: the script is at
    // its end, and the call the node answered is hung up.
    assert_eq!(c.callee(Kind::CalleeAnswered, None), []);
    assert_eq!(
        c.key(b'5'),
        [],
        "a key while they talk is not the script's turn"
    );
    assert_eq!(c.after(60_000), []);
    assert_eq!(
        c.callee(Kind::CalleeEnded, Some(Cause::Normal)),
        [Did::Hangup(42, Cause::Normal)]
    );
    assert_eq!(*c.lines.borrow(), ["bridge: true normal, verified yes"]);

    // The desk is busy: the script is told, and hangs up with that.
    let mut c = Calling::new(DESK);
    c.pin();
    assert_eq!(
        c.callee(Kind::CalleeEnded, Some(Cause::Busy)),
        [Did::Hangup(42, Cause::Busy)]
    );
    assert_eq!(*c.lines.borrow(), ["bridge: false busy, verified yes"]);
    assert_eq!(c.script.errors(), 0);
}

// ---- The third example: a call passed on as dialed, with a tool on each side ----

const BOTH_SIDES: &str = r#"
    local SET = {1124, 1197, 1275, 1358, 1446, 1540}

    function on_call(call)
      local callee = call:dial(call.to)
      if not callee then return end

      local from_unit = call.caller:tool("tones", { set = SET, tone_ms = 100 })
      local to_unit = callee:tool("tones", { set = SET, tone_ms = 100 })

      while call:alive() do
        local what, value, leg = call:wait()
        if what == "heard" and leg == call.caller and value == "1 1 2" then
          to_unit:send("5 5 5", { mix = true })
        elseif what == "heard" and leg == callee then
          log("the callee's side said " .. value .. " on leg " .. tostring(leg))
        end
      end
    end
"#;

#[test]
fn a_script_has_a_call_go_on_as_dialed_and_puts_a_tool_on_each_side() {
    let mut c = Calling::new(BOTH_SIDES);
    // As dialed: nothing to ask of the core, the call goes its way.
    assert_eq!(c.start(b"sip:4100@node"), []);
    assert_eq!(c.script.running(), 1);
    // The callee answers, on leg 1: both sides are listened to.
    let answered = Signal {
        leg: Some(1),
        ..signal(Kind::CallAnswered)
    };
    let listen = "listen 100 1124 1197 1275 1358 1446 1540";
    assert_eq!(
        c.signal(&answered),
        [
            Did::Word("tones".into(), Some(0), listen.into()),
            Did::Word("tones".into(), Some(1), listen.into()),
        ]
    );
    // The caller's side says 1 1 2: the callee's side is sent 5 5 5,
    // mixed into what it hears.
    assert_eq!(c.after(60_000), []);
    assert_eq!(c.tones("heard 3 3 3"), []);
    assert_eq!(
        c.tones("heard 1 1 2"),
        [Did::Word("tones".into(), Some(1), "send 5 5 5".into())]
    );
    // What the callee's side says while that is sent is kept.
    let from_callee = Signal {
        from: b"tones",
        body: b"heard 4 4 4",
        leg: Some(1),
        module: Some(0),
        ..signal(Kind::Word)
    };
    assert_eq!(c.signal(&from_callee), []);
    assert_eq!(c.after(400), []);
    assert_eq!(*c.lines.borrow(), ["the callee's side said 4 4 4 on leg 1"]);
    // The call ends: so does the script, and nobody is hung up by it.
    assert_eq!(c.ended(), []);
    assert_eq!(c.script.running(), 0);
    assert_eq!(c.script.errors(), 0);
}

#[test]
fn a_script_sends_a_new_call_to_a_target_of_its_choice() {
    let mut c = Calling::new(
        r#"
        function on_call(call)
          local callee = call:dial("sip:desk@192.0.2.10:5070")
          log("answered on leg " .. tostring(callee))
        end
        "#,
    );
    assert_eq!(
        c.start(b"sip:4100@node"),
        [Did::Dial(42, "sip:desk@192.0.2.10:5070".into())]
    );
    let answered = Signal {
        leg: Some(1),
        ..signal(Kind::CallAnswered)
    };
    // The script is over; the call is not the node's to hang up.
    assert_eq!(c.signal(&answered), []);
    assert_eq!(*c.lines.borrow(), ["answered on leg 1"]);
}

// ---- A callee's progress, and a limit to the time it may ring ----

impl Calling {
    fn progress(&mut self, word: &'static str) -> Vec<Did> {
        self.signal(&Signal {
            leg: Some(1),
            body: word.as_bytes(),
            ..signal(Kind::CalleeProgress)
        })
    }
}

/// `bridge` with a time for the callee to answer in: when it is up the
/// callee is given up, and the script goes on with the caller. That the
/// callee rings meanwhile is not this script's business.
#[test]
fn a_bridge_gives_the_callee_up_when_its_time_is_over() {
    let source = r##"
        function on_call(call)
          call:answer()
          local talked, why = call:bridge("sip:desk@192.0.2.10", 20000)
          log("bridge: " .. tostring(talked) .. " " .. why)
          local what = call:wait(1000)
          log("then " .. what)
        end
    "##;
    let mut c = Calling::new(source);
    c.start(b"sip:4200@node");
    assert_eq!(c.answered(), [Did::Dial(42, "sip:desk@192.0.2.10".into())]);
    assert_eq!(c.progress("ringing"), []);
    assert_eq!(c.after(19_000), []);
    assert_eq!(c.after(1_000), [Did::GiveUp(42, Cause::NoAnswer)]);
    assert!(c.lines.borrow().is_empty(), "it waits for the callee's end");
    assert_eq!(c.callee(Kind::CalleeEnded, Some(Cause::NoAnswer)), []);
    // Nothing of the callee is left over for the script's next wait.
    assert_eq!(c.after(1_000), [Did::Hangup(42, Cause::Normal)]);
    assert_eq!(*c.lines.borrow(), ["bridge: false timeout", "then timeout"]);

    // A callee that answers in time is talked to for as long as it
    // takes: the limit is for its answer.
    let mut c = Calling::new(source);
    c.start(b"sip:4200@node");
    c.answered();
    assert_eq!(c.after(5_000), []);
    assert_eq!(c.callee(Kind::CalleeAnswered, None), []);
    assert_eq!(c.after(3_600_000), []);
    assert_eq!(c.callee(Kind::CalleeEnded, Some(Cause::Normal)), []);
    assert_eq!(*c.lines.borrow(), ["bridge: true normal"]);
    assert_eq!(c.script.errors(), 0);
}

/// A script that wants to know how its callee gets on starts the call
/// to it and waits for whatever comes: that it rings, that its audio is
/// carried, its answer, its end. It gives it up when it likes.
#[test]
fn a_script_starts_a_callee_and_is_told_how_it_gets_on() {
    let source = r##"
        function on_call(call)
          local caller = call:answer()
          call:start("sip:desk@192.0.2.10")
          while true do
            local what, value, leg = call:wait(30000)
            log(what .. " " .. tostring(value) .. " " .. tostring(leg))
            if what == "timeout" then call:giveup("no_answer") end
            if what == "gone" then break end
            if what == "answered" and leg == caller then log("wrong leg") end
          end
          call:hangup("no_answer")
        end
    "##;
    let mut c = Calling::new(source);
    c.start(b"sip:4200@node");
    assert_eq!(c.answered(), [Did::Dial(42, "sip:desk@192.0.2.10".into())]);
    assert_eq!(c.progress("ringing"), []);
    assert_eq!(c.progress("media"), []);
    assert_eq!(c.callee(Kind::CalleeAnswered, None), []);
    assert_eq!(c.key(b'5'), []);
    assert_eq!(
        c.callee(Kind::CalleeEnded, Some(Cause::Normal)),
        [Did::Hangup(42, Cause::NoAnswer)]
    );
    assert_eq!(
        *c.lines.borrow(),
        [
            "ringing nil 1",
            "media nil 1",
            "answered nil 1",
            "key 5 0",
            "gone normal 1"
        ]
    );

    // One that rings and rings: the script's own limit.
    let mut c = Calling::new(source);
    c.start(b"sip:4200@node");
    c.answered();
    assert_eq!(c.progress("ringing"), []);
    assert_eq!(c.after(30_000), [Did::GiveUp(42, Cause::NoAnswer)]);
    assert_eq!(
        c.callee(Kind::CalleeEnded, Some(Cause::NoAnswer)),
        [Did::Hangup(42, Cause::NoAnswer)]
    );
    assert_eq!(
        *c.lines.borrow(),
        ["ringing nil 1", "timeout nil nil", "gone no_answer 1"]
    );
    assert_eq!(c.script.errors(), 0);
}

/// A new call sent on with a time for the answer: when it is up the
/// callee is given up, `dial` says so once it is gone, and the call goes
/// the way of one whose callee did not answer.
#[test]
fn a_new_call_sent_on_has_a_time_for_its_answer() {
    let source = r##"
        function on_call(call)
          local callee, why = call:dial(call.to, 15000)
          log(tostring(callee) .. " " .. tostring(why))
        end
    "##;
    let mut c = Calling::new(source);
    assert_eq!(c.start(b"sip:4200@node"), []);
    assert_eq!(c.progress("ringing"), []);
    assert_eq!(c.after(15_000), [Did::GiveUp(42, Cause::NoAnswer)]);
    assert!(c.lines.borrow().is_empty(), "not before it is gone");
    // The script is over and holds nothing: the core ends the call.
    assert_eq!(c.signal(&all_gone(1, Cause::NoAnswer)), []);
    assert_eq!(*c.lines.borrow(), ["nil timeout"]);

    // Answered in time: the callee's leg, and no time is up later.
    let mut c = Calling::new(source);
    c.start(b"sip:4200@node");
    assert_eq!(
        c.signal(&Signal {
            leg: Some(1),
            ..signal(Kind::CallAnswered)
        }),
        []
    );
    assert_eq!(c.after(60_000), []);
    assert_eq!(*c.lines.borrow(), ["1 nil"]);
    assert_eq!(c.script.errors(), 0);
}

// ---- A new call held while its script decides where it goes ----

/// A script that waits before it says where its call goes has the call
/// held meanwhile, and then sends it where it likes.
#[test]
fn a_call_is_held_while_its_script_decides() {
    let mut c = Calling::new(
        r##"
        function on_call(call)
          call:sleep(200)
          local callee = call:dial("sip:unit@192.0.2.30")
          log("callee " .. tostring(callee))
        end
    "##,
    );
    assert_eq!(c.start(b"sip:4200@node"), [Did::Hold(42)]);
    assert_eq!(c.after(199), []);
    assert_eq!(c.after(1), [Did::Dial(42, "sip:unit@192.0.2.30".into())]);
    c.signal(&Signal {
        leg: Some(1),
        ..signal(Kind::CallAnswered)
    });
    assert_eq!(*c.lines.borrow(), ["callee 1"]);

    // As dialed, by the node's route.
    let mut c = Calling::new("function on_call(call) call:sleep(50) call:dial() end");
    assert_eq!(c.start(b"sip:4200@node"), [Did::Hold(42)]);
    assert_eq!(c.after(50), [Did::Route(42)]);

    // Answered by the node after all.
    let mut c = Calling::new("function on_call(call) call:sleep(50) call:answer() end");
    assert_eq!(c.start(b"sip:4200@node"), [Did::Hold(42)]);
    assert_eq!(c.after(50), [Did::Answer(42)]);

    // Refused.
    let mut c = Calling::new("function on_call(call) call:sleep(50) call:hangup('busy') end");
    assert_eq!(c.start(b"sip:4200@node"), [Did::Hold(42)]);
    assert_eq!(c.after(50), [Did::Hangup(42, Cause::Busy)]);
    assert_eq!(c.script.errors(), 0);
}

/// A script that says at once where its call goes, or says nothing and
/// is over, holds nothing. One that ends, or fails, without having said
/// lets the call go by the node's route.
#[test]
fn a_call_is_not_held_for_nothing_and_not_kept_by_a_script_that_is_over() {
    let mut c = Calling::new("function on_call(call) call:dial() call:sleep(50) end");
    assert_eq!(c.start(b"sip:4200@node"), []);
    assert_eq!(c.after(50), []);

    let mut c = Calling::new("function on_call(call) log('seen') end");
    assert_eq!(c.start(b"sip:4200@node"), []);

    let mut c = Calling::new("function on_call(call) call:sleep(50) end");
    assert_eq!(c.start(b"sip:4200@node"), [Did::Hold(42)]);
    assert_eq!(c.after(50), [Did::Route(42)]);

    let mut c = Calling::new("function on_call(call) call:sleep(50) error('oh') end");
    assert_eq!(c.start(b"sip:4200@node"), [Did::Hold(42)]);
    assert_eq!(c.after(50), [Did::Route(42)]);
    assert_eq!(c.script.errors(), 1);

    // The caller gave up meanwhile: nothing is asked for a call that is
    // over.
    let mut c = Calling::new("function on_call(call) call:sleep(50) call:dial() end");
    assert_eq!(c.start(b"sip:4200@node"), [Did::Hold(42)]);
    assert_eq!(c.ended(), []);
    assert_eq!(c.after(50), []);
}

/// A tone at the script's command, a string in TGML: played toward a
/// leg by the module `play`, once, so many times or for ever, until the
/// leg is quiet again or another tone takes its place.
#[test]
fn a_script_plays_a_tone_toward_a_leg_until_it_is_quiet() {
    let mut c = Calling::new(
        r#"
        function on_call(call)
          local caller = call:answer()
          caller:play("%(1000,4000,425)", -1)
          call:sleep(3000)
          caller:play("v=-10;%(10000,0,350,440)")
          call:sleep(1000)
          caller:quiet()
          call:hangup("busy")
        end
        "#,
    );
    let play = |text: &str| Did::Word("play".into(), Some(0), text.into());
    assert_eq!(c.start(b"sip:4200@node"), [Did::Answer(42)]);
    assert_eq!(c.answered(), [play("tone -1 %(1000,4000,425)")]);
    assert_eq!(c.after(3_000), [play("tone 1 v=-10;%(10000,0,350,440)")]);
    assert_eq!(
        c.after(1_000),
        [play("quiet"), Did::Hangup(42, Cause::Busy)]
    );
    assert_eq!(c.script.errors(), 0);
}

/// A tone the module could not play is a fault of the script, said
/// where it is written: the script fails, as for any error.
#[test]
fn a_tone_that_cannot_be_played_is_an_error_of_the_script() {
    for tone in [
        "",
        "{ hertz = {425} }",
        "'%(100,100)'",
        "'%(100,0,120000)'",
        "'v=loud;%(100,0,425)'",
        "'%(1000,4000,425)', 0",
        "'%(1000,4000,425)', 1.5",
        "'%(1000,4000,425)', 'often'",
    ] {
        let mut c = Calling::new(&format!(
            "function on_call(call)\n  call.caller:play({tone})\nend\n"
        ));
        // It failed before it waited: the call goes its way.
        assert_eq!(c.start(b"sip:4200@node"), [], "{tone}");
        assert_eq!(c.script.errors(), 1, "{tone}");
        let lines = c.lines.borrow();
        // At the line of the script that asked.
        assert!(lines[0].contains("test.lua\"]:2:"), "{tone}: {lines:?}");
        // Saying what is wrong with the tone.
        assert!(lines[0].contains("play: "), "{tone}: {lines:?}");
    }
    // Where in the tone string, as the module reads it.
    let mut c =
        Calling::new("function on_call(call)\n  call.caller:play('%(1000,4000,425);x=3')\nend\n");
    c.start(b"sip:4200@node");
    let lines = c.lines.borrow();
    assert!(lines[0].contains("at character 18"), "{lines:?}");
}

/// The manual's example of a tone: a ringing tone while the callee
/// rings, quiet when it answers, and a busy tone when it does not.
const RINGING: &str = r#"
function on_call(call)
  local caller = call:answer()
  call:start("sip:desk@192.0.2.30")
  while true do
    local what = call:wait(30000)
    if what == "ringing" then
      caller:play("%(1000,4000,425)", -1)
    elseif what == "media" then
      caller:quiet()                  -- the callee's own audio comes
    elseif what == "answered" then
      caller:quiet()
      repeat what = call:wait() until what == "gone"
      return call:hangup()
    else                              -- gone, or 30 s without news
      call:giveup("no_answer")
      caller:play("%(500,500,425)", -1)
      call:sleep(3000)
      return call:hangup("busy")
    end
  end
end
"#;

#[test]
fn the_manual_s_ringing_tone_plays_while_the_callee_rings() {
    let play = |text: &str| Did::Word("play".into(), Some(0), text.into());
    let callee = |kind: Kind, body: &'static [u8]| Signal {
        leg: Some(1),
        body,
        cause: (kind == Kind::CalleeEnded).then_some(Cause::Normal),
        ..signal(kind)
    };
    // It answers.
    let mut c = Calling::new(RINGING);
    assert_eq!(c.start(b"sip:4200@node"), [Did::Answer(42)]);
    assert_eq!(c.answered(), [Did::Dial(42, "sip:desk@192.0.2.30".into())]);
    assert_eq!(
        c.signal(&callee(Kind::CalleeProgress, b"ringing")),
        [play("tone -1 %(1000,4000,425)")]
    );
    assert_eq!(c.after(8_000), []);
    assert_eq!(
        c.signal(&callee(Kind::CalleeAnswered, b"")),
        [play("quiet")]
    );
    assert_eq!(c.after(60_000), []);
    assert_eq!(
        c.signal(&callee(Kind::CalleeEnded, b"")),
        [Did::Hangup(42, Cause::Normal)]
    );
    assert_eq!(c.script.errors(), 0);

    // It rings and rings: given up after 30 s, and a busy tone.
    let mut c = Calling::new(RINGING);
    c.start(b"sip:4200@node");
    c.answered();
    c.signal(&callee(Kind::CalleeProgress, b"ringing"));
    assert_eq!(
        c.after(30_000),
        [
            Did::GiveUp(42, Cause::NoAnswer),
            play("tone -1 %(500,500,425)")
        ]
    );
    assert_eq!(c.after(3_000), [Did::Hangup(42, Cause::Busy)]);
    assert_eq!(c.script.errors(), 0);
}

/// The callees of a call are all gone: as the core tells it, once, with
/// the leg and cause of the last.
fn all_gone(leg: usize, cause: Cause) -> Signal<'static> {
    Signal {
        leg: Some(leg),
        cause: Some(cause),
        ..signal(Kind::CalleeEnded)
    }
}

/// Several targets in one `dial`, all called at once. When none comes,
/// `dial` gives why and the script goes on with the same call: one that
/// waits before it decides holds the call, one that ends without
/// deciding ends it with that cause, one that decides at once holds
/// nothing.
#[test]
fn a_script_dials_several_targets_and_hears_why_when_none_comes() {
    let mut c = Calling::new(
        r#"
        function on_call(call)
          local leg, why = call:dial({ "sip:one@192.0.2.31", "sip:two@192.0.2.32" }, 20000)
          log("first " .. tostring(leg) .. " " .. tostring(why))
          if leg then return end
          call:sleep(100)
          leg = call:dial("sip:three@192.0.2.33")
          log("second " .. tostring(leg))
        end
    "#,
    );
    assert_eq!(
        c.start(b"sip:4200@node"),
        [Did::Dial(
            42,
            "sip:one@192.0.2.31 sip:two@192.0.2.32".into()
        )]
    );
    assert_eq!(c.signal(&all_gone(2, Cause::Busy)), [Did::Hold(42)]);
    assert_eq!(*c.lines.borrow(), ["first nil busy"]);
    assert_eq!(c.after(100), [Did::Dial(42, "sip:three@192.0.2.33".into())]);
    c.signal(&Signal {
        leg: Some(3),
        ..signal(Kind::CallAnswered)
    });
    assert_eq!(c.lines.borrow()[1], "second 3");
    assert_eq!(c.script.errors(), 0);

    let mut c = Calling::new(
        r#"
        function on_call(call)
          if not call:dial({ "sip:one@192.0.2.31", "sip:two@192.0.2.32" }) then
            call:sleep(50)
          end
        end
    "#,
    );
    c.start(b"sip:4200@node");
    assert_eq!(c.signal(&all_gone(1, Cause::NoAnswer)), [Did::Hold(42)]);
    assert_eq!(c.after(50), [Did::Hangup(42, Cause::NoAnswer)]);

    let mut c = Calling::new(
        r#"
        function on_call(call)
          if not call:dial("sip:one@192.0.2.31") then call:hangup("busy") end
        end
    "#,
    );
    c.start(b"sip:4200@node");
    assert_eq!(
        c.signal(&all_gone(1, Cause::Busy)),
        [Did::Hangup(42, Cause::Busy)]
    );
}

/// A time for the answer: when it is up every callee is given up, and
/// `dial` gives `nil, "timeout"` once they are gone. `start` and
/// `bridge` take a list too.
#[test]
fn a_dial_whose_time_is_up_gives_its_callees_up_and_says_timeout() {
    let mut c = Calling::new(
        r#"
        function on_call(call)
          local leg, why = call:dial({ "sip:one@192.0.2.31", "sip:two@192.0.2.32" }, 1000)
          log(tostring(leg) .. " " .. why)
          call:dial("sip:three@192.0.2.33")
        end
    "#,
    );
    c.start(b"sip:4200@node");
    assert_eq!(c.after(1_000), [Did::GiveUp(42, Cause::NoAnswer)]);
    assert_eq!(
        c.signal(&all_gone(2, Cause::NoAnswer)),
        [Did::Dial(42, "sip:three@192.0.2.33".into())]
    );
    assert_eq!(*c.lines.borrow(), ["nil timeout"]);

    let mut c = Calling::new(
        r#"
        function on_call(call)
          call:answer()
          call:bridge({ "sip:one@192.0.2.31", "sip:two@192.0.2.32" })
        end
    "#,
    );
    assert_eq!(c.start(b"sip:4200@node"), [Did::Answer(42)]);
    assert_eq!(
        c.answered(),
        [Did::Dial(
            42,
            "sip:one@192.0.2.31 sip:two@192.0.2.32".into()
        )]
    );
}

/// Options for calling: for every target of a `dial`, `start` or
/// `bridge` in a table in place of the time, and for one target in a
/// table with its URI first; a target's own come first. The node's route
/// takes them too.
#[test]
fn a_script_gives_its_targets_options() {
    let mut c = Calling::new(
        r#"
        function on_call(call)
          call:dial({
            "sip:a@192.0.2.31",
            { "sip:b@192.0.2.32;transport=tls", ring = 15000, connect = 2000 },
          }, { ring = 30000, response = 4000 })
        end
    "#,
    );
    assert_eq!(
        c.start(b"sip:4200@node"),
        [Did::Dial(
            42,
            "sip:a@192.0.2.31{ring=30000,response=4000} \
             sip:b@192.0.2.32;transport=tls{ring=15000,response=4000,connect=2000}"
                .into()
        )]
    );

    // The node's route, with options, and a party.
    let mut c = Calling::new("function on_call(call) call:start(call.to, { ring = 20000 }) end");
    assert_eq!(
        c.start(b"sip:4200@node"),
        [Did::Dial(42, "route{ring=20000}".into())]
    );
    let mut c = Calling::new(
        "function on_call(call) call:dial({ call.to, { 'sip:b@192.0.2.32', response = 900 } }) end",
    );
    assert_eq!(
        c.start(b"sip:4200@node"),
        [Did::Dial(42, "route sip:b@192.0.2.32{response=900}".into())]
    );
    // Without options, the node's route as before.
    let mut c = Calling::new("function on_call(call) call:sleep(10) call:dial(call.to) end");
    c.start(b"sip:4200@node");
    assert_eq!(c.after(10), [Did::Route(42)]);

    // A call the node answered, passed on with options; a time alone is
    // still the time of the whole.
    let mut c = Calling::new(
        r#"
        function on_call(call)
          call:answer()
          local came, why = call:bridge("sip:a@192.0.2.31", { ring = 5000 })
          log(tostring(came) .. " " .. why)
          came, why = call:bridge("sip:b@192.0.2.32", 1000)
          log(tostring(came) .. " " .. why)
        end
    "#,
    );
    c.start(b"sip:4200@node");
    assert_eq!(
        c.answered(),
        [Did::Dial(42, "sip:a@192.0.2.31{ring=5000}".into())]
    );
    assert_eq!(
        c.signal(&all_gone(1, Cause::NoAnswer)),
        [Did::Dial(42, "sip:b@192.0.2.32".into())]
    );
    assert_eq!(c.after(1_000), [Did::GiveUp(42, Cause::NoAnswer)]);
    assert_eq!(c.script.errors(), 0);
}

/// Names and certificate checks are options as the times are: for the
/// call, and for a target over them; the route takes them too.
#[test]
fn a_script_switches_names_and_certificate_checks() {
    let mut c = Calling::new(
        r#"
        function on_call(call)
          call:dial({
            "sip:a@peer.example.com",
            { "sips:b@192.0.2.32", tls = "chain", names = false },
            { "sips:c@sbc.example.net", tls_domain = "edge.example.net" },
          }, { names = true, tls = "domain" })
        end
    "#,
    );
    assert_eq!(
        c.start(b"sip:4200@node"),
        [Did::Dial(
            42,
            "sip:a@peer.example.com{names=true,tls=Domain} \
             sips:b@192.0.2.32{names=false,tls=Chain} \
             sips:c@sbc.example.net{names=true,tls=Domain,tls_domain=edge.example.net}"
                .into()
        )]
    );
    let mut c = Calling::new("function on_call(call) call:dial(call.to, { tls = 'none' }) end");
    assert_eq!(
        c.start(b"sip:4200@node"),
        [Did::Dial(42, "route{tls=Nothing}".into())]
    );
    assert_eq!(c.script.errors(), 0);
}

/// Options and targets that cannot be are errors at the script's line,
/// and so is a list longer than the node takes at once.
#[test]
fn wrong_options_and_too_many_targets_are_errors_of_the_script() {
    for (dial, why) in [
        (
            "call:dial('sip:a@192.0.2.31', { rnig = 1000 })",
            "no option 'rnig'",
        ),
        (
            "call:dial('sip:a@192.0.2.31', { ring = 0 })",
            "ring is a time",
        ),
        (
            "call:dial('sip:a@192.0.2.31', { ring = 1.5 })",
            "ring is a time",
        ),
        (
            "call:dial('sip:a@192.0.2.31', { response = 'soon' })",
            "response is a time",
        ),
        (
            "call:dial({ 'sip:a@192.0.2.31', { 'sip:b@192.0.2.32', connect = -1 } })",
            "connect is a time",
        ),
        (
            "call:start('sip:a@192.0.2.31', 'fast')",
            "options are a table",
        ),
        (
            "call:dial('sip:a@peer.example.com', { names = 'yes' })",
            "names is true or false",
        ),
        (
            "call:dial('sips:a@192.0.2.31', { tls = 'strict' })",
            "tls is \"none\", \"chain\", \"address\" or \"domain\"",
        ),
        (
            "call:dial({ { 'sips:a@192.0.2.31', tls_domain = '' } })",
            "tls_domain is a domain",
        ),
        (
            "call:dial({ { 'sips:a@192.0.2.31', tls_name = 'example.com' } })",
            "no option 'tls_name'",
        ),
        (
            "call:dial({ 'sip:a@192.0.2.31', 'sip:b@192.0.2.32', ring = 100 })",
            "a target with options has one URI",
        ),
        ("call:dial({ 'sip:a@192.0.2.31', 42 })", "a target is"),
        ("call:dial({})", "no target"),
        (
            "call:dial({ 'sip:a@192.0.2.31', 'sip:b@192.0.2.32', 'sip:c@192.0.2.33' })",
            "3 targets at once, more than the 2",
        ),
    ] {
        let mut c = Calling::new(&format!("function on_call(call)\n  {dial}\nend\n"));
        c.script.set_most_targets(2);
        assert_eq!(c.start(b"sip:4200@node"), [], "{dial}");
        assert_eq!(c.script.errors(), 1, "{dial}");
        let lines = c.lines.borrow();
        assert!(lines[0].contains("test.lua\"]:2:"), "{dial}: {lines:?}");
        assert!(
            lines[0].contains(&format!("dial: {why}")),
            "{dial}: {lines:?}"
        );
    }
    // 8 by default.
    let mut c = Calling::new(
        "function on_call(call) local t = {} for n = 1, 9 do t[n] = 'sip:a@192.0.2.31' end call:dial(t) end",
    );
    c.start(b"sip:4200@node");
    assert!(c.lines.borrow()[0].contains("9 targets at once, more than the 8"));
}
