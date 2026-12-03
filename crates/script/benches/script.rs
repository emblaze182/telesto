//! What a script costs for one event: a handler that does next to
//! nothing, and one that reads a word from another module and sends one
//! back, as a protocol in a script does for every step. Each once in
//! `Script` alone, and once in `Scripts`, the module the node runs, which
//! may be given a new version while it runs.
//!
//! Run with `cargo bench -p script`.

use criterion::{black_box, Criterion};
use script::{Latest, Script, Scripts, Version};
use signal::{Actions, Key, Kind, Module, Signal, SignalId};
use std::sync::Arc;

fn signal(kind: Kind) -> Signal<'static> {
    Signal {
        id: SignalId(1),
        kind,
        call: Some(42),
        leg: Some(0),
        passed_on: false,
        cause: None,
        from: b"tones",
        to: b"",
        secure: false,
        content_type: b"",
        body: b"heard 4 7 1",
        wire_id: b"",
        code: None,
        key: Some(Key {
            key: b'5',
            held_ms: 100,
        }),
        heard: None,
        module: Some(1),
    }
}

const HANDLERS: &str = r#"
    local keys = 0
    function on_key(call, leg, key, held_ms) keys = keys + 1 end
    function on_word(from, call, leg, text)
      if from == "tones" and text == "heard 4 7 1" then
        word("tones", call, leg, "send alone 9 9 2")
      end
    end
"#;

const A_CALL: &str = r#"
    function on_call(call)
      local caller = call:answer()
      local tones = caller:tool("tones", { set = {1124, 1197, 1275}, tone_ms = 100 })
      local id = tones:hear(5000)
      if id then tones:send("2 0 1") end
      call:hangup()
    end
"#;

/// The module the node runs, with `text` its only version.
fn scripts(text: &str) -> Scripts {
    let latest = Latest::new(Version::new("bench.lua", text, "v1")).unwrap();
    Scripts::new(Arc::new(latest)).unwrap()
}

fn main() {
    let mut criterion = Criterion::default().configure_from_args();
    let script = Script::load(HANDLERS, "bench.lua").unwrap();
    let call = Script::load(A_CALL, "bench.lua").unwrap();
    measure(&mut criterion, "script", script, call);
    measure(
        &mut criterion,
        "scripts",
        scripts(HANDLERS),
        scripts(A_CALL),
    );
    criterion.final_summary();
}

/// The three measures for one kind of module: `script` with the
/// handlers, `call` with a call's script.
fn measure(criterion: &mut Criterion, name: &str, mut script: impl Module, mut call: impl Module) {
    let mut group = criterion.benchmark_group(name);
    for (name, kind) in [("key", Kind::Key), ("word_and_answer", Kind::Word)] {
        let signal = signal(kind);
        group.bench_function(name, |bencher| {
            bencher.iter(|| {
                let mut actions = Actions::default();
                script.signal(black_box(&signal), &mut actions);
                black_box(actions.take())
            });
        });
    }
    // A call's script, from the call's start to its end: the
    // node answers, a sequence is heard and one sent, and it hangs up.
    // Six turns of the script and the object of the call.
    let started = Signal {
        from: b"sip:17@192.0.2.7",
        to: b"sip:4200@node",
        ..signal(Kind::CallStarted)
    };
    let answered = Signal {
        leg: None,
        ..signal(Kind::CallAnswered)
    };
    let (heard, ended) = (signal(Kind::Word), signal(Kind::CallEnded));
    let mut now = std::time::Instant::now();
    group.bench_function("a_call_with_two_waits", |bencher| {
        bencher.iter(|| {
            let mut actions = Actions::default();
            call.signal(black_box(&started), &mut actions);
            call.signal(&answered, &mut actions);
            call.signal(&heard, &mut actions);
            now += std::time::Duration::from_secs(1);
            call.poll(now, &mut actions);
            call.signal(&ended, &mut actions);
            black_box(actions.take())
        });
    });
    group.finish();
}
