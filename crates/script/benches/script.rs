//! What a script costs for one event: a handler that does next to
//! nothing, and one that reads a word from another module and sends one
//! back, as a protocol in a script does for every step.
//!
//! Run with `cargo bench -p script`.

use criterion::{black_box, Criterion};
use script::Script;
use signal::{Actions, Key, Kind, Module, Signal, SignalId};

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

fn main() {
    let mut criterion = Criterion::default().configure_from_args();
    let mut script = Script::load(
        r#"
        local keys = 0
        function on_key(call, leg, key, held_ms) keys = keys + 1 end
        function on_word(from, call, leg, text)
          if from == "tones" and text == "heard 4 7 1" then
            word("tones", call, leg, "send alone 9 9 2")
          end
        end
        "#,
        "bench.lua",
    )
    .unwrap();
    let mut group = criterion.benchmark_group("script");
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
    let mut script = Script::load(
        r#"
        function on_call(call)
          local caller = call:answer()
          local tones = caller:tool("tones", { set = {1124, 1197, 1275}, tone_ms = 100 })
          local id = tones:hear(5000)
          if id then tones:send("2 0 1") end
          call:hangup()
        end
        "#,
        "bench.lua",
    )
    .unwrap();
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
            script.signal(black_box(&started), &mut actions);
            script.signal(&answered, &mut actions);
            script.signal(&heard, &mut actions);
            now += std::time::Duration::from_secs(1);
            script.poll(now, &mut actions);
            script.signal(&ended, &mut actions);
            black_box(actions.take())
        });
    });
    group.finish();
    criterion.final_summary();
}
