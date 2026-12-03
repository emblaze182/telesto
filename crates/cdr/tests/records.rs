//! Call records end to end: call events into the module, finished files
//! out of the writer.

use cdr::{Config, Records};
use signal::{Actions, Cause, Kind, Module, Signal, SignalId};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A fresh, empty folder of the test's own.
fn folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cdr-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn config(dir: &Path) -> Config {
    Config {
        dir: dir.to_path_buf(),
        node: "n1".into(),
        ..Config::default()
    }
}

/// A clock the test moves by hand.
#[derive(Clone)]
struct Clock(Arc<Mutex<SystemTime>>);

impl Clock {
    /// 2026-11-26T10:00:00Z.
    fn new() -> Self {
        Self(Arc::new(Mutex::new(
            UNIX_EPOCH + Duration::from_secs(1_795_687_200),
        )))
    }
    /// 2099-01-01T10:00:00Z: a window the real clock does not close
    /// first, so it stays one file.
    fn future() -> Self {
        Self(Arc::new(Mutex::new(
            UNIX_EPOCH + Duration::from_secs(4_070_944_800),
        )))
    }
    fn advance(&self, by: Duration) {
        *self.0.lock().unwrap() += by;
    }
    fn reader(&self) -> Box<dyn FnMut() -> SystemTime + Send> {
        let time = self.0.clone();
        Box::new(move || *time.lock().unwrap())
    }
}

fn event<'a>(kind: Kind, call: u64, leg: Option<usize>) -> Signal<'a> {
    Signal {
        id: SignalId(0),
        kind,
        call: Some(call),
        leg,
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

fn started(module: &mut dyn Module, call: u64, from: &[u8], to: &[u8], wire_id: &[u8]) {
    let signal = Signal {
        from,
        to,
        wire_id,
        ..event(Kind::CallStarted, call, Some(0))
    };
    module.signal(&signal, &mut Actions::default());
}

fn answered(module: &mut dyn Module, call: u64, wire_id: &[u8]) {
    let signal = Signal {
        wire_id,
        ..event(Kind::CallAnswered, call, Some(1))
    };
    module.signal(&signal, &mut Actions::default());
}

/// A call the node ended, with no callee tried.
fn ended(module: &mut dyn Module, call: u64, cause: Cause, code: Option<u16>) {
    ended_by(module, call, None, cause, code, b"");
}

/// A call ended by leg `by` (`None`: the node), naming the last callee
/// tried.
fn ended_by(
    module: &mut dyn Module,
    call: u64,
    by: Option<usize>,
    cause: Cause,
    code: Option<u16>,
    wire_id: &[u8],
) {
    let signal = Signal {
        cause: Some(cause),
        code,
        wire_id,
        ..event(Kind::CallEnded, call, by)
    };
    module.signal(&signal, &mut Actions::default());
}

/// A new call turned away with `code`.
fn refused(module: &mut dyn Module, from: &[u8], wire_id: &[u8], code: u16, cause: Cause) {
    let signal = Signal {
        call: None,
        from,
        to: b"sip:4100@192.0.2.1",
        wire_id,
        code: Some(code),
        cause: Some(cause),
        ..event(Kind::CallRefused, 0, None)
    };
    module.signal(&signal, &mut Actions::default());
}

/// Every finished file's name, and every `.part` left, sorted.
fn files(dir: &Path) -> (Vec<String>, Vec<String>) {
    let mut done = Vec::new();
    let mut part = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if name.ends_with(".jsonl") {
            done.push(name);
        } else {
            part.push(name);
        }
    }
    done.sort();
    part.sort();
    (done, part)
}

fn lines(dir: &Path) -> Vec<String> {
    let (done, _) = files(dir);
    done.iter()
        .flat_map(|name| {
            std::fs::read_to_string(dir.join(name))
                .unwrap()
                .lines()
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .collect()
}

#[test]
fn an_answered_call_is_one_line_with_its_times_parties_and_cause() {
    let dir = folder("answered");
    let records = Records::start(config(&dir)).unwrap();
    let clock = Clock::new();
    let mut module = records.module_with_clock(3, clock.reader());
    assert_eq!(
        module.kinds(),
        [
            Kind::CallStarted,
            Kind::CallAnswered,
            Kind::CallEnded,
            Kind::CallRefused
        ]
    );

    started(
        &mut module,
        7,
        b"sip:alice@192.0.2.10",
        b"sip:4100@192.0.2.1",
        b"c1@test",
    );
    clock.advance(Duration::from_millis(2_500));
    answered(&mut module, 7, b"xyz@192.0.2.1");
    clock.advance(Duration::from_millis(60_000));
    // The caller hangs up.
    ended_by(
        &mut module,
        7,
        Some(0),
        Cause::Normal,
        None,
        b"xyz@192.0.2.1",
    );
    drop(module);
    let written = records.finish().unwrap();
    assert_eq!((written.records, written.dropped), (1, 0));

    assert_eq!(
        lines(&dir),
        [concat!(
            r#"{"v":1,"type":"call","node":"n1","core":3,"start":"2026-11-26T10:00:00.000Z","#,
            r#""answer":"2026-11-26T10:00:02.500Z","end":"2026-11-26T10:01:02.500Z","#,
            r#""duration_ms":62500,"billsec_ms":60000,"#,
            r#""caller":"sip:alice@192.0.2.10","dialed":"sip:4100@192.0.2.1","#,
            r#""caller_call_id":"c1@test","callee_call_id":"xyz@192.0.2.1","#,
            r#""ended_by":"caller","cause":"normal","q850":16,"sip_code":200}"#
        )]
    );
    assert!(files(&dir).1.is_empty(), "no .part left");
}

#[test]
fn a_call_that_was_never_answered_has_no_answer_time_and_the_callers_status() {
    let dir = folder("unanswered");
    let records = Records::start(config(&dir)).unwrap();
    let clock = Clock::new();
    let mut module = records.module_with_clock(0, clock.reader());
    started(
        &mut module,
        1,
        b"sip:bob@192.0.2.11",
        b"sip:4200@192.0.2.1",
        b"c2@test",
    );
    clock.advance(Duration::from_millis(1_234));
    // The callee refuses: it ended the call, and its Call-ID is there,
    // though it never answered.
    ended_by(
        &mut module,
        1,
        Some(1),
        Cause::Busy,
        Some(486),
        b"tried@192.0.2.1",
    );
    // Our own congestion is told apart from the far side's.
    started(
        &mut module,
        2,
        b"sip:carol@192.0.2.12",
        b"sip:4300@192.0.2.1",
        b"c3@test",
    );
    ended(&mut module, 2, Cause::Congestion, Some(503));
    // An end with no start, and a second end, write nothing.
    ended(&mut module, 9, Cause::Normal, None);
    ended(&mut module, 1, Cause::Normal, None);
    drop(module);
    records.finish().unwrap();

    let lines = lines(&dir);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(
        lines[0],
        concat!(
            r#"{"v":1,"type":"call","node":"n1","core":0,"start":"2026-11-26T10:00:00.000Z","#,
            r#""answer":null,"end":"2026-11-26T10:00:01.234Z","duration_ms":1234,"billsec_ms":0,"#,
            r#""caller":"sip:bob@192.0.2.11","dialed":"sip:4200@192.0.2.1","#,
            r#""caller_call_id":"c2@test","callee_call_id":"tried@192.0.2.1","#,
            r#""ended_by":"callee","cause":"busy","q850":17,"sip_code":486}"#
        )
    );
    // The node ended it, and no callee was tried.
    assert!(lines[1].ends_with(
        r#""callee_call_id":null,"ended_by":"node","cause":"congestion","q850":42,"sip_code":503}"#
    ));
}

#[test]
fn text_from_the_wire_is_escaped() {
    let dir = folder("escaped");
    let records = Records::start(config(&dir)).unwrap();
    let mut module = records.module_with_clock(0, Clock::new().reader());
    started(&mut module, 1, b"sip:\"q\"\\@x\x01", b"sip:\xff@x", b"id\n");
    ended(&mut module, 1, Cause::Rejected, Some(403));
    drop(module);
    records.finish().unwrap();
    let line = &lines(&dir)[0];
    assert!(line.contains(r#""caller":"sip:\"q\"\\@x\u0001""#), "{line}");
    // Bytes that are not UTF-8 become U+FFFD, which JSON carries as is.
    assert!(line.contains("\"dialed\":\"sip:\u{fffd}@x\""), "{line}");
    assert!(line.contains(r#""caller_call_id":"id\n""#), "{line}");
}

#[test]
fn a_full_file_is_finished_and_the_next_one_started() {
    let dir = folder("bytes");
    let records = Records::start(Config {
        rotate_bytes: 1,
        ..config(&dir)
    })
    .unwrap();
    let mut module = records.module_with_clock(0, Clock::new().reader());
    for call in 1..=3 {
        started(&mut module, call, b"sip:a@x", b"sip:b@x", b"c");
        ended(&mut module, call, Cause::Normal, None);
    }
    drop(module);
    let written = records.finish().unwrap();
    let (done, part) = files(&dir);
    assert_eq!(
        (done.len(), part.len(), written.files),
        (3, 0, 3),
        "{done:?}"
    );
    assert!(
        done.iter().all(|name| name.starts_with("cdr-n1-")),
        "{done:?}"
    );
    assert_eq!(lines(&dir).len(), 3);
}

/// A file is finished when its time is up, even if no call comes to
/// write: a shipper sees the records without waiting for the next call.
#[test]
fn a_file_is_finished_when_its_time_is_up_without_another_call() {
    let dir = folder("time");
    let records = Records::start(Config {
        rotate_every: Duration::from_millis(100),
        ..config(&dir)
    })
    .unwrap();
    let mut module = records.module_with_clock(0, Clock::new().reader());
    started(&mut module, 1, b"sip:a@x", b"sip:b@x", b"c");
    ended(&mut module, 1, Cause::Normal, None);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while files(&dir).0.is_empty() {
        assert!(std::time::Instant::now() < deadline, "no file finished");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(files(&dir).1, Vec::<String>::new());
    drop(module);
    records.finish().unwrap();
}

/// After a crash the unfinished file is finished at the next start, cut
/// to its last whole line.
#[test]
fn a_file_left_unfinished_is_finished_at_the_next_start() {
    let dir = folder("left");
    std::fs::write(
        dir.join("cdr-n1-old.jsonl.part"),
        "{\"a\":1}\n{\"b\":2}\n{\"c\":",
    )
    .unwrap();
    std::fs::write(dir.join("cdr-n1-empty.jsonl.part"), "{\"c\":").unwrap();
    let records = Records::start(config(&dir)).unwrap();
    assert_eq!(
        files(&dir),
        (vec!["cdr-n1-old.jsonl".to_string()], Vec::new())
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("cdr-n1-old.jsonl")).unwrap(),
        "{\"a\":1}\n{\"b\":2}\n"
    );
    records.finish().unwrap();
}

/// The module never waits: a record the writer cannot take is counted as
/// dropped.
#[test]
fn a_record_the_writer_cannot_take_is_counted_not_waited_for() {
    let dir = folder("dropped");
    let records = Records::start(config(&dir)).unwrap();
    let dropped = records.dropped_counter();
    let mut module = records.module_with_clock(0, Clock::new().reader());
    records.finish().unwrap();
    started(&mut module, 1, b"sip:a@x", b"sip:b@x", b"c");
    ended(&mut module, 1, Cause::Normal, None);
    assert_eq!(dropped.load(std::sync::atomic::Ordering::Relaxed), 1);
}

/// Files follow the clock: each holds the calls that ended in one window
/// of `rotate_every`, counted from midnight UTC, and is named for the
/// window's start. A window whose file fills up goes on in a second one.
#[test]
fn files_follow_the_clock_and_are_named_for_their_window() {
    let dir = folder("clock");
    let records = Records::start(Config {
        rotate_bytes: 700,
        ..config(&dir)
    })
    .unwrap();
    // In 2099, so the real clock never closes these windows first.
    let clock = Clock(Arc::new(Mutex::new(
        UNIX_EPOCH + Duration::from_secs(4_070_944_800 + 10),
    )));
    let mut module = records.module_with_clock(0, clock.reader());
    let mut call = 0;
    let mut end_call_at = |module: &mut dyn Module, offset_ms: u64| {
        call += 1;
        *clock.0.lock().unwrap() =
            UNIX_EPOCH + Duration::from_millis(4_070_944_800_000 + offset_ms);
        started(module, call, b"sip:a@x", b"sip:b@x", b"c");
        ended(module, call, Cause::Normal, None);
    };
    // 10:00:10 and 10:04:59.999 in the window from 10:00; 10:05:00 in the
    // next; three more there, which fill its first file at 700 bytes.
    for offset in [10_000, 299_999, 300_000, 300_001, 300_002, 300_003] {
        end_call_at(&mut module, offset);
    }
    drop(module);
    records.finish().unwrap();
    let (done, part) = files(&dir);
    assert!(part.is_empty(), "{part:?}");
    assert_eq!(
        done,
        [
            "cdr-n1-20990101T100000Z-1.jsonl",
            "cdr-n1-20990101T100500Z-1.jsonl",
            "cdr-n1-20990101T100500Z-2.jsonl",
        ]
    );
    let count = |name: &str| {
        std::fs::read_to_string(dir.join(name))
            .unwrap()
            .lines()
            .count()
    };
    assert_eq!(count(&done[0]), 2);
    assert_eq!(count(&done[1]) + count(&done[2]), 4);
}

/// A call turned away before it was a call has a record of its own, at
/// most 100 a second for each core, so a storm cannot fill the disk. What
/// is left out is counted in one line for its second.
#[test]
fn a_call_turned_away_has_a_short_record_and_a_storm_a_count() {
    let dir = folder("refused");
    let records = Records::start(config(&dir)).unwrap();
    let clock = Clock::future();
    let mut module = records.module_with_clock(2, clock.reader());
    refused(
        &mut module,
        b"sip:dave@192.0.2.13",
        b"r1@test",
        503,
        Cause::Congestion,
    );
    for n in 0..149 {
        clock.advance(Duration::from_millis(5));
        refused(
            &mut module,
            b"sip:x@192.0.2.14",
            format!("s{n}").as_bytes(),
            420,
            Cause::Rejected,
        );
    }
    // The next second: the count of the last, then the record.
    *clock.0.lock().unwrap() = UNIX_EPOCH + Duration::from_millis(4_070_944_801_500);
    refused(
        &mut module,
        b"sip:erin@192.0.2.15",
        b"r2@test",
        503,
        Cause::Congestion,
    );
    drop(module);
    let written = records.finish().unwrap();
    let lines = lines(&dir);
    assert_eq!(lines.len(), 102, "100 records, one count, one record");
    assert_eq!(written.records, 102);
    assert_eq!(
        lines[0],
        concat!(
            r#"{"v":1,"type":"refused","node":"n1","core":2,"time":"2099-01-01T10:00:00.000Z","#,
            r#""caller":"sip:dave@192.0.2.13","dialed":"sip:4100@192.0.2.1","#,
            r#""caller_call_id":"r1@test","cause":"congestion","q850":42,"sip_code":503}"#
        )
    );
    assert!(lines[99].contains(r#""sip_code":420"#));
    assert_eq!(
        lines[100],
        r#"{"v":1,"type":"refused_omitted","node":"n1","core":2,"second":"2099-01-01T10:00:00.000Z","count":50}"#
    );
    assert!(lines[101].contains(r#""caller_call_id":"r2@test""#));
}

/// A count still open when the module ends is written too.
#[test]
fn a_count_still_open_at_the_end_is_written() {
    let dir = folder("refused-end");
    let records = Records::start(config(&dir)).unwrap();
    let mut module = records.module_with_clock(0, Clock::future().reader());
    for _ in 0..103 {
        refused(
            &mut module,
            b"sip:x@192.0.2.14",
            b"s",
            503,
            Cause::Congestion,
        );
    }
    drop(module);
    records.finish().unwrap();
    let lines = lines(&dir);
    assert_eq!(lines.len(), 101);
    assert!(lines[100].ends_with(r#""count":3}"#), "{}", lines[100]);
}

/// A call the node ended as it stopped says so, with Q.850's
/// temporary failure.
#[test]
fn a_call_ended_by_a_stopping_node_says_so() {
    assert_eq!(
        (cdr::cause_name(Cause::Shutdown), cdr::q850(Cause::Shutdown)),
        ("shutdown", 41)
    );
}

/// SR-7: a write that fails does not end the writer. The folder is gone
/// when the first call ends, so its record is dropped and counted; once
/// the folder is back, the next call's record is written.
#[test]
fn the_writer_goes_on_after_a_write_that_failed() {
    let dir = folder("trouble");
    let clock = Clock::future();
    let records = Records::start(Config {
        retry_after: Duration::from_millis(50),
        ..config(&dir)
    })
    .unwrap();
    let mut module = records.module_with_clock(0, clock.reader());
    std::fs::remove_dir_all(&dir).unwrap();
    started(&mut module, 1, b"sip:a@x", b"sip:b@x", b"lost@test");
    ended(&mut module, 1, Cause::Normal, None);
    std::thread::sleep(Duration::from_millis(300));
    std::fs::create_dir_all(&dir).unwrap();
    started(&mut module, 2, b"sip:a@x", b"sip:b@x", b"kept@test");
    ended(&mut module, 2, Cause::Normal, None);
    drop(module);
    let written = records.finish().expect("the writer is still there");
    assert_eq!((written.records, written.dropped), (1, 1));
    let lines = lines(&dir);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("kept@test"), "{}", lines[0]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Another module says something of a call in words (`set NAME VALUE`),
/// as a script does with a call's variables: it goes into the call's
/// record, each name once, the last value. What is no name, too long,
/// too many or of no call is left out. A call the node answered itself
/// has no callee.
#[test]
fn what_modules_say_of_a_call_goes_into_its_record() {
    let dir = folder("vars");
    let records = Records::start(config(&dir)).unwrap();
    let clock = Clock::new();
    let mut module = records.module_with_clock(0, clock.reader());
    assert_eq!(module.name(), "records");
    let say = |module: &mut dyn Module, call: Option<u64>, word: &[u8]| {
        let signal = Signal {
            call,
            body: word,
            from: b"script",
            module: Some(1),
            ..event(Kind::Word, 0, None)
        };
        module.signal(&signal, &mut Actions::default());
    };
    started(
        &mut module,
        7,
        b"sip:a@192.0.2.10",
        b"sip:4200@192.0.2.1",
        b"c1@test",
    );
    // Answered by the node: no leg, no name on the wire.
    module.signal(&event(Kind::CallAnswered, 7, None), &mut Actions::default());
    say(&mut module, Some(7), b"set verified no");
    say(&mut module, Some(7), b"set unit 3 5 8");
    say(&mut module, Some(7), b"set verified yes");
    say(&mut module, Some(7), b"set said \"hello\"\n");
    // Left out: no name, a name with other signs, no call, an unknown
    // call, another word, a value too long.
    say(&mut module, Some(7), b"set");
    say(&mut module, Some(7), b"set a.b c");
    say(&mut module, None, b"set lost 1");
    say(&mut module, Some(8), b"set lost 1");
    say(&mut module, Some(7), b"get verified");
    say(
        &mut module,
        Some(7),
        format!("set long {}", "x".repeat(300)).as_bytes(),
    );
    // And more than sixteen names.
    for n in 0..20 {
        say(&mut module, Some(7), format!("set n{n} {n}").as_bytes());
    }
    clock.advance(Duration::from_millis(1_000));
    ended_by(&mut module, 7, None, Cause::Normal, None, b"");
    drop(module);
    records.finish().unwrap();
    let lines = lines(&dir);
    let line = &lines[0];
    assert!(
        line.contains(r#""callee_call_id":null,"ended_by":"node""#),
        "{line}"
    );
    let vars = &line[line.find(r#","vars":"#).expect("vars")..];
    assert!(
        vars.starts_with(
            r#","vars":{"verified":"yes","unit":"3 5 8","said":"\"hello\"\n","n0":"0","#
        ),
        "{vars}"
    );
    assert!(vars.ends_with(r#""n12":"12"}}"#), "{vars}");
    assert!(!line.contains("lost") && !line.contains("long") && !line.contains("a.b"));
}

#[test]
fn a_call_nobody_said_anything_of_has_no_vars() {
    let dir = folder("novars");
    let records = Records::start(config(&dir)).unwrap();
    let clock = Clock::new();
    let mut module = records.module_with_clock(0, clock.reader());
    started(
        &mut module,
        7,
        b"sip:a@192.0.2.10",
        b"sip:1@192.0.2.1",
        b"c1@test",
    );
    ended(&mut module, 7, Cause::Busy, Some(486));
    drop(module);
    records.finish().unwrap();
    assert!(!lines(&dir)[0].contains("vars"));
}
