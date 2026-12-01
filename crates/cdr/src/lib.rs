//! Call records: one line of JSON for every call that ended,
//! written to files that a log shipper or an analytics system takes from
//! there. JSON Lines, because log shippers and analytics stores read it as
//! it is, and a new field breaks no reader. No database.
//!
//! - **The module** (`Recorder`) is one per signaling core. It names the
//!   three call events, keeps what a call's start and answer said until it
//!   ends, and then hands that to the writer, which makes the line, so
//!   the core's thread does no formatting. It never waits:
//!   a line the writer cannot take is counted as dropped.
//! - **The writer** is one thread for the node. It appends the lines to
//!   `cdr-<node>-<window>-<n>.jsonl.part` and finishes the file, by
//!   renaming it to `.jsonl`, when the clock leaves its window, when it
//!   holds `rotate_bytes`, and when the writer stops. Windows follow the
//!   clock: with `rotate_every` 300 s, a file holds the calls that ended
//!   from 10:00:00 to 10:04:59.999 UTC and is named `…T100000Z-1`; a window
//!   whose file fills goes on in `-2`. A shipper reads finished
//!   files only. A `.part` left by a crash is cut to its last whole line
//!   and finished at the next start.
//! - **A write that fails** (a full disk, a folder gone) does not end the
//!   writer (SR-7): it says so once on stderr, lets go of the file in
//!   trouble, which stays a `.part` for the next start, drops and counts
//!   the records that come during `retry_after`, then tries a new file,
//!   and says when records are written again.
//!
//! The records, in this order (the format, version 1):
//!
//! ```text
//! {"v":1,"type":"call","node":"n1","core":0,"start":"2026-11-26T10:00:00.000Z",
//!  "answer":"2026-11-26T10:00:02.500Z" or null,"end":"…",
//!  "duration_ms":62500,"billsec_ms":60000,
//!  "caller":"sip:…","dialed":"sip:…",
//!  "caller_call_id":"…","callee_call_id":"…" or null,
//!  "ended_by":"caller" or "callee" or "node",
//!  "cause":"normal","q850":16,"sip_code":200,
//!  "vars":{"name":"value"}}
//! {"v":1,"type":"refused","node":"n1","core":0,"time":"…","caller":"sip:…",
//!  "dialed":"sip:…","caller_call_id":"…","cause":"congestion","q850":42,
//!  "sip_code":503}
//! {"v":1,"type":"refused_omitted","node":"n1","core":0,"second":"…","count":50}
//! ```
//!
//! A call turned away before it was a call gets a `refused` record, at most
//! `REFUSED_PER_SECOND` (100) a second per core, so a storm cannot fill the
//! disk; the rest of that second are counted in one `refused_omitted` line.
//!
//! Times are UTC with milliseconds, taken when the core reports the event.
//! `duration_ms` runs from start to end, `billsec_ms` from answer to end.
//! `callee_call_id` is that of the leg that answered, or for a call never
//! answered the last callee tried. `ended_by` names the side that ended the
//! call; `node` when telesto did. `q850` is the ITU-T
//! Q.850 cause most billing and analytics tools read; `sip_code` is the
//! final status the caller was given.
//!
//! **What other modules say of a call** goes into its record as `vars`,
//! which is left out when there is none. The module has the name
//! `records` and takes the word `set NAME VALUE` for a call
//! (`Actions::word`), as a script's `call:set(name, value)` sends it: a
//! name of letters, digits and `_`, up to 32 of them; a value of up to
//! 128 bytes, which may have spaces; up to 16 names a call, each once
//! with its last value. What does not fit is left out and nothing is
//! said back. A call the node answered itself has no callee:
//! `callee_call_id` is null.

#![forbid(unsafe_code)]

use signal::{Actions, Cause, Kind, Module, Signal, Verdict};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The format's version, the first field of every record.
pub const VERSION: u32 = 1;

/// Where and how the records are written.
#[derive(Clone, Debug)]
pub struct Config {
    /// The folder of the files. It must exist.
    pub dir: PathBuf,
    /// This node's name, in every record and file name: letters, digits,
    /// `.`, `_` and `-`.
    pub node: String,
    /// The length of a file's window of the clock, counted from midnight
    /// UTC when it divides a day: 300 s gives files from 10:00, 10:05, …
    pub rotate_every: Duration,
    /// A file is finished once it holds this many bytes.
    pub rotate_bytes: u64,
    /// Lines waiting for the writer, for all cores together, before a
    /// record is dropped.
    pub queue: usize,
    /// After a write failed, how long records are dropped before the
    /// writer tries a new file.
    pub retry_after: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            dir: PathBuf::from("."),
            node: "telesto".into(),
            rotate_every: Duration::from_secs(300),
            rotate_bytes: 64 << 20,
            queue: 65_536,
            retry_after: Duration::from_secs(1),
        }
    }
}

/// What the writer did, when it stopped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Written {
    pub records: u64,
    pub files: u64,
    /// Records dropped: those the writer could not take from the modules,
    /// and those it could not write.
    pub dropped: u64,
}

/// A call that ended, as the module hands it to the writer, which turns
/// it into a line: the core's thread only moves it.
struct Ended {
    core: usize,
    open: Open,
    end: SystemTime,
    cause: Cause,
    code: Option<u16>,
    /// `caller`, `callee` or `node`.
    ended_by: &'static str,
}

/// A new call turned away before it was a call.
struct Refused {
    core: usize,
    time: SystemTime,
    caller: Box<str>,
    dialed: Box<str>,
    call_id: Box<str>,
    cause: Cause,
    code: u16,
}

enum Line {
    Record(Box<Ended>),
    Refused(Box<Refused>),
    /// Refused calls of one second left out by the limit, and how many.
    Omitted {
        core: usize,
        second: u64,
        count: u32,
    },
    Stop,
}

/// The writer thread, and what the modules need to reach it.
pub struct Records {
    sender: SyncSender<Line>,
    dropped: Arc<AtomicU64>,
    thread: JoinHandle<io::Result<Written>>,
}

impl Records {
    /// Finishes any file a crash left, and starts the writer.
    pub fn start(config: Config) -> io::Result<Self> {
        let valid = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
        if config.node.is_empty() || !config.node.chars().all(valid) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a node name is letters, digits, '.', '_' and '-'",
            ));
        }
        finish_left(&config.dir)?;
        let (sender, receiver) = sync_channel(config.queue.max(1));
        let dropped = Arc::new(AtomicU64::new(0));
        let counter = dropped.clone();
        let thread = std::thread::Builder::new()
            .name("cdr".into())
            .spawn(move || Files::new(config, counter).run(receiver))?;
        Ok(Self {
            sender,
            dropped,
            thread,
        })
    }

    /// The module for signaling core `core`, on the system clock.
    pub fn module(&self, core: usize) -> Recorder {
        self.module_with_clock(core, Box::new(SystemTime::now))
    }

    /// The module for core `core`, with the clock it reads at each event.
    pub fn module_with_clock(
        &self,
        core: usize,
        clock: Box<dyn FnMut() -> SystemTime + Send>,
    ) -> Recorder {
        Recorder {
            core,
            sender: self.sender.clone(),
            dropped: self.dropped.clone(),
            clock,
            open: HashMap::new(),
            refused_second: 0,
            refused_written: 0,
            refused_omitted: 0,
        }
    }

    /// The count of dropped records, shared with the modules.
    pub fn dropped_counter(&self) -> Arc<AtomicU64> {
        self.dropped.clone()
    }

    /// Writes what is queued, finishes the open file and stops the writer.
    /// The cores stop first: a record after this is dropped.
    pub fn finish(self) -> io::Result<Written> {
        // A full queue still takes this once the writer has caught up.
        let _ = self.sender.send(Line::Stop);
        let mut written = self
            .thread
            .join()
            .map_err(|_| io::Error::other("the call record writer panicked"))??;
        written.dropped = self.dropped.load(Ordering::Relaxed);
        Ok(written)
    }
}

/// What a call's start and answer said, kept until it ends.
struct Open {
    start: SystemTime,
    answer: Option<SystemTime>,
    caller: Box<str>,
    dialed: Box<str>,
    caller_call_id: Box<str>,
    callee_call_id: Option<Box<str>>,
    /// The caller's leg, to tell who ended the call.
    caller_leg: Option<usize>,
    /// What modules said of the call, by name. Empty, and no
    /// allocation, for a call nobody said anything of.
    vars: Vec<(Box<str>, Box<str>)>,
}

/// The name other modules reach the records by.
pub const NAME: &str = "records";

/// The most names a call's record has, and the longest name and value.
const MOST_VARS: usize = 16;
const LONGEST_NAME: usize = 32;
const LONGEST_VALUE: usize = 128;

/// Records of refused calls a core writes at most each second; the rest
/// are counted in one line for that second.
pub const REFUSED_PER_SECOND: u32 = 100;

/// The call record module of one signaling core.
pub struct Recorder {
    core: usize,
    sender: SyncSender<Line>,
    dropped: Arc<AtomicU64>,
    clock: Box<dyn FnMut() -> SystemTime + Send>,
    open: HashMap<u64, Open>,
    /// The second of the last refused call, records of refused calls
    /// written in it, and those left out.
    refused_second: u64,
    refused_written: u32,
    refused_omitted: u32,
}

const KINDS: [Kind; 4] = [
    Kind::CallStarted,
    Kind::CallAnswered,
    Kind::CallEnded,
    Kind::CallRefused,
];

impl Module for Recorder {
    fn kinds(&self) -> &[Kind] {
        &KINDS
    }

    fn name(&self) -> &str {
        NAME
    }

    fn signal(&mut self, signal: &Signal<'_>, _: &mut Actions) -> Verdict {
        if signal.kind == Kind::CallRefused {
            self.refused(signal);
            return Verdict::NotMine;
        }
        if signal.kind == Kind::Word {
            self.said(signal);
            return Verdict::NotMine;
        }
        let Some(call) = signal.call else {
            return Verdict::NotMine;
        };
        match signal.kind {
            Kind::CallStarted => {
                let open = Open {
                    start: (self.clock)(),
                    answer: None,
                    caller: text(signal.from),
                    dialed: text(signal.to),
                    caller_call_id: text(signal.wire_id),
                    callee_call_id: None,
                    caller_leg: signal.leg,
                    vars: Vec::new(),
                };
                self.open.insert(call, open);
            }
            Kind::CallAnswered => {
                let now = (self.clock)();
                if let Some(open) = self.open.get_mut(&call) {
                    if open.answer.is_none() {
                        open.answer = Some(now);
                        // None where the node answered the call itself.
                        open.callee_call_id =
                            (!signal.wire_id.is_empty()).then(|| text(signal.wire_id));
                    }
                }
            }
            Kind::CallEnded => {
                let end = (self.clock)();
                if let Some(mut open) = self.open.remove(&call) {
                    let ended_by = match signal.leg {
                        None => "node",
                        Some(leg) if Some(leg) == open.caller_leg => "caller",
                        Some(_) => "callee",
                    };
                    // Never answered: the last callee tried.
                    if open.callee_call_id.is_none() && !signal.wire_id.is_empty() {
                        open.callee_call_id = Some(text(signal.wire_id));
                    }
                    let ended = Ended {
                        core: self.core,
                        open,
                        end,
                        cause: signal.cause.unwrap_or(Cause::Internal),
                        code: signal.code,
                        ended_by,
                    };
                    self.send(Line::Record(Box::new(ended)));
                }
            }
            _ => {}
        }
        Verdict::NotMine
    }
}

impl Recorder {
    /// A word from another module: `set NAME VALUE` for a call that is
    /// open. Anything else is left.
    fn said(&mut self, signal: &Signal<'_>) {
        let Some(open) = signal.call.and_then(|call| self.open.get_mut(&call)) else {
            return;
        };
        let Ok(word) = core::str::from_utf8(signal.body) else {
            return;
        };
        let Some((name, value)) = word
            .strip_prefix("set ")
            .and_then(|rest| rest.split_once(' '))
        else {
            return;
        };
        let named = !name.is_empty()
            && name.len() <= LONGEST_NAME
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
        if !named || value.len() > LONGEST_VALUE {
            return;
        }
        match open.vars.iter().position(|(known, _)| **known == *name) {
            Some(at) => open.vars[at].1 = value.into(),
            None if open.vars.len() < MOST_VARS => open.vars.push((name.into(), value.into())),
            None => {}
        }
    }

    /// Hands a line to the writer, or counts it as dropped: never waits.
    fn send(&self, line: Line) {
        match self.sender.try_send(line) {
            Ok(()) => {}
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// A refused call: a record, unless this second has had its share;
    /// then it is counted, and the count written when the second is over.
    fn refused(&mut self, signal: &Signal<'_>) {
        let time = (self.clock)();
        let second = time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        if second != self.refused_second {
            self.flush_omitted();
            self.refused_second = second;
            self.refused_written = 0;
        }
        if self.refused_written >= REFUSED_PER_SECOND {
            self.refused_omitted += 1;
            return;
        }
        self.refused_written += 1;
        let refused = Refused {
            core: self.core,
            time,
            caller: text(signal.from),
            dialed: text(signal.to),
            call_id: text(signal.wire_id),
            cause: signal.cause.unwrap_or(Cause::Rejected),
            code: signal.code.unwrap_or(500),
        };
        self.send(Line::Refused(Box::new(refused)));
    }

    fn flush_omitted(&mut self) {
        let count = std::mem::take(&mut self.refused_omitted);
        if count > 0 {
            self.send(Line::Omitted {
                core: self.core,
                second: self.refused_second,
                count,
            });
        }
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        self.flush_omitted();
    }
}

/// A line for the writer as text with no newline, and the time that
/// chooses its file.
fn format(node: &str, item: &Line, out: &mut String) -> Option<SystemTime> {
    out.clear();
    match item {
        Line::Record(ended) => {
            line(node, ended, out);
            Some(ended.end)
        }
        Line::Refused(refused) => {
            out.push_str(&format!("{{\"v\":{VERSION},\"type\":\"refused\",\"node\":"));
            quote(out, node);
            out.push_str(&format!(",\"core\":{},\"time\":\"", refused.core));
            out.push_str(&rfc3339(refused.time));
            out.push_str("\",\"caller\":");
            quote(out, &refused.caller);
            out.push_str(",\"dialed\":");
            quote(out, &refused.dialed);
            out.push_str(",\"caller_call_id\":");
            quote(out, &refused.call_id);
            out.push_str(",\"cause\":");
            quote(out, cause_name(refused.cause));
            out.push_str(&format!(
                ",\"q850\":{},\"sip_code\":{}}}",
                q850(refused.cause),
                refused.code
            ));
            Some(refused.time)
        }
        Line::Omitted {
            core,
            second,
            count,
        } => {
            let time = UNIX_EPOCH + Duration::from_secs(*second);
            out.push_str(&format!(
                "{{\"v\":{VERSION},\"type\":\"refused_omitted\",\"node\":"
            ));
            quote(out, node);
            out.push_str(&format!(",\"core\":{core},\"second\":\""));
            out.push_str(&rfc3339(time));
            out.push_str(&format!("\",\"count\":{count}}}"));
            Some(time)
        }
        Line::Stop => None,
    }
}

/// The record of a call that ended, as one line with no newline.
fn line(node: &str, ended: &Ended, line: &mut String) {
    let Ended {
        core,
        open,
        end,
        cause,
        code,
        ended_by,
    } = ended;
    let (end, cause) = (*end, *cause);
    let millis = |from: SystemTime| end.duration_since(from).map_or(0, |d| d.as_millis());
    let sip_code = match open.answer {
        Some(_) => 200,
        None => code.unwrap_or(500),
    };
    line.clear();
    line.push_str(&format!("{{\"v\":{VERSION},\"type\":\"call\",\"node\":"));
    quote(line, node);
    line.push_str(&format!(",\"core\":{},\"start\":\"", core));
    line.push_str(&rfc3339(open.start));
    line.push_str("\",\"answer\":");
    match open.answer {
        Some(answer) => {
            line.push('"');
            line.push_str(&rfc3339(answer));
            line.push('"');
        }
        None => line.push_str("null"),
    }
    line.push_str(",\"end\":\"");
    line.push_str(&rfc3339(end));
    line.push_str(&format!(
        "\",\"duration_ms\":{},\"billsec_ms\":{},\"caller\":",
        millis(open.start),
        open.answer.map_or(0, millis)
    ));
    quote(line, &open.caller);
    line.push_str(",\"dialed\":");
    quote(line, &open.dialed);
    line.push_str(",\"caller_call_id\":");
    quote(line, &open.caller_call_id);
    line.push_str(",\"callee_call_id\":");
    match &open.callee_call_id {
        Some(id) => quote(line, id),
        None => line.push_str("null"),
    }
    line.push_str(",\"ended_by\":");
    quote(line, ended_by);
    line.push_str(",\"cause\":");
    quote(line, cause_name(cause));
    line.push_str(&format!(
        ",\"q850\":{},\"sip_code\":{sip_code}",
        q850(cause)
    ));
    for (number, (name, value)) in open.vars.iter().enumerate() {
        line.push_str(if number == 0 { ",\"vars\":{" } else { "," });
        quote(line, name);
        line.push(':');
        quote(line, value);
    }
    if !open.vars.is_empty() {
        line.push('}');
    }
    line.push('}');
}

/// Bytes from the wire as text; what is not UTF-8 becomes U+FFFD.
fn text(bytes: &[u8]) -> Box<str> {
    String::from_utf8_lossy(bytes).into()
}

/// `text` as a JSON string (RFC 8259 7).
fn quote(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// The cause's name in a record.
pub fn cause_name(cause: Cause) -> &'static str {
    match cause {
        Cause::Normal => "normal",
        Cause::Busy => "busy",
        Cause::NoAnswer => "no_answer",
        Cause::Unreachable => "unreachable",
        Cause::Rejected => "rejected",
        Cause::Cancelled => "cancelled",
        Cause::NotAcceptable => "not_acceptable",
        Cause::MediaTimeout => "media_timeout",
        Cause::Overload => "overload",
        Cause::Congestion => "congestion",
        Cause::Shutdown => "shutdown",
        Cause::Internal => "internal",
        _ => "other",
    }
}

/// The ITU-T Q.850 cause value for a cause, as RFC 3398 pairs them with
/// SIP statuses where it can.
pub fn q850(cause: Cause) -> u16 {
    match cause {
        // Normal call clearing; a caller that gave up before an answer too.
        Cause::Normal | Cause::Cancelled => 16,
        Cause::Busy => 17,
        // No answer from user (user alerted).
        Cause::NoAnswer => 19,
        // Unallocated (unassigned) number.
        Cause::Unreachable => 1,
        Cause::Rejected => 21,
        // Incompatible destination.
        Cause::NotAcceptable => 88,
        // Recovery on timer expiry.
        Cause::MediaTimeout => 102,
        // Temporary failure: the far side's 503.
        Cause::Overload => 41,
        // Switching equipment congestion: this node's own.
        Cause::Congestion => 42,
        // Temporary failure: this node is stopping.
        Cause::Shutdown => 41,
        // Interworking, unspecified.
        _ => 127,
    }
}

/// A time as RFC 3339 in UTC with milliseconds:
/// `2026-11-26T10:00:00.000Z`. Times before 1970 are written as 1970.
pub fn rfc3339(time: SystemTime) -> String {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = since.as_secs();
    let (year, month, day) = civil(seconds / 86_400);
    let of_day = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        of_day / 3_600,
        of_day / 60 % 60,
        of_day % 60,
        since.subsec_millis()
    )
}

/// The date of a day counted from 1970-01-01, in the proleptic Gregorian
/// calendar: the year, by 400-year eras of 146,097 days, starting each year
/// on 1 March so that the leap day comes last.
fn civil(days: u64) -> (u64, u64, u64) {
    let days = days + 719_468; // 0000-03-01 to 1970-01-01
    let era = days / 146_097;
    let of_era = days % 146_097;
    let year_of_era = (of_era - of_era / 1_460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * of_year + 2) / 153;
    let day = of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    let year = era * 400 + year_of_era + u64::from(month <= 2);
    (year, month, day)
}

/// Cuts each `.jsonl.part` in `dir` to its last whole line and finishes
/// it; one with no whole line is removed.
fn finish_left(dir: &Path) -> io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some(done) = name.strip_suffix(".part") else {
            continue;
        };
        if !done.ends_with(".jsonl") {
            continue;
        }
        let mut file = OpenOptions::new().read(true).write(true).open(&path)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let whole = bytes
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |at| at + 1);
        if whole == 0 {
            drop(file);
            std::fs::remove_file(&path)?;
            continue;
        }
        file.set_len(whole as u64)?;
        file.seek(SeekFrom::End(0))?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&path, path.with_file_name(done))?;
    }
    Ok(())
}

/// The writer's open file.
struct Current {
    out: BufWriter<File>,
    path: PathBuf,
    /// The window of the clock it holds: its start in milliseconds since
    /// 1970, a multiple of `rotate_every`.
    window: u64,
    bytes: u64,
}

struct Files {
    config: Config,
    current: Option<Current>,
    written: Written,
    /// Records not written, shared with the modules' count.
    dropped: Arc<AtomicU64>,
    /// A write failed, and none has worked since.
    troubled: bool,
    /// No file is tried before this.
    retry_at: Option<std::time::Instant>,
}

/// Milliseconds since 1970.
fn millis_of(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as u64)
}

impl Files {
    fn new(config: Config, dropped: Arc<AtomicU64>) -> Self {
        Self {
            config,
            current: None,
            written: Written::default(),
            dropped,
            troubled: false,
            retry_at: None,
        }
    }

    /// A write, a flush or the finishing of a file failed: the file is let
    /// go as it is, and no other is tried for `retry_after`. Said once.
    fn trouble(&mut self, error: &io::Error) {
        // Not flushed again on drop into the same fault: the buffer goes.
        if let Some(current) = self.current.take() {
            let (_file, _unwritten) = current.out.into_parts();
        }
        self.retry_at = Some(std::time::Instant::now() + self.config.retry_after);
        if !std::mem::replace(&mut self.troubled, true) {
            eprintln!(
                "telesto: call records cannot be written to {}: {error}; \
they are dropped until they can",
                self.config.dir.display()
            );
        }
    }

    /// Writes one record, or drops and counts it while the files are in
    /// trouble.
    fn record(&mut self, line: &str, end: SystemTime) {
        let waiting = self
            .retry_at
            .is_some_and(|at| std::time::Instant::now() < at);
        let result = if waiting {
            None
        } else {
            Some(self.write(line, end))
        };
        match result {
            Some(Ok(())) => {
                self.retry_at = None;
                if std::mem::take(&mut self.troubled) {
                    eprintln!(
                        "telesto: call records are written again; {} dropped so far",
                        self.dropped.load(Ordering::Relaxed)
                    );
                }
            }
            Some(Err(error)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                self.trouble(&error);
            }
            None => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// The window of the clock `time` falls in, counted from 1970 and so
    /// from every midnight UTC when `rotate_every` divides a day.
    fn window_of(&self, time: SystemTime) -> u64 {
        let length = self.length();
        millis_of(time) / length * length
    }

    fn length(&self) -> u64 {
        (self.config.rotate_every.as_millis() as u64).max(1)
    }

    fn run(mut self, receiver: Receiver<Line>) -> io::Result<Written> {
        // Often enough that a file's time is kept, and what is written
        // reaches the file within a second when calls are few.
        let tick = self
            .config
            .rotate_every
            .clamp(Duration::from_millis(1), Duration::from_secs(1));
        let mut text = String::with_capacity(512);
        loop {
            match receiver.recv_timeout(tick) {
                Ok(Line::Stop) | Err(RecvTimeoutError::Disconnected) => break,
                Ok(item) => {
                    if let Some(time) = format(&self.config.node, &item, &mut text) {
                        self.record(&text, time);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    let flushed = match &mut self.current {
                        Some(current) => current.out.flush(),
                        None => Ok(()),
                    };
                    if let Err(error) = flushed {
                        self.trouble(&error);
                    }
                }
            }
            // A full file, or one whose window the clock has left, even
            // with no call to write.
            let now = millis_of(SystemTime::now());
            let length = self.length();
            if self.current.as_ref().is_some_and(|current| {
                current.bytes >= self.config.rotate_bytes || now >= current.window + length
            }) {
                if let Err(error) = self.finish_file() {
                    self.trouble(&error);
                }
            }
        }
        self.finish_file()?;
        Ok(self.written)
    }

    /// Writes a record into the file of the window its call ended in. One
    /// that comes after its window's file was finished goes into the file
    /// open now: a finished file is never opened again.
    fn write(&mut self, line: &str, end: SystemTime) -> io::Result<()> {
        let window = self.window_of(end);
        if self
            .current
            .as_ref()
            .is_some_and(|current| window > current.window)
        {
            self.finish_file()?;
        }
        if self.current.is_none() {
            self.current = Some(self.open(window)?);
        }
        let current = self.current.as_mut().expect("opened above");
        current.out.write_all(line.as_bytes())?;
        current.out.write_all(b"\n")?;
        current.bytes += line.len() as u64 + 1;
        self.written.records += 1;
        Ok(())
    }

    /// A new file for `window`, named for the node and the window's start,
    /// numbered from 1 within the window.
    fn open(&mut self, window: u64) -> io::Result<Current> {
        let stamp: String = rfc3339(UNIX_EPOCH + Duration::from_millis(window))
            .chars()
            .filter(|c| c.is_ascii_digit() || *c == 'T')
            .take(15)
            .collect();
        let mut number = 0;
        loop {
            number += 1;
            let name = format!("cdr-{}-{stamp}Z-{number}.jsonl", self.config.node);
            let done = self.config.dir.join(&name);
            let path = self.config.dir.join(format!("{name}.part"));
            if done.exists() {
                continue;
            }
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => {
                    return Ok(Current {
                        out: BufWriter::with_capacity(64 << 10, file),
                        path,
                        window,
                        bytes: 0,
                    })
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
    }

    /// Writes the open file to disk and renames it to `.jsonl`.
    fn finish_file(&mut self) -> io::Result<()> {
        let Some(current) = self.current.take() else {
            return Ok(());
        };
        let file = current
            .out
            .into_inner()
            .map_err(|error| error.into_error())?;
        file.sync_all()?;
        drop(file);
        let done = current.path.with_extension("");
        std::fs::rename(&current.path, &done)?;
        self.written.files += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: u64, millis: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds) + Duration::from_millis(millis)
    }

    #[test]
    fn times_are_utc_with_milliseconds() {
        assert_eq!(rfc3339(at(0, 0)), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339(at(951_782_400, 7)), "2000-02-29T00:00:00.007Z");
        assert_eq!(rfc3339(at(951_868_799, 999)), "2000-02-29T23:59:59.999Z");
        assert_eq!(rfc3339(at(4_107_542_400, 0)), "2100-03-01T00:00:00.000Z");
        assert_eq!(rfc3339(at(1_795_687_200, 500)), "2026-11-26T10:00:00.500Z");
        assert_eq!(rfc3339(at(1_798_761_599, 0)), "2026-12-31T23:59:59.000Z");
    }

    #[test]
    fn every_day_follows_the_one_before() {
        let mut last = civil(0);
        assert_eq!(last, (1970, 1, 1));
        for day in 1..200_000 {
            let date = civil(day);
            let next_day = date.2 == last.2 + 1 && date.1 == last.1 && date.0 == last.0;
            let next_month = date.2 == 1 && date.1 == last.1 + 1 && date.0 == last.0;
            let next_year = (date.1, date.2) == (1, 1) && last.1 == 12 && date.0 == last.0 + 1;
            assert!(
                next_day || next_month || next_year,
                "{last:?} then {date:?}"
            );
            last = date;
        }
    }

    #[test]
    fn json_strings_escape_quotes_backslashes_and_controls() {
        let mut out = String::new();
        quote(&mut out, "a\"b\\c\nd\u{1}é");
        assert_eq!(out, r#""a\"b\\c\nd\u0001é""#);
    }
}
