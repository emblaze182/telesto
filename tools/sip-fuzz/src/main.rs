//! Fuzzing for the SIP parser and the signaling core, with no third-party
//! code: inputs are SIP messages mutated by line and by byte, fed to the
//! parser and to a core in the middle of real call flows, so that the
//! transaction, dialog and call layers are reached, not only the parser.
//!
//! Each round starts a call (a caller's INVITE, our INVITE to the callee,
//! the callee's responses, requests in the dialog from either side) and
//! mutates some of those messages on the way; standalone messages from the
//! corpus, mutated, are sent between them. Every so often the clock moves
//! on by minutes, and the core must then hold nothing. A panic or a leak
//! stops the run and saves the round's inputs to a file.
//!
//! Usage: sip-fuzz [--seconds N] [--seed S] [--corpus DIR] [--out DIR]
//!                 [--check-every ROUNDS]   (200; 1 leaves one round per file)
//!        sip-fuzz --replay FILE      (SIP_FUZZ_SHOW=1 prints every datagram)
//!        sip-fuzz --minimize FILE    (removes inputs while the fault stays)
//!        sip-fuzz --emit-seeds DIR   (call flows for the coverage-guided
//!                                     `core` target in `fuzz/`)
//!
//! The corpus defaults to the RFC 4475 messages in
//! `crates/sip-server/tests/rfc4475`. Coverage is not measured: this is
//! not a coverage-guided fuzzer.

use session::{Endpoint, Family, Media, MediaError};
use sip_message::{parse_datagram, parse_stream, Limits, StreamItem};
use sip_server::{Config, Core, Flow, Holding, Protocol, SessionTimers, Transport};
use srtp::MasterKey;
use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// A small fast random number generator (xorshift64*).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

/// A media side that refuses now and then, so the core's error paths run.
struct FakeMedia {
    next: u64,
    live: Vec<u64>,
    refuse: u64,
}

impl Media for FakeMedia {
    fn pick_core(&mut self) -> usize {
        0
    }
    fn add(&mut self, _: usize, _: Family) -> Result<Endpoint, MediaError> {
        self.next += 1;
        // A cheap, repeatable choice of which adds fail.
        if self.refuse > 0 && self.next.is_multiple_of(self.refuse) {
            return Err(MediaError::Overload);
        }
        self.live.push(self.next);
        Ok(Endpoint {
            id: self.next,
            address: SocketAddr::from(([192, 0, 2, 1], 20_000 + (self.next % 20_000) as u16)),
        })
    }
    fn map_payload_types(&mut self, _: u64, _: &[(u8, u8)]) -> Result<(), MediaError> {
        Ok(())
    }
    fn set_srtp(
        &mut self,
        _: u64,
        _: Option<(srtp::Suite, MasterKey, MasterKey)>,
    ) -> Result<(), MediaError> {
        Ok(())
    }
    fn set_clock_rate(&mut self, _: u64, _: u32) -> Result<(), MediaError> {
        Ok(())
    }
    fn set_rtcp(&mut self, _: u64, _: bool) -> Result<(), MediaError> {
        Ok(())
    }
    fn bridge(&mut self, _: u64, _: u64) -> Result<(), MediaError> {
        Ok(())
    }
    fn remove(&mut self, endpoint: u64) {
        self.live.retain(|&id| id != endpoint);
    }
    fn new_key(&mut self) -> Result<MasterKey, MediaError> {
        Ok(MasterKey::from_bytes(&[7; 30]))
    }
}

#[derive(Default)]
struct Capture(Vec<(Vec<u8>, SocketAddr)>);

impl Transport for Capture {
    fn send(&mut self, bytes: &[u8], to: Flow) {
        let to = to.peer;
        // A response must parse, and must not be larger than a datagram.
        assert!(bytes.len() <= 65_507, "we sent {} bytes", bytes.len());
        self.0.push((bytes.to_vec(), to));
    }
}

const CALLER: ([u8; 4], u16) = ([192, 0, 2, 10], 5060);
const CALLEE: ([u8; 4], u16) = ([198, 51, 100, 20], 5060);

fn caller() -> SocketAddr {
    SocketAddr::from(CALLER)
}
fn callee() -> SocketAddr {
    SocketAddr::from(CALLEE)
}

const SDP: &str = "v=0\r\no=a 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n\
m=audio 40000 RTP/AVP 111 0 101\r\na=rtpmap:111 opus/48000/2\r\na=rtpmap:101 telephone-event/8000\r\n\
a=rtcp-mux\r\n";

/// Values that sit on edges the parser and the layers must handle.
const TOKENS: &[&[u8]] = &[
    b"\r\n",
    b"\r\n ",
    b" ",
    b"\t",
    b":",
    b";",
    b",",
    b"\"",
    b"<",
    b">",
    b"%",
    b"%00",
    b"\0",
    b"\xff",
    b"\xc3\x28",
    b"z9hG4bK",
    b";tag=",
    b";branch=",
    b";rport",
    b";received=",
    b"0",
    b"-1",
    b"255",
    b"256",
    b"4294967295",
    b"4294967296",
    b"18446744073709551616",
    b"SIP/2.0",
    b"SIP/2.1",
    b"INVITE",
    b"ACK",
    b"BYE",
    b"CANCEL",
    b"PRACK",
    b"UPDATE",
    b"Require: 100rel",
    b"Supported: timer",
    b"Session-Expires: 90",
    b"Content-Length: 0",
    b"Content-Length: 99999",
    b"[::1]",
    b"[2001:db8::1]:5060",
];

/// One message cut into its start line, header lines and body.
fn lines_of(message: &[u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
    let split = memmem(message, b"\r\n\r\n").map_or(message.len(), |at| at + 4);
    let (head, body) = message.split_at(split);
    let lines = head
        .split(|&b| b == b'\n')
        .filter(|line| !line.is_empty() && *line != b"\r")
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line).to_vec())
        .collect();
    (lines, body.to_vec())
}

fn memmem(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn join(lines: &[Vec<u8>], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for line in lines {
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// Mutates `message`: one to eight changes by line, by value or by byte.
fn mutate(message: &[u8], corpus: &[Vec<u8>], rng: &mut Rng) -> Vec<u8> {
    let (mut lines, mut body) = lines_of(message);
    for _ in 0..1 + rng.below(8) {
        match rng.below(12) {
            // Drop, double or swap header lines; never the start line.
            0 if lines.len() > 1 => {
                let at = 1 + rng.below(lines.len() - 1);
                lines.remove(at);
            }
            1 if !lines.is_empty() => {
                let at = rng.below(lines.len());
                let line = lines[at].clone();
                lines.insert(at, line);
            }
            2 if lines.len() > 2 => {
                let (a, b) = (
                    1 + rng.below(lines.len() - 1),
                    1 + rng.below(lines.len() - 1),
                );
                lines.swap(a, b);
            }
            // A line from another message.
            3 if !corpus.is_empty() => {
                let (others, _) = lines_of(&corpus[rng.below(corpus.len())]);
                if !others.is_empty() {
                    let line = others[rng.below(others.len())].clone();
                    let at = rng.below(lines.len() + 1);
                    lines.insert(at, line);
                }
            }
            // Fold a line at one of its spaces.
            4 if !lines.is_empty() => {
                let at = rng.below(lines.len());
                let spaces: Vec<usize> = lines[at]
                    .iter()
                    .enumerate()
                    .filter(|(_, &b)| b == b' ')
                    .map(|(i, _)| i)
                    .collect();
                if !spaces.is_empty() {
                    let space = spaces[rng.below(spaces.len())];
                    lines[at].splice(space..space, b"\r\n".iter().copied());
                }
            }
            // A number to an edge value.
            5 if !lines.is_empty() => {
                let at = rng.below(lines.len());
                let line = &mut lines[at];
                if let Some(start) = line.iter().position(u8::is_ascii_digit) {
                    let end = line[start..]
                        .iter()
                        .position(|b| !b.is_ascii_digit())
                        .map_or(line.len(), |n| start + n);
                    let token = [
                        &b"0"[..],
                        b"4294967296",
                        b"256",
                        b"65536",
                        b"99999999999999999999",
                    ][rng.below(5)];
                    line.splice(start..end, token.iter().copied());
                }
            }
            // A token into a line.
            6 | 7 if !lines.is_empty() => {
                let at = rng.below(lines.len());
                let place = rng.below(lines[at].len() + 1);
                let token = TOKENS[rng.below(TOKENS.len())];
                lines[at].splice(place..place, token.iter().copied());
            }
            // Bytes changed, removed or cut.
            8 if !lines.is_empty() => {
                let at = rng.below(lines.len());
                if !lines[at].is_empty() {
                    let place = rng.below(lines[at].len());
                    lines[at][place] = rng.next() as u8;
                }
            }
            9 if !lines.is_empty() => {
                let at = rng.below(lines.len());
                let len = lines[at].len();
                if len > 0 {
                    let from = rng.below(len);
                    let to = (from + 1 + rng.below(8)).min(len);
                    lines[at].drain(from..to);
                }
            }
            10 => {
                if !body.is_empty() && rng.chance(50) {
                    let cut = rng.below(body.len());
                    body.truncate(cut);
                } else {
                    body.extend_from_slice(TOKENS[rng.below(TOKENS.len())]);
                }
            }
            _ => {
                let mut whole = join(&lines, &body);
                let cut = rng.below(whole.len() + 1);
                whole.truncate(cut);
                return whole;
            }
        }
    }
    join(&lines, &body)
}

/// The value of the first header with one of these names, from a message
/// we sent.
fn header(text: &str, names: &[&str]) -> String {
    text.lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            names
                .iter()
                .any(|n| name.trim().eq_ignore_ascii_case(n))
                .then(|| value.trim().to_string())
        })
        .unwrap_or_default()
}

/// A response to a request we sent, as the callee would give it.
fn response_to(request: &str, status: &str, tag: &str, body: &str, extra: &str) -> Vec<u8> {
    let mut text = format!("SIP/2.0 {status}\r\n");
    for line in request.lines().skip(1) {
        let name = line.split(':').next().unwrap_or("").trim();
        if ["Via", "From", "Call-ID", "CSeq"]
            .iter()
            .any(|n| n.eq_ignore_ascii_case(name))
        {
            text.push_str(line);
            text.push_str("\r\n");
        }
    }
    let to = header(request, &["To", "t"]);
    if to.contains("tag=") {
        text.push_str(&format!("To: {to}\r\n"));
    } else {
        text.push_str(&format!("To: {to};tag={tag}\r\n"));
    }
    text.push_str(&format!("Contact: <sip:b@198.51.100.20:5060>\r\n{extra}"));
    if !body.is_empty() {
        text.push_str("Content-Type: application/sdp\r\n");
    }
    text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    text.into_bytes()
}

/// What the core was given: a datagram from one side, or time.
enum Input {
    Datagram(Vec<u8>, SocketAddr),
    Advance(Duration),
}

/// One round: a call through the core, some of its messages mutated, with
/// mutated corpus messages between.
struct Round<'a> {
    core: &'a mut Core<Capture>,
    media: &'a mut FakeMedia,
    now: &'a mut Instant,
    rng: &'a mut Rng,
    corpus: &'a [Vec<u8>],
    /// Every input since the last check that the core held nothing, for
    /// the file a failure leaves.
    inputs: &'a mut Vec<Input>,
    mutate_percent: u64,
}

impl Round<'_> {
    fn send(&mut self, bytes: Vec<u8>, from: SocketAddr) {
        let bytes = if self.rng.chance(self.mutate_percent) {
            mutate(&bytes, self.corpus, self.rng)
        } else {
            bytes
        };
        // The parser alone, as a datagram and on a stream.
        let limits = Limits::default();
        let _ = parse_datagram(&bytes, &limits);
        if let Ok(StreamItem::Message { consumed, .. }) = parse_stream(&bytes, &limits) {
            assert!(consumed <= bytes.len());
        }
        self.core.receive(&bytes, from, *self.now, self.media);
        self.inputs.push(Input::Datagram(bytes, from));
        if self.rng.chance(30) {
            self.noise();
        }
    }

    /// A mutated corpus message from one side or the other.
    fn noise(&mut self) {
        if self.corpus.is_empty() {
            return;
        }
        let bytes = mutate(
            &self.corpus[self.rng.below(self.corpus.len())],
            self.corpus,
            self.rng,
        );
        let from = if self.rng.chance(50) {
            caller()
        } else {
            callee()
        };
        let _ = parse_datagram(&bytes, &Limits::default());
        self.core.receive(&bytes, from, *self.now, self.media);
        self.inputs.push(Input::Datagram(bytes, from));
    }

    fn advance(&mut self, by: Duration) {
        self.inputs.push(Input::Advance(by));
        advance(self.core, self.media, self.now, by);
    }

    fn sent(&mut self) -> Vec<(String, SocketAddr)> {
        std::mem::take(&mut self.core.transport().0)
            .into_iter()
            .map(|(bytes, to)| (String::from_utf8_lossy(&bytes).into_owned(), to))
            .collect()
    }

    fn find(sent: &[(String, SocketAddr)], start: &str, to: SocketAddr) -> Option<String> {
        sent.iter()
            .find(|(text, at)| text.starts_with(start) && *at == to)
            .map(|(text, _)| text.clone())
    }

    fn run(&mut self, n: u64) {
        let call_id = format!("fuzz{n}@192.0.2.10");
        let options = [
            "",
            "Supported: 100rel, timer\r\n",
            "Require: 100rel\r\n",
            "Session-Expires: 120\r\n",
        ][self.rng.below(4)];
        let body = if self.rng.chance(85) { SDP } else { "" };
        let invite = format!(
            "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bKf{n};rport\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a{n}\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: {call_id}\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@192.0.2.10:5060>\r\n{options}\
{}Content-Length: {}\r\n\r\n{body}",
            if body.is_empty() { "" } else { "Content-Type: application/sdp\r\n" },
            body.len()
        );
        self.send(invite.into_bytes(), caller());
        let sent = self.sent();
        let Some(ours) = Self::find(&sent, "INVITE ", callee()) else {
            return;
        };
        // The callee: provisional responses, maybe reliable, then a final.
        let ringing_extra = if self.rng.chance(30) {
            "Require: 100rel\r\nRSeq: 1\r\n"
        } else {
            ""
        };
        if self.rng.chance(70) {
            let early = if self.rng.chance(40) { SDP } else { "" };
            self.send(
                response_to(&ours, "180 Ringing", "b1", early, ringing_extra),
                callee(),
            );
        }
        if self.rng.chance(10) {
            // The caller gives up.
            let cancel = format!(
                "CANCEL sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bKf{n};rport\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a{n}\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: {call_id}\r\nCSeq: 1 CANCEL\r\nContent-Length: 0\r\n\r\n"
            );
            self.send(cancel.into_bytes(), caller());
        }
        let status = [
            "200 OK",
            "200 OK",
            "200 OK",
            "486 Busy Here",
            "503 Service Unavailable",
            "183 Session Progress",
        ][self.rng.below(6)];
        let answer = if status.starts_with('2') || status.starts_with("183") {
            SDP
        } else {
            ""
        };
        self.send(response_to(&ours, status, "b1", answer, ""), callee());
        let sent = self.sent();
        // Our ACK or PRACK went to the callee; our answer to the caller.
        let ok = Self::find(&sent, "SIP/2.0 200", caller());
        let Some(ok) = ok else {
            let wait = self.rng.below(40_000) as u64;
            self.advance(Duration::from_millis(wait));
            return;
        };
        let our_tag_to = header(&ok, &["To", "t"]);
        let caller_request = |method: &str, cseq: u32, branch: &str, extra: &str, body: &str| {
            format!(
                "{method} sip:telesto@192.0.2.1:5060 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK{branch}\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a{n}\r\nTo: {our_tag_to}\r\nCall-ID: {call_id}\r\n\
CSeq: {cseq} {method}\r\nContact: <sip:alice@192.0.2.10:5060>\r\n{extra}{}Content-Length: {}\r\n\r\n{body}",
                if body.is_empty() { "" } else { "Content-Type: application/sdp\r\n" },
                body.len()
            )
            .into_bytes()
        };
        self.send(
            caller_request("ACK", 1, &format!("ack{n}"), "", ""),
            caller(),
        );
        // Requests in the dialog, from the caller and from the callee.
        let mut cseq = 2;
        for _ in 0..self.rng.below(4) {
            let (method, extra, body) = [
                ("INFO", "Content-Type: application/json\r\n", ""),
                ("INVITE", "", SDP),
                ("UPDATE", "", SDP),
                ("OPTIONS", "", ""),
                ("MESSAGE", "", ""),
            ][self.rng.below(5)];
            self.send(
                caller_request(method, cseq, &format!("r{n}x{cseq}"), extra, body),
                caller(),
            );
            cseq += 1;
            let wait = self.rng.below(2_000) as u64;
            self.advance(Duration::from_millis(wait));
        }
        if self.rng.chance(50) {
            let from_us = header(&ours, &["From", "f"]);
            let bye = format!(
                "BYE sip:telesto@192.0.2.1:5060 SIP/2.0\r\nVia: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bKcb{n}\r\n\
Max-Forwards: 70\r\nFrom: <sip:4100@198.51.100.20>;tag=b1\r\nTo: {from_us}\r\nCall-ID: {}\r\nCSeq: 1 BYE\r\n\
Content-Length: 0\r\n\r\n",
                header(&ours, &["Call-ID", "i"])
            );
            self.send(bye.into_bytes(), callee());
        } else {
            self.send(
                caller_request("BYE", cseq, &format!("bye{n}"), "", ""),
                caller(),
            );
        }
        // Answer whatever we sent to the callee in the dialog.
        for (text, to) in self.sent() {
            if to == callee() && !text.starts_with("SIP/") && !text.starts_with("ACK ") {
                self.send(response_to(&text, "200 OK", "b1", "", ""), callee());
            }
        }
        self.sent();
    }
}

fn config() -> Config {
    Config {
        port: 5060,
        advertise_v4: Some("192.0.2.1".parse().unwrap()),
        advertise_v6: None,
        route: callee(),
        route_protocol: Protocol::Udp,
        tcp_port: 5060,
        tls_port: 5061,
        timers: Default::default(),
        session_timers: Some(SessionTimers {
            interval: 120,
            min_se: 90,
        }),
        timer_c: sip_server::TIMER_C,
        core: 0,
        signals: Default::default(),
        admission: Default::default(),
        calling: Default::default(),
    }
}

fn load_corpus(dir: &str) -> Vec<Vec<u8>> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|entries| entries.filter_map(|e| Some(e.ok()?.path())).collect())
        .unwrap_or_default();
    paths.sort();
    paths
        .iter()
        .filter_map(|path| std::fs::read(path).ok())
        .collect()
}

/// The inputs since a fresh core as a file, one record each: a kind byte
/// (0 from the caller, 1 from the callee, 2 time), a length or a number of
/// milliseconds, and the bytes. The media side's refusals are saved too.
fn save(dir: &str, seed: u64, round: u64, setup: (u64, u64), inputs: &[Input]) -> PathBuf {
    let _ = std::fs::create_dir_all(dir);
    let path = PathBuf::from(dir).join(format!("fail-{seed}-{round}.bin"));
    let (core_seed, refuse) = setup;
    let mut out = core_seed.to_be_bytes().to_vec();
    out.extend_from_slice(&refuse.to_be_bytes());
    for input in inputs {
        match input {
            Input::Datagram(bytes, from) => {
                out.push(u8::from(*from == callee()));
                out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
                out.extend_from_slice(bytes);
            }
            Input::Advance(by) => {
                out.push(2);
                out.extend_from_slice(&(by.as_millis() as u64).to_be_bytes());
            }
        }
    }
    std::fs::write(&path, out).unwrap();
    path
}

/// Moves the clock on by `by`, firing timers on the way.
fn advance(core: &mut Core<Capture>, media: &mut FakeMedia, now: &mut Instant, by: Duration) {
    let end = *now + by;
    while let Some(due) = core.next_timer().filter(|due| *due <= end) {
        *now = due.max(*now);
        core.timers(*now, media);
    }
    *now = end;
}

/// Writes 200 call flows, each from a fresh core seeded as the `core` fuzz
/// target seeds its own, in that target's format: per datagram one byte
/// (bit 0: from the callee; above it, seconds before it, at most 127),
/// the datagram, and `\0\0\0` between them.
fn emit_seeds(dir: &str, corpus_dir: &str) {
    let corpus = load_corpus(corpus_dir);
    let _ = std::fs::create_dir_all(dir);
    let mut rng = Rng(0x5eed_5eed_5eed_5eed);
    for n in 0..200u64 {
        let mut now = Instant::now();
        let mut core = Core::new(config(), Capture::default(), now);
        core.reseed(1);
        let mut media = FakeMedia {
            next: 0,
            live: Vec::new(),
            refuse: 0,
        };
        let mut log = Vec::new();
        let mut round = Round {
            core: &mut core,
            media: &mut media,
            now: &mut now,
            rng: &mut rng,
            corpus: &corpus,
            inputs: &mut log,
            mutate_percent: [0, 0, 5][n as usize % 3],
        };
        round.run(n);
        let mut out = Vec::new();
        let mut wait = 0u64;
        for input in &log {
            match input {
                Input::Advance(by) => wait += by.as_secs(),
                Input::Datagram(bytes, from) => {
                    if memmem(bytes, b"\0\0\0").is_some() {
                        continue;
                    }
                    if !out.is_empty() {
                        out.extend_from_slice(b"\0\0\0");
                    }
                    out.push(((wait.min(127) as u8) << 1) | u8::from(*from == callee()));
                    out.extend_from_slice(bytes);
                    wait = 0;
                }
            }
        }
        std::fs::write(PathBuf::from(dir).join(format!("flow-{n:03}")), out).unwrap();
    }
    println!("200 call flows written to {dir}");
}

/// A saved file read back: the core's seed, the media side's refusals,
/// and the inputs.
fn load(path: &str) -> ((u64, u64), Vec<Input>) {
    let data = std::fs::read(path).unwrap();
    let number = |at: usize| u64::from_be_bytes(data[at..at + 8].try_into().unwrap());
    let mut inputs = Vec::new();
    let mut at = 16;
    while at + 9 <= data.len() {
        let kind = data[at];
        let value = number(at + 1);
        at += 9;
        if kind == 2 {
            inputs.push(Input::Advance(Duration::from_millis(value)));
            continue;
        }
        let from = if kind == 1 { callee() } else { caller() };
        inputs.push(Input::Datagram(
            data[at..at + value as usize].to_vec(),
            from,
        ));
        at += value as usize;
    }
    ((number(0), number(8)), inputs)
}

/// Runs `inputs` on a fresh core, then an hour; what is wrong after, if
/// anything: a panic, or what the core still holds.
fn run_inputs(setup: (u64, u64), inputs: &[Input], show: bool) -> Option<String> {
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let mut now = Instant::now();
        let mut core = Core::new(config(), Capture::default(), now);
        core.reseed(setup.0);
        let mut media = FakeMedia {
            next: 0,
            live: Vec::new(),
            refuse: setup.1,
        };
        for input in inputs {
            match input {
                Input::Advance(by) => {
                    if show {
                        println!("--- {} ms later", by.as_millis());
                    }
                    advance(&mut core, &mut media, &mut now, *by)
                }
                Input::Datagram(bytes, from) => {
                    if show {
                        println!("--- from {from}:\n{}", String::from_utf8_lossy(bytes));
                    }
                    core.receive(bytes, *from, now, &mut media);
                    if show {
                        for (sent, to) in std::mem::take(&mut core.transport().0) {
                            println!(">>> to {to}:\n{}", String::from_utf8_lossy(&sent));
                        }
                    }
                }
            }
        }
        advance(&mut core, &mut media, &mut now, Duration::from_secs(3_600));
        let held = core.held();
        (held != Holding::default() || !media.live.is_empty())
            .then(|| format!("holds {held:?}, {} relay endpoints", media.live.len()))
    }));
    result.unwrap_or_else(|_| Some("panic".to_string()))
}

/// Replays a saved file and says what is wrong; with `SIP_FUZZ_SHOW` set,
/// every datagram in and out.
fn replay(path: &str) {
    let (setup, inputs) = load(path);
    let show = std::env::var("SIP_FUZZ_SHOW").is_ok();
    match run_inputs(setup, &inputs, show) {
        Some(wrong) => println!("replayed {} inputs: {wrong}", inputs.len()),
        None => println!("replayed {} inputs: nothing wrong", inputs.len()),
    }
}

/// Removes inputs while what is wrong stays the same (delta debugging),
/// and saves what is left next to the file.
fn minimize(path: &str) {
    let (setup, mut inputs) = load(path);
    let Some(wrong) = run_inputs(setup, &inputs, false) else {
        return println!("nothing wrong to keep");
    };
    let mut chunk = inputs.len() / 2;
    while chunk >= 1 {
        let mut at = 0;
        while at < inputs.len() {
            let mut fewer: Vec<Input> = Vec::with_capacity(inputs.len());
            for (i, input) in inputs.iter().enumerate() {
                if i < at || i >= at + chunk {
                    fewer.push(match input {
                        Input::Datagram(b, f) => Input::Datagram(b.clone(), *f),
                        Input::Advance(d) => Input::Advance(*d),
                    });
                }
            }
            if run_inputs(setup, &fewer, false).as_ref() == Some(&wrong) {
                inputs = fewer;
            } else {
                at += chunk;
            }
        }
        chunk /= 2;
    }
    let out = format!("{path}.min");
    let dir = std::path::Path::new(&out)
        .parent()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let saved = save(&dir, 0, 0, setup, &inputs);
    std::fs::rename(&saved, &out).unwrap();
    println!("{} inputs left, still {wrong}: {out}", inputs.len());
}

fn main() {
    let mut seconds = 60u64;
    let mut seed = u64::from(std::process::id()) ^ 0x9e37_79b9_7f4a_7c15;
    let mut corpus_dir = String::from("crates/sip-server/tests/rfc4475");
    let mut out = String::from("/tmp/sip-fuzz");
    let mut check_every = 200u64;
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next().expect("a value");
        match flag.as_str() {
            "--seconds" => seconds = value.parse().unwrap(),
            "--seed" => seed = value.parse().unwrap(),
            "--corpus" => corpus_dir = value,
            "--out" => out = value,
            "--check-every" => check_every = value.parse::<u64>().unwrap().max(1),
            "--replay" => return replay(&value),
            "--minimize" => return minimize(&value),
            "--emit-seeds" => return emit_seeds(&value, &corpus_dir),
            other => panic!("unknown flag {other}"),
        }
    }
    let corpus = load_corpus(&corpus_dir);
    println!(
        "sip-fuzz: seed {seed}, {} corpus messages, {seconds} s",
        corpus.len()
    );
    // Panics are caught and reported with their round, not printed twice.
    std::panic::set_hook(Box::new(|info| eprintln!("panic: {info}")));
    let mut rng = Rng(seed | 1);
    let start = Instant::now();
    let mut now = Instant::now();
    let mut media = FakeMedia {
        next: 0,
        live: Vec::new(),
        refuse: 0,
    };
    let mut core = Core::new(config(), Capture::default(), now);
    let mut core_seed = rng.next();
    core.reseed(core_seed);
    // The inputs since the core held nothing, so a failure can be replayed
    // on a fresh core; the media side's refusals stay the same meanwhile.
    let mut log: Vec<Input> = Vec::new();
    media.refuse = [0, 0, 0, 7, 50][rng.below(5)];
    let (mut rounds, mut inputs, mut checks) = (0u64, 0u64, 0u64);
    while start.elapsed() < Duration::from_secs(seconds) {
        rounds += 1;
        let mutate_percent = [5, 20, 50][rng.below(3)];
        let before = log.len();
        let mut round = Round {
            core: &mut core,
            media: &mut media,
            now: &mut now,
            rng: &mut rng,
            corpus: &corpus,
            inputs: &mut log,
            mutate_percent,
        };
        let result = std::panic::catch_unwind(AssertUnwindSafe(|| round.run(rounds)));
        inputs += (log.len() - before) as u64;
        if result.is_err() {
            let path = save(&out, seed, rounds, (core_seed, media.refuse), &log);
            println!(
                "FAIL round {rounds}: panic; inputs saved to {}",
                path.display()
            );
            std::process::exit(1);
        }
        // Every so many rounds, let every timer run out: nothing may be left.
        if rounds.is_multiple_of(check_every) {
            checks += 1;
            let mut round = Round {
                core: &mut core,
                media: &mut media,
                now: &mut now,
                rng: &mut rng,
                corpus: &corpus,
                inputs: &mut log,
                mutate_percent: 0,
            };
            round.advance(Duration::from_secs(3_600));
            round.sent();
            let held = core.held();
            if held != Holding::default() || !media.live.is_empty() {
                let path = save(&out, seed, rounds, (core_seed, media.refuse), &log);
                println!(
                    "FAIL round {rounds}: after an hour the core holds {held:?}, {} relay endpoints; \
inputs saved to {}",
                    media.live.len(),
                    path.display()
                );
                std::process::exit(1);
            }
            // A fresh core each time, so a failure replays from the start
            // of its 200 rounds, and a core's first moments are fuzzed too.
            core = Core::new(config(), Capture::default(), now);
            core_seed = rng.next();
            core.reseed(core_seed);
            media = FakeMedia {
                next: 0,
                live: Vec::new(),
                refuse: [0, 0, 0, 7, 50][rng.below(5)],
            };
            log.clear();
        }
    }
    let stats = core.stats();
    println!(
        "RESULT seed={seed} seconds={seconds} rounds={rounds} inputs={inputs} leak_checks={checks} \
inputs_per_s={:.0} bad_messages={} error_replies={} calls_started={}",
        inputs as f64 / start.elapsed().as_secs_f64(),
        stats.bad_messages,
        stats.error_replies,
        stats.calls_started
    );
}
