//! What a call leaves behind in the core once it has ended, and for how
//! long: the bytes still allocated, counted by this test binary's own
//! allocator, and what the core says it holds.
//!
//! Run with `cargo test --release -p sip-server --test memory -- --nocapture`
//! to see the figures. The test checks that everything is given back once
//! the timers have run out.

use session::{Endpoint, Family, Media, MediaError};
use signal::{Actions, Kind, Module, Options, Signal, Target, Verdict};
use sip_dns::{Data, Key, Limits, Name, Outcome, Srv};
use sip_server::names::Names;
use sip_server::{Admission, Calling, Config, Core, Flow, Holding, Protocol, Signals, Transport};
use srtp::{MasterKey, Suite};
use std::alloc::{GlobalAlloc, Layout, System};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::time::{Duration, Instant};

/// Counts the bytes allocated and not yet freed.
struct Counting;

static LIVE: AtomicIsize = AtomicIsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LIVE.fetch_add(layout.size() as isize, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        unsafe { System.dealloc(pointer, layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        LIVE.fetch_add(layout.size() as isize, Ordering::Relaxed);
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        LIVE.fetch_add(size as isize - layout.size() as isize, Ordering::Relaxed);
        unsafe { System.realloc(pointer, layout, size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The allocator counts for the whole binary, so the tests take turns.
static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn live() -> isize {
    LIVE.load(Ordering::Relaxed)
}

/// A relay that keeps nothing, so what is counted is the core's.
#[derive(Default)]
struct NoMedia(u64);

impl Media for NoMedia {
    fn pick_core(&mut self) -> usize {
        0
    }
    fn add(&mut self, _: usize, _: Family) -> Result<Endpoint, MediaError> {
        self.0 += 1;
        Ok(Endpoint {
            id: self.0,
            address: SocketAddr::from(([192, 0, 2, 1], 30_000)),
        })
    }
    fn map_payload_types(&mut self, _: u64, _: &[(u8, u8)]) -> Result<(), MediaError> {
        Ok(())
    }
    fn set_srtp(
        &mut self,
        _: u64,
        _: Option<(Suite, MasterKey, MasterKey)>,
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
    fn remove(&mut self, _: u64) {}
    fn new_key(&mut self) -> Result<MasterKey, MediaError> {
        Ok(MasterKey::from_bytes(&[9; 30]))
    }
}

#[derive(Default)]
struct Capture(Vec<(String, SocketAddr)>);

impl Transport for Capture {
    fn send(&mut self, bytes: &[u8], to: Flow) {
        let to = to.peer;
        self.0
            .push((String::from_utf8_lossy(bytes).into_owned(), to));
    }
}

const CALLER: &str = "192.0.2.10:5060";
const CALLEE: &str = "198.51.100.20:5060";

const SDP: &str = "v=0\r\no=a 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n\
m=audio 40000 RTP/AVP 111 0 101\r\na=rtpmap:111 opus/48000/2\r\n\
a=rtpmap:101 telephone-event/48000\r\na=rtcp-mux\r\n";

fn header<'a>(text: &'a str, name: &str) -> &'a str {
    text.split("\r\n")
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
        .unwrap_or_else(|| panic!("no {name} in {text}"))
}

/// The callee's answer to one of our requests.
fn answer(request: &str, status: &str, body: &str) -> String {
    let mut text = format!("SIP/2.0 {status}\r\n");
    for name in ["Via", "From", "Call-ID", "CSeq"] {
        text.push_str(&format!("{name}: {}\r\n", header(request, name)));
    }
    let to = header(request, "To");
    if to.contains("tag=") {
        text.push_str(&format!("To: {to}\r\n"));
    } else {
        text.push_str(&format!("To: {to};tag=b1\r\n"));
    }
    text.push_str(&format!("Contact: <sip:peer@{CALLEE}>\r\n"));
    if !body.is_empty() {
        text.push_str("Content-Type: application/sdp\r\n");
    }
    text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    text
}

struct Bench {
    core: Core<Capture>,
    media: NoMedia,
    now: Instant,
}

impl Bench {
    fn new() -> Self {
        let now = Instant::now();
        let core = Core::new(
            Config {
                port: 5060,
                advertise_v4: Some("192.0.2.1".parse().unwrap()),
                advertise_v6: None,
                route: CALLEE.parse().unwrap(),
                route_protocol: Protocol::Udp,
                tcp_port: 5060,
                tls_port: 5061,
                timers: Default::default(),
                session_timers: None,
                timer_c: sip_server::TIMER_C,
                core: 0,
                signals: Signals::default(),
                admission: Admission::default(),
                calling: Default::default(),
            },
            Capture::default(),
            now,
        );
        Self {
            core,
            media: NoMedia::default(),
            now,
        }
    }

    fn receive(&mut self, text: &str, from: &str) -> Vec<(String, SocketAddr)> {
        self.core.receive(
            text.as_bytes(),
            from.parse().unwrap(),
            self.now,
            &mut self.media,
        );
        std::mem::take(&mut self.core.transport().0)
    }

    fn find(sent: &[(String, SocketAddr)], start: &str, to: &str) -> String {
        let to: SocketAddr = to.parse().unwrap();
        sent.iter()
            .find(|(text, at)| text.starts_with(start) && *at == to)
            .unwrap_or_else(|| panic!("no {start} to {to}: {sent:?}"))
            .0
            .clone()
    }

    /// One whole call: INVITE, answer, ACK, the caller's BYE and the
    /// callee's answer to ours.
    fn call(&mut self, n: usize) {
        let invite = format!(
            "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKi{n}\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a{n}\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: m{n}@memory\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{CALLER}>\r\n\
Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{SDP}",
            SDP.len()
        );
        let sent = self.receive(&invite, CALLER);
        let ours = Self::find(&sent, "INVITE ", CALLEE);
        let sent = self.receive(&answer(&ours, "200 OK", SDP), CALLEE);
        let ok = Self::find(&sent, "SIP/2.0 200", CALLER);
        let to = header(&ok, "To").to_string();
        let in_dialog = |method: &str, cseq: u32, branch: &str| {
            format!(
                "{method} sip:telesto@192.0.2.1:5060 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bK{branch}{n}\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a{n}\r\nTo: {to}\r\nCall-ID: m{n}@memory\r\n\
CSeq: {cseq} {method}\r\nContent-Length: 0\r\n\r\n"
            )
        };
        self.receive(&in_dialog("ACK", 1, "k"), CALLER);
        let sent = self.receive(&in_dialog("BYE", 2, "b"), CALLER);
        let bye = Self::find(&sent, "BYE ", CALLEE);
        self.receive(&answer(&bye, "200 OK", ""), CALLEE);
    }

    /// Moves the clock on, firing timers on the way.
    fn advance(&mut self, by: Duration) {
        let end = self.now + by;
        while let Some(due) = self.core.next_timer().filter(|due| *due <= end) {
            self.now = due.max(self.now);
            self.core.timers(self.now, &mut self.media);
            self.core.transport().0.clear();
        }
        self.now = end;
    }
}

#[test]
fn what_an_ended_call_leaves_behind_and_for_how_long() {
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    const CALLS: usize = 5_000;
    let mut bench = Bench::new();
    // One call first, so maps and buffers that grow once are grown.
    bench.call(usize::MAX);
    bench.advance(Duration::from_secs(120));
    let base = live();

    for n in 0..CALLS {
        bench.call(n);
    }
    assert_eq!(bench.core.calls(), 0, "every call has ended");
    let mut rows = vec![(0u64, live() - base, bench.core.held())];
    for at in [1u64, 5, 10, 31, 33, 40, 64, 70, 120, 180, 182, 200] {
        let since = rows.last().map_or(0, |row| row.0);
        bench.advance(Duration::from_secs(at - since));
        rows.push((at, live() - base, bench.core.held()));
    }
    println!("{CALLS} calls ended at 0 s; bytes still allocated by the core, per call:");
    for (at, bytes, held) in &rows {
        println!(
            "  {at:>4} s: {:>6} bytes per call; transactions {}, dialogs {}, maps {}, timers {}",
            bytes / CALLS as isize,
            held.transactions,
            held.dialogs,
            held.maps,
            held.timers
        );
    }
    // What the transactions that wait 32 s hold: the bytes given back when
    // Timers L, M and J run out.
    let at = |seconds: u64| rows.iter().find(|row| row.0 == seconds).unwrap().1;
    let held_32_s = (at(10) - at(33)) / CALLS as isize;
    println!("  held from 5 s to 32 s: {held_32_s} bytes per call");
    assert!(held_32_s < 500, "{held_32_s} bytes a call held for 32 s");
    // An answered call's Timer C does not wait its full 181 s in the
    // timer queues: it is set for at most 64*T1 and set again only for a
    // callee still ringing.
    let timers_at_64_s = rows.iter().find(|row| row.0 == 64).unwrap().2.timers;
    assert_eq!(timers_at_64_s, 0, "timers left 64 s after the calls ended");
    let (_, after_first, held) = *rows.last().unwrap();
    assert_eq!(held, Holding::default());

    // The same again: maps and queues that grew for the first batch have
    // the room already, so what stays after this one is what a call leaks.
    for n in CALLS..2 * CALLS {
        bench.call(n);
    }
    bench.advance(Duration::from_secs(200));
    let after_second = live() - base;
    println!(
        "  after a second batch and 200 s: {} bytes per call above the first",
        (after_second - after_first) / CALLS as isize
    );
    assert_eq!(bench.core.held(), Holding::default());
    assert!(
        after_second - after_first < 10 * CALLS as isize,
        "{} bytes a call stay for good",
        (after_second - after_first) / CALLS as isize
    );
}

/// The core at a steady rate for longer than Timer C, as a node runs: the
/// most bytes it holds at once, sampled every simulated second. Printed;
/// run with `-- --ignored --nocapture`.
#[test]
#[ignore]
fn what_the_core_holds_at_a_steady_rate() {
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // `MEMORY_RATE` sets the calls a second.
    let rate: usize = std::env::var("MEMORY_RATE")
        .ok()
        .and_then(|rate| rate.parse().ok())
        .unwrap_or(2_000);
    const SECONDS: usize = 240;
    let mut bench = Bench::new();
    bench.call(usize::MAX);
    bench.advance(Duration::from_secs(200));
    let base = live();
    let mut peak = 0;
    let mut peak_timers = 0;
    for second in 0..SECONDS {
        for n in 0..rate {
            bench.call(second * rate + n);
        }
        bench.advance(Duration::from_secs(1));
        peak = peak.max(live() - base);
        peak_timers = peak_timers.max(bench.core.held().timers);
        if (second + 1) % 30 == 0 {
            println!(
                "  {:>3} s: {} MB held, {} timers, {} transactions",
                second + 1,
                (live() - base) / 1_000_000,
                bench.core.held().timers,
                bench.core.held().transactions
            );
        }
    }
    println!(
        "{rate} calls a second for {SECONDS} s: at most {} MB held, {} timers; {} bytes per call a second",
        peak / 1_000_000,
        peak_timers,
        peak / rate as isize
    );
}

/// A module that sends every new call to the same targets, all at once.
struct Group(Vec<Target>);

impl Module for Group {
    fn kinds(&self) -> &[Kind] {
        &[Kind::CallStarted]
    }

    fn signal(&mut self, signal: &Signal<'_>, actions: &mut Actions) -> Verdict {
        actions.dial_all(signal.call.unwrap(), self.0.clone());
        Verdict::NotMine
    }
}

/// The address of target `at` of a ring group.
fn member(at: usize) -> String {
    format!("198.51.{}.{}:5060", 100 + at / 250, 1 + at % 250)
}

impl Bench {
    /// A core whose module sends every call to `targets` at once.
    fn group(targets: usize) -> Self {
        let group = (0..targets)
            .map(|at| Target::from(format!("sip:m{at}@{}", member(at)).as_str()))
            .collect();
        Self::dialing(group, Calling::default())
    }

    /// A core whose module sends every call to `group`, as `calling`
    /// says.
    fn dialing(group: Vec<Target>, calling: Calling) -> Self {
        let now = Instant::now();
        let targets = group.len();
        let core = Core::with_modules(
            Config {
                port: 5060,
                advertise_v4: Some("192.0.2.1".parse().unwrap()),
                advertise_v6: None,
                route: CALLEE.parse().unwrap(),
                route_protocol: Protocol::Udp,
                tcp_port: 5060,
                tls_port: 5061,
                timers: Default::default(),
                session_timers: None,
                timer_c: sip_server::TIMER_C,
                core: 0,
                signals: Signals::default(),
                admission: Admission::default(),
                calling: Calling {
                    most_targets: targets,
                    ..calling
                },
            },
            Capture::default(),
            now,
            vec![Box::new(Group(group))],
        );
        Self {
            core,
            media: NoMedia::default(),
            now,
        }
    }

    /// A call to the group, every member ringing: our INVITE to each, and
    /// the number of messages sent.
    fn ring(&mut self, n: usize, targets: usize) -> (Vec<String>, usize) {
        let invite = format!(
            "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKi{n}\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a{n}\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: g{n}@memory\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{CALLER}>\r\n\
Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{SDP}",
            SDP.len()
        );
        let sent = self.receive(&invite, CALLER);
        let mut messages = sent.len();
        let invites: Vec<String> = (0..targets)
            .map(|at| Self::find(&sent, "INVITE ", &member(at)))
            .collect();
        for (at, ours) in invites.iter().enumerate() {
            messages += self
                .receive(&answer(ours, "180 Ringing", ""), &member(at))
                .len();
        }
        (invites, messages)
    }

    /// The first member answers, the others are cancelled, and the call
    /// is hung up: the number of messages sent.
    fn answer_first(&mut self, n: usize, invites: &[String]) -> usize {
        let sent = self.receive(&answer(&invites[0], "200 OK", SDP), &member(0));
        let mut messages = sent.len();
        let ok = Self::find(&sent, "SIP/2.0 200", CALLER);
        for (at, ours) in invites.iter().enumerate().skip(1) {
            let cancel = Self::find(&sent, "CANCEL ", &member(at));
            messages += self
                .receive(&answer(&cancel, "200 OK", ""), &member(at))
                .len();
            messages += self
                .receive(&answer(ours, "487 Request Terminated", ""), &member(at))
                .len();
        }
        let to = header(&ok, "To").to_string();
        let in_dialog = |method: &str, cseq: u32, branch: &str| {
            format!(
                "{method} sip:telesto@192.0.2.1:5060 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bK{branch}{n}\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a{n}\r\nTo: {to}\r\nCall-ID: g{n}@memory\r\n\
CSeq: {cseq} {method}\r\nContent-Length: 0\r\n\r\n"
            )
        };
        messages += self.receive(&in_dialog("ACK", 1, "k"), CALLER).len();
        let sent = self.receive(&in_dialog("BYE", 2, "b"), CALLER);
        messages += sent.len();
        let bye = Self::find(&sent, "BYE ", &member(0));
        messages += self.receive(&answer(&bye, "200 OK", ""), &member(0)).len();
        messages
    }
}

/// What a ring group costs the core, by its size: the time of a whole
/// call (every member rings, the first answers, the others are
/// cancelled, the call is hung up), the bytes a call holds while its
/// members ring, the relay endpoints it takes and the messages it sends.
/// Printed; run with `cargo test --release -p sip-server --test memory --
/// --ignored --nocapture ring_group`.
#[test]
#[ignore]
fn what_a_ring_group_costs() {
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    const CALLS: usize = 200;
    println!("targets  core us/call  bytes/ringing call  endpoints/call  messages/call");
    for targets in [1usize, 8, 100] {
        let mut bench = Bench::group(targets);
        // One call first, so what grows once has grown.
        let (invites, _) = bench.ring(usize::MAX, targets);
        bench.answer_first(usize::MAX, &invites);
        bench.advance(Duration::from_secs(200));
        let (base, endpoints) = (live(), bench.media.0);
        let started = Instant::now();
        let mut messages = 0;
        let mut ringing = Vec::with_capacity(CALLS);
        for n in 0..CALLS {
            let (invites, sent) = bench.ring(n, targets);
            messages += sent;
            ringing.push(invites);
        }
        let held = (live() - base) / CALLS as isize;
        for (n, invites) in ringing.iter().enumerate() {
            messages += bench.answer_first(n, invites);
        }
        let took = started.elapsed();
        assert_eq!(bench.core.calls(), 0, "every call has ended");
        println!(
            "{targets:>7}  {:>12.1}  {held:>18}  {:>14}  {:>13}",
            took.as_secs_f64() * 1e6 / CALLS as f64,
            (bench.media.0 - endpoints) / CALLS as u64,
            messages / CALLS,
        );
        bench.advance(Duration::from_secs(200));
        assert_eq!(bench.core.held(), Holding::default());
    }
}

/// A name in the node's cache: `host`'s A record, and with `srv` its SRV
/// record for UDP leading to it, each kept a day.
fn cache(names: &Names, host: &str, srv: Option<&str>, address: &str) {
    let now = Instant::now();
    names.answered(
        &Key {
            name: Name::new(host).unwrap(),
            rtype: sip_dns::wire::A,
        },
        Outcome::Records {
            ttl: 86_400,
            records: vec![Data::A(address.parse().unwrap())],
        },
        now,
    );
    if let Some(service) = srv {
        names.answered(
            &Key {
                name: Name::new(&format!("_sip._udp.{service}")).unwrap(),
                rtype: sip_dns::wire::SRV,
            },
            Outcome::Records {
                ttl: 86_400,
                records: vec![Data::Srv(Srv {
                    priority: 10,
                    weight: 0,
                    port: 5060,
                    target: Name::new(host).unwrap(),
                })],
            },
            now,
        );
    }
}

/// What a target by name costs, beside one by address: the bytes a name
/// takes in the cache, with its port (an A record) and without (SRV and
/// A); and the core's time for a whole call to it, from the cache. Printed;
/// run with `cargo test --release -p sip-server --test memory --
/// --ignored --nocapture name_costs`.
#[test]
#[ignore]
fn what_a_name_costs() {
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // Under the cache's bound, set here to 10,000 entries, which an SRV
    // name takes two of.
    const NAMES: usize = 4_000;
    for srv in [false, true] {
        let names = Names::detached(
            Limits {
                most_names: 10_000,
                ..Limits::default()
            },
            false,
        );
        // One first, so what grows once has grown.
        cache(
            &names,
            "first.example.net",
            srv.then_some("first.example.net"),
            "198.51.100.1",
        );
        let base = live();
        for at in 0..NAMES {
            let host = format!("host{at}.example.net");
            let service = format!("pbx{at}.example.net");
            cache(
                &names,
                &host,
                srv.then_some(service.as_str()),
                "198.51.100.1",
            );
        }
        assert_eq!(names.len(), (NAMES + 1) * (1 + usize::from(srv)));
        println!(
            "bytes a cached name, {}: {}",
            if srv { "SRV and A" } else { "A" },
            (live() - base) / NAMES as isize
        );
    }
    // The whole cache: a few names, and full at a bound of 1,000 (the
    // default) and 10,000, every answer one address of a name with its
    // port.
    for (what, count, bound) in [
        ("20 names", 20, Limits::default().most_names),
        ("full at 1,000", 1_000, 1_000),
        ("full at 10,000", 10_000, 10_000),
    ] {
        let base = live();
        let names = Names::detached(
            Limits {
                most_names: bound,
                ..Limits::default()
            },
            false,
        );
        for at in 0..count {
            cache(
                &names,
                &format!("host{at}.example.net"),
                None,
                "198.51.100.1",
            );
        }
        assert_eq!(names.len(), count);
        println!("the cache, {what}: {} bytes", live() - base);
    }
    // One look in the cache, as a dial makes: a name with its port, and
    // one by SRV.
    const LOOKS: u32 = 200_000;
    let names = Names::detached(Limits::default(), false);
    cache(
        &names,
        "desk.example.net",
        Some("pbx.example.net"),
        "198.51.100.1",
    );
    let can = sip_dns::Can {
        udp: true,
        tcp: true,
        tls: false,
        v4: true,
        v6: false,
    };
    for (label, port, host) in [
        ("with its port", Some(5060), "desk.example.net"),
        ("SRV", None, "pbx.example.net"),
    ] {
        let target = sip_dns::Target {
            host: Name::new(host).unwrap(),
            port,
            transport: Some(sip_dns::Transport::Udp),
            sips: false,
        };
        let now = Instant::now();
        let started = Instant::now();
        for seed in 0..LOOKS {
            let plan = names.locate(&target, can, now, now, u64::from(seed));
            assert_eq!(plan.hops.len(), 1);
        }
        println!(
            "one look in the cache, {label}: {:.0} ns",
            started.elapsed().as_nanos() as f64 / f64::from(LOOKS)
        );
    }
    const CALLS: usize = 2_000;
    const ROUNDS: usize = 5;
    println!("target                         core us/call (each round)");
    for (label, uri, srv) in [
        ("by address", "sip:m0@198.51.100.1:5060", None),
        (
            "by name with its port",
            "sip:m0@desk.example.net:5060",
            None,
        ),
        (
            "by name, SRV",
            "sip:m0@pbx.example.net;transport=udp",
            Some("pbx.example.net"),
        ),
    ] {
        let names = Names::detached(Limits::default(), false);
        cache(&names, "desk.example.net", srv, "198.51.100.1");
        let calling = Calling {
            options: Options {
                names: Some(true),
                ..Options::default()
            },
            names: Some(names),
            ..Calling::default()
        };
        let mut bench = Bench::dialing(vec![Target::from(uri)], calling);
        let mut times = Vec::new();
        for round in 0..ROUNDS {
            let started = Instant::now();
            for n in 0..CALLS {
                let n = round * CALLS + n;
                let (invites, _) = bench.ring(n, 1);
                bench.answer_first(n, &invites);
            }
            times.push(started.elapsed().as_secs_f64() * 1e6 / CALLS as f64);
            bench.advance(Duration::from_secs(40));
        }
        assert_eq!(bench.core.calls(), 0, "every call has ended");
        let times: Vec<String> = times.iter().map(|time| format!("{time:.1}")).collect();
        println!("{label:<30} {}", times.join(" "));
        bench.advance(Duration::from_secs(200));
        assert_eq!(bench.core.held(), Holding::default());
    }
}

/// `response` with header lines `extra` before its Content-Length.
fn with(response: String, extra: &str) -> String {
    response.replacen("Content-Length", &format!("{extra}Content-Length"), 1)
}

/// What trunks cost the core that registers them: the bytes it holds
/// for each once it is registered, and the bytes on the wire for each
/// registration with its challenge, as every refresh goes. Once the
/// trunks are gone, so is all of it.
#[test]
fn what_a_trunk_costs() {
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    const TRUNKS: usize = 100;
    const REGISTRAR: &str = "198.51.100.7:5060";
    let mut text = String::from("return {\n");
    for n in 0..TRUNKS {
        text.push_str(&format!(
            "{{ name = \"trunk-{n}\", registrar = \"sip:{REGISTRAR}\", user = \"555{n:04}\", \
domain = \"carrier.example\", password = \"secret-{n}\" }},\n"
        ));
    }
    text.push('}');
    let trunks =
        std::sync::Arc::new(sip_server::trunks::read(&text, "trunks.lua", TRUNKS).unwrap());
    let none = std::sync::Arc::new(sip_server::trunks::Trunks::default());
    let challenge = "WWW-Authenticate: Digest realm=\"carrier.example\", \
nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", qop=\"auth\", algorithm=MD5, \
opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\"\r\n";
    let mut bench = Bench::new();
    let mut results = Vec::new();
    // Eight times: the first rounds grow the core's maps and queues to
    // their size, which settled after four or five in every run
    // measured. A leak stays after every round, growth only after some;
    // so the least of the last three is what a trunk holds and leaks.
    for _ in 0..8 {
        let base = live();
        bench
            .core
            .set_trunks(trunks.clone(), bench.now, &mut bench.media);
        let registers = std::mem::take(&mut bench.core.transport().0);
        assert_eq!(registers.len(), TRUNKS);
        let mut wire = 0;
        for (register, _) in registers {
            let challenged = with(answer(&register, "401 Unauthorized", ""), challenge);
            let sent = bench.receive(&challenged, REGISTRAR);
            let answered = &sent[0].0;
            let ok = with(answer(answered, "200 OK", ""), "Expires: 3600\r\n");
            wire += register.len() + challenged.len() + answered.len() + ok.len();
            assert!(bench.receive(&ok, REGISTRAR).is_empty());
        }
        // Past Timer F: what is left is the registrations and their
        // refresh timers.
        bench.advance(Duration::from_secs(33));
        assert_eq!(bench.core.registering(), TRUNKS);
        let held = live() - base;

        bench
            .core
            .set_trunks(none.clone(), bench.now, &mut bench.media);
        let taken_back = std::mem::take(&mut bench.core.transport().0);
        assert_eq!(taken_back.len(), TRUNKS);
        for (back, _) in taken_back {
            assert_eq!(header(&back, "Expires"), "0");
            assert!(bench
                .receive(&answer(&back, "200 OK", ""), REGISTRAR)
                .is_empty());
        }
        // Timers are never cancelled: past the refresh each would have had.
        bench.advance(Duration::from_secs(3_600));
        assert_eq!(bench.core.registering(), 0);
        assert_eq!(bench.core.held(), Holding::default());
        results.push((held, wire, live() - base));
    }
    let last = &results[5..];
    let held = last.iter().map(|&(held, ..)| held).min().unwrap();
    let wire = last[0].1;
    let left = last.iter().map(|&(.., left)| left).min().unwrap();
    println!(
        "a trunk registered: {} bytes held by its core; {} bytes on the wire for each \
registration with its challenge; {} bytes a trunk left after it was taken back",
        held / TRUNKS as isize,
        wire / TRUNKS,
        left / TRUNKS as isize
    );
    assert!(
        held / (TRUNKS as isize) < 2_048,
        "{held} bytes for {TRUNKS} trunks"
    );
    assert!(left <= 0, "{left} bytes stay for good");
}
