//! Chaos for the signaling core, in one process on a manual clock.
//!
//! Many calls run at once through the cores of one node, between simulated
//! phones that
//! retransmit as RFC 3261 asks, over a simulated network that loses,
//! duplicates, delays and so reorders datagrams, and cuts a phone off for a
//! while. Phones cancel, reject, ring for ever, hang up from either side,
//! answer just as the caller cancels, and drop off without a word. Some
//! callers require reliable provisional responses (RFC 3262); a few of
//! those never acknowledge one. Behind some callees a second phone rings
//! too, or answers as well, as behind a proxy that forks. On half the
//! seeds the core has a limit on calls in setup, and now and then its
//! socket reports dropped datagrams, so it answers new calls with 503 for
//! a while. Phones send INFO and MESSAGE during their calls, which
//! are passed over the bridge; a system sends MESSAGEs outside any session,
//! which a module takes at once, later, too late, never, or not at all.
//! That module follows about half the calls and leaves some of
//! them again, and a second one watches every call's events.
//!
//! Now and then the module sends a call to a callee by name. The node's
//! DNS answers soon, late or not at all, as its worker would; some names
//! lead to the callee only, some to a dead address first or after it, one
//! by SRV, one to nothing; answers are kept from no time to a minute,
//! so most are asked again, and an expired one serves where its refresh
//! fails (RFC 8767). A callee by name goes on to its next address on
//! a 503 or silence (RFC 3263 4.3).
//!
//! A seed runs one to four cores. A datagram reaches the core its
//! source address picks, as the kernel's port sharing does; a message for
//! another core's call goes to it through a queue that delays, reorders
//! and now and then loses it, as a full queue would. Media timeouts reach
//! every core, as the node tells them all. `CHAOS_CORES` sets the number.
//!
//! On a third of the seeds the node stops partway: every core
//! drains from some time on, refusing new calls, and at the deadline ends
//! the calls left.
//!
//! Once every phone has finished and the core's timers have run out, the
//! test checks:
//!
//! - every caller that stayed got a final answer to its INVITE, and every
//!   BYE a phone sent that reached the core got one;
//! - no phone that stayed is left ringing or in a call;
//! - the core holds nothing: no call, transaction, dialog, map entry, timer
//!   or relay endpoint;
//! - every second phone whose answer reached the core was sent a BYE;
//! - every INFO or MESSAGE of a phone that stayed, which reached the core,
//!   got a final answer;
//! - every call that started ended once, was answered at most once and
//!   in between, and the counts agree with the core's;
//! - a module that follows a call got its end once and nothing after, and
//!   one that does not, or left it, got no event of it that it did not
//!   name;
//! - every datagram the core sent parses;
//! - after a drain began, no call started, and in the end every core is
//!   drained.
//!
//! The short run goes with every `cargo test`. The long one:
//! `cargo test --release -p sip-server --test chaos -- --ignored --nocapture`
//! (`CHAOS_CALLS` sets the number of calls). Every run prints its seed;
//! `CHAOS_SEED=<seed>` draws the same faults again.

use session::{Endpoint, Family, Media, MediaError};
use signal::{Actions, Cause, Kind, Module, Options, Reply, Signal, SignalId, Target, Verdict};
use sip_dns::{Data, Key, Limits, Name, Outcome, Srv};
use sip_server::names::Names;
use sip_server::{
    Admission, Calling, Config, Core, Flow, Forward, Hold, Holding, Protocol, SessionTimers, Stats,
    Steering, Transport,
};
use srtp::{MasterKey, Suite};
use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};

// ---- Settings ----

const T1: u64 = 500;
const T2: u64 = 4_000;
/// The relay reports a leg silent after this long.
const MEDIA_TIMEOUT: u64 = 30_000;
/// A phone stops ringing on its own after this long.
const RING_LIMIT: u64 = 300_000;
/// How long the test runs on after the last phone is done, so every timer in
/// the core can run out. Longer than a session interval and Timer C.
const SETTLE: u64 = 2 * 3_600_000;

fn core_address() -> SocketAddr {
    "192.0.2.1:5060".parse().unwrap()
}

/// Every call goes to this one address, as the core has one fixed route.
fn callee_address() -> SocketAddr {
    "198.51.100.20:5060".parse().unwrap()
}

/// A system that sends MESSAGEs outside any session. No phone lives here.
fn system_address() -> SocketAddr {
    "10.255.255.255:5060".parse().unwrap()
}

/// Where some names lead too, before or after the callee: nothing
/// lives there.
fn dead_address() -> &'static str {
    "198.51.100.99"
}

/// What the node's DNS has for `key`: the callee's host, by its names.
fn zone(key: &Key) -> Outcome {
    let records = |data: Vec<Data>| Outcome::Records {
        ttl: 0,
        records: data,
    };
    let a = |address: &str| Data::A(address.parse().unwrap());
    let callee = callee_address().ip().to_string();
    match (key.name.as_str(), key.rtype) {
        ("one.chaos.test" | "host.chaos.test", sip_dns::wire::A) => records(vec![a(&callee)]),
        ("two.chaos.test", sip_dns::wire::A) => records(vec![a(dead_address()), a(&callee)]),
        ("back.chaos.test", sip_dns::wire::A) => records(vec![a(&callee), a(dead_address())]),
        ("_sip._udp.pbx.chaos.test", sip_dns::wire::SRV) => records(vec![Data::Srv(Srv {
            priority: 10,
            weight: 0,
            port: callee_address().port(),
            target: Name::new("host.chaos.test").unwrap(),
        })]),
        _ => Outcome::Nothing { ttl: Some(60) },
    }
}

fn caller_address(n: usize) -> SocketAddr {
    SocketAddr::from(([10, (n >> 16) as u8, (n >> 8) as u8, n as u8], 5060))
}

// ---- Random numbers, from the seed only ----

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed)
    }

    /// SplitMix64.
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// From `low` to `high`, both included.
    fn range(&mut self, low: u64, high: u64) -> u64 {
        low + self.next() % (high - low + 1)
    }

    fn chance(&mut self, p: f64) -> bool {
        ((self.next() >> 11) as f64 / (1u64 << 53) as f64) < p
    }
}

// ---- A module that consumes signals outside a bridge ----

/// What the modules saw of the calls, for the checks at the end.
#[derive(Default)]
struct Watched {
    /// Rules the core broke toward a module, as they happened.
    broken: Vec<String>,
    /// Calls that started and have not ended, and whether they were
    /// answered.
    open: HashMap<u64, bool>,
    started: u64,
    answered: u64,
    ended: u64,
    /// Calls the consumer follows, and how many it followed and left.
    following: HashSet<u64>,
    followed: u64,
    left: u64,
    /// Calls the consumer had the node answer itself, and how
    /// many of those, and how many calls it ended.
    here: HashSet<u64>,
    answered_here: u64,
    hung_up: u64,
    /// Calls the node answered that were passed on to the callee, and
    /// how many of those callees answered and how many were gone.
    passed_on: u64,
    /// New calls a module sent to a target of its choice.
    sent_on: u64,
    callees_answered: u64,
    callees_gone: u64,
    /// How often a callee's progress was told, how often with
    /// audio before the answer, and the callees a module gave up.
    progress: u64,
    early_media: u64,
    given_up: u64,
    /// New calls a module held while it decided where they go.
    held: u64,
}

/// Names every call event, and checks their order on every call.
struct Watcher(Rc<RefCell<Watched>>);

impl Module for Watcher {
    fn kinds(&self) -> &[Kind] {
        &[Kind::CallStarted, Kind::CallAnswered, Kind::CallEnded]
    }

    fn signal(&mut self, signal: &Signal<'_>, _: &mut Actions) -> Verdict {
        let mut watched = self.0.borrow_mut();
        let Some(call) = signal.call else {
            watched
                .broken
                .push(format!("a call event without a call: {signal:?}"));
            return Verdict::NotMine;
        };
        let wrong = match signal.kind {
            Kind::CallStarted => {
                watched.started += 1;
                watched.open.insert(call, false).is_some()
                    || signal.from.is_empty()
                    || signal.to.is_empty()
            }
            Kind::CallAnswered => {
                watched.answered += 1;
                // No leg answered a call the node answered itself.
                let here = watched.here.contains(&call);
                watched.answered_here += u64::from(here);
                watched.open.insert(call, true) != Some(false) || signal.leg.is_none() != here
            }
            Kind::CallEnded => {
                watched.ended += 1;
                watched.here.remove(&call);
                watched.open.remove(&call).is_none() || signal.cause.is_none()
            }
            _ => true,
        };
        if wrong {
            watched
                .broken
                .push(format!("a call event out of order: {signal:?}"));
        }
        // Nobody waits for an answer to an event: a verdict changes nothing.
        Verdict::Taken(Reply::status(500, "Not Used"))
    }
}

/// Takes signals at once, later, too late, never, or not at all. Follows
/// about half the calls from their start, and leaves some of them again.
/// Has the node answer some calls itself, and ends some: at their start,
/// or at a signal on one it follows.
struct Consumer {
    rng: Rng,
    /// Drawn apart, so the rest of a seed stays the same.
    calls: Rng,
    now: Option<Instant>,
    owed: Vec<(Instant, SignalId)>,
    watched: Rc<RefCell<Watched>>,
}

impl Module for Consumer {
    fn kinds(&self) -> &[Kind] {
        &[Kind::Info, Kind::Message, Kind::CallStarted]
    }

    fn signal(&mut self, signal: &Signal<'_>, actions: &mut Actions) -> Verdict {
        if let Some(call) = signal.call {
            let mut watched = self.watched.borrow_mut();
            let follows = watched.following.contains(&call);
            match signal.kind {
                Kind::CallStarted => {
                    if self.rng.chance(0.5) {
                        actions.follow(call);
                        watched.following.insert(call);
                        watched.followed += 1;
                    }
                    match self.calls.range(0, 99) {
                        0..=5 => {
                            actions.answer_call(call);
                            watched.here.insert(call);
                        }
                        6..=7 => {
                            let cause = [Cause::Normal, Cause::Busy, Cause::Rejected]
                                [self.calls.range(0, 2) as usize];
                            actions.end_call(call, cause);
                            watched.hung_up += 1;
                        }
                        _ => {}
                    }
                    return Verdict::NotMine;
                }
                // Events it did not name: only of calls it follows.
                Kind::CallAnswered | Kind::CallEnded if !follows => {
                    watched
                        .broken
                        .push(format!("an event of a call not followed: {signal:?}"));
                    return Verdict::NotMine;
                }
                Kind::CallEnded => {
                    watched.following.remove(&call);
                    return Verdict::NotMine;
                }
                _ => {}
            }
            // Leave the call at some signal on it, for good.
            if follows && self.rng.chance(0.2) {
                actions.unfollow(call);
                watched.following.remove(&call);
                watched.left += 1;
            }
            if follows && self.calls.chance(0.05) {
                actions.end_call(call, Cause::Normal);
                watched.hung_up += 1;
            }
            if signal.kind.is_event() {
                return Verdict::NotMine;
            }
        }
        if signal.passed_on {
            return Verdict::NotMine;
        }
        match (self.rng.range(0, 99), self.now) {
            (0..=39, _) => Verdict::Taken(Reply::ok()),
            // Up to 30 s later: some after the core has given up.
            (40..=69, Some(now)) => {
                let after = Duration::from_millis(self.rng.range(0, 30_000));
                self.owed.push((now + after, signal.id));
                Verdict::Later
            }
            (70..=84, _) => Verdict::Later,
            _ => Verdict::NotMine,
        }
    }

    fn poll(&mut self, now: Instant, actions: &mut Actions) {
        self.now = Some(now);
        self.owed.retain(|(due, id)| {
            if *due <= now {
                actions.answer(*id, Reply::status(202, "Accepted"));
            }
            *due > now
        });
    }
}

/// Passes about half the calls the node answered on to the callee the
/// caller dialed, and again some of those whose callee left.
struct Passer {
    rng: Rng,
    /// What each open call dialed.
    dialed: HashMap<u64, String>,
    watched: Rc<RefCell<Watched>>,
    /// The calls it holds, each with when it decides and what: to let
    /// it go by the node's route, to send it to the callee by address,
    /// to have the node answer it, to refuse it, or to say nothing.
    holds: Vec<(Instant, u64, u64)>,
    now: Option<Instant>,
}

impl Passer {
    fn pass_on(&mut self, call: u64, actions: &mut Actions) {
        if let Some(user) = self.dialed.get(&call) {
            actions.dial(call, &format!("sip:{user}@{}", callee_address()));
            self.watched.borrow_mut().passed_on += 1;
        }
    }
}

impl Module for Passer {
    fn kinds(&self) -> &[Kind] {
        &[
            Kind::CallStarted,
            Kind::CallAnswered,
            Kind::CallEnded,
            Kind::CalleeAnswered,
            Kind::CalleeEnded,
            Kind::CalleeProgress,
        ]
    }

    fn signal(&mut self, signal: &Signal<'_>, actions: &mut Actions) -> Verdict {
        let Some(call) = signal.call else {
            return Verdict::NotMine;
        };
        match signal.kind {
            // A callee rings or sends audio before its answer, on any
            // call: now and then the module has waited long enough.
            Kind::CalleeProgress => {
                let mut watched = self.watched.borrow_mut();
                watched.progress += 1;
                match signal.body {
                    b"ringing" => {}
                    b"media" => watched.early_media += 1,
                    _ => watched
                        .broken
                        .push(format!("progress of no known kind: {signal:?}")),
                }
                if signal.leg.is_none() {
                    watched
                        .broken
                        .push(format!("progress of no leg: {signal:?}"));
                }
                if self.rng.chance(0.1) {
                    actions.end_callee(call, Cause::NoAnswer);
                    watched.given_up += 1;
                }
            }
            Kind::CallStarted => {
                let to = String::from_utf8_lossy(signal.to);
                let user = to
                    .trim_start_matches("sip:")
                    .split('@')
                    .next()
                    .unwrap_or("");
                self.dialed.insert(call, user.to_string());
                // Now and then the module says where the new call goes:
                // to the callee by its address, or nowhere one can go.
                match self.rng.range(0, 99) {
                    0..=4 => {
                        actions.dial(call, &format!("sip:{user}@{}", callee_address()));
                        self.watched.borrow_mut().sent_on += 1;
                    }
                    // By name: to the callee, to a dead address first, to
                    // the callee first with little time to answer, by SRV,
                    // or to a name with no address.
                    5..=9 => {
                        let (host, response) = match self.rng.range(0, 4) {
                            0 => ("one.chaos.test:5060", None),
                            1 => ("two.chaos.test:5060", None),
                            2 => ("back.chaos.test:5060", Some(self.rng.range(300, 4_000))),
                            3 => ("pbx.chaos.test;transport=udp", None),
                            _ => ("none.chaos.test:5060", None),
                        };
                        let options = Options {
                            names: Some(true),
                            response: response.map(Duration::from_millis),
                            ..Options::default()
                        };
                        let uri = format!("sip:{user}@{host}");
                        actions.dial_all(call, vec![Target::with(&uri, options)]);
                        self.watched.borrow_mut().sent_on += 1;
                    }
                    10..=11 => actions.dial(call, "sip:nobody@not-an-address"),
                    // Held while the module decides, for up to 3 s.
                    12..=19 => {
                        if let Some(now) = self.now {
                            actions.hold_call(call);
                            let after = Duration::from_millis(self.rng.range(0, 3_000));
                            self.holds.push((now + after, call, self.rng.range(0, 4)));
                            self.watched.borrow_mut().held += 1;
                        }
                    }
                    _ => {}
                }
            }
            // The node answered: no leg did.
            Kind::CallAnswered if signal.leg.is_none() && self.rng.chance(0.5) => {
                self.pass_on(call, actions);
            }
            Kind::CalleeAnswered => {
                let mut watched = self.watched.borrow_mut();
                watched.callees_answered += 1;
                if signal.leg.is_none() {
                    watched
                        .broken
                        .push(format!("a callee with no leg answered: {signal:?}"));
                }
            }
            Kind::CalleeEnded => {
                {
                    let mut watched = self.watched.borrow_mut();
                    watched.callees_gone += 1;
                    if signal.cause.is_none() {
                        watched
                            .broken
                            .push(format!("a callee gone for no cause: {signal:?}"));
                    }
                }
                // One that was dialed and is gone: now and then another.
                if signal.leg.is_some() && self.rng.chance(0.2) {
                    self.pass_on(call, actions);
                }
            }
            Kind::CallEnded => {
                self.dialed.remove(&call);
            }
            _ => {}
        }
        Verdict::NotMine
    }

    fn poll(&mut self, now: Instant, actions: &mut Actions) {
        self.now = Some(now);
        let mut due = Vec::new();
        self.holds.retain(|&(at, call, what)| {
            if at <= now {
                due.push((call, what));
            }
            at > now
        });
        // Also for calls that are over meanwhile: said to nothing.
        for (call, what) in due {
            match what {
                0 => actions.route_call(call),
                1 => {
                    let user = self.dialed.get(&call).cloned().unwrap_or_default();
                    actions.dial(call, &format!("sip:{user}@{}", callee_address()));
                }
                2 => {
                    // The node answers it, if it still waits.
                    let mut watched = self.watched.borrow_mut();
                    if watched.open.get(&call) == Some(&false) {
                        watched.here.insert(call);
                    }
                    actions.answer_call(call);
                }
                3 => actions.end_call(call, Cause::Busy),
                // Nothing: the core's limit lets the call go.
                _ => {}
            }
        }
    }
}

// ---- The relay side: endpoints only ----

#[derive(Default)]
struct FakeMedia {
    next: u64,
    live: Vec<u64>,
}

impl Media for FakeMedia {
    fn pick_core(&mut self) -> usize {
        0
    }
    fn add(&mut self, _: usize, _: Family) -> Result<Endpoint, MediaError> {
        self.next += 1;
        self.live.push(self.next);
        Ok(Endpoint {
            id: self.next,
            address: SocketAddr::from(([192, 0, 2, 1], endpoint_port(self.next))),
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
    fn remove(&mut self, endpoint: u64) {
        self.live.retain(|&id| id != endpoint);
    }
    fn new_key(&mut self) -> Result<MasterKey, MediaError> {
        Ok(MasterKey::from_bytes(&[9; 30]))
    }
}

/// Endpoint ports are spread out, so a phone can tell its endpoint from the
/// SDP the core sent it.
fn endpoint_port(id: u64) -> u16 {
    (10_000 + id * 2) as u16
}

fn endpoint_of_port(port: u16) -> u64 {
    (u64::from(port) - 10_000) / 2
}

#[derive(Default)]
struct Out(Vec<(Vec<u8>, SocketAddr)>);

impl Transport for Out {
    fn send(&mut self, bytes: &[u8], to: Flow) {
        let to = to.peer;
        self.0.push((bytes.to_vec(), to));
    }
}

// ---- The network ----

struct Packet {
    at: u64,
    sequence: u64,
    from: SocketAddr,
    to: SocketAddr,
    bytes: Vec<u8>,
}

impl PartialEq for Packet {
    fn eq(&self, other: &Self) -> bool {
        (self.at, self.sequence) == (other.at, other.sequence)
    }
}
impl Eq for Packet {}
impl PartialOrd for Packet {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Packet {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.at, self.sequence).cmp(&(other.at, other.sequence))
    }
}

#[derive(Default, Debug)]
struct NetCounts {
    sent: u64,
    lost: u64,
    doubled: u64,
    cut_off: u64,
}

struct Network {
    rng: Rng,
    queue: BinaryHeap<Reverse<Packet>>,
    sequence: u64,
    loss: f64,
    duplication: f64,
    max_delay: u64,
    /// Addresses cut off until a time.
    cut: HashMap<SocketAddr, (u64, u64)>,
    counts: NetCounts,
}

impl Network {
    fn is_cut(&self, address: SocketAddr, now: u64) -> bool {
        self.cut
            .get(&address)
            .is_some_and(|&(from, until)| (from..until).contains(&now))
    }

    fn send(&mut self, now: u64, from: SocketAddr, to: SocketAddr, bytes: Vec<u8>) {
        self.counts.sent += 1;
        if self.is_cut(from, now) {
            self.counts.cut_off += 1;
            return;
        }
        if self.rng.chance(self.loss) {
            self.counts.lost += 1;
            return;
        }
        let copies = if self.rng.chance(self.duplication) {
            self.counts.doubled += 1;
            2
        } else {
            1
        };
        for _ in 0..copies {
            self.sequence += 1;
            let at = now + self.rng.range(1, self.max_delay);
            self.queue.push(Reverse(Packet {
                at,
                sequence: self.sequence,
                from,
                to,
                bytes: bytes.clone(),
            }));
        }
    }

    fn next_at(&self) -> Option<u64> {
        self.queue.peek().map(|packet| packet.0.at)
    }

    /// The next packet due by `now` that reaches its address.
    fn pop(&mut self, now: u64) -> Option<Packet> {
        while self.queue.peek().is_some_and(|packet| packet.0.at <= now) {
            let packet = self.queue.pop()?.0;
            if self.is_cut(packet.to, now) {
                self.counts.cut_off += 1;
                continue;
            }
            return Some(packet);
        }
        None
    }
}

// ---- Reading and writing SIP as a phone does ----

fn first_line(text: &str) -> &str {
    text.split("\r\n").next().unwrap_or("")
}

fn is_response(text: &str) -> bool {
    text.starts_with("SIP/2.0 ")
}

fn status(text: &str) -> u16 {
    first_line(text)[8..11].parse().unwrap()
}

fn method(text: &str) -> &str {
    first_line(text).split(' ').next().unwrap()
}

fn head(text: &str) -> &str {
    text.split_once("\r\n\r\n").map_or(text, |(head, _)| head)
}

fn body(text: &str) -> &str {
    text.split_once("\r\n\r\n").map_or("", |(_, body)| body)
}

fn long_name(name: &str) -> &str {
    match name.to_ascii_lowercase().as_str() {
        "v" => "via",
        "f" => "from",
        "t" => "to",
        "i" => "call-id",
        "m" => "contact",
        "l" => "content-length",
        "c" => "content-type",
        _ => name,
    }
}

fn headers<'a>(text: &'a str, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    head(text).split("\r\n").skip(1).filter_map(move |line| {
        let (key, value) = line.split_once(':')?;
        long_name(key.trim())
            .eq_ignore_ascii_case(name)
            .then(|| value.trim())
    })
}

fn header<'a>(text: &'a str, name: &'a str) -> Option<&'a str> {
    headers(text, name).next()
}

fn cseq(text: &str) -> (u32, &str) {
    let value = header(text, "cseq").unwrap();
    let (number, method) = value.split_once(' ').unwrap();
    (number.parse().unwrap(), method.trim())
}

fn tag(value: &str) -> Option<&str> {
    let at = value.find(";tag=")? + 5;
    let rest = &value[at..];
    Some(&rest[..rest.find([';', '>', ' ']).unwrap_or(rest.len())])
}

/// The URI inside `<...>`, or the whole value.
fn uri(value: &str) -> &str {
    match (value.find('<'), value.find('>')) {
        (Some(open), Some(close)) => &value[open + 1..close],
        _ => value.split(';').next().unwrap(),
    }
}

/// The relay endpoint in SDP the core sent: the port of its `m=audio`.
fn endpoint_in(text: &str) -> Option<u64> {
    let line = body(text)
        .lines()
        .find(|line| line.starts_with("m=audio "))?;
    let port: u16 = line.split(' ').nth(1)?.parse().ok()?;
    Some(endpoint_of_port(port))
}

fn sdp(address: SocketAddr, version: u32) -> String {
    let ip = address.ip();
    format!(
        "v=0\r\no=p 1 {version} IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
m=audio 40000 RTP/AVP 111 0 101\r\na=rtpmap:111 opus/48000/2\r\n\
a=rtpmap:101 telephone-event/48000\r\na=rtcp-mux\r\n"
    )
}

/// A response to `request`, with every Via, and our tag on To if it has none.
fn respond(
    request: &str,
    code: u16,
    reason: &str,
    our_tag: &str,
    extra: &[(&str, &str)],
    body: &str,
) -> String {
    let mut text = format!("SIP/2.0 {code} {reason}\r\n");
    for via in headers(request, "via") {
        text.push_str(&format!("Via: {via}\r\n"));
    }
    text.push_str(&format!("From: {}\r\n", header(request, "from").unwrap()));
    let to = header(request, "to").unwrap();
    if tag(to).is_some() || code == 100 {
        text.push_str(&format!("To: {to}\r\n"));
    } else {
        text.push_str(&format!("To: {to};tag={our_tag}\r\n"));
    }
    text.push_str(&format!(
        "Call-ID: {}\r\n",
        header(request, "call-id").unwrap()
    ));
    text.push_str(&format!("CSeq: {}\r\n", header(request, "cseq").unwrap()));
    for (name, value) in extra {
        text.push_str(&format!("{name}: {value}\r\n"));
    }
    if !body.is_empty() {
        text.push_str("Content-Type: application/sdp\r\n");
    }
    text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    text
}

/// A request in a dialog the phone holds.
struct Request<'a> {
    method: &'a str,
    uri: &'a str,
    via: SocketAddr,
    branch: String,
    from: &'a str,
    to: &'a str,
    call_id: &'a str,
    cseq: u32,
    extra: &'a [(&'a str, &'a str)],
    body: &'a str,
}

impl Request<'_> {
    fn write(&self) -> String {
        let mut text = format!(
            "{} {} SIP/2.0\r\nVia: SIP/2.0/UDP {};branch={}\r\nMax-Forwards: 70\r\n\
From: {}\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: {} {}\r\n",
            self.method,
            self.uri,
            self.via,
            self.branch,
            self.from,
            self.to,
            self.call_id,
            self.cseq,
            self.method,
        );
        for (name, value) in self.extra {
            text.push_str(&format!("{name}: {value}\r\n"));
        }
        if !self.body.is_empty() {
            text.push_str("Content-Type: application/sdp\r\n");
        }
        text.push_str(&format!(
            "Content-Length: {}\r\n\r\n{}",
            self.body.len(),
            self.body
        ));
        text
    }
}

// ---- Retransmission, as phones do it ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Resend {
    /// Our INVITE, until any response (Timers A and B).
    Invite,
    /// A non-INVITE request with this CSeq method, until a final response
    /// (Timers E and F).
    Request(&'static str),
    /// Our 2xx to an INVITE with this CSeq, until its ACK (13.3.1.4).
    Ok(u32),
    /// Our non-2xx final response to the INVITE, until its ACK (Timer G).
    Final,
    /// The 2xx of a second phone that answered too, until its ACK or BYE.
    ForkOk,
}

struct Retransmit {
    what: Resend,
    text: String,
    to: SocketAddr,
    interval: u64,
    next: u64,
    until: u64,
}

impl Retransmit {
    fn new(what: Resend, text: String, to: SocketAddr, now: u64) -> Self {
        Self {
            what,
            text,
            to,
            interval: T1,
            next: now + T1,
            until: now + 64 * T1,
        }
    }

    fn capped(&self) -> bool {
        !matches!(self.what, Resend::Invite)
    }
}

/// What a phone sends, and what it learned for the checks.
#[derive(Default)]
struct Sends(Vec<(SocketAddr, String)>);

impl Sends {
    fn push(&mut self, to: SocketAddr, text: String) {
        self.0.push((to, text));
    }
}

/// Runs a phone's retransmissions due by `now`. Returns those that ran out.
fn run_retransmits(list: &mut Vec<Retransmit>, now: u64, out: &mut Sends) -> Vec<Resend> {
    let mut expired = Vec::new();
    list.retain_mut(|item| {
        if now >= item.until {
            expired.push(item.what);
            return false;
        }
        if now < item.next {
            return true;
        }
        out.push(item.to, item.text.clone());
        item.interval = if item.capped() {
            (item.interval * 2).min(T2)
        } else {
            item.interval * 2
        };
        item.next = now + item.interval;
        true
    });
    expired
}

fn next_retransmit(list: &[Retransmit]) -> Option<u64> {
    list.iter().map(|item| item.next.min(item.until)).min()
}

// ---- The caller ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallerState {
    Waiting,
    Calling,
    Proceeding,
    Connected,
    /// A final non-2xx answer to the INVITE, or our INVITE timed out (0).
    Failed(u16),
    Ended,
}

/// Whether a caller requires reliable provisional responses (`100rel`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reliable {
    No,
    /// Requires them, and sends PRACK for each.
    Acknowledges,
    /// Requires them, and never sends PRACK.
    Ignores,
}

struct Caller {
    n: usize,
    address: SocketAddr,
    state: CallerState,
    start_at: u64,
    /// Sends CANCEL if not answered by then.
    cancel_at: u64,
    /// How long it talks once answered.
    hold: u64,
    vanish_at: Option<u64>,
    vanished: bool,
    invite: String,
    from: String,
    to_uri: String,
    call_id: String,
    remote_tag: Option<String>,
    target: Option<String>,
    endpoint: Option<u64>,
    hangup_at: Option<u64>,
    cancel_sent: bool,
    /// No final response 64*T1 after our CANCEL: the INVITE is given up
    /// (RFC 3261 9.1).
    give_up_at: Option<u64>,
    bye_sent: bool,
    /// The final answer to our BYE, or `Some(0)` if none came.
    bye_answer: Option<u16>,
    /// An INFO or MESSAGE this long into the call, if any; when it is due;
    /// and its final answer, or `Some(0)` if none came.
    signal: Option<(&'static str, u64)>,
    signal_at: Option<u64>,
    signal_sent: bool,
    signal_answer: Option<u16>,
    reliable: Reliable,
    /// The highest RSeq we sent PRACK for.
    pracked: Option<u32>,
    /// The CSeq of our last request.
    cseq: u32,
    next_branch: u32,
    retransmits: Vec<Retransmit>,
    /// Our last answer to each request the core sent in the dialog.
    answers: BTreeMap<(u32, String), String>,
    log: Vec<String>,
}

impl Caller {
    fn new(n: usize, rng: &mut Rng) -> Self {
        let start_at = rng.range(0, 60_000);
        let address = caller_address(n);
        let call_id = format!("call{n}@chaos");
        let from = format!("<sip:caller{n}@{}>;tag=f{n}", address.ip());
        let to_uri = format!("sip:c{n}@192.0.2.1");
        let body = sdp(address, 1);
        let reliable = match rng.range(0, 99) {
            0..=14 => Reliable::Acknowledges,
            15..=19 => Reliable::Ignores,
            _ => Reliable::No,
        };
        let contact = format!("<sip:caller{n}@{address}>");
        let mut extra = vec![("Contact", contact.as_str())];
        if reliable != Reliable::No {
            extra.push(("Require", "100rel"));
        }
        let invite = Request {
            method: "INVITE",
            uri: &to_uri,
            via: address,
            branch: format!("z9hG4bKc{n}x0"),
            from: &from,
            to: &format!("<{to_uri}>"),
            call_id: &call_id,
            cseq: 1,
            extra: &extra,
            body: &body,
        }
        .write();
        // Most callers wait up to two minutes; some cancel early.
        let cancel_after = if rng.chance(0.3) {
            rng.range(0, 20_000)
        } else {
            120_000
        };
        let vanish_at = rng.chance(0.08).then(|| start_at + rng.range(0, 90_000));
        let signal = rng.chance(0.25).then(|| {
            let method = if rng.chance(0.5) { "INFO" } else { "MESSAGE" };
            (method, rng.range(0, 20_000))
        });
        Self {
            n,
            address,
            state: CallerState::Waiting,
            start_at,
            cancel_at: start_at + cancel_after,
            hold: rng.range(1_000, 60_000),
            vanish_at,
            vanished: false,
            invite,
            from,
            to_uri,
            call_id,
            remote_tag: None,
            target: None,
            endpoint: None,
            hangup_at: None,
            cancel_sent: false,
            give_up_at: None,
            bye_sent: false,
            bye_answer: None,
            signal,
            signal_at: None,
            signal_sent: false,
            signal_answer: None,
            reliable,
            pracked: None,
            cseq: 1,
            next_branch: 1,
            retransmits: Vec::new(),
            answers: BTreeMap::new(),
            log: Vec::new(),
        }
    }

    fn branch(&mut self) -> String {
        self.next_branch += 1;
        format!("z9hG4bKc{}x{}", self.n, self.next_branch)
    }

    fn next_due(&self) -> Option<u64> {
        if self.vanished {
            return None;
        }
        let mut due = next_retransmit(&self.retransmits);
        let mut add = |at: Option<u64>| {
            if let Some(at) = at {
                due = Some(due.map_or(at, |due: u64| due.min(at)));
            }
        };
        add(self.vanish_at);
        match self.state {
            CallerState::Waiting => add(Some(self.start_at)),
            CallerState::Calling | CallerState::Proceeding if !self.cancel_sent => {
                add(Some(self.cancel_at))
            }
            CallerState::Calling | CallerState::Proceeding => add(self.give_up_at),
            CallerState::Connected if !self.bye_sent => {
                add(self.hangup_at);
                if !self.signal_sent {
                    add(self.signal_at);
                }
            }
            _ => {}
        }
        due
    }

    fn tick(&mut self, now: u64, out: &mut Sends) {
        if self.vanished {
            return;
        }
        if self.vanish_at.is_some_and(|at| now >= at) {
            self.vanished = true;
            self.retransmits.clear();
            self.log
                .push(format!("{now}: vanished in {:?}", self.state));
            return;
        }
        let core = core_address();
        match self.state {
            CallerState::Waiting if now >= self.start_at => {
                out.push(core, self.invite.clone());
                self.retransmits.push(Retransmit::new(
                    Resend::Invite,
                    self.invite.clone(),
                    core,
                    now,
                ));
                self.state = CallerState::Calling;
                self.log.push(format!("{now}: INVITE"));
            }
            CallerState::Calling | CallerState::Proceeding
                if !self.cancel_sent && now >= self.cancel_at =>
            {
                self.cancel_sent = true;
                self.give_up_at = Some(now + 64 * T1);
                let cancel = self.cancel();
                out.push(core, cancel.clone());
                self.retransmits.push(Retransmit::new(
                    Resend::Request("CANCEL"),
                    cancel,
                    core,
                    now,
                ));
                self.log.push(format!("{now}: CANCEL"));
            }
            CallerState::Calling | CallerState::Proceeding
                if self.give_up_at.is_some_and(|at| now >= at) =>
            {
                self.state = CallerState::Failed(0);
                self.retransmits.clear();
                self.log.push(format!("{now}: gave up after CANCEL"));
            }
            CallerState::Connected
                if !self.bye_sent && self.hangup_at.is_some_and(|at| now >= at) =>
            {
                self.send_bye(now, out);
            }
            CallerState::Connected
                if !self.bye_sent
                    && !self.signal_sent
                    && self.signal_at.is_some_and(|at| now >= at) =>
            {
                self.send_signal(now, out);
            }
            _ => {}
        }
        for expired in run_retransmits(&mut self.retransmits, now, out) {
            match expired {
                Resend::Request("INFO" | "MESSAGE") => {
                    self.signal_answer.get_or_insert(0);
                    self.log.push(format!("{now}: signal timed out"));
                }
                Resend::Invite => {
                    if matches!(self.state, CallerState::Calling) {
                        self.state = CallerState::Failed(0);
                        self.log.push(format!("{now}: INVITE timed out"));
                    }
                }
                Resend::Request("BYE") => {
                    self.bye_answer = Some(0);
                    self.state = CallerState::Ended;
                    self.log.push(format!("{now}: BYE timed out"));
                }
                _ => {}
            }
        }
    }

    fn cancel(&self) -> String {
        let mut text = self.invite.replacen("INVITE ", "CANCEL ", 1);
        text = text.replace("CSeq: 1 INVITE", "CSeq: 1 CANCEL");
        // No body, and no Contact.
        let head = head(&text)
            .split("\r\n")
            .filter(|line| !line.starts_with("Contact:") && !line.starts_with("Content-"))
            .collect::<Vec<_>>()
            .join("\r\n");
        format!("{head}\r\nContent-Length: 0\r\n\r\n")
    }

    /// PRACK for a reliable provisional response, once for each RSeq (RFC
    /// 3262 4), if this caller acknowledges them.
    fn prack(&mut self, now: u64, text: &str, out: &mut Sends) {
        if self.reliable != Reliable::Acknowledges {
            return;
        }
        let required = headers(text, "require").any(|value| value.contains("100rel"));
        let Some(rseq) = header(text, "rseq")
            .and_then(|value| value.trim().parse::<u32>().ok())
            .filter(|_| required)
        else {
            return;
        };
        if self.pracked.is_some_and(|last| rseq <= last) {
            return;
        }
        self.pracked = Some(rseq);
        let to = header(text, "to").unwrap();
        let target = header(text, "contact").map_or(self.to_uri.clone(), |c| uri(c).to_string());
        let branch = self.branch();
        self.cseq += 1;
        let rack = format!("{rseq} 1 INVITE");
        let prack = Request {
            method: "PRACK",
            uri: &target,
            via: self.address,
            branch,
            from: &self.from,
            to,
            call_id: &self.call_id,
            cseq: self.cseq,
            extra: &[("RAck", &rack)],
            body: "",
        }
        .write();
        // One PRACK at a time, as the core sends one reliable response at
        // a time.
        self.retransmits
            .retain(|item| item.what != Resend::Request("PRACK"));
        out.push(core_address(), prack.clone());
        self.retransmits.push(Retransmit::new(
            Resend::Request("PRACK"),
            prack,
            core_address(),
            now,
        ));
        self.log.push(format!("{now}: PRACK {rseq}"));
    }

    fn to_with_tag(&self) -> String {
        format!(
            "<{}>;tag={}",
            self.to_uri,
            self.remote_tag.as_deref().unwrap_or("")
        )
    }

    /// An INFO or MESSAGE in the call, which the core passes over.
    fn send_signal(&mut self, now: u64, out: &mut Sends) {
        let Some((method, _)) = self.signal else {
            return;
        };
        self.signal_sent = true;
        let branch = self.branch();
        let to = self.to_with_tag();
        let target = self.target.clone().unwrap_or(self.to_uri.clone());
        self.cseq += 1;
        let request = Request {
            method,
            uri: &target,
            via: self.address,
            branch,
            from: &self.from,
            to: &to,
            call_id: &self.call_id,
            cseq: self.cseq,
            extra: &[("Content-Type", "text/plain")],
            body: "chaos",
        }
        .write();
        out.push(core_address(), request.clone());
        self.retransmits.push(Retransmit::new(
            Resend::Request(method),
            request,
            core_address(),
            now,
        ));
        self.log.push(format!("{now}: {method}"));
    }

    fn send_bye(&mut self, now: u64, out: &mut Sends) {
        self.bye_sent = true;
        let branch = self.branch();
        let to = self.to_with_tag();
        let target = self.target.clone().unwrap_or(self.to_uri.clone());
        self.cseq += 1;
        let bye = Request {
            method: "BYE",
            uri: &target,
            via: self.address,
            branch,
            from: &self.from,
            to: &to,
            call_id: &self.call_id,
            cseq: self.cseq,
            extra: &[],
            body: "",
        }
        .write();
        out.push(core_address(), bye.clone());
        self.retransmits.push(Retransmit::new(
            Resend::Request("BYE"),
            bye,
            core_address(),
            now,
        ));
        self.log.push(format!("{now}: BYE"));
    }

    fn receive(&mut self, now: u64, text: &str, out: &mut Sends) {
        if self.vanished {
            return;
        }
        let core = core_address();
        if is_response(text) {
            let code = status(text);
            let (_, cseq_method) = cseq(text);
            match cseq_method {
                "INVITE" => {
                    self.retransmits.retain(|item| item.what != Resend::Invite);
                    if code < 200 {
                        if self.state == CallerState::Calling {
                            self.state = CallerState::Proceeding;
                        }
                        self.prack(now, text, out);
                    } else if code < 300 {
                        // Every 2xx gets an ACK, repeats included.
                        let to = header(text, "to").unwrap();
                        self.remote_tag = tag(to).map(str::to_string);
                        self.target = header(text, "contact").map(|c| uri(c).to_string());
                        self.endpoint = endpoint_in(text).or(self.endpoint);
                        let branch = self.branch();
                        let target = self.target.clone().unwrap_or(self.to_uri.clone());
                        let ack = Request {
                            method: "ACK",
                            uri: &target,
                            via: self.address,
                            branch,
                            from: &self.from,
                            to,
                            call_id: &self.call_id,
                            cseq: 1,
                            extra: &[],
                            body: "",
                        }
                        .write();
                        out.push(core, ack);
                        if matches!(self.state, CallerState::Calling | CallerState::Proceeding) {
                            self.state = CallerState::Connected;
                            self.log.push(format!("{now}: 2xx"));
                            // Answered after our CANCEL: hang up at once.
                            self.hangup_at = Some(if self.cancel_sent {
                                now
                            } else {
                                now + self.hold
                            });
                            self.signal_at = self.signal.map(|(_, after)| now + after);
                        }
                    } else {
                        // ACK on the INVITE's branch, with the answer's To.
                        let to = header(text, "to").unwrap();
                        let ack = Request {
                            method: "ACK",
                            uri: &self.to_uri,
                            via: self.address,
                            branch: format!("z9hG4bKc{}x0", self.n),
                            from: &self.from,
                            to,
                            call_id: &self.call_id,
                            cseq: 1,
                            extra: &[],
                            body: "",
                        }
                        .write();
                        out.push(core, ack);
                        if matches!(self.state, CallerState::Calling | CallerState::Proceeding) {
                            self.state = CallerState::Failed(code);
                            self.log.push(format!("{now}: {code}"));
                        }
                    }
                }
                "CANCEL" if code >= 200 => {
                    self.retransmits
                        .retain(|item| item.what != Resend::Request("CANCEL"));
                }
                "PRACK" if code >= 200 => {
                    self.retransmits
                        .retain(|item| item.what != Resend::Request("PRACK"));
                }
                "INFO" | "MESSAGE" if code >= 200 => {
                    if self.signal_answer.is_none() {
                        self.signal_answer = Some(code);
                        self.log.push(format!("{now}: signal answered {code}"));
                    }
                    self.retransmits
                        .retain(|item| !matches!(item.what, Resend::Request("INFO" | "MESSAGE")));
                }
                "BYE" if code >= 200 => {
                    if self.bye_answer.is_none() {
                        self.bye_answer = Some(code);
                        self.state = CallerState::Ended;
                        self.log.push(format!("{now}: BYE answered {code}"));
                    }
                    self.retransmits
                        .retain(|item| item.what != Resend::Request("BYE"));
                }
                _ => {}
            }
            return;
        }

        // A request from the core.
        let (number, request_method) = cseq(text);
        let key = (number, request_method.to_string());
        if request_method == "ACK" {
            self.retransmits
                .retain(|item| item.what != Resend::Ok(number));
            return;
        }
        if let Some(answer) = self.answers.get(&key) {
            out.push(core, answer.clone());
            return;
        }
        let our_tag = format!("f{}", self.n);
        let answer = match request_method {
            "BYE" => {
                if self.state == CallerState::Connected {
                    self.state = CallerState::Ended;
                    self.retransmits
                        .retain(|item| !matches!(item.what, Resend::Ok(_)));
                    self.log.push(format!("{now}: BYE from the core"));
                    respond(text, 200, "OK", &our_tag, &[], "")
                } else {
                    respond(text, 481, "No Dialog", &our_tag, &[], "")
                }
            }
            "INVITE" if self.state == CallerState::Connected => {
                self.endpoint = endpoint_in(text).or(self.endpoint);
                let contact = format!("<sip:caller{}@{}>", self.n, self.address);
                let answer = respond(
                    text,
                    200,
                    "OK",
                    &our_tag,
                    &[("Contact", &contact)],
                    &sdp(self.address, 1),
                );
                self.retransmits.push(Retransmit::new(
                    Resend::Ok(number),
                    answer.clone(),
                    core,
                    now,
                ));
                answer
            }
            "INVITE" => respond(text, 481, "No Dialog", &our_tag, &[], ""),
            _ => respond(text, 200, "OK", &our_tag, &[], ""),
        };
        out.push(core, answer.clone());
        self.answers.insert(key, answer);
    }
}

// ---- The callee, one per call the core places ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plan {
    Answer(u64),
    Reject(u64, u16),
    /// Rings until the phone gives up on its own after 5 minutes, with 480;
    /// before that, Timer C in the core should have cancelled it.
    RingForEver,
    /// Never answers anything: the phone is gone.
    Silent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CalleeState {
    Ringing,
    /// Our 2xx is out, waiting for its ACK.
    Answered,
    Confirmed,
    /// A final non-2xx is out, or was acknowledged.
    Refused(u16),
    Ended,
}

struct Callee {
    n: usize,
    plan: Plan,
    state: CalleeState,
    invite: String,
    call_id: String,
    tag: String,
    their_from: String,
    our_to: String,
    target: String,
    endpoint: Option<u64>,
    ring_since: u64,
    /// Hangs up first, this long after the ACK.
    hangup_after: Option<u64>,
    hangup_at: Option<u64>,
    vanish_at: Option<u64>,
    vanished: bool,
    bye_sent: bool,
    bye_answer: Option<u16>,
    last_response: Option<String>,
    answers: BTreeMap<(u32, String), String>,
    retransmits: Vec<Retransmit>,
    log: Vec<String>,
    /// An INFO or MESSAGE this long after the ACK, if any; when it is due;
    /// and its final answer, or `Some(0)` if none came.
    signal: Option<(&'static str, u64)>,
    signal_at: Option<u64>,
    signal_sent: bool,
    signal_answer: Option<u16>,
    /// The CSeq of our last request.
    cseq: u32,
    /// A second phone behind a forking proxy, with its own tag: it rings
    /// at this time, if the first still does,
    fork_tag: String,
    fork_ring_at: Option<u64>,
    /// and answers this long after the first did.
    fork_ok_after: Option<u64>,
    fork_ok_at: Option<u64>,
    forked: bool,
}

impl Callee {
    fn new(n: usize, seed: u64, invite: &str, now: u64) -> Self {
        // Drawn from the call's number, so the order calls arrive in does
        // not change what each callee does.
        let mut rng = Rng::new(seed ^ (n as u64).wrapping_mul(0x2545_F491_4F6C_DD1D));
        let plan = match rng.range(0, 99) {
            0..=61 => Plan::Answer(if rng.chance(0.2) {
                rng.range(0, 300)
            } else {
                rng.range(0, 15_000)
            }),
            62..=79 => Plan::Reject(
                rng.range(0, 10_000),
                [486, 603, 480][rng.range(0, 2) as usize],
            ),
            80..=92 => Plan::RingForEver,
            _ => Plan::Silent,
        };
        let hangup_after = rng.chance(0.15).then(|| rng.range(500, 30_000));
        let vanish_at = rng.chance(0.06).then(|| now + rng.range(0, 60_000));
        let fork_ring_at = rng.chance(0.15).then(|| now + rng.range(0, 5_000));
        let fork_ok_after = rng.chance(0.12).then(|| rng.range(0, 3_000));
        let signal = rng.chance(0.25).then(|| {
            let method = if rng.chance(0.5) { "INFO" } else { "MESSAGE" };
            (method, rng.range(0, 20_000))
        });
        let to = header(invite, "to").unwrap();
        let tag = format!("t{n}");
        Self {
            n,
            plan,
            state: CalleeState::Ringing,
            invite: invite.to_string(),
            call_id: header(invite, "call-id").unwrap().to_string(),
            their_from: header(invite, "from").unwrap().to_string(),
            our_to: format!("{to};tag={tag}"),
            tag,
            target: header(invite, "contact").map_or(String::new(), |c| uri(c).to_string()),
            endpoint: endpoint_in(invite),
            ring_since: now,
            hangup_after,
            hangup_at: None,
            vanish_at,
            vanished: plan == Plan::Silent,
            bye_sent: false,
            bye_answer: None,
            last_response: None,
            answers: BTreeMap::new(),
            retransmits: Vec::new(),
            log: vec![format!("{now}: INVITE, plan {plan:?}")],
            signal,
            signal_at: None,
            signal_sent: false,
            signal_answer: None,
            cseq: 0,
            fork_tag: format!("u{n}"),
            fork_ring_at,
            fork_ok_after,
            fork_ok_at: None,
            forked: false,
        }
    }

    fn answer_at(&self) -> Option<u64> {
        match self.plan {
            Plan::Answer(after) | Plan::Reject(after, _) => Some(self.ring_since + after),
            Plan::RingForEver => Some(self.ring_since + RING_LIMIT),
            Plan::Silent => None,
        }
    }

    fn next_due(&self) -> Option<u64> {
        if self.vanished {
            return None;
        }
        let mut due = next_retransmit(&self.retransmits);
        let mut add = |at: Option<u64>| {
            if let Some(at) = at {
                due = Some(due.map_or(at, |due: u64| due.min(at)));
            }
        };
        add(self.vanish_at);
        if self.state == CalleeState::Ringing {
            add(self.answer_at());
            add(self.fork_ring_at);
        }
        add(self.fork_ok_at);
        if self.state == CalleeState::Confirmed && !self.bye_sent {
            add(self.hangup_at);
            if !self.signal_sent {
                add(self.signal_at);
            }
        }
        due
    }

    fn tick(&mut self, now: u64, out: &mut Sends) {
        if self.vanished {
            return;
        }
        if self.vanish_at.is_some_and(|at| now >= at) {
            self.vanished = true;
            self.retransmits.clear();
            self.log
                .push(format!("{now}: vanished in {:?}", self.state));
            return;
        }
        let core = core_address();
        if self.state == CalleeState::Ringing && self.fork_ring_at.is_some_and(|at| now >= at) {
            self.fork_ring_at = None;
            // Every other one with its audio before the answer.
            let early = if self.n.is_multiple_of(2) {
                sdp(callee_address(), 1)
            } else {
                String::new()
            };
            let ringing = respond(&self.invite, 180, "Ringing", &self.fork_tag, &[], &early);
            out.push(core, ringing);
            self.log.push(format!("{now}: a second phone rings"));
        }
        if self.fork_ok_at.is_some_and(|at| now >= at) {
            self.fork_ok_at = None;
            self.forked = true;
            let contact = format!("<sip:fork{}@{}>", self.n, callee_address());
            let ok = respond(
                &self.invite,
                200,
                "OK",
                &self.fork_tag,
                &[("Contact", &contact)],
                &sdp(callee_address(), 1),
            );
            out.push(core, ok.clone());
            self.retransmits
                .push(Retransmit::new(Resend::ForkOk, ok, core, now));
            self.log.push(format!("{now}: a second phone answers"));
        }
        if self.state == CalleeState::Ringing && self.answer_at().is_some_and(|at| now >= at) {
            match self.plan {
                Plan::Answer(_) => {
                    self.fork_ok_at = self.fork_ok_after.map(|after| now + after);
                    let contact = format!("<sip:callee{}@{}>", self.n, callee_address());
                    let ok = respond(
                        &self.invite,
                        200,
                        "OK",
                        &self.tag,
                        &[("Contact", &contact)],
                        &sdp(callee_address(), 1),
                    );
                    self.state = CalleeState::Answered;
                    self.send_final(now, ok, Resend::Ok(1), out);
                    self.log.push(format!("{now}: 200"));
                }
                Plan::RingForEver => {
                    let refusal = respond(&self.invite, 480, "No Answer", &self.tag, &[], "");
                    self.state = CalleeState::Refused(480);
                    self.send_final(now, refusal, Resend::Final, out);
                    self.log.push(format!("{now}: gave up ringing, 480"));
                }
                Plan::Reject(_, code) => {
                    let refusal = respond(&self.invite, code, "Refused", &self.tag, &[], "");
                    self.state = CalleeState::Refused(code);
                    self.send_final(now, refusal, Resend::Final, out);
                    self.log.push(format!("{now}: {code}"));
                }
                _ => {}
            }
        }
        if self.state == CalleeState::Confirmed
            && !self.bye_sent
            && self.hangup_at.is_some_and(|at| now >= at)
        {
            self.send_bye(now, out);
        }
        if self.state == CalleeState::Confirmed
            && !self.bye_sent
            && !self.signal_sent
            && self.signal_at.is_some_and(|at| now >= at)
        {
            self.send_signal(now, out);
        }
        for expired in run_retransmits(&mut self.retransmits, now, out) {
            match expired {
                Resend::Request("INFO" | "MESSAGE") => {
                    self.signal_answer.get_or_insert(0);
                    self.log.push(format!("{now}: signal timed out"));
                }
                // No ACK for our 2xx: end the dialog (RFC 3261 13.3.1.4).
                Resend::Ok(1) if self.state == CalleeState::Answered => {
                    self.log.push(format!("{now}: no ACK, BYE"));
                    self.state = CalleeState::Confirmed;
                    self.send_bye(now, out);
                }
                Resend::Request("BYE") => {
                    self.bye_answer = Some(0);
                    self.state = CalleeState::Ended;
                    self.log.push(format!("{now}: BYE timed out"));
                }
                _ => {}
            }
        }
        let _ = core;
    }

    fn send_final(&mut self, now: u64, text: String, what: Resend, out: &mut Sends) {
        out.push(core_address(), text.clone());
        self.last_response = Some(text.clone());
        self.retransmits
            .push(Retransmit::new(what, text, core_address(), now));
    }

    /// An INFO or MESSAGE in the call, which the core passes over.
    fn send_signal(&mut self, now: u64, out: &mut Sends) {
        let Some((method, _)) = self.signal else {
            return;
        };
        self.signal_sent = true;
        self.cseq += 1;
        let request = Request {
            method,
            uri: &self.target,
            via: callee_address(),
            branch: format!("z9hG4bKt{}sig", self.n),
            from: &self.our_to,
            to: &self.their_from,
            call_id: &self.call_id,
            cseq: self.cseq,
            extra: &[("Content-Type", "text/plain")],
            body: "chaos",
        }
        .write();
        out.push(core_address(), request.clone());
        self.retransmits.push(Retransmit::new(
            Resend::Request(method),
            request,
            core_address(),
            now,
        ));
        self.log.push(format!("{now}: {method}"));
    }

    fn send_bye(&mut self, now: u64, out: &mut Sends) {
        self.bye_sent = true;
        self.cseq += 1;
        let bye = Request {
            method: "BYE",
            uri: &self.target,
            via: callee_address(),
            branch: format!("z9hG4bKt{}bye", self.n),
            from: &self.our_to,
            to: &self.their_from,
            call_id: &self.call_id,
            cseq: self.cseq,
            extra: &[],
            body: "",
        }
        .write();
        out.push(core_address(), bye.clone());
        self.retransmits.push(Retransmit::new(
            Resend::Request("BYE"),
            bye,
            core_address(),
            now,
        ));
        self.log.push(format!("{now}: BYE"));
    }

    fn receive(&mut self, now: u64, text: &str, out: &mut Sends) {
        if self.vanished {
            return;
        }
        let core = core_address();
        if is_response(text) {
            if cseq(text).1 == "BYE" && status(text) >= 200 {
                if self.bye_answer.is_none() {
                    self.bye_answer = Some(status(text));
                    self.state = CalleeState::Ended;
                    self.log
                        .push(format!("{now}: BYE answered {}", status(text)));
                }
                self.retransmits
                    .retain(|item| item.what != Resend::Request("BYE"));
            }
            if matches!(cseq(text).1, "INFO" | "MESSAGE") && status(text) >= 200 {
                if self.signal_answer.is_none() {
                    self.signal_answer = Some(status(text));
                    self.log
                        .push(format!("{now}: signal answered {}", status(text)));
                }
                self.retransmits
                    .retain(|item| !matches!(item.what, Resend::Request("INFO" | "MESSAGE")));
            }
            return;
        }
        let (number, request_method) = cseq(text);
        let in_dialog = header(text, "to").and_then(tag).is_some();
        if header(text, "to").and_then(tag) == Some(self.fork_tag.as_str()) {
            // To the second phone: its ACK, and the BYE that ends it.
            if request_method != "ACK" {
                out.push(core, respond(text, 200, "OK", &self.fork_tag, &[], ""));
            }
            if matches!(request_method, "ACK" | "BYE") {
                self.retransmits.retain(|item| item.what != Resend::ForkOk);
            }
            return;
        }
        match request_method {
            "INVITE" if !in_dialog => {
                // A repeat of the first INVITE.
                if let Some(last) = &self.last_response {
                    out.push(core, last.clone());
                } else {
                    let ringing = respond(text, 180, "Ringing", &self.tag, &[], "");
                    out.push(core, ringing);
                }
                return;
            }
            "ACK" => {
                self.retransmits
                    .retain(|item| item.what != Resend::Ok(number) && item.what != Resend::Final);
                if number == 1 && self.state == CalleeState::Answered {
                    self.state = CalleeState::Confirmed;
                    self.log.push(format!("{now}: ACK"));
                    self.hangup_at = self.hangup_after.map(|after| now + after);
                    self.signal_at = self.signal.map(|(_, after)| now + after);
                }
                return;
            }
            "CANCEL" => {
                out.push(core, respond(text, 200, "OK", &self.tag, &[], ""));
                if self.state == CalleeState::Ringing {
                    let terminated =
                        respond(&self.invite, 487, "Request Terminated", &self.tag, &[], "");
                    self.state = CalleeState::Refused(487);
                    self.send_final(now, terminated, Resend::Final, out);
                    self.log.push(format!("{now}: CANCEL, 487"));
                }
                return;
            }
            _ => {}
        }
        let key = (number, request_method.to_string());
        if let Some(answer) = self.answers.get(&key) {
            out.push(core, answer.clone());
            return;
        }
        let answer = match request_method {
            "BYE" => {
                if matches!(self.state, CalleeState::Answered | CalleeState::Confirmed) {
                    self.state = CalleeState::Ended;
                    self.retransmits
                        .retain(|item| !matches!(item.what, Resend::Ok(_)));
                    self.log.push(format!("{now}: BYE from the core"));
                    respond(text, 200, "OK", &self.tag, &[], "")
                } else {
                    respond(text, 481, "No Dialog", &self.tag, &[], "")
                }
            }
            "INVITE" if matches!(self.state, CalleeState::Answered | CalleeState::Confirmed) => {
                self.endpoint = endpoint_in(text).or(self.endpoint);
                let contact = format!("<sip:callee{}@{}>", self.n, callee_address());
                let answer = respond(
                    text,
                    200,
                    "OK",
                    &self.tag,
                    &[("Contact", &contact)],
                    &sdp(callee_address(), 1),
                );
                self.retransmits.push(Retransmit::new(
                    Resend::Ok(number),
                    answer.clone(),
                    core,
                    now,
                ));
                answer
            }
            "INVITE" => respond(text, 481, "No Dialog", &self.tag, &[], ""),
            _ => respond(text, 200, "OK", &self.tag, &[], ""),
        };
        out.push(core, answer.clone());
        self.answers.insert(key, answer);
    }
}

// ---- The run ----

struct Run {
    seed: u64,
    start: Instant,
    now: u64,
    /// The node's cores, and the messages on their way from one to another:
    /// when each arrives, its order, the core it is for and the message.
    cores: Vec<Core<Out>>,
    handed: Vec<(u64, u64, usize, Forward)>,
    hand_rng: Rng,
    hand_sequence: u64,
    hand_counts: (u64, u64),
    media: FakeMedia,
    network: Network,
    callers: Vec<Caller>,
    callees: BTreeMap<usize, Callee>,
    by_call_id: HashMap<String, usize>,
    /// Media timeouts the relay will raise: when, and for which endpoint.
    silences: Vec<(u64, u64)>,
    reported: Vec<u64>,
    unparsable: Vec<String>,
    /// `CHAOS_TRACE=<call>` prints every datagram of that call.
    trace: Option<usize>,
    /// What the core did toward each call's phones, to tell its faults from
    /// the network's.
    seen: Vec<Seen>,
    /// Rules the core broke, as they happened.
    broken: Vec<String>,
    /// When the core's socket reports more dropped datagrams, and its count.
    drops: Vec<u64>,
    dropped: u32,
    /// When the core has read its socket empty after a drop report.
    caught_up: Vec<u64>,
    /// When the system sends a MESSAGE outside any session.
    messages: Vec<u64>,
    messages_sent: u32,
    /// What the modules saw of the calls.
    watched: Rc<RefCell<Watched>>,
    /// The call record module's writer, and its folder.
    records: RefCell<Option<cdr::Records>>,
    records_dir: std::path::PathBuf,
    /// When the node starts to drain and when its deadline is, if it does;
    /// the calls started when it began, once it has.
    drain: Option<(u64, u64)>,
    drain_started: Option<u64>,
    drain_ended: bool,
    /// The node's DNS: its cache, and the answers on their way, each with
    /// when it comes and its TTL, `None` for a question that failed.
    names: Names,
    dns: Vec<(u64, Key, Option<u32>)>,
    dns_rng: Rng,
    dns_counts: (u64, u64),
    /// INVITEs the core sent to the dead address, and to the callee by
    /// name after it (`dead_address`).
    to_dead: u64,
}

#[derive(Default, Clone)]
struct Seen {
    /// The core sent the caller a final answer to its INVITE.
    final_to_caller: bool,
    /// When the core first sent the caller a 2xx, and whether the caller's
    /// ACK reached the core.
    ok_to_caller_at: Option<u64>,
    ack_from_caller: bool,
    /// The core answered the caller's BYE, or the callee's.
    answered_caller_bye: bool,
    answered_callee_bye: bool,
    /// The core heard the caller's, or the callee's, BYE. One the network
    /// lost every copy of is no fault of the core's.
    heard_caller_bye: bool,
    heard_callee_bye: bool,
    /// The core heard the caller's INVITE.
    heard_invite: bool,
    /// The core sent the caller, or the callee, a BYE.
    bye_to_caller: bool,
    bye_to_callee: bool,
    /// The core gave the caller, or the callee, a final answer to its INFO
    /// or MESSAGE.
    answered_caller_signal: bool,
    answered_callee_signal: bool,
    /// The core heard the caller's, or the callee's, INFO or MESSAGE. One
    /// the network lost every copy of is no fault of the core's.
    heard_caller_signal: bool,
    heard_callee_signal: bool,
    /// The core heard a second phone's 2xx, and sent that phone a BYE.
    heard_fork_ok: bool,
    bye_to_fork: bool,
}

impl Run {
    fn new(seed: u64, calls: usize) -> Self {
        let mut rng = Rng::new(seed);
        let start = Instant::now();
        // Drawn apart from the rest, so the phones of a seed stay the same.
        let mut busy = Rng::new(seed ^ 0x6275_7379_6275_7379);
        let max_setup = busy
            .chance(0.5)
            .then(|| (calls as u64 * busy.range(3, 15) / 100).max(2) as usize);
        let mut drops: Vec<u64> = (0..busy.range(0, 4))
            .map(|_| busy.range(0, 120_000))
            .collect();
        drops.sort_unstable();
        // The core stays busy until it has caught up, some time after each
        // drop report, or for a fixed time.
        let drops_hold = if busy.chance(0.5) {
            Hold::CaughtUp
        } else {
            Hold::For(Duration::from_millis(busy.range(10, 2_000)))
        };
        let mut caught_up: Vec<u64> = drops.iter().map(|at| at + busy.range(0, 3_000)).collect();
        caught_up.sort_unstable();
        println!(
            "chaos: setup limit {max_setup:?}, kernel drops reported at {drops:?} ms, busy hold {drops_hold:?}"
        );
        // A system sends MESSAGEs outside any session, about one for every
        // 20 calls.
        let mut messages: Vec<u64> = (0..calls / 20 + 1)
            .map(|_| busy.range(0, 120_000))
            .collect();
        messages.sort_unstable();
        let watched = Rc::new(RefCell::new(Watched::default()));
        let records_dir =
            std::env::temp_dir().join(format!("chaos-cdr-{seed}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&records_dir);
        std::fs::create_dir_all(&records_dir).unwrap();
        let records = cdr::Records::start(cdr::Config {
            dir: records_dir.clone(),
            node: "chaos".into(),
            ..cdr::Config::default()
        })
        .unwrap();
        // Drawn apart from the rest, so the phones of a seed stay the same.
        let count = std::env::var("CHAOS_CORES")
            .ok()
            .and_then(|count| count.parse().ok())
            .unwrap_or_else(|| Rng::new(seed ^ 0x636F_7265_7300_0000).range(1, 4) as u8)
            .max(1);
        let steering = Steering::seeded(count, seed);
        let names = Names::detached(Limits::default(), false);
        let cores = (0..count)
            .map(|number| {
                let consumer = Consumer {
                    rng: Rng::new(seed ^ 0x636F_6E73_756D_6572 ^ u64::from(number)),
                    calls: Rng::new(seed ^ 0x6865_7265_6865_7265 ^ u64::from(number)),
                    now: None,
                    owed: Vec::new(),
                    watched: watched.clone(),
                };
                let mut core = Core::with_modules(
                    Config {
                        port: 5060,
                        advertise_v4: Some("192.0.2.1".parse().unwrap()),
                        advertise_v6: None,
                        route: callee_address(),
                        route_protocol: Protocol::Udp,
                        tcp_port: 5060,
                        tls_port: 5061,
                        timers: Default::default(),
                        session_timers: Some(SessionTimers {
                            interval: 120,
                            min_se: 90,
                        }),
                        timer_c: sip_server::TIMER_C,
                        core: number,
                        signals: Default::default(),
                        // The node's limit, shared out as `run_cores` does.
                        admission: Admission {
                            max_setup: max_setup.map(|calls| calls.div_ceil(usize::from(count))),
                            drops_hold,
                            ..Admission::default()
                        },
                        calling: Calling {
                            names: Some(names.clone()),
                            ..Calling::default()
                        },
                    },
                    Out::default(),
                    start,
                    vec![
                        Box::new(Watcher(watched.clone())),
                        Box::new(consumer),
                        Box::new(Passer {
                            rng: Rng::new(seed ^ 0x7061_7373_6572_0000 ^ u64::from(number)),
                            dialed: HashMap::new(),
                            watched: watched.clone(),
                            holds: Vec::new(),
                            now: None,
                        }),
                        Box::new(records.module(usize::from(number))),
                    ],
                );
                core.steer(steering.clone());
                core
            })
            .collect::<Vec<_>>();
        println!("chaos: {count} signaling cores");
        // Drawn apart from the rest, so the phones of a seed stay the same.
        let mut stopping = Rng::new(seed ^ 0x6472_6169_6e00_0000);
        let drain = stopping.chance(1.0 / 3.0).then(|| {
            let from = stopping.range(10_000, 150_000);
            (from, from + stopping.range(0, 60_000))
        });
        if let Some((from, until)) = drain {
            println!("chaos: the node drains from {from} ms, its deadline at {until} ms");
        }
        let loss = [0.0, 0.05, 0.15, 0.3][rng.range(0, 3) as usize];
        let duplication = [0.0, 0.05, 0.2][rng.range(0, 2) as usize];
        let max_delay = [5, 100, 400][rng.range(0, 2) as usize];
        let callers: Vec<Caller> = (0..calls).map(|n| Caller::new(n, &mut rng)).collect();
        let mut cut = HashMap::new();
        for caller in &callers {
            if rng.chance(0.1) {
                let from = caller.start_at + rng.range(0, 30_000);
                cut.insert(caller.address, (from, from + rng.range(1_000, 20_000)));
            }
        }
        // The callee's host drops off the network once in a while, for every
        // call at once.
        if rng.chance(0.5) {
            let from = rng.range(0, 90_000);
            cut.insert(callee_address(), (from, from + rng.range(1_000, 10_000)));
        }
        if let Some((from, until)) = cut.get(&callee_address()) {
            println!("chaos: the callee host is cut off from {from} to {until} ms");
        }
        println!(
            "chaos: seed {seed}, {calls} calls, loss {loss}, duplication {duplication}, \
delay up to {max_delay} ms, {} phones cut off for a while",
            cut.len()
        );
        Self {
            seed,
            start,
            now: 0,
            cores,
            handed: Vec::new(),
            hand_rng: Rng::new(seed ^ 0x6861_6e64_6564_0000),
            hand_sequence: 0,
            hand_counts: (0, 0),
            media: FakeMedia::default(),
            network: Network {
                rng: Rng::new(seed ^ 0x6E65_7477_6F72_6B00),
                queue: BinaryHeap::new(),
                sequence: 0,
                loss,
                duplication,
                max_delay,
                cut,
                counts: NetCounts::default(),
            },
            callers,
            callees: BTreeMap::new(),
            by_call_id: HashMap::new(),
            silences: Vec::new(),
            reported: Vec::new(),
            unparsable: Vec::new(),
            trace: std::env::var("CHAOS_TRACE")
                .ok()
                .and_then(|n| n.parse().ok()),
            seen: vec![Seen::default(); calls],
            broken: Vec::new(),
            drops,
            dropped: 0,
            caught_up,
            messages,
            messages_sent: 0,
            watched,
            records: RefCell::new(Some(records)),
            records_dir,
            drain,
            drain_started: None,
            drain_ended: false,
            names,
            dns: Vec::new(),
            dns_rng: Rng::new(seed ^ 0x646E_7300_0000_0000),
            dns_counts: (0, 0),
            to_dead: 0,
        }
    }

    /// The questions the cores asked go out, and the answers due come
    /// back, as the node's worker has them: most within 300 ms, some only
    /// within its 5 s, some failed; each kept from no time to a minute, so
    /// most dials by name ask again, and some meet a refresh that fails.
    /// The cores are told.
    fn dns_turn(&mut self) {
        for key in self.names.take_asks() {
            let rng = &mut self.dns_rng;
            let (after, ttl) = match rng.range(0, 99) {
                0..=79 => (
                    rng.range(0, 300),
                    Some([0, 1, 5, 60][rng.range(0, 3) as usize]),
                ),
                80..=89 => (rng.range(1_000, 5_000), Some(5)),
                _ => (rng.range(0, 5_000), None),
            };
            self.dns.push((self.now + after, key, ttl));
        }
        let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.dns)
            .into_iter()
            .partition(|(at, ..)| *at <= self.now);
        self.dns = later;
        if due.is_empty() {
            return;
        }
        let now = self.instant(self.now);
        for (_, key, ttl) in due {
            match ttl {
                Some(ttl) => {
                    self.dns_counts.0 += 1;
                    let outcome = match zone(&key) {
                        Outcome::Records { records, .. } => Outcome::Records { ttl, records },
                        other => other,
                    };
                    self.names.answered(&key, outcome, now);
                }
                None => {
                    self.dns_counts.1 += 1;
                    self.names.failed(&key, now);
                }
            }
        }
        for core in &mut self.cores {
            core.names_changed(now, &mut self.media);
        }
        self.flush_core();
    }

    fn instant(&self, ms: u64) -> Instant {
        self.start + Duration::from_millis(ms)
    }

    fn ms_of(&self, instant: Instant) -> u64 {
        let nanos = instant.saturating_duration_since(self.start).as_nanos();
        nanos.div_ceil(1_000_000) as u64
    }

    fn flush_core(&mut self) {
        // What the cores handed each other: on its way, 0 to 3 ms, so
        // messages from one core to another may pass each other; one in a
        // hundred lost, as to a full queue.
        for core in 0..self.cores.len() {
            let handed: Vec<_> = self.cores[core].forwarded().collect();
            for (owner, forward) in handed {
                self.hand_counts.0 += 1;
                let lost = self.hand_rng.chance(0.01);
                if self.trace.is_some()
                    && self.call_of(forward.flow.peer, core_address(), &forward.bytes) == self.trace
                {
                    let text = String::from_utf8_lossy(&forward.bytes);
                    println!(
                        "{:>7} core {core} hands to core {owner}{}: {}",
                        self.now,
                        if lost { ", lost" } else { "" },
                        first_line(&text)
                    );
                }
                if lost {
                    self.hand_counts.1 += 1;
                    continue;
                }
                self.hand_sequence += 1;
                let at = self.now + self.hand_rng.range(0, 3);
                self.handed
                    .push((at, self.hand_sequence, usize::from(owner), forward));
            }
        }
        let mut sent = Vec::new();
        for core in &mut self.cores {
            sent.append(&mut core.transport().0);
        }
        for (bytes, to) in sent {
            if sip_message::parse_datagram(&bytes, &Default::default()).is_err() {
                self.unparsable
                    .push(String::from_utf8_lossy(&bytes).into_owned());
            } else {
                self.observe_core(&bytes, to);
            }
            if self.trace.is_some() && self.call_of(core_address(), to, &bytes) == self.trace {
                let text = String::from_utf8_lossy(&bytes);
                println!(
                    "{:>7} core sends to {to}: {} [CSeq {}]",
                    self.now,
                    first_line(&text),
                    header(&text, "cseq").unwrap_or("")
                );
            }
            self.network.send(self.now, core_address(), to, bytes);
        }
    }

    fn flush_phone(&mut self, from: SocketAddr, sends: Sends) {
        for (to, text) in sends.0 {
            self.network.send(self.now, from, to, text.into_bytes());
        }
    }

    /// Notes what the core sent, and checks RFC 3261 section 15: no BYE to
    /// the caller between our 2xx and its ACK, until the 2xx runs out.
    fn observe_core(&mut self, bytes: &[u8], to: SocketAddr) {
        if to.ip().to_string() == dead_address() && bytes.starts_with(b"INVITE ") {
            self.to_dead += 1;
        }
        let Some(n) = self.call_of(core_address(), to, bytes) else {
            return;
        };
        if n >= self.seen.len() {
            return;
        }
        let text = String::from_utf8_lossy(bytes);
        let (_, cseq_method) = cseq(&text);
        let seen = &mut self.seen[n];
        if to == callee_address() {
            if is_response(&text) && cseq_method == "BYE" {
                seen.answered_callee_bye = true;
            }
            if is_response(&text)
                && matches!(cseq_method, "INFO" | "MESSAGE")
                && status(&text) >= 200
            {
                seen.answered_callee_signal = true;
            }
            if !is_response(&text) && method(&text) == "BYE" {
                let to_fork = header(&text, "to")
                    .and_then(tag)
                    .is_some_and(|tag| tag.starts_with('u'));
                if to_fork {
                    seen.bye_to_fork = true;
                } else {
                    seen.bye_to_callee = true;
                }
            }
            return;
        }
        if is_response(&text) {
            let code = status(&text);
            match cseq_method {
                "INVITE" if code >= 200 => {
                    seen.final_to_caller = true;
                    if code < 300 && seen.ok_to_caller_at.is_none() {
                        seen.ok_to_caller_at = Some(self.now);
                    }
                }
                "BYE" => seen.answered_caller_bye = true,
                "INFO" | "MESSAGE" if code >= 200 => seen.answered_caller_signal = true,
                _ => {}
            }
        } else if method(&text) == "BYE" {
            seen.bye_to_caller = true;
            if let Some(at) = seen.ok_to_caller_at {
                if !seen.ack_from_caller && self.now < at + 64 * T1 {
                    self.broken.push(format!(
                        "call {n}: BYE to the caller at {} ms, before the ACK for the 2xx sent at {at} ms",
                        self.now
                    ));
                }
            }
        }
    }

    /// Which call a datagram belongs to, for tracing.
    fn call_of(&self, from: SocketAddr, to: SocketAddr, bytes: &[u8]) -> Option<usize> {
        let text = std::str::from_utf8(bytes).ok()?;
        let call_id = header(text, "call-id")?;
        if let Some(n) = call_id
            .strip_prefix("call")
            .and_then(|rest| rest.strip_suffix("@chaos"))
        {
            return n.parse().ok();
        }
        if from == callee_address() || to == callee_address() {
            if let Some(&n) = self.by_call_id.get(call_id) {
                return Some(n);
            }
            let user = first_line(text).split(' ').nth(1)?;
            return user.strip_prefix("sip:c")?.split('@').next()?.parse().ok();
        }
        None
    }

    /// Notes what the core heard from a phone: called when the core that
    /// owns the message handles it, at once or after another core handed
    /// it on. One lost between cores was not heard, as one lost on the
    /// network.
    fn note_heard(&mut self, from: SocketAddr, bytes: &[u8]) {
        if from != callee_address() {
            if let Some(n) = self.call_of(from, core_address(), bytes) {
                let text = String::from_utf8_lossy(bytes);
                if n < self.seen.len() && !is_response(&text) {
                    match method(&text) {
                        "INVITE" => self.seen[n].heard_invite = true,
                        "ACK" => self.seen[n].ack_from_caller = true,
                        "INFO" | "MESSAGE" => self.seen[n].heard_caller_signal = true,
                        "BYE" => self.seen[n].heard_caller_bye = true,
                        _ => {}
                    }
                }
            }
        }
        if from == callee_address() {
            let text = String::from_utf8_lossy(bytes);
            if !is_response(&text) && matches!(method(&text), "INFO" | "MESSAGE" | "BYE") {
                if let Some(n) = self.call_of(from, core_address(), bytes) {
                    if n < self.seen.len() {
                        if method(&text) == "BYE" {
                            self.seen[n].heard_callee_bye = true;
                        } else {
                            self.seen[n].heard_callee_signal = true;
                        }
                    }
                }
            }
            let fork_ok = is_response(&text)
                && (200..300).contains(&status(&text))
                && cseq(&text).1 == "INVITE"
                && header(&text, "to")
                    .and_then(tag)
                    .is_some_and(|tag| tag.starts_with('u'));
            if fork_ok {
                if let Some(n) = self.call_of(from, core_address(), bytes) {
                    if n < self.seen.len() {
                        self.seen[n].heard_fork_ok = true;
                    }
                }
            }
        }
    }

    fn deliver(&mut self, packet: Packet) {
        if self.trace.is_some() && self.call_of(packet.from, packet.to, &packet.bytes) == self.trace
        {
            let text = String::from_utf8_lossy(&packet.bytes);
            let to_tag = header(&text, "to").and_then(tag).unwrap_or("-").to_string();
            println!(
                "{:>7} {} -> {}: {} [CSeq {}, To tag {to_tag}]",
                self.now,
                packet.from,
                packet.to,
                first_line(&text),
                header(&text, "cseq").unwrap_or("")
            );
        }
        if packet.to == core_address() {
            let now = self.instant(self.now);
            let core = self.core_for(packet.from);
            let handed = self.cores[core].stats().forwarded;
            self.cores[core].receive(&packet.bytes, packet.from, now, &mut self.media);
            if self.cores[core].stats().forwarded == handed {
                self.note_heard(packet.from, &packet.bytes);
            }
            self.flush_core();
            return;
        }
        let text = String::from_utf8(packet.bytes).unwrap();
        let mut sends = Sends::default();
        if packet.to == callee_address() {
            let call_id = header(&text, "call-id").unwrap().to_string();
            let n = match self.by_call_id.get(&call_id) {
                Some(&n) => n,
                None => {
                    if method(&text) != "INVITE" || is_response(&text) {
                        return;
                    }
                    // sip:c<n>@...
                    let user = first_line(&text).split(' ').nth(1).unwrap();
                    let n: usize = user[5..user.find('@').unwrap()].parse().unwrap();
                    self.by_call_id.insert(call_id, n);
                    let callee = Callee::new(n, self.seed, &text, self.now);
                    self.callees.insert(n, callee);
                    n
                }
            };
            let callee = self.callees.get_mut(&n).unwrap();
            let was_vanished = callee.vanished;
            callee.receive(self.now, &text, &mut sends);
            let _ = was_vanished;
        } else {
            let SocketAddr::V4(v4) = packet.to else {
                return;
            };
            let [_, high, middle, low] = v4.ip().octets();
            let n = usize::from(high) << 16 | usize::from(middle) << 8 | usize::from(low);
            if n >= self.callers.len() {
                return;
            }
            self.callers[n].receive(self.now, &text, &mut sends);
        }
        self.flush_phone(packet.to, sends);
    }

    /// A phone that dropped off in a call stops sending media, and the relay
    /// says so after the media timeout.
    fn note_silences(&mut self) {
        for caller in &self.callers {
            if caller.vanished && caller.state == CallerState::Connected {
                if let Some(endpoint) = caller.endpoint {
                    if !self.reported.contains(&endpoint)
                        && !self.silences.iter().any(|(_, e)| *e == endpoint)
                    {
                        self.silences.push((self.now + MEDIA_TIMEOUT, endpoint));
                    }
                }
            }
        }
        for callee in self.callees.values() {
            if callee.vanished
                && matches!(callee.state, CalleeState::Answered | CalleeState::Confirmed)
            {
                if let Some(endpoint) = callee.endpoint {
                    if !self.reported.contains(&endpoint)
                        && !self.silences.iter().any(|(_, e)| *e == endpoint)
                    {
                        self.silences.push((self.now + MEDIA_TIMEOUT, endpoint));
                    }
                }
            }
        }
    }

    /// The core a datagram from `from` reaches: picked by its address and
    /// port, the same each time, as the kernel does.
    fn core_for(&self, from: SocketAddr) -> usize {
        let ip = match from.ip() {
            std::net::IpAddr::V4(ip) => u64::from(u32::from(ip)),
            std::net::IpAddr::V6(ip) => u128::from(ip) as u64,
        };
        let key = (ip << 16) ^ u64::from(from.port());
        (key.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32) as usize % self.cores.len()
    }

    /// Hands the cores what other cores sent them, that is due by now.
    fn deliver_handed(&mut self) {
        loop {
            let Some(index) = self
                .handed
                .iter()
                .enumerate()
                .filter(|(_, (at, ..))| *at <= self.now)
                .min_by_key(|(_, (at, sequence, ..))| (*at, *sequence))
                .map(|(index, _)| index)
            else {
                return;
            };
            let (_, _, owner, forward) = self.handed.swap_remove(index);
            self.note_heard(forward.flow.peer, &forward.bytes);
            let now = self.instant(self.now);
            self.cores[owner].receive_forwarded(&forward, now, &mut self.media);
            self.flush_core();
        }
    }

    /// The first core timer due.
    fn next_timer(&self) -> Option<u64> {
        self.cores
            .iter()
            .filter_map(|core| core.next_timer())
            .min()
            .map(|due| self.ms_of(due))
    }

    /// The cores' counts, added up.
    fn stats(&self) -> Stats {
        let mut total = Stats::default();
        for stats in self.cores.iter().map(|core| core.stats()) {
            total.calls_answered += stats.calls_answered;
            total.calls_ended += stats.calls_ended;
            total.calls_refused += stats.calls_refused;
            total.busy_periods += stats.busy_periods;
            total.signals += stats.signals;
            total.signals_passed_on += stats.signals_passed_on;
            total.signals_taken += stats.signals_taken;
            total.signals_unclaimed += stats.signals_unclaimed;
            total.signals_unanswered += stats.signals_unanswered;
            total.messages_refused += stats.messages_refused;
            total.forwarded += stats.forwarded;
        }
        total
    }

    fn next_event(&self) -> Option<u64> {
        let mut next = self.network.next_at();
        let mut add = |at: Option<u64>| {
            if let Some(at) = at {
                next = Some(next.map_or(at, |next: u64| next.min(at)));
            }
        };
        add(self.next_timer());
        add(self.handed.iter().map(|(at, ..)| *at).min());
        for caller in &self.callers {
            add(caller.next_due());
        }
        for callee in self.callees.values() {
            add(callee.next_due());
        }
        add(self.silences.iter().map(|(at, _)| *at).min());
        add(self.messages.first().copied());
        add(self.dns.iter().map(|(at, ..)| *at).min());
        if let Some((from, until)) = self.drain {
            if self.drain_started.is_none() {
                add(Some(from));
            } else if !self.drain_ended {
                add(Some(until));
            }
        }
        next
    }

    /// The node's drain, once its time has come: every core refuses new
    /// calls from its start, and ends the calls left at its deadline.
    fn drain_turn(&mut self) {
        let Some((from, until)) = self.drain else {
            return;
        };
        if self.drain_started.is_none() && self.now >= from {
            let started = self
                .cores
                .iter()
                .map(|core| core.stats().calls_started)
                .sum();
            self.drain_started = Some(started);
            for core in &mut self.cores {
                core.drain();
            }
        }
        if self.drain_started.is_some() && !self.drain_ended && self.now >= until {
            self.drain_ended = true;
            for core in &mut self.cores {
                core.end_every_call(&mut self.media);
            }
            self.flush_core();
            let cut: u64 = self.cores.iter().map(|core| core.stats().calls_cut).sum();
            println!("chaos: drain deadline, {cut} calls ended by the node");
        }
    }

    fn run(&mut self) {
        let mut steps = 0u64;
        while let Some(next) = self.next_event() {
            if next > self.last_phone_time() + SETTLE {
                break;
            }
            self.now = next.max(self.now);
            steps += 1;
            assert!(
                steps < 2_000 * self.callers.len() as u64 + 100_000,
                "seed {}: no end in sight at {} ms, after {steps} steps; due: core {:?}, \
network {:?}, callers {:?}, callees {:?}",
                self.seed,
                self.now,
                self.next_timer(),
                self.network.next_at(),
                self.callers
                    .iter()
                    .filter(|c| c.next_due().is_some_and(|d| d <= self.now))
                    .map(|c| (c.n, c.state))
                    .collect::<Vec<_>>(),
                self.callees
                    .values()
                    .filter(|c| c.next_due().is_some_and(|d| d <= self.now))
                    .map(|c| (
                        c.n,
                        c.state,
                        c.plan,
                        c.vanish_at,
                        c.retransmits
                            .iter()
                            .map(|r| (r.what, r.next, r.until))
                            .collect::<Vec<_>>()
                    ))
                    .collect::<Vec<_>>(),
            );
            while let Some(packet) = self.network.pop(self.now) {
                self.deliver(packet);
            }
            self.deliver_handed();
            let now = self.instant(self.now);
            while self.drops.first().is_some_and(|at| *at <= self.now) {
                self.drops.remove(0);
                self.dropped += 100;
                for core in &mut self.cores {
                    core.receive_drops(self.dropped, now);
                }
            }
            while self.caught_up.first().is_some_and(|at| *at <= self.now) {
                self.caught_up.remove(0);
                for core in &mut self.cores {
                    core.caught_up();
                }
            }
            while self.messages.first().is_some_and(|at| *at <= self.now) {
                self.messages.remove(0);
                self.messages_sent += 1;
                let n = self.messages_sent;
                let message = Request {
                    method: "MESSAGE",
                    uri: "sip:system@192.0.2.1",
                    via: system_address(),
                    branch: format!("z9hG4bKsys{n}"),
                    from: &format!("<sip:system@10.255.255.255>;tag=s{n}"),
                    to: "<sip:system@192.0.2.1>",
                    call_id: &format!("sys{n}@system"),
                    cseq: 1,
                    extra: &[("Content-Type", "text/plain")],
                    body: "chaos",
                }
                .write();
                self.network.send(
                    self.now,
                    system_address(),
                    core_address(),
                    message.into_bytes(),
                );
            }
            for core in &mut self.cores {
                core.timers(now, &mut self.media);
            }
            self.flush_core();
            self.dns_turn();
            self.drain_turn();
            self.deliver_handed();
            for n in 0..self.callers.len() {
                if self.callers[n]
                    .next_due()
                    .is_some_and(|due| due <= self.now)
                {
                    let mut sends = Sends::default();
                    self.callers[n].tick(self.now, &mut sends);
                    let from = self.callers[n].address;
                    self.flush_phone(from, sends);
                }
            }
            let due: Vec<usize> = self
                .callees
                .iter()
                .filter(|(_, callee)| callee.next_due().is_some_and(|due| due <= self.now))
                .map(|(&n, _)| n)
                .collect();
            for n in due {
                let mut sends = Sends::default();
                self.callees.get_mut(&n).unwrap().tick(self.now, &mut sends);
                self.flush_phone(callee_address(), sends);
            }
            self.note_silences();
            let (due, later): (Vec<_>, Vec<_>) =
                self.silences.iter().partition(|(at, _)| *at <= self.now);
            self.silences = later;
            for (_, endpoint) in due {
                // Every core is told; the one with the endpoint acts.
                for core in &mut self.cores {
                    core.media_timeout(endpoint, &mut self.media);
                }
                self.flush_core();
                // As the relay does: said again after each further
                // timeout, while the endpoint is there. A report that
                // found its call still in setup ended nothing.
                if self.media.live.contains(&endpoint) {
                    self.silences.push((self.now + MEDIA_TIMEOUT, endpoint));
                } else {
                    self.reported.push(endpoint);
                }
            }
        }
        // What the cores asked after their last turn.
        self.dns_turn();
        println!(
            "chaos: {steps} steps, {} simulated s, network {:?}, DNS {} answered, {} failed, \
{} INVITEs to a dead address",
            self.now / 1000,
            self.network.counts,
            self.dns_counts.0,
            self.dns_counts.1,
            self.to_dead
        );
    }

    /// When the last phone acts on its own, at the latest: the end of the
    /// phones' plans. Only the core's timers run after it.
    fn last_phone_time(&self) -> u64 {
        // Start within 60 s, cancel within 120 s more, talk up to 60 s, and
        // the slowest retransmissions and a session interval on top.
        60_000 + 120_000 + 60_000 + 64 * T1 * 4
    }

    /// Everything that went wrong, empty if the run settled.
    /// One call record for every call that ended, none dropped, each
    /// answered or not as the module saw it, with the caller's status and
    /// who ended it; records of refused calls well formed.
    fn check_records(&self, watched: &Watched) -> Vec<String> {
        let mut problems = Vec::new();
        let Some(records) = self.records.borrow_mut().take() else {
            return problems;
        };
        let written = records.finish().unwrap();
        let mut lines = Vec::new();
        for entry in std::fs::read_dir(&self.records_dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|ext| ext != "jsonl") {
                problems.push(format!("a call record file left unfinished: {path:?}"));
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            lines.extend(text.lines().map(str::to_string));
        }
        let _ = std::fs::remove_dir_all(&self.records_dir);
        // Calls turned away have records of their own.
        let (lines, refused): (Vec<String>, Vec<String>) = lines
            .into_iter()
            .partition(|line| line.starts_with("{\"v\":1,\"type\":\"call\","));
        for line in &refused {
            let fine = line.starts_with("{\"v\":1,\"type\":\"refused")
                && line.ends_with('}')
                && (line.contains("\"sip_code\":") || line.contains("\"count\":"));
            if !fine {
                problems.push(format!("a refused call record that is not right: {line}"));
                break;
            }
        }
        if written.dropped != 0 || written.records != (lines.len() + refused.len()) as u64 {
            problems.push(format!(
                "call records: {written:?}, {} lines in the files",
                lines.len() + refused.len()
            ));
        }
        if lines.len() as u64 != watched.ended {
            problems.push(format!(
                "{} call records for {} calls that ended",
                lines.len(),
                watched.ended
            ));
        }
        let answered = lines
            .iter()
            .filter(|line| !line.contains("\"answer\":null"))
            .count() as u64;
        // An answered call has a callee, but one the node answered
        // itself and passed on to nobody.
        let no_callee = lines
            .iter()
            .filter(|line| !line.contains("\"answer\":null"))
            .filter(|line| line.contains("\"callee_call_id\":null"))
            .count() as u64;
        if no_callee > watched.answered_here {
            problems.push(format!(
                "{no_callee} answered call records with no callee, the node answered {}",
                watched.answered_here
            ));
        }
        if answered != watched.answered {
            problems.push(format!(
                "{answered} call records answered, the modules saw {}",
                watched.answered
            ));
        }
        for line in &lines {
            let unanswered = line.contains("\"answer\":null");
            let ended_by = ["caller", "callee", "node"]
                .iter()
                .any(|by| line.contains(&format!("\"ended_by\":\"{by}\"")));
            let fine = line.starts_with("{\"v\":1,\"type\":\"call\",\"node\":\"chaos\",")
                && ended_by
                && line.ends_with('}')
                && !line.contains("\"caller_call_id\":\"\"")
                && unanswered != line.contains("\"sip_code\":200}")
                && !line.contains("\"cause\":\"other\"");
            if !fine {
                problems.push(format!("a call record that is not right: {line}"));
                break;
            }
        }
        problems
    }

    fn check(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if let Some(started) = self.drain_started {
            let now: u64 = self
                .cores
                .iter()
                .map(|core| core.stats().calls_started)
                .sum();
            if now != started {
                problems.push(format!(
                    "{} calls started after the drain began",
                    now - started
                ));
            }
            for (number, core) in self.cores.iter().enumerate() {
                if !core.drained() {
                    problems.push(format!("core {number} is not drained in the end"));
                }
            }
        }
        for (number, core) in self.cores.iter().enumerate() {
            let held = core.held();
            if held != Holding::default() {
                problems.push(format!("core {number} still holds {held:?}"));
            }
            if core.in_setup() != 0 {
                problems.push(format!(
                    "core {number} still counts {} calls in setup",
                    core.in_setup()
                ));
            }
        }
        if !self.handed.is_empty() {
            problems.push(format!(
                "{} messages still on their way between cores",
                self.handed.len()
            ));
        }
        if !self.media.live.is_empty() {
            problems.push(format!(
                "{} relay endpoints left: {:?}",
                self.media.live.len(),
                &self.media.live[..self.media.live.len().min(10)]
            ));
        }
        problems.extend(self.broken.iter().take(5).cloned());
        let watched = self.watched.borrow();
        let stats = self.stats();
        problems.extend(watched.broken.iter().take(5).cloned());
        if !watched.open.is_empty() {
            problems.push(format!(
                "{} calls started and never ended for the modules",
                watched.open.len()
            ));
        }
        if !watched.following.is_empty() {
            problems.push(format!(
                "{} followed calls never ended for their follower",
                watched.following.len()
            ));
        }
        if (watched.answered, watched.ended) != (stats.calls_answered, stats.calls_ended)
            || watched.started != watched.ended
        {
            problems.push(format!(
                "the modules saw {} calls start, {} answered, {} end; the core counts {} answered, {} ended",
                watched.started,
                watched.answered,
                watched.ended,
                stats.calls_answered,
                stats.calls_ended
            ));
        }
        problems.extend(self.check_records(&watched));
        for text in self.unparsable.iter().take(3) {
            problems.push(format!(
                "the core sent a message that does not parse:\n{text}"
            ));
        }
        for caller in &self.callers {
            if caller.vanished {
                continue;
            }
            let seen = &self.seen[caller.n];
            // A phone the network kept from the core's answers is no fault of
            // the core's; one the core never answered is.
            let trouble = match caller.state {
                CallerState::Waiting | CallerState::Calling | CallerState::Proceeding => {
                    Some("is still waiting for a final answer")
                }
                CallerState::Failed(0) if seen.heard_invite && !seen.final_to_caller => {
                    Some("never got a final answer, and the core sent none")
                }
                // The core sent BYE, and the network lost every copy.
                CallerState::Connected if seen.bye_to_caller => None,
                CallerState::Connected => Some("is still in the call, and the core sent no BYE"),
                CallerState::Ended
                    if caller.bye_answer == Some(0)
                        && seen.heard_caller_bye
                        && !seen.answered_caller_bye =>
                {
                    Some("got no answer to its BYE, and the core sent none")
                }
                _ => None,
            };
            if let Some(trouble) = trouble {
                problems.push(format!(
                    "caller {} {trouble}: {}{}",
                    caller.n,
                    caller.log.join(", "),
                    self.callees.get(&caller.n).map_or(
                        String::from("; no callee"),
                        |callee| format!("; callee: {}", callee.log.join(", "))
                    )
                ));
            }
        }
        for (n, seen) in self.seen.iter().enumerate() {
            if seen.heard_fork_ok && !seen.bye_to_fork {
                problems.push(format!(
                    "call {n}: a second phone's 2xx reached the core, which sent it no BYE: {}",
                    self.callees
                        .get(&n)
                        .map_or(String::new(), |callee| callee.log.join(", "))
                ));
            }
        }
        for caller in &self.callers {
            let unanswered = caller.signal_sent && caller.signal_answer.is_none_or(|a| a == 0);
            let seen = &self.seen[caller.n];
            if !caller.vanished
                && unanswered
                && seen.heard_caller_signal
                && !seen.answered_caller_signal
            {
                problems.push(format!(
                    "caller {} got no answer to its INFO or MESSAGE, and the core sent none: {}",
                    caller.n,
                    caller.log.join(", ")
                ));
            }
        }
        for callee in self.callees.values() {
            let unanswered = callee.signal_sent && callee.signal_answer.is_none_or(|a| a == 0);
            let seen = &self.seen[callee.n];
            if !callee.vanished
                && unanswered
                && seen.heard_callee_signal
                && !seen.answered_callee_signal
            {
                problems.push(format!(
                    "callee {} got no answer to its INFO or MESSAGE, and the core sent none: {}",
                    callee.n,
                    callee.log.join(", ")
                ));
            }
        }
        for callee in self.callees.values() {
            if callee.vanished {
                continue;
            }
            let trouble = match callee.state {
                CalleeState::Ringing => Some("is still ringing"),
                CalleeState::Answered | CalleeState::Confirmed
                    if self.seen[callee.n].bye_to_callee =>
                {
                    None
                }
                CalleeState::Answered | CalleeState::Confirmed => {
                    Some("is still in the call, and the core sent no BYE")
                }
                CalleeState::Ended
                    if callee.bye_answer == Some(0)
                        && self.seen[callee.n].heard_callee_bye
                        && !self.seen[callee.n].answered_callee_bye =>
                {
                    Some("got no answer to its BYE, and the core sent none")
                }
                _ => None,
            };
            if let Some(trouble) = trouble {
                problems.push(format!(
                    "callee {} {trouble}: {}; caller: {}",
                    callee.n,
                    callee.log.join(", "),
                    self.callers[callee.n].log.join(", ")
                ));
            }
        }
        problems
    }

    fn summary(&self) -> String {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for caller in &self.callers {
            let key = if caller.vanished {
                "caller vanished".to_string()
            } else {
                match caller.state {
                    CallerState::Failed(code) => format!("caller failed {code}"),
                    CallerState::Ended => format!(
                        "caller talked, BYE {}",
                        caller
                            .bye_answer
                            .map_or("from the core".into(), |c| c.to_string())
                    ),
                    state => format!("caller {state:?}"),
                }
            };
            *counts.entry(key).or_default() += 1;
        }
        let acknowledging = self
            .callers
            .iter()
            .filter(|caller| caller.reliable == Reliable::Acknowledges)
            .count();
        let ignoring = self
            .callers
            .iter()
            .filter(|caller| caller.reliable == Reliable::Ignores)
            .count();
        let pracks = self
            .callers
            .iter()
            .filter(|caller| caller.pracked.is_some())
            .count();
        let stats = self.stats();
        let refused = format!(
            "; refused with 503: {} calls in {} busy periods; signals: {} in, {} passed over, \
{} taken by the module, {} taken by nobody, {} left unanswered, {} messages refused; \
{} cores, {} messages handed between them, {} of those lost",
            stats.calls_refused,
            stats.busy_periods,
            stats.signals,
            stats.signals_passed_on,
            stats.signals_taken,
            stats.signals_unclaimed,
            stats.signals_unanswered,
            stats.messages_refused,
            self.cores.len(),
            self.hand_counts.0,
            self.hand_counts.1
        );
        let watched = self.watched.borrow();
        let refused = format!(
            "{refused}; call events: {} started, {} answered, {} ended; followed: {}, left again: {}; \
answered by the node: {}, ended by a module: {}, passed on: {}, callees answered: {}, callees gone: {}, new calls sent on by a module: {}, progress told: {}, with early media: {}, callees given up by a module: {}, new calls held by a module: {}",
            watched.started,
            watched.answered,
            watched.ended,
            watched.followed,
            watched.left,
            watched.answered_here,
            watched.hung_up,
            watched.passed_on,
            watched.callees_answered,
            watched.callees_gone,
            watched.sent_on,
            watched.progress,
            watched.early_media,
            watched.given_up,
            watched.held
        );
        let forked = self.callees.values().filter(|c| c.forked).count();
        let fork_heard = self.seen.iter().filter(|s| s.heard_fork_ok).count();
        format!(
            "{counts:?}; 100rel callers: {acknowledging} acknowledging ({pracks} sent PRACK), {ignoring} ignoring; second phones that answered: {forked} ({fork_heard} heard by the core){refused}"
        )
    }
}

fn seed() -> u64 {
    std::env::var("CHAOS_SEED")
        .ok()
        .and_then(|seed| seed.parse().ok())
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos() as u64
        })
}

fn chaos(calls: usize) {
    let seed = seed();
    let mut run = Run::new(seed, calls);
    run.run();
    println!("chaos: {}", run.summary());
    let problems = run.check();
    if !problems.is_empty() {
        let shown: Vec<&String> = problems.iter().take(8).collect();
        panic!(
            "seed {seed}: {} problems, first {}:\n\n{}",
            problems.len(),
            shown.len(),
            shown
                .iter()
                .map(|p| p.as_str())
                .collect::<Vec<_>>()
                .join("\n\n")
        );
    }
}

#[test]
fn calls_settle_after_chaos() {
    chaos(150);
}

#[test]
#[ignore]
fn many_calls_settle_after_chaos() {
    let calls = std::env::var("CHAOS_CALLS")
        .ok()
        .and_then(|calls| calls.parse().ok())
        .unwrap_or(3_000);
    chaos(calls);
}
