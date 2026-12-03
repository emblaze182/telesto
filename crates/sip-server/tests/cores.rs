//! Several signaling cores, in process: a message that reaches a
//! core that does not own its call is handed to the owner and handled there whole. Real sockets are in
//! `net.rs`.

use session::{Endpoint, Family, Media, MediaError};
use sip_server::{Config, Core, Flow, Forward, Protocol, Steering, Taken, Transport};
use srtp::{MasterKey, Suite};
use std::net::SocketAddr;
use std::time::Instant;

#[derive(Default)]
struct FakeMedia {
    next: u64,
}

impl Media for FakeMedia {
    fn pick_core(&mut self) -> usize {
        0
    }
    fn add(&mut self, _: usize, _: Family) -> Result<Endpoint, MediaError> {
        self.next += 1;
        Ok(Endpoint {
            id: self.next,
            address: format!("192.0.2.1:{}", 30_000 + self.next * 2)
                .parse()
                .unwrap(),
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
struct Capture(Vec<(String, Flow)>);

impl Transport for Capture {
    fn send(&mut self, bytes: &[u8], to: Flow) {
        self.0
            .push((String::from_utf8_lossy(bytes).into_owned(), to));
    }
}

const CALLER: &str = "192.0.2.10:40001";
const CALLEE: &str = "198.51.100.20:5060";

fn caller() -> SocketAddr {
    CALLER.parse().unwrap()
}

fn callee() -> SocketAddr {
    CALLEE.parse().unwrap()
}

fn header<'a>(text: &'a str, name: &str) -> &'a str {
    text.lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
        })
        .unwrap_or_else(|| panic!("no {name} in\n{text}"))
}

const SDP: &str = "v=0\r\no=a 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n\
m=audio 40000 RTP/AVP 111\r\na=rtpmap:111 opus/48000/2\r\na=rtcp-mux\r\n";

fn invite(call_id: &str) -> String {
    format!(
        "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bK{}\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: {call_id}\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{CALLER}>\r\n\
Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{SDP}",
        call_id.replace('@', "."),
        SDP.len()
    )
}

fn in_dialog(method: &str, call_id: &str, to: &str, cseq: u32) -> String {
    format!(
        "{method} sip:telesto@192.0.2.1 SIP/2.0\r\n\
Via: SIP/2.0/UDP {CALLER};branch=z9hG4bK{method}{}\r\nMax-Forwards: 70\r\n\
From: <sip:alice@192.0.2.10>;tag=a1\r\nTo: {to}\r\nCall-ID: {call_id}\r\n\
CSeq: {cseq} {method}\r\nContent-Length: 0\r\n\r\n",
        call_id.replace('@', ".")
    )
}

fn response(request: &str, status: &str, tag: &str, body: &str) -> String {
    let mut text = format!("SIP/2.0 {status}\r\n");
    for name in ["Via", "From", "Call-ID", "CSeq"] {
        text.push_str(&format!("{name}: {}\r\n", header(request, name)));
    }
    text.push_str(&format!("To: {};tag={tag}\r\n", header(request, "To")));
    text.push_str(&format!("Contact: <sip:peer@{CALLEE}>\r\n"));
    if !body.is_empty() {
        text.push_str("Content-Type: application/sdp\r\n");
    }
    text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    text
}

/// Cores of one node, sharing one `Steering`, with a hand for the queues
/// between them.
struct Node {
    cores: Vec<Core<Capture>>,
    media: FakeMedia,
    now: Instant,
}

impl Node {
    fn new(count: u8) -> Self {
        let now = Instant::now();
        let steering = Steering::new(count);
        let cores = (0..count)
            .map(|number| {
                let mut core = Core::new(
                    Config {
                        port: 5060,
                        advertise_v4: Some("192.0.2.1".parse().unwrap()),
                        advertise_v6: None,
                        route: callee(),
                        route_protocol: Protocol::Udp,
                        tcp_port: 5060,
                        tls_port: 5061,
                        timers: Default::default(),
                        session_timers: None,
                        timer_c: sip_server::TIMER_C,
                        core: number,
                        signals: Default::default(),
                        admission: Default::default(),
                        calling: Default::default(),
                    },
                    Capture::default(),
                    now,
                );
                core.steer(steering.clone());
                core
            })
            .collect();
        Self {
            cores,
            media: FakeMedia::default(),
            now,
        }
    }

    /// `text` arrives at core `at` from `from`; what it hands on is
    /// returned, not delivered.
    fn arrive(&mut self, at: usize, text: &str, from: SocketAddr) -> Vec<(u8, Forward)> {
        self.cores[at].receive(text.as_bytes(), from, self.now, &mut self.media);
        self.cores[at].forwarded().collect()
    }

    /// `text` arrives at core `at`, and whatever it hands on is delivered.
    /// The core that handled it.
    fn deliver(&mut self, at: usize, text: &str, from: SocketAddr) -> usize {
        let handed = self.arrive(at, text, from);
        assert!(handed.len() <= 1, "{handed:?}");
        match handed.into_iter().next() {
            None => at,
            Some((owner, forward)) => {
                let owner = usize::from(owner);
                assert_ne!(owner, at);
                self.cores[owner].receive_forwarded(&forward, self.now, &mut self.media);
                assert_eq!(self.cores[owner].forwarded().count(), 0, "handed on twice");
                owner
            }
        }
    }

    fn sent(&mut self, core: usize) -> Vec<(String, Flow)> {
        std::mem::take(&mut self.cores[core].transport().0)
    }

    /// The core that owns a new call with `call_id`.
    fn owner_of(&mut self, call_id: &str) -> usize {
        let owner = self.deliver(0, &invite(call_id), caller());
        for core in 0..self.cores.len() {
            self.sent(core);
        }
        owner
    }
}

/// A call whose every message reaches a core that does not own it: each is
/// handed to the owner and handled there, so the call goes as on one core,
/// and the other core sends nothing.
#[test]
fn a_call_is_handled_by_its_owner_whichever_core_it_reaches() {
    let mut node = Node::new(2);
    let call_id = "c1@test";
    let mut owner = None;
    for at in 0..2 {
        let handled = node.deliver(at, &invite(call_id), caller());
        assert!(owner.is_none() || owner == Some(handled));
        owner = Some(handled);
    }
    let owner = owner.unwrap();
    let other = 1 - owner;
    assert!(node.sent(other).is_empty(), "the other core sent something");
    let sent = node.sent(owner);
    let ours = sent
        .iter()
        .find(|(text, _)| text.starts_with("INVITE "))
        .map(|(text, _)| text.clone())
        .expect("our INVITE to the route");
    assert!(sent.iter().any(|(text, _)| text.starts_with("SIP/2.0 100")));

    // The callee's answers, the caller's ACK and the callee's BYE all
    // reach the other core first.
    assert_eq!(
        node.deliver(other, &response(&ours, "180 Ringing", "b1", ""), callee()),
        owner
    );
    assert_eq!(
        node.deliver(other, &response(&ours, "200 OK", "b1", SDP), callee()),
        owner
    );
    let sent = node.sent(owner);
    let ok = sent
        .iter()
        .find(|(text, _)| text.starts_with("SIP/2.0 200"))
        .map(|(text, _)| text.clone())
        .expect("our 200 to the caller");
    let our_ack = sent
        .iter()
        .find(|(text, _)| text.starts_with("ACK "))
        .map(|(text, _)| text.clone())
        .expect("our ACK to the callee");
    let to = header(&ok, "To").to_owned();
    assert_eq!(
        node.deliver(other, &in_dialog("ACK", call_id, &to, 1), caller()),
        owner
    );
    // The callee hangs up: its BYE is in our dialog toward it, whose tag
    // is in its To.
    let bye = format!(
        "BYE sip:telesto@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLEE};branch=z9hG4bKbyeb\r\n\
Max-Forwards: 70\r\nFrom: {};tag=b1\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: 1 BYE\r\n\
Content-Length: 0\r\n\r\n",
        header(&our_ack, "To").split(";tag=").next().unwrap(),
        header(&our_ack, "From"),
        header(&our_ack, "Call-ID"),
    );
    assert_eq!(node.deliver(other, &bye, callee()), owner);
    let sent = node.sent(owner);
    assert!(
        sent.iter()
            .any(|(text, _)| text.starts_with("SIP/2.0 200")
                && header(text, "CSeq").ends_with("BYE")),
        "{sent:?}"
    );
    let caller_bye = sent
        .iter()
        .find(|(text, _)| text.starts_with("BYE "))
        .map(|(text, _)| text.clone())
        .expect("our BYE to the caller");
    assert_eq!(
        node.deliver(other, &response(&caller_bye, "200 OK", "a1", ""), caller()),
        owner
    );
    assert!(node.sent(other).is_empty(), "the other core sent something");
    let stats = node.cores[owner].stats();
    assert_eq!(stats.calls_answered, 1);
    assert_eq!(stats.calls_ended, 1);
    assert_eq!(node.cores[other].stats().calls_started, 0);
    assert_eq!(node.cores[other].stats().forwarded, 6);
    assert_eq!(node.cores[owner].calls(), 0);
}

/// New calls spread over the cores by their Call-ID.
#[test]
fn new_calls_spread_over_the_cores() {
    let mut node = Node::new(4);
    let mut owned = [0usize; 4];
    for n in 0..400 {
        owned[node.owner_of(&format!("spread{n}@test"))] += 1;
    }
    for count in owned {
        assert!((60..=140).contains(&count), "{owned:?}");
    }
}

/// A request in a dialog whose To tag no core of ours made stays where it
/// arrived, and gets 481 there.
#[test]
fn a_tag_that_is_not_ours_stays_on_its_core() {
    let mut node = Node::new(4);
    for at in 0..4 {
        let bye = in_dialog(
            "BYE",
            "nobody@test",
            "<sip:x@192.0.2.1>;tag=zzzzzzzzzzzzzzz",
            1,
        );
        assert!(node.arrive(at, &bye, caller()).is_empty());
        let sent = node.sent(at);
        assert!(sent[0].0.starts_with("SIP/2.0 481"), "{sent:?}");
    }
}

/// A message from a stream is handed on with its flow, so the owner
/// answers on the connection it came on.
#[test]
fn a_message_from_a_stream_keeps_its_connection() {
    let mut node = Node::new(2);
    let flow = Flow {
        protocol: Protocol::Tcp,
        peer: caller(),
        connection: 0x1101,
    };
    let mut seen = None;
    for at in 0..2 {
        let text = invite("stream@test").replace("SIP/2.0/UDP", "SIP/2.0/TCP");
        let taken = node.cores[at].receive_stream(text.as_bytes(), flow, node.now, &mut node.media);
        assert_eq!(taken, Taken::Bytes(text.len()));
        let handed: Vec<_> = node.cores[at].forwarded().collect();
        if let Some((owner, forward)) = handed.into_iter().next() {
            assert_eq!(forward.flow, flow);
            seen = Some((usize::from(owner), forward));
        }
    }
    let (owner, forward) = seen.expect("one core hands it on");
    // The owner had it already; the second copy is a retransmission.
    node.sent(owner);
    let mut fresh = Node::new(2);
    fresh.cores[owner].receive_forwarded(&forward, fresh.now, &mut fresh.media);
    let sent = fresh.sent(owner);
    let (_, to) = sent
        .iter()
        .find(|(text, _)| text.starts_with("SIP/2.0 100"))
        .expect("100 Trying");
    assert_eq!(*to, flow);
}

/// One core alone hands nothing on.
#[test]
fn a_core_alone_keeps_everything() {
    let mut node = Node::new(1);
    let bye = in_dialog("BYE", "x@test", "<sip:x@192.0.2.1>;tag=aeaaaaaaaaaaaaa", 1);
    assert!(node.arrive(0, &bye, caller()).is_empty());
    assert!(node.arrive(0, &invite("y@test"), caller()).is_empty());
}

/// Records the call of every call event.
struct Calls(std::rc::Rc<std::cell::RefCell<Vec<u64>>>);

impl signal::Module for Calls {
    fn kinds(&self) -> &[signal::Kind] {
        &[signal::Kind::CallStarted]
    }
    fn signal(&mut self, signal: &signal::Signal<'_>, _: &mut signal::Actions) -> signal::Verdict {
        self.0.borrow_mut().extend(signal.call);
        signal::Verdict::NotMine
    }
}

/// A call's ID names its core, so a call is known across the node:
/// two cores never give the same ID.
#[test]
fn a_call_id_names_its_core() {
    let mut ids = Vec::new();
    for number in [0u8, 3] {
        let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let now = Instant::now();
        let mut core = Core::with_modules(
            Config {
                port: 5060,
                advertise_v4: Some("192.0.2.1".parse().unwrap()),
                advertise_v6: None,
                route: callee(),
                route_protocol: Protocol::Udp,
                tcp_port: 5060,
                tls_port: 5061,
                timers: Default::default(),
                session_timers: None,
                timer_c: sip_server::TIMER_C,
                core: number,
                signals: Default::default(),
                admission: Default::default(),
                calling: Default::default(),
            },
            Capture::default(),
            now,
            vec![Box::new(Calls(seen.clone()))],
        );
        let mut media = FakeMedia::default();
        for n in 0..3 {
            core.receive(
                invite(&format!("id{n}@test")).as_bytes(),
                caller(),
                now,
                &mut media,
            );
        }
        let seen = seen.borrow().clone();
        assert_eq!(seen.len(), 3);
        for id in &seen {
            assert_eq!(
                id & 0xff,
                u64::from(number),
                "call {id:#x} on core {number}"
            );
        }
        ids.extend(seen);
    }
    let unique: std::collections::HashSet<_> = ids.iter().collect();
    assert_eq!(unique.len(), ids.len(), "{ids:?}");
}
