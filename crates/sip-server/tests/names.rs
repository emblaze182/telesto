//! Targets by name, in process: the core looks a name up in the node's
//! cache, waits for DNS without holding anything up, dials the address DNS
//! gives with the name kept in the request, and goes on to the next
//! address on 503, a transport failure or silence (RFC 3263 4.3). DNS
//! answers are put in by hand (`Names::detached`); the worker that asks
//! real servers is in `checks.rs`. Names in requests that come to the
//! node (`Calling::names_in`) are here too.

use session::{Endpoint, Family, Media, MediaError};
use signal::{Actions, Cause, Check, Kind, Module, Options, Signal, Target, Verdict};
use sip_dns::{Data, Key, Limits, Name, Outcome, Srv};
use sip_server::names::Names;
use sip_server::{Calling, Config, Core, Expect, Flow, Protocol, Transport};
use srtp::{MasterKey, Suite};
use std::cell::RefCell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};

#[derive(Default)]
struct FakeMedia {
    next: u64,
}

impl Media for FakeMedia {
    fn pick_core(&mut self) -> usize {
        0
    }
    fn add(&mut self, _: usize, family: Family) -> Result<Endpoint, MediaError> {
        self.next += 1;
        let host = match family {
            Family::V4 => "192.0.2.1",
            Family::V6 => "[2001:db8::1]",
        };
        Ok(Endpoint {
            id: self.next,
            address: format!("{host}:{}", 30_000 + self.next * 2)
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

/// What the core sent, with what each message over TLS expected of the
/// certificate (`None` for the default).
#[derive(Default)]
struct Capture(Vec<(String, Flow, Option<Expect>)>);

impl Transport for Capture {
    fn send(&mut self, bytes: &[u8], to: Flow) {
        self.0
            .push((String::from_utf8_lossy(bytes).into_owned(), to, None));
    }

    fn send_checked(&mut self, bytes: &[u8], to: Flow, expect: &Expect) {
        self.0.push((
            String::from_utf8_lossy(bytes).into_owned(),
            to,
            Some(expect.clone()),
        ));
    }
}

const CALLER: &str = "192.0.2.10:40001";

fn caller() -> SocketAddr {
    CALLER.parse().unwrap()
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

const ANSWER: &str =
    "v=0\r\no=b 1 1 IN IP4 198.51.100.41\r\ns=-\r\nc=IN IP4 198.51.100.41\r\nt=0 0\r\n\
m=audio 50000 RTP/AVP 111\r\na=rtpmap:111 opus/48000/2\r\n";

fn invite() -> String {
    format!(
        "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKinv\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: c1@test\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{CALLER}>\r\n\
Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{SDP}",
        SDP.len()
    )
}

fn response(request: &str, status: &str, tag: &str, body: &str) -> String {
    let mut text = format!("SIP/2.0 {status}\r\n");
    for name in ["Via", "From", "Call-ID", "CSeq"] {
        text.push_str(&format!("{name}: {}\r\n", header(request, name)));
    }
    text.push_str(&format!("To: {};tag={tag}\r\n", header(request, "To")));
    text.push_str("Contact: <sip:peer@198.51.100.41>\r\n");
    if !body.is_empty() {
        text.push_str("Content-Type: application/sdp\r\n");
    }
    text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    text
}

/// Sends the call to its targets when it starts, and notes each callee
/// that is gone, with why.
struct Dialer {
    targets: Vec<Target>,
    gone: Gone,
}

impl Module for Dialer {
    fn kinds(&self) -> &[Kind] {
        &[Kind::CallStarted, Kind::CalleeEnded]
    }

    fn signal(&mut self, signal: &Signal<'_>, actions: &mut Actions) -> Verdict {
        match signal.kind {
            Kind::CallStarted => actions.dial_all(signal.call.unwrap(), self.targets.clone()),
            _ => self.gone.borrow_mut().push((signal.leg, signal.cause)),
        }
        Verdict::NotMine
    }
}

type Gone = Rc<RefCell<Vec<(Option<usize>, Option<Cause>)>>>;

struct Harness {
    core: Core<Capture>,
    media: FakeMedia,
    names: Names,
    gone: Gone,
    now: Instant,
}

impl Harness {
    /// A node with names on, IPv4 only, whose module sends a new call to
    /// `targets`.
    fn new(targets: Vec<Target>) -> Self {
        Self::with(targets, Some(true), false)
    }

    fn with(targets: Vec<Target>, names_on: Option<bool>, v6: bool) -> Self {
        Self::built(targets, names_on, v6, false)
    }

    /// With names in requests that come to it looked up, or not.
    fn names_in(targets: Vec<Target>, on: bool) -> Self {
        Self::built(targets, None, false, on)
    }

    fn built(targets: Vec<Target>, names_on: Option<bool>, v6: bool, names_in: bool) -> Self {
        let now = Instant::now();
        let names = Names::detached(Limits::default(), true);
        let gone = Gone::default();
        let calling = Calling {
            options: Options {
                names: names_on,
                ..Options::default()
            },
            names: Some(names.clone()),
            names_in,
            ..Calling::default()
        };
        let module = Dialer {
            targets,
            gone: gone.clone(),
        };
        let core = Core::with_modules(
            Config {
                port: 5060,
                advertise_v4: Some("192.0.2.1".parse().unwrap()),
                advertise_v6: v6.then(|| "2001:db8::1".parse().unwrap()),
                route: "198.51.100.20:5060".parse().unwrap(),
                route_protocol: Protocol::Udp,
                tcp_port: 5070,
                tls_port: 5071,
                timers: Default::default(),
                session_timers: None,
                timer_c: sip_server::TIMER_C,
                core: 0,
                signals: Default::default(),
                admission: Default::default(),
                calling,
            },
            Capture::default(),
            now,
            vec![Box::new(module)],
        );
        Self {
            core,
            media: FakeMedia::default(),
            names,
            gone,
            now,
        }
    }

    /// The caller's INVITE comes, and the module dials.
    fn call(&mut self) {
        self.core
            .receive(invite().as_bytes(), caller(), self.now, &mut self.media);
    }

    fn sent(&mut self) -> Vec<(String, Flow, Option<Expect>)> {
        std::mem::take(&mut self.core.transport().0)
    }

    fn invites(&mut self) -> Vec<(String, Flow, Option<Expect>)> {
        self.sent()
            .into_iter()
            .filter(|(text, ..)| text.starts_with("INVITE "))
            .collect()
    }

    fn callee_sends(&mut self, text: &str, from: Flow) {
        match from.protocol {
            Protocol::Udp => {
                self.core
                    .receive(text.as_bytes(), from.peer, self.now, &mut self.media)
            }
            _ => {
                self.core
                    .receive_stream(text.as_bytes(), from, self.now, &mut self.media);
            }
        }
    }

    /// DNS answers `name`'s records of `rtype`, and the core hears of it.
    fn answer(&mut self, name: &str, rtype: u16, outcome: Outcome) {
        let key = key(name, rtype);
        self.names.answered(&key, outcome, self.now);
        self.core.names_changed(self.now, &mut self.media);
    }

    fn advance(&mut self, by: Duration) {
        let end = self.now + by;
        while let Some(due) = self.core.next_timer().filter(|due| *due <= end) {
            self.now = due.max(self.now);
            self.core.timers(self.now, &mut self.media);
        }
        self.now = end;
    }

    fn gone(&self) -> Vec<(Option<usize>, Option<Cause>)> {
        self.gone.borrow().clone()
    }
}

fn key(name: &str, rtype: u16) -> Key {
    Key {
        name: Name::new(name).unwrap(),
        rtype,
    }
}

fn a(addresses: &[&str]) -> Outcome {
    Outcome::Records {
        ttl: 300,
        records: addresses
            .iter()
            .map(|address| Data::A(address.parse().unwrap()))
            .collect(),
    }
}

fn srv(records: &[(u16, u16, &str)]) -> Outcome {
    Outcome::Records {
        ttl: 300,
        records: records
            .iter()
            .map(|&(priority, port, target)| {
                Data::Srv(Srv {
                    priority,
                    weight: 0,
                    port,
                    target: Name::new(target).unwrap(),
                })
            })
            .collect(),
    }
}

fn target(uri: &str) -> Target {
    Target::with(uri, Options::default())
}

/// A name is looked up as RFC 3263 says, and nothing waits on DNS: the
/// callee is dialed once its address is known, there, and our INVITE
/// keeps the name as the target wrote it, in its Request-URI and To.
#[test]
fn a_name_is_looked_up_and_dialed_at_its_address_with_the_name_kept() {
    let mut h = Harness::new(vec![target("sip:desk@PBX.example.com;transport=tcp")]);
    h.call();
    assert_eq!(
        h.names.take_asks(),
        [key("_sip._tcp.pbx.example.com", sip_dns::wire::SRV)]
    );
    assert!(h.invites().is_empty());
    h.answer(
        "_sip._tcp.pbx.example.com",
        sip_dns::wire::SRV,
        srv(&[(10, 5070, "host1.example.com")]),
    );
    assert!(h
        .names
        .take_asks()
        .contains(&key("host1.example.com", sip_dns::wire::A)));
    assert!(h.invites().is_empty());
    h.answer("host1.example.com", sip_dns::wire::A, a(&["198.51.100.41"]));
    let invites = h.invites();
    assert_eq!(invites.len(), 1, "{invites:?}");
    let (invite, flow, _) = &invites[0];
    assert_eq!(flow.protocol, Protocol::Tcp);
    assert_eq!(flow.peer, "198.51.100.41:5070".parse().unwrap());
    assert!(
        invite.starts_with("INVITE sip:desk@PBX.example.com;transport=tcp SIP/2.0\r\n"),
        "{invite}"
    );
    assert_eq!(
        header(invite, "To"),
        "<sip:desk@PBX.example.com;transport=tcp>"
    );
    assert!(header(invite, "Via").starts_with("SIP/2.0/TCP 192.0.2.1:5070;"));
    assert!(h.gone().is_empty());

    // Known already: the call is dialed at once, with no question.
    let mut h = Harness::new(vec![target("sip:desk@pbx.example.com:5080")]);
    h.names.answered(
        &key("pbx.example.com", sip_dns::wire::A),
        a(&["198.51.100.42"]),
        h.now,
    );
    h.call();
    assert!(h.names.take_asks().is_empty());
    let invites = h.invites();
    assert_eq!(invites[0].1.peer, "198.51.100.42:5080".parse().unwrap());
}

/// Names are looked up only where the options say: by default a target
/// whose host is a name cannot be dialed, as before, and nothing is
/// asked.
#[test]
fn a_name_is_not_looked_up_where_names_are_off() {
    for off in [None, Some(false)] {
        let mut h = Harness::with(vec![target("sip:desk@pbx.example.com")], off, false);
        h.call();
        assert!(h.names.take_asks().is_empty());
        assert!(h.invites().is_empty());
        assert_eq!(h.gone(), [(None, Some(Cause::Unreachable))]);
    }
    // A target's own option turns them on.
    let mut h = Harness::with(
        vec![Target::with(
            "sip:desk@pbx.example.com:5080",
            Options {
                names: Some(true),
                ..Options::default()
            },
        )],
        None,
        false,
    );
    h.call();
    assert_eq!(
        h.names.take_asks(),
        [key("pbx.example.com", sip_dns::wire::A)]
    );
}

/// A 503 sends the callee on to the next address of its name: the same
/// request, with its Call-ID, From, To and CSeq, but a new branch (RFC
/// 3263 4.3), and the 503 acknowledged where it came from. An answer
/// there is the callee's answer.
#[test]
fn a_503_sends_the_same_request_to_the_next_address() {
    let mut h = Harness::new(vec![target("sip:desk@pbx.example.com:5080")]);
    h.call();
    h.answer(
        "pbx.example.com",
        sip_dns::wire::A,
        a(&["198.51.100.41", "198.51.100.42"]),
    );
    let invites = h.invites();
    let (first, to_first, _) = invites[0].clone();
    assert_eq!(to_first.peer, "198.51.100.41:5080".parse().unwrap());
    h.callee_sends(
        &response(&first, "503 Service Unavailable", "x1", ""),
        to_first,
    );
    let sent = h.sent();
    assert!(
        sent.iter()
            .any(|(text, flow, _)| text.starts_with("ACK ") && flow.peer == to_first.peer),
        "{sent:?}"
    );
    let (second, to_second, _) = sent
        .iter()
        .find(|(text, ..)| text.starts_with("INVITE "))
        .cloned()
        .expect("a second INVITE");
    assert_eq!(to_second.peer, "198.51.100.42:5080".parse().unwrap());
    for name in ["Call-ID", "From", "To", "CSeq"] {
        assert_eq!(header(&first, name), header(&second, name), "{name}");
    }
    assert_eq!(first.lines().next(), second.lines().next());
    assert_ne!(header(&first, "Via"), header(&second, "Via"));
    assert!(h.gone().is_empty());

    h.callee_sends(&response(&second, "200 OK", "x2", ANSWER), to_second);
    let sent = h.sent();
    assert!(sent
        .iter()
        .any(|(text, flow, _)| text.starts_with("ACK ") && flow.peer == to_second.peer));
    assert!(sent
        .iter()
        .any(|(text, flow, _)| text.starts_with("SIP/2.0 200 OK") && flow.peer == caller()));
    assert!(h.gone().is_empty());
}

/// The last address failing ends the callee with that failure's cause.
#[test]
fn the_last_address_failing_ends_the_callee_as_it_failed() {
    let mut h = Harness::new(vec![target("sip:desk@pbx.example.com:5080")]);
    h.call();
    h.answer("pbx.example.com", sip_dns::wire::A, a(&["198.51.100.41"]));
    let (invite, to, _) = h.invites()[0].clone();
    h.callee_sends(&response(&invite, "503 Service Unavailable", "x1", ""), to);
    assert!(h.invites().is_empty());
    assert_eq!(h.gone(), [(Some(1), Some(Cause::Overload))]);
}

/// Silence at one address until the target's response time moves the
/// callee on, the time counting again at the next. The address let go
/// is cancelled if it rings after all, and its answer, if it answers,
/// is acknowledged and ended (RFC 3261 13.2.2.4).
#[test]
fn silence_moves_on_and_a_late_answer_from_an_address_let_go_is_ended() {
    let mut h = Harness::new(vec![Target::with(
        "sip:desk@pbx.example.com:5080",
        Options {
            response: Some(Duration::from_millis(500)),
            ..Options::default()
        },
    )]);
    h.call();
    h.answer(
        "pbx.example.com",
        sip_dns::wire::A,
        a(&["198.51.100.41", "198.51.100.42"]),
    );
    let (first, to_first, _) = h.invites()[0].clone();
    h.advance(Duration::from_millis(499));
    assert!(h.invites().is_empty());
    h.advance(Duration::from_millis(1));
    let invites = h.invites();
    let (second, to_second, _) = invites[0].clone();
    assert_eq!(to_second.peer, "198.51.100.42:5080".parse().unwrap());
    assert!(h.gone().is_empty());

    h.callee_sends(&response(&first, "180 Ringing", "x1", ""), to_first);
    let sent = h.sent();
    let cancel = sent
        .iter()
        .find(|(text, ..)| text.starts_with("CANCEL "))
        .expect("CANCEL to the address let go");
    assert_eq!(cancel.1.peer, to_first.peer);
    assert_eq!(header(&cancel.0, "Via"), header(&first, "Via"));
    // Once only.
    h.callee_sends(&response(&first, "180 Ringing", "x1", ""), to_first);
    assert!(!h
        .sent()
        .iter()
        .any(|(text, ..)| text.starts_with("CANCEL ")));
    h.callee_sends(&response(&first, "200 OK", "x1", ANSWER), to_first);
    let sent = h.sent();
    assert!(sent
        .iter()
        .any(|(text, flow, _)| text.starts_with("ACK ") && flow.peer == to_first.peer));
    assert!(sent
        .iter()
        .any(|(text, flow, _)| text.starts_with("BYE ") && flow.peer == to_first.peer));
    // The callee goes on at the second address, whose time is its own.
    assert!(h.gone().is_empty());
    h.advance(Duration::from_millis(499));
    assert!(h.gone().is_empty());
    h.advance(Duration::from_millis(1));
    assert_eq!(h.gone(), [(Some(1), Some(Cause::NoAnswer))]);
    let _ = second;
}

/// A connection that fails moves the callee on at once.
#[test]
fn a_transport_failure_moves_on() {
    let mut h = Harness::new(vec![target("sip:desk@pbx.example.com:5080;transport=tcp")]);
    h.call();
    h.answer(
        "pbx.example.com",
        sip_dns::wire::A,
        a(&["198.51.100.41", "198.51.100.42"]),
    );
    let (_, to_first, _) = h.invites()[0].clone();
    assert_eq!(to_first.protocol, Protocol::Tcp);
    h.core
        .transport_failed(Protocol::Tcp, to_first.peer, h.now, &mut h.media);
    let invites = h.invites();
    assert_eq!(invites[0].1.peer, "198.51.100.42:5080".parse().unwrap());
    assert!(h.gone().is_empty());
}

/// A name DNS says has no address cannot be dialed: at once where that
/// is known when it is dialed, else when the answer comes; so too where
/// DNS cannot answer at all.
#[test]
fn a_name_without_an_address_cannot_be_dialed() {
    let mut h = Harness::new(vec![target("sip:desk@none.example.com:5080")]);
    h.names.answered(
        &key("none.example.com", sip_dns::wire::A),
        Outcome::Nothing { ttl: Some(60) },
        h.now,
    );
    h.call();
    assert!(h.invites().is_empty());
    assert_eq!(h.gone(), [(None, Some(Cause::Unreachable))]);

    let mut h = Harness::new(vec![target("sip:desk@none.example.com:5080")]);
    h.call();
    h.answer(
        "none.example.com",
        sip_dns::wire::A,
        Outcome::Nothing { ttl: Some(60) },
    );
    assert!(h.invites().is_empty());
    assert_eq!(h.gone(), [(Some(1), Some(Cause::Unreachable))]);

    let mut h = Harness::new(vec![target("sip:desk@down.example.com:5080")]);
    h.call();
    for key in h.names.take_asks() {
        h.names.failed(&key, h.now);
    }
    h.core.names_changed(h.now, &mut h.media);
    assert_eq!(h.gone(), [(Some(1), Some(Cause::Unreachable))]);
}

/// A callee whose DNS never answers is given up after `LOCATE_WITHIN`,
/// and the call goes on without it.
#[test]
fn a_name_dns_never_answers_is_given_up() {
    let mut h = Harness::new(vec![target("sip:desk@slow.example.com:5080")]);
    h.call();
    assert!(!h.names.take_asks().is_empty());
    h.advance(sip_server::LOCATE_WITHIN - Duration::from_millis(1));
    assert!(h.gone().is_empty());
    h.advance(Duration::from_secs(2));
    assert_eq!(h.gone(), [(Some(1), Some(Cause::Unreachable))]);
    assert!(h.invites().is_empty());
}

/// Over TLS, each message to a callee says what its certificate must
/// show: by default a name's domain (RFC 5922), or the domain the
/// target gives (`tls_domain`), or the check it sets; an address target
/// keeps the default unless it sets one.
#[test]
fn a_callee_over_tls_says_what_its_certificate_must_show() {
    let cases: [(Target, Option<Expect>); 5] = [
        (
            target("sips:desk@PBX.example.com:5061"),
            Some(Expect::Domain("pbx.example.com".into())),
        ),
        (
            Target {
                tls_domain: Some("edge.example.net".into()),
                ..target("sips:desk@pbx.example.com:5061")
            },
            Some(Expect::Domain("edge.example.net".into())),
        ),
        (
            Target::with(
                "sips:desk@pbx.example.com:5061",
                Options {
                    tls: Some(Check::Chain),
                    ..Options::default()
                },
            ),
            Some(Expect::Chain),
        ),
        (target("sips:desk@198.51.100.41"), None),
        (
            Target::with(
                "sips:desk@198.51.100.41",
                Options {
                    tls: Some(Check::Nothing),
                    ..Options::default()
                },
            ),
            Some(Expect::Nothing),
        ),
    ];
    for (target, expect) in cases {
        let mut h = Harness::new(vec![target.clone()]);
        h.names.answered(
            &key("pbx.example.com", sip_dns::wire::A),
            a(&["198.51.100.41"]),
            h.now,
        );
        h.call();
        let invites = h.invites();
        assert_eq!(invites.len(), 1, "{target:?}");
        assert_eq!(invites[0].1.protocol, Protocol::Tls);
        assert_eq!(invites[0].2, expect, "{target:?}");
    }
}

/// A name with addresses in both families is tried IPv6 first (RFC
/// 7984, RFC 6724), and a callee moved on to the other family is offered
/// again in it.
#[test]
fn a_name_in_both_families_is_offered_again_in_the_other() {
    let mut h = Harness::with(
        vec![target("sip:desk@pbx.example.com:5080")],
        Some(true),
        true,
    );
    h.names.answered(
        &key("pbx.example.com", sip_dns::wire::AAAA),
        Outcome::Records {
            ttl: 300,
            records: vec![Data::Aaaa("2001:db8::41".parse().unwrap())],
        },
        h.now,
    );
    h.names.answered(
        &key("pbx.example.com", sip_dns::wire::A),
        a(&["198.51.100.42"]),
        h.now,
    );
    h.call();
    let (first, to_first, _) = h.invites()[0].clone();
    assert_eq!(to_first.peer, "[2001:db8::41]:5080".parse().unwrap());
    assert!(first.contains("c=IN IP6 2001:db8::1\r\n"), "{first}");
    h.callee_sends(
        &response(&first, "503 Service Unavailable", "x1", ""),
        to_first,
    );
    let (second, to_second, _) = h.invites()[0].clone();
    assert_eq!(to_second.peer, "198.51.100.42:5080".parse().unwrap());
    assert!(second.contains("c=IN IP4 192.0.2.1\r\n"), "{second}");
    assert_eq!(header(&first, "Call-ID"), header(&second, "Call-ID"));
}

fn tcp(peer: SocketAddr, connection: u64) -> Flow {
    Flow {
        protocol: Protocol::Tcp,
        peer,
        connection,
    }
}

/// The caller's INVITE over TCP, through a proxy that record-routes.
fn invite_over_tcp(record_route: &str) -> String {
    format!(
        "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/TCP {CALLER};branch=z9hG4bKtcp\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: c2@test\r\nCSeq: 1 INVITE\r\nRecord-Route: {record_route}\r\n\
Contact: <sip:alice@phone.example.org;transport=tcp>\r\n\
Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{SDP}",
        SDP.len()
    )
}

/// A call over TCP through `record_route`, answered by its callee, and
/// then hung up by it: where our BYE to the caller goes.
fn bye_to_caller(
    h: &mut Harness,
    record_route: &str,
    before_bye: impl FnOnce(&mut Harness),
) -> Flow {
    let from = tcp(caller(), 17);
    h.core.receive_stream(
        invite_over_tcp(record_route).as_bytes(),
        from,
        h.now,
        &mut h.media,
    );
    let (invite, to_callee, _) = h.invites()[0].clone();
    h.callee_sends(&response(&invite, "200 OK", "b1", ANSWER), to_callee);
    let ok = h
        .sent()
        .into_iter()
        .find(|(text, ..)| text.starts_with("SIP/2.0 200 OK"))
        .expect("200 to the caller")
        .0;
    let ack = format!(
        "ACK sip:telesto@192.0.2.1:5070;transport=tcp SIP/2.0\r\nVia: SIP/2.0/TCP {CALLER};branch=z9hG4bKack\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: {}\r\nCall-ID: c2@test\r\n\
CSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n",
        header(&ok, "To")
    );
    h.core
        .receive_stream(ack.as_bytes(), from, h.now, &mut h.media);
    before_bye(h);
    let bye = format!(
        "BYE sip:telesto@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {to};branch=z9hG4bKbye\r\n\
Max-Forwards: 70\r\nFrom: {}\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n",
        header(&invite, "To").to_owned() + ";tag=b1",
        header(&invite, "From"),
        header(&invite, "Call-ID"),
        to = to_callee.peer,
    );
    h.core
        .receive(bye.as_bytes(), to_callee.peer, h.now, &mut h.media);
    h.sent()
        .into_iter()
        .find(|(text, ..)| text.starts_with("BYE "))
        .expect("BYE to the caller")
        .1
}

/// A dialog taken over a stream: our later requests go on its
/// connection, and where it goes once that is gone is its top
/// Record-Route (RFC 3261 12.2.1.1); with names in looked up, where that
/// name leads, now or once DNS answers. Without, an address only.
#[test]
fn a_dialog_over_a_stream_goes_where_its_record_route_leads() {
    let proxy = "<sip:proxy.example.com;transport=tcp;lr>";
    let srv_name = "_sip._tcp.proxy.example.com";
    // Known when the call comes.
    let mut h = Harness::names_in(vec![target("sip:desk@198.51.100.41:5080")], true);
    h.names.answered(
        &key(srv_name, sip_dns::wire::SRV),
        srv(&[(10, 5070, "p1.example.com")]),
        h.now,
    );
    h.names.answered(
        &key("p1.example.com", sip_dns::wire::A),
        a(&["198.51.100.50"]),
        h.now,
    );
    let flow = bye_to_caller(&mut h, proxy, |_| {});
    assert_eq!(flow.protocol, Protocol::Tcp);
    assert_eq!(flow.connection, 17, "its connection while it lives");
    assert_eq!(flow.peer, "198.51.100.50:5070".parse().unwrap());

    // Known only later.
    let mut h = Harness::names_in(vec![target("sip:desk@198.51.100.41:5080")], true);
    let flow = bye_to_caller(&mut h, proxy, |h| {
        assert!(h
            .names
            .take_asks()
            .contains(&key(srv_name, sip_dns::wire::SRV)));
        h.answer(
            srv_name,
            sip_dns::wire::SRV,
            srv(&[(10, 5070, "p1.example.com")]),
        );
        h.answer("p1.example.com", sip_dns::wire::A, a(&["198.51.100.51"]));
    });
    assert_eq!(flow.peer, "198.51.100.51:5070".parse().unwrap());

    // Names in not looked up: as it came, and nothing asked.
    let mut h = Harness::names_in(vec![target("sip:desk@198.51.100.41:5080")], false);
    let flow = bye_to_caller(&mut h, proxy, |_| {});
    assert_eq!(flow.peer, caller());
    assert!(h.names.take_asks().is_empty());
    // A Record-Route with an address comes before the Contact.
    let mut h = Harness::names_in(vec![target("sip:desk@198.51.100.41:5080")], false);
    let flow = bye_to_caller(&mut h, "<sip:198.51.100.52:5072;transport=tcp;lr>", |_| {});
    assert_eq!(flow.peer, "198.51.100.52:5072".parse().unwrap());
}

/// A response over a stream whose connection is gone goes to the
/// address it came from, at its Via's port; where that fails too, and
/// its Via names a host, where that name leads (RFC 3263 5).
#[test]
fn a_response_that_cannot_reach_its_sender_goes_where_its_via_leads() {
    let options = |via: &str| {
        format!(
            "OPTIONS sip:192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/TCP {via};branch=z9hG4bKo1\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=o1\r\nTo: <sip:192.0.2.1>\r\n\
Call-ID: o1@test\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
        )
    };
    for on in [true, false] {
        let mut h = Harness::names_in(Vec::new(), on);
        h.names.answered(
            &key("_sip._tcp.phone.example.org", sip_dns::wire::SRV),
            srv(&[(10, 5062, "ph.example.org")]),
            h.now,
        );
        h.names.answered(
            &key("ph.example.org", sip_dns::wire::A),
            a(&["192.0.2.77"]),
            h.now,
        );
        h.core.receive_stream(
            options("phone.example.org").as_bytes(),
            tcp(caller(), 17),
            h.now,
            &mut h.media,
        );
        let sent = h.sent();
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(sent[0].1.peer, "192.0.2.10:5060".parse().unwrap());
        h.core.transport_failed(
            Protocol::Tcp,
            "192.0.2.10:5060".parse().unwrap(),
            h.now,
            &mut h.media,
        );
        let sent = h.sent();
        if on {
            assert_eq!(sent.len(), 1, "{sent:?}");
            assert!(sent[0].0.starts_with("SIP/2.0 200"));
            assert_eq!(sent[0].1.protocol, Protocol::Tcp);
            assert_eq!(sent[0].1.peer, "192.0.2.77:5062".parse().unwrap());
            // That failing too, there is no other.
            h.core.transport_failed(
                Protocol::Tcp,
                "192.0.2.77:5062".parse().unwrap(),
                h.now,
                &mut h.media,
            );
            assert!(h.sent().is_empty());
        } else {
            assert!(sent.is_empty(), "{sent:?}");
        }
    }
    // A Via with an address has nothing to look up.
    let mut h = Harness::names_in(Vec::new(), true);
    h.core.receive_stream(
        options("192.0.2.10:5060").as_bytes(),
        tcp(caller(), 17),
        h.now,
        &mut h.media,
    );
    h.sent();
    h.core.transport_failed(
        Protocol::Tcp,
        "192.0.2.10:5060".parse().unwrap(),
        h.now,
        &mut h.media,
    );
    assert!(h.sent().is_empty());
    assert!(h.names.take_asks().is_empty());
}
