//! The core over TCP and TLS flows, in process: framing, keepalives,
//! what goes back on which connection, and what a stream changes in Via,
//! Contact and the timers. Real connections are in `net.rs`.

use session::{Endpoint, Family, Media, MediaError};
use signal::{Actions, Cause, Kind, Module, Options, Signal, Target, Verdict};
use sip_server::{Calling, Config, Core, Flow, Holding, Protocol, Taken, Transport};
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

/// What the core sent, and the addresses whose connections do not open.
#[derive(Default)]
struct Capture(Vec<(String, Flow)>, Vec<SocketAddr>);

impl Transport for Capture {
    fn send(&mut self, bytes: &[u8], to: Flow) {
        self.0
            .push((String::from_utf8_lossy(bytes).into_owned(), to));
    }

    fn ready(&self, to: Flow) -> bool {
        !self.1.contains(&to.peer)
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

fn invite(via: &str) -> String {
    format!(
        "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/{via} {CALLER};branch=z9hG4bKinv\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: c1@test\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{CALLER};transport=tcp>\r\n\
Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{SDP}",
        SDP.len()
    )
}

fn options(branch: &str) -> String {
    format!(
        "OPTIONS sip:192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/TCP {CALLER};branch=z9hG4bK{branch}\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=o1\r\nTo: <sip:192.0.2.1>\r\n\
Call-ID: o-{branch}@test\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
    )
}

fn response(request: &str, status: &str, tag: &str, body: &str) -> String {
    let mut text = format!("SIP/2.0 {status}\r\n");
    for name in ["Via", "From", "Call-ID", "CSeq"] {
        text.push_str(&format!("{name}: {}\r\n", header(request, name)));
    }
    text.push_str(&format!("To: {};tag={tag}\r\n", header(request, "To")));
    text.push_str(&format!("Contact: <sip:peer@{CALLEE};transport=tcp>\r\n"));
    if !body.is_empty() {
        text.push_str("Content-Type: application/sdp\r\n");
    }
    text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    text
}

struct Harness {
    core: Core<Capture>,
    media: FakeMedia,
    now: Instant,
}

impl Harness {
    fn new(route_protocol: Protocol) -> Self {
        Self::with_session_timers(route_protocol, None)
    }

    fn with_session_timers(
        route_protocol: Protocol,
        session_timers: Option<sip_server::SessionTimers>,
    ) -> Self {
        Self::with_modules(
            route_protocol,
            session_timers,
            Calling::default(),
            Vec::new(),
        )
    }

    fn with_modules(
        route_protocol: Protocol,
        session_timers: Option<sip_server::SessionTimers>,
        calling: Calling,
        modules: Vec<Box<dyn Module>>,
    ) -> Self {
        let now = Instant::now();
        Self {
            core: Core::with_modules(
                Config {
                    port: 5060,
                    advertise_v4: Some("192.0.2.1".parse().unwrap()),
                    advertise_v6: None,
                    route: callee(),
                    route_protocol,
                    tcp_port: 5070,
                    tls_port: 5071,
                    timers: Default::default(),
                    session_timers,
                    timer_c: sip_server::TIMER_C,
                    core: 0,
                    signals: Default::default(),
                    admission: Default::default(),
                    calling,
                },
                Capture::default(),
                now,
                modules,
            ),
            media: FakeMedia::default(),
            now,
        }
    }

    fn stream(&mut self, bytes: &[u8], from: Flow) -> Taken {
        self.core
            .receive_stream(bytes, from, self.now, &mut self.media)
    }

    fn sent(&mut self) -> Vec<(String, Flow)> {
        std::mem::take(&mut self.core.transport().0)
    }

    fn advance(&mut self, by: Duration) {
        let end = self.now + by;
        while let Some(due) = self.core.next_timer().filter(|due| *due <= end) {
            self.now = due.max(self.now);
            self.core.timers(self.now, &mut self.media);
        }
        self.now = end;
    }
}

fn tcp(peer: SocketAddr, connection: u64) -> Flow {
    Flow {
        protocol: Protocol::Tcp,
        peer,
        connection,
    }
}

/// A call over TCP both ways: every answer to the caller goes back on the
/// connection its INVITE came on, and our INVITE to the route goes over
/// TCP, saying so in its Via, Request-URI and Contact, with our TCP port.
#[test]
fn a_call_over_tcp_answers_on_its_connection_and_dials_over_tcp() {
    let mut h = Harness::new(Protocol::Tcp);
    let from_caller = tcp(caller(), 17);
    let invite = invite("TCP");
    assert_eq!(
        h.stream(invite.as_bytes(), from_caller),
        Taken::Bytes(invite.len())
    );
    let sent = h.sent();
    let (ours, to) = sent
        .iter()
        .find(|(text, _)| text.starts_with("INVITE "))
        .expect("our INVITE")
        .clone();
    assert_eq!(to, tcp(callee(), 0));
    assert!(
        ours.starts_with("INVITE sip:4100@198.51.100.20:5060;transport=tcp SIP/2.0\r\n"),
        "{ours}"
    );
    assert!(header(&ours, "Via").starts_with("SIP/2.0/TCP 192.0.2.1:5070;branch="));
    assert_eq!(
        header(&ours, "Contact"),
        "<sip:telesto@192.0.2.1:5070;transport=tcp>"
    );
    for (text, to) in &sent {
        if text.starts_with("SIP/2.0 ") {
            assert_eq!(*to, from_caller, "{text}");
        }
    }

    // The callee answers on the connection we opened.
    let from_callee = tcp(callee(), 18);
    let ok = response(&ours, "200 OK", "b1", SDP);
    assert_eq!(h.stream(ok.as_bytes(), from_callee), Taken::Bytes(ok.len()));
    let sent = h.sent();
    let (ack, to) = sent
        .iter()
        .find(|(text, _)| text.starts_with("ACK "))
        .expect("our ACK");
    assert_eq!(to.protocol, Protocol::Tcp);
    assert_eq!(to.peer, callee());
    assert!(header(ack, "Via").starts_with("SIP/2.0/TCP "));
    let (ok, to) = sent
        .iter()
        .find(|(text, _)| text.starts_with("SIP/2.0 200"))
        .expect("our 200");
    assert_eq!(*to, from_caller);
    assert_eq!(
        header(ok, "Contact"),
        "<sip:telesto@192.0.2.1:5070;transport=tcp>"
    );
}

/// The caller over TCP, the route over UDP: each side keeps its own.
#[test]
fn a_call_from_tcp_to_udp_keeps_each_side_s_protocol() {
    let mut h = Harness::new(Protocol::Udp);
    h.stream(invite("TCP").as_bytes(), tcp(caller(), 17));
    let sent = h.sent();
    let (ours, to) = sent
        .iter()
        .find(|(text, _)| text.starts_with("INVITE "))
        .unwrap();
    assert_eq!(*to, Flow::udp(callee()));
    assert!(header(ours, "Via").starts_with("SIP/2.0/UDP 192.0.2.1:5060;"));
    assert!(ours.starts_with("INVITE sip:4100@198.51.100.20:5060 SIP/2.0"));
    assert!(sent
        .iter()
        .any(|(text, to)| text.starts_with("SIP/2.0 100") && *to == tcp(caller(), 17)));
}

/// TLS: our TLS port and `transport=tls`.
#[test]
fn a_tls_route_says_tls_and_our_tls_port() {
    let mut h = Harness::new(Protocol::Tls);
    let flow = Flow {
        protocol: Protocol::Tls,
        peer: caller(),
        connection: 20,
    };
    h.stream(invite("TLS").as_bytes(), flow);
    let sent = h.sent();
    let (ours, to) = sent
        .iter()
        .find(|(text, _)| text.starts_with("INVITE "))
        .unwrap();
    assert_eq!(to.protocol, Protocol::Tls);
    assert!(header(ours, "Via").starts_with("SIP/2.0/TLS 192.0.2.1:5071;"));
    assert!(ours.starts_with("INVITE sip:4100@198.51.100.20:5060;transport=tls SIP/2.0"));
    assert_eq!(
        header(ours, "Contact"),
        "<sip:telesto@192.0.2.1:5071;transport=tls>"
    );
}

/// A stream retransmits for us (RFC 3261 17.1.1.2): our INVITE goes once,
/// where over UDP Timer A repeats it.
#[test]
fn nothing_is_retransmitted_on_a_stream() {
    for (protocol, expected) in [(Protocol::Tcp, 1), (Protocol::Udp, 4)] {
        let mut h = Harness::new(protocol);
        h.stream(invite("TCP").as_bytes(), tcp(caller(), 17));
        h.advance(Duration::from_millis(3_600));
        let invites = h
            .sent()
            .iter()
            .filter(|(text, _)| text.starts_with("INVITE "))
            .count();
        assert_eq!(invites, expected, "{protocol:?}");
    }
}

/// Messages arrive one after another and in pieces; each is taken whole,
/// and a piece waits for the rest.
#[test]
fn messages_are_taken_whole_from_a_stream() {
    let mut h = Harness::new(Protocol::Tcp);
    let flow = tcp(caller(), 17);
    let first = options("o1");
    let second = options("o2");
    let mut bytes = first.clone().into_bytes();
    bytes.extend_from_slice(&second.as_bytes()[..40]);
    assert_eq!(h.stream(&bytes, flow), Taken::Bytes(first.len()));
    assert_eq!(h.stream(&bytes[first.len()..], flow), Taken::Incomplete);
    assert_eq!(
        h.stream(second.as_bytes(), flow),
        Taken::Bytes(second.len())
    );
    let answers: Vec<_> = h
        .sent()
        .into_iter()
        .filter(|(text, to)| text.starts_with("SIP/2.0 200") && *to == flow)
        .collect();
    assert_eq!(answers.len(), 2);
}

/// RFC 5626 4.4.1: a double CRLF gets one CRLF back on the same flow; a
/// single CRLF is taken and answered with nothing.
#[test]
fn a_keepalive_ping_gets_a_pong() {
    let mut h = Harness::new(Protocol::Tcp);
    let flow = tcp(caller(), 17);
    assert_eq!(h.stream(b"\r\n\r\n", flow), Taken::Bytes(4));
    assert_eq!(h.sent(), vec![("\r\n".to_owned(), flow)]);
    assert_eq!(h.stream(b"\r\n", flow), Taken::Bytes(2));
    assert!(h.sent().is_empty());
}

/// No Content-Length on a stream: where the next message starts is not
/// known, so the stream closes.
#[test]
fn a_message_without_content_length_closes_the_stream() {
    let mut h = Harness::new(Protocol::Tcp);
    let text = options("o1").replace("Content-Length: 0\r\n", "");
    assert_eq!(h.stream(text.as_bytes(), tcp(caller(), 17)), Taken::Close);
}

/// A bad header in a message whose length is known: 400 for it, and the
/// stream goes on.
#[test]
fn a_bad_message_with_a_length_gets_400_and_the_stream_goes_on() {
    let mut h = Harness::new(Protocol::Tcp);
    let flow = tcp(caller(), 17);
    let bad = options("o1").replace("CSeq: 1 OPTIONS", "CSeq: broken");
    let good = options("o2");
    let mut bytes = bad.clone().into_bytes();
    bytes.extend_from_slice(good.as_bytes());
    assert_eq!(h.stream(&bytes, flow), Taken::Bytes(bad.len()));
    let sent = h.sent();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].0.starts_with("SIP/2.0 400"), "{}", sent[0].0);
    assert_eq!(sent[0].1, flow);
    assert_eq!(
        h.stream(&bytes[bad.len()..], flow),
        Taken::Bytes(good.len())
    );
    assert!(h.sent()[0].0.starts_with("SIP/2.0 200"));
}

/// A refusal from the route over TCP reaches the caller, and is
/// acknowledged: on a stream the INVITE's transaction ends with a zero
/// Timer D (RFC 3261 17.1.1.2), after the refusal has been handled.
#[test]
fn a_refusal_over_tcp_reaches_the_caller_and_is_acknowledged() {
    let mut h = Harness::new(Protocol::Tcp);
    let from_caller = tcp(caller(), 17);
    h.stream(invite("TCP").as_bytes(), from_caller);
    let ours = h
        .sent()
        .into_iter()
        .find(|(text, _)| text.starts_with("INVITE "))
        .unwrap()
        .0;
    let busy = response(&ours, "486 Busy Here", "b1", "");
    h.stream(busy.as_bytes(), tcp(callee(), 18));
    h.advance(Duration::from_millis(20));
    let sent = h.sent();
    assert!(
        sent.iter()
            .any(|(text, to)| text.starts_with("ACK ") && to.peer == callee()),
        "no ACK for the 486: {sent:?}"
    );
    assert!(
        sent.iter()
            .any(|(text, to)| text.starts_with("SIP/2.0 486") && *to == from_caller),
        "the caller heard nothing: {sent:?}"
    );
    assert_eq!(h.core.calls(), 0);
}

/// Found by the stream fuzzer: a callee over TCP rings, then answers
/// nothing more. The call gives up after Timer C, as over UDP, and holds
/// nothing afterwards: not the callee's early dialog either.
#[test]
fn a_callee_that_rings_then_falls_silent_over_tcp_leaves_nothing() {
    let mut h = Harness::new(Protocol::Tcp);
    h.stream(invite("TCP").as_bytes(), tcp(caller(), 17));
    let ours = h
        .sent()
        .into_iter()
        .find(|(text, _)| text.starts_with("INVITE "))
        .unwrap()
        .0;
    let ringing = response(&ours, "180 Ringing", "b1", "");
    h.stream(ringing.as_bytes(), tcp(callee(), 18));
    h.advance(Duration::from_secs(3_600));
    assert_eq!(h.core.held(), Holding::default());
}

/// Replays a finding of the `stream` fuzz target (`./run fuzz stream`) on
/// a core set up as that target's, printing what goes in and out:
/// `FUZZ_CASE=<file> cargo test -p sip-server --test streams
/// replay_stream_fuzz_case -- --ignored --nocapture`.
#[test]
#[ignore]
fn replay_stream_fuzz_case() {
    let path = std::env::var("FUZZ_CASE").expect("FUZZ_CASE=<file>");
    let data = std::fs::read(path).unwrap();
    let mut h = Harness::with_session_timers(Protocol::Tcp, Some(Default::default()));
    h.core.reseed(1);
    let peers = [
        SocketAddr::from(([192, 0, 2, 10], 40_000)),
        SocketAddr::from(([198, 51, 100, 20], 5060)),
    ];
    let mut streams: [Vec<u8>; 2] = Default::default();
    let mut connections = [1u64, 2];
    let mut rest = &data[..];
    while !rest.is_empty() {
        let end = rest
            .windows(3)
            .position(|w| w == b"\0\0\0")
            .unwrap_or(rest.len());
        let (chunk, after) = rest.split_at(end);
        rest = after.get(3..).unwrap_or_default();
        let Some((&head, bytes)) = chunk.split_first() else {
            continue;
        };
        h.advance(Duration::from_secs(u64::from(head >> 1)));
        let side = usize::from(head & 1);
        if bytes.is_empty() {
            println!("<<< transport to {} failed", peers[side]);
            h.core
                .transport_failed(Protocol::Tcp, peers[side], h.now, &mut h.media);
            continue;
        }
        streams[side].extend_from_slice(bytes);
        let flow = Flow {
            protocol: Protocol::Tcp,
            peer: peers[side],
            connection: connections[side],
        };
        let mut taken = 0;
        while taken < streams[side].len() {
            let outcome = h.stream(&streams[side][taken..], flow);
            println!("<<< on {flow:?}: {outcome:?}");
            match outcome {
                Taken::Bytes(count) => {
                    println!(
                        "{}",
                        String::from_utf8_lossy(&streams[side][taken..taken + count])
                    );
                    taken += count;
                }
                Taken::Incomplete => break,
                Taken::Close => {
                    taken = streams[side].len();
                    connections[side] += 2;
                }
            }
        }
        streams[side].drain(..taken);
        for (text, to) in h.sent() {
            println!(">>> to {to:?}:\n{text}");
        }
        println!("held {:?}", h.core.held());
    }
    h.advance(Duration::from_secs(3_600));
    for (text, to) in h.sent() {
        println!(
            ">>> later to {:?}: {}",
            to.peer,
            text.lines().next().unwrap_or("")
        );
    }
    println!("held at the end {:?}", h.core.held());
}

/// A request on a stream whose Via names another port than the one
/// it came from (a peer's own connections come from any port): every
/// answer goes on its connection, with the Via's address beside it, for
/// when that connection has closed (RFC 3261 18.2.2).
#[test]
fn answers_on_a_stream_carry_the_via_port_for_when_the_connection_closes() {
    let mut h = Harness::new(Protocol::Tcp);
    let from = tcp("192.0.2.10:40999".parse().unwrap(), 17);
    let invite = invite("TCP");
    h.stream(invite.as_bytes(), from);
    let answers: Vec<Flow> = h
        .sent()
        .into_iter()
        .filter(|(text, _)| text.starts_with("SIP/2.0 "))
        .map(|(_, to)| to)
        .collect();
    assert!(!answers.is_empty());
    for to in answers {
        // The INVITE's Via says 192.0.2.10:40001.
        assert_eq!(to, tcp(caller(), 17));
    }
    // No port in the Via: the protocol's own, 5061 for TLS.
    let mut h = Harness::new(Protocol::Tls);
    let flow = Flow {
        protocol: Protocol::Tls,
        peer: "192.0.2.10:40999".parse().unwrap(),
        connection: 20,
    };
    let text = options("o1").replace(&format!("TCP {CALLER}"), "TLS 192.0.2.10");
    h.stream(text.as_bytes(), flow);
    let sent = h.sent();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].1.peer, "192.0.2.10:5061".parse().unwrap());
    assert_eq!(sent[0].1.connection, 20);
}

/// Our requests in a call to a peer that connected to us go on its
/// connection, with its Contact's address beside it, for when that
/// connection has closed.
#[test]
fn requests_to_a_caller_on_a_stream_carry_its_contact_address() {
    let mut h = Harness::new(Protocol::Tcp);
    let from = tcp("192.0.2.10:40999".parse().unwrap(), 17);
    let invite = invite("TCP").replace(
        &format!("Contact: <sip:alice@{CALLER};transport=tcp>"),
        "Contact: <sip:alice@192.0.2.10:5080;transport=tcp>",
    );
    h.stream(invite.as_bytes(), from);
    let ours = h
        .sent()
        .into_iter()
        .find(|(text, _)| text.starts_with("INVITE "))
        .unwrap()
        .0;
    let ok = response(&ours, "200 OK", "b1", SDP);
    h.stream(ok.as_bytes(), tcp(callee(), 18));
    let our_ok = h
        .sent()
        .into_iter()
        .find(|(text, _)| text.starts_with("SIP/2.0 200"))
        .unwrap()
        .0;
    let to_header = header(&our_ok, "To").to_owned();
    let ack = format!(
        "ACK sip:telesto@192.0.2.1:5070;transport=tcp SIP/2.0\r\nVia: SIP/2.0/TCP {CALLER};branch=z9hG4bKack\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: {to_header}\r\nCall-ID: c1@test\r\n\
CSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n"
    );
    h.stream(ack.as_bytes(), from);
    // The callee hangs up: our BYE to the caller.
    let bye = format!(
        "BYE sip:telesto@192.0.2.1:5070;transport=tcp SIP/2.0\r\nVia: SIP/2.0/TCP {CALLEE};branch=z9hG4bKbye\r\n\
Max-Forwards: 70\r\nFrom: {}\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n",
        header(&ok, "To"),
        header(&ours, "From"),
        header(&ours, "Call-ID"),
    );
    h.stream(bye.as_bytes(), tcp(callee(), 18));
    let sent = h.sent();
    let (_, to) = sent
        .iter()
        .find(|(text, _)| text.starts_with("BYE "))
        .unwrap_or_else(|| panic!("no BYE to the caller: {sent:?}"));
    assert_eq!(*to, tcp("192.0.2.10:5080".parse().unwrap(), 17));
}

/// Our INVITE to the route could not be delivered. The caller gets
/// 503 with no Retry-After at once, as for a far side's 503 (RFC 3261
/// 16.9), not 480 after Timer B; and nothing stays.
#[test]
fn a_route_that_cannot_be_reached_fails_the_call_at_once() {
    let mut h = Harness::new(Protocol::Tcp);
    let from = tcp(caller(), 17);
    h.stream(invite("TCP").as_bytes(), from);
    h.sent();
    h.core
        .transport_failed(Protocol::Tcp, callee(), h.now, &mut h.media);
    let sent = h.sent();
    let (busy, to) = sent
        .iter()
        .find(|(text, _)| text.starts_with("SIP/2.0 503"))
        .unwrap_or_else(|| panic!("no 503 to the caller: {sent:?}"));
    assert_eq!(*to, from);
    assert!(!busy.contains("Retry-After"), "{busy}");
    assert_eq!(h.core.stats().transport_failures, 1);
    h.advance(Duration::from_secs(3_600));
    assert_eq!(h.core.held(), Holding::default());
}

/// A failure on another peer, or on UDP, touches nothing.
#[test]
fn a_transport_failure_elsewhere_touches_nothing() {
    let mut h = Harness::new(Protocol::Tcp);
    h.stream(invite("TCP").as_bytes(), tcp(caller(), 17));
    h.sent();
    let other: SocketAddr = "198.51.100.21:5060".parse().unwrap();
    h.core
        .transport_failed(Protocol::Tcp, other, h.now, &mut h.media);
    h.core
        .transport_failed(Protocol::Udp, callee(), h.now, &mut h.media);
    h.core
        .transport_failed(Protocol::Tls, callee(), h.now, &mut h.media);
    assert!(h.sent().is_empty());
    assert_eq!(h.core.calls(), 1);
    assert_eq!(h.core.stats().transport_failures, 0);
}

/// SR-6: a transport failure fails what has had no response. A callee
/// that already answered 180 was reached; its call goes on ringing.
#[test]
fn a_transport_failure_leaves_a_call_that_already_rings() {
    let mut h = Harness::new(Protocol::Tcp);
    let from = tcp(caller(), 17);
    h.stream(invite("TCP").as_bytes(), from);
    let sent = h.sent();
    let (ours, to) = sent
        .iter()
        .find(|(text, _)| text.starts_with("INVITE "))
        .expect("our INVITE")
        .clone();
    let ringing = response(&ours, "180 Ringing", "b1", "");
    h.stream(ringing.as_bytes(), tcp(to.peer, 18));
    h.sent();
    h.core
        .transport_failed(Protocol::Tcp, callee(), h.now, &mut h.media);
    let sent = h.sent();
    assert!(sent.is_empty(), "{sent:?}");
    assert_eq!(h.core.calls(), 1);
    assert_eq!(h.core.stats().transport_failures, 0);
    // The callee answers on a new connection, and the call is up.
    let ok = response(&ours, "200 OK", "b1", SDP);
    h.stream(ok.as_bytes(), tcp(to.peer, 19));
    let sent = h.sent();
    assert!(
        sent.iter()
            .any(|(text, to)| text.starts_with("SIP/2.0 200") && *to == from),
        "{sent:?}"
    );
}

/// A module that sends every new call to its targets, and notes the
/// callees' end as the modules are told of it.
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

/// A call over TCP that a module sends to `targets`, with the node's
/// `calling`; connections to `unopened` do not open. The INVITEs to the
/// targets, as sent.
fn dialed(
    targets: Vec<Target>,
    calling: Calling,
    unopened: &[&str],
) -> (Harness, Gone, Vec<(String, Flow)>) {
    let gone = Gone::default();
    let module = Dialer {
        targets,
        gone: gone.clone(),
    };
    let mut h = Harness::with_modules(Protocol::Udp, None, calling, vec![Box::new(module)]);
    h.core.transport().1 = unopened.iter().map(|at| at.parse().unwrap()).collect();
    h.stream(invite("TCP").as_bytes(), tcp(caller(), 17));
    let invites = h
        .sent()
        .into_iter()
        .filter(|(text, _)| text.starts_with("INVITE "))
        .collect();
    (h, gone, invites)
}

fn ms(ms: u64) -> Option<Duration> {
    Some(Duration::from_millis(ms))
}

/// A target's transport is honoured: `;transport=tcp` and `tls` go over
/// those, to 5060 and 5061 where no port is given, and say so in the
/// Request-URI, Via and Contact with our port for it; a target with
/// another transport cannot be dialed and is left out.
#[test]
fn a_targets_transport_is_honoured() {
    let (_, gone, invites) = dialed(
        vec![
            "sip:desk@198.51.100.30:5070;transport=tcp".into(),
            "sip:unit@198.51.100.31;transport=TLS".into(),
            "sip:spare@198.51.100.32;transport=udp".into(),
            "sip:plain@198.51.100.33".into(),
            "sip:odd@198.51.100.34;transport=sctp".into(),
        ],
        Calling::default(),
        &[],
    );
    let flows: Vec<(Protocol, String)> = invites
        .iter()
        .map(|(_, flow)| (flow.protocol, flow.peer.to_string()))
        .collect();
    assert_eq!(
        flows,
        [
            (Protocol::Tcp, "198.51.100.30:5070".into()),
            (Protocol::Tls, "198.51.100.31:5061".into()),
            (Protocol::Udp, "198.51.100.32:5060".into()),
            (Protocol::Udp, "198.51.100.33:5060".into()),
        ]
    );
    let (tcp, tls, udp) = (&invites[0].0, &invites[1].0, &invites[2].0);
    assert!(
        tcp.starts_with("INVITE sip:desk@198.51.100.30:5070;transport=tcp SIP/2.0"),
        "{tcp}"
    );
    assert!(header(tcp, "Via").starts_with("SIP/2.0/TCP 192.0.2.1:5070;"));
    assert!(header(tcp, "Contact").contains(";transport=tcp"));
    assert!(
        tls.starts_with("INVITE sip:unit@198.51.100.31:5061;transport=tls SIP/2.0"),
        "{tls}"
    );
    assert!(header(tls, "Via").starts_with("SIP/2.0/TLS 192.0.2.1:5071;"));
    assert!(
        udp.starts_with("INVITE sip:spare@198.51.100.32:5060 SIP/2.0"),
        "{udp}"
    );
    assert!(gone.borrow().is_empty());
}

/// A `sips:` target goes over TLS, to 5061 where no port is given, and
/// `;transport=tcp` says the same (RFC 3261 26.2.2); our INVITE keeps
/// `sips:` and gives a `sips:` Contact, with no transport (RFC 3261
/// 8.1.1.8, RFC 5630 5.1.1). UDP is no transport for SIPS: such a
/// target cannot be dialed. In the dialog it makes, our Contact stays
/// `sips:` (12.2.1.1).
#[test]
fn a_sips_target_goes_over_tls_and_says_sips() {
    let (mut h, gone, invites) = dialed(
        vec![
            "sips:unit@198.51.100.31".into(),
            "sips:desk@198.51.100.30:5070;transport=tcp".into(),
            "sips:old@198.51.100.32;transport=tls".into(),
            "sips:spare@198.51.100.33;transport=udp".into(),
        ],
        Calling::default(),
        &[],
    );
    let flows: Vec<(Protocol, String)> = invites
        .iter()
        .map(|(_, flow)| (flow.protocol, flow.peer.to_string()))
        .collect();
    assert_eq!(
        flows,
        [
            (Protocol::Tls, "198.51.100.31:5061".into()),
            (Protocol::Tls, "198.51.100.30:5070".into()),
            (Protocol::Tls, "198.51.100.32:5061".into()),
        ]
    );
    for ((invite, _), uri) in invites.iter().zip([
        "sips:unit@198.51.100.31:5061",
        "sips:desk@198.51.100.30:5070",
        "sips:old@198.51.100.32:5061",
    ]) {
        assert!(
            invite.starts_with(&format!("INVITE {uri} SIP/2.0\r\n")),
            "{invite}"
        );
        assert_eq!(header(invite, "To"), format!("<{uri}>"));
        assert!(header(invite, "Via").starts_with("SIP/2.0/TLS 192.0.2.1:5071;"));
        assert_eq!(header(invite, "Contact"), "<sips:telesto@192.0.2.1:5071>");
    }
    assert!(gone.borrow().is_empty());

    // The first answers; in its dialog, our answer to its re-INVITE gives
    // the same Contact.
    let (invite, to) = &invites[0];
    let flow = Flow {
        protocol: Protocol::Tls,
        peer: to.peer,
        connection: 21,
    };
    h.stream(response(invite, "200 OK", "b1", SDP).as_bytes(), flow);
    h.sent();
    let reinvite = format!(
        "INVITE sips:telesto@192.0.2.1:5071 SIP/2.0\r\nVia: SIP/2.0/TLS {};branch=z9hG4bKre\r\n\
Max-Forwards: 70\r\nFrom: {};tag=b1\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: 7 INVITE\r\n\
Contact: <sips:unit@198.51.100.31:5061>\r\nContent-Type: application/sdp\r\n\
Content-Length: {}\r\n\r\n{SDP}",
        to.peer,
        header(invite, "To"),
        header(invite, "From"),
        header(invite, "Call-ID"),
        SDP.len()
    );
    h.stream(reinvite.as_bytes(), flow);
    let sent = h.sent();
    let (ok, _) = sent
        .iter()
        .find(|(text, to)| text.starts_with("SIP/2.0 200") && *to == flow)
        .expect("our 200 to the re-INVITE");
    assert_eq!(header(ok, "Contact"), "<sips:telesto@192.0.2.1:5071>");
}

/// A module that notes, for each call that starts, whether it came
/// securely (`Signal::secure`).
struct Notes(Rc<RefCell<Vec<bool>>>);

impl Module for Notes {
    fn kinds(&self) -> &[Kind] {
        &[Kind::CallStarted]
    }

    fn signal(&mut self, signal: &Signal<'_>, _: &mut Actions) -> Verdict {
        self.0.borrow_mut().push(signal.secure);
        Verdict::NotMine
    }
}

/// The caller's ACK for our 200 to its INVITE, over `via`.
fn caller_ack(our_ok: &str, via: &str) -> String {
    format!(
        "ACK sip:telesto@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/{via} {CALLER};branch=z9hG4bKack\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: {}\r\nCall-ID: c1@test\r\n\
CSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n",
        header(our_ok, "To")
    )
}

/// The caller's INVITE with another Request-URI, Via and Contact.
fn invite_with(uri: &str, via: &str, contact: &str) -> String {
    invite(via)
        .replacen("INVITE sip:4100@192.0.2.1 ", &format!("INVITE {uri} "), 1)
        .replacen(
            &format!("Contact: <sip:alice@{CALLER};transport=tcp>"),
            &format!("Contact: <{contact}>"),
            1,
        )
}

/// A call to a `sips:` URI over TLS: our responses to it give a `sips:`
/// Contact (RFC 3261 12.1.1), as do our requests in its dialog, a
/// session refresh among them (12.2.1.1); it is secure, and the modules
/// are told. A `sip:` URI with a `sips:` Contact gets a `sips:` Contact
/// too, but is not secure.
#[test]
fn a_sips_call_is_answered_with_a_sips_contact_and_is_secure() {
    for (uri, contact, secure) in [
        ("sips:4100@192.0.2.1", "sips:alice@192.0.2.10:40001", true),
        ("sip:4100@192.0.2.1", "sips:alice@192.0.2.10:40001", false),
    ] {
        let notes = Rc::new(RefCell::new(Vec::new()));
        let mut h = Harness::with_modules(
            Protocol::Udp,
            Some(sip_server::SessionTimers {
                interval: 120,
                min_se: 90,
            }),
            Calling::default(),
            vec![Box::new(Notes(notes.clone()))],
        );
        let from = Flow {
            protocol: Protocol::Tls,
            peer: caller(),
            connection: 20,
        };
        h.stream(invite_with(uri, "TLS", contact).as_bytes(), from);
        assert_eq!(*notes.borrow(), [secure]);
        let sent = h.sent();
        let (ours, _) = sent
            .iter()
            .find(|(text, _)| text.starts_with("INVITE "))
            .expect("our INVITE");
        // The callee's leg is its own: the route, over UDP.
        assert_eq!(header(ours, "Contact"), "<sip:telesto@192.0.2.1:5060>");
        for status in ["180 Ringing", "200 OK"] {
            let body = if status.starts_with("200") { SDP } else { "" };
            h.core.receive(
                response(ours, status, "b1", body).as_bytes(),
                callee(),
                h.now,
                &mut h.media,
            );
        }
        let sent = h.sent();
        let to_caller: Vec<&str> = sent
            .iter()
            .filter(|(text, to)| *to == from && !text.starts_with("SIP/2.0 100"))
            .map(|(text, _)| header(text, "Contact"))
            .collect();
        assert_eq!(
            to_caller,
            [
                "<sips:telesto@192.0.2.1:5071>",
                "<sips:telesto@192.0.2.1:5071>"
            ],
            "{uri}"
        );
        let (our_ok, _) = sent
            .iter()
            .find(|(text, _)| text.starts_with("SIP/2.0 200"))
            .expect("our 200");
        h.stream(caller_ack(our_ok, "TLS").as_bytes(), from);
        // The caller does not refresh: we do, at half the interval.
        h.advance(Duration::from_secs(61));
        let sent = h.sent();
        let (refresh, _) = sent
            .iter()
            .find(|(text, to)| text.starts_with("INVITE ") && *to == from)
            .expect("our refresh");
        assert_eq!(
            header(refresh, "Contact"),
            "<sips:telesto@192.0.2.1:5071>",
            "{uri}"
        );
    }
}

/// A request to a `sips:` URI that came over UDP or plain TCP is refused
/// with 416 and goes no further: it would rather fail than go on without
/// TLS (RFC 5630 4). Over TLS it is taken, and a `sip:` URI is taken over
/// any.
#[test]
fn a_sips_request_without_tls_is_refused() {
    let mut h = Harness::new(Protocol::Udp);
    let sips = invite_with("sips:4100@192.0.2.1", "TCP", "sips:alice@192.0.2.10:40001");
    h.stream(sips.as_bytes(), tcp(caller(), 17));
    let first: Vec<String> = h
        .sent()
        .iter()
        .map(|(text, _)| text.lines().next().unwrap().to_owned())
        .collect();
    assert_eq!(first, ["SIP/2.0 416 Unsupported URI Scheme"]);
    assert_eq!(h.core.calls(), 0);

    let udp = sips
        .replace("SIP/2.0/TCP", "SIP/2.0/UDP")
        .replace("z9hG4bKinv", "z9hG4bKudp")
        .replace("c1@test", "c2@test");
    h.core
        .receive(udp.as_bytes(), caller(), h.now, &mut h.media);
    let sent = h.sent();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].0.starts_with("SIP/2.0 416 "), "{}", sent[0].0);

    let options = options("o1").replacen("OPTIONS sip:", "OPTIONS sips:", 1);
    h.stream(options.as_bytes(), tcp(caller(), 17));
    let sent = h.sent();
    assert!(sent[0].0.starts_with("SIP/2.0 416 "), "{}", sent[0].0);

    // Over TLS, the same call goes on.
    let tls = Flow {
        protocol: Protocol::Tls,
        peer: caller(),
        connection: 20,
    };
    let over_tls = sips
        .replace("SIP/2.0/TCP", "SIP/2.0/TLS")
        .replace("z9hG4bKinv", "z9hG4bKtls")
        .replace("c1@test", "c3@test");
    h.stream(over_tls.as_bytes(), tls);
    assert!(h
        .sent()
        .iter()
        .any(|(text, _)| text.starts_with("INVITE sip:4100@198.51.100.20:5060 ")));
}

/// A `sips:` request whose Contact is not `sips:` uses the URIs
/// inconsistently and gets 400 (RFC 5630 5.1.2): a new call, and in a
/// dialog an UPDATE or re-INVITE, whose Contact would become where our
/// requests go. Neither goes further; with a `sips:` Contact it is taken.
#[test]
fn a_sips_request_with_a_sip_contact_gets_400() {
    let mut h = Harness::new(Protocol::Udp);
    let from = Flow {
        protocol: Protocol::Tls,
        peer: caller(),
        connection: 20,
    };
    let plain = format!("sip:alice@{CALLER};transport=tls");
    h.stream(
        invite_with("sips:4100@192.0.2.1", "TLS", &plain).as_bytes(),
        from,
    );
    let first: Vec<String> = h
        .sent()
        .iter()
        .map(|(text, _)| text.lines().next().unwrap().to_owned())
        .collect();
    assert_eq!(first, ["SIP/2.0 400 Bad Request"]);
    assert_eq!(h.core.calls(), 0);

    // A secure call, answered and acknowledged.
    let invite = invite_with(
        "sips:4100@192.0.2.1",
        "TLS",
        &format!("sips:alice@{CALLER}"),
    )
    .replace("z9hG4bKinv", "z9hG4bKinv2")
    .replace("c1@test", "c2@test");
    h.stream(invite.as_bytes(), from);
    let sent = h.sent();
    let (ours, _) = sent
        .iter()
        .find(|(text, _)| text.starts_with("INVITE "))
        .expect("our INVITE");
    h.core.receive(
        response(ours, "200 OK", "b1", SDP).as_bytes(),
        callee(),
        h.now,
        &mut h.media,
    );
    let sent = h.sent();
    let (our_ok, _) = sent
        .iter()
        .find(|(text, to)| text.starts_with("SIP/2.0 200") && *to == from)
        .expect("our 200");
    let to = header(our_ok, "To").to_owned();
    h.stream(
        caller_ack(our_ok, "TLS")
            .replace("c1@test", "c2@test")
            .as_bytes(),
        from,
    );
    let in_dialog = |method: &str, cseq: u32, contact: &str| {
        let body = if method == "INVITE" { SDP } else { "" };
        let kind = if body.is_empty() {
            String::new()
        } else {
            "Content-Type: application/sdp\r\n".to_owned()
        };
        format!(
            "{method} sips:telesto@192.0.2.1:5071 SIP/2.0\r\n\
Via: SIP/2.0/TLS {CALLER};branch=z9hG4bK{method}{cseq}\r\nMax-Forwards: 70\r\n\
From: <sip:alice@192.0.2.10>;tag=a1\r\nTo: {to}\r\nCall-ID: c2@test\r\n\
CSeq: {cseq} {method}\r\nContact: <{contact}>\r\n{kind}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    for (method, cseq) in [("UPDATE", 2), ("INVITE", 3)] {
        h.stream(in_dialog(method, cseq, &plain).as_bytes(), from);
        let sent = h.sent();
        let first: Vec<&str> = sent
            .iter()
            .map(|(text, _)| text.lines().next().unwrap())
            .collect();
        assert_eq!(first, ["SIP/2.0 400 Bad Request"], "{method}");
        assert_eq!(sent[0].1, from, "{method}");
    }
    // With a `sips:` Contact, the same is taken.
    h.stream(
        in_dialog("UPDATE", 4, &format!("sips:alice@{CALLER}")).as_bytes(),
        from,
    );
    let first: Vec<String> = h
        .sent()
        .iter()
        .map(|(text, _)| text.lines().next().unwrap().to_owned())
        .collect();
    assert_eq!(first, ["SIP/2.0 200 OK"]);
}

/// Our Contact in a refresh keeps its transport: in angle brackets, so
/// that `;transport=tcp` is the URI's and not the header's (RFC 3261
/// 20.10).
#[test]
fn our_contact_in_a_refresh_keeps_its_transport() {
    let mut h = Harness::with_session_timers(
        Protocol::Tcp,
        Some(sip_server::SessionTimers {
            interval: 120,
            min_se: 90,
        }),
    );
    let from = tcp(caller(), 17);
    h.stream(invite("TCP").as_bytes(), from);
    let sent = h.sent();
    let (ours, to) = sent
        .iter()
        .find(|(text, _)| text.starts_with("INVITE "))
        .expect("our INVITE");
    h.stream(
        response(ours, "200 OK", "b1", SDP).as_bytes(),
        tcp(to.peer, 18),
    );
    let sent = h.sent();
    let (our_ok, _) = sent
        .iter()
        .find(|(text, _)| text.starts_with("SIP/2.0 200"))
        .expect("our 200");
    h.stream(caller_ack(our_ok, "TCP").as_bytes(), from);
    h.advance(Duration::from_secs(61));
    let sent = h.sent();
    let (refresh, _) = sent
        .iter()
        .find(|(text, to)| text.starts_with("INVITE ") && *to == from)
        .expect("our refresh");
    assert_eq!(
        header(refresh, "Contact"),
        "<sip:telesto@192.0.2.1:5070;transport=tcp>"
    );
}

/// A target's ring time: when it is up the callee is cancelled and given
/// up as not answering. Counted from the dial, and not moved on by its
/// provisional responses.
#[test]
fn a_target_that_rings_too_long_is_given_up() {
    let ring = Options {
        ring: ms(1_000),
        ..Options::default()
    };
    let (mut h, gone, invites) = dialed(
        vec![Target::with("sip:desk@198.51.100.30", ring)],
        Calling::default(),
        &[],
    );
    let (invite, to) = &invites[0];
    h.advance(Duration::from_millis(400));
    let ringing = response(invite, "180 Ringing", "b1", "");
    h.core
        .receive(ringing.as_bytes(), to.peer, h.now, &mut h.media);
    h.sent();
    h.advance(Duration::from_millis(599));
    assert!(!h.sent().iter().any(|(text, _)| text.starts_with("CANCEL")));
    h.advance(Duration::from_millis(1));
    let sent = h.sent();
    assert!(
        sent.iter()
            .any(|(text, flow)| text.starts_with("CANCEL") && flow.peer == to.peer),
        "{sent:?}"
    );
    assert_eq!(*gone.borrow(), [(Some(1), Some(Cause::NoAnswer))]);
}

/// A target's response time: one that has said nothing by then, not even
/// 100, is given up as not answering, as at Timer B, and nothing is sent
/// it (no CANCEL before a provisional response). One that said 100 is
/// kept.
#[test]
fn a_target_that_does_not_respond_in_time_is_given_up() {
    let response_in = Options {
        response: ms(500),
        ..Options::default()
    };
    let (mut h, gone, _) = dialed(
        vec![Target::with("sip:desk@198.51.100.30", response_in)],
        Calling::default(),
        &[],
    );
    h.advance(Duration::from_millis(499));
    assert!(gone.borrow().is_empty());
    h.sent();
    h.advance(Duration::from_millis(1));
    assert_eq!(*gone.borrow(), [(Some(1), Some(Cause::NoAnswer))]);
    assert!(!h.sent().iter().any(|(text, _)| text.starts_with("CANCEL")));

    let (mut h, gone, invites) = dialed(
        vec![Target::with("sip:desk@198.51.100.30", response_in)],
        Calling::default(),
        &[],
    );
    let (invite, to) = &invites[0];
    h.advance(Duration::from_millis(100));
    // A 100 carries no To tag.
    let trying = response(invite, "100 Trying", "", "").replace(";tag=\r\n", "\r\n");
    h.core
        .receive(trying.as_bytes(), to.peer, h.now, &mut h.media);
    h.advance(Duration::from_millis(5_000));
    assert!(gone.borrow().is_empty(), "{:?}", gone.borrow());
    assert_eq!(h.core.calls(), 1);
}

/// A target's connect time, over TCP or TLS: one whose connection has
/// not opened by then is given up as overload, as when a connection
/// fails; one whose connection is open, or that is over UDP, is kept.
#[test]
fn a_target_whose_connection_does_not_open_in_time_is_given_up() {
    let connect = Options {
        connect: ms(300),
        ..Options::default()
    };
    let (mut h, gone, invites) = dialed(
        vec![
            Target::with("sip:a@198.51.100.30:5070;transport=tcp", connect),
            Target::with("sip:b@198.51.100.31:5070;transport=tcp", connect),
            Target::with("sip:c@198.51.100.32", connect),
        ],
        Calling::default(),
        &["198.51.100.30:5070"],
    );
    h.advance(Duration::from_millis(300));
    assert!(gone.borrow().is_empty(), "the others are still called");
    // Each rings now: only the one given up is cancelled, as it is
    // gone; the others go on.
    for (at, (invite, to)) in invites.iter().enumerate() {
        let ringing = response(invite, "180 Ringing", "b1", "");
        match to.protocol {
            Protocol::Udp => h
                .core
                .receive(ringing.as_bytes(), to.peer, h.now, &mut h.media),
            _ => {
                h.stream(ringing.as_bytes(), tcp(to.peer, 20 + at as u64));
            }
        }
    }
    let cancels: Vec<SocketAddr> = h
        .sent()
        .into_iter()
        .filter(|(text, _)| text.starts_with("CANCEL"))
        .map(|(_, flow)| flow.peer)
        .collect();
    assert_eq!(cancels, [invites[0].1.peer]);

    let (mut h, gone, _) = dialed(
        vec![Target::with(
            "sip:a@198.51.100.30:5070;transport=tls",
            connect,
        )],
        Calling::default(),
        &["198.51.100.30:5070"],
    );
    h.advance(Duration::from_millis(300));
    assert_eq!(*gone.borrow(), [(Some(1), Some(Cause::Overload))]);
}

/// The node's options hold for targets that have none of their own, and
/// for its route; a target's own come first.
#[test]
fn the_nodes_options_hold_where_a_target_has_none() {
    let calling = Calling {
        options: Options {
            ring: ms(2_000),
            response: ms(700),
            ..Options::default()
        },
        ..Calling::default()
    };
    let own = Options {
        ring: ms(1_000),
        ..Options::default()
    };
    let (mut h, gone, invites) = dialed(
        vec![
            Target::with("sip:a@198.51.100.30", own),
            "sip:b@198.51.100.31".into(),
        ],
        calling.clone(),
        &[],
    );
    for (invite, to) in &invites {
        let ringing = response(invite, "180 Ringing", "b1", "");
        h.core
            .receive(ringing.as_bytes(), to.peer, h.now, &mut h.media);
    }
    h.sent();
    h.advance(Duration::from_millis(1_000));
    let cancels: Vec<SocketAddr> = h
        .sent()
        .into_iter()
        .filter(|(text, _)| text.starts_with("CANCEL"))
        .map(|(_, flow)| flow.peer)
        .collect();
    assert_eq!(cancels, [invites[0].1.peer], "its own ring time");
    h.advance(Duration::from_millis(1_000));
    assert_eq!(*gone.borrow(), [(Some(2), Some(Cause::NoAnswer))]);

    // The node's route, as dialed, with the node's response time; a
    // module's options for it come first.
    let (mut h, gone, _) = dialed(vec![Target::route(Options::default())], calling, &[]);
    h.advance(Duration::from_millis(700));
    assert_eq!(*gone.borrow(), [(Some(1), Some(Cause::NoAnswer))]);
    let (mut h, gone, invites) = dialed(vec![Target::route(own)], Calling::default(), &[]);
    assert_eq!(invites[0].1.peer, callee());
    h.advance(Duration::from_millis(1_000));
    assert_eq!(*gone.borrow(), [(Some(1), Some(Cause::NoAnswer))]);
}

/// What reaches the caller when `invites[at]` answers with `status`: the
/// first line of each message.
fn to_caller(
    h: &mut Harness,
    invites: &[(String, Flow)],
    at: usize,
    status: &str,
    body: &str,
) -> Vec<String> {
    let (invite, to) = &invites[at];
    let text = response(invite, status, &format!("b{at}"), body);
    h.core
        .receive(text.as_bytes(), to.peer, h.now, &mut h.media);
    h.sent()
        .into_iter()
        .filter(|(_, flow)| flow.peer == caller())
        .map(|(text, _)| text.lines().next().unwrap_or_default().to_string())
        .collect()
}

/// A ring group tells the caller once that it rings: the first 180 goes
/// to the caller, and the first with early media, and no other until a
/// minute has passed since the last, so that a proxy before the caller
/// keeps its Timer C going.
#[test]
fn a_ring_group_tells_the_caller_once_that_it_rings() {
    let (mut h, _, invites) = dialed(
        vec![
            "sip:a@198.51.100.30".into(),
            "sip:b@198.51.100.31".into(),
            "sip:c@198.51.100.32".into(),
        ],
        Calling::default(),
        &[],
    );
    h.sent();
    let ringing = ["SIP/2.0 180 Ringing"];
    assert_eq!(to_caller(&mut h, &invites, 0, "180 Ringing", ""), ringing);
    assert!(to_caller(&mut h, &invites, 1, "180 Ringing", "").is_empty());
    assert!(to_caller(&mut h, &invites, 0, "180 Ringing", "").is_empty());
    // Early media is news; another's, or the same again, is not.
    assert_eq!(
        to_caller(&mut h, &invites, 1, "183 Session Progress", SDP),
        ["SIP/2.0 183 Session Progress"]
    );
    assert!(to_caller(&mut h, &invites, 2, "183 Session Progress", SDP).is_empty());
    assert!(to_caller(&mut h, &invites, 1, "183 Session Progress", SDP).is_empty());
    h.advance(Duration::from_secs(59));
    assert!(to_caller(&mut h, &invites, 2, "180 Ringing", "").is_empty());
    h.advance(Duration::from_secs(1));
    assert_eq!(to_caller(&mut h, &invites, 2, "180 Ringing", ""), ringing);
    assert!(to_caller(&mut h, &invites, 0, "180 Ringing", "").is_empty());
}

/// The most targets of one call at once is the node's to set: a list
/// longer than that is not called at all, and the modules are told no
/// callee could be dialed.
#[test]
fn a_list_longer_than_the_node_takes_is_not_called() {
    let calling = Calling {
        most_targets: 2,
        ..Calling::default()
    };
    let three: Vec<Target> = [
        "sip:a@198.51.100.30",
        "sip:b@198.51.100.31",
        "sip:c@198.51.100.32",
    ]
    .into_iter()
    .map(Target::from)
    .collect();
    let (_, gone, invites) = dialed(three.clone(), calling.clone(), &[]);
    assert!(invites.is_empty());
    assert_eq!(*gone.borrow(), [(None, Some(Cause::Unreachable))]);
    let (_, gone, invites) = dialed(three[..2].to_vec(), calling, &[]);
    assert_eq!(invites.len(), 2);
    assert!(gone.borrow().is_empty());
    // 8 by default.
    assert_eq!(Calling::default().most_targets, 8);
}
