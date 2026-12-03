//! The signaling core in process: a manual clock, datagrams captured instead
//! of sent, and a fake media side. For behavior that takes minutes of real
//! time, such as session timers.

use session::{Endpoint, Family, Listening, Media, MediaError, Tap};
use signal::{Actions, Cause, Kind, Module, Reply, Signal, SignalId, Verdict};
use sip_server::{
    Admission, Config, Core, Flow, Hold, Holding, Protocol, SessionTimers, Signals, Transport,
};
use srtp::{MasterKey, Suite};
use std::cell::RefCell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};

#[derive(Default)]
struct FakeMedia {
    next: u64,
    live: Vec<u64>,
    srtp: Vec<(u64, bool)>,
    maps: Vec<(u64, Vec<(u8, u8)>)>,
    relatched: Vec<u64>,
    /// Key presses sent as telephone events: the endpoint, its number
    /// for events, the event and the milliseconds held.
    keys: Vec<(u64, u8, u8, u32)>,
    /// Listening taps as the media side was told of them: the endpoint,
    /// the stage's number, and the audio it is to hear, or `None` for a
    /// stage taken away.
    taps: Vec<(u64, u32, Option<Listening>)>,
    /// Words for stages: the endpoint, the stage's number and the word.
    tells: Vec<(u64, u32, Vec<u8>)>,
    /// Endpoints it can hold at once, like the relay's ports; no limit
    /// when `None`.
    ports: Option<usize>,
}

impl Media for FakeMedia {
    fn pick_core(&mut self) -> usize {
        0
    }
    fn add(&mut self, _: usize, _: Family) -> Result<Endpoint, MediaError> {
        if self.ports.is_some_and(|ports| self.live.len() >= ports) {
            return Err(MediaError::Overload);
        }
        self.next += 1;
        self.live.push(self.next);
        Ok(Endpoint {
            id: self.next,
            address: format!("192.0.2.1:{}", 30_000 + self.next * 2)
                .parse()
                .unwrap(),
        })
    }
    fn map_payload_types(&mut self, endpoint: u64, pairs: &[(u8, u8)]) -> Result<(), MediaError> {
        self.maps.push((endpoint, pairs.to_vec()));
        Ok(())
    }
    fn set_srtp(
        &mut self,
        endpoint: u64,
        keys: Option<(Suite, MasterKey, MasterKey)>,
    ) -> Result<(), MediaError> {
        self.srtp.push((endpoint, keys.is_some()));
        Ok(())
    }
    fn set_clock_rate(&mut self, _: u64, _: u32) -> Result<(), MediaError> {
        Ok(())
    }
    fn set_rtcp(&mut self, _: u64, _: bool) -> Result<(), MediaError> {
        Ok(())
    }
    fn send_key(
        &mut self,
        endpoint: u64,
        number: u8,
        event: u8,
        held_ms: u32,
    ) -> Result<(), MediaError> {
        self.keys.push((endpoint, number, event, held_ms));
        Ok(())
    }
    fn set_listen(&mut self, endpoint: u64, tap: Tap) -> Result<(), MediaError> {
        match tap {
            Tap::Stage(audio, number, _) => self.taps.push((endpoint, number, Some(audio))),
            Tap::Follow(_) => {}
            Tap::Remove(number) => self.taps.push((endpoint, number, None)),
            Tap::Tell(number, word) => self.tells.push((endpoint, number, word.to_vec())),
        }
        Ok(())
    }
    fn bridge(&mut self, _: u64, _: u64) -> Result<(), MediaError> {
        Ok(())
    }
    fn relatch(&mut self, endpoint: u64) {
        self.relatched.push(endpoint);
    }
    fn remove(&mut self, endpoint: u64) {
        self.live.retain(|&id| id != endpoint);
    }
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

fn has_header(text: &str, name: &str) -> bool {
    text.lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(key, _)| key.trim().eq_ignore_ascii_case(name))
    })
}

fn body(text: &str) -> &str {
    text.split_once("\r\n\r\n").map_or("", |(_, body)| body)
}

pub fn response(
    request: &str,
    status: &str,
    tag: &str,
    extra: &[(&str, &str)],
    body: &str,
) -> String {
    let mut text = format!("SIP/2.0 {status}\r\n");
    for name in ["Via", "From", "Call-ID", "CSeq"] {
        text.push_str(&format!("{name}: {}\r\n", header(request, name)));
    }
    let to = header(request, "To");
    if to.contains("tag=") {
        text.push_str(&format!("To: {to}\r\n"));
    } else {
        text.push_str(&format!("To: {to};tag={tag}\r\n"));
    }
    text.push_str(&format!(
        "Contact: <sip:peer@{}>\r\n",
        header(request, "Via")
            .split(' ')
            .nth(1)
            .unwrap()
            .split(';')
            .next()
            .unwrap()
    ));
    for (name, value) in extra {
        text.push_str(&format!("{name}: {value}\r\n"));
    }
    if !body.is_empty() {
        text.push_str("Content-Type: application/sdp\r\n");
    }
    text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    text
}

pub const CALLER_SDP: &str =
    "v=0\r\no=a 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n\
m=audio 40000 RTP/AVP 111 0 101\r\na=rtpmap:111 opus/48000/2\r\n\
a=rtpmap:101 telephone-event/48000\r\na=rtcp-mux\r\n";

pub const CALLEE_SDP: &str =
    "v=0\r\no=b 7 1 IN IP4 198.51.100.20\r\ns=-\r\nc=IN IP4 198.51.100.20\r\nt=0 0\r\n\
m=audio 50000 RTP/AVP 111 101\r\na=rtpmap:111 opus/48000/2\r\n\
a=rtpmap:101 telephone-event/48000\r\na=rtcp-mux\r\n";

/// A core, its clock, its media, and the phones' view of the call.
struct Harness {
    core: Core<Capture>,
    media: FakeMedia,
    now: Instant,
    /// Our 200 to the caller, and our INVITE to the callee.
    ok: String,
    ours: String,
}

impl Harness {
    fn new(session: Option<SessionTimers>) -> Self {
        Self::with_timer_c(session, sip_server::TIMER_C)
    }

    fn with_timer_c(session: Option<SessionTimers>, timer_c: Duration) -> Self {
        Self::with_admission(session, timer_c, Admission::default())
    }

    fn with_admission(
        session: Option<SessionTimers>,
        timer_c: Duration,
        admission: Admission,
    ) -> Self {
        Self::build(session, timer_c, admission, Signals::default(), Vec::new())
    }

    fn with_modules(signals: Signals, modules: Vec<Box<dyn Module>>) -> Self {
        Self::build(
            None,
            sip_server::TIMER_C,
            Admission::default(),
            signals,
            modules,
        )
    }

    fn build(
        session: Option<SessionTimers>,
        timer_c: Duration,
        admission: Admission,
        signals: Signals,
        modules: Vec<Box<dyn Module>>,
    ) -> Self {
        let now = Instant::now();
        let core = Core::with_modules(
            Config {
                port: 5060,
                advertise_v4: Some("192.0.2.1".parse().unwrap()),
                advertise_v6: None,
                route: callee(),
                route_protocol: Protocol::Udp,
                tcp_port: 5060,
                tls_port: 5061,
                timers: Default::default(),
                session_timers: session,
                timer_c,
                core: 0,
                signals,
                admission,
                calling: Default::default(),
            },
            Capture::default(),
            now,
            modules,
        );
        Self {
            core,
            media: FakeMedia::default(),
            now,
            ok: String::new(),
            ours: String::new(),
        }
    }

    fn receive(&mut self, text: &str, from: SocketAddr) {
        self.core
            .receive(text.as_bytes(), from, self.now, &mut self.media);
    }

    /// One turn of the core with no timer due, as the real loop makes them.
    fn turn(&mut self) {
        self.core.timers(self.now, &mut self.media);
    }

    fn sent(&mut self) -> Vec<(String, SocketAddr)> {
        std::mem::take(&mut self.core.transport().0)
    }

    /// Moves the clock on, firing timers on the way, like the real loop.
    fn advance(&mut self, by: Duration) {
        let end = self.now + by;
        while let Some(due) = self.core.next_timer().filter(|due| *due <= end) {
            self.now = due.max(self.now);
            self.core.timers(self.now, &mut self.media);
        }
        self.now = end;
    }

    /// The caller's in-dialog request after our 200.
    fn caller_request(
        &self,
        method: &str,
        cseq: u32,
        branch: &str,
        extra: &[(&str, &str)],
        body: &str,
    ) -> String {
        let mut text = format!(
            "{method} sip:telesto@192.0.2.1:5060 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bK{branch}\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: {}\r\nCall-ID: c1@test\r\nCSeq: {cseq} {method}\r\n\
Contact: <sip:alice@{CALLER}>\r\n",
            header(&self.ok, "To")
        );
        for (name, value) in extra {
            text.push_str(&format!("{name}: {value}\r\n"));
        }
        if !body.is_empty() {
            text.push_str("Content-Type: application/sdp\r\n");
        }
        text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
        text
    }

    /// Sets up an answered call. `invite_extra` adds headers to the caller's
    /// INVITE, `ok_extra` to the callee's 200.
    fn answered(
        &mut self,
        caller_sdp: &str,
        invite_extra: &[(&str, &str)],
        ok_extra: &[(&str, &str)],
    ) {
        self.answered_with(caller_sdp, CALLEE_SDP, invite_extra, ok_extra);
    }

    /// The same, with the callee's answer given.
    fn answered_with(
        &mut self,
        caller_sdp: &str,
        callee_sdp: &str,
        invite_extra: &[(&str, &str)],
        ok_extra: &[(&str, &str)],
    ) {
        let mut invite = format!(
            "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKinv\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: c1@test\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{CALLER}>\r\n"
        );
        for (name, value) in invite_extra {
            invite.push_str(&format!("{name}: {value}\r\n"));
        }
        if !caller_sdp.is_empty() {
            invite.push_str("Content-Type: application/sdp\r\n");
        }
        invite.push_str(&format!(
            "Content-Length: {}\r\n\r\n{caller_sdp}",
            caller_sdp.len()
        ));
        self.receive(&invite, caller());
        let sent = self.sent();
        let (ours, _) = sent
            .iter()
            .find(|(text, _)| text.starts_with("INVITE "))
            .expect("our INVITE")
            .clone();
        self.ours = ours.clone();
        let ok = response(&ours, "200 OK", "b1", ok_extra, callee_sdp);
        self.receive(&ok, callee());
        let sent = self.sent();
        assert!(sent
            .iter()
            .any(|(text, to)| text.starts_with("ACK ") && *to == callee()));
        let (ok, _) = sent
            .into_iter()
            .find(|(text, _)| text.starts_with("SIP/2.0 200"))
            .expect("our 200 to the caller");
        self.ok = ok.clone();
        let ack = self.caller_request("ACK", 1, "ack1", &[], "");
        self.receive(&ack, caller());
        self.sent();
    }
}

#[test]
fn a_call_routed_back_to_us_ends_in_483_instead_of_looping() {
    let mut h = Harness::new(None);
    let invite = format!(
        "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKloop\r\n\
Max-Forwards: 2\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: loop@test\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{CALLER}>\r\n\
Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{CALLER_SDP}",
        CALLER_SDP.len()
    );
    // Each pass feeds our own INVITE back in, as a route pointing at us would.
    let mut next = invite;
    let mut counts = Vec::new();
    for _ in 0..10 {
        h.receive(&next, callee());
        let sent = h.sent();
        if let Some((refused, _)) = sent
            .iter()
            .find(|(text, _)| text.starts_with("SIP/2.0 483"))
        {
            assert_eq!(header(refused, "CSeq"), "1 INVITE");
            assert_eq!(counts, ["1", "0"], "one less at every pass");
            return;
        }
        let (ours, _) = sent
            .into_iter()
            .find(|(text, _)| text.starts_with("INVITE "))
            .expect("our INVITE onward");
        counts.push(header(&ours, "Max-Forwards").to_string());
        next = ours;
    }
    panic!("the loop never ended; Max-Forwards went {counts:?}");
}

/// Max-Forwards 0 means the request may go no further. Only a new INVITE,
/// which we would pass on, is refused with 483. A request that ends here,
/// such as a BYE at its last hop, is handled (RFC 3261 16.3 and 11).
#[test]
fn a_request_with_max_forwards_0_that_ends_here_is_handled() {
    let mut h = Harness::new(None);
    h.answered(CALLER_SDP, &[], &[]);
    let last_hop = |text: String| text.replace("Max-Forwards: 70", "Max-Forwards: 0");

    // An OPTIONS at its last hop is answered by us.
    h.receive(&last_hop(options(1)), proxy());
    assert!(starting(&h.sent(), "SIP/2.0 200", proxy()));

    // A BYE at its last hop ends the call, both ways.
    let bye = last_hop(h.caller_request("BYE", 2, "bye1", &[], ""));
    h.receive(&bye, caller());
    let sent = h.sent();
    assert!(starting(&sent, "SIP/2.0 200", caller()), "{sent:?}");
    let ours = to_fork(&sent, "BYE ", "b1").expect("BYE to the callee");
    assert_eq!(header(ours, "Max-Forwards"), "70");
    h.receive(&response(ours, "200 OK", "b1", &[], ""), callee());
    h.advance(Duration::from_secs(200));
    assert_eq!(h.core.held(), Holding::default());
    assert_eq!(h.core.stats().calls_ended, 1);
}

#[test]
fn we_refresh_a_caller_without_session_timer_support() {
    let mut h = Harness::new(Some(SessionTimers {
        interval: 120,
        min_se: 90,
    }));
    h.answered(CALLER_SDP, &[], &[]);
    // Our INVITE asked for timers; our 200 says we refresh the caller.
    assert!(header(&h.ours, "Session-Expires").starts_with("120"));
    assert_eq!(header(&h.ok, "Session-Expires"), "120;refresher=uas");

    // At half the interval, a re-INVITE with our last SDP goes to the caller.
    h.advance(Duration::from_secs(59));
    assert!(h
        .sent()
        .iter()
        .all(|(text, _)| !text.starts_with("INVITE ")));
    h.advance(Duration::from_secs(2));
    let sent = h.sent();
    let (refresh, to) = sent
        .iter()
        .find(|(text, _)| text.starts_with("INVITE "))
        .expect("a refresh")
        .clone();
    assert_eq!(to, caller());
    assert_eq!(body(&refresh), body(&h.ok), "the same SDP, unchanged");
    assert!(
        header(&refresh, "CSeq").starts_with("1 INVITE")
            || header(&refresh, "CSeq").starts_with("2 INVITE")
    );

    // The caller accepts; we acknowledge, and the call lives on past the
    // first interval.
    h.receive(
        &response(&refresh, "200 OK", "x", &[], CALLER_SDP),
        caller(),
    );
    assert!(h
        .sent()
        .iter()
        .any(|(text, to)| text.starts_with("ACK ") && *to == caller()));
    h.advance(Duration::from_secs(100));
    assert!(h.sent().iter().all(|(text, _)| !text.starts_with("BYE ")));
    assert_eq!(h.core.calls(), 1);
}

#[test]
fn a_session_the_caller_never_refreshes_ends_with_bye_both_ways() {
    let mut h = Harness::new(Some(SessionTimers {
        interval: 90,
        min_se: 90,
    }));
    h.answered(
        CALLER_SDP,
        &[
            ("Supported", "timer"),
            ("Session-Expires", "90;refresher=uac"),
        ],
        &[],
    );
    assert_eq!(header(&h.ok, "Session-Expires"), "90;refresher=uac");
    // The callee side: the callee's 200 had no Session-Expires, so we refresh
    // it. Answer every refresh toward the callee, so only the caller's side
    // can expire.
    let mut byes = Vec::new();
    for _ in 0..30 {
        h.advance(Duration::from_secs(2));
        for (text, to) in h.sent() {
            if text.starts_with("INVITE ") && to == callee() {
                h.receive(&response(&text, "200 OK", "b1", &[], CALLEE_SDP), callee());
            } else if text.starts_with("BYE ") {
                byes.push(to);
            }
        }
    }
    // Ended before 90 s, by the smaller of 32 s and a third (RFC 4028 10).
    assert_eq!(byes.len(), 2, "BYE to both sides");
    assert!(byes.contains(&caller()) && byes.contains(&callee()));
    assert_eq!(h.core.calls(), 0);
    assert!(h.media.live.is_empty());
}

#[test]
fn a_caller_asking_for_too_short_a_session_gets_422() {
    let mut h = Harness::new(Some(SessionTimers {
        interval: 1800,
        min_se: 300,
    }));
    let invite = format!(
        "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKinv\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: c1@test\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{CALLER}>\r\nSupported: timer\r\n\
Session-Expires: 120\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{CALLER_SDP}",
        CALLER_SDP.len()
    );
    h.receive(&invite, caller());
    let sent = h.sent();
    let (rejected, _) = sent
        .iter()
        .find(|(text, _)| text.starts_with("SIP/2.0 422"))
        .expect("422 to the caller");
    assert_eq!(header(rejected, "Min-SE"), "300");
    assert!(
        sent.iter().all(|(text, _)| !text.starts_with("INVITE ")),
        "the callee is never dialed"
    );
    assert_eq!(h.core.calls(), 0);
    assert!(!has_header(rejected, "Content-Type"));
}

/// Two in-dialog refusals carry the header the RFCs ask of them: a re-INVITE asking for too short a session gets 422 with
/// our Min-SE (RFC 4028 section 9), and a second INVITE while the first is
/// unanswered gets 500 with a Retry-After of 0 to 10 seconds (RFC 3261
/// 14.2).
#[test]
fn in_dialog_refusals_carry_min_se_and_retry_after() {
    let mut h = Harness::new(Some(SessionTimers {
        interval: 1800,
        min_se: 300,
    }));
    h.answered(CALLER_SDP, &[], &[]);
    let short = h.caller_request(
        "INVITE",
        2,
        "short",
        &[("Supported", "timer"), ("Session-Expires", "120")],
        CALLER_SDP,
    );
    h.receive(&short, caller());
    let sent = h.sent();
    let refused = only(&sent, caller());
    assert!(refused.starts_with("SIP/2.0 422"), "{refused}");
    assert_eq!(header(refused, "Min-SE"), "300");

    // A second INVITE in the early dialog, while the first is unanswered.
    let mut h = Harness::new(None);
    let (_, to) = ringing_call(&mut h);
    let again = caller_signal(&to, "INVITE", 2, "application/sdp", CALLER_SDP);
    h.receive(&again, caller());
    let sent = h.sent();
    let refused = only(&sent, caller());
    assert!(refused.starts_with("SIP/2.0 500"), "{refused}");
    let after: u32 = header(refused, "Retry-After").parse().expect("Retry-After");
    assert!(after <= 10, "{refused}");
}

#[test]
fn a_hold_reinvite_is_answered_locally_and_a_codec_change_gets_488() {
    let mut h = Harness::new(None);
    h.answered(CALLER_SDP, &[], &[]);
    let first = body(&h.ok).to_owned();

    // Hold: the caller re-INVITEs with sendonly.
    let hold = CALLER_SDP
        .replace("o=a 1 1", "o=a 1 2")
        .replace("a=rtcp-mux", "a=sendonly\r\na=rtcp-mux");
    let reinvite = h.caller_request("INVITE", 2, "hold", &[], &hold);
    h.receive(&reinvite, caller());
    let sent = h.sent();
    let (ok, to) = sent
        .iter()
        .find(|(text, _)| text.starts_with("SIP/2.0 200"))
        .expect("200 to the hold");
    assert_eq!(*to, caller());
    assert!(body(ok).contains("a=recvonly\r\n"), "{ok}");
    assert!(body(ok).contains("o=- "), "{ok}");
    assert_ne!(body(ok), first, "a new version");
    assert!(
        sent.iter().all(|(_, to)| *to != callee()),
        "the callee is not disturbed"
    );
    h.receive(&h.caller_request("ACK", 2, "ack2", &[], ""), caller());

    // A re-offer without Opus: 488, and the call stays up.
    let pcmu = CALLER_SDP
        .replace("o=a 1 1", "o=a 1 3")
        .replace("RTP/AVP 111 0 101", "RTP/AVP 0");
    h.receive(&h.caller_request("INVITE", 3, "pcmu", &[], &pcmu), caller());
    assert!(h
        .sent()
        .iter()
        .any(|(text, _)| text.starts_with("SIP/2.0 488")));
    assert_eq!(h.core.calls(), 1);
}

#[test]
fn a_late_offer_passes_through_with_the_answer_in_both_acks() {
    let mut h = Harness::new(None);
    let invite = format!(
        "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKinv\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: c1@test\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{CALLER}>\r\nContent-Length: 0\r\n\r\n"
    );
    h.receive(&invite, caller());
    let sent = h.sent();
    let (ours, _) = sent
        .iter()
        .find(|(text, _)| text.starts_with("INVITE "))
        .unwrap()
        .clone();
    assert_eq!(body(&ours), "", "the callee gets no offer either");
    assert!(!has_header(&ours, "Content-Type"));

    // The callee's 2xx offers. No ACK goes to it yet.
    h.receive(&response(&ours, "200 OK", "b1", &[], CALLEE_SDP), callee());
    let sent = h.sent();
    assert!(sent.iter().all(|(text, _)| !text.starts_with("ACK ")));
    let (ok, _) = sent
        .iter()
        .find(|(text, _)| text.starts_with("SIP/2.0 200"))
        .expect("our 200 with an offer")
        .clone();
    h.ok = ok.clone();
    assert!(
        body(&ok).contains("m=audio 30004 RTP/AVP 111 101 0 8 9 96\r\n"),
        "{ok}"
    );
    assert!(body(&ok).contains("a=rtcp-mux\r\n"));

    // The caller's ACK answers; the callee's ACK carries our answer.
    let answer = CALLER_SDP.replace("RTP/AVP 111 0 101", "RTP/AVP 111 101");
    let ack = h.caller_request("ACK", 1, "ack1", &[], &answer);
    h.receive(&ack, caller());
    let sent = h.sent();
    let (ack, to) = sent
        .iter()
        .find(|(text, _)| text.starts_with("ACK "))
        .expect("the callee's ACK");
    assert_eq!(*to, callee());
    assert_eq!(header(ack, "Content-Type"), "application/sdp");
    assert!(
        body(ack).contains("m=audio 30002 RTP/AVP 111 101\r\n"),
        "{ack}"
    );
    assert_eq!(h.media.maps.len(), 2);
    assert_eq!(h.core.calls(), 1);
}

#[test]
fn a_late_offer_with_an_empty_ack_ends_the_call() {
    let mut h = Harness::new(None);
    let invite = format!(
        "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKinv\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: c1@test\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{CALLER}>\r\nContent-Length: 0\r\n\r\n"
    );
    h.receive(&invite, caller());
    let sent = h.sent();
    let (ours, _) = sent
        .iter()
        .find(|(text, _)| text.starts_with("INVITE "))
        .unwrap()
        .clone();
    h.receive(&response(&ours, "200 OK", "b1", &[], CALLEE_SDP), callee());
    let sent = h.sent();
    let (ok, _) = sent
        .iter()
        .find(|(text, _)| text.starts_with("SIP/2.0 200"))
        .unwrap()
        .clone();
    h.ok = ok;
    h.receive(&h.caller_request("ACK", 1, "ack1", &[], ""), caller());
    let sent = h.sent();
    // The callee gets its ACK, then BYE; the caller gets BYE.
    let order: Vec<(&str, SocketAddr)> = sent
        .iter()
        .map(|(text, to)| (text.split(' ').next().unwrap(), *to))
        .collect();
    assert!(order.contains(&("ACK", callee())), "{order:?}");
    assert!(order.contains(&("BYE", callee())), "{order:?}");
    assert!(order.contains(&("BYE", caller())), "{order:?}");
    assert_eq!(h.core.calls(), 0);
}

/// The caller's INVITE with extra headers, and our INVITE to the callee.
fn start_call(h: &mut Harness, extra: &[(&str, &str)]) -> String {
    let mut invite = format!(
        "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKinv\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: c1@test\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{CALLER}>\r\n"
    );
    for (name, value) in extra {
        invite.push_str(&format!("{name}: {value}\r\n"));
    }
    invite.push_str(&format!(
        "Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{CALLER_SDP}",
        CALLER_SDP.len()
    ));
    h.receive(&invite, caller());
    let sent = h.sent();
    sent.into_iter()
        .find(|(text, _)| text.starts_with("INVITE "))
        .expect("our INVITE")
        .0
}

#[test]
fn early_media_to_a_100rel_caller_is_reliable_and_the_200_waits_for_prack() {
    let mut h = Harness::new(None);
    let ours = start_call(&mut h, &[("Supported", "100rel")]);
    assert!(ours.contains("Supported: 100rel\r\n"), "{ours}");

    h.receive(
        &response(&ours, "183 Session Progress", "b1", &[], CALLEE_SDP),
        callee(),
    );
    let sent = h.sent();
    let (early, _) = sent
        .iter()
        .find(|(text, _)| text.starts_with("SIP/2.0 183"))
        .expect("183 to the caller")
        .clone();
    assert_eq!(header(&early, "Require"), "100rel");
    let rseq: u32 = header(&early, "RSeq").parse().unwrap();
    h.ok = early.clone();

    // Resent until PRACK: T1, then 2*T1.
    h.advance(Duration::from_millis(510));
    assert!(h.sent().iter().any(|(text, _)| text == &early));
    h.advance(Duration::from_millis(1010));
    assert!(h.sent().iter().any(|(text, _)| text == &early));

    // The callee answers; our 200 waits for the PRACK of the 183's SDP.
    h.receive(&response(&ours, "200 OK", "b1", &[], CALLEE_SDP), callee());
    assert!(h
        .sent()
        .iter()
        .all(|(text, _)| !text.starts_with("SIP/2.0 200")));

    let rack = format!("{rseq} 1 INVITE");
    let prack = h.caller_request("PRACK", 2, "prack", &[("RAck", &rack)], "");
    h.receive(&prack, caller());
    let sent = h.sent();
    let statuses: Vec<&str> = sent
        .iter()
        .map(|(text, _)| text.lines().next().unwrap())
        .collect();
    assert_eq!(
        statuses,
        ["SIP/2.0 200 OK", "SIP/2.0 200 OK"],
        "200 to PRACK, then ours"
    );
    assert_eq!(header(&sent[0].0, "CSeq"), "2 PRACK");
    assert_eq!(header(&sent[1].0, "CSeq"), "1 INVITE");
    // No more resends.
    h.advance(Duration::from_secs(5));
    assert!(h.sent().iter().all(|(text, _)| text != &early));
}

#[test]
fn a_caller_that_requires_100rel_and_never_pracks_gets_500() {
    let mut h = Harness::new(None);
    let ours = start_call(&mut h, &[("Require", "100rel")]);
    h.receive(&response(&ours, "180 Ringing", "b1", &[], ""), callee());
    let sent = h.sent();
    let (ringing, _) = sent
        .iter()
        .find(|(text, _)| text.starts_with("SIP/2.0 180"))
        .unwrap();
    assert_eq!(header(ringing, "Require"), "100rel");
    // A second 180 waits behind the first.
    h.receive(&response(&ours, "180 Ringing", "b1", &[], ""), callee());
    assert!(h
        .sent()
        .iter()
        .all(|(text, _)| !text.starts_with("SIP/2.0 180") || text == ringing));

    h.advance(Duration::from_secs(33));
    let sent = h.sent();
    assert!(sent
        .iter()
        .any(|(text, to)| text.starts_with("SIP/2.0 500") && *to == caller()));
    assert!(sent
        .iter()
        .any(|(text, to)| text.starts_with("CANCEL ") && *to == callee()));
    // The call stays until the callee ends our INVITE, so a late 2xx could
    // still be ended.
    assert_eq!(h.core.calls(), 1);
    h.receive(
        &response(&ours, "487 Request Terminated", "b1", &[], ""),
        callee(),
    );
    assert_eq!(h.core.calls(), 0);
}

/// The callee answers before the caller's PRACK for a 180 without SDP. The
/// 200 goes at once, and the unacknowledged 180 must not end the answered
/// call.
#[test]
fn a_200_before_the_prack_of_a_180_does_not_end_the_call() {
    let mut h = Harness::new(None);
    let ours = start_call(&mut h, &[("Require", "100rel")]);
    h.receive(&response(&ours, "180 Ringing", "b1", &[], ""), callee());
    let sent = h.sent();
    let (ringing, _) = sent
        .iter()
        .find(|(text, _)| text.starts_with("SIP/2.0 180"))
        .expect("180 to the caller")
        .clone();
    assert_eq!(header(&ringing, "Require"), "100rel");

    h.receive(&response(&ours, "200 OK", "b1", &[], CALLEE_SDP), callee());
    let sent = h.sent();
    let (ok, _) = sent
        .iter()
        .find(|(text, to)| text.starts_with("SIP/2.0 200") && *to == caller())
        .expect("200 to the caller, not held for the PRACK")
        .clone();
    h.ok = ok;
    h.receive(&h.caller_request("ACK", 1, "ack1", &[], ""), caller());
    h.sent();

    // No PRACK ever comes. The call goes on, and the 180 is not resent.
    h.advance(Duration::from_secs(40));
    let sent = h.sent();
    assert!(
        sent.iter().all(|(text, _)| !text.starts_with("BYE ")),
        "{sent:?}"
    );
    assert!(sent.iter().all(|(text, _)| text != &ringing), "{sent:?}");
    assert_eq!(h.core.calls(), 1);

    // It still ends as any call does, and nothing is left behind.
    h.receive(&h.caller_request("BYE", 2, "bye1", &[], ""), caller());
    let sent = h.sent();
    assert!(starting(&sent, "SIP/2.0 200", caller()));
    let (bye, _) = sent
        .iter()
        .find(|(text, to)| text.starts_with("BYE ") && *to == callee())
        .expect("BYE to the callee")
        .clone();
    h.receive(&response(&bye, "200 OK", "b1", &[], ""), callee());
    // Past Timer C, the longest timer, which is never cancelled.
    h.advance(Duration::from_secs(200));
    assert_eq!(h.core.held(), Holding::default());
}

/// A callee whose 200 never reached us sends BYE in what is still an early
/// dialog here. Our INVITE has no final response yet, so it is cancelled,
/// and given up when the callee stays silent; otherwise the transaction and
/// the call would stay for ever (found by the chaos test).
#[test]
fn a_bye_from_a_callee_we_never_heard_answer_ends_our_invite_too() {
    let mut h = Harness::new(None);
    let ours = start_call(&mut h, &[]);
    h.receive(&response(&ours, "180 Ringing", "b1", &[], ""), callee());
    h.sent();

    let bye = format!(
        "BYE sip:telesto@192.0.2.1:5060 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLEE};branch=z9hG4bKcalleebye\r\n\
Max-Forwards: 70\r\nFrom: {};tag=b1\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: 1 BYE\r\nContent-Length: 0\r\n\r\n",
        header(&ours, "To"),
        header(&ours, "From"),
        header(&ours, "Call-ID"),
    );
    h.receive(&bye, callee());
    let sent = h.sent();
    assert!(starting(&sent, "SIP/2.0 200", callee()), "{sent:?}");
    assert!(starting(&sent, "CANCEL ", callee()), "{sent:?}");
    // The caller's call is over.
    let (failed, _) = sent
        .iter()
        .find(|(text, to)| *to == caller() && text.starts_with("SIP/2.0 4"))
        .expect("a final answer to the caller")
        .clone();
    let ack = format!(
        "ACK sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKinv\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: {}\r\nCall-ID: c1@test\r\nCSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n",
        header(&failed, "To"),
    );
    h.receive(&ack, caller());

    // The callee says nothing more. Once every timer has run out, nothing
    // is left.
    h.advance(Duration::from_secs(200));
    assert_eq!(h.core.held(), Holding::default());
}

#[test]
fn a_reliable_180_from_the_callee_gets_one_prack() {
    let mut h = Harness::new(None);
    let ours = start_call(&mut h, &[]);
    let ringing = response(
        &ours,
        "180 Ringing",
        "b1",
        &[("Require", "100rel"), ("RSeq", "4711")],
        "",
    );
    h.receive(&ringing, callee());
    let sent = h.sent();
    let (prack, to) = sent
        .iter()
        .find(|(text, _)| text.starts_with("PRACK "))
        .expect("PRACK");
    assert_eq!(*to, callee());
    assert_eq!(header(prack, "RAck"), "4711 1 INVITE");
    assert!(header(prack, "To").contains("tag=b1"));
    assert!(sent
        .iter()
        .any(|(text, to)| text.starts_with("SIP/2.0 180") && *to == caller()));

    // A repeat of the same 180 changes nothing.
    h.receive(&ringing, callee());
    assert!(h.sent().is_empty());
}

/// Found by fuzzing: a fork that rang reliably, whose PRACK was still out
/// when another fork answered, then sent BYE on its early dialog and
/// answered our PRACK after. Nothing may be left once the call is over.
#[test]
fn a_fork_that_rang_reliably_and_lost_leaves_nothing() {
    let mut h = Harness::new(None);
    let ours = start_call(&mut h, &[]);
    let ringing = response(
        &ours,
        "180 Ringing",
        "b1",
        &[("Require", "100rel"), ("RSeq", "1")],
        "",
    );
    h.receive(&ringing, callee());
    let prack = h
        .sent()
        .into_iter()
        .find(|(text, _)| text.starts_with("PRACK "))
        .expect("PRACK")
        .0;
    // Another fork answers, and the call keeps it.
    h.receive(&response(&ours, "200 OK", "b2", &[], CALLEE_SDP), callee());
    let (ok, _) = h
        .sent()
        .into_iter()
        .find(|(text, to)| text.starts_with("SIP/2.0 200") && *to == caller())
        .expect("our 200 to the caller");
    h.ok = ok;
    h.receive(&h.caller_request("ACK", 1, "ack1", &[], ""), caller());
    let bye = format!(
        "BYE sip:telesto@192.0.2.1:5060 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLEE};branch=z9hG4bKbyeb1\r\n\
Max-Forwards: 70\r\nFrom: {};tag=b1\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: 1 BYE\r\nContent-Length: 0\r\n\r\n",
        header(&ours, "To"),
        header(&ours, "From"),
        header(&ours, "Call-ID")
    );
    // The fork that lost hangs up: only its own dialog ends, and the call
    // goes on with the fork that answered.
    h.receive(&bye, callee());
    let sent = h.sent();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert!(starting(&sent, "SIP/2.0 200", callee()));
    h.receive(&response(&prack, "200 OK", "b1", &[], ""), callee());
    assert!(h.sent().is_empty());
    // The caller hangs up; the fork that answered says 200.
    h.receive(&h.caller_request("BYE", 2, "bye1", &[], ""), caller());
    let sent = h.sent();
    let bye = to_fork(&sent, "BYE ", "b2").expect("BYE to the fork that answered");
    h.receive(&response(bye, "200 OK", "b2", &[], ""), callee());
    h.advance(Duration::from_secs(3_600));
    assert_eq!(h.core.held(), Holding::default());
}

fn starting(sent: &[(String, SocketAddr)], prefix: &str, to: SocketAddr) -> bool {
    sent.iter()
        .any(|(text, at)| text.starts_with(prefix) && *at == to)
}

#[test]
fn a_callee_that_rings_past_timer_c_is_cancelled() {
    let mut h = Harness::new(None);
    let ours = start_call(&mut h, &[]);
    h.receive(&response(&ours, "180 Ringing", "b1", &[], ""), callee());
    h.sent();
    h.advance(Duration::from_secs(180));
    assert!(
        !starting(&h.sent(), "CANCEL ", callee()),
        "not before 3 minutes"
    );
    h.advance(Duration::from_secs(2));
    let sent = h.sent();
    assert!(
        starting(&sent, "CANCEL ", callee()),
        "Timer C cancels the callee"
    );
    assert!(
        starting(&sent, "SIP/2.0 480", caller()),
        "and the caller hears no answer"
    );
    // The callee ends its INVITE; then everything runs out.
    h.receive(
        &response(&ours, "487 Request Terminated", "b1", &[], ""),
        callee(),
    );
    h.advance(Duration::from_secs(100));
    assert_eq!(h.core.held(), Holding::default());
}

#[test]
fn our_bye_to_the_caller_waits_for_its_ack() {
    let mut h = Harness::new(None);
    let ours = start_call(&mut h, &[]);
    h.receive(&response(&ours, "200 OK", "b1", &[], CALLEE_SDP), callee());
    let sent = h.sent();
    let (ok, _) = sent
        .iter()
        .find(|(text, to)| text.starts_with("SIP/2.0 200") && *to == caller())
        .expect("our 200 to the caller")
        .clone();
    h.ok = ok;
    // The callee hangs up before the caller's ACK has come.
    let bye = format!(
        "BYE sip:telesto@192.0.2.1:5060 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLEE};branch=z9hG4bKcb\r\n\
Max-Forwards: 70\r\nFrom: {};tag=b1\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: 1 BYE\r\n\
Content-Length: 0\r\n\r\n",
        header(&ours, "To"),
        header(&ours, "From"),
        header(&ours, "Call-ID")
    );
    h.receive(&bye, callee());
    let sent = h.sent();
    assert!(
        starting(&sent, "SIP/2.0 200", callee()),
        "the callee's BYE is answered"
    );
    assert!(
        !starting(&sent, "BYE ", caller()),
        "no BYE before the caller's ACK (RFC 3261 15)"
    );
    let ack = h.caller_request("ACK", 1, "ack1", &[], "");
    h.receive(&ack, caller());
    assert!(
        starting(&h.sent(), "BYE ", caller()),
        "the BYE goes once the ACK came"
    );
}

#[test]
fn a_200_after_we_gave_up_is_acknowledged_and_ended() {
    let mut h = Harness::new(None);
    let ours = start_call(&mut h, &[]);
    // No answer at all: Timer B ends our INVITE, and the caller hears 480.
    h.advance(Duration::from_secs(33));
    assert!(starting(&h.sent(), "SIP/2.0 480", caller()));
    // Then the callee answers after all.
    h.receive(&response(&ours, "200 OK", "b1", &[], CALLEE_SDP), callee());
    let sent = h.sent();
    assert!(starting(&sent, "ACK ", callee()), "the 2xx is acknowledged");
    assert!(
        starting(&sent, "BYE ", callee()),
        "and its dialog ended (RFC 3261 13.2.2.4)"
    );
    // Past Timer C too, whose entry is never cancelled, only ignored.
    h.advance(Duration::from_secs(200));
    assert_eq!(h.core.held(), Holding::default());
}

/// The same late 2xx, but for an INVITE we never sent: its branch is not
/// one of ours, so it is dropped, with nothing sent to its source (RFC
/// 4475 3.3.10). Answering it would let anyone aim our ACK and BYE.
#[test]
fn a_2xx_for_an_invite_we_never_sent_gets_nothing() {
    let mut h = Harness::new(None);
    let ours = start_call(&mut h, &[]);
    h.advance(Duration::from_secs(33));
    h.sent();
    // Our INVITE with another branch, of the right form but not made here.
    let at = ours.find("branch=z9hG4bK").unwrap() + "branch=z9hG4bK".len();
    let mut forged = ours.clone();
    forged.replace_range(at..at + 3, "777");
    h.receive(
        &response(&forged, "200 OK", "b1", &[], CALLEE_SDP),
        callee(),
    );
    assert!(h.sent().is_empty(), "nothing for a branch not made here");
    // The same with our own branch is the late 2xx above, and answered.
    h.receive(&response(&ours, "200 OK", "b1", &[], CALLEE_SDP), callee());
    let sent = h.sent();
    assert!(starting(&sent, "ACK ", callee()) && starting(&sent, "BYE ", callee()));
}

/// A request the core refuses before it is a transaction is answered
/// at most 100 a second and 100 at once, so the
/// core cannot be used to send traffic at a rate of someone else's choice.
#[test]
fn refused_requests_are_answered_at_a_limited_rate() {
    let mut h = Harness::new(None);
    let bad = |n: u32| {
        format!(
            "OPTIONS sip:telesto@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKbad{n}\r\n\
From: <sip:a@192.0.2.10>;tag=a{n}\r\nTo: <sip:telesto@192.0.2.1>\r\nCall-ID: bad{n}\r\n\
CSeq: 1 OPTIONS\r\nContent-Length: five\r\n\r\n"
        )
    };
    for n in 0..150 {
        h.receive(&bad(n), caller());
    }
    let sent = h.sent();
    assert_eq!(sent.len(), 100);
    assert!(sent
        .iter()
        .all(|(text, to)| text.starts_with("SIP/2.0 400 ") && *to == caller()));
    let stats = h.core.stats();
    assert_eq!(
        (stats.error_replies, stats.error_replies_limited),
        (100, 50)
    );
    // A request without the RFC 3261 cookie counts against the same limit.
    let old = "OPTIONS sip:telesto@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.10\r\n\
From: <sip:a@192.0.2.10>;tag=a\r\nTo: <sip:telesto@192.0.2.1>\r\nCall-ID: old\r\n\
CSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n";
    h.receive(old, caller());
    assert!(h.sent().is_empty());
    // A tenth of a second later there is room for ten more.
    h.advance(Duration::from_millis(100));
    h.receive(old, caller());
    for n in 0..20 {
        h.receive(&bad(n), caller());
    }
    let sent = h.sent();
    assert_eq!(sent.len(), 10, "{sent:?}");
    assert!(sent[0].0.starts_with("SIP/2.0 400 ") && sent[0].0.contains("Call-ID: old"));
}

/// Found by fuzzing: a provisional response with our branch but another
/// Call-ID made an early dialog under that Call-ID, which the end of the
/// call never found, so it stayed for ever. It is no longer ours to take.
#[test]
fn a_response_with_our_branch_but_another_call_id_leaves_nothing() {
    let mut h = Harness::new(None);
    let ours = start_call(&mut h, &[]);
    let call_id = header(&ours, "Call-ID").to_string();
    let changed = ours.replace(&call_id, &format!("{call_id}x"));
    h.receive(
        &response(&changed, "183 Session Progress", "b1", &[], CALLEE_SDP),
        callee(),
    );
    assert!(h.sent().is_empty(), "not taken");
    // The call runs out with no answer, and nothing is left.
    h.advance(Duration::from_secs(3_600));
    assert_eq!(h.core.held(), Holding::default());
}

#[test]
fn timer_c_is_configurable_and_restarts_with_each_provisional() {
    // A 60-second ring timeout, as a back-to-back agent may use.
    let mut h = Harness::with_timer_c(None, Duration::from_secs(60));
    let ours = start_call(&mut h, &[]);
    h.receive(&response(&ours, "180 Ringing", "b1", &[], ""), callee());
    h.advance(Duration::from_secs(40));
    // A new provisional response moves the timeout on by 60 s.
    h.receive(
        &response(&ours, "183 Session Progress", "b1", &[], ""),
        callee(),
    );
    h.sent();
    h.advance(Duration::from_secs(59));
    assert!(
        !starting(&h.sent(), "CANCEL ", callee()),
        "restarted by the 183"
    );
    h.advance(Duration::from_secs(2));
    let sent = h.sent();
    assert!(starting(&sent, "CANCEL ", callee()));
    assert!(starting(&sent, "SIP/2.0 480", caller()));
}

// ---- Forking: a proxy behind our route may pass on more than one answer ----

/// The message of `sent` to the callee whose first line starts with `start`
/// and whose To carries `tag`.
fn to_fork<'a>(sent: &'a [(String, SocketAddr)], start: &str, tag: &str) -> Option<&'a String> {
    sent.iter()
        .find(|(text, to)| {
            *to == callee()
                && text.starts_with(start)
                && header(text, "To").contains(&format!("tag={tag}"))
        })
        .map(|(text, _)| text)
}

/// Ends an answered call from the caller's side, with every answer the
/// callee owes, and checks that the core holds nothing afterwards.
fn hang_up_and_expect_nothing_left(h: &mut Harness) {
    hang_up_at(h, 2);
}

/// The same, with the CSeq of the caller's BYE, for a caller that has sent
/// other requests before it.
fn hang_up_at(h: &mut Harness, cseq: u32) {
    h.receive(&h.caller_request("BYE", cseq, "bye1", &[], ""), caller());
    let sent = h.sent();
    let bye = to_fork(&sent, "BYE ", "b1").expect("BYE to the callee that answered");
    h.receive(&response(bye, "200 OK", "b1", &[], ""), callee());
    h.advance(Duration::from_secs(200));
    assert_eq!(h.core.held(), Holding::default());
}

/// A second 2xx with another tag is another phone that answered. It gets its
/// ACK and then a BYE, in its own dialog, and the call goes on (RFC 3261 13.2.2.4).
#[test]
fn a_second_2xx_from_another_fork_is_acknowledged_and_ended() {
    let mut h = Harness::new(None);
    h.answered(CALLER_SDP, &[], &[]);
    let ours = h.ours.clone();
    h.receive(&response(&ours, "200 OK", "b2", &[], CALLEE_SDP), callee());
    let sent = h.sent();
    assert!(to_fork(&sent, "ACK ", "b2").is_some(), "{sent:?}");
    let bye = to_fork(&sent, "BYE ", "b2")
        .unwrap_or_else(|| panic!("no BYE to the second fork: {sent:?}"))
        .clone();
    // Nothing for the call itself.
    assert!(to_fork(&sent, "BYE ", "b1").is_none(), "{sent:?}");
    assert!(sent.iter().all(|(_, to)| *to != caller()), "{sent:?}");
    assert_eq!(h.core.calls(), 1);

    // Its repeat, after our BYE, is acknowledged and ended again.
    h.receive(&response(&ours, "200 OK", "b2", &[], CALLEE_SDP), callee());
    let sent = h.sent();
    assert!(to_fork(&sent, "ACK ", "b2").is_some(), "{sent:?}");
    let again = to_fork(&sent, "BYE ", "b2").expect("BYE again").clone();
    h.receive(&response(&bye, "200 OK", "b2", &[], ""), callee());
    h.receive(&response(&again, "481 No Dialog", "b2", &[], ""), callee());

    hang_up_and_expect_nothing_left(&mut h);
}

/// Two phones ring, the second one answers. The BYE at the end goes to the
/// one that answered, and the other's early dialog does not stay behind.
#[test]
fn the_fork_that_answers_is_the_one_the_call_keeps() {
    let mut h = Harness::new(None);
    let ours = start_call(&mut h, &[]);
    h.receive(&response(&ours, "180 Ringing", "b2", &[], ""), callee());
    h.receive(&response(&ours, "180 Ringing", "b1", &[], ""), callee());
    h.receive(&response(&ours, "200 OK", "b1", &[], CALLEE_SDP), callee());
    let sent = h.sent();
    assert!(to_fork(&sent, "ACK ", "b1").is_some(), "{sent:?}");
    let (ok, _) = sent
        .iter()
        .find(|(text, to)| text.starts_with("SIP/2.0 200") && *to == caller())
        .expect("200 to the caller")
        .clone();
    h.ok = ok;
    h.receive(&h.caller_request("ACK", 1, "ack1", &[], ""), caller());
    h.sent();

    hang_up_and_expect_nothing_left(&mut h);
}

/// The caller cancels while two phones ring, and one of them answers just
/// then, the one whose 180 came second. Its 2xx is acknowledged and ended
/// in its own dialog, and nothing stays behind.
#[test]
fn a_fork_that_answers_as_the_caller_cancels_is_ended_in_its_own_dialog() {
    let mut h = Harness::new(None);
    let ours = start_call(&mut h, &[]);
    h.receive(&response(&ours, "180 Ringing", "b1", &[], ""), callee());
    h.receive(&response(&ours, "180 Ringing", "b2", &[], ""), callee());
    h.sent();
    let cancel = format!(
        "CANCEL sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKinv\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: c1@test\r\nCSeq: 1 CANCEL\r\nContent-Length: 0\r\n\r\n"
    );
    h.receive(&cancel, caller());
    let sent = h.sent();
    assert!(starting(&sent, "CANCEL ", callee()), "{sent:?}");
    let (terminated, _) = sent
        .iter()
        .find(|(text, to)| text.starts_with("SIP/2.0 487") && *to == caller())
        .expect("487 to the caller")
        .clone();
    let ack = format!(
        "ACK sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKinv\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: {}\r\nCall-ID: c1@test\r\nCSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n",
        header(&terminated, "To"),
    );
    h.receive(&ack, caller());
    h.sent();

    h.receive(&response(&ours, "200 OK", "b2", &[], CALLEE_SDP), callee());
    let sent = h.sent();
    assert!(to_fork(&sent, "ACK ", "b2").is_some(), "{sent:?}");
    let bye = to_fork(&sent, "BYE ", "b2")
        .unwrap_or_else(|| panic!("no BYE to the fork that answered: {sent:?}"))
        .clone();
    h.receive(&response(&bye, "200 OK", "b2", &[], ""), callee());

    h.advance(Duration::from_secs(200));
    assert_eq!(h.core.held(), Holding::default());
}

/// Two phones ring and neither ever answers the CANCEL: when the INVITE is
/// given up, both early dialogs go.
#[test]
fn giving_up_a_cancelled_invite_drops_every_early_fork() {
    let mut h = Harness::with_timer_c(None, Duration::from_secs(20));
    let ours = start_call(&mut h, &[]);
    h.receive(&response(&ours, "180 Ringing", "b1", &[], ""), callee());
    h.receive(&response(&ours, "180 Ringing", "b2", &[], ""), callee());
    // Timer C cancels; the callee side stays silent. The caller's 480 is
    // never acknowledged either, which changes nothing here.
    h.advance(Duration::from_secs(400));
    assert_eq!(h.core.held(), Holding::default());
}

/// Found by fuzzing: the same with a phone that rang reliably and never
/// answered our PRACK. Giving up the INVITE must still end its dialog.
#[test]
fn giving_up_a_cancelled_invite_ends_a_reliable_fork_whose_prack_went_unanswered() {
    let mut h = Harness::new(None);
    let ours = start_call(&mut h, &[]);
    let ringing = response(
        &ours,
        "180 Ringing",
        "b1",
        &[("Require", "100rel"), ("RSeq", "1")],
        "",
    );
    h.receive(&ringing, callee());
    // The caller gives up; the callee side never says another word.
    let (_, from) = (0, caller());
    let cancel = format!(
        "CANCEL sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKinv\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: c1@test\r\nCSeq: 1 CANCEL\r\nContent-Length: 0\r\n\r\n"
    );
    h.receive(&cancel, from);
    h.advance(Duration::from_secs(3_600));
    assert_eq!(h.core.held(), Holding::default());
}

/// Found by fuzzing: a callee that says only 100 Trying and then nothing.
/// A 100 is a provisional response, so our CANCEL may go after it (RFC 3261
/// 9.1). Taken as none, the CANCEL waited for ever after Timer C, and so
/// did the call and our INVITE, which has no Timer B once a provisional
/// came (17.1.1.2).
#[test]
fn a_callee_that_only_says_100_is_cancelled_and_nothing_is_left() {
    let mut h = Harness::new(None);
    let ours = start_call(&mut h, &[]);
    h.receive(&response(&ours, "100 Trying", "b1", &[], ""), callee());
    h.advance(sip_server::TIMER_C + Duration::from_secs(1));
    let sent = h.sent();
    assert!(starting(&sent, "CANCEL ", callee()), "{sent:?}");
    assert!(starting(&sent, "SIP/2.0 480", caller()), "{sent:?}");
    h.advance(Duration::from_secs(3_600));
    assert_eq!(h.core.held(), Holding::default());
}

/// One phone rings, and another, whose 180 we never saw, refuses. The final
/// response ends our INVITE, so the first phone's early dialog must go with
/// it (found by the chaos test with forks).
#[test]
fn a_refusal_from_a_fork_we_had_not_heard_ends_the_other_early_forks() {
    let mut h = Harness::new(None);
    let ours = start_call(&mut h, &[]);
    h.receive(&response(&ours, "180 Ringing", "b2", &[], ""), callee());
    h.receive(&response(&ours, "486 Busy Here", "b1", &[], ""), callee());
    let sent = h.sent();
    assert!(starting(&sent, "ACK ", callee()), "{sent:?}");
    let (busy, _) = sent
        .iter()
        .find(|(text, to)| text.starts_with("SIP/2.0 486") && *to == caller())
        .expect("486 to the caller")
        .clone();
    let ack = format!(
        "ACK sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKinv\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: {}\r\nCall-ID: c1@test\r\nCSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n",
        header(&busy, "To"),
    );
    h.receive(&ack, caller());
    h.advance(Duration::from_secs(200));
    assert_eq!(h.core.held(), Holding::default());
}

// ---- Congestion: a busy core answers new calls with 503 ----

/// Caller `n`'s INVITE, from its own address.
fn invite_from(n: u8) -> (String, SocketAddr) {
    let from: SocketAddr = format!("192.0.2.{}:5060", 100 + n).parse().unwrap();
    let text = format!(
        "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {from};branch=z9hG4bKinv{n}\r\n\
Max-Forwards: 70\r\nFrom: <sip:caller{n}@192.0.2.10>;tag=a{n}\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: busy{n}@test\r\nCSeq: 1 INVITE\r\nContact: <sip:caller{n}@{from}>\r\n\
Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{CALLER_SDP}",
        CALLER_SDP.len()
    );
    (text, from)
}

/// The same caller's request on its INVITE's branch: CANCEL, or the ACK of
/// a final error with this To.
fn on_invite(n: u8, method: &str, to: &str) -> String {
    format!(
        "{method} sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.{}:5060;branch=z9hG4bKinv{n}\r\n\
Max-Forwards: 70\r\nFrom: <sip:caller{n}@192.0.2.10>;tag=a{n}\r\nTo: {to}\r\n\
Call-ID: busy{n}@test\r\nCSeq: 1 {method}\r\nContent-Length: 0\r\n\r\n",
        100 + u16::from(n)
    )
}

fn options(n: u8) -> String {
    format!(
        "OPTIONS sip:telesto@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.9:5060;branch=z9hG4bKopt{n}\r\n\
Max-Forwards: 70\r\nFrom: <sip:proxy@192.0.2.9>;tag=p{n}\r\nTo: <sip:telesto@192.0.2.1>\r\n\
Call-ID: opt{n}@test\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
    )
}

fn proxy() -> SocketAddr {
    "192.0.2.9:5060".parse().unwrap()
}

fn limit(calls: usize) -> Admission {
    Admission {
        max_setup: Some(calls),
        ..Admission::default()
    }
}

/// Sends caller `n`'s INVITE and expects it to be taken: 100 to the caller
/// and our INVITE to the callee, which is returned.
fn taken(h: &mut Harness, n: u8) -> String {
    let (invite, from) = invite_from(n);
    h.receive(&invite, from);
    let sent = h.sent();
    assert!(starting(&sent, "SIP/2.0 100", from), "{sent:?}");
    sent.into_iter()
        .find(|(text, to)| text.starts_with("INVITE ") && *to == callee())
        .expect("our INVITE to the callee")
        .0
}

/// Sends caller `n`'s INVITE and expects 503 with Retry-After and nothing
/// else: no 100, and nothing to the callee. Acknowledges the 503.
fn refused(h: &mut Harness, n: u8) {
    let (invite, from) = invite_from(n);
    h.receive(&invite, from);
    let sent = h.sent();
    assert_eq!(sent.len(), 1, "{sent:?}");
    let (busy, to) = &sent[0];
    assert!(busy.starts_with("SIP/2.0 503") && *to == from, "{sent:?}");
    assert_eq!(header(busy, "Retry-After"), "1");
    h.receive(&on_invite(n, "ACK", header(busy, "To")), from);
    assert!(h.sent().is_empty());
}

#[test]
fn a_core_at_its_setup_limit_answers_new_calls_and_options_with_503() {
    let mut h = Harness::with_admission(None, sip_server::TIMER_C, limit(2));
    let first = taken(&mut h, 1);
    let second = taken(&mut h, 2);
    assert_eq!(h.core.in_setup(), 2);
    assert!(h.core.busy());

    refused(&mut h, 3);
    refused(&mut h, 4);
    h.receive(&options(1), proxy());
    let sent = h.sent();
    assert!(starting(&sent, "SIP/2.0 503", proxy()), "{sent:?}");
    assert_eq!(header(&sent[0].0, "Retry-After"), "1");
    let stats = h.core.stats();
    assert_eq!((stats.calls_refused, stats.busy_periods), (2, 1));
    assert_eq!(h.core.calls(), 2);

    // Requests of calls in progress are never refused: a response from a
    // callee, and a caller's CANCEL.
    h.receive(&response(&first, "180 Ringing", "b1", &[], ""), callee());
    let sent = h.sent();
    assert!(
        sent.iter().any(|(text, _)| text.starts_with("SIP/2.0 180")),
        "{sent:?}"
    );
    h.receive(
        &on_invite(2, "CANCEL", "<sip:4100@192.0.2.1>"),
        invite_from(2).1,
    );
    let sent = h.sent();
    assert!(starting(&sent, "SIP/2.0 200", invite_from(2).1), "{sent:?}");
    assert!(starting(&sent, "SIP/2.0 487", invite_from(2).1), "{sent:?}");

    // The cancelled call left setup, so there is room for one again.
    assert_eq!(h.core.in_setup(), 1);
    assert!(!h.core.busy());
    h.receive(&options(2), proxy());
    assert!(starting(&h.sent(), "SIP/2.0 200", proxy()));
    let third = taken(&mut h, 5);
    refused(&mut h, 6);

    // An answered call is no longer in setup either.
    h.receive(&response(&first, "200 OK", "b1", &[], CALLEE_SDP), callee());
    h.sent();
    assert_eq!(h.core.in_setup(), 1);
    taken(&mut h, 7);
    assert_eq!(h.core.stats().busy_periods, 2);
    let _ = (second, third);
}

/// Out of media ports is congestion: the caller gets 503 with
/// Retry-After, as from a busy core, and it is counted. A callee's own 503
/// is not ours: it passes on without Retry-After and is not counted.
#[test]
fn out_of_media_ports_is_congestion_but_a_callees_503_is_not() {
    let mut h = Harness::new(None);
    h.media.ports = Some(0);
    let (invite, from) = invite_from(1);
    h.receive(&invite, from);
    let sent = h.sent();
    let (full, _) = sent
        .iter()
        .find(|(text, to)| text.starts_with("SIP/2.0 503") && *to == from)
        .unwrap_or_else(|| panic!("503 to the caller in {sent:?}"));
    assert_eq!(header(full, "Retry-After"), "1");
    assert!(!sent.iter().any(|(_, to)| *to == callee()), "{sent:?}");
    assert_eq!(h.core.stats().media_refused, 1);

    h.media.ports = None;
    let (invite, from) = invite_from(2);
    h.receive(&invite, from);
    let ours = h
        .sent()
        .into_iter()
        .find(|(text, to)| text.starts_with("INVITE ") && *to == callee())
        .expect("our INVITE to the callee")
        .0;
    h.receive(
        &response(&ours, "503 Service Unavailable", "b1", &[], ""),
        callee(),
    );
    let sent = h.sent();
    let (theirs, _) = sent
        .iter()
        .find(|(text, to)| text.starts_with("SIP/2.0 503") && *to == from)
        .unwrap_or_else(|| panic!("503 to the caller in {sent:?}"));
    assert!(!has_header(theirs, "Retry-After"), "{theirs}");
    assert_eq!(h.core.stats().media_refused, 1);
}

#[test]
fn refused_calls_leave_nothing_behind() {
    let mut h = Harness::with_admission(None, Duration::from_secs(20), limit(1));
    taken(&mut h, 1);
    for n in 2..40 {
        refused(&mut h, n);
    }
    assert_eq!(h.core.calls(), 1);
    // The one call that was taken runs out by Timer C; then every timer.
    h.advance(Duration::from_secs(400));
    assert_eq!(h.core.in_setup(), 0);
    assert_eq!(h.core.held(), Holding::default());
}

#[test]
fn a_core_whose_socket_dropped_datagrams_is_busy_for_a_while() {
    let mut h = Harness::with_admission(
        None,
        sip_server::TIMER_C,
        Admission {
            drops_hold: Hold::For(Duration::from_secs(1)),
            ..Admission::default()
        },
    );
    // The count as first read is where the socket stood, not a rise.
    h.core.receive_drops(7, h.now);
    taken(&mut h, 1);

    h.core.receive_drops(12, h.now);
    assert!(h.core.busy());
    refused(&mut h, 2);
    // The same count again is no new drop, and with a fixed hold, having
    // caught up does not end the busy time early.
    h.advance(Duration::from_millis(600));
    h.core.receive_drops(12, h.now);
    h.core.caught_up();
    h.receive(&options(1), proxy());
    assert!(starting(&h.sent(), "SIP/2.0 503", proxy()));

    h.advance(Duration::from_millis(500));
    h.receive(&options(2), proxy());
    assert!(starting(&h.sent(), "SIP/2.0 200", proxy()));
    taken(&mut h, 3);
    let stats = h.core.stats();
    assert_eq!((stats.receive_drops, stats.calls_refused), (5, 1));

    // The kernel's counter wraps at 2^32.
    h.core.receive_drops(u32::MAX, h.now);
    h.advance(Duration::from_secs(2));
    h.core.receive_drops(3, h.now);
    assert!(h.core.busy());
    assert_eq!(h.core.stats().receive_drops, 5 + (u32::MAX - 12) as u64 + 4);
}

/// By default the core is busy from a kernel drop until it has read its
/// socket empty, however long that takes.
#[test]
fn a_core_whose_socket_dropped_datagrams_is_busy_until_it_has_caught_up() {
    let mut h = Harness::new(None);
    h.core.receive_drops(0, h.now);
    taken(&mut h, 1);

    h.core.receive_drops(3, h.now);
    assert!(h.core.busy());
    refused(&mut h, 2);
    // Time alone does not end it.
    h.advance(Duration::from_secs(30));
    // Resends of the first call's INVITE, which nobody answers.
    h.sent();
    refused(&mut h, 3);
    h.receive(&options(1), proxy());
    assert!(starting(&h.sent(), "SIP/2.0 503", proxy()));

    h.core.caught_up();
    assert!(!h.core.busy());
    h.receive(&options(2), proxy());
    assert!(starting(&h.sent(), "SIP/2.0 200", proxy()));
    taken(&mut h, 4);
    let stats = h.core.stats();
    assert_eq!(
        (stats.receive_drops, stats.calls_refused, stats.busy_periods),
        (3, 2, 1)
    );
}

// ---- Signals: INFO and MESSAGE ----

/// What a module saw of one signal.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Got {
    id: SignalId,
    kind: Kind,
    call: Option<u64>,
    leg: Option<usize>,
    passed_on: bool,
    cause: Option<Cause>,
    from: String,
    to: String,
    content_type: String,
    body: String,
    wire_id: String,
    code: Option<u16>,
    key: Option<(char, u32)>,
    heard: Option<Vec<u8>>,
    module: Option<usize>,
}

/// A word for the module of a name, about a call and a leg or none.
type WordTo = (String, Option<u64>, Option<usize>, Vec<u8>);

/// What the test tells a module to do on its next turn.
#[derive(Default)]
struct Orders {
    answers: Vec<(SignalId, Reply)>,
    sends: Vec<(u64, usize, Kind, String, String)>,
    /// Follow the call of the next signal of this kind, as it arrives.
    follow_on: Option<Kind>,
    /// Follow or stop following these calls on the next turn.
    follows: Vec<u64>,
    unfollows: Vec<u64>,
    /// Have a stage hear a leg of a call, or stop.
    listens: Vec<(u64, usize, bool)>,
    /// A word for this module's stage on a leg of a call.
    tells: Vec<(u64, usize, Vec<u8>)>,
    /// A word for the module of a name.
    words: Vec<WordTo>,
    /// Whether it sends every word it gets back to its sender.
    echoes: bool,
    /// Hold the next new call while this module decides (`hold_call`).
    hold_next: bool,
    /// Hold a call whose callees are all gone, in answer to its
    /// `Kind::CalleeEnded`, to try another target.
    hold_on_gone: bool,
    /// What it decides for a call on the next turn: `route`, `answer`,
    /// `hold`, `busy`, or a target to dial.
    decides: Vec<(u64, &'static str)>,
}

/// A module for tests: records what it sees, says what it is told to.
struct Probe {
    /// The name other modules reach it by; set before the core has it.
    name: String,
    kinds: Vec<Kind>,
    says: Verdict,
    seen: Rc<RefCell<Vec<Got>>>,
    orders: Rc<RefCell<Orders>>,
}

type Watch = (Rc<RefCell<Vec<Got>>>, Rc<RefCell<Orders>>);

fn probe(kinds: &[Kind], says: Verdict) -> (Box<dyn Module>, Watch) {
    let seen = Rc::new(RefCell::new(Vec::new()));
    let orders = Rc::new(RefCell::new(Orders::default()));
    let module = Probe {
        name: String::new(),
        kinds: kinds.to_vec(),
        says,
        seen: seen.clone(),
        orders: orders.clone(),
    };
    (Box::new(module), (seen, orders))
}

impl Module for Probe {
    fn kinds(&self) -> &[Kind] {
        &self.kinds
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn signal(&mut self, signal: &Signal<'_>, actions: &mut Actions) -> Verdict {
        let mut orders = self.orders.borrow_mut();
        if let (Kind::Word, Some(sender), true) = (signal.kind, signal.module, orders.echoes) {
            actions.word_back(sender, signal.call, signal.leg, signal.body);
        }
        if orders.follow_on == Some(signal.kind) {
            orders.follow_on = None;
            actions.follow(signal.call.unwrap());
        }
        if signal.kind == Kind::CallStarted && orders.hold_next {
            orders.hold_next = false;
            actions.hold_call(signal.call.unwrap());
        }
        if signal.kind == Kind::CalleeEnded && orders.hold_on_gone {
            actions.hold_call(signal.call.unwrap());
        }
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        self.seen.borrow_mut().push(Got {
            id: signal.id,
            kind: signal.kind,
            call: signal.call,
            leg: signal.leg,
            passed_on: signal.passed_on,
            cause: signal.cause,
            from: text(signal.from),
            to: text(signal.to),
            content_type: text(signal.content_type),
            body: text(signal.body),
            wire_id: text(signal.wire_id),
            code: signal.code,
            key: signal.key.map(|key| (char::from(key.key), key.held_ms)),
            heard: signal.heard.map(<[_]>::to_vec),
            module: signal.module,
        });
        self.says.clone()
    }

    fn poll(&mut self, _: Instant, actions: &mut Actions) {
        let mut orders = self.orders.borrow_mut();
        for (id, reply) in orders.answers.drain(..) {
            actions.answer(id, reply);
        }
        for (call, leg, kind, content_type, body) in orders.sends.drain(..) {
            actions.send(call, leg, kind, &content_type, body.as_bytes());
        }
        for call in orders.follows.drain(..) {
            actions.follow(call);
        }
        for call in orders.unfollows.drain(..) {
            actions.unfollow(call);
        }
        for (to, call, leg, word) in orders.words.drain(..) {
            actions.word(&to, call, leg, &word);
        }
        for (call, leg, word) in orders.tells.drain(..) {
            actions.tell(call, leg, &word);
        }
        for (call, what) in orders.decides.drain(..) {
            match what {
                "route" => actions.route_call(call),
                "answer" => actions.answer_call(call),
                "hold" => actions.hold_call(call),
                "busy" => actions.end_call(call, Cause::Busy),
                target => actions.dial(call, target),
            }
        }
        for (call, leg, on) in orders.listens.drain(..) {
            if on {
                actions.listen(call, leg, Box::new(Deaf));
            } else {
                actions.stop_listening(call, leg);
            }
        }
    }
}

const BOTH: [Kind; 2] = [Kind::Info, Kind::Message];

/// A request with content from the caller, in the dialog of `to`, which is
/// the To of a response of ours.
fn caller_signal(to: &str, method: &str, cseq: u32, content_type: &str, body: &str) -> String {
    format!(
        "{method} sip:telesto@192.0.2.1:5060 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKc{method}{cseq}\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: {to}\r\nCall-ID: c1@test\r\nCSeq: {cseq} {method}\r\n\
Content-Type: {content_type}\r\nInfo-Package: test\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// A request with content from the callee that answered with tag `b1`, in
/// the dialog of our INVITE `ours`.
fn callee_signal(ours: &str, method: &str, cseq: u32, content_type: &str, body: &str) -> String {
    format!(
        "{method} sip:telesto@192.0.2.1:5060 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLEE};branch=z9hG4bKe{method}{cseq}\r\n\
Max-Forwards: 70\r\nFrom: {};tag=b1\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: {cseq} {method}\r\n\
Content-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
        header(ours, "To"),
        header(ours, "From"),
        header(ours, "Call-ID"),
        body.len()
    )
}

/// A MESSAGE outside any session, from a proxy.
fn message_outside(n: u8, body: &str) -> String {
    format!(
        "MESSAGE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.9:5060;branch=z9hG4bKmsg{n}\r\n\
Max-Forwards: 70\r\nFrom: <sip:system@192.0.2.9>;tag=m{n}\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: msg{n}@test\r\nCSeq: 1 MESSAGE\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// The answer of the side a request was passed over to.
fn answer_to(request: &str, status: &str, content_type: &str, body: &str) -> String {
    let mut text = format!("SIP/2.0 {status}\r\n");
    for name in ["Via", "From", "To", "Call-ID", "CSeq"] {
        text.push_str(&format!("{name}: {}\r\n", header(request, name)));
    }
    if !body.is_empty() {
        text.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    text
}

fn only(sent: &[(String, SocketAddr)], to: SocketAddr) -> &str {
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].1, to, "{sent:?}");
    &sent[0].0
}

/// In a bridge an INFO is passed over to the other leg with its content,
/// the far side's answer goes back to the sender with its content, and a
/// module of that kind gets a copy whose verdict is not used.
#[test]
fn an_info_in_a_bridge_is_passed_over_and_the_far_answer_passed_back() {
    let (module, (seen, _)) = probe(&BOTH, Verdict::Taken(Reply::status(403, "Never used")));
    let mut h = Harness::with_modules(Signals::default(), vec![module]);
    h.answered(CALLER_SDP, &[], &[]);
    let to = header(&h.ok, "To").to_string();

    h.receive(
        &caller_signal(&to, "INFO", 2, "application/x-test", "ping"),
        caller(),
    );
    let sent = h.sent();
    let passed = only(&sent, callee()).to_string();
    assert!(passed.starts_with("INFO sip:peer@"), "{passed}");
    assert!(header(&passed, "To").contains("tag=b1"), "{passed}");
    assert_eq!(header(&passed, "Content-Type"), "application/x-test");
    assert_eq!(header(&passed, "Info-Package"), "test");
    assert_eq!(body(&passed), "ping");

    let got = seen.borrow().clone();
    assert_eq!(got.len(), 1);
    assert!(got[0].passed_on);
    assert_eq!(
        (got[0].kind, got[0].leg, got[0].body.as_str()),
        (Kind::Info, Some(0), "ping")
    );
    assert_eq!(got[0].content_type, "application/x-test");
    assert_eq!(got[0].from, "sip:alice@192.0.2.10");
    assert!(got[0].call.is_some());

    h.receive(
        &answer_to(&passed, "200 OK", "text/plain", "pong"),
        callee(),
    );
    let sent = h.sent();
    let answer = only(&sent, caller());
    assert!(answer.starts_with("SIP/2.0 200 OK"), "{answer}");
    assert_eq!(header(answer, "CSeq"), "2 INFO");
    assert_eq!(header(answer, "Content-Type"), "text/plain");
    assert_eq!(body(answer), "pong");

    let stats = h.core.stats();
    assert_eq!(
        (stats.signals, stats.signals_passed_on, stats.signals_taken),
        (1, 1, 0)
    );
    hang_up_and_expect_nothing_left(&mut h);
}

/// A key press that comes as a SIP INFO is a key press: the modules that
/// named key presses are told which key, for how long and on which leg,
/// in either of the two bodies in use. An INFO that carries none is not.
#[test]
fn a_key_press_in_an_info_is_a_key_press() {
    let (module, (seen, _)) = probe(&[Kind::Key], Verdict::NotMine);
    let mut h = Harness::with_modules(Signals::default(), vec![module]);
    h.answered(CALLER_SDP, &[], &[]);
    let to = header(&h.ok, "To").to_string();
    let callee_to = h.ours.clone();
    let mut cseq = 2;
    let mut press = |h: &mut Harness, from_caller: bool, content_type: &str, body: &str| {
        let request = if from_caller {
            caller_signal(&to, "INFO", cseq, content_type, body)
        } else {
            callee_signal(&callee_to, "INFO", cseq, content_type, body)
        };
        cseq += 1;
        h.receive(&request, if from_caller { caller() } else { callee() });
        h.sent();
    };
    press(
        &mut h,
        true,
        "application/dtmf-relay",
        "Signal=5\r\nDuration=160\r\n",
    );
    press(
        &mut h,
        false,
        "application/dtmf-relay",
        "Signal= *\r\nDuration= 250\r\n",
    );
    press(&mut h, true, "application/dtmf", "#");
    press(
        &mut h,
        true,
        "application/dtmf-relay",
        "Signal=11\r\nDuration=90\r\n",
    );
    press(&mut h, true, "application/dtmf-relay", "Signal=d\r\n");
    // Not key presses.
    press(
        &mut h,
        true,
        "application/dtmf-relay",
        "Signal=x\r\nDuration=160\r\n",
    );
    press(&mut h, true, "application/x-test", "5");

    let got: Vec<_> = seen
        .borrow()
        .iter()
        .map(|got| (got.kind, got.leg, got.key))
        .collect();
    assert_eq!(
        got,
        [
            (Kind::Key, Some(0), Some(('5', 160))),
            (Kind::Key, Some(1), Some(('*', 250))),
            (Kind::Key, Some(0), Some(('#', 0))),
            (Kind::Key, Some(0), Some(('#', 90))),
            (Kind::Key, Some(0), Some(('D', 0))),
        ]
    );
    assert_eq!(h.core.stats().keys, 5);
}

/// A key press that the media side saw as RTP events is the same key
/// press: the key by its name, on the leg whose endpoint it came on.
#[test]
fn a_key_press_in_rtp_events_is_the_same_key_press() {
    let (module, (seen, _)) = probe(&[Kind::Key], Verdict::NotMine);
    let mut h = Harness::with_modules(Signals::default(), vec![module]);
    h.answered(CALLER_SDP, &[], &[]);
    let endpoints = h.media.live.to_vec();
    let (caller_side, callee_side) = (
        endpoints[0].min(endpoints[1]),
        endpoints[0].max(endpoints[1]),
    );
    h.core.key_from_media(caller_side, 5, 100, &mut h.media);
    h.core.key_from_media(callee_side, 11, 80, &mut h.media);
    // An event that is no key, and an endpoint of no call.
    h.core.key_from_media(caller_side, 36, 80, &mut h.media);
    h.core.key_from_media(9_999, 1, 80, &mut h.media);
    let got: Vec<_> = seen
        .borrow()
        .iter()
        .map(|got| (got.kind, got.leg, got.key))
        .collect();
    assert_eq!(
        got,
        [
            (Kind::Key, Some(0), Some(('5', 100))),
            (Kind::Key, Some(1), Some(('#', 80))),
        ]
    );
    assert_eq!(h.core.stats().keys, 2);
}

/// A probe with a name, for words between modules.
fn named(name: &str) -> (Box<dyn Module>, Watch) {
    let seen = Rc::new(RefCell::new(Vec::new()));
    let orders = Rc::new(RefCell::new(Orders::default()));
    let module = Probe {
        name: name.to_string(),
        kinds: Vec::new(),
        says: Verdict::NotMine,
        seen: seen.clone(),
        orders: orders.clone(),
    };
    (Box::new(module), (seen, orders))
}

/// Modules use each other: a word for the module of a name comes
/// to that module and no other, with its content, the call and leg it is
/// about, and the sender's name and place; the answer goes back to the
/// sender's place. A word for a name no module has goes nowhere, and two
/// modules that answer each other without end are cut off.
#[test]
fn a_word_reaches_the_module_of_its_name_and_the_answer_its_sender() {
    let (asker, (asked, orders)) = named("asker");
    let (service, (served, service_orders)) = named("service");
    let (other, (others, _)) = probe(&[Kind::Word], Verdict::NotMine);
    let mut h = Harness::with_modules(Signals::default(), vec![asker, other, service]);

    service_orders.borrow_mut().echoes = true;
    orders
        .borrow_mut()
        .words
        .push(("service".to_string(), Some(7), Some(1), b"listen".to_vec()));
    orders
        .borrow_mut()
        .words
        .push(("nobody".to_string(), None, None, b"lost".to_vec()));
    orders
        .borrow_mut()
        .words
        .push((String::new(), None, None, b"lost".to_vec()));
    h.turn();

    let word = |got: &Got| {
        (
            got.kind,
            got.call,
            got.leg,
            got.from.clone(),
            got.module,
            got.body.clone(),
        )
    };
    let at_service: Vec<_> = served.borrow().iter().map(word).collect();
    assert_eq!(
        at_service,
        [(
            Kind::Word,
            Some(7),
            Some(1),
            "asker".to_string(),
            Some(0),
            "listen".to_string()
        )]
    );
    // The answer came back from the service, which is at place 2.
    let at_asker: Vec<_> = asked.borrow().iter().map(word).collect();
    assert_eq!(
        at_asker,
        [(
            Kind::Word,
            Some(7),
            Some(1),
            "service".to_string(),
            Some(2),
            "listen".to_string()
        )]
    );
    assert!(others.borrow().is_empty(), "a word is for one module");
    let stats = h.core.stats();
    assert_eq!((stats.words, stats.words_lost), (2, 2));

    // Both answer every word: the chain is cut, and the core goes on.
    orders.borrow_mut().echoes = true;
    orders
        .borrow_mut()
        .words
        .push(("service".to_string(), None, None, b"again".to_vec()));
    h.turn();
    let stats = h.core.stats();
    assert_eq!((stats.words, stats.words_lost), (2 + 64, 2 + 1));
    assert_eq!(asked.borrow().len() + served.borrow().len(), 2 + 64);
}

/// A stage that hears nothing.
struct Deaf;

impl signal::Stage for Deaf {
    fn hear(&mut self, _: &[i16], _: bool) -> Option<signal::Report> {
        None
    }
}

/// A module gives a stage to hear a leg of a call: the media
/// side is told to tap that leg's audio, and what the stage then reports
/// is a signal to that module, with the report and the leg, and to no
/// other module, whatever kinds they named. Two modules listen to the
/// same leg, each with its own stage, and each is told its own.
#[test]
fn a_module_has_a_leg_heard_and_is_told_what_its_stage_reports() {
    let (first, (seen, orders)) = probe(&[Kind::CallAnswered], Verdict::NotMine);
    let (second, (others, other_orders)) = probe(&[Kind::Heard], Verdict::NotMine);
    let mut h = Harness::with_modules(Signals::default(), vec![first, second]);
    h.answered(CALLER_SDP, &[], &[]);
    let call = seen.borrow()[0].call.unwrap();
    let endpoints = h.media.live.to_vec();
    let callee_side = endpoints[0].max(endpoints[1]);
    let opus = Some(Listening {
        codec: session::Codec::Opus,
        number: 111,
        send_number: 111,
    });
    assert!(h.media.taps.is_empty(), "nobody asked");
    // A report before anyone listens is nobody's.
    h.core
        .heard_from_media(callee_side, 0, b"early", &mut h.media);

    // The first module's stage is known by the module's place, 0. The
    // callee sends Opus under the number of our offer to it.
    orders.borrow_mut().listens.push((call, 1, true));
    h.turn();
    assert_eq!(h.media.taps, [(callee_side, 0, opus)]);
    // The second module listens to the same leg, as stage 1.
    other_orders.borrow_mut().listens.push((call, 1, true));
    h.turn();
    assert_eq!(h.media.taps[1], (callee_side, 1, opus));

    h.core
        .heard_from_media(callee_side, 0, b"\x02\xff\x00", &mut h.media);
    h.core
        .heard_from_media(callee_side, 1, b"mine", &mut h.media);
    // An endpoint of no call, and a stage nobody has, say nothing.
    h.core.heard_from_media(9_999, 0, b"x", &mut h.media);
    h.core.heard_from_media(callee_side, 5, b"x", &mut h.media);
    let told = |seen: &Rc<RefCell<Vec<Got>>>| -> Vec<_> {
        seen.borrow()
            .iter()
            .filter(|got| got.kind == Kind::Heard)
            .map(|got| (got.call, got.leg, got.heard.clone()))
            .collect()
    };
    assert_eq!(told(&seen), [(Some(call), Some(1), Some(vec![2, 0xff, 0]))]);
    assert_eq!(
        told(&others),
        [(Some(call), Some(1), Some(b"mine".to_vec()))]
    );
    assert_eq!(h.core.stats().heard, 2);

    // A word from each module goes to its own stage on that leg; one for
    // a leg the module has no stage on goes nowhere.
    orders.borrow_mut().tells.push((call, 1, b"send".to_vec()));
    orders.borrow_mut().tells.push((call, 0, b"lost".to_vec()));
    other_orders
        .borrow_mut()
        .tells
        .push((call, 1, b"too".to_vec()));
    h.turn();
    assert_eq!(
        h.media.tells,
        [
            (callee_side, 0, b"send".to_vec()),
            (callee_side, 1, b"too".to_vec())
        ]
    );

    // The first stops: its stage is taken away, a late report of it is
    // nobody's, and the second hears on. A call that never was is not
    // listened to.
    orders.borrow_mut().listens.push((call, 1, false));
    orders.borrow_mut().listens.push((call + 77, 0, true));
    h.turn();
    assert_eq!(h.media.taps.len(), 3);
    assert_eq!(h.media.taps[2], (callee_side, 0, None));
    h.core
        .heard_from_media(callee_side, 0, b"late", &mut h.media);
    h.core
        .heard_from_media(callee_side, 1, b"more", &mut h.media);
    assert_eq!(told(&seen).len(), 1);
    assert_eq!(told(&others).len(), 2);
    assert_eq!(h.core.stats().heard, 3);
    hang_up_and_expect_nothing_left(&mut h);
}

/// The callee's answer without telephone events.
fn callee_sdp_without_events() -> String {
    CALLEE_SDP
        .replace("RTP/AVP 111 101", "RTP/AVP 111")
        .replace("a=rtpmap:101 telephone-event/48000\r\n", "")
}

/// A key press that comes as a SIP INFO goes to a leg that takes
/// telephone events as those: the relay is told to send it, the sender is
/// answered here, and no INFO goes to the other leg.
#[test]
fn a_key_press_in_an_info_goes_on_as_telephone_events() {
    let (module, (seen, _)) = probe(&[Kind::Key, Kind::Info], Verdict::NotMine);
    let mut h = Harness::with_modules(Signals::default(), vec![module]);
    h.answered(CALLER_SDP, &[], &[]);
    let to = header(&h.ok, "To").to_string();
    let callee_side = *h.media.live.iter().max().unwrap();

    h.receive(
        &caller_signal(
            &to,
            "INFO",
            2,
            "application/dtmf-relay",
            "Signal=5\r\nDuration=160\r\n",
        ),
        caller(),
    );
    let sent = h.sent();
    let answer = only(&sent, caller());
    assert!(answer.starts_with("SIP/2.0 200 OK"), "{answer}");
    assert!(sent.iter().all(|(_, to)| *to != callee()), "{sent:?}");
    // The callee's number for events is 101; key 5 is event 5.
    assert_eq!(h.media.keys, [(callee_side, 101, 5, 160)]);

    // Modules see the INFO as one that went on, and the key press.
    let got: Vec<_> = seen
        .borrow()
        .iter()
        .map(|got| (got.kind, got.passed_on, got.key))
        .collect();
    assert_eq!(
        got,
        [
            (Kind::Info, true, None),
            (Kind::Key, false, Some(('5', 160)))
        ]
    );
    let stats = h.core.stats();
    assert_eq!((stats.keys, stats.keys_converted), (1, 1));
    hang_up_and_expect_nothing_left(&mut h);
}

/// Toward a leg without telephone events an INFO stays an INFO.
#[test]
fn a_key_press_in_an_info_stays_an_info_for_a_leg_without_events() {
    let mut h = Harness::new(None);
    h.answered_with(CALLER_SDP, &callee_sdp_without_events(), &[], &[]);
    let to = header(&h.ok, "To").to_string();
    h.receive(
        &caller_signal(
            &to,
            "INFO",
            2,
            "application/dtmf-relay",
            "Signal=5\r\nDuration=160\r\n",
        ),
        caller(),
    );
    let sent = h.sent();
    let passed = only(&sent, callee());
    assert!(passed.starts_with("INFO sip:peer@"), "{passed}");
    assert_eq!(body(passed), "Signal=5\r\nDuration=160\r\n");
    assert!(h.media.keys.is_empty());
    assert_eq!(h.core.stats().keys_converted, 0);
}

/// A key press that came as telephone events goes to a leg without them
/// as a SIP INFO; to a leg with them nothing more is sent, as the relay
/// passed the events on.
#[test]
fn a_key_press_in_telephone_events_goes_on_as_an_info() {
    let mut h = Harness::new(None);
    h.answered_with(CALLER_SDP, &callee_sdp_without_events(), &[], &[]);
    let caller_side = *h.media.live.iter().min().unwrap();
    h.core.key_from_media(caller_side, 11, 120, &mut h.media);
    let sent = h.sent();
    let info = only(&sent, callee()).to_string();
    assert!(info.starts_with("INFO sip:peer@"), "{info}");
    assert_eq!(header(&info, "Content-Type"), "application/dtmf-relay");
    assert_eq!(body(&info), "Signal=#\r\nDuration=120\r\n");
    // The callee's answer ends there.
    h.receive(&answer_to(&info, "200 OK", "", ""), callee());
    assert!(h.sent().is_empty());
    assert_eq!(h.core.stats().keys_converted, 1);

    // Both legs have events: the key press is a key press and no more.
    let mut h = Harness::new(None);
    h.answered(CALLER_SDP, &[], &[]);
    let caller_side = *h.media.live.iter().min().unwrap();
    h.core.key_from_media(caller_side, 11, 120, &mut h.media);
    assert!(h.sent().is_empty());
    let stats = h.core.stats();
    assert_eq!((stats.keys, stats.keys_converted), (1, 0));
}

/// The other way, with a MESSAGE, and a far side that refuses: its answer
/// is the sender's answer.
#[test]
fn a_message_in_a_bridge_is_passed_over_and_a_refusal_passed_back() {
    let mut h = Harness::new(None);
    h.answered(CALLER_SDP, &[], &[]);
    let ours = h.ours.clone();

    h.receive(
        &callee_signal(&ours, "MESSAGE", 1, "text/plain", "hello"),
        callee(),
    );
    let sent = h.sent();
    let passed = only(&sent, caller()).to_string();
    assert!(passed.starts_with("MESSAGE sip:alice@"), "{passed}");
    assert_eq!(body(&passed), "hello");

    h.receive(
        &answer_to(&passed, "415 Unsupported Media Type", "", ""),
        caller(),
    );
    let sent = h.sent();
    let answer = only(&sent, callee());
    assert!(
        answer.starts_with("SIP/2.0 415 Unsupported Media Type"),
        "{answer}"
    );
    assert_eq!(header(answer, "CSeq"), "1 MESSAGE");
    hang_up_and_expect_nothing_left(&mut h);
}

/// A far side that never answers: the sender is told we are on it, then
/// gets a timeout, and nothing stays behind.
#[test]
fn a_far_side_that_never_answers_a_passed_signal_means_a_timeout_for_the_sender() {
    let mut h = Harness::new(None);
    h.answered(CALLER_SDP, &[], &[]);
    let to = header(&h.ok, "To").to_string();
    h.receive(
        &caller_signal(&to, "INFO", 2, "text/plain", "ping"),
        caller(),
    );
    h.sent();

    // After T1 + 2*T1 + 4*T1 the sender hears 100 (RFC 4320).
    h.advance(Duration::from_secs(4));
    let sent = h.sent();
    assert!(starting(&sent, "SIP/2.0 100", caller()), "{sent:?}");
    assert!(starting(&sent, "INFO ", callee()), "resends: {sent:?}");

    h.advance(Duration::from_secs(30));
    let sent = h.sent();
    let timeout = sent
        .iter()
        .find(|(text, to)| *to == caller() && text.starts_with("SIP/2.0 5"))
        .expect("a timeout for the sender");
    assert!(timeout.0.starts_with("SIP/2.0 504"), "{}", timeout.0);
    assert_eq!(header(&timeout.0, "CSeq"), "2 INFO");
    assert_eq!(h.core.stats().signals_unanswered, 1);

    // A late answer from the far side changes nothing.
    assert_eq!(h.core.calls(), 1);
    hang_up_and_expect_nothing_left(&mut h);
}

/// Outside a bridge an INFO goes to the modules. None takes it: 501 with
/// what we do handle, or 200 where the setting says so.
#[test]
fn an_info_outside_a_bridge_that_no_module_takes_gets_501_or_200_by_setting() {
    for (ok, expected) in [(false, "SIP/2.0 501"), (true, "SIP/2.0 200")] {
        let signals = Signals {
            info_unclaimed_ok: ok,
            ..Signals::default()
        };
        // A module for another kind is not asked.
        let (module, (seen, _)) = probe(&[Kind::Message], Verdict::Taken(Reply::ok()));
        let mut h = Harness::with_modules(signals, vec![module]);
        let ours = start_call(&mut h, &[]);
        h.receive(&response(&ours, "180 Ringing", "b1", &[], ""), callee());
        let sent = h.sent();
        let (ringing, _) = sent
            .iter()
            .find(|(text, _)| text.starts_with("SIP/2.0 180"))
            .unwrap();
        let to = header(ringing, "To").to_string();

        h.receive(&caller_signal(&to, "INFO", 2, "text/plain", "x"), caller());
        let sent = h.sent();
        let answer = only(&sent, caller());
        assert!(answer.starts_with(expected), "{answer}");
        if !ok {
            assert!(header(answer, "Allow").contains("INFO"), "{answer}");
        }
        assert!(seen.borrow().is_empty());
        assert_eq!(h.core.stats().signals_unclaimed, 1);
    }
}

/// The module that takes a signal gives the answer, with content if it has
/// any. Modules are asked in their order, and none after the one that took
/// it.
#[test]
fn the_first_module_that_takes_a_signal_answers_it() {
    let (first, (saw_first, _)) = probe(&BOTH, Verdict::NotMine);
    let taken = Reply::status(202, "Accepted").with_body("text/plain", b"stored");
    let (second, (saw_second, _)) = probe(&BOTH, Verdict::Taken(taken));
    let (third, (saw_third, _)) = probe(&BOTH, Verdict::Taken(Reply::ok()));
    let mut h = Harness::with_modules(Signals::default(), vec![first, second, third]);

    h.receive(&message_outside(1, "note"), proxy());
    let sent = h.sent();
    let answer = only(&sent, proxy());
    assert!(answer.starts_with("SIP/2.0 202 Accepted"), "{answer}");
    assert_eq!(header(answer, "Content-Type"), "text/plain");
    assert_eq!(body(answer), "stored");
    // An answer outside a dialog carries a To tag of ours.
    assert!(header(answer, "To").contains(";tag="), "{answer}");

    assert_eq!(saw_first.borrow().len(), 1);
    assert_eq!(saw_third.borrow().len(), 0);
    let got = saw_second.borrow()[0].clone();
    assert_eq!(
        (got.kind, got.call, got.leg, got.passed_on),
        (Kind::Message, None, None, false)
    );
    assert_eq!(
        (got.from.as_str(), got.to.as_str(), got.body.as_str()),
        ("sip:system@192.0.2.9", "sip:4100@192.0.2.1", "note")
    );
    assert_eq!(h.core.stats().signals_taken, 1);

    // An INFO on a ringing call reaches the same modules, with its call.
    let ours = start_call(&mut h, &[]);
    h.receive(&response(&ours, "180 Ringing", "b1", &[], ""), callee());
    let sent = h.sent();
    let (ringing, _) = sent
        .iter()
        .find(|(text, _)| text.starts_with("SIP/2.0 180"))
        .unwrap();
    let to = header(ringing, "To").to_string();
    h.receive(&caller_signal(&to, "INFO", 2, "text/plain", "x"), caller());
    assert!(starting(&h.sent(), "SIP/2.0 202", caller()));
    let got = saw_second.borrow()[1].clone();
    assert_eq!(
        (got.kind, got.leg, got.passed_on),
        (Kind::Info, Some(0), false)
    );
    assert!(got.call.is_some());
}

/// A MESSAGE outside a session that no module takes gets 501. On a busy
/// core it gets 503 with Retry-After, as a new call does, and no module
/// sees it.
#[test]
fn a_message_outside_a_session_gets_501_with_no_module_and_503_on_a_busy_core() {
    let mut h = Harness::new(None);
    h.receive(&message_outside(1, "note"), proxy());
    let sent = h.sent();
    let answer = only(&sent, proxy());
    assert!(answer.starts_with("SIP/2.0 501"), "{answer}");
    assert!(header(answer, "Allow").contains("MESSAGE"), "{answer}");
    h.advance(Duration::from_secs(40));
    assert_eq!(h.core.held(), Holding::default());

    let (module, (seen, _)) = probe(&BOTH, Verdict::Taken(Reply::ok()));
    let mut h = Harness::build(
        None,
        sip_server::TIMER_C,
        limit(1),
        Signals::default(),
        vec![module],
    );
    taken(&mut h, 1);
    h.receive(&message_outside(2, "note"), proxy());
    let sent = h.sent();
    let answer = only(&sent, proxy());
    assert!(answer.starts_with("SIP/2.0 503"), "{answer}");
    assert_eq!(header(answer, "Retry-After"), "1");
    assert!(seen.borrow().is_empty());
    assert_eq!(h.core.stats().messages_refused, 1);
}

/// A module may answer later, from its own turn. The sender waits, is told
/// we are on it, and gets the module's answer when it comes.
#[test]
fn a_module_can_answer_a_signal_later() {
    let (module, (seen, orders)) = probe(&BOTH, Verdict::Later);
    let mut h = Harness::with_modules(Signals::default(), vec![module]);
    h.receive(&message_outside(1, "slow"), proxy());
    assert!(h.sent().is_empty());
    let id = seen.borrow()[0].id;

    h.advance(Duration::from_secs(4));
    assert!(starting(&h.sent(), "SIP/2.0 100", proxy()));

    orders
        .borrow_mut()
        .answers
        .push((id, Reply::ok().with_body("text/plain", b"done")));
    h.turn();
    let sent = h.sent();
    let answer = only(&sent, proxy());
    assert!(answer.starts_with("SIP/2.0 200 OK"), "{answer}");
    assert_eq!(body(answer), "done");

    // A second answer to the same signal is ignored.
    orders
        .borrow_mut()
        .answers
        .push((id, Reply::status(500, "Late")));
    h.turn();
    assert!(h.sent().is_empty());
    h.advance(Duration::from_secs(60));
    assert_eq!(h.core.held(), Holding::default());
}

/// A module that took a signal for later and never answers: the core
/// answers for it in time, and nothing stays behind.
#[test]
fn a_module_that_never_answers_means_a_timeout_for_the_sender() {
    let (module, (seen, orders)) = probe(&BOTH, Verdict::Later);
    let mut h = Harness::with_modules(Signals::default(), vec![module]);
    h.receive(&message_outside(1, "slow"), proxy());
    let id = seen.borrow()[0].id;

    h.advance(Duration::from_secs(21));
    let sent = h.sent();
    assert!(starting(&sent, "SIP/2.0 100", proxy()), "{sent:?}");
    assert!(starting(&sent, "SIP/2.0 504", proxy()), "{sent:?}");
    assert_eq!(h.core.stats().signals_unanswered, 1);

    // Its answer, when it does come, is ignored.
    orders.borrow_mut().answers.push((id, Reply::ok()));
    h.turn();
    assert!(h.sent().is_empty());
    h.advance(Duration::from_secs(60));
    assert_eq!(h.core.held(), Holding::default());
}

/// A module can send a signal to a leg that is in a session.
#[test]
fn a_module_can_send_a_signal_to_a_leg_of_a_call() {
    let (module, (seen, orders)) = probe(&BOTH, Verdict::NotMine);
    let mut h = Harness::with_modules(Signals::default(), vec![module]);
    h.answered(CALLER_SDP, &[], &[]);
    // The module learns of the call from a signal on it.
    let to = header(&h.ok, "To").to_string();
    h.receive(&caller_signal(&to, "INFO", 2, "text/plain", "x"), caller());
    let sent = h.sent();
    let passed = only(&sent, callee()).to_string();
    h.receive(&answer_to(&passed, "200 OK", "", ""), callee());
    h.sent();
    let call = seen.borrow()[0].call.unwrap();

    orders
        .borrow_mut()
        .sends
        .push((call, 1, Kind::Message, "text/plain".into(), "hello".into()));
    // A leg that does not exist is not sent to.
    orders
        .borrow_mut()
        .sends
        .push((call, 7, Kind::Info, "text/plain".into(), "nobody".into()));
    h.turn();
    let sent = h.sent();
    let message = only(&sent, callee()).to_string();
    assert!(message.starts_with("MESSAGE sip:peer@"), "{message}");
    assert_eq!(header(&message, "Content-Type"), "text/plain");
    assert_eq!(body(&message), "hello");
    assert_eq!(h.core.stats().signals_sent, 1);

    // Its answer is for us, and goes nowhere.
    h.receive(&answer_to(&message, "200 OK", "", ""), callee());
    assert!(h.sent().is_empty());
    hang_up_and_expect_nothing_left(&mut h);
}

/// A method the core does not handle is never answered 200: it gets 501
/// with the methods it does handle, in a dialog as outside one. What it does handle still works.
#[test]
fn a_method_the_core_does_not_handle_gets_501_and_never_a_false_200() {
    let mut h = Harness::new(None);
    h.answered(CALLER_SDP, &[], &[]);
    for (cseq, method) in [
        (2, "REFER"),
        (3, "NOTIFY"),
        (4, "SUBSCRIBE"),
        (5, "PUBLISH"),
    ] {
        h.receive(&h.caller_request(method, cseq, method, &[], ""), caller());
        let sent = h.sent();
        let answer = only(&sent, caller());
        assert!(answer.starts_with("SIP/2.0 501"), "{method}: {answer}");
        let allow = header(answer, "Allow");
        for handled in ["INVITE", "BYE", "UPDATE", "PRACK", "INFO", "MESSAGE"] {
            assert!(allow.contains(handled), "{allow}");
        }
        assert!(!allow.contains(method), "{allow}");
    }
    // An UPDATE with no offer and OPTIONS in the dialog are handled.
    h.receive(&h.caller_request("UPDATE", 6, "upd", &[], ""), caller());
    assert!(starting(&h.sent(), "SIP/2.0 200", caller()));
    h.receive(&h.caller_request("OPTIONS", 7, "opt", &[], ""), caller());
    let sent = h.sent();
    assert!(only(&sent, caller()).starts_with("SIP/2.0 200"));
    assert!(header(&sent[0].0, "Allow").contains("MESSAGE"));

    // Outside a dialog: 501 with Allow, and an INFO has no session.
    let outside = options(1).replace("OPTIONS", "SUBSCRIBE");
    h.receive(&outside, proxy());
    let sent = h.sent();
    let answer = only(&sent, proxy());
    assert!(answer.starts_with("SIP/2.0 501"), "{answer}");
    assert!(header(answer, "Allow").contains("INVITE"), "{answer}");
    h.receive(&options(2).replace("OPTIONS", "INFO"), proxy());
    assert!(starting(&h.sent(), "SIP/2.0 481", proxy()));
}

// ---- Call events, and following one call ----

const EVENTS: [Kind; 3] = [Kind::CallStarted, Kind::CallAnswered, Kind::CallEnded];

/// What a module saw, as kinds.
fn kinds_of(seen: &Rc<RefCell<Vec<Got>>>) -> Vec<Kind> {
    seen.borrow().iter().map(|got| got.kind).collect()
}

/// Starts a call and lets the callee ring. Returns our INVITE, and the To
/// of our 180 to the caller.
fn ringing_call(h: &mut Harness) -> (String, String) {
    let ours = start_call(h, &[]);
    h.receive(&response(&ours, "180 Ringing", "b1", &[], ""), callee());
    let sent = h.sent();
    let (ringing, _) = sent
        .iter()
        .find(|(text, _)| text.starts_with("SIP/2.0 180"))
        .expect("our 180");
    let to = header(ringing, "To").to_string();
    (ours, to)
}

/// The callee that rang answers, and the caller acknowledges.
fn answer_ringing(h: &mut Harness, ours: &str) {
    h.ours = ours.to_string();
    h.receive(&response(ours, "200 OK", "b1", &[], CALLEE_SDP), callee());
    let sent = h.sent();
    let (ok, _) = sent
        .into_iter()
        .find(|(text, to)| text.starts_with("SIP/2.0 200") && *to == caller())
        .expect("our 200 to the caller");
    h.ok = ok;
    h.receive(&h.caller_request("ACK", 1, "ack1", &[], ""), caller());
    h.sent();
}

/// A module that names the call events is told when a call starts, when it
/// is answered and when it ends, in that order and once each, with who
/// called whom, which leg answered and why it ended.
#[test]
fn a_module_is_told_when_a_call_starts_is_answered_and_ends() {
    let (module, (seen, _)) = probe(&EVENTS, Verdict::NotMine);
    let mut h = Harness::with_modules(Signals::default(), vec![module]);
    h.answered(CALLER_SDP, &[], &[]);
    assert_eq!(kinds_of(&seen), [Kind::CallStarted, Kind::CallAnswered]);
    hang_up_and_expect_nothing_left(&mut h);
    assert_eq!(kinds_of(&seen), EVENTS);

    let seen = seen.borrow();
    let call = seen[0].call.expect("the call");
    assert!(seen.iter().all(|got| got.call == Some(call)));
    assert!(seen.iter().all(|got| !got.passed_on && got.body.is_empty()));
    assert_eq!(
        (seen[0].leg, seen[0].from.as_str(), seen[0].to.as_str()),
        (Some(0), "sip:alice@192.0.2.10", "sip:4100@192.0.2.1")
    );
    assert_eq!((seen[1].leg, seen[1].cause), (Some(1), None));
    // The call ended by the caller's BYE: its leg ended it.
    assert_eq!((seen[2].leg, seen[2].cause), (Some(0), Some(Cause::Normal)));
    // Each leg's name on the wire, for matching a record to a trace: the
    // caller's Call-ID, and ours toward the callee that answered. An
    // answered call has no error status for the caller.
    assert_eq!(seen[0].wire_id, "c1@test");
    assert_eq!(seen[1].wire_id, header(&h.ours, "Call-ID"));
    // The end names the last callee tried: here, the one that answered.
    assert_eq!(seen[2].wire_id, header(&h.ours, "Call-ID"));
    assert_eq!(
        (seen[0].code, seen[1].code, seen[2].code),
        (None, None, None)
    );
    // Each has its own number.
    assert!(seen[0].id != seen[1].id && seen[1].id != seen[2].id);
}

/// A call that is refused starts and ends, with the cause, and is never
/// answered. An INVITE that is turned away before it is a call is no call.
#[test]
fn a_refused_call_starts_and_ends_and_an_invite_turned_away_is_no_call() {
    let (module, (seen, _)) = probe(&EVENTS, Verdict::NotMine);
    let mut h = Harness::with_modules(Signals::default(), vec![module]);
    let ours = start_call(&mut h, &[]);
    h.receive(&response(&ours, "486 Busy Here", "b1", &[], ""), callee());
    assert!(starting(&h.sent(), "SIP/2.0 486", caller()));
    assert_eq!(kinds_of(&seen), [Kind::CallStarted, Kind::CallEnded]);
    assert_eq!(seen.borrow()[1].cause, Some(Cause::Busy));
    // The status the caller was given, the callee that ended it, and that
    // callee's Call-ID, though it never answered.
    assert_eq!(seen.borrow()[1].code, Some(486));
    assert_eq!(seen.borrow()[1].leg, Some(1));
    assert_eq!(seen.borrow()[1].wire_id, header(&ours, "Call-ID"));

    // A caller that gives up: the call ends as cancelled.
    seen.borrow_mut().clear();
    let (invite, from) = invite_from(2);
    h.receive(&invite, from);
    h.receive(&on_invite(2, "CANCEL", "<sip:4100@192.0.2.1>"), from);
    assert_eq!(kinds_of(&seen), [Kind::CallStarted, Kind::CallEnded]);
    assert_eq!(seen.borrow()[1].cause, Some(Cause::Cancelled));
    assert_eq!(seen.borrow()[1].code, Some(487));
    assert_eq!(seen.borrow()[1].leg, Some(0), "the caller ended it");

    // Nobody answers in time: the node ended it.
    seen.borrow_mut().clear();
    let (invite, from) = invite_from(3);
    h.receive(&invite, from);
    h.advance(sip_server::TIMER_C + Duration::from_secs(1));
    assert_eq!(kinds_of(&seen), [Kind::CallStarted, Kind::CallEnded]);
    assert_eq!(seen.borrow()[1].cause, Some(Cause::NoAnswer));
    assert_eq!(seen.borrow()[1].leg, None, "the node ended it");

    // On a core at its limit an INVITE gets 503 and is no call.
    seen.borrow_mut().clear();
    let (module, (seen_busy, _)) = probe(&EVENTS, Verdict::NotMine);
    let mut busy = Harness::build(
        None,
        sip_server::TIMER_C,
        limit(1),
        Signals::default(),
        vec![module],
    );
    taken(&mut busy, 1);
    refused(&mut busy, 2);
    assert_eq!(kinds_of(&seen_busy), [Kind::CallStarted]);
    h.advance(Duration::from_secs(200));
    assert_eq!(h.core.held(), Holding::default());
}

/// An INVITE turned away before it is a call is no call, but a module that
/// names `CallRefused` is told: who called, what they dialed, the Call-ID
/// and the status they were given.
#[test]
fn a_module_is_told_of_an_invite_turned_away() {
    let (module, (seen, _)) = probe(&[Kind::CallRefused], Verdict::NotMine);
    let mut busy = Harness::build(
        None,
        sip_server::TIMER_C,
        limit(1),
        Signals::default(),
        vec![module],
    );
    taken(&mut busy, 1);
    refused(&mut busy, 2);
    let seen = seen.borrow();
    assert_eq!(seen.len(), 1);
    let got = &seen[0];
    assert_eq!(
        (got.kind, got.call, got.leg),
        (Kind::CallRefused, None, None)
    );
    assert_eq!(
        (got.from.as_str(), got.to.as_str(), got.wire_id.as_str()),
        ("sip:caller2@192.0.2.10", "sip:4100@192.0.2.1", "busy2@test")
    );
    assert_eq!((got.code, got.cause), (Some(503), Some(Cause::Congestion)));
    drop(seen);

    // Refused for what it asks: an extension we do not support.
    let (module, (seen, _)) = probe(&[Kind::CallRefused], Verdict::NotMine);
    let mut h = Harness::with_modules(Signals::default(), vec![module]);
    let (invite, from) = invite_from(3);
    h.receive(
        &invite.replace("Max-Forwards: 70", "Max-Forwards: 70\r\nRequire: magic"),
        from,
    );
    assert!(starting(&h.sent(), "SIP/2.0 420", from));
    assert_eq!(seen.borrow()[0].code, Some(420));
    assert_eq!(seen.borrow()[0].cause, Some(Cause::Rejected));
}

/// A module that follows a call is asked for every signal on it, whatever
/// kinds it named, and before the modules of the kind, so its verdict is
/// the answer. It gets the call's end last, once. Calls it does not follow
/// do not reach it.
#[test]
fn a_module_that_follows_a_call_is_asked_first_for_every_signal_on_it() {
    let taken = Reply::status(202, "Accepted");
    let (follower, (followed, orders)) =
        probe(&[Kind::CallStarted, Kind::CallEnded], Verdict::Taken(taken));
    let (other, (others, _)) = probe(&BOTH, Verdict::Taken(Reply::status(500, "Not Asked")));
    let mut h = Harness::with_modules(Signals::default(), vec![other, follower]);
    orders.borrow_mut().follow_on = Some(Kind::CallStarted);

    // Outside a bridge the follower is asked first and answers.
    let (ours, to) = ringing_call(&mut h);
    h.receive(&caller_signal(&to, "INFO", 2, "text/plain", "x"), caller());
    assert!(starting(&h.sent(), "SIP/2.0 202", caller()));
    // That the callee rings is a signal on the call like any other.
    assert_eq!(
        kinds_of(&followed),
        [Kind::CallStarted, Kind::CalleeProgress, Kind::Info]
    );
    assert!(others.borrow().is_empty());

    // It hears the answer, which it did not name.
    answer_ringing(&mut h, &ours);
    assert_eq!(kinds_of(&followed)[3..], [Kind::CallAnswered]);

    // In a bridge both get one copy.
    let to = header(&h.ok, "To").to_string();
    h.receive(&caller_signal(&to, "INFO", 3, "text/plain", "y"), caller());
    let sent = h.sent();
    let passed = only(&sent, callee()).to_string();
    h.receive(&answer_to(&passed, "200 OK", "", ""), callee());
    h.sent();
    assert_eq!(kinds_of(&followed)[4..], [Kind::Info]);
    assert!(followed.borrow()[4].passed_on);
    assert_eq!(kinds_of(&others), [Kind::Info]);

    // The end comes once, though it both named it and follows the call.
    hang_up_at(&mut h, 4);
    assert_eq!(kinds_of(&followed)[5..], [Kind::CallEnded]);

    // A call it does not follow: it hears of the start and the end, which
    // it named, and the INFO goes to the module of that kind.
    let before = followed.borrow().len();
    let (invite, from) = invite_from(2);
    h.receive(&invite, from);
    let sent = h.sent();
    let (ours, _) = sent
        .iter()
        .find(|(text, _)| text.starts_with("INVITE "))
        .expect("our INVITE");
    h.receive(&response(ours, "180 Ringing", "b2", &[], ""), callee());
    let sent = h.sent();
    let (ringing, _) = sent
        .iter()
        .find(|(text, _)| text.starts_with("SIP/2.0 180"))
        .expect("our 180");
    let to = header(ringing, "To").to_string();
    let info = on_invite(2, "INFO", &to)
        .replace("z9hG4bKinv2", "z9hG4bKinfo2")
        .replace("CSeq: 1 INFO", "CSeq: 2 INFO");
    h.receive(&info, from);
    assert!(starting(&h.sent(), "SIP/2.0 500", from));
    assert_eq!(kinds_of(&followed)[before..], [Kind::CallStarted]);
    assert_eq!(others.borrow().len(), 2);
}

/// A module that stops following a call hears no more of it, not its end
/// either. A call that is over cannot be followed, a call event cannot be
/// sent, and neither leaves anything behind.
#[test]
fn a_module_that_stops_following_hears_no_more_and_a_call_that_is_over_is_not_followed() {
    let (module, (seen, orders)) = probe(&[Kind::CallStarted], Verdict::Taken(Reply::ok()));
    let mut h = Harness::with_modules(Signals::default(), vec![module]);
    orders.borrow_mut().follow_on = Some(Kind::CallStarted);
    let (ours, to) = ringing_call(&mut h);
    let call = seen.borrow()[0].call.unwrap();
    h.receive(&caller_signal(&to, "INFO", 2, "text/plain", "x"), caller());
    assert!(starting(&h.sent(), "SIP/2.0 200", caller()));
    assert_eq!(
        kinds_of(&seen),
        [Kind::CallStarted, Kind::CalleeProgress, Kind::Info]
    );

    // Following twice is following once.
    orders.borrow_mut().follows.push(call);
    h.turn();
    h.receive(&caller_signal(&to, "INFO", 3, "text/plain", "x"), caller());
    assert!(starting(&h.sent(), "SIP/2.0 200", caller()));
    assert_eq!(seen.borrow().len(), 4);

    orders.borrow_mut().unfollows.push(call);
    h.turn();
    h.receive(&caller_signal(&to, "INFO", 4, "text/plain", "x"), caller());
    assert!(starting(&h.sent(), "SIP/2.0 501", caller()));
    answer_ringing(&mut h, &ours);

    // An event is not something to send.
    orders
        .borrow_mut()
        .sends
        .push((call, 1, Kind::CallEnded, String::new(), String::new()));
    h.turn();
    assert!(h.sent().is_empty());
    hang_up_at(&mut h, 5);
    assert_eq!(seen.borrow().len(), 4);

    // The call is over, and a call that never was: nothing happens.
    orders.borrow_mut().follows.extend([call, 9_999]);
    orders.borrow_mut().unfollows.extend([call, 9_999]);
    h.turn();
    assert!(h.sent().is_empty());
    assert_eq!(seen.borrow().len(), 4);
    assert_eq!(h.core.held(), Holding::default());
}

/// Every response tells its sender where the request came from: the top
/// Via gets `received`, and `rport` with the port when asked. That holds for answers built at once, for
/// answers prepared when the INVITE arrived, and in a dialog.
#[test]
fn responses_say_where_the_request_came_from() {
    let mut h = Harness::new(None);
    let (invite, from) = invite_from(1);
    let invite = invite.replace(";branch=z9hG4bKinv1", ";rport;branch=z9hG4bKinv1");
    h.receive(&invite, from);
    let sent = h.sent();
    let (trying, _) = sent
        .iter()
        .find(|(text, to)| text.starts_with("SIP/2.0 100") && *to == from)
        .expect("100 to the caller");
    let expected = format!(
        ";branch=z9hG4bKinv1;received={};rport={}",
        from.ip(),
        from.port()
    );
    assert!(header(trying, "Via").ends_with(&expected), "{trying}");
    let (ours, _) = sent
        .iter()
        .find(|(text, _)| text.starts_with("INVITE "))
        .expect("our INVITE");
    h.receive(&response(ours, "180 Ringing", "b1", &[], ""), callee());
    let sent = h.sent();
    let (ringing, _) = sent
        .iter()
        .find(|(text, to)| text.starts_with("SIP/2.0 180") && *to == from)
        .expect("180 to the caller");
    assert!(header(ringing, "Via").ends_with(&expected), "{ringing}");

    // Without rport, received alone, in a dialog as well.
    let mut h = Harness::new(None);
    h.answered(CALLER_SDP, &[], &[]);
    assert!(
        header(&h.ok, "Via").ends_with(";received=192.0.2.10"),
        "{}",
        h.ok
    );
    h.receive(&h.caller_request("OPTIONS", 2, "opt", &[], ""), caller());
    let sent = h.sent();
    let ok = only(&sent, caller());
    assert!(
        header(ok, "Via").ends_with(";branch=z9hG4bKopt;received=192.0.2.10"),
        "{ok}"
    );
}

/// A socket error that does not leave the socket
/// unusable is counted and the core goes on; one that does ends it, as
/// there is nothing left to read from.
#[test]
fn a_passing_socket_error_is_counted_and_only_a_dead_socket_ends_the_core() {
    let mut h = Harness::new(None);
    let short_of_buffers = std::io::Error::from_raw_os_error(105); // ENOBUFS
    assert!(h.core.socket_error(short_of_buffers).is_ok());
    assert_eq!(h.core.stats().socket_errors, 1);
    let gone = std::io::Error::from_raw_os_error(9); // EBADF
    assert!(h.core.socket_error(gone).is_err());
    assert_eq!(h.core.stats().socket_errors, 2);
    // The core still takes calls after a passing error.
    h.answered(CALLER_SDP, &[], &[]);
    hang_up_and_expect_nothing_left(&mut h);
}

/// An INVITE refused before it is a call is not counted as a call started, as it gives no call event either.
#[test]
fn an_invite_refused_before_it_is_a_call_is_not_counted_as_started() {
    let mut h = Harness::new(None);
    let (invite, from) = invite_from(1);
    let contact = format!("Contact: <sip:caller1@{from}>\r\n");
    assert!(invite.contains(&contact));
    let no_contact = invite.replace(&contact, "");
    h.receive(&no_contact, from);
    assert!(starting(&h.sent(), "SIP/2.0 400", from));
    assert_eq!(h.core.stats().calls_started, 0);
    assert_eq!(h.core.calls(), 0);
}

/// Found by coverage-guided fuzzing: a caller that hangs up with BYE in the
/// early dialog, before any answer. Its INVITE must still get a final
/// response, 487 (RFC 3261 15.1.2), or its transaction waits for ever.
#[test]
fn a_caller_bye_before_the_answer_gets_200_and_its_invite_487() {
    let mut h = Harness::new(None);
    let (_, to) = ringing_call(&mut h);
    let bye = format!(
        "BYE sip:telesto@192.0.2.1:5060 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKearlybye\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: {to}\r\nCall-ID: c1@test\r\n\
CSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n"
    );
    h.receive(&bye, caller());
    let sent = h.sent();
    assert!(
        sent.iter().any(|(t, at)| t.starts_with("SIP/2.0 200")
            && t.contains("CSeq: 2 BYE")
            && *at == caller()),
        "{sent:?}"
    );
    assert!(
        sent.iter().any(|(t, at)| t.starts_with("SIP/2.0 487")
            && t.contains("CSeq: 1 INVITE")
            && *at == caller()),
        "{sent:?}"
    );
    // Unacknowledged, the 487 is resent until Timer H; the callee is
    // cancelled. Nothing is left.
    h.advance(Duration::from_secs(3_600));
    assert_eq!(h.core.held(), Holding::default());
}

/// Found by coverage-guided fuzzing: a 2xx with no To tag makes no dialog
/// (RFC 3261 requires the tag), so it cannot be the answer. Taken as one,
/// the call was answered and bridged with no dialog toward the callee: no
/// ACK, no BYE and no refresh could reach it, and the call never ended.
#[test]
fn a_2xx_without_a_to_tag_is_not_an_answer() {
    let mut h = Harness::new(Some(SessionTimers::default()));
    let ours = start_call(&mut h, &[]);
    let untagged = response(&ours, "200 OK", "b1", &[], CALLEE_SDP).replace(";tag=b1", "");
    h.receive(&untagged, callee());
    let sent = h.sent();
    assert!(
        !sent.iter().any(|(text, _)| text.starts_with("SIP/2.0 200")),
        "{sent:?}"
    );
    assert!(
        !sent.iter().any(|(text, _)| text.starts_with("ACK ")),
        "{sent:?}"
    );
    // Nothing more from the callee: the call runs out, and nothing is left.
    h.advance(Duration::from_secs(3_600));
    assert_eq!(h.core.held(), Holding::default());
}

/// Found by coverage-guided fuzzing: the same 2xx without a To tag after
/// the callee rang. Taken by the transaction as our INVITE's final
/// response, it left the INVITE neither answered nor given up, and the
/// early dialog of the ringing never ended (TF-15).
#[test]
fn a_2xx_without_a_to_tag_after_ringing_leaves_nothing() {
    let mut h = Harness::new(Some(SessionTimers::default()));
    let (ours, _) = ringing_call(&mut h);
    let untagged = response(&ours, "200 OK", "b1", &[], CALLEE_SDP).replace(";tag=b1", "");
    h.receive(&untagged, callee());
    h.advance(Duration::from_secs(3_600));
    assert_eq!(h.core.held(), Holding::default());
}

/// Found by coverage-guided fuzzing: after the callee rang, a 2xx in the
/// same dialog with our branch but the CSeq number of no INVITE of ours
/// ended our INVITE's
/// transaction, and the early dialog of the ringing stayed for ever
/// (TF-16).
#[test]
fn a_2xx_with_another_cseq_after_ringing_leaves_nothing() {
    let mut h = Harness::new(Some(SessionTimers::default()));
    let (ours, _) = ringing_call(&mut h);
    let other = response(&ours, "200 OK", "b1", &[], CALLEE_SDP)
        .replace("CSeq: 1 INVITE", "CSeq: 0 INVITE");
    h.receive(&other, callee());
    h.advance(Duration::from_secs(3_600));
    assert_eq!(h.core.held(), Holding::default());
}

/// Found by coverage-guided fuzzing: a callee that answers with a session
/// interval of its own choosing, here larger than we asked, which RFC 4028
/// does not allow. The timers of a dialog must not outlive it by that long:
/// any peer could leave timers for years with every call (TF-18).
#[test]
fn a_long_session_interval_leaves_no_timers_once_the_call_is_over() {
    let mut h = Harness::new(Some(SessionTimers::default()));
    h.answered(
        CALLER_SDP,
        &[
            ("Supported", "timer"),
            ("Session-Expires", "4000000;refresher=uac"),
        ],
        &[
            ("Session-Expires", "4000000;refresher=uas"),
            ("Require", "timer"),
        ],
    );
    hang_up_and_expect_nothing_left(&mut h);
}

/// Replays a finding of the coverage-guided `core` fuzz target on
/// a core set up as that target's, printing every datagram in and out:
/// `FUZZ_CASE=<file> cargo test -p sip-server --test core replay_fuzz_case
/// -- --ignored --nocapture`.
#[test]
#[ignore]
fn replay_fuzz_case() {
    let path = std::env::var("FUZZ_CASE").expect("FUZZ_CASE=<file>");
    let data = std::fs::read(path).unwrap();
    let mut h = Harness::new(Some(SessionTimers::default()));
    h.core.reseed(1);
    let mut rest = &data[..];
    while !rest.is_empty() {
        let end = rest
            .windows(3)
            .position(|w| w == b"\0\0\0")
            .unwrap_or(rest.len());
        let (chunk, after) = rest.split_at(end);
        rest = after.get(3..).unwrap_or_default();
        let Some((&head, datagram)) = chunk.split_first() else {
            continue;
        };
        h.advance(Duration::from_secs(u64::from(head >> 1)));
        let from = if head & 1 == 0 { caller() } else { callee() };
        println!("<<< from {from}:\n{}", String::from_utf8_lossy(datagram));
        h.core.receive(datagram, from, h.now, &mut h.media);
        for (text, to) in h.sent() {
            println!(">>> to {to}:\n{text}");
        }
        println!("held {:?}", h.core.held());
    }
    h.advance(Duration::from_secs(3_600));
    for (text, to) in h.sent() {
        println!(">>> later to {to}: {}", text.lines().next().unwrap_or(""));
    }
    println!("held at the end {:?}", h.core.held());
}

/// TF-19, found by the stream fuzzer: a 2xx that matches no transaction,
/// with a branch passing `made_here` (any token of ours, as a tag a peer
/// has seen, does), for the early dialog of a call still ringing. It was
/// taken as a late repeat: it confirmed the early dialog behind the
/// call's back, so when the call ended, unanswered, that dialog was no
/// longer early and nothing ended it. Now it is ignored, and the real
/// answer still works.
#[test]
fn a_stray_2xx_cannot_confirm_the_early_dialog_of_a_ringing_call() {
    for answer_after in [false, true] {
        let mut h = Harness::new(Some(SessionTimers::default()));
        let invite = format!(
            "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKinv\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: c1@test\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{CALLER}>\r\n\
Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{CALLER_SDP}",
            CALLER_SDP.len()
        );
        h.receive(&invite, caller());
        let ours = h
            .sent()
            .into_iter()
            .find(|(text, _)| text.starts_with("INVITE "))
            .unwrap()
            .0;
        h.receive(&response(&ours, "180 Ringing", "b1", &[], ""), callee());
        h.sent();
        // Our own From tag, made as a branch is: it passes `made_here`.
        let tag = header(&ours, "From")
            .split("tag=")
            .nth(1)
            .unwrap()
            .to_owned();
        let branch = header(&ours, "Via").split("branch=").nth(1).unwrap();
        let branch = branch.split(';').next().unwrap().to_owned();
        let forged = response(&ours, "200 OK", "b1", &[], CALLEE_SDP)
            .replace(&branch, &format!("z9hG4bK{tag}"));
        h.receive(&forged, callee());
        assert!(
            h.sent().is_empty(),
            "a stray 2xx was taken for the ringing call"
        );
        if answer_after {
            h.receive(&response(&ours, "200 OK", "b1", &[], CALLEE_SDP), callee());
            let ok = h
                .sent()
                .into_iter()
                .find(|(text, to)| text.starts_with("SIP/2.0 200") && *to == caller())
                .expect("the real answer did not reach the caller")
                .0;
            h.ok = ok;
            let ack = h.caller_request("ACK", 1, "ack1", &[], "");
            h.receive(&ack, caller());
            hang_up_and_expect_nothing_left(&mut h);
        }
        h.advance(Duration::from_secs(3_600));
        assert_eq!(
            h.core.held(),
            Holding::default(),
            "answer after: {answer_after}"
        );
    }
}

/// TF-20, found by the stream fuzzer: a caller's From that is no usable
/// URI (`si0>tag=101`). Our INVITE to the callee took it as it was and
/// wrote `From: <si0>tag=101>;tag=...`, which no parser takes, our own
/// neither: when Timer C ended the call, the CANCEL, built from that
/// INVITE, could not be, and our INVITE, with no Timer B once a
/// provisional came, stayed for ever with its call.
#[test]
fn a_caller_s_unusable_from_never_reaches_our_invite() {
    let mut h = Harness::new(Some(SessionTimers::default()));
    let invite = format!(
        "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKinv\r\n\
Max-Forwards: 70\r\nFrom: si0>tag=101\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: c1@test\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{CALLER}>\r\n\
Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{CALLER_SDP}",
        CALLER_SDP.len()
    );
    h.receive(&invite, caller());
    let ours = h
        .sent()
        .into_iter()
        .find(|(text, _)| text.starts_with("INVITE "))
        .expect("our INVITE")
        .0;
    assert!(
        sip_message::parse_datagram(ours.as_bytes(), &Default::default()).is_ok(),
        "we sent what we cannot read:\n{ours}"
    );
    h.receive(&response(&ours, "180 Ringing", "b1", &[], ""), callee());
    h.advance(Duration::from_secs(3_600));
    assert!(h
        .sent()
        .iter()
        .any(|(text, to)| text.starts_with("CANCEL ") && *to == callee()));
    assert_eq!(h.core.held(), Holding::default());
}

/// TF-20's other half: a dialed user with a character that would end our
/// Request-URI or To early is refused with 400, not passed on.
#[test]
fn a_dialed_user_our_invite_cannot_carry_gets_400() {
    let mut h = Harness::new(None);
    let invite = format!(
        "INVITE sip:41>00@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKinv\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: c1@test\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{CALLER}>\r\n\
Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{CALLER_SDP}",
        CALLER_SDP.len()
    );
    h.receive(&invite, caller());
    let sent = h.sent();
    assert!(
        sent.iter().all(|(text, _)| !text.starts_with("INVITE ")),
        "{sent:?}"
    );
    assert!(
        sent.iter()
            .any(|(text, to)| text.starts_with("SIP/2.0 400") && *to == caller()),
        "{sent:?}"
    );
    h.advance(Duration::from_secs(3_600));
    assert_eq!(h.core.held(), Holding::default());
}

// ---- A stopping core drains ----

/// A draining core turns new calls and OPTIONS away with 503, as a busy
/// one does, so the proxy in front sends them elsewhere; the calls it has
/// go on. It is drained once it holds no call and waits on no peer: our
/// BYE to the callee needs its answer first.
#[test]
fn a_draining_core_refuses_new_calls_and_keeps_its_own() {
    let (module, (seen, _)) = probe(&[Kind::CallRefused], Verdict::NotMine);
    let mut h = Harness::with_modules(Signals::default(), vec![module]);
    h.answered(CALLER_SDP, &[], &[]);
    assert!(!h.core.busy());
    h.core.drain();
    assert!(h.core.busy());
    assert!(!h.core.drained(), "a call is up");

    refused(&mut h, 3);
    h.receive(&options(1), proxy());
    let sent = h.sent();
    assert!(starting(&sent, "SIP/2.0 503", proxy()), "{sent:?}");
    assert_eq!(
        seen.borrow().last().map(|got| got.cause),
        Some(Some(Cause::Shutdown)),
        "a call refused while the node stops is not congestion"
    );

    // The call in progress is handled as ever: the caller hangs up.
    h.receive(&h.caller_request("BYE", 2, "bye1", &[], ""), caller());
    let sent = h.sent();
    let bye = to_fork(&sent, "BYE ", "b1")
        .expect("BYE to the callee")
        .clone();
    assert!(starting(&sent, "SIP/2.0 200", caller()), "{sent:?}");
    assert!(!h.core.drained(), "our BYE waits for its answer");
    h.receive(&response(&bye, "200 OK", "b1", &[], ""), callee());
    assert!(h.core.drained());
    assert_eq!(h.core.stats().calls_cut, 0);
}

/// At the drain's deadline every call left is ended by the node: an
/// answered one with BYE both ways, one still ringing with CANCEL to the
/// callee and 503 with Retry-After to the caller, so a proxy may try
/// elsewhere. Each ends with cause `Shutdown`, and the core is drained
/// once its peers have answered.
#[test]
fn at_the_deadline_every_call_left_is_ended() {
    let (module, (seen, _)) = probe(&[Kind::CallEnded], Verdict::NotMine);
    let mut h = Harness::with_modules(Signals::default(), vec![module]);
    h.answered(CALLER_SDP, &[], &[]);
    let ringing = taken(&mut h, 4);
    h.receive(&response(&ringing, "180 Ringing", "r4", &[], ""), callee());
    h.sent();
    h.core.drain();
    h.core.end_every_call(&mut h.media);
    let sent = h.sent();
    let to_caller = sent
        .iter()
        .find(|(text, to)| text.starts_with("BYE ") && *to == caller())
        .expect("BYE to the answered caller")
        .0
        .clone();
    let to_callee = to_fork(&sent, "BYE ", "b1")
        .expect("BYE to the answered callee")
        .clone();
    let cancel = sent
        .iter()
        .find(|(text, to)| text.starts_with("CANCEL ") && *to == callee())
        .expect("CANCEL to the ringing callee")
        .0
        .clone();
    let busy = sent
        .iter()
        .find(|(text, to)| text.starts_with("SIP/2.0 503") && *to == invite_from(4).1)
        .expect("503 to the ringing caller")
        .0
        .clone();
    assert_eq!(header(&busy, "Retry-After"), "1");
    assert_eq!(h.core.stats().calls_cut, 2);
    let causes: Vec<_> = seen.borrow().iter().map(|got| got.cause).collect();
    assert_eq!(causes, [Some(Cause::Shutdown), Some(Cause::Shutdown)]);

    h.receive(&response(&to_caller, "200 OK", "a1", &[], ""), caller());
    h.receive(&response(&to_callee, "200 OK", "b1", &[], ""), callee());
    h.receive(&response(&cancel, "200 OK", "r4", &[], ""), callee());
    assert!(!h.core.drained(), "the ringing callee's INVITE is not over");
    h.receive(
        &response(&ringing, "487 Request Terminated", "r4", &[], ""),
        callee(),
    );
    assert!(!h.core.drained(), "our 503 waits for the caller's ACK");
    h.receive(&on_invite(4, "ACK", header(&busy, "To")), invite_from(4).1);
    assert!(h.core.drained());
    h.advance(Duration::from_secs(200));
    assert_eq!(h.core.held(), Holding::default());
}

// ---- Findings of a later review ----

/// Another phone's answer: other payload numbers than `CALLEE_SDP`.
const OTHER_SDP: &str =
    "v=0\r\no=c 9 1 IN IP4 198.51.100.21\r\ns=-\r\nc=IN IP4 198.51.100.21\r\nt=0 0\r\n\
m=audio 50002 RTP/AVP 96 97\r\na=rtpmap:96 opus/48000/2\r\n\
a=rtpmap:97 telephone-event/48000\r\na=rtcp-mux\r\n";

/// Our 200 to the caller in `sent`, noted in the harness, then the
/// caller's ACK.
fn caller_acks(h: &mut Harness, sent: &[(String, SocketAddr)]) -> String {
    let (ok, _) = sent
        .iter()
        .find(|(text, to)| text.starts_with("SIP/2.0 200") && *to == caller())
        .unwrap_or_else(|| panic!("no 200 to the caller: {sent:?}"))
        .clone();
    h.ok = ok.clone();
    h.receive(&h.caller_request("ACK", 1, "ack1", &[], ""), caller());
    h.sent();
    ok
}

/// SR-2: a callee that gave its answer in a reliable 183 need not repeat
/// it in the 200 (RFC 3261 13.2.1). The call is answered with the answer
/// it has.
#[test]
fn a_200_with_no_sdp_after_the_answer_in_a_183_answers_the_call() {
    let mut h = Harness::new(None);
    let ours = start_call(&mut h, &[]);
    let early = [("Require", "100rel"), ("RSeq", "1")];
    h.receive(
        &response(&ours, "183 Session Progress", "b1", &early, CALLEE_SDP),
        callee(),
    );
    h.sent();
    h.receive(&response(&ours, "200 OK", "b1", &[], ""), callee());
    let sent = h.sent();
    assert!(to_fork(&sent, "ACK ", "b1").is_some(), "{sent:?}");
    assert!(to_fork(&sent, "BYE ", "b1").is_none(), "{sent:?}");
    let ok = caller_acks(&mut h, &sent);
    assert!(body(&ok).contains("m=audio"), "{ok}");
    assert_eq!(h.core.stats().calls_answered, 1);
    hang_up_and_expect_nothing_left(&mut h);
}

/// A 200 with no SDP from a callee that never sent any is still no answer.
#[test]
fn a_200_with_no_sdp_and_no_earlier_answer_ends_the_call() {
    let mut h = Harness::new(None);
    let ours = start_call(&mut h, &[]);
    h.receive(&response(&ours, "180 Ringing", "b1", &[], ""), callee());
    h.sent();
    h.receive(&response(&ours, "200 OK", "b1", &[], ""), callee());
    let sent = h.sent();
    assert!(to_fork(&sent, "BYE ", "b1").is_some(), "{sent:?}");
    assert!(starting(&sent, "SIP/2.0 488", caller()), "{sent:?}");
}

/// SR-3: one phone sends early media, another answers. The relay is joined
/// to the one that answered: its payload numbers are mapped.
#[test]
fn the_answer_of_another_fork_than_the_one_with_early_media_is_joined() {
    let mut h = Harness::new(None);
    let ours = start_call(&mut h, &[]);
    h.receive(
        &response(&ours, "183 Session Progress", "b1", &[], CALLEE_SDP),
        callee(),
    );
    h.sent();
    assert!(h
        .media
        .maps
        .iter()
        .any(|(_, pairs)| pairs.contains(&(111, 111))));
    assert!(!h
        .media
        .maps
        .iter()
        .any(|(_, pairs)| pairs.contains(&(111, 96))));
    h.receive(&response(&ours, "200 OK", "b2", &[], OTHER_SDP), callee());
    let sent = h.sent();
    assert!(
        h.media
            .maps
            .iter()
            .any(|(_, pairs)| pairs.contains(&(111, 96))),
        "the caller's 111 goes to the second fork as its 96: {:?}",
        h.media.maps
    );
    // And the relay is told to take the second phone's packets at once:
    // the callee's endpoint, the second one made.
    assert_eq!(h.media.relatched, [2]);
    caller_acks(&mut h, &sent);
    h.receive(&h.caller_request("BYE", 2, "bye1", &[], ""), caller());
    let sent = h.sent();
    let bye = to_fork(&sent, "BYE ", "b2").expect("BYE to the fork that answered");
    h.receive(&response(bye, "200 OK", "b2", &[], ""), callee());
    h.advance(Duration::from_secs(200));
    assert_eq!(h.core.held(), Holding::default());
}

/// SR-4: each fork counts its own reliable responses, and its PRACK goes
/// in its own dialog.
#[test]
fn each_fork_gets_the_prack_of_its_own_reliable_response() {
    let mut h = Harness::new(None);
    let ours = start_call(&mut h, &[]);
    let first = [("Require", "100rel"), ("RSeq", "50")];
    h.receive(&response(&ours, "180 Ringing", "b1", &first, ""), callee());
    let sent = h.sent();
    let prack = to_fork(&sent, "PRACK ", "b1").expect("PRACK to the first fork");
    assert_eq!(header(prack, "RAck"), "50 1 INVITE");
    let second = [("Require", "100rel"), ("RSeq", "7")];
    h.receive(&response(&ours, "180 Ringing", "b2", &second, ""), callee());
    let sent = h.sent();
    let prack = to_fork(&sent, "PRACK ", "b2")
        .unwrap_or_else(|| panic!("no PRACK to the second fork: {sent:?}"));
    assert_eq!(header(prack, "RAck"), "7 1 INVITE");
    // A repeat of either gets nothing.
    h.receive(&response(&ours, "180 Ringing", "b1", &first, ""), callee());
    h.receive(&response(&ours, "180 Ringing", "b2", &second, ""), callee());
    assert!(h.sent().is_empty());
}

/// SR-5: a caller whose From URI has a parameter named `tag`. Our INVITE
/// carries that URI, and the callee's answers still match it.
#[test]
fn a_tag_parameter_inside_the_callers_uri_does_not_break_our_invite() {
    let mut h = Harness::new(None);
    let invite = format!(
        "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKinv\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10;tag=x>;tag=a1\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: c1@test\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{CALLER}>\r\n\
Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{CALLER_SDP}",
        CALLER_SDP.len()
    );
    h.receive(&invite, caller());
    let sent = h.sent();
    let (ours, _) = sent
        .iter()
        .find(|(text, _)| text.starts_with("INVITE "))
        .expect("our INVITE");
    assert!(header(ours, "From").contains("<sip:alice@192.0.2.10;tag=x>;tag="));
    h.receive(&response(ours, "180 Ringing", "b1", &[], ""), callee());
    let sent = h.sent();
    assert!(starting(&sent, "SIP/2.0 180", caller()), "{sent:?}");
}

/// SR-5: the same in the caller's To URI, which is our From in what we
/// send it: the answer to our BYE matches, so the BYE is not sent again.
#[test]
fn a_tag_parameter_inside_the_dialed_uri_does_not_break_our_requests() {
    let mut h = Harness::new(None);
    let invite = format!(
        "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKinv\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: <sip:4100@192.0.2.1;tag=x>\r\n\
Call-ID: c1@test\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{CALLER}>\r\n\
Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{CALLER_SDP}",
        CALLER_SDP.len()
    );
    h.receive(&invite, caller());
    let sent = h.sent();
    let (ours, _) = sent
        .iter()
        .find(|(text, _)| text.starts_with("INVITE "))
        .expect("our INVITE")
        .clone();
    h.receive(&response(&ours, "200 OK", "b1", &[], CALLEE_SDP), callee());
    let sent = h.sent();
    caller_acks(&mut h, &sent);
    // The callee hangs up; our BYE goes to the caller.
    let bye = format!(
        "BYE sip:telesto@192.0.2.1:5060 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLEE};branch=z9hG4bKbyeb1\r\n\
Max-Forwards: 70\r\nFrom: {};tag=b1\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: 1 BYE\r\nContent-Length: 0\r\n\r\n",
        header(&ours, "To"),
        header(&ours, "From"),
        header(&ours, "Call-ID")
    );
    h.receive(&bye, callee());
    let sent = h.sent();
    let (ours_bye, _) = sent
        .iter()
        .find(|(text, to)| text.starts_with("BYE ") && *to == caller())
        .expect("our BYE to the caller")
        .clone();
    h.receive(&response(&ours_bye, "200 OK", "a1", &[], ""), caller());
    h.advance(Duration::from_secs(2));
    let sent = h.sent();
    assert!(!starting(&sent, "BYE ", caller()), "resent: {sent:?}");
}

/// SR-10: a trunk that answers with ever new To tags makes a limited
/// number of early dialogs, and the rest is dropped.
#[test]
fn provisional_responses_with_ever_new_tags_make_a_limited_number_of_dialogs() {
    let mut h = Harness::new(None);
    let ours = start_call(&mut h, &[]);
    for n in 0..200 {
        let tag = format!("fork{n}");
        h.receive(&response(&ours, "180 Ringing", &tag, &[], ""), callee());
    }
    let sent = h.sent();
    let held = h.core.held().dialogs;
    assert!(held <= 1 + 16, "{held} dialogs");
    let ringing = sent
        .iter()
        .filter(|(text, to)| text.starts_with("SIP/2.0 180") && *to == caller())
        .count();
    assert!(ringing <= 16, "{ringing} times 180 to the caller");
    // One of the first still answers the call.
    h.receive(
        &response(&ours, "200 OK", "fork3", &[], CALLEE_SDP),
        callee(),
    );
    let sent = h.sent();
    assert!(starting(&sent, "SIP/2.0 200", caller()), "{sent:?}");
}

/// SR-11: an INVITE with no Contact is turned away with 400, and a module
/// that names `CallRefused` is told, as for every other refusal.
#[test]
fn an_invite_with_no_contact_is_a_refused_call() {
    let (module, (seen, _)) = probe(&[Kind::CallRefused], Verdict::NotMine);
    let mut h = Harness::with_modules(Signals::default(), vec![module]);
    let invite = format!(
        "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKinv\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: c1@test\r\nCSeq: 1 INVITE\r\n\
Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{CALLER_SDP}",
        CALLER_SDP.len()
    );
    h.receive(&invite, caller());
    let sent = h.sent();
    assert!(starting(&sent, "SIP/2.0 400", caller()), "{sent:?}");
    let seen = seen.borrow();
    assert_eq!(seen.len(), 1);
    assert_eq!((seen[0].kind, seen[0].code), (Kind::CallRefused, Some(400)));
}

/// SR-12: the same INVITE arriving a second time by another path, with
/// another branch, is no second call: 482 (RFC 3261 8.2.2.2).
#[test]
fn an_invite_that_arrives_by_two_paths_is_one_call() {
    let mut h = Harness::new(None);
    start_call(&mut h, &[]);
    let again = format!(
        "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKother\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a1\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: c1@test\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{CALLER}>\r\n\
Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{CALLER_SDP}",
        CALLER_SDP.len()
    );
    h.receive(&again, caller());
    let sent = h.sent();
    assert!(starting(&sent, "SIP/2.0 482", caller()), "{sent:?}");
    assert!(!starting(&sent, "INVITE ", callee()), "{sent:?}");
    assert_eq!(h.core.calls(), 1);
    // A later request of the same caller, with the next CSeq, is a call.
    let next = again
        .replace("z9hG4bKother", "z9hG4bKthird")
        .replace("CSeq: 1 INVITE", "CSeq: 2 INVITE");
    h.receive(&next, caller());
    assert!(starting(&h.sent(), "INVITE ", callee()));
}

/// A media timeout does not end a call that still rings: a caller sends no
/// media before the answer, and Timer C bounds the ringing. Once the call
/// is answered, the relay's next report of the silence ends it.
#[test]
fn a_media_timeout_ends_an_answered_call_but_not_one_that_rings() {
    let mut h = Harness::new(None);
    let ours = start_call(&mut h, &[]);
    h.receive(&response(&ours, "180 Ringing", "b1", &[], ""), callee());
    h.sent();
    let endpoints = h.media.live.clone();
    assert_eq!(endpoints.len(), 2);
    for &endpoint in &endpoints {
        h.core.media_timeout(endpoint, &mut h.media);
    }
    let sent = h.sent();
    assert!(sent.is_empty(), "{sent:?}");
    assert_eq!(h.core.calls(), 1);
    h.receive(&response(&ours, "200 OK", "b1", &[], CALLEE_SDP), callee());
    let sent = h.sent();
    caller_acks(&mut h, &sent);
    h.core.media_timeout(endpoints[0], &mut h.media);
    let sent = h.sent();
    assert!(starting(&sent, "BYE ", caller()), "{sent:?}");
    assert!(starting(&sent, "BYE ", callee()), "{sent:?}");
}

/// A media timeout does not end a call on hold. A held phone stops
/// sending, so its silence says nothing. Once the hold is over, the next
/// report of silence ends the call as before.
#[test]
fn a_media_timeout_does_not_end_a_call_on_hold() {
    let mut h = Harness::new(None);
    h.answered(CALLER_SDP, &[], &[]);
    let endpoints = h.media.live.clone();
    let hold = CALLER_SDP
        .replace("o=a 1 1", "o=a 1 2")
        .replace("a=rtcp-mux", "a=sendonly\r\na=rtcp-mux");
    h.receive(&h.caller_request("INVITE", 2, "hold", &[], &hold), caller());
    assert!(starting(&h.sent(), "SIP/2.0 200", caller()));
    h.receive(&h.caller_request("ACK", 2, "ack2", &[], ""), caller());
    for &endpoint in &endpoints {
        h.core.media_timeout(endpoint, &mut h.media);
    }
    let sent = h.sent();
    assert!(sent.is_empty(), "{sent:?}");
    assert_eq!(h.core.calls(), 1);

    // The caller takes the call back.
    let resume = CALLER_SDP.replace("o=a 1 1", "o=a 1 3");
    h.receive(
        &h.caller_request("INVITE", 3, "resume", &[], &resume),
        caller(),
    );
    assert!(starting(&h.sent(), "SIP/2.0 200", caller()));
    h.receive(&h.caller_request("ACK", 3, "ack3", &[], ""), caller());
    h.core.media_timeout(endpoints[0], &mut h.media);
    let sent = h.sent();
    assert!(starting(&sent, "BYE ", caller()), "{sent:?}");
    assert!(starting(&sent, "BYE ", callee()), "{sent:?}");
}

// ---- A new call held while a module decides where it goes ----

/// A held call with its module: the caller has its 100 and nothing has
/// gone anywhere.
fn held_call() -> (Harness, u64, Watch) {
    let (module, (seen, orders)) = probe(&[Kind::CallStarted, Kind::CallEnded], Verdict::NotMine);
    let mut h = Harness::with_modules(Signals::default(), vec![module]);
    orders.borrow_mut().hold_next = true;
    let (invite, from) = invite_from(1);
    h.receive(&invite, from);
    let sent = h.sent();
    assert!(starting(&sent, "SIP/2.0 100", from), "{sent:?}");
    assert_eq!(sent.len(), 1, "nothing but the 100: {sent:?}");
    let call = seen.borrow()[0].call.unwrap();
    // It waits, and the caller hears nothing more.
    h.advance(Duration::from_secs(5));
    assert!(h.sent().is_empty());
    (h, call, (seen, orders))
}

/// A module holds a new call while it decides (`Actions::hold_call`),
/// and then lets it go by the node's route, or says where it goes.
#[test]
fn a_held_call_goes_where_its_module_says_when_it_says() {
    let from = invite_from(1).1;
    let (mut h, call, (_, orders)) = held_call();
    orders.borrow_mut().decides.push((call, "route"));
    h.turn();
    let sent = h.sent();
    assert!(starting(&sent, "INVITE sip:4100@", callee()), "{sent:?}");
    // Said again, it is said to a call that is not held: nothing.
    orders.borrow_mut().decides.push((call, "route"));
    orders.borrow_mut().decides.push((call, "hold"));
    h.turn();
    assert!(h.sent().is_empty());

    let (mut h, call, (_, orders)) = held_call();
    let target: SocketAddr = "192.0.2.77:5070".parse().unwrap();
    orders
        .borrow_mut()
        .decides
        .push((call, "sip:unit@192.0.2.77:5070"));
    h.turn();
    let sent = h.sent();
    assert!(starting(&sent, "INVITE sip:unit@", target), "{sent:?}");
    assert!(!starting(&sent, "INVITE", callee()));

    // A target that cannot be dialed: the call is refused as for any.
    let (mut h, call, (_, orders)) = held_call();
    orders.borrow_mut().decides.push((call, "sip:x@nowhere"));
    h.turn();
    assert!(starting(&h.sent(), "SIP/2.0 404", from));
}

/// A held call can also be answered by the node, or refused.
#[test]
fn a_held_call_is_answered_here_or_refused() {
    let from = invite_from(1).1;
    let (mut h, call, (_, orders)) = held_call();
    orders.borrow_mut().decides.push((call, "answer"));
    h.turn();
    let sent = h.sent();
    assert!(starting(&sent, "SIP/2.0 200", from), "{sent:?}");
    assert!(!starting(&sent, "INVITE", callee()));

    let (mut h, call, (seen, orders)) = held_call();
    orders.borrow_mut().decides.push((call, "busy"));
    h.turn();
    assert!(starting(&h.sent(), "SIP/2.0 486", from));
    assert_eq!(kinds_of(&seen), [Kind::CallStarted, Kind::CallEnded]);
    assert_eq!(seen.borrow()[1].cause, Some(Cause::Busy));
}

/// The caller gives up while its call is held: the call is over, and
/// what the module says later is said to nothing.
#[test]
fn a_caller_gives_up_a_held_call() {
    let (invite, from) = invite_from(1);
    let (mut h, call, (seen, orders)) = held_call();
    let cancel = invite
        .split("\r\n\r\n")
        .next()
        .unwrap()
        .replace("INVITE", "CANCEL")
        .lines()
        .filter(|line| !line.starts_with("Content-") && !line.starts_with("Contact"))
        .collect::<Vec<_>>()
        .join("\r\n")
        + "\r\nContent-Length: 0\r\n\r\n";
    h.receive(&cancel, from);
    let sent = h.sent();
    assert!(starting(&sent, "SIP/2.0 200", from), "{sent:?}");
    assert!(starting(&sent, "SIP/2.0 487", from), "{sent:?}");
    assert_eq!(kinds_of(&seen), [Kind::CallStarted, Kind::CallEnded]);
    orders.borrow_mut().decides.push((call, "route"));
    h.turn();
    assert!(!starting(&h.sent(), "INVITE", callee()));
}

/// A module that never decides does not keep a call for ever: after
/// `HOLD_LIMIT` the call goes by the node's route.
#[test]
fn a_held_call_nobody_decides_goes_by_the_nodes_route() {
    let (mut h, _, _) = held_call();
    h.advance(sip_server::HOLD_LIMIT - Duration::from_secs(6));
    assert!(h.sent().is_empty());
    h.advance(Duration::from_secs(2));
    let sent = h.sent();
    assert!(starting(&sent, "INVITE sip:4100@", callee()), "{sent:?}");
}

/// A call not answered yet whose callee is gone is told to the modules
/// (`Kind::CalleeEnded`, with the callee's leg and cause). One that holds
/// it in answer tries another target in the same call, and the caller
/// hears nothing of the first; nobody deciding, it ends with the
/// callee's cause after `HOLD_LIMIT`. Not held, it ends at once, as
/// before.
#[test]
fn a_call_whose_callees_are_gone_may_be_held_to_try_another_target() {
    let kinds = [Kind::CallStarted, Kind::CalleeEnded, Kind::CallEnded];
    let target: SocketAddr = "192.0.2.77:5070".parse().unwrap();

    // Held, and sent on to another target.
    let (module, (seen, orders)) = probe(&kinds, Verdict::NotMine);
    let mut h = Harness::with_modules(Signals::default(), vec![module]);
    orders.borrow_mut().hold_on_gone = true;
    let ours = start_call(&mut h, &[]);
    h.receive(&response(&ours, "486 Busy Here", "b1", &[], ""), callee());
    assert!(!starting(&h.sent(), "SIP/2.0 486", caller()));
    assert_eq!(kinds_of(&seen), [Kind::CallStarted, Kind::CalleeEnded]);
    assert_eq!(
        (seen.borrow()[1].leg, seen.borrow()[1].cause),
        (Some(1), Some(Cause::Busy))
    );
    let call = seen.borrow()[0].call.unwrap();
    orders
        .borrow_mut()
        .decides
        .push((call, "sip:unit@192.0.2.77:5070"));
    h.turn();
    let sent = h.sent();
    assert!(starting(&sent, "INVITE sip:unit@", target), "{sent:?}");
    assert!(!starting(&sent, "SIP/2.0 486", caller()));

    // Held, and nobody decides.
    let (module, (seen, orders)) = probe(&kinds, Verdict::NotMine);
    let mut h = Harness::with_modules(Signals::default(), vec![module]);
    orders.borrow_mut().hold_on_gone = true;
    let ours = start_call(&mut h, &[]);
    h.receive(&response(&ours, "486 Busy Here", "b1", &[], ""), callee());
    h.advance(sip_server::HOLD_LIMIT - Duration::from_secs(1));
    assert!(!starting(&h.sent(), "SIP/2.0 486", caller()));
    h.advance(Duration::from_secs(2));
    assert!(starting(&h.sent(), "SIP/2.0 486", caller()));
    assert_eq!(seen.borrow().last().unwrap().cause, Some(Cause::Busy));

    // Not held: the call ends at once with the callee's cause.
    let (module, (seen, _)) = probe(&kinds, Verdict::NotMine);
    let mut h = Harness::with_modules(Signals::default(), vec![module]);
    let ours = start_call(&mut h, &[]);
    h.receive(&response(&ours, "486 Busy Here", "b1", &[], ""), callee());
    assert!(starting(&h.sent(), "SIP/2.0 486", caller()));
    assert_eq!(
        kinds_of(&seen),
        [Kind::CallStarted, Kind::CalleeEnded, Kind::CallEnded]
    );
}
