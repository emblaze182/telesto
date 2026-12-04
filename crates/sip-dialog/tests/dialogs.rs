//! Replays dialog paths with simulated time, as UAS and as UAC, and checks them
//! against RFC 3261 sections 12 to 15 and RFC 3311. No clock or network is
//! involved.

use sip_dialog::{
    Action, CreateError, DialogId, Dialogs, Ended, Refresh, RequestError, RequestOutcome,
    ResponseOutcome, Role, SessionTimers, State, Timer, Timers,
};
use sip_message::{parse_datagram, HeaderId, Limits, Message, StartLine};
use std::collections::BTreeMap;
use std::time::Duration;

const OUR_CONTACT: &[u8] = b"<sip:telesto@10.0.0.1:5060>";
const VIA: &[u8] = b"SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKnew";

fn parse(text: &str) -> Message<'_> {
    parse_datagram(text.as_bytes(), &Limits::default()).expect("test message parses")
}

/// An INVITE from a peer, through two record-routing proxies.
fn peer_invite() -> String {
    "INVITE sip:svc@10.0.0.1 SIP/2.0\r\n\
     Via: SIP/2.0/UDP p1.example.com;branch=z9hG4bKp1\r\n\
     Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKa1\r\n\
     From: <sip:a@example.com>;tag=peer\r\n\
     To: <sip:svc@10.0.0.1>\r\n\
     Call-ID: call-uas\r\n\
     CSeq: 10 INVITE\r\n\
     Record-Route: <sip:p1.example.com;lr>\r\n\
     Record-Route: <sip:p2.example.com;lr>\r\n\
     Contact: <sip:a@192.0.2.1:5060>\r\n\
     Content-Length: 0\r\n\r\n"
        .to_string()
}

/// A request from the peer inside the UAS dialog, whose local tag is "us".
fn peer_in_dialog(method: &str, cseq: u32, contact: Option<&str>) -> String {
    let contact = contact.map_or(String::new(), |c| format!("Contact: <{c}>\r\n"));
    format!(
        "{method} sip:telesto@10.0.0.1:5060 SIP/2.0\r\n\
         Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK{method}{cseq}\r\n\
         From: <sip:a@example.com>;tag=peer\r\n\
         To: <sip:svc@10.0.0.1>;tag=us\r\n\
         Call-ID: call-uas\r\n\
         CSeq: {cseq} {method}\r\n\
         {contact}Content-Length: 0\r\n\r\n"
    )
}

/// A response from a peer to our INVITE, or to a request in our UAC dialog.
fn peer_response(code: u16, method: &str, cseq: u32, to_tag: &str, contact: &str) -> String {
    format!(
        "SIP/2.0 {code} Reason\r\n\
         Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKours\r\n\
         From: <sip:svc@10.0.0.1>;tag=us\r\n\
         To: <sip:b@example.com>;tag={to_tag}\r\n\
         Call-ID: call-uac\r\n\
         CSeq: {cseq} {method}\r\n\
         Record-Route: <sip:p2.example.com;lr>, <sip:p1.example.com;lr>\r\n\
         Contact: <{contact}>\r\n\
         Content-Length: 0\r\n\r\n"
    )
}

/// A simulated clock and the actions the layer asked for.
struct Harness {
    layer: Dialogs<u32>,
    now: Duration,
    pending: BTreeMap<(Duration, u64), (DialogId, Timer)>,
    sequence: u64,
    resent_2xx_at: Vec<Duration>,
    send_acks: Vec<DialogId>,
    resent_acks: usize,
    no_acks: Vec<Duration>,
    retries: Vec<(Duration, Refresh)>,
    ended: Vec<(DialogId, Ended)>,
    refreshes: Vec<Duration>,
    expired: Vec<Duration>,
}

impl Harness {
    fn new() -> Self {
        Self {
            layer: Dialogs::new(Timers::default()),
            now: Duration::ZERO,
            pending: BTreeMap::new(),
            sequence: 0,
            resent_2xx_at: vec![],
            send_acks: vec![],
            resent_acks: 0,
            no_acks: vec![],
            retries: vec![],
            ended: vec![],
            refreshes: vec![],
            expired: vec![],
        }
    }

    fn with_sessions(session_timers: SessionTimers) -> Self {
        let mut harness = Self::new();
        harness.layer = Dialogs::with_session_timers(Timers::default(), session_timers);
        harness
    }

    fn apply(&mut self, actions: Vec<Action>) {
        for action in actions {
            match action {
                Action::Resend2xx(_) => self.resent_2xx_at.push(self.now),
                Action::SendAck(id) => self.send_acks.push(id),
                Action::ResendAck(_) => self.resent_acks += 1,
                Action::SetTimer(id, timer, after) => {
                    self.sequence += 1;
                    self.pending
                        .insert((self.now + after, self.sequence), (id, timer));
                }
                Action::NoAck(_) => self.no_acks.push(self.now),
                Action::RetryRefresh(_, refresh) => self.retries.push((self.now, refresh)),
                Action::Terminated(id, reason) => self.ended.push((id, reason)),
                Action::RefreshSession(_) => self.refreshes.push(self.now),
                Action::SessionExpired(_) => self.expired.push(self.now),
            }
        }
    }

    /// Runs every timer due up to `until`, in order.
    fn advance(&mut self, until: Duration) {
        while let Some((&(at, sequence), _)) = self.pending.iter().next() {
            if at > until {
                break;
            }
            let (id, timer) = self.pending.remove(&(at, sequence)).unwrap();
            self.now = at;
            let mut actions = vec![];
            self.layer.timer(id, timer, &mut actions);
            self.apply(actions);
        }
        self.now = until;
    }

    fn request(&mut self, text: &str) -> RequestOutcome {
        let mut actions = vec![];
        let outcome = self.layer.receive_request(&parse(text), &mut actions);
        self.apply(actions);
        outcome
    }

    fn response(&mut self, text: &str) -> ResponseOutcome {
        let mut actions = vec![];
        let outcome =
            self.layer
                .receive_response(&parse(text), OUR_CONTACT, 7, false, &mut actions);
        self.apply(actions);
        outcome
    }

    fn respond(&mut self, id: DialogId, method: &str, cseq: u32, code: u16) {
        let mut actions = vec![];
        let response = format!("SIP/2.0 {code} OK\r\n\r\n");
        self.layer.responded(
            id,
            method.as_bytes(),
            cseq,
            code,
            response.as_bytes(),
            &mut actions,
        );
        self.apply(actions);
    }

    fn send(&mut self, id: DialogId, method: &str) -> Result<String, RequestError> {
        let mut actions = vec![];
        let result = self
            .layer
            .request(id, method.as_bytes(), VIA, &[], b"", &mut actions)
            .map(|bytes| String::from_utf8(bytes).unwrap());
        self.apply(actions);
        result
    }

    /// Creates a confirmed UAS dialog and takes the ACK.
    fn confirmed_uas(&mut self) -> DialogId {
        let invite = peer_invite();
        let id = self
            .layer
            .uas_create(&parse(&invite), b"us", OUR_CONTACT, 7, false)
            .unwrap();
        self.respond(id, "INVITE", 10, 200);
        assert_eq!(
            self.request(&peer_in_dialog("ACK", 10, None)),
            RequestOutcome::Deliver(id)
        );
        id
    }
}

fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}

/// The request line and the values of one header, from a message we built.
fn request_line_and(text: &str, header: HeaderId) -> (Vec<u8>, Vec<Vec<u8>>) {
    let message = parse(text);
    let StartLine::Request { uri, .. } = message.start_line else {
        panic!("expected a request");
    };
    let values = message.header_values(header).map(<[u8]>::to_vec).collect();
    (uri.to_vec(), values)
}

// UAS

#[test]
fn uas_dialog_takes_target_and_route_set_from_the_invite() {
    let mut harness = Harness::new();
    let invite = peer_invite();
    let id = harness
        .layer
        .uas_create(&parse(&invite), b"us", OUR_CONTACT, 7, false)
        .unwrap();
    assert_eq!(harness.layer.state(id), Some(State::Early));
    assert_eq!(harness.layer.role(id), Some(Role::Uas));
    assert_eq!(
        harness.layer.remote_target(id),
        Some(&b"sip:a@192.0.2.1:5060"[..])
    );
    // A UAS keeps Record-Route in the order received (RFC 3261 12.1.1).
    let routes: Vec<&[u8]> = harness
        .layer
        .route_set(id)
        .unwrap()
        .iter()
        .map(|r| &r[..])
        .collect();
    assert_eq!(
        routes,
        vec![
            &b"<sip:p1.example.com;lr>"[..],
            &b"<sip:p2.example.com;lr>"[..]
        ]
    );

    harness.respond(id, "INVITE", 10, 180);
    assert_eq!(harness.layer.state(id), Some(State::Early));
    harness.respond(id, "INVITE", 10, 200);
    assert_eq!(harness.layer.state(id), Some(State::Confirmed));
}

/// The flow a dialog's messages go on can be moved: where its peer's
/// name is found anew by DNS.
#[test]
fn a_dialog_s_flow_can_be_moved() {
    let mut harness = Harness::new();
    let invite = peer_invite();
    let id = harness
        .layer
        .uas_create(&parse(&invite), b"us", OUR_CONTACT, 7, false)
        .unwrap();
    assert_eq!(harness.layer.flow(id), Some(7));
    harness.layer.set_flow(id, 9);
    assert_eq!(harness.layer.flow(id), Some(9));
}

#[test]
fn uas_needs_a_contact_and_a_unique_dialog() {
    let mut harness = Harness::new();
    let without = peer_invite().replace("Contact: <sip:a@192.0.2.1:5060>\r\n", "");
    assert_eq!(
        harness
            .layer
            .uas_create(&parse(&without), b"us", OUR_CONTACT, 7, false),
        Err(CreateError::MissingContact)
    );
    let invite = peer_invite();
    harness
        .layer
        .uas_create(&parse(&invite), b"us", OUR_CONTACT, 7, false)
        .unwrap();
    assert_eq!(
        harness
            .layer
            .uas_create(&parse(&invite), b"us", OUR_CONTACT, 7, false),
        Err(CreateError::Exists)
    );
}

#[test]
fn uas_resends_2xx_doubling_to_t2_until_ack() {
    let mut harness = Harness::new();
    let invite = peer_invite();
    let id = harness
        .layer
        .uas_create(&parse(&invite), b"us", OUR_CONTACT, 7, false)
        .unwrap();
    harness.respond(id, "INVITE", 10, 200);
    harness.advance(ms(10_000));
    // Resends at 0.5, 1.5, 3.5, 7.5 s: the interval doubles from T1.
    assert_eq!(
        harness.resent_2xx_at,
        vec![ms(500), ms(1_500), ms(3_500), ms(7_500)]
    );
    assert_eq!(
        harness.request(&peer_in_dialog("ACK", 10, None)),
        RequestOutcome::Deliver(id)
    );
    // A repeated ACK is absorbed.
    assert_eq!(
        harness.request(&peer_in_dialog("ACK", 10, None)),
        RequestOutcome::Absorbed
    );
    harness.advance(ms(60_000));
    assert_eq!(harness.resent_2xx_at.len(), 4);
    assert!(harness.no_acks.is_empty());
}

#[test]
fn uas_reports_a_missing_ack_after_64_t1() {
    let mut harness = Harness::new();
    let invite = peer_invite();
    let id = harness
        .layer
        .uas_create(&parse(&invite), b"us", OUR_CONTACT, 7, false)
        .unwrap();
    harness.respond(id, "INVITE", 10, 200);
    harness.advance(ms(40_000));
    assert_eq!(harness.no_acks, vec![ms(32_000)]);
    // Resends stop at 32 s, and the interval never passed T2.
    assert!(harness.resent_2xx_at.iter().all(|&at| at <= ms(32_000)));
    let gaps: Vec<Duration> = harness
        .resent_2xx_at
        .windows(2)
        .map(|w| w[1] - w[0])
        .collect();
    assert!(gaps.iter().all(|&gap| gap <= ms(4_000)));
    // The dialog stays, so the layer above can send BYE.
    assert_eq!(harness.layer.state(id), Some(State::Confirmed));
}

#[test]
fn uas_rejecting_the_invite_ends_the_early_dialog() {
    let mut harness = Harness::new();
    let invite = peer_invite();
    let id = harness
        .layer
        .uas_create(&parse(&invite), b"us", OUR_CONTACT, 7, false)
        .unwrap();
    harness.respond(id, "INVITE", 10, 180);
    harness.respond(id, "INVITE", 10, 486);
    assert_eq!(harness.ended, vec![(id, Ended::Rejected)]);
    assert!(harness.layer.is_empty());
}

#[test]
fn uas_bye_follows_the_route_set() {
    let mut harness = Harness::new();
    let id = harness.confirmed_uas();
    let bye = harness.send(id, "BYE").unwrap();
    let (uri, routes) = request_line_and(&bye, HeaderId::Route);
    assert_eq!(uri, b"sip:a@192.0.2.1:5060");
    assert_eq!(
        routes,
        vec![
            b"<sip:p1.example.com;lr>".to_vec(),
            b"<sip:p2.example.com;lr>".to_vec()
        ]
    );
    let message = parse(&bye);
    // From is our To with our tag; To is the peer's From. Our first CSeq is 1.
    assert_eq!(message.from_tag, Some(&b"us"[..]));
    assert_eq!(message.to_tag, Some(&b"peer"[..]));
    assert_eq!(message.cseq.number, 1);
    assert_eq!(message.cseq.method, b"BYE");
    assert!(message.header(HeaderId::Contact).is_none());
    assert_eq!(harness.ended, vec![(id, Ended::Local)]);
}

#[test]
fn peer_bye_ends_the_dialog_and_old_cseq_is_rejected() {
    let mut harness = Harness::new();
    let id = harness.confirmed_uas();
    assert_eq!(
        harness.request(&peer_in_dialog("INFO", 9, None)),
        RequestOutcome::OutOfOrder(id)
    );
    assert_eq!(
        harness.request(&peer_in_dialog("BYE", 11, None)),
        RequestOutcome::Deliver(id)
    );
    assert_eq!(harness.ended, vec![(id, Ended::Bye)]);
    assert_eq!(
        harness.request(&peer_in_dialog("BYE", 12, None)),
        RequestOutcome::NoDialog
    );
    // Late timers for the ended dialog are ignored.
    harness.advance(ms(60_000));
    assert!(harness.no_acks.is_empty());
}

#[test]
fn target_refresh_applies_only_when_accepted() {
    let mut harness = Harness::new();
    let id = harness.confirmed_uas();

    // A re-INVITE that we reject leaves the target alone.
    assert_eq!(
        harness.request(&peer_in_dialog("INVITE", 11, Some("sip:a@198.51.100.9"))),
        RequestOutcome::Deliver(id)
    );
    harness.respond(id, "INVITE", 11, 488);
    assert_eq!(
        harness.layer.remote_target(id),
        Some(&b"sip:a@192.0.2.1:5060"[..])
    );

    // An UPDATE that we accept moves it.
    assert_eq!(
        harness.request(&peer_in_dialog("UPDATE", 12, Some("sip:a@198.51.100.9"))),
        RequestOutcome::Deliver(id)
    );
    harness.respond(id, "UPDATE", 12, 200);
    assert_eq!(
        harness.layer.remote_target(id),
        Some(&b"sip:a@198.51.100.9"[..])
    );
}

#[test]
fn glare_and_overlapping_invites() {
    let mut harness = Harness::new();
    let id = harness.confirmed_uas();

    // Our re-INVITE is outstanding, so the peer's gets 491.
    let reinvite = harness.send(id, "INVITE").unwrap();
    assert!(parse(&reinvite).header(HeaderId::Contact).is_some());
    assert_eq!(
        harness.request(&peer_in_dialog("INVITE", 11, Some("sip:a@192.0.2.1"))),
        RequestOutcome::Glare(id)
    );
    // A second of ours must wait.
    assert_eq!(harness.send(id, "INVITE"), Err(RequestError::Pending));
    // UPDATE is a separate kind, so it may go.
    assert!(harness.send(id, "UPDATE").is_ok());
}

#[test]
fn second_unanswered_invite_from_the_peer_gets_busy() {
    let mut harness = Harness::new();
    let id = harness.confirmed_uas();
    assert_eq!(
        harness.request(&peer_in_dialog("INVITE", 11, Some("sip:a@192.0.2.1"))),
        RequestOutcome::Deliver(id)
    );
    assert_eq!(
        harness.request(&peer_in_dialog("INVITE", 12, Some("sip:a@192.0.2.1"))),
        RequestOutcome::Busy(id)
    );
    // While it is unanswered, we cannot send our own re-INVITE either.
    assert_eq!(harness.send(id, "INVITE"), Err(RequestError::Pending));
    harness.respond(id, "INVITE", 11, 200);
    assert!(harness.send(id, "INVITE").is_ok());
}

// UAC

#[test]
fn uac_dialog_from_provisional_then_2xx_with_ack() {
    let mut harness = Harness::new();
    let ringing = peer_response(180, "INVITE", 1, "b1", "sip:b@192.0.2.20");
    let ResponseOutcome::Deliver(id) = harness.response(&ringing) else {
        panic!("a 180 with a tag creates a dialog");
    };
    assert_eq!(harness.layer.state(id), Some(State::Early));
    assert_eq!(harness.layer.role(id), Some(Role::Uac));

    let ok = peer_response(200, "INVITE", 1, "b1", "sip:b@192.0.2.21");
    assert_eq!(harness.response(&ok), ResponseOutcome::Deliver(id));
    assert_eq!(harness.layer.state(id), Some(State::Confirmed));
    assert_eq!(harness.send_acks, vec![id]);
    assert_eq!(
        harness.layer.remote_target(id),
        Some(&b"sip:b@192.0.2.21"[..])
    );

    let mut actions = vec![];
    let ack = harness
        .layer
        .ack(id, VIA, &[], b"", &mut actions)
        .unwrap()
        .to_vec();
    harness.apply(actions);
    let ack = String::from_utf8(ack).unwrap();
    let (uri, routes) = request_line_and(&ack, HeaderId::Route);
    assert_eq!(uri, b"sip:b@192.0.2.21");
    // A UAC reverses Record-Route (RFC 3261 12.1.2).
    assert_eq!(
        routes,
        vec![
            b"<sip:p1.example.com;lr>".to_vec(),
            b"<sip:p2.example.com;lr>".to_vec()
        ]
    );
    let message = parse(&ack);
    assert_eq!(message.cseq.number, 1);
    assert_eq!(message.cseq.method, b"ACK");

    // A repeated 2xx gets the same ACK again, and nothing goes up.
    assert_eq!(harness.response(&ok), ResponseOutcome::Absorbed);
    assert_eq!(harness.resent_acks, 1);
    // Our next request continues the CSeq from the INVITE.
    let bye = harness.send(id, "BYE").unwrap();
    assert_eq!(parse(&bye).cseq.number, 2);
}

/// Found by fuzzing: a 2xx to INVITE confirms an early dialog only with
/// the CSeq of our INVITE. One with any other CSeq answers nothing we sent:
/// it is absorbed, and the dialog stays early, so it still ends with the
/// INVITE as early dialogs do.
#[test]
fn a_2xx_with_another_cseq_does_not_confirm_an_early_dialog() {
    let mut harness = Harness::new();
    let ringing = peer_response(180, "INVITE", 1, "b1", "sip:b@192.0.2.20");
    let ResponseOutcome::Deliver(id) = harness.response(&ringing) else {
        panic!("a 180 with a tag creates a dialog");
    };
    // Our PRACK moves our CSeq on; the INVITE's stays 1.
    harness.send(id, "PRACK").unwrap();
    for cseq in [2, 149_209_342] {
        let forged = peer_response(200, "INVITE", cseq, "b1", "sip:b@192.0.2.21");
        assert_eq!(harness.response(&forged), ResponseOutcome::Absorbed);
        assert_eq!(harness.layer.state(id), Some(State::Early));
    }
    assert!(harness.send_acks.is_empty());
    let ok = peer_response(200, "INVITE", 1, "b1", "sip:b@192.0.2.21");
    assert_eq!(harness.response(&ok), ResponseOutcome::Deliver(id));
    assert_eq!(harness.layer.state(id), Some(State::Confirmed));
}

#[test]
fn forked_early_dialogs_end_after_another_fork_answers() {
    let mut harness = Harness::new();
    let ResponseOutcome::Deliver(first) =
        harness.response(&peer_response(180, "INVITE", 1, "b1", "sip:b1@192.0.2.20"))
    else {
        panic!()
    };
    let ResponseOutcome::Deliver(second) =
        harness.response(&peer_response(183, "INVITE", 1, "b2", "sip:b2@192.0.2.30"))
    else {
        panic!()
    };
    assert_ne!(first, second);
    assert_eq!(harness.layer.len(), 2);

    harness.response(&peer_response(200, "INVITE", 1, "b2", "sip:b2@192.0.2.30"));
    harness.advance(ms(31_000));
    assert!(harness.ended.is_empty());
    harness.advance(ms(33_000));
    assert_eq!(harness.ended, vec![(first, Ended::Forked)]);
    assert_eq!(harness.layer.state(second), Some(State::Confirmed));
}

#[test]
fn final_error_ends_every_early_fork() {
    let mut harness = Harness::new();
    harness.response(&peer_response(180, "INVITE", 1, "b1", "sip:b1@192.0.2.20"));
    harness.response(&peer_response(180, "INVITE", 1, "b2", "sip:b2@192.0.2.30"));
    harness.response(&peer_response(486, "INVITE", 1, "b1", "sip:b1@192.0.2.20"));
    assert_eq!(harness.ended.len(), 2);
    assert!(harness
        .ended
        .iter()
        .all(|(_, reason)| *reason == Ended::Rejected));
    assert!(harness.layer.is_empty());
}

#[test]
fn uac_glare_waits_2_1_to_4_seconds_then_retries() {
    let mut harness = Harness::new();
    let ResponseOutcome::Deliver(id) =
        harness.response(&peer_response(200, "INVITE", 1, "b1", "sip:b@192.0.2.21"))
    else {
        panic!()
    };
    let mut actions = vec![];
    harness.layer.ack(id, VIA, &[], b"", &mut actions).unwrap();
    harness.apply(actions);

    let reinvite = harness.send(id, "INVITE").unwrap();
    let cseq = parse(&reinvite).cseq.number;
    harness.response(&peer_response(
        491,
        "INVITE",
        cseq,
        "b1",
        "sip:b@192.0.2.21",
    ));
    harness.advance(ms(5_000));
    let [(at, Refresh::Invite)] = harness.retries[..] else {
        panic!("expected one retry, got {:?}", harness.retries);
    };
    // We sent the first INVITE, so we own the Call-ID (RFC 3261 14.1).
    assert!(at >= ms(2_100) && at <= ms(4_000), "retry at {at:?}");
    // The re-INVITE is no longer outstanding, so a new one may go.
    assert!(harness.send(id, "INVITE").is_ok());
}

#[test]
fn response_481_ends_the_dialog() {
    let mut harness = Harness::new();
    let ResponseOutcome::Deliver(id) =
        harness.response(&peer_response(200, "INVITE", 1, "b1", "sip:b@192.0.2.21"))
    else {
        panic!()
    };
    let info = harness.send(id, "INFO").unwrap();
    let cseq = parse(&info).cseq.number;
    harness.response(&peer_response(481, "INFO", cseq, "b1", "sip:b@192.0.2.21"));
    assert_eq!(harness.ended, vec![(id, Ended::Gone)]);
}

#[test]
fn strict_router_goes_in_the_request_uri() {
    let mut harness = Harness::new();
    let ok = peer_response(200, "INVITE", 1, "b1", "sip:b@192.0.2.21").replace(
        "Record-Route: <sip:p2.example.com;lr>, <sip:p1.example.com;lr>",
        "Record-Route: <sip:p2.example.com;lr>, <sip:strict.example.com>",
    );
    let ResponseOutcome::Deliver(id) = harness.response(&ok) else {
        panic!()
    };
    let bye = harness.send(id, "BYE").unwrap();
    let (uri, routes) = request_line_and(&bye, HeaderId::Route);
    assert_eq!(uri, b"sip:strict.example.com");
    assert_eq!(
        routes,
        vec![
            b"<sip:p2.example.com;lr>".to_vec(),
            b"<sip:b@192.0.2.21>".to_vec()
        ]
    );
}

#[test]
fn responses_outside_dialogs_pass_through() {
    let mut harness = Harness::new();
    // A final error with no early dialog creates none.
    assert_eq!(
        harness.response(&peer_response(486, "INVITE", 1, "b1", "sip:b@192.0.2.21")),
        ResponseOutcome::NoDialog
    );
    // A response to a non-INVITE outside a dialog.
    assert_eq!(
        harness.response(&peer_response(200, "OPTIONS", 1, "b1", "sip:b@192.0.2.21")),
        ResponseOutcome::NoDialog
    );
    assert!(harness.layer.is_empty());
}

// Session timers (RFC 4028)

/// Adds header lines just before Content-Length.
fn with_headers(text: &str, extra: &str) -> String {
    text.replacen("Content-Length:", &format!("{extra}Content-Length:"), 1)
}

/// A response from the peer to a request we sent in the UAS dialog.
fn uas_dialog_response(code: u16, method: &str, cseq: u32, extra: &str) -> String {
    format!(
        "SIP/2.0 {code} Reason\r\n\
         Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKnew\r\n\
         From: <sip:svc@10.0.0.1>;tag=us\r\n\
         To: <sip:a@example.com>;tag=peer\r\n\
         Call-ID: call-uas\r\n\
         CSeq: {cseq} {method}\r\n\
         {extra}Content-Length: 0\r\n\r\n"
    )
}

/// The session headers we would put in our 2xx.
fn answer_headers(harness: &Harness, id: DialogId) -> String {
    let mut writer = sip_message::Writer::response(200, b"OK");
    harness
        .layer
        .write_session_answer(id, Refresh::Invite, &mut writer);
    String::from_utf8(writer.finish(b"")).unwrap()
}

fn s(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

#[test]
fn uas_answers_422_only_to_a_uac_that_supports_timers() {
    let mut harness = Harness::with_sessions(SessionTimers::default());
    let small = with_headers(
        &peer_invite(),
        "Supported: timer\r\nSession-Expires: 60\r\n",
    );
    assert_eq!(
        harness
            .layer
            .uas_create(&parse(&small), b"us", OUR_CONTACT, 7, false),
        Err(CreateError::SessionTooSmall(90))
    );
    // Without Supported, the UAC cannot understand 422, so we accept, at no
    // less than the absolute minimum, and refresh ourselves.
    let unsupported = with_headers(&peer_invite(), "Session-Expires: 60\r\n");
    let id = harness
        .layer
        .uas_create(&parse(&unsupported), b"us", OUR_CONTACT, 7, false)
        .unwrap();
    let answer = answer_headers(&harness, id);
    assert!(answer.contains("Session-Expires: 90;refresher=uas\r\n"));
    assert!(!answer.contains("Require"));
}

#[test]
fn uas_lets_a_supporting_uac_refresh_and_ends_the_session_without_one() {
    let mut harness = Harness::with_sessions(SessionTimers::default());
    let invite = with_headers(
        &peer_invite(),
        "Supported: timer\r\nSession-Expires: 1800\r\n",
    );
    let id = harness
        .layer
        .uas_create(&parse(&invite), b"us", OUR_CONTACT, 7, false)
        .unwrap();
    let answer = answer_headers(&harness, id);
    assert!(answer.contains("Session-Expires: 1800;refresher=uac\r\n"));
    assert!(answer.contains("Require: timer\r\n"));

    harness.respond(id, "INVITE", 10, 200);
    harness.request(&peer_in_dialog("ACK", 10, None));
    assert_eq!(harness.layer.session(id), Some((1800, false)));
    harness.advance(s(4000));
    assert!(harness.refreshes.is_empty());
    // Ended 32 seconds before expiry.
    assert_eq!(harness.expired, vec![s(1768)]);
}

#[test]
fn a_received_refresh_restarts_the_session() {
    let mut harness = Harness::with_sessions(SessionTimers::default());
    let invite = with_headers(
        &peer_invite(),
        "Supported: timer\r\nSession-Expires: 1800\r\n",
    );
    let id = harness
        .layer
        .uas_create(&parse(&invite), b"us", OUR_CONTACT, 7, false)
        .unwrap();
    harness.respond(id, "INVITE", 10, 200);
    harness.request(&peer_in_dialog("ACK", 10, None));

    harness.advance(s(1000));
    let update = with_headers(
        &peer_in_dialog("UPDATE", 11, Some("sip:a@192.0.2.1:5060")),
        "Supported: timer\r\nSession-Expires: 1800;refresher=uac\r\n",
    );
    assert_eq!(harness.request(&update), RequestOutcome::Deliver(id));
    harness.respond(id, "UPDATE", 11, 200);
    harness.advance(s(5000));
    // The first expiry, at 1768 s, belonged to the old session and is ignored.
    assert_eq!(harness.expired, vec![s(1000 + 1768)]);
}

#[test]
fn received_refresh_below_our_minimum_gets_422() {
    let mut harness = Harness::with_sessions(SessionTimers {
        interval: 1800,
        min_se: 600,
    });
    let id = harness.confirmed_uas();
    let update = with_headers(
        &peer_in_dialog("UPDATE", 11, Some("sip:a@192.0.2.1:5060")),
        "Supported: timer\r\nSession-Expires: 300\r\n",
    );
    assert_eq!(
        harness.request(&update),
        RequestOutcome::SessionTooSmall(id, 600)
    );
    // The rejected UPDATE is not outstanding, so a corrected one is accepted.
    let update = with_headers(
        &peer_in_dialog("UPDATE", 12, Some("sip:a@192.0.2.1:5060")),
        "Supported: timer\r\nSession-Expires: 600\r\n",
    );
    assert_eq!(harness.request(&update), RequestOutcome::Deliver(id));
}

#[test]
fn uas_shortens_but_never_lengthens_and_respects_their_min_se() {
    let cases = [
        ("Session-Expires: 7200\r\n", "Session-Expires: 1800;"),
        (
            "Session-Expires: 7200\r\nMin-SE: 3600\r\n",
            "Session-Expires: 3600;",
        ),
        ("Session-Expires: 1000\r\n", "Session-Expires: 1000;"),
    ];
    for (asked, answered) in cases {
        let mut harness = Harness::with_sessions(SessionTimers::default());
        let invite = with_headers(&peer_invite(), &format!("Supported: timer\r\n{asked}"));
        let id = harness
            .layer
            .uas_create(&parse(&invite), b"us", OUR_CONTACT, 7, false)
            .unwrap();
        let answer = answer_headers(&harness, id);
        assert!(answer.contains(answered), "{asked:?} gave {answer:?}");
    }
}

#[test]
fn uas_refreshes_for_a_uac_without_support() {
    let mut harness = Harness::with_sessions(SessionTimers::default());
    let id = harness.confirmed_uas();
    assert_eq!(harness.layer.session(id), Some((1800, true)));
    harness.advance(s(900));
    assert_eq!(harness.refreshes, vec![s(900)]);

    // Our refresh carries the session headers, keeping us as refresher.
    let update = harness.send(id, "UPDATE").unwrap();
    assert!(update.contains("Supported: timer\r\n"));
    assert!(update.contains("Session-Expires: 1800;refresher=uac\r\n"));
    assert!(update.contains("Min-SE: 90\r\n"));
    let cseq = parse(&update).cseq.number;
    harness.response(&uas_dialog_response(
        200,
        "UPDATE",
        cseq,
        "Session-Expires: 1800;refresher=uac\r\n",
    ));
    harness.advance(s(3000));
    // The refresh restarted the session, so the next refresh fell due at
    // 1800 s. This time nobody refreshed, so even as refresher we end the
    // session before it expires: 900 + 1768 s.
    assert_eq!(harness.refreshes, vec![s(900), s(1800)]);
    assert_eq!(harness.expired, vec![s(900 + 1768)]);
}

#[test]
fn uac_follows_the_refresher_in_the_2xx() {
    let mut harness = Harness::with_sessions(SessionTimers::default());
    let ok = with_headers(
        &peer_response(200, "INVITE", 1, "b1", "sip:b@192.0.2.21"),
        "Require: timer\r\nSession-Expires: 600;refresher=uac\r\n",
    );
    let ResponseOutcome::Deliver(id) = harness.response(&ok) else {
        panic!()
    };
    assert_eq!(harness.layer.session(id), Some((600, true)));
    harness.advance(s(301));
    assert_eq!(harness.refreshes, vec![s(300)]);

    // A refresh whose 2xx has no Session-Expires ends the session timer.
    let reinvite = harness.send(id, "INVITE").unwrap();
    assert!(reinvite.contains("Session-Expires: 600;refresher=uac\r\n"));
    let cseq = parse(&reinvite).cseq.number;
    harness.response(&peer_response(
        200,
        "INVITE",
        cseq,
        "b1",
        "sip:b@192.0.2.21",
    ));
    assert_eq!(harness.layer.session(id), None);
    harness.advance(s(5000));
    assert_eq!(harness.refreshes, vec![s(300)]);
    assert!(harness.expired.is_empty());
}

#[test]
fn uac_raises_its_interval_after_422_and_retries() {
    let mut harness = Harness::with_sessions(SessionTimers {
        interval: 600,
        min_se: 90,
    });
    let ok = with_headers(
        &peer_response(200, "INVITE", 1, "b1", "sip:b@192.0.2.21"),
        "Session-Expires: 600;refresher=uas\r\n",
    );
    let ResponseOutcome::Deliver(id) = harness.response(&ok) else {
        panic!()
    };
    assert_eq!(harness.layer.session(id), Some((600, false)));
    let update = harness.send(id, "UPDATE").unwrap();
    // The peer refreshes, so our request names it as the UAS refresher.
    assert!(update.contains("Session-Expires: 600;refresher=uas\r\n"));
    let cseq = parse(&update).cseq.number;
    let too_small = with_headers(
        &peer_response(422, "UPDATE", cseq, "b1", "sip:b@192.0.2.21"),
        "Min-SE: 1200\r\n",
    );
    harness.response(&too_small);
    assert_eq!(harness.retries, vec![(harness.now, Refresh::Update)]);
    let retry = harness.send(id, "UPDATE").unwrap();
    assert!(retry.contains("Session-Expires: 1200;"));
}

#[test]
fn offer_for_an_initial_invite() {
    let harness = Harness::with_sessions(SessionTimers::default());
    let mut writer = sip_message::Writer::request(b"INVITE", b"sip:b@example.com");
    harness.layer.write_session_offer(&mut writer, None);
    let offer = String::from_utf8(writer.finish(b"")).unwrap();
    assert!(offer.contains("Supported: timer\r\nSession-Expires: 1800\r\nMin-SE: 90\r\n"));

    let too_small = with_headers(
        &peer_response(422, "INVITE", 1, "b1", "sip:b@192.0.2.21"),
        "Min-SE: 3600\r\n",
    );
    let mut writer = sip_message::Writer::request(b"INVITE", b"sip:b@example.com");
    harness
        .layer
        .write_session_offer(&mut writer, Some(&parse(&too_small)));
    let retry = String::from_utf8(writer.finish(b"")).unwrap();
    assert!(retry.contains("Session-Expires: 3600\r\n"));
}

#[test]
fn shortest_session_ends_a_third_early() {
    let mut harness = Harness::with_sessions(SessionTimers::default());
    let invite = with_headers(
        &peer_invite(),
        "Supported: timer\r\nSession-Expires: 90\r\n",
    );
    let id = harness
        .layer
        .uas_create(&parse(&invite), b"us", OUR_CONTACT, 7, false)
        .unwrap();
    harness.respond(id, "INVITE", 10, 200);
    harness.request(&peer_in_dialog("ACK", 10, None));
    harness.advance(s(200));
    // A third of 90 s is under 32 s, so it ends at 60 s.
    assert_eq!(harness.expired, vec![s(60)]);
}

#[test]
fn session_timers_off_adds_nothing() {
    let mut harness = Harness::new();
    let invite = with_headers(
        &peer_invite(),
        "Supported: timer\r\nSession-Expires: 60\r\n",
    );
    let id = harness
        .layer
        .uas_create(&parse(&invite), b"us", OUR_CONTACT, 7, false)
        .unwrap();
    assert_eq!(
        answer_headers(&harness, id),
        "SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n"
    );
    harness.respond(id, "INVITE", 10, 200);
    harness.request(&peer_in_dialog("ACK", 10, None));
    assert_eq!(harness.layer.session(id), None);
    let bye = harness.send(id, "BYE").unwrap();
    assert!(!bye.contains("Supported"));
}

#[test]
fn every_request_but_ack_says_it_supports_timers() {
    let mut harness = Harness::with_sessions(SessionTimers::default());
    let id = harness.confirmed_uas();
    let info = harness.send(id, "INFO").unwrap();
    assert!(info.contains("Supported: timer\r\n"));
    assert!(!info.contains("Session-Expires"));
}

/// Found by fuzzing: an UPDATE while our 2xx to the INVITE is still to
/// come has terms and a target of its own. Refusing it must not drop the
/// INVITE's: our 2xx to the INVITE still carries the session timer, and
/// the INVITE's Contact still becomes the target (TF-17).
#[test]
fn a_refused_update_in_the_early_dialog_leaves_the_invite_its_terms() {
    let mut harness = Harness::with_sessions(SessionTimers::default());
    let id = harness
        .layer
        .uas_create(&parse(&peer_invite()), b"us", OUR_CONTACT, 7, false)
        .unwrap();
    assert!(answer_headers(&harness, id).contains("Session-Expires: 1800;refresher=uas\r\n"));
    let update = peer_in_dialog("UPDATE", 11, Some("sip:a@192.0.2.99:5060"));
    assert_eq!(harness.request(&update), RequestOutcome::Deliver(id));
    harness.respond(id, "UPDATE", 11, 488);
    // Our 2xx to the INVITE still says how the session is kept.
    let mut writer = sip_message::Writer::response(200, b"OK");
    harness
        .layer
        .write_session_answer(id, Refresh::Invite, &mut writer);
    let answer = String::from_utf8(writer.finish(b"")).unwrap();
    assert!(
        answer.contains("Session-Expires: 1800;refresher=uas\r\n"),
        "{answer}"
    );
    harness.respond(id, "INVITE", 10, 200);
    assert_eq!(harness.layer.session(id), Some((1800, true)));
}
