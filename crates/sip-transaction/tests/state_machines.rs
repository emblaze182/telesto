//! Replays each transaction path with simulated time, and checks it against
//! RFC 3261, RFC 6026 and RFC 4320. No clock or network is involved.

use sip_message::{parse_datagram, Limits};
use sip_transaction::{
    Action, RequestOutcome, ResponseOutcome, Timer, Timers, TransactionId, Transactions, Transport,
};
use std::collections::BTreeMap;
use std::time::Duration;

const BRANCH: &str = "z9hG4bKtest1";

fn bytes(start: &str, method: &str, branch: &str) -> Vec<u8> {
    format!(
        "{start}\r\nVia: SIP/2.0/UDP 192.0.2.1:5060;branch={branch}\r\n\
         From: <sip:a@example.com>;tag=f\r\nTo: <sip:b@example.com>\r\n\
         Call-ID: c1\r\nCSeq: 1 {method}\r\n\r\n"
    )
    .into_bytes()
}

fn request(method: &str) -> Vec<u8> {
    bytes(
        &format!("{method} sip:b@example.com SIP/2.0"),
        method,
        BRANCH,
    )
}

fn ack() -> Vec<u8> {
    request("ACK")
}

/// A response, with the To tag every UAS adds (RFC 3261 8.2.6.2).
fn response(code: u16, method: &str) -> Vec<u8> {
    String::from_utf8(bytes(&format!("SIP/2.0 {code} Reason"), method, BRANCH))
        .unwrap()
        .replace("To: <sip:b@example.com>", "To: <sip:b@example.com>;tag=t")
        .into_bytes()
}

/// A simulated clock, with a list of pending timers and a count of sends.
struct Harness {
    layer: Transactions<u32>,
    now: Duration,
    pending: BTreeMap<(Duration, u64), (TransactionId, Timer)>,
    sequence: u64,
    sent_at: Vec<Duration>,
    acks: usize,
    late_tryings: usize,
    timed_out: usize,
    terminated_at: Option<Duration>,
}

impl Harness {
    fn new() -> Self {
        Self {
            layer: Transactions::new(Timers::default()),
            now: Duration::ZERO,
            pending: BTreeMap::new(),
            sequence: 0,
            sent_at: vec![],
            acks: 0,
            late_tryings: 0,
            timed_out: 0,
            terminated_at: None,
        }
    }

    fn apply(&mut self, actions: Vec<Action>) {
        for action in actions {
            match action {
                // The layer above sends what the transaction holds, and
                // builds an ACK from it, after the call that asked: the
                // transaction must still be there then.
                Action::Send(id) => {
                    assert!(
                        self.layer.outgoing(id).is_some(),
                        "a send for a transaction that is gone"
                    );
                    self.sent_at.push(self.now)
                }
                Action::SendAck(id) => {
                    assert!(
                        self.layer.outgoing(id).is_some(),
                        "an ACK for a transaction that is gone"
                    );
                    self.acks += 1
                }
                Action::SendLateTrying(_) => self.late_tryings += 1,
                Action::SetTimer(id, timer, after) => {
                    self.sequence += 1;
                    self.pending
                        .insert((self.now + after, self.sequence), (id, timer));
                }
                Action::TimedOut(_) => self.timed_out += 1,
                Action::Terminated(_) => self.terminated_at = Some(self.now),
            }
        }
    }

    /// Runs timers up to `until`. Stale timers fire too, which must be harmless.
    fn advance(&mut self, until: Duration) {
        while let Some((&(when, sequence), &(id, timer))) = self.pending.iter().next() {
            if when > until {
                break;
            }
            self.pending.remove(&(when, sequence));
            self.now = when;
            let mut actions = vec![];
            self.layer.timer(id, timer, &mut actions);
            self.apply(actions);
        }
        self.now = until;
    }

    fn run_out(&mut self) {
        self.advance(Duration::from_secs(600));
    }

    fn send(&mut self, method: &str, transport: Transport) -> TransactionId {
        let mut actions = vec![];
        let message = request(method);
        let id = self.layer.send_request(
            method.as_bytes(),
            BRANCH.as_bytes(),
            &message,
            7,
            transport,
            &mut actions,
        );
        self.apply(actions);
        id
    }

    fn get_response(&mut self, code: u16, method: &str) -> ResponseOutcome {
        let message = response(code, method);
        let parsed = parse_datagram(&message, &Limits::default()).unwrap();
        let mut actions = vec![];
        let outcome = self.layer.receive_response(&parsed, &mut actions);
        self.apply(actions);
        outcome
    }

    fn get_request(&mut self, message: &[u8], transport: Transport) -> RequestOutcome {
        let parsed = parse_datagram(message, &Limits::default()).unwrap();
        let mut actions = vec![];
        let outcome = self
            .layer
            .receive_request(&parsed, 7, transport, &mut actions);
        self.apply(actions);
        outcome
    }

    fn respond(&mut self, id: TransactionId, code: u16) {
        let mut actions = vec![];
        self.layer.respond(
            id,
            code,
            format!("response {code}").as_bytes(),
            &mut actions,
        );
        self.apply(actions);
    }

    fn new_id(&mut self, method: &str, transport: Transport) -> TransactionId {
        match self.get_request(&request(method), transport) {
            RequestOutcome::New(id) => id,
            other => panic!("expected a new transaction, got {other:?}"),
        }
    }
}

fn seconds(value: f64) -> Duration {
    Duration::from_secs_f64(value)
}

#[test]
fn invite_client_retransmits_on_doubling_schedule_then_times_out() {
    let mut harness = Harness::new();
    harness.send("INVITE", Transport::Unreliable);
    harness.run_out();

    // RFC 3261 17.1.1.2: 7 sends in all, at these times, then Timer B at 32 s.
    let expected = [0.0, 0.5, 1.5, 3.5, 7.5, 15.5, 31.5].map(seconds);
    assert_eq!(harness.sent_at, expected);
    assert_eq!(harness.timed_out, 1);
    assert_eq!(harness.terminated_at, Some(seconds(32.0)));
    assert!(harness.layer.is_empty());
}

#[test]
fn invite_client_stops_retransmitting_and_never_times_out_after_a_provisional() {
    // This is what makes holding a call possible.
    let mut harness = Harness::new();
    let id = harness.send("INVITE", Transport::Unreliable);
    harness.advance(seconds(0.2));
    assert_eq!(
        harness.get_response(100, "INVITE"),
        ResponseOutcome::Deliver(id)
    );
    harness.advance(seconds(300.0));

    assert_eq!(harness.sent_at.len(), 1);
    assert_eq!(harness.timed_out, 0);
    assert_eq!(harness.layer.len(), 1);
}

#[test]
fn invite_client_2xx_goes_to_accepted_and_every_2xx_is_delivered() {
    let mut harness = Harness::new();
    let id = harness.send("INVITE", Transport::Unreliable);
    assert_eq!(
        harness.get_response(200, "INVITE"),
        ResponseOutcome::Deliver(id)
    );
    // A retransmission, or an answer from another fork, still goes up.
    assert_eq!(
        harness.get_response(200, "INVITE"),
        ResponseOutcome::Deliver(id)
    );
    assert_eq!(harness.acks, 0, "the dialog layer sends ACK for a 2xx");
    harness.run_out();
    assert_eq!(harness.terminated_at, Some(seconds(32.0)), "Timer M");
    assert_eq!(harness.timed_out, 0);
}

/// In Accepted the INVITE is never sent again, so it is not kept for the
/// 32 s of Timer M.
#[test]
fn invite_client_in_accepted_keeps_no_request() {
    let mut harness = Harness::new();
    let id = harness.send("INVITE", Transport::Unreliable);
    assert!(!harness.layer.outgoing(id).unwrap().0.is_empty());
    harness.get_response(180, "INVITE");
    assert!(!harness.layer.outgoing(id).unwrap().0.is_empty());
    harness.get_response(200, "INVITE");
    assert!(harness.layer.outgoing(id).unwrap().0.is_empty());
    // Still there, and still passing every 2xx up, until Timer M.
    assert_eq!(
        harness.get_response(200, "INVITE"),
        ResponseOutcome::Deliver(id)
    );
}

/// In Accepted a server never resends a 2xx itself, so once the layer
/// above has sent one it is not kept for the 32 s of Timer L. A final
/// response that repeats must resend is kept.
#[test]
fn a_server_lets_a_sent_2xx_go_but_keeps_what_it_must_resend() {
    let mut harness = Harness::new();
    let id = harness.new_id("INVITE", Transport::Unreliable);
    harness.respond(id, 180);
    harness.layer.sent(id);
    assert!(
        !harness.layer.outgoing(id).unwrap().0.is_empty(),
        "a 1xx is resent on repeats"
    );
    harness.respond(id, 200);
    harness.layer.sent(id);
    assert!(harness.layer.outgoing(id).unwrap().0.is_empty());
    // The dialog layer's retransmission passes through, and goes too.
    harness.respond(id, 200);
    assert!(!harness.layer.outgoing(id).unwrap().0.is_empty());
    harness.layer.sent(id);
    assert!(harness.layer.outgoing(id).unwrap().0.is_empty());

    let id = harness.new_id("INFO", Transport::Unreliable);
    harness.respond(id, 200);
    harness.layer.sent(id);
    assert!(
        !harness.layer.outgoing(id).unwrap().0.is_empty(),
        "Timer J resends it"
    );
    let sends = harness.sent_at.len();
    harness.get_request(&request("INFO"), Transport::Unreliable);
    assert_eq!(harness.sent_at.len(), sends + 1);
}

#[test]
fn invite_client_failure_sends_ack_and_absorbs_repeats() {
    let mut harness = Harness::new();
    let id = harness.send("INVITE", Transport::Unreliable);
    assert_eq!(
        harness.get_response(486, "INVITE"),
        ResponseOutcome::Deliver(id)
    );
    assert_eq!(harness.acks, 1);
    assert_eq!(
        harness.get_response(486, "INVITE"),
        ResponseOutcome::Absorbed
    );
    assert_eq!(harness.acks, 2, "each repeated final response gets an ACK");
    harness.run_out();
    assert_eq!(harness.terminated_at, Some(seconds(32.0)), "Timer D");
    assert_eq!(harness.timed_out, 0);
}

#[test]
fn invite_client_on_a_stream_does_not_retransmit_and_ends_at_once_on_failure() {
    let mut harness = Harness::new();
    harness.send("INVITE", Transport::Reliable);
    harness.advance(seconds(10.0));
    assert_eq!(harness.sent_at.len(), 1);
    harness.get_response(486, "INVITE");
    assert_eq!(harness.acks, 1);
    // Timer D is zero: the end comes with the next timers, at once.
    assert_eq!(harness.terminated_at, None);
    harness.advance(seconds(10.0));
    assert_eq!(harness.terminated_at, Some(seconds(10.0)));
}

#[test]
fn non_invite_client_interval_caps_at_t2_and_times_out_with_timer_f() {
    let mut harness = Harness::new();
    harness.send("OPTIONS", Transport::Unreliable);
    harness.run_out();

    let expected = [0.0, 0.5, 1.5, 3.5, 7.5, 11.5, 15.5, 19.5, 23.5, 27.5, 31.5].map(seconds);
    assert_eq!(harness.sent_at, expected);
    assert_eq!(harness.timed_out, 1);
    assert_eq!(harness.terminated_at, Some(seconds(32.0)));
}

#[test]
fn non_invite_client_provisional_does_not_stop_timer_f() {
    // This is why REGISTER cannot wait long.
    let mut harness = Harness::new();
    let id = harness.send("OPTIONS", Transport::Unreliable);
    assert_eq!(
        harness.get_response(100, "OPTIONS"),
        ResponseOutcome::Deliver(id)
    );
    harness.run_out();
    assert_eq!(harness.timed_out, 1);
    assert_eq!(harness.terminated_at, Some(seconds(32.0)));
    // In Proceeding the interval is T2 from then on.
    assert_eq!(harness.sent_at[1], seconds(0.5));
    assert_eq!(harness.sent_at[2], seconds(4.5));
}

#[test]
fn non_invite_client_final_waits_timer_k_then_ends() {
    let mut harness = Harness::new();
    let id = harness.send("OPTIONS", Transport::Unreliable);
    assert_eq!(
        harness.get_response(200, "OPTIONS"),
        ResponseOutcome::Deliver(id)
    );
    assert_eq!(
        harness.get_response(200, "OPTIONS"),
        ResponseOutcome::Absorbed
    );
    harness.run_out();
    assert_eq!(harness.terminated_at, Some(seconds(5.0)));
    assert_eq!(harness.sent_at.len(), 1, "retransmission stopped");
}

#[test]
fn invite_server_repeats_resend_the_latest_provisional() {
    let mut harness = Harness::new();
    let id = harness.new_id("INVITE", Transport::Unreliable);
    assert_eq!(
        harness.get_request(&request("INVITE"), Transport::Unreliable),
        RequestOutcome::Absorbed
    );
    assert_eq!(harness.sent_at.len(), 0, "nothing stored yet to resend");

    harness.respond(id, 100);
    harness.get_request(&request("INVITE"), Transport::Unreliable);
    assert_eq!(harness.sent_at.len(), 2);
    assert_eq!(harness.layer.outgoing(id).unwrap().0, b"response 100");

    harness.respond(id, 180);
    assert_eq!(harness.layer.outgoing(id).unwrap().0, b"response 180");
    assert_eq!(harness.layer.outgoing(id).unwrap().1, 7);
}

#[test]
fn invite_server_2xx_goes_to_accepted_and_ack_goes_to_the_dialog() {
    let mut harness = Harness::new();
    let id = harness.new_id("INVITE", Transport::Unreliable);
    harness.respond(id, 200);
    let sends = harness.sent_at.len();

    assert_eq!(
        harness.get_request(&request("INVITE"), Transport::Unreliable),
        RequestOutcome::Absorbed
    );
    assert_eq!(harness.sent_at.len(), sends, "RFC 6026 absorbs the repeat");
    assert_eq!(
        harness.get_request(&ack(), Transport::Unreliable),
        RequestOutcome::ToDialog
    );

    // The dialog layer retransmits the 2xx, and it passes through.
    harness.respond(id, 200);
    assert_eq!(harness.sent_at.len(), sends + 1);

    harness.run_out();
    assert_eq!(harness.terminated_at, Some(seconds(32.0)), "Timer L");
    assert_eq!(harness.timed_out, 0);
}

#[test]
fn invite_server_accepted_lasts_32_s_on_a_stream_too() {
    let mut harness = Harness::new();
    let id = harness.new_id("INVITE", Transport::Reliable);
    harness.respond(id, 200);
    harness.run_out();
    assert_eq!(harness.terminated_at, Some(seconds(32.0)));
}

#[test]
fn invite_server_failure_retransmits_until_timer_h() {
    let mut harness = Harness::new();
    let id = harness.new_id("INVITE", Transport::Unreliable);
    harness.respond(id, 486);
    harness.run_out();

    let expected = [0.0, 0.5, 1.5, 3.5, 7.5, 11.5, 15.5, 19.5, 23.5, 27.5, 31.5].map(seconds);
    assert_eq!(harness.sent_at, expected);
    assert_eq!(harness.timed_out, 1, "no ACK came");
    assert_eq!(harness.terminated_at, Some(seconds(32.0)));
}

#[test]
fn invite_server_ack_stops_retransmitting_and_waits_timer_i() {
    let mut harness = Harness::new();
    let id = harness.new_id("INVITE", Transport::Unreliable);
    harness.respond(id, 486);
    harness.advance(seconds(1.0));
    assert_eq!(
        harness.get_request(&ack(), Transport::Unreliable),
        RequestOutcome::Absorbed
    );
    let sends = harness.sent_at.len();
    assert_eq!(
        harness.get_request(&ack(), Transport::Unreliable),
        RequestOutcome::Absorbed,
        "a repeated ACK is absorbed"
    );
    harness.run_out();
    assert_eq!(harness.sent_at.len(), sends);
    assert_eq!(harness.timed_out, 0);
    assert_eq!(harness.terminated_at, Some(seconds(6.0)), "Timer I is T4");
}

#[test]
fn invite_server_ack_on_a_stream_ends_at_once() {
    let mut harness = Harness::new();
    let id = harness.new_id("INVITE", Transport::Reliable);
    harness.respond(id, 486);
    harness.advance(seconds(1.0));
    harness.get_request(&ack(), Transport::Reliable);
    assert_eq!(harness.terminated_at, Some(seconds(1.0)));
    assert_eq!(harness.sent_at.len(), 1, "no Timer G on a stream");
}

#[test]
fn non_invite_server_absorbs_then_resends_the_final() {
    let mut harness = Harness::new();
    let id = harness.new_id("OPTIONS", Transport::Unreliable);
    harness.get_request(&request("OPTIONS"), Transport::Unreliable);
    assert_eq!(harness.sent_at.len(), 0);

    harness.respond(id, 200);
    assert_eq!(harness.sent_at.len(), 1);
    harness.get_request(&request("OPTIONS"), Transport::Unreliable);
    assert_eq!(harness.sent_at.len(), 2);

    harness.run_out();
    assert_eq!(harness.terminated_at, Some(seconds(32.0)), "Timer J");
    assert_eq!(harness.late_tryings, 0, "already answered");
}

#[test]
fn non_invite_server_on_a_stream_ends_at_once() {
    let mut harness = Harness::new();
    let id = harness.new_id("OPTIONS", Transport::Reliable);
    harness.respond(id, 200);
    assert_eq!(harness.sent_at.len(), 1);
    harness.advance(harness.now);
    assert!(harness.terminated_at.is_some());
    assert!(harness.layer.is_empty());
}

#[test]
fn non_invite_server_sends_late_100_at_rfc_4320_time() {
    let mut harness = Harness::new();
    let id = harness.new_id("OPTIONS", Transport::Unreliable);
    harness.advance(seconds(3.4));
    assert_eq!(harness.late_tryings, 0, "too early on UDP");
    harness.advance(seconds(3.6));
    assert_eq!(harness.late_tryings, 1);
    // A late answer still ends normally.
    harness.respond(id, 100);
    harness.respond(id, 200);
    harness.run_out();
    assert!(harness.terminated_at.is_some());
    assert!(harness.layer.is_empty());
}

#[test]
fn request_without_the_magic_cookie_is_not_handled_here() {
    let mut harness = Harness::new();
    let message = bytes("INVITE sip:b@example.com SIP/2.0", "INVITE", "oldbranch");
    assert_eq!(
        harness.get_request(&message, Transport::Unreliable),
        RequestOutcome::NotRfc3261
    );
    assert!(harness.layer.is_empty());
}

#[test]
fn ack_with_no_transaction_goes_to_the_dialog() {
    let mut harness = Harness::new();
    assert_eq!(
        harness.get_request(&ack(), Transport::Unreliable),
        RequestOutcome::ToDialog
    );
}

#[test]
fn response_with_no_transaction_does_not_match() {
    let mut harness = Harness::new();
    assert_eq!(
        harness.get_response(200, "INVITE"),
        ResponseOutcome::NoMatch
    );
}

#[test]
fn same_branch_with_another_method_is_another_transaction() {
    // RFC 3261 17.1.3: a CANCEL shares the INVITE's branch.
    let mut harness = Harness::new();
    let invite = harness.new_id("INVITE", Transport::Unreliable);
    let cancel = harness.new_id("CANCEL", Transport::Unreliable);
    assert_ne!(invite, cancel);
    assert_eq!(harness.layer.len(), 2);
}

#[test]
fn cancel_finds_its_invite() {
    let mut harness = Harness::new();
    let invite = harness.new_id("INVITE", Transport::Unreliable);
    let message = request("CANCEL");
    let parsed = parse_datagram(&message, &Limits::default()).unwrap();
    assert_eq!(harness.layer.invite_for_cancel(&parsed), Some(invite));
}

#[test]
fn a_late_timer_cannot_reach_a_new_transaction_in_the_same_slot() {
    let mut harness = Harness::new();
    let first = harness.new_id("INVITE", Transport::Reliable);
    harness.respond(first, 486);
    harness.get_request(&ack(), Transport::Reliable);
    assert!(harness.layer.is_empty());

    let second = harness.new_id("INVITE", Transport::Reliable);
    assert_ne!(first, second);

    let mut actions = vec![];
    harness.layer.timer(first, Timer::H, &mut actions);
    assert!(actions.is_empty());
    assert_eq!(harness.layer.len(), 1);
    assert!(harness.layer.outgoing(first).is_none());
}

#[test]
fn transport_failure_acts_like_a_timeout() {
    let mut harness = Harness::new();
    let id = harness.send("INVITE", Transport::Reliable);
    let mut actions = vec![];
    harness.layer.transport_failed(id, &mut actions);
    harness.apply(actions);
    assert_eq!(harness.timed_out, 1);
    assert!(harness.layer.is_empty());
}

/// A small deterministic random number generator.
struct XorShift(u64);

impl XorShift {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % limit as u64) as usize
    }
}

#[test]
fn random_event_orders_never_panic_or_leak() {
    let mut random = XorShift(0x5EED_0000_0000_0007);
    let methods = ["INVITE", "OPTIONS", "ACK"];
    let codes = [100, 180, 200, 302, 486, 500];

    for _ in 0..20_000 {
        let mut harness = Harness::new();
        let mut ids = vec![];
        for _ in 0..random.below(12) {
            let method = methods[random.below(methods.len())];
            let code = codes[random.below(codes.len())];
            let transport = if random.below(2) == 0 {
                Transport::Unreliable
            } else {
                Transport::Reliable
            };
            match random.below(5) {
                0 => {
                    if let RequestOutcome::New(id) =
                        harness.get_request(&request(method), transport)
                    {
                        ids.push(id);
                    }
                }
                1 if method != "ACK" => ids.push(harness.send(method, transport)),
                2 => {
                    harness.get_response(code, method);
                }
                3 if !ids.is_empty() => {
                    let id = ids[random.below(ids.len())];
                    harness.respond(id, code);
                }
                _ => harness.advance(harness.now + seconds(random.below(40) as f64)),
            }
        }
        harness.run_out();
        // RFC 3261 leaves two states with no timer of their own: a client held in
        // Proceeding, and a server waiting for the layer above. So the layer above
        // must end those. Here it does, and then nothing may be left behind.
        for id in ids {
            let mut actions = vec![];
            harness.layer.transport_failed(id, &mut actions);
            harness.apply(actions);
        }
        harness.run_out();
        assert!(harness.layer.is_empty(), "transactions leaked");
    }
}

/// A response matches a client transaction by branch and method (RFC 3261
/// 17.1.3) and also by the Call-ID and From tag every response copies from
/// its request (8.2.6.2): one with our branch and another Call-ID or From
/// tag is not ours, so it cannot make a dialog under a Call-ID no call of
/// ours has, which nothing would ever end.
#[test]
fn a_response_with_our_branch_but_not_our_call_id_or_from_tag_is_no_match() {
    let mut h = Harness::new();
    h.send("INVITE", Transport::Unreliable);
    for changed in [
        String::from_utf8(response(180, "INVITE"))
            .unwrap()
            .replace("Call-ID: c1", "Call-ID: c2"),
        String::from_utf8(response(180, "INVITE"))
            .unwrap()
            .replace("tag=f", "tag=g"),
    ] {
        let parsed = parse_datagram(changed.as_bytes(), &Limits::default()).unwrap();
        let mut actions = vec![];
        let outcome = h.layer.receive_response(&parsed, &mut actions);
        assert_eq!(outcome, ResponseOutcome::NoMatch, "{changed}");
        assert!(actions.is_empty());
    }
    assert!(matches!(
        h.get_response(180, "INVITE"),
        ResponseOutcome::Deliver(_)
    ));
}

/// A 2xx to INVITE without a To tag answers nothing (RFC 3261 8.2.6.2
/// requires the tag): it is no match, and the transaction goes on as if it
/// had not come, retransmitting and timing out (found by fuzzing, TF-15).
#[test]
fn a_2xx_to_invite_without_a_to_tag_changes_nothing() {
    let mut h = Harness::new();
    h.send("INVITE", Transport::Unreliable);
    let untagged = String::from_utf8(response(200, "INVITE"))
        .unwrap()
        .replace(";tag=t", "");
    let parsed = parse_datagram(untagged.as_bytes(), &Limits::default()).unwrap();
    let mut actions = vec![];
    assert_eq!(
        h.layer.receive_response(&parsed, &mut actions),
        ResponseOutcome::NoMatch
    );
    assert!(actions.is_empty());
    h.run_out();
    assert_eq!(h.timed_out, 1, "Timer B still runs");
}

/// A response copies its request's CSeq number too (RFC 3261 8.2.6.2): one
/// with another number is not ours, whatever its branch (TF-16).
#[test]
fn a_response_with_another_cseq_number_is_no_match() {
    let mut h = Harness::new();
    h.send("INVITE", Transport::Unreliable);
    let other = String::from_utf8(response(200, "INVITE"))
        .unwrap()
        .replace("CSeq: 1 INVITE", "CSeq: 0 INVITE");
    let parsed = parse_datagram(other.as_bytes(), &Limits::default()).unwrap();
    let mut actions = vec![];
    assert_eq!(
        h.layer.receive_response(&parsed, &mut actions),
        ResponseOutcome::NoMatch
    );
    assert!(matches!(
        h.get_response(200, "INVITE"),
        ResponseOutcome::Deliver(_)
    ));
}

/// What a stopping node waits for: a request of ours with no final
/// response yet, one of a peer's we have not answered finally, and our
/// error to an INVITE over UDP until its ACK stops the resends. Not what
/// only absorbs repeats.
#[test]
fn waiting_counts_only_what_still_needs_a_peer() {
    let mut harness = Harness::new();
    assert_eq!(harness.layer.waiting(), 0);
    harness.send("BYE", Transport::Unreliable);
    assert_eq!(harness.layer.waiting(), 1, "our BYE, unanswered");
    harness.get_response(200, "BYE");
    assert_eq!(harness.layer.waiting(), 0, "answered: Timer K only absorbs");
    assert_eq!(harness.layer.len(), 1);

    let mut harness = Harness::new();
    let id = harness.new_id("INVITE", Transport::Unreliable);
    assert_eq!(harness.layer.waiting(), 1, "a peer's INVITE, unanswered");
    harness.respond(id, 180);
    assert_eq!(harness.layer.waiting(), 1, "ringing is not an answer");
    harness.respond(id, 503);
    assert_eq!(harness.layer.waiting(), 1, "our 503 resends until its ACK");
    harness.get_request(&ack(), Transport::Unreliable);
    assert_eq!(harness.layer.waiting(), 0);

    let mut harness = Harness::new();
    let id = harness.new_id("INVITE", Transport::Reliable);
    harness.respond(id, 503);
    assert_eq!(harness.layer.waiting(), 0, "a stream needs no resends");

    let mut harness = Harness::new();
    let id = harness.new_id("OPTIONS", Transport::Unreliable);
    assert_eq!(harness.layer.waiting(), 1);
    harness.respond(id, 200);
    assert_eq!(harness.layer.waiting(), 0, "Timer J only absorbs");
}

/// SR-5: a `;tag=` inside the URI of our From is not our tag. The response
/// matches by the header's own tag, as the parser reads it.
#[test]
fn a_tag_parameter_inside_our_from_uri_is_not_the_from_tag() {
    let mut layer: Transactions<u32> = Transactions::new(Timers::default());
    let request = String::from_utf8(request("OPTIONS")).unwrap().replace(
        "<sip:a@example.com>;tag=f",
        "\"x;tag=n\" <sip:a@example.com;tag=u>;tag=f",
    );
    let mut actions = Vec::new();
    let id = layer.send_request(
        b"OPTIONS",
        BRANCH.as_bytes(),
        request.as_bytes(),
        7,
        Transport::Unreliable,
        &mut actions,
    );
    let answer = String::from_utf8(response(200, "OPTIONS"))
        .unwrap()
        .replace(
            "<sip:a@example.com>;tag=f",
            "\"x;tag=n\" <sip:a@example.com;tag=u>;tag=f",
        );
    let parsed = parse_datagram(answer.as_bytes(), &Limits::default()).unwrap();
    assert_eq!(
        layer.receive_response(&parsed, &mut actions),
        ResponseOutcome::Deliver(id)
    );
}

/// SR-6: a request counts as unanswered until its first response.
#[test]
fn a_request_is_unanswered_until_its_first_response() {
    let mut layer: Transactions<u32> = Transactions::new(Timers::default());
    let mut actions = Vec::new();
    let request = request("INVITE");
    let id = layer.send_request(
        b"INVITE",
        BRANCH.as_bytes(),
        &request,
        7,
        Transport::Reliable,
        &mut actions,
    );
    assert!(layer.unanswered(id));
    let ringing = response(180, "INVITE");
    let parsed = parse_datagram(&ringing, &Limits::default()).unwrap();
    layer.receive_response(&parsed, &mut actions);
    assert!(!layer.unanswered(id));
}

/// SR-12: an INVITE with no To tag that is here already, unanswered, and
/// comes again with another branch is merged; once the first is answered,
/// the same request with a new branch is a new try.
#[test]
fn an_invite_here_already_by_another_branch_is_merged_until_answered() {
    let mut layer: Transactions<u32> = Transactions::new(Timers::default());
    let mut actions = Vec::new();
    let first = request("INVITE");
    let parsed = parse_datagram(&first, &Limits::default()).unwrap();
    let RequestOutcome::New(id) =
        layer.receive_request(&parsed, 1, Transport::Unreliable, &mut actions)
    else {
        panic!("a new transaction");
    };
    let again = bytes("INVITE sip:b@example.com SIP/2.0", "INVITE", "z9hG4bKother");
    let parsed = parse_datagram(&again, &Limits::default()).unwrap();
    assert!(matches!(
        layer.receive_request(&parsed, 1, Transport::Unreliable, &mut actions),
        RequestOutcome::Merged(_)
    ));
    layer.respond(id, 503, b"x", &mut actions);
    let third = bytes("INVITE sip:b@example.com SIP/2.0", "INVITE", "z9hG4bKthird");
    let parsed = parse_datagram(&third, &Limits::default()).unwrap();
    assert!(matches!(
        layer.receive_request(&parsed, 1, Transport::Unreliable, &mut actions),
        RequestOutcome::New(_)
    ));
}
