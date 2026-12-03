//! INFO and MESSAGE as signals: passed over in a
//! bridge, with the far side's answer passed back, and otherwise handed to
//! the modules of the `signal` crate, whose verdict is the answer.
//!
//! Call events (started, answered, ended) go to the same modules as
//! signals nobody answers, and a module can follow single calls.

use super::{Core, Due, Sent, Transport, ALLOW, HOLD_LIMIT};
use session::Role;
use session::{LegId, Media};
use signal::{Action, Actions, Key, Kind, Module, Reply, Signal, SignalId, Verdict};
use sip_message::{uri_of, HeaderId, Message, StartLine, Writer};
use sip_transaction::TransactionId;
use std::time::Duration;

/// How signals that nobody consumes are answered, and how long an answer
/// may take.
#[derive(Clone, Copy, Debug)]
pub struct Signals {
    /// Answer an INFO that no module takes with 200 instead of 501, for
    /// devices that take an error as a fault.
    pub info_unclaimed_ok: bool,
    /// How long a module may take to answer a signal it took for later.
    /// After that the sender gets 504. Below the 32 s after which the
    /// sender gives up by itself.
    pub answer_timeout: Duration,
}

impl Default for Signals {
    fn default() -> Self {
        Self {
            info_unclaimed_ok: false,
            answer_timeout: Duration::from_secs(20),
        }
    }
}

/// Who owes the answer to a signal.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Owes {
    /// The other leg of the bridge it was passed over to.
    FarSide,
    /// A module that took it for later.
    Module,
}

/// A signal whose sender waits for its answer.
pub(crate) struct Waiting {
    /// The sender's request.
    tx: TransactionId,
    /// The header lines of every response to it, prepared when it arrived.
    head: Box<[u8]>,
    owes: Owes,
}

/// The request that carries a signal of this kind. A call event has none.
fn method_of(kind: Kind) -> Option<&'static [u8]> {
    match kind {
        Kind::Info => Some(b"INFO"),
        Kind::Message => Some(b"MESSAGE"),
        _ => None,
    }
}

/// The Call-ID of an INVITE we wrote: one `Call-ID: ` line, found by a
/// scan instead of a parse.
fn our_call_id(invite: &[u8]) -> Option<&[u8]> {
    const NAME: &[u8] = b"\r\nCall-ID: ";
    let at = invite.windows(NAME.len()).position(|w| w == NAME)? + NAME.len();
    let rest = &invite[at..];
    let end = rest.iter().position(|&b| b == b'\r')?;
    Some(&rest[..end])
}

/// The key press an INFO carries, if it carries one: the two bodies in
/// use for DTMF. `application/dtmf-relay` has lines `Signal=5` and
/// `Duration=160` (milliseconds); `application/dtmf` has the key alone.
/// A key may be written as its DTMF event number, 10 to 15 for `*`, `#`
/// and `A` to `D`.
pub(crate) fn key_of(content_type: &[u8], body: &[u8]) -> Option<Key> {
    let kind = content_type.split(|&b| b == b';').next()?.trim_ascii();
    let name = |text: &[u8]| -> Option<u8> {
        let text = text.trim_ascii();
        match text {
            [key] => {
                let key = key.to_ascii_uppercase();
                b"0123456789*#ABCD".contains(&key).then_some(key)
            }
            [b'1', digit @ b'0'..=b'5'] => Key::of_event(10 + (digit - b'0')),
            _ => None,
        }
    };
    if kind.eq_ignore_ascii_case(b"application/dtmf") {
        return Some(Key {
            key: name(body)?,
            held_ms: 0,
        });
    }
    if !kind.eq_ignore_ascii_case(b"application/dtmf-relay") {
        return None;
    }
    let (mut key, mut held_ms) = (None, 0);
    for line in body.split(|&b| b == b'\n') {
        let mut parts = line.splitn(2, |&b| b == b'=');
        let (Some(field), Some(value)) = (parts.next(), parts.next()) else {
            continue;
        };
        let field = field.trim_ascii();
        if field.eq_ignore_ascii_case(b"Signal") {
            key = name(value);
        } else if field.eq_ignore_ascii_case(b"Duration") {
            held_ms = std::str::from_utf8(value.trim_ascii())
                .ok()
                .and_then(|text| text.parse().ok())
                .unwrap_or(0);
        }
    }
    Some(Key { key: key?, held_ms })
}

/// A cause a module names, as the call's: only what a module can be
/// the cause of, and any other as normal.
fn cause_by_module(cause: signal::Cause) -> session::Cause {
    match cause {
        signal::Cause::Busy => session::Cause::Busy,
        signal::Cause::NoAnswer => session::Cause::NoAnswer,
        signal::Cause::Unreachable => session::Cause::Unreachable,
        signal::Cause::Rejected => session::Cause::Rejected,
        signal::Cause::NotAcceptable => session::Cause::NotAcceptable,
        _ => session::Cause::Normal,
    }
}

fn cause_of(cause: session::Cause) -> signal::Cause {
    match cause {
        session::Cause::Normal => signal::Cause::Normal,
        session::Cause::Busy => signal::Cause::Busy,
        session::Cause::NoAnswer => signal::Cause::NoAnswer,
        session::Cause::Unreachable => signal::Cause::Unreachable,
        session::Cause::Rejected => signal::Cause::Rejected,
        session::Cause::Cancelled => signal::Cause::Cancelled,
        session::Cause::NotAcceptable => signal::Cause::NotAcceptable,
        session::Cause::MediaTimeout => signal::Cause::MediaTimeout,
        session::Cause::Overload => signal::Cause::Overload,
        session::Cause::Congestion => signal::Cause::Congestion,
        session::Cause::Shutdown => signal::Cause::Shutdown,
        session::Cause::Internal => signal::Cause::Internal,
    }
}

impl<T: Transport> Core<T> {
    /// 501 for a method the core does not handle, with the ones it does.
    pub(crate) fn not_implemented<M: Media>(
        &mut self,
        id: TransactionId,
        message: &Message<'_>,
        media: &mut M,
    ) {
        let mut writer = self.response_to(message, 501, b"Not Implemented", None);
        writer.header("Allow", ALLOW);
        let response = writer.finish(b"");
        self.respond(id, 501, &response, media);
    }

    /// An INFO or MESSAGE arrived: on a leg of a call, or outside any
    /// session.
    pub(crate) fn signal_in<M: Media>(
        &mut self,
        id: TransactionId,
        message: &Message<'_>,
        kind: Kind,
        owner: Option<(u64, LegId)>,
        media: &mut M,
    ) {
        self.stats.signals += 1;
        // A response outside a dialog carries a To tag of ours.
        let tag = message.to_tag.is_none().then(|| self.idents.token());
        let head: Box<[u8]> = self
            .response_to(message, 100, b"", tag.as_ref().map(|tag| tag.as_bytes()))
            .headers()
            .into();
        let signal_id = self.next_signal;
        self.next_signal += 1;
        let peer = owner.and_then(|(key, leg)| Some((key, self.bridge_peer(key, leg)?)));
        // A key press toward a leg that takes telephone events goes to
        // it as those, and the sender is answered here.
        let pressed = (kind == Kind::Info)
            .then(|| {
                let content_type = message.header_named(b"Content-Type")?;
                key_of(content_type.value, message.body)
            })
            .flatten();
        let as_events = match (pressed, peer) {
            (Some(pressed), Some((key, peer))) => self.key_as_events(key, peer, pressed, media),
            _ => false,
        };
        if as_events {
            self.answer(id, &head, &Reply::ok(), media);
        }
        let passed_on = as_events
            || peer.is_some_and(|(key, peer)| {
                self.pass_over(signal_id, id, &head, message, kind, key, peer, media)
            });
        let signal = Signal {
            id: SignalId(signal_id),
            kind,
            call: owner.map(|(key, _)| key),
            leg: owner.map(|(_, leg)| leg),
            passed_on,
            cause: None,
            from: message
                .header(HeaderId::From)
                .and_then(|from| uri_of(from.value))
                .unwrap_or_default(),
            to: message
                .header(HeaderId::To)
                .and_then(|to| uri_of(to.value))
                .unwrap_or_default(),
            secure: false,
            content_type: message
                .header_named(b"Content-Type")
                .map_or(&[][..], |header| header.value),
            body: message.body,
            wire_id: b"",
            code: None,
            key: None,
            heard: None,
            module: None,
        };

        // The call's followers, then the modules of this kind, in their
        // order. A copy of a signal that was passed over goes to all of
        // them; otherwise the first to take it answers.
        let (verdict, wanted) = self.ask(&signal, !passed_on);

        if !passed_on {
            match verdict {
                Verdict::Taken(reply) => {
                    self.stats.signals_taken += 1;
                    self.answer(id, &head, &reply, media);
                }
                Verdict::Later => {
                    self.stats.signals_taken += 1;
                    self.waiting.insert(
                        signal_id,
                        Waiting {
                            tx: id,
                            head,
                            owes: Owes::Module,
                        },
                    );
                    self.waiting_by_tx.insert(id, signal_id);
                    let timeout = self.config.signals.answer_timeout;
                    self.wheel
                        .set(self.now, timeout, Due::SignalGiveUp(signal_id));
                }
                Verdict::NotMine => {
                    self.stats.signals_unclaimed += 1;
                    if kind == Kind::Info && self.config.signals.info_unclaimed_ok {
                        self.answer(id, &head, &Reply::ok(), media);
                    } else {
                        self.not_implemented(id, message, media);
                    }
                }
            }
        }
        self.act(wanted, media);
        // An INFO on a call that carries a key press is a key press too,
        // the same as one that came as RTP events.
        if let (Some(pressed), Some((key, leg))) = (pressed, owner) {
            self.key_pressed(key, leg, pressed, media);
        }
    }

    /// Sends a key press toward `leg` as telephone events, if the leg
    /// takes those. Returns whether it went.
    fn key_as_events<M: Media>(
        &mut self,
        key: u64,
        leg: LegId,
        pressed: Key,
        media: &mut M,
    ) -> bool {
        let toward = self
            .calls
            .get(&key)
            .and_then(|slot| slot.call.events_toward(leg));
        let Some((endpoint, number)) = toward else {
            return false;
        };
        if media
            .send_key(endpoint, number, pressed.event(), pressed.held_ms)
            .is_err()
        {
            return false;
        }
        self.stats.keys_converted += 1;
        true
    }

    /// A key press that came as telephone events on `leg`: a key press
    /// like any, and where the other leg of the bridge has no telephone
    /// events, it is sent to it as a SIP INFO. Where it has them
    /// the relay has passed the events on already.
    pub(crate) fn key_from_events<M: Media>(
        &mut self,
        key: u64,
        leg: LegId,
        pressed: Key,
        media: &mut M,
    ) {
        self.key_pressed(key, leg, pressed, media);
        let Some(peer) = self.bridge_peer(key, leg) else {
            return;
        };
        let takes_events = self
            .calls
            .get(&key)
            .is_some_and(|slot| slot.call.events_toward(peer).is_some());
        if takes_events {
            return;
        }
        let body = format!(
            "Signal={}\r\nDuration={}\r\n",
            char::from(pressed.key),
            pressed.held_ms
        );
        let extra: [(&str, &[u8]); 1] = [("Content-Type", b"application/dtmf-relay")];
        if let Some(sent) =
            self.send_in_session(key, peer, Kind::Info, &extra, body.as_bytes(), media)
        {
            // Its answer is not waited for: nobody asked.
            self.client_tx.insert(sent, (key, peer, Sent::Other));
            self.stats.keys_converted += 1;
        }
    }

    /// A key was pressed on a leg of a call and released: tells the
    /// modules that named key presses, and the call's followers.
    pub(crate) fn key_pressed<M: Media>(
        &mut self,
        key: u64,
        leg: LegId,
        pressed: Key,
        media: &mut M,
    ) {
        self.stats.keys += 1;
        if self.table.of(Kind::Key).is_empty()
            && self
                .calls
                .get(&key)
                .is_none_or(|slot| slot.followers.is_empty())
        {
            return;
        }
        let id = self.next_signal;
        self.next_signal += 1;
        let signal = Signal {
            id: SignalId(id),
            kind: Kind::Key,
            call: Some(key),
            leg: Some(leg),
            passed_on: false,
            cause: None,
            from: b"",
            to: b"",
            secure: false,
            content_type: b"",
            body: b"",
            wire_id: b"",
            code: None,
            key: Some(pressed),
            heard: None,
            module: None,
        };
        let (_, wanted) = self.ask(&signal, false);
        self.act(wanted, media);
    }

    /// The stage a module gave for a leg's audio reports something it
    /// heard: tells that module, and no other.
    pub(crate) fn heard<M: Media>(
        &mut self,
        key: u64,
        leg: LegId,
        module: usize,
        report: &[u8],
        media: &mut M,
    ) {
        // A report that was on its way when its module stopped listening
        // is nobody's.
        if !self
            .calls
            .get(&key)
            .is_some_and(|slot| slot.hearers.contains(&(leg, module)))
        {
            return;
        }
        self.stats.heard += 1;
        let id = self.next_signal;
        self.next_signal += 1;
        let signal = Signal {
            id: SignalId(id),
            kind: Kind::Heard,
            call: Some(key),
            leg: Some(leg),
            passed_on: false,
            cause: None,
            from: b"",
            to: b"",
            secure: false,
            content_type: b"",
            body: b"",
            wire_id: b"",
            code: None,
            key: None,
            heard: Some(report),
            module: None,
        };
        let mut modules = std::mem::take(&mut self.modules);
        let mut actions = Actions::default();
        if let Some(asked) = modules.get_mut(module) {
            asked.signal(&signal, &mut actions);
        }
        self.modules = modules;
        let wanted = actions
            .take()
            .into_iter()
            .map(|action| (module, action))
            .collect();
        self.act(wanted, media);
    }

    /// The modules a signal is for: the followers of its call in the order
    /// they began, then the modules that named its kind. Allocates only if
    /// there are any.
    fn listeners(&self, kind: Kind, call: Option<u64>) -> Vec<usize> {
        let named = self.table.of(kind);
        let followers = call
            .and_then(|key| self.calls.get(&key))
            .map_or(&[][..], |slot| &slot.followers);
        if followers.is_empty() {
            return named.to_vec();
        }
        let mut all = followers.to_vec();
        all.extend(named.iter().filter(|index| !followers.contains(index)));
        all
    }

    /// Hands a signal to its modules, and returns the verdict with what
    /// they want done. With `first_taker` the first module that takes it is
    /// the last one asked; without, all get it and no verdict is used.
    fn ask(&mut self, signal: &Signal<'_>, first_taker: bool) -> (Verdict, Vec<(usize, Action)>) {
        let listeners = self.listeners(signal.kind, signal.call);
        let mut verdict = Verdict::NotMine;
        let mut wanted = Vec::new();
        if listeners.is_empty() {
            return (verdict, wanted);
        }
        let mut modules = std::mem::take(&mut self.modules);
        for index in listeners {
            let mut actions = Actions::default();
            let said = modules[index].signal(signal, &mut actions);
            wanted.extend(actions.take().into_iter().map(|action| (index, action)));
            if first_taker && said != Verdict::NotMine {
                verdict = said;
                break;
            }
        }
        self.modules = modules;
        (verdict, wanted)
    }

    /// Something happened to a call: tells the modules that named this
    /// kind, and the call's followers. Costs two lookups when there are
    /// none.
    #[allow(clippy::too_many_arguments)]
    fn call_signal<M: Media>(
        &mut self,
        kind: Kind,
        key: u64,
        leg: Option<LegId>,
        cause: Option<signal::Cause>,
        (from, to, secure): (&[u8], &[u8], bool),
        (wire_id, code): (&[u8], Option<u16>),
        media: &mut M,
    ) {
        if self.table.of(kind).is_empty()
            && self
                .calls
                .get(&key)
                .is_none_or(|slot| slot.followers.is_empty())
        {
            return;
        }
        let id = self.next_signal;
        self.next_signal += 1;
        let signal = Signal {
            id: SignalId(id),
            kind,
            call: Some(key),
            leg,
            passed_on: false,
            cause,
            from,
            to,
            secure,
            content_type: b"",
            body: b"",
            wire_id,
            code,
            key: None,
            heard: None,
            module: None,
        };
        let (_, wanted) = self.ask(&signal, false);
        self.act(wanted, media);
    }

    /// A call started: `message` is the caller's INVITE.
    pub(crate) fn call_started<M: Media>(
        &mut self,
        key: u64,
        leg: LegId,
        message: &Message<'_>,
        media: &mut M,
    ) {
        if self.modules.is_empty() {
            return;
        }
        let uri = |id| {
            message
                .header(id)
                .and_then(|header| uri_of(header.value))
                .unwrap_or_default()
        };
        // Secure as its dialog is (RFC 3261 12.1.1).
        let secure = self
            .calls
            .get(&key)
            .and_then(|slot| slot.legs.get(leg)?.dialog)
            .and_then(|dialog| self.dialogs.secure(dialog))
            .unwrap_or(false);
        let parties = (uri(HeaderId::From), uri(HeaderId::To), secure);
        let wire = (message.call_id, None);
        self.call_signal(
            Kind::CallStarted,
            key,
            Some(leg),
            None,
            parties,
            wire,
            media,
        );
    }

    /// A call was answered, by its last callee leg that is in a session.
    pub(crate) fn call_answered<M: Media>(&mut self, key: u64, media: &mut M) {
        if self.modules.is_empty() {
            return;
        }
        let leg = self.calls.get(&key).and_then(|slot| {
            (0..slot.legs.len()).rev().find(|&leg| {
                slot.call.role(leg) == Some(Role::Callee)
                    && slot.legs[leg].answered
                    && !slot.legs[leg].ended
            })
        });
        // The answering leg's Call-ID, from the INVITE we wrote it, copied
        // out so the call can be borrowed again.
        let mut call_id = [0u8; 64];
        let mut length = 0;
        if let Some(id) = leg.and_then(|leg| {
            let slot = self.calls.get(&key)?;
            our_call_id(&slot.legs[leg].invite)
        }) {
            length = id.len().min(call_id.len());
            call_id[..length].copy_from_slice(&id[..length]);
        }
        let wire = (&call_id[..length], None);
        self.call_signal(
            Kind::CallAnswered,
            key,
            leg,
            None,
            (b"", b"", false),
            wire,
            media,
        );
    }

    /// A call the node answered was passed on, and the callee answered.
    pub(crate) fn callee_answered<M: Media>(&mut self, key: u64, leg: LegId, media: &mut M) {
        if self.modules.is_empty() {
            return;
        }
        // The callee's Call-ID, from the INVITE we wrote it, copied out
        // so the call can be borrowed again.
        let mut call_id = [0u8; 64];
        let mut length = 0;
        if let Some(id) = self
            .calls
            .get(&key)
            .and_then(|slot| our_call_id(&slot.legs.get(leg)?.invite))
        {
            length = id.len().min(call_id.len());
            call_id[..length].copy_from_slice(&id[..length]);
        }
        let wire = (&call_id[..length], None);
        self.call_signal(
            Kind::CalleeAnswered,
            key,
            Some(leg),
            None,
            (b"", b"", false),
            wire,
            media,
        );
    }

    /// A callee reports progress before its answer: it rings, or its
    /// early media is carried to the caller (`Kind::CalleeProgress`).
    pub(crate) fn callee_progress<M: Media>(
        &mut self,
        key: u64,
        leg: LegId,
        early: bool,
        media: &mut M,
    ) {
        if self.modules.is_empty()
            || (self.table.of(Kind::CalleeProgress).is_empty()
                && self
                    .calls
                    .get(&key)
                    .is_none_or(|slot| slot.followers.is_empty()))
        {
            return;
        }
        let id = self.next_signal;
        self.next_signal += 1;
        let signal = Signal {
            id: SignalId(id),
            kind: Kind::CalleeProgress,
            call: Some(key),
            leg: Some(leg),
            passed_on: false,
            cause: None,
            from: b"",
            to: b"",
            secure: false,
            content_type: b"",
            body: if early { b"media" } else { b"ringing" },
            wire_id: b"",
            code: None,
            key: None,
            heard: None,
            module: None,
        };
        let (_, wanted) = self.ask(&signal, false);
        self.act(wanted, media);
    }

    /// The callee a call was passed on to is gone, or none could be
    /// dialed (`leg` is `None`).
    pub(crate) fn callee_ended<M: Media>(
        &mut self,
        key: u64,
        leg: Option<LegId>,
        cause: session::Cause,
        media: &mut M,
    ) {
        if self.modules.is_empty() {
            return;
        }
        let cause = Some(cause_of(cause));
        self.call_signal(
            Kind::CalleeEnded,
            key,
            leg,
            cause,
            (b"", b"", false),
            (b"", None),
            media,
        );
    }

    /// A new call turned away before it was a call (`Kind::CallRefused`),
    /// with the status it was given.
    pub(crate) fn call_refused<M: Media>(
        &mut self,
        message: &Message<'_>,
        code: u16,
        media: &mut M,
    ) {
        if self.modules.is_empty() || self.table.of(Kind::CallRefused).is_empty() {
            return;
        }
        let uri = |id| {
            message
                .header(id)
                .and_then(|header| uri_of(header.value))
                .unwrap_or_default()
        };
        let cause = if code == 503 && self.draining {
            signal::Cause::Shutdown
        } else if code == 503 {
            signal::Cause::Congestion
        } else {
            signal::Cause::Rejected
        };
        let id = self.next_signal;
        self.next_signal += 1;
        let signal = Signal {
            id: SignalId(id),
            kind: Kind::CallRefused,
            call: None,
            leg: None,
            passed_on: false,
            cause: Some(cause),
            from: uri(HeaderId::From),
            to: uri(HeaderId::To),
            secure: false,
            content_type: b"",
            body: b"",
            wire_id: message.call_id,
            code: Some(code),
            key: None,
            heard: None,
            module: None,
        };
        // Nobody waits for an answer to an event.
        let (_, wanted) = self.ask(&signal, false);
        self.act(wanted, media);
    }

    /// A call ended: its last signal, after which nobody follows it.
    pub(crate) fn call_ended<M: Media>(&mut self, key: u64, cause: session::Cause, media: &mut M) {
        if self.modules.is_empty() {
            return;
        }
        // What the caller was told, if it was never answered.
        let answered = self.calls.get(&key).is_some_and(|slot| {
            (0..slot.legs.len())
                .any(|leg| slot.call.role(leg) == Some(Role::Caller) && slot.legs[leg].answered)
        });
        let code = (!answered).then(|| session::status_of_cause(cause).0);
        // The Call-ID of the last callee leg tried, answered or not, copied
        // out so the call can be borrowed again; and who ended the call.
        let mut call_id = [0u8; 64];
        let mut length = 0;
        let mut ended_by = None;
        if let Some(slot) = self.calls.get(&key) {
            ended_by = slot.ended_by;
            let last = (0..slot.legs.len())
                .rev()
                .find(|&leg| slot.call.role(leg) == Some(Role::Callee));
            if let Some(id) = last.and_then(|leg| our_call_id(&slot.legs[leg].invite)) {
                length = id.len().min(call_id.len());
                call_id[..length].copy_from_slice(&id[..length]);
            }
        }
        let wire = (&call_id[..length], code);
        let cause = Some(cause_of(cause));
        self.call_signal(
            Kind::CallEnded,
            key,
            ended_by,
            cause,
            (b"", b"", false),
            wire,
            media,
        );
        if let Some(slot) = self.calls.get_mut(&key) {
            slot.followers = Vec::new();
        }
    }

    /// The other leg of the bridge that `leg` is in: both answered, neither
    /// ended.
    fn bridge_peer(&self, key: u64, leg: LegId) -> Option<LegId> {
        let slot = self.calls.get(&key)?;
        let in_session = |index: usize| {
            slot.legs
                .get(index)
                .is_some_and(|sip| sip.answered && !sip.ended && sip.dialog.is_some())
        };
        if slot.done || !in_session(leg) {
            return None;
        }
        let role = slot.call.role(leg);
        (0..slot.legs.len())
            .rev()
            .find(|&other| other != leg && slot.call.role(other) != role && in_session(other))
    }

    /// Sends a signal on to `peer`, whose answer will go back to the
    /// sender. Returns whether it went.
    #[allow(clippy::too_many_arguments)]
    fn pass_over<M: Media>(
        &mut self,
        signal_id: u64,
        id: TransactionId,
        head: &[u8],
        message: &Message<'_>,
        kind: Kind,
        key: u64,
        peer: LegId,
        media: &mut M,
    ) -> bool {
        let mut extra: Vec<(&str, &[u8])> = Vec::with_capacity(3);
        for name in ["Content-Type", "Content-Disposition", "Info-Package"] {
            if let Some(header) = message.header_named(name.as_bytes()) {
                extra.push((name, header.value));
            }
        }
        let Some(sent) = self.send_in_session(key, peer, kind, &extra, message.body, media) else {
            return false;
        };
        self.client_tx
            .insert(sent, (key, peer, Sent::Pass(signal_id)));
        self.waiting.insert(
            signal_id,
            Waiting {
                tx: id,
                head: head.into(),
                owes: Owes::FarSide,
            },
        );
        self.waiting_by_tx.insert(id, signal_id);
        self.stats.signals_passed_on += 1;
        true
    }

    /// Sends an INFO or MESSAGE to a leg in its session. Returns its
    /// transaction, or `None` if the leg is in no session.
    fn send_in_session<M: Media>(
        &mut self,
        key: u64,
        leg: LegId,
        kind: Kind,
        extra: &[(&str, &[u8])],
        body: &[u8],
        media: &mut M,
    ) -> Option<TransactionId> {
        let method = method_of(kind)?;
        let sip = self.calls.get(&key)?.legs.get(leg)?;
        if !sip.answered || sip.ended {
            return None;
        }
        let dialog = sip.dialog?;
        let flow = self.dialogs.flow(dialog)?;
        let branch = self.idents.branch();
        let via = format!(
            "SIP/2.0/{} {};branch={branch};rport",
            flow.protocol.via(),
            self.host_port(flow)
        );
        let mut actions = std::mem::take(&mut self.dialog_actions);
        let request =
            self.dialogs
                .request(dialog, method, via.as_bytes(), extra, body, &mut actions);
        self.dialog_done(&mut actions, media);
        self.dialog_actions = actions;
        let request = request.ok()?;
        let mut actions = std::mem::take(&mut self.tx_actions);
        let sent = self.transactions.send_request(
            method,
            branch.as_bytes(),
            &request,
            flow,
            flow.reliability(),
            &mut actions,
        );
        self.track_stream(sent, flow);
        self.tx_done(&mut actions, None, media);
        self.tx_actions = actions;
        Some(sent)
    }

    /// Answers the sender of a signal.
    fn answer<M: Media>(&mut self, id: TransactionId, head: &[u8], reply: &Reply, media: &mut M) {
        // Only a final answer ends the sender's wait.
        let (code, reason) = if (200..700).contains(&reply.code) {
            (reply.code, reply.reason.as_bytes())
        } else {
            (500, &b"Server Internal Error"[..])
        };
        let mut writer = Writer::response_with(code, reason, head);
        if code == 501 {
            writer.header("Allow", ALLOW);
        }
        if !reply.body.is_empty() {
            writer.header("Content-Type", reply.content_type.as_bytes());
        }
        let response = writer.finish(&reply.body);
        self.respond(id, code, &response, media);
    }

    /// Takes a waiting signal out, if `owes` is who owes its answer.
    fn stop_waiting(&mut self, signal_id: u64, owes: Owes) -> Option<Waiting> {
        if self.waiting.get(&signal_id)?.owes != owes {
            return None;
        }
        let waiting = self.waiting.remove(&signal_id)?;
        self.waiting_by_tx.remove(&waiting.tx);
        Some(waiting)
    }

    /// The far side's final answer to a signal that was passed over: it
    /// goes back to the sender as it is.
    pub(crate) fn far_side_answered<M: Media>(
        &mut self,
        signal_id: u64,
        response: &Message<'_>,
        media: &mut M,
    ) {
        let StartLine::Response { code, reason } = response.start_line else {
            return;
        };
        if code < 200 {
            return;
        }
        let Some(waiting) = self.stop_waiting(signal_id, Owes::FarSide) else {
            return;
        };
        let reply = Reply {
            code,
            reason: String::from_utf8_lossy(reason).into_owned(),
            content_type: response
                .header_named(b"Content-Type")
                .map_or(String::new(), |header| {
                    String::from_utf8_lossy(header.value).into_owned()
                }),
            body: response.body.to_vec(),
        };
        self.answer(waiting.tx, &waiting.head, &reply, media);
    }

    /// The far side never answered a signal that was passed over.
    pub(crate) fn far_side_silent<M: Media>(&mut self, signal_id: u64, media: &mut M) {
        if let Some(waiting) = self.stop_waiting(signal_id, Owes::FarSide) {
            self.stats.signals_unanswered += 1;
            let reply = Reply::status(504, "Server Time-out");
            self.answer(waiting.tx, &waiting.head, &reply, media);
        }
    }

    /// A module took a signal for later and did not answer in time.
    pub(crate) fn signal_give_up<M: Media>(&mut self, signal_id: u64, media: &mut M) {
        if let Some(waiting) = self.stop_waiting(signal_id, Owes::Module) {
            self.stats.signals_unanswered += 1;
            let reply = Reply::status(504, "Server Time-out");
            self.answer(waiting.tx, &waiting.head, &reply, media);
        }
    }

    /// A sender has waited long for its answer: tell it we are on it (RFC
    /// 4320).
    pub(crate) fn late_trying<M: Media>(&mut self, id: TransactionId, media: &mut M) {
        let Some(waiting) = self
            .waiting_by_tx
            .get(&id)
            .and_then(|signal_id| self.waiting.get(signal_id))
        else {
            return;
        };
        let response = Writer::response_with(100, b"Trying", &waiting.head).finish(b"");
        self.respond(id, 100, &response, media);
    }

    /// Carries out what modules asked for, each with the module that asked.
    fn act<M: Media>(&mut self, actions: Vec<(usize, Action)>, media: &mut M) {
        // A word to a module gives that module its turn, and what it
        // wants done joins the queue.
        let mut actions: std::collections::VecDeque<_> = actions.into();
        let mut words = 0;
        while let Some((module, action)) = actions.pop_front() {
            match action {
                Action::Word {
                    to,
                    call,
                    leg,
                    body,
                } => {
                    let to = match to {
                        signal::To::Module(place) => Some(place),
                        signal::To::Name(name) => self
                            .modules
                            .iter()
                            .position(|module| !name.is_empty() && module.name() == name),
                    };
                    let Some(to) = to.filter(|&to| to < self.modules.len()) else {
                        self.stats.words_lost += 1;
                        continue;
                    };
                    if words == MOST_WORDS {
                        // Words in answer to words, on and on.
                        self.stats.words_lost += 1;
                        continue;
                    }
                    words += 1;
                    self.stats.words += 1;
                    let id = self.next_signal;
                    self.next_signal += 1;
                    let mut modules = std::mem::take(&mut self.modules);
                    let mut wanted = Actions::default();
                    let from = modules[module].name().to_string();
                    let signal = Signal {
                        id: SignalId(id),
                        kind: Kind::Word,
                        call,
                        leg,
                        passed_on: false,
                        cause: None,
                        from: from.as_bytes(),
                        to: b"",
                        secure: false,
                        content_type: b"",
                        body: &body,
                        wire_id: b"",
                        code: None,
                        key: None,
                        heard: None,
                        module: Some(module),
                    };
                    modules[to].signal(&signal, &mut wanted);
                    self.modules = modules;
                    actions.extend(wanted.take().into_iter().map(|action| (to, action)));
                }
                Action::Follow(call) => {
                    // A call that is over has had its last signal.
                    if let Some(slot) = self.calls.get_mut(&call).filter(|slot| !slot.done) {
                        if !slot.followers.contains(&module) {
                            slot.followers.push(module);
                        }
                    }
                }
                Action::Unfollow(call) => {
                    if let Some(slot) = self.calls.get_mut(&call) {
                        slot.followers.retain(|follower| *follower != module);
                    }
                }
                Action::Answer(SignalId(signal_id), reply) => {
                    if let Some(waiting) = self.stop_waiting(signal_id, Owes::Module) {
                        self.answer(waiting.tx, &waiting.head, &reply, media);
                    }
                }
                Action::Send {
                    call,
                    leg,
                    kind,
                    content_type,
                    body,
                } => {
                    let extra: &[(&str, &[u8])] = if body.is_empty() {
                        &[]
                    } else {
                        &[("Content-Type", content_type.as_bytes())]
                    };
                    if let Some(sent) = self.send_in_session(call, leg, kind, extra, &body, media) {
                        self.client_tx.insert(sent, (call, leg, Sent::Other));
                        self.stats.signals_sent += 1;
                    }
                }
                Action::Tell { call, leg, word } => {
                    if let Some(slot) = self.calls.get_mut(&call).filter(|slot| !slot.done) {
                        slot.call.tell(leg, module as u32, &word, media);
                    }
                }
                Action::Listen { call, leg, stage } => {
                    // A stage is known to the media side by its
                    // module's place, and what it reports is told to
                    // that module: one stage a leg for each module.
                    if let Some(slot) = self.calls.get_mut(&call).filter(|slot| !slot.done) {
                        slot.hearers.retain(|&heard| heard != (leg, module));
                        let stage = stage.map(|stage| stage.0);
                        if slot.call.listen(leg, module as u32, stage, media) {
                            slot.hearers.push((leg, module));
                        }
                    }
                }
                Action::AnswerCall(call) => {
                    // Only before the call has gone anywhere: in answer
                    // to its start, or while it is held.
                    if let Some(slot) = self.calls.get_mut(&call).filter(|slot| !slot.done) {
                        if slot.call.state() == session::CallState::New {
                            slot.here = true;
                        } else if slot.waits() {
                            slot.here = true;
                            self.release_hold(call, media);
                        }
                    }
                }
                Action::HoldCall(call) => {
                    if let Some(slot) = self.calls.get_mut(&call).filter(|slot| !slot.done) {
                        let state = slot.call.state();
                        if state == session::CallState::New {
                            slot.held = true;
                        } else if state == session::CallState::Routing
                            && slot.failed.is_some()
                            && !slot.held
                        {
                            // Its callees are all gone: a module tries
                            // another target, in its own time.
                            slot.held = true;
                            slot.hold_until = Some(self.now + HOLD_LIMIT);
                            self.wheel.set(self.now, HOLD_LIMIT, Due::Held(call));
                        }
                    }
                }
                Action::RouteCall(call) => self.release_hold(call, media),
                Action::Dial { call, targets } => self.dial_on(call, targets, media),
                Action::EndCall(call, cause) => {
                    if self.calls.get(&call).is_some_and(|slot| !slot.done) {
                        self.end_call(call, cause_by_module(cause), media);
                    }
                }
                Action::EndCallee(call, cause) => {
                    self.end_callee(call, cause_by_module(cause), media);
                }
                // Kinds of action this core does not know yet.
                #[allow(unreachable_patterns)]
                _ => {}
            }
        }
    }

    /// Gives every module its turn, for answers and signals from its own
    /// work elsewhere.
    pub(crate) fn poll_modules<M: Media>(&mut self, media: &mut M) {
        if self.modules.is_empty() {
            return;
        }
        let mut modules = std::mem::take(&mut self.modules);
        let mut wanted = Vec::new();
        for (index, module) in modules.iter_mut().enumerate() {
            let mut actions = Actions::default();
            module.poll(self.now, &mut actions);
            wanted.extend(actions.take().into_iter().map(|action| (index, action)));
        }
        self.modules = modules;
        self.act(wanted, media);
    }
}

/// The most words between modules carried for one turn of the core's:
/// what a module does with a signal, and all that follows from it.
const MOST_WORDS: usize = 64;

/// No modules.
pub(crate) fn none() -> Vec<Box<dyn Module>> {
    Vec::new()
}
