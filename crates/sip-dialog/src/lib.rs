//! SIP dialogs.
//!
//! This follows RFC 3261 sections 12 to 15, with RFC 3311 UPDATE as a target
//! refresh. Like the transaction layer, it does no I/O and reads no clock:
//!
//! - Input is a message the transaction layer passed up, a call from the layer
//!   above, or a timer firing.
//! - Output is a list of actions for the caller to carry out.
//!
//! **Timers are never cancelled.** A timer that fires when it no longer applies
//! is ignored. Timers that belong to one INVITE carry its CSeq number, so a
//! timer from an earlier re-INVITE cannot act on a later one.
//!
//! **Local tags.** The caller chooses each local tag, and it must be unique on
//! this core. The routing identifier will fill that role.
//!
//! **Session timers** (RFC 4028) are in `session`, and are off unless
//! `Dialogs::with_session_timers` turns them on.
//!
//! **Not here yet:** PRACK (RFC 3262) and the call state journal. SDP
//! offer and answer belongs to the session layer.
//!
//! Each signaling core owns one `Dialogs`, so nothing here is locked.

#![forbid(unsafe_code)]

mod session;

pub use session::{min_se_of, Refresher, SessionTimers, ABSOLUTE_MIN_SE};
use session::{Running, Terms};
use sip_message::{uri_of, HeaderId, Message, StartLine, Writer};
use std::collections::HashMap;
use std::time::Duration;

pub use sip_transaction::Timers;

/// Names one dialog. The generation stops a late timer from reaching a new
/// dialog that reused the same slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DialogId {
    index: u32,
    generation: u32,
}

/// Which side sent the INVITE that created the dialog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Uac,
    Uas,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Created by a provisional response with a To tag.
    Early,
    /// Created or confirmed by a 2xx.
    Confirmed,
}

/// The two requests that refresh the remote target and can collide (glare).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refresh {
    Invite,
    Update,
}

impl Refresh {
    /// Its place in the per-kind fields of a dialog.
    fn slot(self) -> usize {
        match self {
            Refresh::Invite => 0,
            Refresh::Update => 1,
        }
    }
}

/// Dialog timers. Those tied to one INVITE carry its CSeq number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Timer {
    /// Resend our 2xx, from T1 doubling up to T2 (RFC 3261 13.3.1.4).
    Retransmit2xx(u32),
    /// Give up waiting for the ACK to our 2xx, after 64*T1.
    AckWait(u32),
    /// Stop keeping our ACK for repeated 2xx responses, after 64*T1.
    ForgetAck(u32),
    /// The glare wait is over (RFC 3261 14.1).
    Glare(Refresh),
    /// Other forks that never answered can end, 64*T1 after this one answered.
    EndEarly,
    /// Time to refresh the session (RFC 4028). Carries the session's epoch.
    SessionRefresh(u32),
    /// The session is about to expire with no refresh. Carries its epoch.
    SessionExpire(u32),
}

/// Why a dialog ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// The peer sent BYE.
    Bye,
    /// We sent BYE.
    Local,
    /// The INVITE that created this early dialog got a final error response.
    Rejected,
    /// A request in the dialog got 481 or 408, or timed out (RFC 3261 12.2.1.2).
    Gone,
    /// Another fork answered, and this early dialog never did.
    Forked,
    /// The layer above ended it.
    Abandoned,
}

/// What the caller must do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Send the stored 2xx again, found with `Dialogs::stored_2xx`.
    Resend2xx(DialogId),
    /// A 2xx to our INVITE arrived. Build and send its ACK with `Dialogs::ack`.
    SendAck(DialogId),
    /// A 2xx we already acknowledged came again. Send the stored ACK again,
    /// found with `Dialogs::stored_ack`.
    ResendAck(DialogId),
    /// Call `Dialogs::timer` after this long.
    SetTimer(DialogId, Timer, Duration),
    /// No ACK came for our 2xx in 64*T1. The dialog stays, but RFC 3261
    /// 13.3.1.4 says the session should end with BYE. The layer above decides.
    NoAck(DialogId),
    /// The glare wait is over, or a `422` raised our session interval, so the
    /// layer above may send its re-INVITE or UPDATE again.
    RetryRefresh(DialogId, Refresh),
    /// We are the refresher, and half the session interval has passed. Send a
    /// re-INVITE or UPDATE; `Dialogs::request` adds the session headers.
    RefreshSession(DialogId),
    /// No refresh came in time (RFC 4028 section 10). Send BYE.
    SessionExpired(DialogId),
    /// The dialog has ended, and its state is gone.
    Terminated(DialogId, Ended),
}

/// What became of a request that the transaction layer passed up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestOutcome {
    /// It belongs to this dialog. Pass it up. For BYE the dialog has ended.
    Deliver(DialogId),
    /// A repeated ACK. Nothing more to do.
    Absorbed,
    /// No such dialog. Answer `481`, except for ACK, which gets no answer.
    NoDialog,
    /// Its CSeq is lower than the last one. Answer `500` (RFC 3261 12.2.2).
    OutOfOrder(DialogId),
    /// We have the same kind of request outstanding. Answer `491` (RFC 3261 14.2,
    /// RFC 3311 5.2).
    Glare(DialogId),
    /// An earlier request of this kind from the peer is still unanswered.
    /// Answer `500` with a Retry-After of 0 to 10 seconds (RFC 3261 14.2).
    Busy(DialogId),
    /// Its session interval is below our minimum. Answer `422` with this Min-SE
    /// (RFC 4028 section 9).
    SessionTooSmall(DialogId, u32),
}

/// What became of a response that the transaction layer passed up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseOutcome {
    /// It belongs to this dialog, which it may have created. Pass it up.
    Deliver(DialogId),
    /// A repeated 2xx, answered with the stored ACK. Nothing more to do.
    Absorbed,
    /// No dialog. Pass it up as a plain response.
    NoDialog,
    /// A provisional response from one fork more than `MAX_EARLY_FORKS`
    /// of one INVITE: no dialog is made for it. Drop it.
    TooManyForks,
}

/// The early dialogs one INVITE of ours may have at once, one for each
/// fork that sent a provisional response with its own To tag. A response
/// from one more is dropped, so a peer cannot make dialogs without end
/// (SR-10). A fork beyond it that answers still gets its dialog, to be
/// acknowledged and ended.
pub const MAX_EARLY_FORKS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreateError {
    /// The INVITE has no usable Contact. Answer `400`.
    MissingContact,
    /// A dialog with the same Call-ID and tags exists already.
    Exists,
    /// The session interval asked for is below our minimum. Answer `422` with
    /// this Min-SE (RFC 4028 section 9).
    SessionTooSmall(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestError {
    /// The dialog has ended.
    NoDialog,
    /// A request of this kind is outstanding in either direction, so a new one
    /// must wait (RFC 3261 14.1, RFC 3311 5.1).
    Pending,
    /// There is no answered INVITE to acknowledge.
    NothingToAck,
}

/// Our 2xx to an INVITE, resent until the ACK arrives.
struct Pending2xx {
    cseq: u32,
    response: Box<[u8]>,
    interval: Duration,
}

struct Dialog<F> {
    role: Role,
    state: State,
    /// Call-ID, local tag and remote tag, joined, as stored in `by_key`.
    key: Box<[u8]>,
    /// Call-ID and local tag, shared by every fork of one INVITE. Empty for a
    /// UAS, which cannot fork, so it costs no allocation or map entry.
    group: Box<[u8]>,
    call_id: Box<[u8]>,
    /// Our From or To value, with our tag.
    local: Box<[u8]>,
    /// The peer's From or To value, with its tag.
    remote: Box<[u8]>,
    /// Our Contact value, sent in target refresh requests.
    contact: Box<[u8]>,
    local_cseq: u32,
    remote_cseq: Option<u32>,
    /// The CSeq of the INVITE that made a dialog of ours as UAC: a 2xx to
    /// INVITE confirms the dialog only with it, or with that of a
    /// re-INVITE we sent. `None` for a dialog made as UAS.
    invite_cseq: Option<u32>,
    remote_target: Box<[u8]>,
    /// Route values in the order our requests carry them.
    route_set: Vec<Box<[u8]>>,
    secure: bool,
    flow: F,
    /// CSeq of the INVITE whose 2xx we must acknowledge, until `ack` builds it.
    unacked_invite: Option<u32>,
    /// Our 2xx waiting for its ACK.
    pending_2xx: Option<Pending2xx>,
    /// Our ACK, kept for repeated 2xx responses.
    ack: Option<(u32, Box<[u8]>)>,
    /// Our target refresh request in progress, with its CSeq.
    sent: Option<(Refresh, u32)>,
    /// The peer's INVITE and UPDATE still without a final response.
    received_invite: Option<u32>,
    received_update: Option<u32>,
    /// The Contact of a received refresh, applied when we accept it with
    /// 2xx: one for an INVITE and one for an UPDATE (`Refresh::slot`), as
    /// an UPDATE may come while the INVITE still waits for its answer.
    pending_target: [Option<Box<[u8]>>; 2],
    /// Session timer terms for a received refresh, applied with our 2xx;
    /// one for each kind, as above.
    pending_session: [Option<Terms>; 2],
    /// The running session timer, if any.
    session: Option<Running>,
    /// Counts session timer starts and stops, so old timers are ignored.
    session_epoch: u32,
    /// The interval our next refresh asks for. A `422` can raise it.
    session_interval: u32,
}

struct Slot<F> {
    generation: u32,
    dialog: Option<Dialog<F>>,
}

/// All dialogs of one signaling core.
pub struct Dialogs<F> {
    timers: Timers,
    /// Session timer settings, or None when they are off.
    session_timers: Option<SessionTimers>,
    slots: Vec<Slot<F>>,
    free: Vec<u32>,
    by_key: HashMap<Box<[u8]>, u32>,
    /// The dialogs that forks of one INVITE created, by Call-ID and local tag.
    groups: HashMap<Box<[u8]>, Vec<u32>>,
    /// Reused to build keys for lookups, so that a lookup allocates nothing.
    scratch: Vec<u8>,
}

impl<F: Copy> Dialogs<F> {
    pub fn new(timers: Timers) -> Self {
        Self {
            timers,
            session_timers: None,
            slots: Vec::new(),
            free: Vec::new(),
            by_key: HashMap::new(),
            groups: HashMap::new(),
            scratch: Vec::with_capacity(256),
        }
    }

    /// Like `new`, with RFC 4028 session timers on.
    pub fn with_session_timers(timers: Timers, session_timers: SessionTimers) -> Self {
        let mut dialogs = Self::new(timers);
        dialogs.session_timers = Some(SessionTimers {
            min_se: session_timers.min_se.max(ABSOLUTE_MIN_SE),
            interval: session_timers
                .interval
                .max(session_timers.min_se)
                .max(ABSOLUTE_MIN_SE),
        });
        dialogs
    }

    /// The running session interval in seconds, and whether we refresh it.
    pub fn session(&self, id: DialogId) -> Option<(u32, bool)> {
        let running = self.get(id)?.session?;
        Some((running.interval, running.we_refresh))
    }

    /// Adds Supported, Session-Expires and Min-SE to an initial INVITE, when
    /// session timers are on. After a `422`, pass it, and the interval rises to
    /// its Min-SE (RFC 4028 section 7.3).
    pub fn write_session_offer(&self, writer: &mut Writer, after_422: Option<&Message<'_>>) {
        let Some(config) = self.session_timers else {
            return;
        };
        let raised = after_422.and_then(min_se_of).unwrap_or(0);
        session::write_offer(writer, config.interval.max(raised), config.min_se, None);
    }

    /// Adds Session-Expires, and Require if needed, to our 2xx for an INVITE or
    /// UPDATE, when session timers are on (RFC 4028 section 9). Call it while
    /// building the 2xx, before `responded`.
    pub fn write_session_answer(&self, id: DialogId, refresh: Refresh, writer: &mut Writer) {
        if let Some(terms) = self
            .get(id)
            .and_then(|dialog| dialog.pending_session[refresh.slot()])
        {
            session::write_answer(&terms, writer);
        }
    }

    /// Number of live dialogs.
    pub fn len(&self) -> usize {
        self.by_key.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }

    pub fn state(&self, id: DialogId) -> Option<State> {
        Some(self.get(id)?.state)
    }

    pub fn role(&self, id: DialogId) -> Option<Role> {
        Some(self.get(id)?.role)
    }

    /// Where our next request in the dialog goes, before any route set.
    pub fn remote_target(&self, id: DialogId) -> Option<&[u8]> {
        Some(&self.get(id)?.remote_target)
    }

    /// The route set, in the order our requests carry it.
    pub fn route_set(&self, id: DialogId) -> Option<&[Box<[u8]>]> {
        Some(&self.get(id)?.route_set)
    }

    /// Whether the dialog was created over `sips` (RFC 3261 12.1).
    pub fn secure(&self, id: DialogId) -> Option<bool> {
        Some(self.get(id)?.secure)
    }

    /// Our Contact in the dialog, as it was created with: what our target
    /// refresh requests and our 2xx to the peer's carry.
    pub fn contact(&self, id: DialogId) -> Option<&[u8]> {
        Some(&self.get(id)?.contact)
    }

    /// Where messages for the dialog go: an address, or a flow token.
    pub fn flow(&self, id: DialogId) -> Option<F> {
        Some(self.get(id)?.flow)
    }

    /// Where messages for the dialog go from now on: as where its peer's
    /// name is found by DNS.
    pub fn set_flow(&mut self, id: DialogId, flow: F) {
        if let Some(dialog) = self.get_mut(id) {
            dialog.flow = flow;
        }
    }

    /// Our 2xx that is waiting for its ACK.
    pub fn stored_2xx(&self, id: DialogId) -> Option<(&[u8], F)> {
        let dialog = self.get(id)?;
        Some((&dialog.pending_2xx.as_ref()?.response, dialog.flow))
    }

    /// Our last ACK for a 2xx.
    pub fn stored_ack(&self, id: DialogId) -> Option<(&[u8], F)> {
        let dialog = self.get(id)?;
        Some((&dialog.ack.as_ref()?.1, dialog.flow))
    }

    /// Creates a dialog as UAS, for an INVITE we are about to answer with a
    /// provisional response carrying `local_tag`, or with a 2xx (RFC 3261
    /// 12.1.1). Every response that creates the dialog must carry the INVITE's
    /// Record-Route values and `local_tag` in To.
    pub fn uas_create(
        &mut self,
        invite: &Message<'_>,
        local_tag: &[u8],
        contact: &[u8],
        flow: F,
        secure: bool,
    ) -> Result<DialogId, CreateError> {
        let remote_target = invite
            .header_values(HeaderId::Contact)
            .next()
            .and_then(uri_of)
            .ok_or(CreateError::MissingContact)?;
        let pending_session = match &self.session_timers {
            Some(config) => {
                Some(session::negotiate_uas(config, invite).map_err(CreateError::SessionTooSmall)?)
            }
            None => None,
        };
        let remote_tag = invite.from_tag.unwrap_or_default();
        self.set_key(invite.call_id, local_tag, remote_tag);
        if self.by_key.contains_key(self.scratch.as_slice()) {
            return Err(CreateError::Exists);
        }

        let from = invite.header(HeaderId::From).map_or(&[][..], |h| h.value);
        let to = invite.header(HeaderId::To).map_or(&[][..], |h| h.value);
        let mut local = Vec::with_capacity(to.len() + 5 + local_tag.len());
        local.extend_from_slice(to);
        local.extend_from_slice(b";tag=");
        local.extend_from_slice(local_tag);

        let dialog = Dialog {
            role: Role::Uas,
            state: State::Early,
            key: Box::default(),
            group: Box::default(),
            call_id: invite.call_id.into(),
            local: local.into(),
            remote: from.into(),
            contact: contact.into(),
            local_cseq: 0,
            invite_cseq: None,
            remote_cseq: Some(invite.cseq.number),
            remote_target: remote_target.into(),
            route_set: invite
                .header_values(HeaderId::RecordRoute)
                .map(Into::into)
                .collect(),
            secure,
            flow,
            unacked_invite: None,
            pending_2xx: None,
            ack: None,
            sent: None,
            received_invite: Some(invite.cseq.number),
            received_update: None,
            pending_target: [None, None],
            pending_session: [pending_session, None],
            session: None,
            session_epoch: 0,
            session_interval: self.session_timers.map_or(0, |config| config.interval),
        };
        Ok(self.insert(dialog))
    }

    /// We answered a request in the dialog, or the INVITE that created it.
    /// `response` is stored only for a 2xx to INVITE, which is resent until
    /// its ACK arrives.
    pub fn responded(
        &mut self,
        id: DialogId,
        method: &[u8],
        cseq: u32,
        code: u16,
        response: &[u8],
        actions: &mut Vec<Action>,
    ) {
        let timers = self.timers;
        let Some(dialog) = self.get_mut(id) else {
            return;
        };
        let success = (200..300).contains(&code);
        let refresh = refresh_of(method);
        if code >= 200 {
            match refresh {
                Some(Refresh::Invite) if dialog.received_invite == Some(cseq) => {
                    dialog.received_invite = None;
                }
                Some(Refresh::Update) if dialog.received_update == Some(cseq) => {
                    dialog.received_update = None;
                }
                _ => {}
            }
        }
        if let Some(kind) = refresh {
            let slot = kind.slot();
            if success {
                if let Some(target) = dialog.pending_target[slot].take() {
                    dialog.remote_target = target;
                }
                // We are the UAS of this refresh, so "uas" means us.
                if let Some(terms) = dialog.pending_session[slot].take() {
                    let we_refresh = terms.refresher == Refresher::Uas;
                    start_session(id, dialog, terms.interval, we_refresh, actions);
                }
            } else if code >= 300 {
                // Only this request's: the other kind's still waits.
                dialog.pending_target[slot] = None;
                dialog.pending_session[slot] = None;
            }
        }
        if refresh != Some(Refresh::Invite) {
            return;
        }
        if success {
            dialog.state = State::Confirmed;
            dialog.pending_2xx = Some(Pending2xx {
                cseq,
                response: response.into(),
                interval: timers.t1,
            });
            actions.push(Action::SetTimer(id, Timer::Retransmit2xx(cseq), timers.t1));
            actions.push(Action::SetTimer(id, Timer::AckWait(cseq), timers.t1 * 64));
        } else if code >= 300 && dialog.state == State::Early {
            self.terminate(id, Ended::Rejected, actions);
        }
    }

    /// Handles a request that the transaction layer passed up: a new server
    /// transaction with a To tag, or an ACK for a 2xx.
    pub fn receive_request(
        &mut self,
        message: &Message<'_>,
        actions: &mut Vec<Action>,
    ) -> RequestOutcome {
        let StartLine::Request { method, .. } = message.start_line else {
            return RequestOutcome::NoDialog;
        };
        let (Some(local_tag), remote_tag) = (message.to_tag, message.from_tag.unwrap_or_default())
        else {
            return RequestOutcome::NoDialog;
        };
        self.set_key(message.call_id, local_tag, remote_tag);
        let Some(&index) = self.by_key.get(self.scratch.as_slice()) else {
            return RequestOutcome::NoDialog;
        };
        let id = self.id_of(index);
        let cseq = message.cseq.number;
        let session_timers = self.session_timers;
        let Some(dialog) = self.get_mut(id) else {
            return RequestOutcome::NoDialog;
        };

        if method == b"ACK" {
            return match &dialog.pending_2xx {
                Some(pending) if pending.cseq == cseq => {
                    dialog.pending_2xx = None;
                    RequestOutcome::Deliver(id)
                }
                _ => RequestOutcome::Absorbed,
            };
        }

        if dialog.remote_cseq.is_some_and(|remote| cseq < remote) {
            return RequestOutcome::OutOfOrder(id);
        }
        dialog.remote_cseq = Some(cseq);

        if let Some(refresh) = refresh_of(method) {
            if dialog.sent.is_some_and(|(sent, _)| sent == refresh) {
                return RequestOutcome::Glare(id);
            }
            let received = match refresh {
                Refresh::Invite => &mut dialog.received_invite,
                Refresh::Update => &mut dialog.received_update,
            };
            if received.is_some() {
                return RequestOutcome::Busy(id);
            }
            if let Some(config) = &session_timers {
                match session::negotiate_uas(config, message) {
                    Ok(terms) => dialog.pending_session[refresh.slot()] = Some(terms),
                    Err(min_se) => return RequestOutcome::SessionTooSmall(id, min_se),
                }
            }
            let received = match refresh {
                Refresh::Invite => &mut dialog.received_invite,
                Refresh::Update => &mut dialog.received_update,
            };
            *received = Some(cseq);
            dialog.pending_target[refresh.slot()] = message
                .header_values(HeaderId::Contact)
                .next()
                .and_then(uri_of)
                .map(Into::into);
        } else if method == b"BYE" {
            self.terminate(id, Ended::Bye, actions);
        }
        RequestOutcome::Deliver(id)
    }

    /// Handles a response that the transaction layer passed up, including a 2xx
    /// that matched no transaction. A provisional or 2xx response to our INVITE
    /// with a To tag creates a dialog (RFC 3261 12.1.2), one per fork. `flow`
    /// and `secure` are used only then.
    /// The dialog a response belongs to, if any.
    pub fn of_response(&mut self, message: &Message<'_>) -> Option<DialogId> {
        let (local_tag, remote_tag) = (message.from_tag?, message.to_tag?);
        self.set_key(message.call_id, local_tag, remote_tag);
        let index = *self.by_key.get(self.scratch.as_slice())?;
        Some(self.id_of(index))
    }

    pub fn receive_response(
        &mut self,
        message: &Message<'_>,
        contact: &[u8],
        flow: F,
        secure: bool,
        actions: &mut Vec<Action>,
    ) -> ResponseOutcome {
        let StartLine::Response { code, .. } = message.start_line else {
            return ResponseOutcome::NoDialog;
        };
        let Some(local_tag) = message.from_tag else {
            return ResponseOutcome::NoDialog;
        };
        let is_invite = message.cseq.method == b"INVITE";
        let known = message.to_tag.and_then(|remote_tag| {
            self.set_key(message.call_id, local_tag, remote_tag);
            self.by_key.get(self.scratch.as_slice()).copied()
        });
        let id = match known {
            Some(index) => self.id_of(index),
            // The key is in `scratch`, as there is a To tag.
            None if is_invite && (101..300).contains(&code) && message.to_tag.is_some() => {
                if code < 200 {
                    let group = group_key(message.call_id, local_tag);
                    let forks = self.groups.get(&group).map_or(0, Vec::len);
                    if forks >= MAX_EARLY_FORKS {
                        return ResponseOutcome::TooManyForks;
                    }
                    // `group_key` left the dialog key in `scratch` alone.
                }
                self.uac_create(message, local_tag, contact, flow, secure)
            }
            None => {
                // A final error from a fork we hold no dialog for, or with
                // no tag at all, still ends the INVITE, and every early
                // dialog its other forks made (RFC 3261 13.2.2.3).
                if is_invite && code >= 300 {
                    self.end_forks(message.call_id, local_tag, Ended::Rejected, actions);
                }
                return ResponseOutcome::NoDialog;
            }
        };
        let timers = self.timers;
        let session_on = self.session_timers.is_some();
        let cseq = message.cseq.number;
        let Some(dialog) = self.get_mut(id) else {
            return ResponseOutcome::NoDialog;
        };
        let refresh = refresh_of(message.cseq.method);
        let target = || {
            message
                .header_values(HeaderId::Contact)
                .next()
                .and_then(uri_of)
        };

        if is_invite && (200..300).contains(&code) {
            if dialog.ack.as_ref().is_some_and(|(acked, _)| *acked == cseq)
                || dialog.unacked_invite == Some(cseq)
            {
                if dialog.ack.is_some() {
                    actions.push(Action::ResendAck(id));
                }
                return ResponseOutcome::Absorbed;
            }
            // A 2xx that answers no INVITE we sent in this dialog: anyone
            // who saw one of our branches could send it.
            if dialog.invite_cseq != Some(cseq) && dialog.sent != Some((Refresh::Invite, cseq)) {
                return ResponseOutcome::Absorbed;
            }
            if dialog.state == State::Early {
                // The 2xx sets the route set and target, as a provisional
                // response from another proxy path may differ (RFC 3261 13.2.2.4).
                dialog.state = State::Confirmed;
                dialog.route_set = uac_route_set(message);
                actions.push(Action::SetTimer(id, Timer::EndEarly, timers.t1 * 64));
            }
            if let Some(target) = target() {
                dialog.remote_target = target.into();
            }
            if dialog.sent == Some((Refresh::Invite, cseq)) {
                dialog.sent = None;
            }
            if session_on {
                accept_session(id, dialog, message, actions);
            }
            dialog.unacked_invite = Some(cseq);
            actions.push(Action::SendAck(id));
            return ResponseOutcome::Deliver(id);
        }

        if code < 200 {
            if dialog.state == State::Early {
                if let Some(target) = target() {
                    dialog.remote_target = target.into();
                }
            }
            return ResponseOutcome::Deliver(id);
        }

        // A final response other than a 2xx to INVITE.
        if let (Some(refresh), Some((sent, sent_cseq))) = (refresh, dialog.sent) {
            if refresh == sent && sent_cseq == cseq {
                dialog.sent = None;
                if code == 491 {
                    let wait = glare_wait(dialog.role, glare_random(message.call_id, cseq));
                    actions.push(Action::SetTimer(id, Timer::Glare(refresh), wait));
                } else if (200..300).contains(&code) {
                    if let Some(target) = target() {
                        dialog.remote_target = target.into();
                    }
                    if session_on {
                        accept_session(id, dialog, message, actions);
                    }
                } else if code == 422 && session_on {
                    // Retry once with the peer's minimum, if it is higher than
                    // what we asked (RFC 4028 section 7.3).
                    if let Some(min_se) = min_se_of(message) {
                        if min_se > dialog.session_interval {
                            dialog.session_interval = min_se;
                            actions.push(Action::RetryRefresh(id, refresh));
                        }
                    }
                }
            }
        }
        if code == 481 || code == 408 {
            self.terminate(id, Ended::Gone, actions);
        } else if is_invite && code >= 300 && dialog.state == State::Early {
            self.end_group(id, None, Ended::Rejected, actions);
        }
        ResponseOutcome::Deliver(id)
    }

    /// Builds a request in the dialog (RFC 3261 12.2.1.1). `via` is the whole
    /// Via value, with a new branch. INVITE and UPDATE carry our Contact. BYE
    /// ends the dialog at once. Extra headers and a body come from the caller,
    /// which also adds Content-Type for a body.
    pub fn request(
        &mut self,
        id: DialogId,
        method: &[u8],
        via: &[u8],
        extra: &[(&str, &[u8])],
        body: &[u8],
        actions: &mut Vec<Action>,
    ) -> Result<Vec<u8>, RequestError> {
        let session_timers = self.session_timers;
        let dialog = self.get_mut(id).ok_or(RequestError::NoDialog)?;
        let refresh = refresh_of(method);
        if let Some(refresh) = refresh {
            let received = match refresh {
                Refresh::Invite => dialog.received_invite,
                Refresh::Update => dialog.received_update,
            };
            let sent = dialog.sent.is_some_and(|(kind, _)| kind == refresh);
            if sent || received.is_some() {
                return Err(RequestError::Pending);
            }
        }
        dialog.local_cseq = dialog.local_cseq.wrapping_add(1);
        let cseq = dialog.local_cseq;
        if let Some(refresh) = refresh {
            dialog.sent = Some((refresh, cseq));
        }
        let mut writer = request_writer(dialog, method, via, cseq);
        if refresh.is_some() {
            writer.header_parts("Contact", &[&dialog.contact]);
        }
        if let Some(config) = &session_timers {
            if refresh.is_some() {
                // Keep the current refresher, from the view of this request's
                // sender (RFC 4028 section 7.4).
                let refresher = dialog.session.map(|running| {
                    if running.we_refresh {
                        Refresher::Uac
                    } else {
                        Refresher::Uas
                    }
                });
                session::write_offer(
                    &mut writer,
                    dialog.session_interval,
                    config.min_se,
                    refresher,
                );
            } else {
                // RFC 4028 section 7.1: Supported on every request but ACK.
                writer.header("Supported", b"timer");
            }
        }
        for (name, value) in extra {
            writer.header(name, value);
        }
        let bytes = writer.finish(body);
        if method == b"BYE" {
            self.terminate(id, Ended::Local, actions);
        }
        Ok(bytes)
    }

    /// Builds the ACK for the 2xx that `Action::SendAck` named, and keeps it for
    /// repeated 2xx responses. `via` is the whole Via value, with a new branch
    /// (RFC 3261 13.2.2.4). A body carries an SDP answer, if the 2xx had the offer.
    pub fn ack(
        &mut self,
        id: DialogId,
        via: &[u8],
        extra: &[(&str, &[u8])],
        body: &[u8],
        actions: &mut Vec<Action>,
    ) -> Result<&[u8], RequestError> {
        let timers = self.timers;
        let dialog = self.get_mut(id).ok_or(RequestError::NoDialog)?;
        let cseq = dialog
            .unacked_invite
            .take()
            .ok_or(RequestError::NothingToAck)?;
        let mut writer = request_writer(dialog, b"ACK", via, cseq);
        for (name, value) in extra {
            writer.header(name, value);
        }
        dialog.ack = Some((cseq, writer.finish(body).into()));
        actions.push(Action::SetTimer(id, Timer::ForgetAck(cseq), timers.t1 * 64));
        Ok(&dialog.ack.as_ref().expect("just stored").1)
    }

    /// A request we sent in the dialog timed out, or its transport failed. RFC
    /// 3261 12.2.1.2 ends the dialog.
    pub fn request_failed(&mut self, id: DialogId, actions: &mut Vec<Action>) {
        if self.get(id).is_some() {
            self.terminate(id, Ended::Gone, actions);
        }
    }

    /// Ends the dialog without sending anything, for example once the layer
    /// above has given up on it.
    pub fn abandon(&mut self, id: DialogId, actions: &mut Vec<Action>) {
        if self.get(id).is_some() {
            self.terminate(id, Ended::Abandoned, actions);
        }
    }

    /// Ends every early dialog that forks of our INVITE created, by its
    /// Call-ID and our From tag, without sending anything: for an INVITE the
    /// layer above gave up on, which no final response will end.
    pub fn end_early_forks(&mut self, call_id: &[u8], local_tag: &[u8], actions: &mut Vec<Action>) {
        self.end_forks(call_id, local_tag, Ended::Abandoned, actions);
    }

    fn end_forks(
        &mut self,
        call_id: &[u8],
        local_tag: &[u8],
        reason: Ended,
        actions: &mut Vec<Action>,
    ) {
        let group = group_key(call_id, local_tag);
        for index in self.groups.get(&group).cloned().unwrap_or_default() {
            let member = self.id_of(index);
            if self.get(member).is_some_and(|d| d.state == State::Early) {
                self.terminate(member, reason, actions);
            }
        }
    }

    /// A timer the caller set has fired.
    pub fn timer(&mut self, id: DialogId, timer: Timer, actions: &mut Vec<Action>) {
        let timers = self.timers;
        let Some(dialog) = self.get_mut(id) else {
            return;
        };
        match timer {
            Timer::Retransmit2xx(cseq) => {
                if let Some(pending) = dialog.pending_2xx.as_mut().filter(|p| p.cseq == cseq) {
                    pending.interval = (pending.interval * 2).min(timers.t2);
                    actions.push(Action::Resend2xx(id));
                    actions.push(Action::SetTimer(id, timer, pending.interval));
                }
            }
            Timer::AckWait(cseq) => {
                if dialog.pending_2xx.as_ref().is_some_and(|p| p.cseq == cseq) {
                    dialog.pending_2xx = None;
                    actions.push(Action::NoAck(id));
                }
            }
            Timer::ForgetAck(cseq) => {
                if dialog.ack.as_ref().is_some_and(|(acked, _)| *acked == cseq) {
                    dialog.ack = None;
                }
            }
            Timer::Glare(refresh) => actions.push(Action::RetryRefresh(id, refresh)),
            Timer::EndEarly => self.end_group(id, Some(id), Ended::Forked, actions),
            Timer::SessionRefresh(epoch) => {
                if dialog
                    .session
                    .is_some_and(|running| running.epoch == epoch && running.we_refresh)
                {
                    actions.push(Action::RefreshSession(id));
                }
            }
            Timer::SessionExpire(epoch) => {
                if dialog.session.is_some_and(|running| running.epoch == epoch) {
                    dialog.session = None;
                    actions.push(Action::SessionExpired(id));
                }
            }
        }
    }

    /// Creates a dialog as UAC from a response to our INVITE (RFC 3261 12.1.2).
    /// The key is already in `scratch`.
    fn uac_create(
        &mut self,
        response: &Message<'_>,
        local_tag: &[u8],
        contact: &[u8],
        flow: F,
        secure: bool,
    ) -> DialogId {
        let from = response.header(HeaderId::From).map_or(&[][..], |h| h.value);
        let to = response.header(HeaderId::To).map_or(&[][..], |h| h.value);
        // Without a Contact, which a 2xx must have, fall back to the To URI.
        let remote_target = response
            .header_values(HeaderId::Contact)
            .next()
            .and_then(uri_of)
            .or_else(|| uri_of(to))
            .unwrap_or_default();
        let dialog = Dialog {
            role: Role::Uac,
            state: State::Early,
            key: Box::default(),
            group: group_key(response.call_id, local_tag),
            call_id: response.call_id.into(),
            local: from.into(),
            remote: to.into(),
            contact: contact.into(),
            local_cseq: response.cseq.number,
            invite_cseq: Some(response.cseq.number),
            remote_cseq: None,
            remote_target: remote_target.into(),
            route_set: uac_route_set(response),
            secure,
            flow,
            unacked_invite: None,
            pending_2xx: None,
            ack: None,
            sent: None,
            received_invite: None,
            received_update: None,
            pending_target: [None, None],
            pending_session: [None, None],
            session: None,
            session_epoch: 0,
            session_interval: self.session_timers.map_or(0, |config| config.interval),
        };
        self.insert(dialog)
    }

    /// Ends the early dialogs that forks of the same INVITE created, except
    /// `keep`. With no `keep`, ends `id` and its early siblings.
    fn end_group(
        &mut self,
        id: DialogId,
        keep: Option<DialogId>,
        reason: Ended,
        actions: &mut Vec<Action>,
    ) {
        let Some(group) = self.get(id).map(|dialog| dialog.group.clone()) else {
            return;
        };
        let mut members = self.groups.get(&group).cloned().unwrap_or_default();
        if members.is_empty() {
            members.push(id.index);
        }
        for index in members {
            let member = self.id_of(index);
            if Some(member) == keep {
                continue;
            }
            if member == id || self.get(member).is_some_and(|d| d.state == State::Early) {
                self.terminate(member, reason, actions);
            }
        }
    }

    /// Stores a dialog under the key now in `scratch`.
    fn insert(&mut self, mut dialog: Dialog<F>) -> DialogId {
        let key: Box<[u8]> = self.scratch.as_slice().into();
        dialog.key = key.clone();
        let index = self.free.pop().unwrap_or_else(|| {
            self.slots.push(Slot {
                generation: 0,
                dialog: None,
            });
            (self.slots.len() - 1) as u32
        });
        self.by_key.insert(key, index);
        if !dialog.group.is_empty() {
            self.groups
                .entry(dialog.group.clone())
                .or_default()
                .push(index);
        }
        let slot = &mut self.slots[index as usize];
        slot.dialog = Some(dialog);
        DialogId {
            index,
            generation: slot.generation,
        }
    }

    fn terminate(&mut self, id: DialogId, reason: Ended, actions: &mut Vec<Action>) {
        let slot = &mut self.slots[id.index as usize];
        if slot.generation != id.generation {
            return;
        }
        let Some(dialog) = slot.dialog.take() else {
            return;
        };
        slot.generation = slot.generation.wrapping_add(1);
        self.by_key.remove(&dialog.key);
        if let Some(members) = self.groups.get_mut(&dialog.group) {
            members.retain(|&index| index != id.index);
            if members.is_empty() {
                self.groups.remove(&dialog.group);
            }
        }
        self.free.push(id.index);
        actions.push(Action::Terminated(id, reason));
        // The fork that answered is gone before its `EndEarly` timer, which
        // would now find no dialog: the forks that never answered end here.
        if dialog.state == State::Confirmed && !dialog.group.is_empty() {
            for index in self.groups.get(&dialog.group).cloned().unwrap_or_default() {
                let member = self.id_of(index);
                if self.get(member).is_some_and(|d| d.state == State::Early) {
                    self.terminate(member, Ended::Forked, actions);
                }
            }
        }
    }

    /// Puts the dialog key for these values in `scratch`.
    fn set_key(&mut self, call_id: &[u8], local_tag: &[u8], remote_tag: &[u8]) {
        self.scratch.clear();
        self.scratch.extend_from_slice(call_id);
        self.scratch.push(0);
        self.scratch.extend_from_slice(local_tag);
        self.scratch.push(0);
        self.scratch.extend_from_slice(remote_tag);
    }

    fn id_of(&self, index: u32) -> DialogId {
        DialogId {
            index,
            generation: self.slots[index as usize].generation,
        }
    }

    fn get(&self, id: DialogId) -> Option<&Dialog<F>> {
        let slot = self.slots.get(id.index as usize)?;
        if slot.generation != id.generation {
            return None;
        }
        slot.dialog.as_ref()
    }

    fn get_mut(&mut self, id: DialogId) -> Option<&mut Dialog<F>> {
        let slot = self.slots.get_mut(id.index as usize)?;
        if slot.generation != id.generation {
            return None;
        }
        slot.dialog.as_mut()
    }
}

/// Starts or restarts a dialog's session timer. The refresher refreshes at
/// half the interval. Both sides arm the expiry, so a refresh that never went
/// out cannot leave the dialog open.
fn start_session<F>(
    id: DialogId,
    dialog: &mut Dialog<F>,
    interval: u32,
    we_refresh: bool,
    actions: &mut Vec<Action>,
) {
    dialog.session_epoch = dialog.session_epoch.wrapping_add(1);
    let epoch = dialog.session_epoch;
    dialog.session = Some(Running {
        interval,
        we_refresh,
        epoch,
    });
    dialog.session_interval = interval;
    if we_refresh {
        actions.push(Action::SetTimer(
            id,
            Timer::SessionRefresh(epoch),
            session::refresh_after(interval),
        ));
    }
    actions.push(Action::SetTimer(
        id,
        Timer::SessionExpire(epoch),
        session::expire_after(interval),
    ));
}

/// Applies the session terms of a 2xx to our INVITE or UPDATE. We are the UAC
/// of this request, so "uac", or no refresher, means us. No Session-Expires
/// means no session timer (RFC 4028 section 7.2).
fn accept_session<F>(
    id: DialogId,
    dialog: &mut Dialog<F>,
    response: &Message<'_>,
    actions: &mut Vec<Action>,
) {
    match session::session_expires(response) {
        Some((interval, refresher)) => {
            // The UAS may shorten what we asked, never lengthen it (RFC
            // 4028 9); a longer answer is taken as what we asked.
            let asked = dialog.session_interval;
            let interval = if asked > 0 {
                interval.min(asked)
            } else {
                interval
            };
            let interval = interval.max(ABSOLUTE_MIN_SE);
            start_session(
                id,
                dialog,
                interval,
                refresher != Some(Refresher::Uas),
                actions,
            );
        }
        None => {
            dialog.session_epoch = dialog.session_epoch.wrapping_add(1);
            dialog.session = None;
        }
    }
}

fn refresh_of(method: &[u8]) -> Option<Refresh> {
    match method {
        b"INVITE" => Some(Refresh::Invite),
        b"UPDATE" => Some(Refresh::Update),
        _ => None,
    }
}

fn group_key(call_id: &[u8], local_tag: &[u8]) -> Box<[u8]> {
    let mut key = Vec::with_capacity(call_id.len() + 1 + local_tag.len());
    key.extend_from_slice(call_id);
    key.push(0);
    key.extend_from_slice(local_tag);
    key.into()
}

/// A UAC's route set is the response's Record-Route values in reverse order.
fn uac_route_set(response: &Message<'_>) -> Vec<Box<[u8]>> {
    let mut routes: Vec<Box<[u8]>> = response
        .header_values(HeaderId::RecordRoute)
        .map(Into::into)
        .collect();
    routes.reverse();
    routes
}

/// Whether a URI has the `lr` parameter, which marks a loose router.
fn is_loose_router(uri: &[u8]) -> bool {
    let end = uri
        .iter()
        .position(|&byte| byte == b'?')
        .unwrap_or(uri.len());
    uri[..end].split(|&byte| byte == b';').skip(1).any(|param| {
        let name = param.split(|&byte| byte == b'=').next().unwrap_or_default();
        name.eq_ignore_ascii_case(b"lr")
    })
}

/// Starts a request in the dialog: request line, Route, Via, Max-Forwards,
/// From, To, Call-ID and CSeq (RFC 3261 12.2.1.1).
fn request_writer<F>(dialog: &Dialog<F>, method: &[u8], via: &[u8], cseq: u32) -> Writer {
    let first_route = dialog.route_set.first().and_then(|route| uri_of(route));
    let mut writer;
    match first_route {
        // A strict router expects itself in the Request-URI, and the remote
        // target last in Route (RFC 3261 12.2.1.1).
        Some(first) if !is_loose_router(first) => {
            writer = Writer::request(method, first);
            for route in &dialog.route_set[1..] {
                writer.header("Route", route);
            }
            writer.header_parts("Route", &[b"<", &dialog.remote_target, b">"]);
        }
        _ => {
            writer = Writer::request(method, &dialog.remote_target);
            for route in &dialog.route_set {
                writer.header("Route", route);
            }
        }
    }
    writer
        .header("Via", via)
        .header("Max-Forwards", b"70")
        .header("From", &dialog.local)
        .header("To", &dialog.remote)
        .header("Call-ID", &dialog.call_id);
    let mut number = [0u8; 10];
    writer.header_parts("CSeq", &[decimal(cseq, &mut number), b" ", method]);
    writer
}

fn decimal(value: u32, buffer: &mut [u8; 10]) -> &[u8] {
    let mut start = buffer.len();
    let mut rest = value;
    loop {
        start -= 1;
        buffer[start] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 {
            return &buffer[start..];
        }
    }
}

/// A value from 0 to 999, spread over Call-IDs, so peers that collide pick
/// different waits. It needs no random source, which keeps the layer
/// deterministic and replayable.
fn glare_random(call_id: &[u8], cseq: u32) -> u32 {
    // FNV-1a.
    let mut hash: u32 = 0x811c_9dc5;
    for &byte in call_id.iter().chain(&cseq.to_be_bytes()) {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash % 1000
}

/// RFC 3261 14.1: the side that owns the Call-ID, which sent the first INVITE,
/// waits 2.1 to 4 seconds. The other side waits 0 to 2 seconds. Both in steps of
/// 10 ms.
fn glare_wait(role: Role, random: u32) -> Duration {
    let steps = match role {
        Role::Uac => 210 + random * 190 / 1000,
        Role::Uas => random * 200 / 1000,
    };
    Duration::from_millis(u64::from(steps) * 10)
}
