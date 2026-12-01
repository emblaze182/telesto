//! SIP transaction state machines.
//!
//! These follow RFC 3261 with the fixes from RFC 6026 and RFC 4320. They do no
//! I/O and read no clock, so any session can be replayed exactly:
//!
//! - Input is a parsed message, a call from the layer above, or a timer firing.
//! - Output is a list of actions for the caller to carry out.
//!
//! **Timers are never cancelled.** A timer that fires when it no longer applies
//! is ignored, and a timer for a finished transaction fails its ID check. So the
//! caller's timer wheel needs no cancel path, which removes a source of bugs.
//!
//! Each signaling core owns one `Transactions`, so nothing here is locked.

#![forbid(unsafe_code)]

use sip_message::{parse_datagram, Limits, Message, StartLine};
use std::collections::HashMap;
use std::time::Duration;

const MAGIC_COOKIE: &[u8] = b"z9hG4bK";

/// Base timer values. The defaults are the RFC's.
#[derive(Clone, Copy, Debug)]
pub struct Timers {
    pub t1: Duration,
    pub t2: Duration,
    pub t4: Duration,
}

impl Default for Timers {
    fn default() -> Self {
        Self {
            t1: Duration::from_millis(500),
            t2: Duration::from_secs(4),
            t4: Duration::from_secs(5),
        }
    }
}

/// Whether the transport retransmits for us. Streams are reliable, so most
/// timers are skipped and waiting states end at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Unreliable,
    Reliable,
}

/// Names one transaction. The generation stops a late timer from reaching a new
/// transaction that reused the same slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TransactionId {
    index: u32,
    generation: u32,
}

/// The timers in RFC 3261, 6026 and 4320. `Trying` is RFC 4320's late `100`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Timer {
    A,
    B,
    D,
    E,
    F,
    G,
    H,
    I,
    J,
    K,
    L,
    M,
    Trying,
}

/// What the caller must do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Send the transaction's stored message, found with `Transactions::outgoing`.
    Send(TransactionId),
    /// Build and send the ACK for a non-2xx final response (RFC 3261 17.1.1.3).
    SendAck(TransactionId),
    /// Build and send `100 Trying` on a non-INVITE (RFC 4320), then call `respond`
    /// with it.
    SendLateTrying(TransactionId),
    /// Call `Transactions::timer` after this long.
    SetTimer(TransactionId, Timer, Duration),
    /// No response or ACK came in time. The layer above must act on this.
    TimedOut(TransactionId),
    /// The transaction has finished, and its state is gone.
    Terminated(TransactionId),
}

/// What became of a request from the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestOutcome {
    /// A new server transaction. Pass it up. An INVITE needs its `100` at once.
    New(TransactionId),
    /// A repeat, or an ACK that this transaction consumed. Nothing more to do.
    Absorbed,
    /// An ACK for a 2xx, or for no transaction. It goes to the dialog layer.
    ToDialog,
    /// The branch lacks the RFC 3261 magic cookie. RFC 2543 matching is not built.
    NotRfc3261,
    /// A new server transaction for an INVITE that is here already by
    /// another path and not answered yet: the same Call-ID, From tag and
    /// CSeq, another branch. Answer `482` (RFC 3261 8.2.2.2).
    Merged(TransactionId),
}

/// What became of a response from the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseOutcome {
    /// Pass it up.
    Deliver(TransactionId),
    /// A repeat. Nothing more to do.
    Absorbed,
    /// It matches no transaction. A stray 2xx may still matter to the dialog.
    NoMatch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    InviteClient,
    NonInviteClient,
    InviteServer,
    NonInviteServer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// INVITE client before any response.
    Calling,
    /// Non-INVITE client or server before any response.
    Trying,
    Proceeding,
    Completed,
    Confirmed,
    Accepted,
}

struct Transaction<F> {
    kind: Kind,
    state: State,
    transport: Transport,
    /// Current retransmit interval, for Timers A, E and G.
    interval: Duration,
    /// Where messages go: an address, or a flow token through the proxy.
    flow: F,
    key: Box<[u8]>,
    /// For the server transaction of an INVITE with no To tag: its
    /// Call-ID, From tag and CSeq, as stored in `by_request`. Else empty.
    request: Box<[u8]>,
    /// The request on a client, or the latest response on a server. Empty
    /// once it will not be sent again: an INVITE client in Accepted, and an
    /// INVITE server's 2xx once sent (`Transactions::sent`), so neither is
    /// held for the 32 s of Timers M and L.
    outgoing: Box<[u8]>,
}

struct Slot<F> {
    generation: u32,
    transaction: Option<Transaction<F>>,
}

/// All transactions of one signaling core.
pub struct Transactions<F> {
    timers: Timers,
    slots: Vec<Slot<F>>,
    free: Vec<u32>,
    by_key: HashMap<Box<[u8]>, u32>,
    /// The INVITEs with no To tag that have a server transaction, by
    /// Call-ID, From tag and CSeq, to tell one that arrives again by
    /// another path (RFC 3261 8.2.2.2).
    by_request: HashMap<Box<[u8]>, u32>,
    /// Reused to build keys for lookups, so that a lookup allocates nothing.
    scratch: Vec<u8>,
    scratch_request: Vec<u8>,
}

impl<F: Copy> Transactions<F> {
    pub fn new(timers: Timers) -> Self {
        Self {
            timers,
            slots: Vec::new(),
            free: Vec::new(),
            by_key: HashMap::new(),
            by_request: HashMap::new(),
            scratch: Vec::with_capacity(256),
            scratch_request: Vec::with_capacity(256),
        }
    }

    /// Number of live transactions.
    pub fn len(&self) -> usize {
        self.by_key.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }

    /// How many transactions still need their peer: a request of ours with
    /// no final response, a peer's we have not answered finally, and our
    /// error to an INVITE over UDP, resent until its ACK comes. The others
    /// only absorb repeats until their timers end them. A node that stops
    /// waits for these. It looks at every transaction.
    pub fn waiting(&self) -> usize {
        self.slots
            .iter()
            .filter_map(|slot| slot.transaction.as_ref())
            .filter(|transaction| match transaction.state {
                State::Calling | State::Trying | State::Proceeding => true,
                State::Completed => {
                    transaction.kind == Kind::InviteServer
                        && transaction.transport == Transport::Unreliable
                }
                State::Confirmed | State::Accepted => false,
            })
            .count()
    }

    /// Whether `id` is a request of ours that no response has come to yet:
    /// the peer may never have got it.
    pub fn unanswered(&self, id: TransactionId) -> bool {
        self.get(id).is_some_and(|transaction| {
            matches!(
                (transaction.kind, transaction.state),
                (Kind::InviteClient, State::Calling) | (Kind::NonInviteClient, State::Trying)
            )
        })
    }

    /// The stored message to send, and where to send it.
    pub fn outgoing(&self, id: TransactionId) -> Option<(&[u8], F)> {
        let transaction = self.get(id)?;
        Some((&transaction.outgoing, transaction.flow))
    }

    /// The layer above has sent the stored message of `id`. If the
    /// transaction will never send it again, it lets it go: an INVITE
    /// server's 2xx in Accepted, which RFC 6026 has the layer above resend.
    /// Anything a repeat must resend is kept.
    pub fn sent(&mut self, id: TransactionId) {
        if let Some(transaction) = self.get_mut(id) {
            if transaction.kind == Kind::InviteServer && transaction.state == State::Accepted {
                transaction.outgoing = Box::default();
            }
        }
    }

    /// Starts a client transaction. `branch` must start with the magic cookie,
    /// and be unique, as the routing identifier format guarantees.
    pub fn send_request(
        &mut self,
        method: &[u8],
        branch: &[u8],
        request: &[u8],
        flow: F,
        transport: Transport,
        actions: &mut Vec<Action>,
    ) -> TransactionId {
        let is_invite = method == b"INVITE";
        let (kind, state) = if is_invite {
            (Kind::InviteClient, State::Calling)
        } else {
            (Kind::NonInviteClient, State::Trying)
        };
        // The Call-ID and From tag are part of the key: a response must copy
        // both (RFC 3261 8.2.6.2), so one that does not is no match.
        let (call_id, from_tag, cseq) = ids_of(request);
        client_key(&mut self.scratch, branch, method, cseq, call_id, from_tag);

        let id = self.insert(kind, state, transport, flow, request.into());
        let (t1, timeout) = (self.timers.t1, self.timers.t1 * 64);
        actions.push(Action::Send(id));
        if transport == Transport::Unreliable {
            let retransmit = if is_invite { Timer::A } else { Timer::E };
            actions.push(Action::SetTimer(id, retransmit, t1));
        }
        let timeout_timer = if is_invite { Timer::B } else { Timer::F };
        actions.push(Action::SetTimer(id, timeout_timer, timeout));
        id
    }

    /// Handles a request from the network.
    pub fn receive_request(
        &mut self,
        message: &Message<'_>,
        flow: F,
        transport: Transport,
        actions: &mut Vec<Action>,
    ) -> RequestOutcome {
        let StartLine::Request { method, .. } = message.start_line else {
            return RequestOutcome::ToDialog;
        };
        let Some(branch) = message.top_via.branch else {
            return RequestOutcome::NotRfc3261;
        };
        if !branch.starts_with(MAGIC_COOKIE) {
            return RequestOutcome::NotRfc3261;
        }

        // An ACK matches the INVITE it acknowledges (RFC 3261 17.2.3).
        let is_ack = method == b"ACK";
        let matches_method: &[u8] = if is_ack { b"INVITE" } else { method };
        self.scratch.clear();
        self.scratch.extend_from_slice(b"s\0");
        self.scratch.extend_from_slice(branch);
        self.scratch.push(0);
        self.scratch.extend_from_slice(message.top_via.host);
        if let Some(port) = message.top_via.port {
            self.scratch.extend_from_slice(&port.to_be_bytes());
        }
        self.scratch.push(0);
        self.scratch.extend_from_slice(matches_method);

        if let Some(&index) = self.by_key.get(self.scratch.as_slice()) {
            let id = self.id_of(index);
            return self.repeat_or_ack(id, is_ack, actions);
        }
        if is_ack {
            return RequestOutcome::ToDialog;
        }

        let is_invite = method == b"INVITE";
        let (kind, state) = if is_invite {
            (Kind::InviteServer, State::Proceeding)
        } else {
            (Kind::NonInviteServer, State::Trying)
        };
        let id = self.insert(kind, state, transport, flow, Box::default());
        if is_invite && message.to_tag.is_none() {
            let request = &mut self.scratch_request;
            request.clear();
            request.extend_from_slice(message.call_id);
            request.push(0);
            request.extend_from_slice(message.from_tag.unwrap_or_default());
            request.push(0);
            request.extend_from_slice(&message.cseq.number.to_be_bytes());
            if self.by_request.contains_key(request.as_slice()) {
                return RequestOutcome::Merged(id);
            }
            let request: Box<[u8]> = request.as_slice().into();
            self.by_request.insert(request.clone(), id.index);
            if let Some(transaction) = self.get_mut(id) {
                transaction.request = request;
            }
        }
        if !is_invite {
            // RFC 4320: a late 100 is required on any transport, and on UDP it is
            // not allowed earlier than this.
            actions.push(Action::SetTimer(
                id,
                Timer::Trying,
                self.time_until_interval_reaches_t2(),
            ));
        }
        RequestOutcome::New(id)
    }

    /// Finds the INVITE server transaction that a CANCEL targets. A CANCEL shares
    /// the INVITE's branch and sent-by (RFC 3261 9.2).
    pub fn invite_for_cancel(&mut self, message: &Message<'_>) -> Option<TransactionId> {
        let branch = message.top_via.branch?;
        self.scratch.clear();
        self.scratch.extend_from_slice(b"s\0");
        self.scratch.extend_from_slice(branch);
        self.scratch.push(0);
        self.scratch.extend_from_slice(message.top_via.host);
        if let Some(port) = message.top_via.port {
            self.scratch.extend_from_slice(&port.to_be_bytes());
        }
        self.scratch.push(0);
        self.scratch.extend_from_slice(b"INVITE");
        let index = *self.by_key.get(self.scratch.as_slice())?;
        Some(self.id_of(index))
    }

    /// The layer above responds on a server transaction. `code` decides the state
    /// change, and `response` is stored for retransmission.
    pub fn respond(
        &mut self,
        id: TransactionId,
        code: u16,
        response: &[u8],
        actions: &mut Vec<Action>,
    ) {
        let timers = self.timers;
        let Some(transaction) = self.get_mut(id) else {
            return;
        };
        let reliable = transaction.transport == Transport::Reliable;
        match (transaction.kind, transaction.state) {
            (Kind::InviteServer, State::Proceeding) => {
                transaction.outgoing = response.into();
                actions.push(Action::Send(id));
                if code >= 200 {
                    // Answered: no longer in progress, so the same request
                    // with a new branch is a new try, not a second path.
                    let request = std::mem::take(&mut transaction.request);
                    if !request.is_empty() {
                        self.by_request.remove(&request);
                    }
                }
                let Some(transaction) = self.get_mut(id) else {
                    return;
                };
                if code >= 300 {
                    transaction.state = State::Completed;
                    transaction.interval = timers.t1;
                    if !reliable {
                        actions.push(Action::SetTimer(id, Timer::G, timers.t1));
                    }
                    actions.push(Action::SetTimer(id, Timer::H, timers.t1 * 64));
                } else if code >= 200 {
                    transaction.state = State::Accepted;
                    actions.push(Action::SetTimer(id, Timer::L, timers.t1 * 64));
                }
            }
            // RFC 6026: the layer above retransmits a 2xx itself, and it passes
            // straight through.
            (Kind::InviteServer, State::Accepted) if (200..300).contains(&code) => {
                transaction.outgoing = response.into();
                actions.push(Action::Send(id));
            }
            (Kind::NonInviteServer, State::Trying | State::Proceeding) => {
                transaction.outgoing = response.into();
                actions.push(Action::Send(id));
                if code >= 200 {
                    transaction.state = State::Completed;
                    // Timer J is zero on a stream (RFC 3261 17.2.2): the
                    // transaction ends after its response has gone, never
                    // before the layer above has sent it.
                    let j = if reliable {
                        Duration::ZERO
                    } else {
                        timers.t1 * 64
                    };
                    actions.push(Action::SetTimer(id, Timer::J, j));
                } else {
                    transaction.state = State::Proceeding;
                }
            }
            _ => {}
        }
    }

    /// Handles a response from the network.
    pub fn receive_response(
        &mut self,
        message: &Message<'_>,
        actions: &mut Vec<Action>,
    ) -> ResponseOutcome {
        let StartLine::Response { code, .. } = message.start_line else {
            return ResponseOutcome::NoMatch;
        };
        let Some(branch) = message.top_via.branch else {
            return ResponseOutcome::NoMatch;
        };
        // A 2xx to INVITE without a To tag answers nothing (RFC 3261
        // 8.2.6.2): it must not end the waiting for a real final response.
        if (200..300).contains(&code)
            && message.cseq.method == b"INVITE"
            && message.to_tag.is_none()
        {
            return ResponseOutcome::NoMatch;
        }
        client_key(
            &mut self.scratch,
            branch,
            message.cseq.method,
            message.cseq.number,
            message.call_id,
            message.from_tag.unwrap_or_default(),
        );
        let Some(&index) = self.by_key.get(self.scratch.as_slice()) else {
            return ResponseOutcome::NoMatch;
        };
        let id = self.id_of(index);
        self.client_response(id, code, actions)
    }

    /// A timer the caller set has fired.
    pub fn timer(&mut self, id: TransactionId, timer: Timer, actions: &mut Vec<Action>) {
        let timers = self.timers;
        let Some(transaction) = self.get_mut(id) else {
            return;
        };
        match (timer, transaction.state) {
            (Timer::A, State::Calling) => {
                transaction.interval = next_interval(transaction.interval, timers.t1);
                actions.push(Action::Send(id));
                actions.push(Action::SetTimer(id, Timer::A, transaction.interval));
            }
            (Timer::B, State::Calling)
            | (Timer::F, State::Trying | State::Proceeding)
            | (Timer::H, State::Completed) => {
                actions.push(Action::TimedOut(id));
                self.terminate(id, actions);
            }
            (Timer::E, State::Trying) => {
                transaction.interval =
                    next_interval(transaction.interval, timers.t1).min(timers.t2);
                actions.push(Action::Send(id));
                actions.push(Action::SetTimer(id, Timer::E, transaction.interval));
            }
            (Timer::E, State::Proceeding) => {
                actions.push(Action::Send(id));
                actions.push(Action::SetTimer(id, Timer::E, timers.t2));
            }
            (Timer::G, State::Completed) => {
                transaction.interval =
                    next_interval(transaction.interval, timers.t1).min(timers.t2);
                actions.push(Action::Send(id));
                actions.push(Action::SetTimer(id, Timer::G, transaction.interval));
            }
            (Timer::Trying, State::Trying) if transaction.kind == Kind::NonInviteServer => {
                actions.push(Action::SendLateTrying(id));
            }
            (Timer::D | Timer::K | Timer::J, State::Completed)
            | (Timer::I, State::Confirmed)
            | (Timer::L | Timer::M, State::Accepted) => {
                self.terminate(id, actions);
            }
            // The state has moved on, so this timer no longer applies.
            _ => {}
        }
    }

    /// The transport failed for this transaction. RFC 3261 treats this like a
    /// timeout.
    pub fn transport_failed(&mut self, id: TransactionId, actions: &mut Vec<Action>) {
        if self.get(id).is_some() {
            actions.push(Action::TimedOut(id));
            self.terminate(id, actions);
        }
    }

    fn repeat_or_ack(
        &mut self,
        id: TransactionId,
        is_ack: bool,
        actions: &mut Vec<Action>,
    ) -> RequestOutcome {
        let t4 = self.timers.t4;
        let Some(transaction) = self.get_mut(id) else {
            return RequestOutcome::ToDialog;
        };
        match (transaction.kind, transaction.state, is_ack) {
            // RFC 6026: an ACK in Accepted is for a 2xx, so it goes up.
            (Kind::InviteServer, State::Accepted, true) => RequestOutcome::ToDialog,
            (Kind::InviteServer, State::Completed, true) => {
                transaction.state = State::Confirmed;
                if transaction.transport == Transport::Reliable {
                    self.terminate(id, actions);
                } else {
                    actions.push(Action::SetTimer(id, Timer::I, t4));
                }
                RequestOutcome::Absorbed
            }
            (_, State::Proceeding | State::Completed, false) => {
                // Nothing is stored until the first response.
                if !transaction.outgoing.is_empty() {
                    actions.push(Action::Send(id));
                }
                RequestOutcome::Absorbed
            }
            _ => RequestOutcome::Absorbed,
        }
    }

    fn client_response(
        &mut self,
        id: TransactionId,
        code: u16,
        actions: &mut Vec<Action>,
    ) -> ResponseOutcome {
        let timers = self.timers;
        let Some(transaction) = self.get_mut(id) else {
            return ResponseOutcome::NoMatch;
        };
        let reliable = transaction.transport == Transport::Reliable;
        match (transaction.kind, transaction.state) {
            (Kind::InviteClient, State::Calling | State::Proceeding) => {
                if code < 200 {
                    transaction.state = State::Proceeding;
                } else if code < 300 {
                    transaction.state = State::Accepted;
                    // Never sent again: the dialog layer sends the ACK.
                    transaction.outgoing = Box::default();
                    actions.push(Action::SetTimer(id, Timer::M, timers.t1 * 64));
                } else {
                    transaction.state = State::Completed;
                    actions.push(Action::SendAck(id));
                    // Timer D is zero on a stream (17.1.1.2): the ACK is
                    // built, and the response delivered, first.
                    let d = if reliable {
                        Duration::ZERO
                    } else {
                        timers.t1 * 64
                    };
                    actions.push(Action::SetTimer(id, Timer::D, d));
                }
                ResponseOutcome::Deliver(id)
            }
            // RFC 6026: every 2xx goes up, as forked calls can answer more than once.
            (Kind::InviteClient, State::Accepted) if (200..300).contains(&code) => {
                ResponseOutcome::Deliver(id)
            }
            (Kind::InviteClient, State::Completed) if code >= 300 => {
                actions.push(Action::SendAck(id));
                ResponseOutcome::Absorbed
            }
            (Kind::NonInviteClient, State::Trying | State::Proceeding) => {
                if code < 200 {
                    transaction.state = State::Proceeding;
                } else {
                    transaction.state = State::Completed;
                    // Timer K is zero on a stream (17.1.2.2), so the
                    // response is delivered first.
                    let k = if reliable { Duration::ZERO } else { timers.t4 };
                    actions.push(Action::SetTimer(id, Timer::K, k));
                }
                ResponseOutcome::Deliver(id)
            }
            _ => ResponseOutcome::Absorbed,
        }
    }

    /// How long a client's Timer E takes to reach T2, by doubling from T1.
    fn time_until_interval_reaches_t2(&self) -> Duration {
        let mut interval = self.timers.t1;
        let mut total = Duration::ZERO;
        while interval < self.timers.t2 {
            total += interval;
            interval *= 2;
        }
        total
    }

    /// Stores a new transaction under the key now in `scratch`.
    fn insert(
        &mut self,
        kind: Kind,
        state: State,
        transport: Transport,
        flow: F,
        outgoing: Box<[u8]>,
    ) -> TransactionId {
        let key: Box<[u8]> = self.scratch.as_slice().into();
        let index = self.free.pop().unwrap_or_else(|| {
            self.slots.push(Slot {
                generation: 0,
                transaction: None,
            });
            (self.slots.len() - 1) as u32
        });
        self.by_key.insert(key.clone(), index);
        let slot = &mut self.slots[index as usize];
        slot.transaction = Some(Transaction {
            kind,
            state,
            transport,
            interval: self.timers.t1,
            flow,
            key,
            request: Box::default(),
            outgoing,
        });
        TransactionId {
            index,
            generation: slot.generation,
        }
    }

    fn terminate(&mut self, id: TransactionId, actions: &mut Vec<Action>) {
        let slot = &mut self.slots[id.index as usize];
        if let Some(transaction) = slot.transaction.take() {
            self.by_key.remove(&transaction.key);
            if !transaction.request.is_empty() {
                self.by_request.remove(&transaction.request);
            }
            slot.generation = slot.generation.wrapping_add(1);
            self.free.push(id.index);
            actions.push(Action::Terminated(id));
        }
    }

    fn id_of(&self, index: u32) -> TransactionId {
        TransactionId {
            index,
            generation: self.slots[index as usize].generation,
        }
    }

    fn get(&self, id: TransactionId) -> Option<&Transaction<F>> {
        let slot = self.slots.get(id.index as usize)?;
        if slot.generation != id.generation {
            return None;
        }
        slot.transaction.as_ref()
    }

    fn get_mut(&mut self, id: TransactionId) -> Option<&mut Transaction<F>> {
        let slot = self.slots.get_mut(id.index as usize)?;
        if slot.generation != id.generation {
            return None;
        }
        slot.transaction.as_mut()
    }
}

/// Doubles a retransmit interval, starting from T1.
fn next_interval(current: Duration, t1: Duration) -> Duration {
    current.max(t1) * 2
}

/// A client transaction's key: branch and method (RFC 3261 17.1.3), and the
/// request's CSeq number, Call-ID and From tag, which every response copies
/// (8.2.6.2), so a response that changed any of them is no match.
fn client_key(
    out: &mut Vec<u8>,
    branch: &[u8],
    method: &[u8],
    cseq: u32,
    call_id: &[u8],
    from_tag: &[u8],
) {
    out.clear();
    out.extend_from_slice(b"c\0");
    for part in [branch, method] {
        out.extend_from_slice(part);
        out.push(0);
    }
    out.extend_from_slice(&cseq.to_be_bytes());
    out.extend_from_slice(call_id);
    out.push(0);
    out.extend_from_slice(from_tag);
}

/// The Call-ID, From tag and CSeq number of a request we built: found by a
/// scan of its `Call-ID: `, `From: ` and `CSeq: ` lines, as our writer
/// makes them, and by the parser otherwise.
fn ids_of(request: &[u8]) -> (&[u8], &[u8], u32) {
    let line = |name: &[u8]| -> Option<&[u8]> {
        let at = request.windows(name.len()).position(|w| w == name)? + name.len();
        let rest = &request[at..];
        Some(&rest[..rest.iter().position(|&b| b == b'\r')?])
    };
    let scanned = (|| {
        let call_id = line(b"\r\nCall-ID: ")?;
        // The tag as the parser reads it from the response: the header's
        // own parameter, not a `;tag=` inside the URI or a display name,
        // which come from a peer (SR-5).
        let tag = sip_message::tag_of(line(b"\r\nFrom: ")?)??;
        let cseq = line(b"\r\nCSeq: ")?;
        let digits = &cseq[..cseq.iter().position(|b| !b.is_ascii_digit())?];
        let number = std::str::from_utf8(digits).ok()?.parse().ok()?;
        Some((call_id, tag, number))
    })();
    scanned.unwrap_or_else(|| match parse_datagram(request, &Limits::default()) {
        Ok(parsed) => (
            parsed.call_id,
            parsed.from_tag.unwrap_or_default(),
            parsed.cseq.number,
        ),
        Err(_) => (&b""[..], &b""[..], 0),
    })
}
