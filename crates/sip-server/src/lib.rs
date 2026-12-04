//! The signaling core of telesto: SIP over UDP, TCP and TLS, joined to
//! calls and the media relay. It ties the layers together on one core:
//!
//! message → transactions → dialogs → `SipMedia` and `Call` → relay.
//!
//! **For the first real call.** One core, one fixed route: every new
//! INVITE is bridged to one target, keeping the dialed user. The rest of the
//! routing, admission and the cluster come later.
//!
//! - **IPv4 and IPv6**: the core runs on one dual-stack UDP socket.
//!   IPv4 peers appear as IPv4 addresses inside the core, and each side's
//!   Via, Contact and SDP use that side's family.
//! - Like the layers below, `Core` reads no clock and owns no socket: the
//!   caller passes the time and a `Transport`. `run` is the loop that does.
//!
//! - **Forking** behind the route: the call keeps the first fork that
//!   answers. Any other 2xx is acknowledged and ended with BYE in its own
//!   dialog, and early dialogs of forks that never answered end with the
//!   INVITE.
//!
//! - **Congestion**: a busy core answers a new INVITE, and OPTIONS,
//!   with 503 and Retry-After, so the proxy in front sends the call
//!   elsewhere. Requests of calls in progress are never refused. See
//!   `Admission`.
//!
//! - **Signals**: INFO and MESSAGE are passed over in a bridge,
//!   with the far side's answer passed back, and otherwise handed to the
//!   modules of the `signal` crate, whose verdict is the answer. Nobody
//!   takes it: 501. Any other method the core does not handle gets 501
//!   with Allow, never a false 200. See `signals`.
//!
//! - **TCP and TLS**: `run` takes streams beside the UDP socket,
//!   with one readiness poll for all (`streams`); a message on a stream
//!   comes to `Core::receive_stream`, and each side of a call keeps its
//!   own protocol, said in its Via, Contact and Request-URI.
//!
//! - **Several cores**: `run_cores` runs one core per thread on one
//!   set of ports; a message that reaches a core that does not own its
//!   call is handed on to the owner (`Steering`, `cores`).
//!
//! **Not here yet:** re-offers that change media, authentication, and
//! holding calls by priority.

#![forbid(unsafe_code)]

pub mod cores;
pub mod ident;
pub mod identity;
pub mod names;
pub mod signals;
pub mod streams;
pub mod trunks;
pub mod wheel;

pub use cores::{bind_udp, run_cores};
use ident::Idents;
use session::{
    cause_of_status, status_of_cause, Action as CallAction, Call, Cause, Command, Description,
    Event, Family, LegId, LegState, Media, Reoffer, Role, SipMedia,
};
use signal::{Check, Target};
pub use signals::Signals;
pub use sip_dialog::SessionTimers;
use sip_dialog::{
    Action as DialogAction, DialogId, Dialogs, Ended, RequestOutcome as DialogRequest,
};
use sip_dialog::{ResponseOutcome as DialogResponse, Timer as DialogTimer};
use sip_message::{
    error_response, list_values, parse_datagram, parse_stream, uri_of, Framing, HeaderId, Limits,
    Message, Reply, StartLine, StreamItem, Writer,
};
use sip_transaction::{
    Action as TxAction, RequestOutcome, ResponseOutcome, Timer as TxTimer, Timers, TransactionId,
    Transactions, Transport as TxTransport,
};
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::time::{Duration, Instant};
pub use streams::{Accept, Expect, StreamConfig, StreamStats, Streams, Tls};
use wheel::Wheel;

/// The methods the core handles, for Allow.
pub(crate) const ALLOW: &[u8] = b"INVITE, ACK, BYE, CANCEL, OPTIONS, UPDATE, PRACK, INFO, MESSAGE";

/// Where the core sends messages: a datagram to an address, or bytes on
/// a stream.
pub trait Transport {
    fn send(&mut self, bytes: &[u8], to: Flow);

    /// Sends to a callee over TLS, on a connection whose certificate
    /// shows what `expect` asks (`streams::Expect`). A transport with no
    /// TLS sends as `send`.
    fn send_checked(&mut self, bytes: &[u8], to: Flow, _expect: &streams::Expect) {
        self.send(bytes, to);
    }

    /// Whether a message to `to` goes at once: over TCP or TLS, whether a
    /// connection to its address is open. UDP always is.
    fn ready(&self, _to: Flow) -> bool {
        true
    }
}

/// What a message travels over.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    Udp,
    Tcp,
    Tls,
}

impl Protocol {
    /// The transport in a Via.
    pub fn via(self) -> &'static str {
        match self {
            Self::Udp => "UDP",
            Self::Tcp => "TCP",
            Self::Tls => "TLS",
        }
    }

    /// The `transport` parameter of a URI, empty for UDP, the default.
    fn uri_parameter(self) -> &'static str {
        match self {
            Self::Udp => "",
            Self::Tcp => ";transport=tcp",
            Self::Tls => ";transport=tls",
        }
    }

    fn reliability(self) -> TxTransport {
        match self {
            Self::Udp => TxTransport::Unreliable,
            Self::Tcp | Self::Tls => TxTransport::Reliable,
        }
    }
}

/// Where a message came from or goes to: a peer's address, over a
/// protocol, and on a stream the connection it came on. A message to a
/// flow whose connection is gone, or that names none, takes any open
/// connection to the peer's address, or a new one; that is the
/// transport's work, not the core's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Flow {
    pub protocol: Protocol,
    pub peer: SocketAddr,
    /// The transport's connection, or 0 for none: UDP, or a stream not
    /// opened yet.
    pub connection: u64,
}

impl Flow {
    pub fn udp(peer: SocketAddr) -> Self {
        Self {
            protocol: Protocol::Udp,
            peer,
            connection: 0,
        }
    }

    fn reliability(&self) -> TxTransport {
        self.protocol.reliability()
    }
}

/// What `Core::receive_stream` took from the start of a stream's buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taken {
    /// These bytes are handled; call again with the rest.
    Bytes(usize),
    /// Nothing until more bytes arrive.
    Incomplete,
    /// The stream's framing can no longer be trusted: close it.
    Close,
}

/// How the signaling cores of a node find the owner of a message:
/// a response by the core named in its top Via
/// branch, a request with a To tag by the core named in that tag, and any
/// other request, a new INVITE, its CANCEL or an OPTIONS, by a keyed hash
/// of its Call-ID. A value no core of ours made stays where it arrived,
/// and is refused there. Every core of a node holds a clone, so all agree
/// on the hash.
#[derive(Clone, Debug)]
pub struct Steering {
    cores: u8,
    /// The SipHash key of the Call-ID hash.
    key: (u64, u64),
}

impl Steering {
    /// For `cores` cores, with a random key for the Call-ID hash, so the
    /// peers cannot aim traffic at one core.
    pub fn new(cores: u8) -> Self {
        Self {
            cores: cores.max(1),
            key: (random_u64(), random_u64()),
        }
    }

    /// The same, with the key drawn from `seed`, so a run can be repeated:
    /// for tests only. Whoever knows the seed can aim at a core.
    pub fn seeded(cores: u8, seed: u64) -> Self {
        Self {
            cores: cores.max(1),
            key: (seed, seed.rotate_left(32) ^ 0x5374_6565_7269_6e67),
        }
    }

    pub fn cores(&self) -> u8 {
        self.cores
    }

    /// The core that owns `message`, arriving at core `me`.
    pub fn owner(&self, message: &Message<'_>, me: u8) -> u8 {
        let named = match message.start_line {
            StartLine::Response { .. } => message.top_via.branch.and_then(ident::core_of_branch),
            StartLine::Request { .. } => match message.to_tag {
                Some(tag) => ident::core_of(tag),
                None => {
                    let hash = ident::siphash24(self.key, message.call_id);
                    return (hash % u64::from(self.cores)) as u8;
                }
            },
        };
        named.filter(|&core| core < self.cores).unwrap_or(me)
    }
}

/// A message handed to the core that owns it, with the flow it came on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forward {
    pub bytes: Vec<u8>,
    pub flow: Flow,
}

/// Settings for one signaling core.
#[derive(Clone, Debug)]
pub struct Config {
    /// Our SIP port for UDP, for Via and Contact.
    pub port: u16,
    /// Our address toward IPv4 and IPv6 peers, for Via and Contact. A family
    /// with no address cannot be reached.
    pub advertise_v4: Option<IpAddr>,
    pub advertise_v6: Option<IpAddr>,
    /// Where every new call goes, for now, and over what.
    pub route: SocketAddr,
    pub route_protocol: Protocol,
    /// Our SIP ports for TCP and TLS, for Via and Contact, as `port` is
    /// for UDP. They are said even when we take no connections there: a
    /// peer that has lost our connection may connect to them.
    pub tcp_port: u16,
    pub tls_port: u16,
    pub timers: Timers,
    /// RFC 4028 session timers, so a call whose BYE was lost cannot live on.
    /// `None` turns them off.
    pub session_timers: Option<SessionTimers>,
    /// Timer C: how long a callee may ring with no final response before we
    /// cancel it and the caller gets 480. Restarted by each provisional
    /// response. The default is `TIMER_C`, 181 s, above the 3 minutes RFC
    /// 3261 asks of a proxy; as a back-to-back agent telesto may use a
    /// shorter ring timeout too.
    pub timer_c: Duration,
    pub core: u8,
    pub signals: Signals,
    pub admission: Admission,
    pub calling: Calling,
}

/// What a call to a target may take where the module that dials it says
/// nothing (`signal::Options`), how many targets one call may have, and
/// the node's DNS for names.
#[derive(Clone, Debug)]
pub struct Calling {
    /// The most targets called at once for one call; a longer list is
    /// not called (`signal::Actions::dial_all`). `MOST_TARGETS` by
    /// default.
    pub most_targets: usize,
    /// A target's ring, response and connect times where it has none of
    /// its own; none by default, so Timer C, Timer B and the time a
    /// connection has to open (`StreamConfig::open_within`) bound them.
    /// `names` and `tls` likewise: names are not looked up unless a
    /// module says so, and a certificate is checked as `signal::Check`
    /// says by default.
    pub options: signal::Options,
    /// The node's DNS (`names`); with none, no name is looked up,
    /// whatever the options say.
    pub names: Option<names::Names>,
    /// Whether names in requests that came to us are looked up: the top
    /// Record-Route or the Contact of a dialog taken over TCP or TLS,
    /// where our later requests in it go once its connection is gone; and
    /// the Via of a request whose response cannot reach the address it
    /// came from (RFC 3263 5). Off by default.
    pub names_in: bool,
    /// The node's trunks, from its file (`trunks`), which every core
    /// follows as it changes; none by default.
    pub trunks: Option<std::sync::Arc<trunks::Latest>>,
}

/// How many targets one call may have at once by default.
pub const MOST_TARGETS: usize = 8;

impl Default for Calling {
    fn default() -> Self {
        Self {
            most_targets: MOST_TARGETS,
            options: signal::Options::default(),
            names: None,
            names_in: false,
            trunks: None,
        }
    }
}

/// When a core is busy, and what it tells new calls then. A busy
/// core answers a new INVITE with 503 and Retry-After, before any work on
/// it, and OPTIONS the same way, so a proxy that probes with OPTIONS stops
/// sending calls. BYE, ACK, CANCEL and every request in a dialog are
/// handled as always, since they free what the core holds.
///
/// A core is busy when either holds:
///
/// - calls in setup, from their INVITE to their answer or end, have reached
///   `max_setup`;
/// - the kernel dropped datagrams on the core's socket, so the core fell
///   behind what its receive buffer can absorb, and `drops_hold` has not
///   passed yet.
#[derive(Clone, Copy, Debug)]
pub struct Admission {
    /// The most calls in setup at once. `None` sets no limit.
    pub max_setup: Option<usize>,
    /// How long the core stays busy after the kernel's drop count rose.
    pub drops_hold: Hold,
    /// The Retry-After of a 503, in seconds.
    pub retry_after: u32,
}

/// How long a core stays busy after the kernel dropped datagrams on its
/// socket. `./run sip-hold` measures both on the machine it runs on and
/// names the better one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hold {
    /// Until the core has caught up: it has read its socket empty, which
    /// `run` reports with `Core::caught_up`. This follows the machine and
    /// the load by itself.
    CaughtUp,
    /// For a fixed time after the last drop.
    For(Duration),
}

impl Default for Admission {
    fn default() -> Self {
        Self {
            max_setup: None,
            drops_hold: Hold::CaughtUp,
            retry_after: 1,
        }
    }
}

/// Counts for tests and observation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// What `run` saw on TCP and TLS; empty from `Core` alone.
    pub streams: StreamStats,
    pub calls_started: u64,
    pub calls_answered: u64,
    pub calls_ended: u64,
    pub bad_messages: u64,
    /// Datagrams the kernel dropped on the socket for a full receive buffer,
    /// as `run` reports them with `Core::receive_drops`
    /// while it runs.
    pub receive_drops: u64,
    /// New calls answered 503 because the core was busy (`Admission`).
    pub calls_refused: u64,
    /// Times the core became busy.
    pub busy_periods: u64,
    /// Calls answered 503 because the media side was out of ports or queue
    /// space. A callee's own 503 is not counted.
    pub media_refused: u64,
    /// INFO and MESSAGE requests received (`signals`), and of those: passed
    /// over to the other leg of a bridge; taken by a module; taken by
    /// nobody; left without an answer by the far side or a module in time.
    /// Key presses on calls (DTMF), whatever carried them, and those
    /// sent on to the other leg by another carrier than they came by.
    pub keys: u64,
    pub keys_converted: u64,
    /// Reports of modules' stages that hear a leg's audio.
    pub heard: u64,
    pub signals: u64,
    pub signals_passed_on: u64,
    pub signals_taken: u64,
    pub signals_unclaimed: u64,
    pub signals_unanswered: u64,
    /// Signals a module sent to a leg.
    pub signals_sent: u64,
    /// Words carried from one module to another (`Actions::word`), and
    /// words that went nowhere: for a name no module has, or one too
    /// many in a chain of answers.
    pub words: u64,
    pub words_lost: u64,
    /// MESSAGE requests outside a session answered 503 because the core
    /// was busy.
    pub messages_refused: u64,
    /// Errors from waiting on or reading the socket (`Core::socket_error`).
    pub socket_errors: u64,
    /// Client transactions failed at once for a transport failure
    /// (`Core::transport_failed`).
    pub transport_failures: u64,
    /// Requests refused before they were a transaction and answered
    /// statelessly: broken (`400`, `505`, `513`), or without the RFC 3261
    /// cookie (`400`). And those left unanswered for the rate limit.
    pub error_replies: u64,
    pub error_replies_limited: u64,
    /// Messages handed to the core that owns their call, and those
    /// lost because its queue was full, as `run_cores` counts them.
    pub forwarded: u64,
    pub forward_drops: u64,
    /// Calls the node ended because its drain ran out of time.
    pub calls_cut: u64,
}

/// Stateless answers to refused requests a core sends at most, each second
/// and at once.
pub const ERROR_REPLIES_PER_SECOND: f64 = 100.0;

/// The option tags a request may require of us (RFC 3261 8.2.2.3):
/// reliable provisional responses and session timers.
const SUPPORTED: [&[u8]; 2] = [b"100rel", b"timer"];

/// What a core holds: calls, transactions, dialogs, entries in the maps
/// between them, and timers waiting to fire.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Holding {
    pub calls: usize,
    pub transactions: usize,
    pub dialogs: usize,
    pub maps: usize,
    pub timers: usize,
}

/// A timer the core set.
#[derive(Clone, Copy, Debug)]
enum Due {
    Tx(TransactionId, TxTimer),
    Dialog(DialogId, DialogTimer),
    /// A dialog timer due later than 64*T1, looked at every 64*T1 with the
    /// milliseconds still left, so it is gone soon after its dialog: a peer
    /// chooses the session interval, and timers are never cancelled.
    DialogLater(DialogId, DialogTimer, u32),
    /// Resend a reliable provisional response (RFC 3262 3): call, leg, RSeq.
    Reliable(u64, LegId, u32),
    /// Timer C for a callee's INVITE: call, leg.
    NoAnswer(u64, LegId),
    /// 64*T1 after our CANCEL: give up on the INVITE if still no final
    /// response came (RFC 3261 9.1): call, leg.
    CancelGiveUp(u64, LegId),
    /// A module took this signal for later, and its time is up.
    SignalGiveUp(u64),
    /// A call a module holds has waited `HOLD_LIMIT` for its decision.
    Held(u64),
    /// A callee's time of this kind is up (`signal::Options`): call, leg,
    /// and for a callee by name, the attempt its response and connect
    /// times are for.
    Callee(u64, LegId, Limit, u16),
    /// A callee by name has waited a while for DNS: it looks again, as an
    /// expired answer may serve now (RFC 8767), or is given up after
    /// `LOCATE_WITHIN`.
    Locate(u64, LegId),
    /// 64*T1 after our CANCEL of an attempt let go: its INVITE is given
    /// up if still no final response came.
    FormerGiveUp(TransactionId),
    /// A registration to a trunk is due again: its refresh, its next
    /// try, or the end of its wait for DNS. With its generation, so a
    /// timer set before the last one does nothing.
    Register(u64, u32),
}

/// How long a callee by name waits for DNS at the most, for its first
/// address or its next; then it is given up as unreachable, or as its
/// last attempt failed. The worker gives a question up after
/// `names::GIVE_UP_AFTER`, so this is only a bound.
pub const LOCATE_WITHIN: Duration = Duration::from_secs(10);

/// How many responses are kept at the most for `--names-in` (RFC 3263
/// 5); past it the oldest goes. Each is kept 64 × T1 from when it was
/// last sent.
pub const MOST_REPLIES: usize = 4_096;

/// The times a callee has, each from when it is dialed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Limit {
    Ring,
    Response,
    Connect,
}

/// A target that can be dialed: the user for its INVITE, or the
/// caller's where `None`, where it goes, and what it may take; `sips`
/// where it is a `sips:` URI.
struct Reached {
    user: Option<Box<[u8]>>,
    flow: Flow,
    options: signal::Options,
    sips: bool,
    aimed: Option<Box<Aimed>>,
}

/// What the attempts at a callee share where it is more than an address:
/// a name to look up, or a certificate check of its own.
struct Aimed {
    /// What its certificate must show over TLS; `None` for the default,
    /// the route's name (`Tls::names`) or the address.
    expect: Option<Expect>,
    name: Option<Located>,
}

/// An incoming dialog over a stream whose peer is a name, waiting for
/// DNS to say where it leads (`Calling::names_in`).
struct Naming {
    dialog: DialogId,
    target: sip_dns::Target,
    /// When it was asked, and the draw for its SRV order.
    since: Instant,
    seed: u64,
}

/// A response that went over a stream to a request whose top Via names a
/// host (`Calling::names_in`): where it cannot be delivered, it goes to
/// the addresses that name leads to, one after another (RFC 3263 5).
struct Kept {
    id: TransactionId,
    via: sip_dns::Target,
    bytes: Box<[u8]>,
    /// Where it went last.
    to: Flow,
    /// Where it could not be delivered.
    tried: Vec<SocketAddr>,
    /// Since when DNS is asked for it, and the draw for its SRV order.
    since: Option<Instant>,
    seed: u64,
    /// Whether it waits for DNS.
    waiting: bool,
    /// When it is let go.
    until: Instant,
}

/// A callee whose host is a name (RFC 3263): its addresses are tried in
/// turn, each attempt an INVITE identical to the last but for its branch
/// (4.3).
struct Located {
    target: sip_dns::Target,
    /// Our Request-URI, which keeps the name as written.
    uri: Box<[u8]>,
    /// When it was dialed, so an answer since serves it whatever its TTL,
    /// and the draw for its SRV order.
    since: Instant,
    seed: u64,
    /// Where its attempt goes; `None` while DNS is asked.
    hop: Option<sip_dns::Hop>,
    /// The addresses its attempts went to before.
    tried: Vec<sip_dns::Hop>,
    /// The family its media is offered in.
    family: Family,
    /// What every attempt repeats: our offer, once the call made it, and
    /// the Call-ID.
    offer: Option<Box<str>>,
    call_id: Option<Box<str>>,
    /// Its attempt, which its response and connect times are for: each
    /// address has them.
    attempt: u16,
    response: Option<Duration>,
    connect: Option<Duration>,
    /// Why its last attempt failed: its cause where none is left.
    failed: Cause,
    /// Since when it waits for DNS, and when it looks again.
    waiting_since: Option<Instant>,
    look_at: Option<Instant>,
}

/// How long a module may hold a new call while it decides where the
/// call goes (`Actions::hold_call`); then the call goes by the node's
/// route.
pub const HOLD_LIMIT: Duration = Duration::from_secs(30);

/// The default Timer C (RFC 3261 16.6 step 11): how long a callee may ring
/// with no final response before we cancel it. The RFC asks a proxy for more
/// than 3 minutes; see `Config::timer_c`.
pub const TIMER_C: Duration = Duration::from_secs(181);

/// How long the caller goes without a provisional response while its
/// callees send more: then the next goes to it, so that a proxy before it
/// keeps its Timer C going (RFC 3261 13.3.1.1).
const TELL_AGAIN: Duration = Duration::from_secs(60);

/// A reliable provisional response to the caller, waiting for its PRACK.
struct Reliable {
    rseq: u32,
    cseq: u32,
    response: Box<[u8]>,
    interval: Duration,
    /// After 64*T1 with no PRACK, the call fails (RFC 3262 3).
    deadline: Instant,
    /// It carried SDP, so no 2xx may go before its PRACK.
    sdp: bool,
}

/// A response to the caller held until a PRACK.
struct Held {
    code: u16,
    reason: Vec<u8>,
    sdp: Option<String>,
}

/// What a client transaction was for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sent {
    Invite,
    /// A session refresh re-INVITE in this dialog (RFC 4028).
    Refresh(DialogId),
    /// A signal passed over to the other leg of a bridge, whose answer
    /// goes back to the sender.
    Pass(u64),
    /// The INVITE of an attempt at a callee by name that was let go for
    /// the next address, and whether it was cancelled.
    Former(bool),
    Other,
}

/// One SIP leg of a call.
struct SipLeg {
    media: SipMedia,
    peer: Flow,
    /// Our From or To tag.
    tag: String,
    /// The caller's INVITE as it arrived, or the INVITE we sent a callee.
    invite: Box<[u8]>,
    invite_tx: Option<TransactionId>,
    dialog: Option<DialogId>,
    /// A final response went to the caller, or a 2xx came from the callee.
    final_done: bool,
    answered: bool,
    /// A provisional response came from the callee, so CANCEL may go.
    provisional: bool,
    /// The call ended this callee before any provisional response came.
    cancel_waiting: bool,
    ended: bool,
    /// A late offer: the caller's INVITE had no SDP, or we sent the callee
    /// none, so the 2xx carries the offer and the ACK the answer.
    late: bool,
    /// A late-offer callee's 2xx, whose ACK waits for the caller's answer.
    pending_ack: Option<DialogId>,
    /// For the caller: the header lines of every response to its INVITE,
    /// with our To tag and its Record-Route, prepared when it arrived.
    head: Box<[u8]>,
    /// The CSeq number of the INVITE.
    cseq: u32,
    /// The caller supports or requires reliable provisional responses
    /// (`100rel`, RFC 3262).
    rel_supported: bool,
    rel_required: bool,
    next_rseq: u32,
    reliable: Option<Reliable>,
    /// Responses to the caller waiting for the PRACK of `reliable`.
    held: std::collections::VecDeque<Held>,
    /// For a callee: what each fork behind it said before the answer, by
    /// its dialog (SR-3, SR-4). Emptied once the leg is answered.
    forks: Vec<Fork>,
    /// For a callee: when Timer C runs out, moved on by each provisional.
    no_answer_at: Option<Instant>,
    /// For a callee dialed at a module's word: the user of its target,
    /// in place of the one the caller dialed.
    user: Option<Box<[u8]>>,
    /// Our Contact toward this leg is a `sips:` URI: the caller's INVITE
    /// asked for it (RFC 3261 12.1.1), or the callee's target is `sips:`
    /// (8.1.1.8).
    sips: bool,
    /// For a callee by name, or with a certificate check of its own.
    aimed: Option<Box<Aimed>>,
}

/// One fork of a callee's INVITE, before the answer: a phone behind a
/// proxy that sent a provisional response with its own To tag.
struct Fork {
    dialog: DialogId,
    /// Its highest RSeq, so repeats are ignored; each fork counts its own
    /// (RFC 3262 3).
    last_rseq: Option<u32>,
    /// Its answer from a provisional response, which its 2xx need not
    /// repeat (RFC 3261 13.2.1).
    answer: Option<Description>,
}

impl CallSlot {
    /// Held by a module, and still waiting for its decision.
    pub(crate) fn waits(&self) -> bool {
        self.held && !self.done && self.call.state() == session::CallState::Routing
    }
}

struct CallSlot {
    call: Call,
    legs: Vec<SipLeg>,
    /// Relay endpoints mapped to this call in `Core::by_endpoint`, removed
    /// with it.
    endpoints: Vec<u64>,
    /// What our INVITE to a callee takes from the caller's.
    dial: Dial,
    /// The modules that follow this call, by their place in
    /// `Core::modules`. Empty, and no allocation, for a call nobody follows.
    followers: Vec<usize>,
    /// The legs whose audio a module's stage hears, each with
    /// the module, by its place in `Core::modules`; a leg once for each
    /// module that listens to it. Empty, and no
    /// allocation, for a call nobody listens to.
    hearers: Vec<(LegId, usize)>,
    /// The leg whose side last ended the call, by hanging up, cancelling
    /// or refusing; `None` when the node did. The last before the call is
    /// over counts, as a call may try another target after a refusal.
    ended_by: Option<LegId>,
    /// A module said the node answers this call itself: where
    /// the call would be routed, it is answered here.
    here: bool,
    /// A module said where this call goes, in place of the node's
    /// route: the targets, all called at once; empty where none of them
    /// can be dialed.
    targets: Option<Vec<Reached>>,
    /// A module holds this call while it decides where it goes
    /// (`Actions::hold_call`): it is not routed until the module says,
    /// or `HOLD_LIMIT` is over.
    held: bool,
    /// When a hold ends, if the module has not decided by then.
    hold_until: Option<Instant>,
    /// Every callee of the call is gone before an answer, the last with
    /// this cause: a module may try another target, and if none is
    /// tried the call ends with it.
    failed: Option<Cause>,
    /// Not answered and not over yet: counted in `Core::setup`.
    in_setup: bool,
    /// When the last provisional response went to the caller, and whether
    /// one with early media did.
    told: Option<Instant>,
    told_early: bool,
    /// The call is over. Its slot stays only while a callee's INVITE still
    /// waits for a final response (`release_if_done`).
    done: bool,
}

/// Taken from the caller's INVITE when it arrives, so it is not parsed again.
struct Dial {
    /// The dialed user.
    user: Box<[u8]>,
    /// The caller's From URI.
    from: Box<[u8]>,
    max_forwards: u8,
}

/// One signaling core.
pub struct Core<T: Transport> {
    config: Config,
    transport: T,
    limits: Limits,
    transactions: Transactions<Flow>,
    dialogs: Dialogs<Flow>,
    idents: Idents,
    wheel: Wheel<Due>,
    calls: Map<u64, CallSlot>,
    next_call: u64,
    server_tx: Map<TransactionId, (u64, LegId)>,
    client_tx: Map<TransactionId, (u64, LegId, Sent)>,
    by_dialog: Map<DialogId, (u64, LegId)>,
    by_endpoint: Map<u64, u64>,
    /// Dialogs to end with BYE once our 2xx is acknowledged, or its
    /// retransmissions run out (RFC 3261 15).
    bye_after_ack: Map<DialogId, ()>,
    /// Our client transactions on streams, by the peer they went to, so a
    /// transport failure reaches them at once (`transport_failed`). The
    /// peer's address is chosen by peers, so the default hasher.
    on_stream: HashMap<(Protocol, SocketAddr), Map<TransactionId, ()>>,
    stream_peer: Map<TransactionId, (Protocol, SocketAddr)>,
    /// The modules that consume signals, in the order they are asked, and
    /// which of them want which kind.
    modules: Vec<Box<dyn signal::Module>>,
    table: signal::Table,
    /// Signals whose sender waits for an answer, by signal and by the
    /// sender's transaction.
    waiting: Map<u64, signals::Waiting>,
    waiting_by_tx: Map<TransactionId, u64>,
    next_signal: u64,
    tx_actions: Vec<TxAction>,
    dialog_actions: Vec<DialogAction>,
    stats: Stats,
    now: Instant,
    /// Where the message being handled came from. Every response is built
    /// while its request is handled, and says this address in its top Via
    /// (`Core::response_to`), and goes back on this flow.
    source: Flow,
    /// Calls in setup, for `Admission::max_setup`.
    setup: usize,
    /// The kernel's drop count as last reported, which wraps at 2^32.
    last_drops: Option<u32>,
    /// Busy until then, after the drop count rose (`Hold::For`).
    drops_until: Option<Instant>,
    /// The drop count rose, and the socket has not been read empty since
    /// (`Hold::CaughtUp`).
    behind: bool,
    /// Whether the last new call or OPTIONS found the core busy.
    was_busy: bool,
    /// Stateless error answers that may still go now, and when that was
    /// last counted.
    error_budget: f64,
    error_budget_at: Instant,
    /// Our `host:port` and Contact toward IPv4 and IPv6 peers, over UDP,
    /// TCP and TLS, and over TLS as a `sips:` URI, built once rather than
    /// for every message. The Contact is in angle brackets, so that its
    /// parameters are the URI's (RFC 3261 20.10).
    ours: [[(Rc<str>, Rc<str>); 4]; 2],
    /// With other cores beside it: how to find a message's owner, and the
    /// messages handed on to others since `forwarded` was last drained.
    steering: Option<Steering>,
    forwarded: Vec<(u8, Forward)>,
    /// The node is stopping: new calls are refused as by a busy
    /// core, and the calls in progress go on.
    draining: bool,
    /// Callees by name waiting for DNS, and the news of the node's names
    /// last seen (`names::Names::news`).
    locating: Vec<(u64, LegId)>,
    names_seen: u64,
    /// With names in looked up: incoming dialogs waiting for DNS, the
    /// requests whose Via names a host, and the responses kept for them.
    naming: Vec<Naming>,
    via_named: Map<TransactionId, sip_dns::Target>,
    replies: std::collections::VecDeque<Kept>,
    /// The node's trunks as last taken, and the version of the file they
    /// came from (`trunks_changed`); the registrations this core holds,
    /// its REGISTERs in flight, the registrars by name that wait for DNS,
    /// and whether a drain has taken the registrations back.
    trunks: std::sync::Arc<trunks::Trunks>,
    trunks_seen: u64,
    registrations: Map<u64, trunks::Registration>,
    next_registration: u64,
    register_tx: Map<TransactionId, u64>,
    registrars_waiting: Vec<u64>,
    trunks_taken_back: bool,
}

impl<T: Transport> Core<T> {
    pub fn new(config: Config, transport: T, now: Instant) -> Self {
        Self::with_modules(config, transport, now, signals::none())
    }

    /// A core with modules that consume signals, in the order they are
    /// asked (`signal::Module`).
    pub fn with_modules(
        config: Config,
        transport: T,
        now: Instant,
        modules: Vec<Box<dyn signal::Module>>,
    ) -> Self {
        let ours = [Family::V4, Family::V6].map(|family| {
            let ip = match family {
                Family::V4 => config.advertise_v4,
                Family::V6 => config.advertise_v6,
            }
            .or(config.advertise_v4)
            .or(config.advertise_v6)
            .unwrap_or(IpAddr::from([127, 0, 0, 1]));
            [
                (Protocol::Udp, false),
                (Protocol::Tcp, false),
                (Protocol::Tls, false),
                (Protocol::Tls, true),
            ]
            .map(|(protocol, sips)| {
                let port = match protocol {
                    Protocol::Udp => config.port,
                    Protocol::Tcp => config.tcp_port,
                    Protocol::Tls => config.tls_port,
                };
                let host = display_address(SocketAddr::new(ip, port));
                // A `sips:` URI says TLS itself, with no transport
                // (RFC 5630 5.1.1).
                let contact = if sips {
                    format!("<sips:telesto@{host}>")
                } else {
                    format!("<sip:telesto@{host}{}>", protocol.uri_parameter())
                };
                (Rc::from(host), Rc::from(contact))
            })
        });
        Self {
            ours,
            transactions: Transactions::new(config.timers),
            dialogs: match config.session_timers {
                Some(session) => Dialogs::with_session_timers(config.timers, session),
                None => Dialogs::new(config.timers),
            },
            idents: Idents::new(config.core),
            config,
            transport,
            limits: Limits::default(),
            wheel: Wheel::default(),
            calls: Map::default(),
            next_call: 1,
            server_tx: Map::default(),
            client_tx: Map::default(),
            by_dialog: Map::default(),
            by_endpoint: Map::default(),
            bye_after_ack: Map::default(),
            on_stream: HashMap::new(),
            stream_peer: Map::default(),
            table: signal::Table::new(&modules),
            modules,
            waiting: Map::default(),
            waiting_by_tx: Map::default(),
            next_signal: 1,
            tx_actions: Vec::new(),
            dialog_actions: Vec::new(),
            stats: Stats::default(),
            now,
            source: Flow::udp(SocketAddr::from(([0, 0, 0, 0], 0))),
            setup: 0,
            last_drops: None,
            drops_until: None,
            behind: false,
            was_busy: false,
            error_budget: ERROR_REPLIES_PER_SECOND,
            error_budget_at: now,
            steering: None,
            forwarded: Vec::new(),
            draining: false,
            locating: Vec::new(),
            names_seen: 0,
            naming: Vec::new(),
            via_named: Map::default(),
            replies: std::collections::VecDeque::new(),
            trunks: Default::default(),
            trunks_seen: 0,
            registrations: Map::default(),
            next_registration: 1,
            register_tx: Map::default(),
            registrars_waiting: Vec::new(),
            trunks_taken_back: false,
        }
    }

    /// Puts this core beside others: a message another core owns is
    /// not handled here but handed on, to be taken with `forwarded`.
    pub fn steer(&mut self, steering: Steering) {
        self.steering = (steering.cores() > 1).then_some(steering);
    }

    /// The messages handed on since the last call, each with its owner.
    pub fn forwarded(&mut self) -> std::vec::Drain<'_, (u8, Forward)> {
        self.forwarded.drain(..)
    }

    /// Handles a message another core handed on: it is ours, whatever the
    /// steering says.
    pub fn receive_forwarded<M: Media>(&mut self, forward: &Forward, now: Instant, media: &mut M) {
        self.now = now;
        self.source = forward.flow;
        let parsed = match forward.flow.protocol {
            Protocol::Udp => parse_datagram(&forward.bytes, &self.limits).ok(),
            Protocol::Tcp | Protocol::Tls => match parse_stream(&forward.bytes, &self.limits) {
                Ok(StreamItem::Message { message, .. }) => Some(message),
                _ => None,
            },
        };
        if let Some(message) = parsed {
            self.handle(&message, forward.flow, media);
        }
    }

    /// Hands `bytes`, parsed as `message`, to its owner if that is another
    /// core. Whether it did.
    fn handed_on(&mut self, message: &Message<'_>, bytes: &[u8], flow: Flow) -> bool {
        let Some(steering) = &self.steering else {
            return false;
        };
        let owner = steering.owner(message, self.config.core);
        if owner == self.config.core {
            return false;
        }
        self.stats.forwarded += 1;
        self.forwarded.push((
            owner,
            Forward {
                bytes: bytes.to_vec(),
                flow,
            },
        ));
        true
    }

    /// The kernel's count of datagrams it dropped on the core's socket, as
    /// read with a batch. A count that rose makes the core busy for
    /// `Admission::drops_hold`.
    pub fn receive_drops(&mut self, count: u32, now: Instant) {
        let rose = count.wrapping_sub(self.last_drops.unwrap_or(count));
        self.last_drops = Some(count);
        if rose > 0 {
            self.stats.receive_drops += u64::from(rose);
            match self.config.admission.drops_hold {
                Hold::CaughtUp => self.behind = true,
                Hold::For(hold) => self.drops_until = Some(now + hold),
            }
        }
    }

    /// The core has read its socket empty: it has caught up with what
    /// arrived, which ends a busy time under `Hold::CaughtUp`.
    pub fn caught_up(&mut self) {
        self.behind = false;
    }

    /// Whether the core refuses new calls now (`Admission`), or because it
    /// drains.
    pub fn busy(&self) -> bool {
        self.draining
            || self
                .config
                .admission
                .max_setup
                .is_some_and(|limit| self.setup >= limit)
            || self.behind
            || self.drops_until.is_some_and(|until| self.now < until)
    }

    /// Calls in setup: from their INVITE to their answer or end.
    pub fn in_setup(&self) -> usize {
        self.setup
    }

    /// Starts a drain, as the node stops: from now on new calls and
    /// OPTIONS get 503 with Retry-After, so the proxy in front sends them
    /// elsewhere, and the calls in progress go on until they end, or until
    /// `end_every_call`. There is no way back.
    pub fn drain(&mut self) {
        self.draining = true;
    }

    /// Whether a draining core may stop: it holds no call and no
    /// registration to a trunk not yet taken back, and nothing it sent or
    /// was sent still needs a peer (`Transactions::waiting`), such as our
    /// BYE with no answer yet or our 503 not yet acknowledged. What only
    /// absorbs repeats is not waited for.
    pub fn drained(&self) -> bool {
        self.draining
            && self.calls.is_empty()
            && self.registrations.is_empty()
            && self.bye_after_ack.is_empty()
            && self.transactions.waiting() == 0
    }

    /// The drain's time is up: the node ends every call left, an
    /// answered one with BYE both ways, one in setup with CANCEL to the
    /// callee and 503 with Retry-After to the caller. Each ends with cause
    /// `Shutdown` and is counted in `Stats::calls_cut`.
    pub fn end_every_call<M: Media>(&mut self, media: &mut M) {
        let keys: Vec<u64> = self
            .calls
            .iter()
            .filter(|(_, slot)| !slot.done)
            .map(|(&key, _)| key)
            .collect();
        for key in keys {
            self.stats.calls_cut += 1;
            self.end_call(key, Cause::Shutdown, media);
        }
    }

    /// Answers a new INVITE or OPTIONS with 503 and Retry-After if the core
    /// is busy. Returns whether it did.
    fn refuse_if_busy<M: Media>(
        &mut self,
        id: TransactionId,
        message: &Message<'_>,
        media: &mut M,
    ) -> bool {
        let busy = self.busy();
        if busy && !self.was_busy {
            self.stats.busy_periods += 1;
        }
        self.was_busy = busy;
        if !busy {
            return false;
        }
        let mut writer = self.response_to(message, 503, b"Service Unavailable", None);
        writer.header(
            "Retry-After",
            self.config.admission.retry_after.to_string().as_bytes(),
        );
        let response = writer.finish(b"");
        self.respond(id, 503, &response, media);
        true
    }

    /// The call is answered or over: it is no longer in setup.
    fn setup_over(&mut self, key: u64) {
        if let Some(slot) = self.calls.get_mut(&key) {
            if std::mem::take(&mut slot.in_setup) {
                self.setup -= 1;
            }
        }
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Calls in progress, and ended calls whose callee has yet to give a
    /// final response to our INVITE.
    pub fn calls(&self) -> usize {
        self.calls.len()
    }

    /// Everything the core still holds. Once every call has ended and its
    /// timers have run out, all of it is zero (the chaos test checks this).
    pub fn held(&self) -> Holding {
        Holding {
            calls: self.calls.len(),
            transactions: self.transactions.len(),
            dialogs: self.dialogs.len(),
            maps: self.server_tx.len()
                + self.client_tx.len()
                + self.by_dialog.len()
                + self.by_endpoint.len()
                + self.bye_after_ack.len()
                + self.waiting.len()
                + self.waiting_by_tx.len()
                + self.on_stream.len()
                + self.stream_peer.len()
                + self.locating.len()
                + self.naming.len()
                + self.via_named.len()
                + self.replies.len()
                + self.register_tx.len()
                + self.registrars_waiting.len(),
            timers: self.wheel.len(),
        }
    }

    /// A message to `peer` over `protocol` could not be delivered: a
    /// connection to it would not open, closed with bytes unsent, or none
    /// could be had. Every client transaction of ours on that flow that
    /// has had no response yet fails at once (RFC 3261 17.1.4), instead of
    /// waiting for Timer B or F. A
    /// callee our INVITE did not reach counts as one that answered 503
    /// (16.9): the call goes on as for a far side's overload, and the
    /// caller gets 503 with no Retry-After, so a proxy in front can try
    /// elsewhere.
    pub fn transport_failed<M: Media>(
        &mut self,
        protocol: Protocol,
        peer: SocketAddr,
        now: Instant,
        media: &mut M,
    ) {
        self.now = now;
        let peer = canonical(peer);
        self.replies_failed(protocol, peer);
        let Some(ids) = self.on_stream.get(&(protocol, peer)) else {
            return;
        };
        // Only what no response has come to: a request that was answered,
        // if only with 180, reached the peer, and its further answers may
        // come on another connection (SR-6).
        let ids: Vec<TransactionId> = ids
            .keys()
            .copied()
            .filter(|&id| self.transactions.unanswered(id))
            .collect();
        for id in ids {
            self.stats.transport_failures += 1;
            if let Some(&(key, leg, Sent::Invite)) = self.client_tx.get(&id) {
                let live = self
                    .leg_mut(key, leg)
                    .is_some_and(|sip| !sip.ended && !sip.answered);
                // A callee by name goes on to its next address (RFC 3263
                // 4.3).
                if live && !self.try_next(key, leg, Cause::Overload, media) {
                    if let Some(sip) = self.leg_mut(key, leg) {
                        sip.ended = true;
                    }
                    // The node found it out; the callee said nothing.
                    self.ended_by(key, None);
                    self.call_event(key, leg, Event::Ended(Cause::Overload), media);
                }
            }
            let mut actions = std::mem::take(&mut self.tx_actions);
            self.transactions.transport_failed(id, &mut actions);
            self.tx_done(&mut actions, None, media);
            self.tx_actions = actions;
        }
    }

    /// Notes a client transaction sent on a stream, for `transport_failed`.
    fn track_stream(&mut self, id: TransactionId, flow: Flow) {
        if flow.protocol == Protocol::Udp {
            return;
        }
        let key = (flow.protocol, canonical(flow.peer));
        self.on_stream.entry(key).or_default().insert(id, ());
        self.stream_peer.insert(id, key);
    }

    fn untrack_stream(&mut self, id: TransactionId) {
        let Some(key) = self.stream_peer.remove(&id) else {
            return;
        };
        if let Some(ids) = self.on_stream.get_mut(&key) {
            ids.remove(&id);
            if ids.is_empty() {
                self.on_stream.remove(&key);
            }
        }
    }

    /// Draws this core's tags, branches and Call-IDs from `seed` instead
    /// of the system's random numbers, so a run can be repeated exactly.
    /// For tests and fuzzing only: whoever knows the seed can tell the
    /// values. Call it before the first message.
    pub fn reseed(&mut self, seed: u64) {
        self.idents = Idents::seeded(self.config.core, seed);
    }

    pub fn transport(&mut self) -> &mut T {
        &mut self.transport
    }

    pub fn next_timer(&self) -> Option<Instant> {
        self.wheel.next_due()
    }

    /// Fires every timer due by `now`.
    pub fn timers<M: Media>(&mut self, now: Instant, media: &mut M) {
        self.now = now;
        // A drain takes the registrations to trunks back, once.
        if self.draining && !std::mem::replace(&mut self.trunks_taken_back, true) {
            self.take_back_trunks(media);
        }
        while let Some(due) = self.wheel.pop_due(now) {
            match due {
                Due::Tx(id, timer) => {
                    let mut actions = std::mem::take(&mut self.tx_actions);
                    self.transactions.timer(id, timer, &mut actions);
                    self.tx_done(&mut actions, None, media);
                    self.tx_actions = actions;
                }
                Due::Dialog(id, timer) => {
                    let mut actions = std::mem::take(&mut self.dialog_actions);
                    self.dialogs.timer(id, timer, &mut actions);
                    self.dialog_done(&mut actions, media);
                    self.dialog_actions = actions;
                }
                Due::DialogLater(id, timer, left) => {
                    if self.dialogs.state(id).is_some() {
                        self.set_dialog_timer(id, timer, Duration::from_millis(u64::from(left)));
                    }
                }
                Due::Reliable(key, leg, rseq) => self.reliable_timer(key, leg, rseq, media),
                Due::NoAnswer(key, leg) => self.no_answer_timer(key, leg, media),
                Due::CancelGiveUp(key, leg) => self.cancel_give_up(key, leg, media),
                Due::SignalGiveUp(signal) => self.signal_give_up(signal, media),
                Due::Held(key) => self.hold_over(key, media),
                Due::Callee(key, leg, limit, attempt) => {
                    self.callee_limit(key, leg, limit, attempt, media)
                }
                Due::Locate(key, leg) => {
                    if let Some(located) = self.located_mut(key, leg) {
                        if located.look_at.is_some_and(|at| at <= now) {
                            located.look_at = None;
                        }
                    }
                    self.look_again(key, leg, media);
                }
                Due::FormerGiveUp(id) => self.former_give_up(id, media),
                Due::Register(id, generation) => self.registration_due(id, generation, media),
            }
        }
        self.poll_modules(media);
    }

    /// The relay reports no media on an endpoint. It
    /// ends an answered call that is not on hold: on hold, silence
    /// is what is asked for, and BYE and the session timer still end the
    /// call. A call still in setup has no media to miss:
    /// a caller sends none before the answer, and Timer C bounds the
    /// ringing. The relay reports again after each further timeout of
    /// silence, so a leg silent since before the answer is seen then.
    pub fn media_timeout<M: Media>(&mut self, endpoint: u64, media: &mut M) {
        let Some(&key) = self.by_endpoint.get(&endpoint) else {
            return;
        };
        let answered = self.calls.get(&key).is_some_and(|slot| {
            slot.call.state() == session::CallState::Active && !slot.call.held()
        });
        if answered {
            self.end_call(key, Cause::MediaTimeout, media);
        }
    }

    /// The relay reports a key pressed and released on an endpoint's
    /// remote side, as RTP events: the same key press as one that
    /// comes in a SIP INFO. `event` is the DTMF event's number.
    pub fn key_from_media<M: Media>(
        &mut self,
        endpoint: u64,
        event: u8,
        held_ms: u32,
        media: &mut M,
    ) {
        let Some(&key) = self.by_endpoint.get(&endpoint) else {
            return;
        };
        let Some(slot) = self.calls.get(&key) else {
            return;
        };
        let leg = (0..slot.legs.len()).find(|&leg| {
            slot.call
                .endpoints(leg)
                .iter()
                .any(|known| known.id == endpoint)
        });
        if let (Some(leg), Some(key_name)) = (leg, signal::Key::of_event(event)) {
            let pressed = signal::Key {
                key: key_name,
                held_ms,
            };
            self.key_from_events(key, leg, pressed, media);
        }
    }

    /// A stage of the listening tap on an endpoint reports something it
    /// heard from the endpoint's remote side: `report` is the
    /// stage's own, and goes to the module that gave the stage, which
    /// `stage` names by its place.
    pub fn heard_from_media<M: Media>(
        &mut self,
        endpoint: u64,
        stage: u32,
        report: &[u8],
        media: &mut M,
    ) {
        let Some(&key) = self.by_endpoint.get(&endpoint) else {
            return;
        };
        let Some(slot) = self.calls.get(&key) else {
            return;
        };
        let leg = (0..slot.legs.len()).find(|&leg| {
            slot.call
                .endpoints(leg)
                .iter()
                .any(|known| known.id == endpoint)
        });
        if let Some(leg) = leg {
            self.heard(key, leg, stage as usize, report, media);
        }
    }

    /// Handles one datagram from `from`.
    pub fn receive<M: Media>(
        &mut self,
        bytes: &[u8],
        from: SocketAddr,
        now: Instant,
        media: &mut M,
    ) {
        self.now = now;
        let from = Flow::udp(canonical(from));
        self.source = from;
        let message = match parse_datagram(bytes, &self.limits) {
            Ok(message) => message,
            Err(error) => {
                self.stats.bad_messages += 1;
                return self.answer_refused(bytes, error.reply(Framing::Datagram));
            }
        };
        if !self.handed_on(&message, bytes, from) {
            self.handle(&message, from, media);
        }
    }

    /// Handles what starts `buffer`, the bytes read so far on a stream
    /// from `from`: a message, a keepalive, or nothing yet. The transport
    /// removes the bytes taken and calls again with the rest.
    pub fn receive_stream<M: Media>(
        &mut self,
        buffer: &[u8],
        from: Flow,
        now: Instant,
        media: &mut M,
    ) -> Taken {
        self.now = now;
        let from = Flow {
            peer: canonical(from.peer),
            ..from
        };
        self.source = from;
        match parse_stream(buffer, &self.limits) {
            Ok(StreamItem::Message { message, consumed }) => {
                if !self.handed_on(&message, &buffer[..consumed], from) {
                    self.handle(&message, from, media);
                }
                Taken::Bytes(consumed)
            }
            // RFC 5626 4.4.1: a double CRLF is answered with one.
            Ok(StreamItem::KeepAlivePing { consumed }) => {
                self.transport.send(b"\r\n", from);
                Taken::Bytes(consumed)
            }
            Ok(StreamItem::KeepAlivePong { consumed }) => Taken::Bytes(consumed),
            Ok(StreamItem::Incomplete) => Taken::Incomplete,
            Ok(StreamItem::Refused { error, consumed }) => {
                self.stats.bad_messages += 1;
                self.answer_refused(&buffer[..consumed], error.reply(Framing::Stream));
                Taken::Bytes(consumed)
            }
            Err(error) => {
                // Answered if it can be, but the stream cannot go on, as
                // where the next message starts is not known.
                self.stats.bad_messages += 1;
                self.answer_refused(buffer, error.reply(Framing::Stream));
                Taken::Close
            }
        }
    }

    /// Handles one parsed message from `from`.
    fn handle<M: Media>(&mut self, message: &Message<'_>, from: Flow, media: &mut M) {
        // A request's answers go back on its connection, and where its Via
        // says once that has closed.
        let from = if message.is_request() {
            reply_flow(message, from)
        } else {
            from
        };
        let mut tx = std::mem::take(&mut self.tx_actions);
        match message.start_line {
            StartLine::Request { method, .. } if method == b"ACK" => {
                if self
                    .transactions
                    .receive_request(message, from, from.reliability(), &mut tx)
                    == RequestOutcome::ToDialog
                {
                    let mut actions = std::mem::take(&mut self.dialog_actions);
                    let outcome = self.dialogs.receive_request(message, &mut actions);
                    self.dialog_done(&mut actions, media);
                    self.dialog_actions = actions;
                    if let DialogRequest::Deliver(dialog) = outcome {
                        if self.bye_after_ack.remove(&dialog).is_some() {
                            self.bye_in(dialog, media);
                        } else {
                            self.ack_received(dialog, message.body, media);
                        }
                    }
                }
                self.tx_done(&mut tx, None, media);
            }
            StartLine::Request { .. } => {
                let outcome =
                    self.transactions
                        .receive_request(message, from, from.reliability(), &mut tx);
                self.tx_done(&mut tx, None, media);
                match outcome {
                    RequestOutcome::New(id) => {
                        self.note_via(id, message, from);
                        self.new_request(id, message, from, media)
                    }
                    // Here already by another path (SR-12).
                    RequestOutcome::Merged(id) => {
                        self.call_refused(message, 482, media);
                        self.reply(id, message, 482, b"Loop Detected", media);
                    }
                    // RFC 2543 matching is not built (A-6): refused, not
                    // left to time out (RFC 4475 3.4.1).
                    RequestOutcome::NotRfc3261 => {
                        if let StartLine::Request {
                            method: b"INVITE", ..
                        } = message.start_line
                        {
                            if message.to_tag.is_none() {
                                self.call_refused(message, 400, media);
                            }
                        }
                        if self.may_answer_error() {
                            let response = self
                                .response_to(message, 400, b"Bad Request", None)
                                .finish(b"");
                            self.transport.send(&response, from);
                        }
                    }
                    _ => {}
                }
            }
            StartLine::Response { .. } => {
                let outcome = self.transactions.receive_response(message, &mut tx);
                self.tx_done(&mut tx, Some(message), media);
                match outcome {
                    ResponseOutcome::Deliver(id) => self.response(id, message, from, media),
                    // A repeated 2xx to an INVITE whose transaction is gone.
                    ResponseOutcome::NoMatch => self.stray_response(message, from, media),
                    ResponseOutcome::Absorbed => {}
                }
            }
        }
        self.tx_actions = tx;
    }

    /// Answers a request the parser refused, statelessly, if the rate
    /// limit allows.
    fn answer_refused(&mut self, bytes: &[u8], reply: Reply) {
        let (code, reason): (u16, &[u8]) = match reply {
            Reply::BadRequest => (400, b"Bad Request"),
            Reply::VersionNotSupported => (505, b"Version Not Supported"),
            Reply::MessageTooLarge => (513, b"Message Too Large"),
            _ => return,
        };
        if !self.may_answer_error() {
            return;
        }
        let head = &bytes[..bytes.len().min(self.limits.max_datagram)];
        let tag = self.idents.token();
        if let Some(response) = error_response(head, code, reason, tag.as_bytes()) {
            self.transport.send(&response, self.source);
        }
    }

    /// Takes one stateless error answer from the budget, which refills at
    /// `ERROR_REPLIES_PER_SECOND`, up to as many.
    fn may_answer_error(&mut self) -> bool {
        let elapsed = self.now.saturating_duration_since(self.error_budget_at);
        self.error_budget_at = self.now;
        self.error_budget = (self.error_budget + elapsed.as_secs_f64() * ERROR_REPLIES_PER_SECOND)
            .min(ERROR_REPLIES_PER_SECOND);
        if self.error_budget < 1.0 {
            self.stats.error_replies_limited += 1;
            return false;
        }
        self.error_budget -= 1.0;
        self.stats.error_replies += 1;
        true
    }

    // ---- Requests ----

    fn new_request<M: Media>(
        &mut self,
        id: TransactionId,
        message: &Message<'_>,
        from: Flow,
        media: &mut M,
    ) {
        let StartLine::Request { method, uri } = message.start_line else {
            return;
        };
        // What a request must meet before it is looked at, in the order of
        // RFC 3261 8.2: a method we do not handle gets 501 below; then the
        // Request-URI's scheme, then what it requires. CANCEL and ACK are
        // never refused for these.
        if handles(method) && method != b"CANCEL" {
            let new_call = method == b"INVITE" && message.to_tag.is_none();
            // A `sips:` URI that came without TLS would rather fail than go
            // on so (RFC 5630 4), and may not be tried again as `sip:`
            // (5.1.1).
            let unsafe_sips = has_scheme(uri, b"sips") && from.protocol != Protocol::Tls;
            if message.to_tag.is_none() && (!usable_scheme(uri) || unsafe_sips) {
                if new_call {
                    self.call_refused(message, 416, media);
                }
                return self.reply(id, message, 416, b"Unsupported URI Scheme", media);
            }
            // A `sips:` request whose Contact is not `sips:` uses the URIs
            // inconsistently: 400 (RFC 5630 5.1.2). Where the Contact
            // becomes where our requests go: a new call, a re-INVITE, an
            // UPDATE.
            if has_scheme(uri, b"sips")
                && matches!(method, b"INVITE" | b"UPDATE")
                && message
                    .header_values(HeaderId::Contact)
                    .next()
                    .and_then(uri_of)
                    .is_some_and(|contact| !has_scheme(contact, b"sips"))
            {
                if new_call {
                    self.call_refused(message, 400, media);
                }
                return self.reply(id, message, 400, b"Bad Request", media);
            }
            let unsupported = unsupported_requires(message);
            if !unsupported.is_empty() {
                let mut writer = self.response_to(message, 420, b"Bad Extension", None);
                writer.header("Unsupported", &unsupported);
                let response = writer.finish(b"");
                if new_call {
                    self.call_refused(message, 420, media);
                }
                return self.respond(id, 420, &response, media);
            }
        }
        if message.to_tag.is_some() {
            return self.in_dialog(id, message, method, media);
        }
        match method {
            b"INVITE" => self.new_call(id, message, from, media),
            b"CANCEL" => self.cancel(id, message, media),
            b"OPTIONS" => {
                if !self.refuse_if_busy(id, message, media) {
                    self.reply(id, message, 200, b"OK", media);
                }
            }
            // Both belong to a session, which this request names none of.
            b"BYE" | b"INFO" => {
                self.reply(id, message, 481, b"Call/Transaction Does Not Exist", media)
            }
            b"MESSAGE" => {
                // As important as a new call: a busy core says so.
                if self.refuse_if_busy(id, message, media) {
                    self.stats.messages_refused += 1;
                } else {
                    self.signal_in(id, message, signal::Kind::Message, None, media);
                }
            }
            _ => self.not_implemented(id, message, media),
        }
    }

    fn new_call<M: Media>(
        &mut self,
        id: TransactionId,
        message: &Message<'_>,
        from: Flow,
        media: &mut M,
    ) {
        // A new call is the one request we pass on: at its last hop it goes
        // no further (RFC 3261 16.3). Every other request ends here and is
        // handled, a BYE at its last hop too.
        if message.max_forwards == Some(0) {
            self.call_refused(message, 483, media);
            return self.reply(id, message, 483, b"Too Many Hops", media);
        }
        if self.refuse_if_busy(id, message, media) {
            self.stats.calls_refused += 1;
            self.call_refused(message, 503, media);
            return;
        }
        // A body we cannot read, or an answer the caller could not read
        // (RFC 3261 8.2.3 and 21.4.7; RFC 4475 3.3.6 and 3.3.15).
        if !message.body.is_empty() && !is_sdp(message) {
            let mut writer = self.response_to(message, 415, b"Unsupported Media Type", None);
            writer.header("Accept", b"application/sdp");
            let response = writer.finish(b"");
            self.call_refused(message, 415, media);
            return self.respond(id, 415, &response, media);
        }
        if !accepts_sdp(message) {
            self.call_refused(message, 406, media);
            return self.reply(id, message, 406, b"Not Acceptable", media);
        }
        // A dialed user our INVITE could not carry as it is (TF-20).
        if let StartLine::Request { uri, .. } = message.start_line {
            if !plain_user(user_of(uri)) {
                self.call_refused(message, 400, media);
                return self.reply(id, message, 400, b"Bad Request-URI User", media);
            }
        }
        // A session interval below our minimum gets 422 before any work
        // (RFC 4028 section 9).
        if let Some(min_se) = self
            .config
            .session_timers
            .map(|config| config.min_se.max(sip_dialog::ABSOLUTE_MIN_SE))
        {
            let asked = message
                .header(HeaderId::SessionExpires)
                .and_then(|header| leading_number(header.value));
            if asked.is_some_and(|asked| asked < min_se) {
                let mut writer =
                    self.response_to(message, 422, b"Session Interval Too Small", None);
                writer.header("Min-SE", min_se.to_string().as_bytes());
                let response = writer.finish(b"");
                self.call_refused(message, 422, media);
                return self.respond(id, 422, &response, media);
            }
        }
        self.reply(id, message, 100, b"Trying", media);
        // The core in the low byte, as in a leg or connection ID, so a call
        // is known across the node.
        let key = (self.next_call << 8) | u64::from(self.config.core);
        self.next_call += 1;
        let mut sip = SipMedia::new(random_u64());
        // No SDP is a late offer. SDP we cannot read is an offer with
        // nothing usable, which the call refuses.
        let late = message.body.is_empty();
        let offer = (!late).then(|| sip.read_offer(message.body).unwrap_or_default());
        let tag = self.idents.token();
        // Our Contact is `sips:` where the Request-URI is, or the top
        // Record-Route, or with none the caller's Contact (RFC 3261
        // 12.1.1). The dialog is secure where the Request-URI is `sips:`
        // and came over TLS, as any that is taken did (`new_request`).
        let sips_uri = matches!(
            message.start_line,
            StartLine::Request { uri, .. } if has_scheme(uri, b"sips")
        );
        let first = |id| message.header_values(id).next().and_then(uri_of);
        let sips = sips_uri
            || match first(HeaderId::RecordRoute) {
                Some(route) => has_scheme(route, b"sips"),
                None => first(HeaderId::Contact).is_some_and(|uri| has_scheme(uri, b"sips")),
            };
        // The UAS dialog starts now, so later responses need no parsing.
        let contact = self.contact(from, sips);
        let (flow, named) = dialog_target(message, from, self.names_in());
        let dialog = match self.dialogs.uas_create(
            message,
            tag.as_bytes(),
            contact.as_bytes(),
            flow,
            sips_uri && from.protocol == Protocol::Tls,
        ) {
            Ok(dialog) => dialog,
            Err(sip_dialog::CreateError::SessionTooSmall(min_se)) => {
                let mut writer =
                    self.response_to(message, 422, b"Session Interval Too Small", None);
                writer.header("Min-SE", min_se.to_string().as_bytes());
                let response = writer.finish(b"");
                self.call_refused(message, 422, media);
                return self.respond(id, 422, &response, media);
            }
            // No usable Contact, or a dialog that is here already.
            Err(_) => {
                self.call_refused(message, 400, media);
                return self.reply(id, message, 400, b"Bad Request", media);
            }
        };
        let mut head = self.response_to(message, 100, b"", Some(tag.as_bytes()));
        head.copy(message, HeaderId::RecordRoute);
        let dial = Dial {
            user: match message.start_line {
                StartLine::Request { uri, .. } => user_of(uri).into(),
                StartLine::Response { .. } => Box::default(),
            },
            // Only a URI our INVITE can carry as it is (TF-20).
            from: message
                .header(HeaderId::From)
                .and_then(|from| uri_of(from.value))
                .filter(|uri| plain_uri(uri))
                .unwrap_or(b"sip:anonymous@anonymous.invalid")
                .into(),
            // Never raised again, so a loop runs down to 0 and ends in 483 at
            // whichever hop sees the 0 (RFC 3261 16.6 step 3).
            max_forwards: message.max_forwards.unwrap_or(70).saturating_sub(1),
        };
        let mut call = Call::new();
        let leg = call.add_leg(Role::Caller);
        call.set_family(leg, Family::of(from.peer.ip()));
        let mut sip_leg = SipLeg::new(sip, from, tag, Box::default(), Some(id));
        sip_leg.sips = sips;
        sip_leg.late = late;
        sip_leg.dialog = Some(dialog);
        if let Some(target) = named {
            // Over TLS, a new connection to it must show the name, as one
            // to a callee by name must.
            if from.protocol == Protocol::Tls {
                let check = self.config.calling.options.tls;
                sip_leg.aimed = aimed(expect_of(check, None, Some(target.host.as_str())), None);
            }
            self.name_dialog(dialog, target);
        }
        sip_leg.head = head.headers().into();
        sip_leg.cseq = message.cseq.number;
        self.by_dialog.insert(dialog, (key, leg));
        // One pass over the headers for both Require and Supported.
        for header in message.headers() {
            if matches!(header.id, HeaderId::Require | HeaderId::Supported)
                && sip_message::list_values(header.value)
                    .any(|value| value.eq_ignore_ascii_case(b"100rel"))
            {
                if header.id == HeaderId::Require {
                    sip_leg.rel_required = true;
                }
                sip_leg.rel_supported = true;
            }
        }
        self.calls.insert(
            key,
            CallSlot {
                call,
                legs: vec![sip_leg],
                endpoints: Vec::new(),
                dial,
                followers: Vec::new(),
                hearers: Vec::new(),
                ended_by: None,
                here: false,
                targets: None,
                held: false,
                hold_until: None,
                failed: None,
                in_setup: true,
                told: None,
                told_early: false,
                done: false,
            },
        );
        self.setup += 1;
        // Counted once it is a call, as its call event is.
        self.stats.calls_started += 1;
        self.server_tx.insert(id, (key, leg));
        // Before anything can end it, so a start always comes before the
        // end.
        self.call_started(key, leg, message, media);
        self.call_event(key, leg, Event::Offer(offer), media);
    }

    fn cancel<M: Media>(&mut self, id: TransactionId, message: &Message<'_>, media: &mut M) {
        let target = self
            .transactions
            .invite_for_cancel(message)
            .and_then(|invite| self.server_tx.get(&invite).copied());
        let Some((key, leg)) = target else {
            return self.reply(id, message, 481, b"Call/Transaction Does Not Exist", media);
        };
        self.reply(id, message, 200, b"OK", media);
        let done = self
            .calls
            .get(&key)
            .is_some_and(|slot| slot.legs[leg].final_done);
        if !done {
            self.final_to_caller(key, leg, 487, b"Request Terminated", None, media);
            self.ended_by(key, Some(leg));
            self.call_event(key, leg, Event::Ended(Cause::Cancelled), media);
        }
    }

    fn in_dialog<M: Media>(
        &mut self,
        id: TransactionId,
        message: &Message<'_>,
        method: &[u8],
        media: &mut M,
    ) {
        let mut actions = std::mem::take(&mut self.dialog_actions);
        let outcome = self.dialogs.receive_request(message, &mut actions);
        // Read the owner first: a BYE ends the dialog, and its Terminated
        // action removes the mapping.
        let owner = match outcome {
            DialogRequest::Deliver(dialog) => self.by_dialog.get(&dialog).copied(),
            _ => None,
        };
        self.dialog_done(&mut actions, media);
        self.dialog_actions = actions;
        let dialog = match outcome {
            DialogRequest::Deliver(dialog) => dialog,
            DialogRequest::Absorbed => return,
            DialogRequest::NoDialog => {
                return self.reply(id, message, 481, b"Call/Transaction Does Not Exist", media)
            }
            DialogRequest::OutOfOrder(_) => {
                return self.reply(id, message, 500, b"Server Internal Error", media)
            }
            DialogRequest::Busy(_) => {
                // The peer may try again after a random 0 to 10 s (RFC 3261
                // 14.2).
                let mut writer = self.response_to(message, 500, b"Server Internal Error", None);
                writer.header("Retry-After", (random_u64() % 11).to_string().as_bytes());
                let response = writer.finish(b"");
                return self.respond(id, 500, &response, media);
            }
            DialogRequest::Glare(_) => {
                return self.reply(id, message, 491, b"Request Pending", media)
            }
            DialogRequest::SessionTooSmall(_, min_se) => {
                // With the shortest interval we take (RFC 4028 section 9).
                let mut writer =
                    self.response_to(message, 422, b"Session Interval Too Small", None);
                writer.header("Min-SE", min_se.to_string().as_bytes());
                let response = writer.finish(b"");
                return self.respond(id, 422, &response, media);
            }
        };
        // A fork the call did not keep: its early dialog lasts 64*T1 after
        // another fork answered (RFC 3261 13.2.2.4), but nothing it sends
        // touches the call. Its BYE ends only its own dialog.
        let lost_fork = owner.is_some_and(|(key, leg)| {
            self.calls
                .get(&key)
                .and_then(|slot| slot.legs.get(leg))
                .and_then(|sip| sip.dialog)
                .is_some_and(|kept| kept != dialog)
        });
        if lost_fork {
            return match method {
                b"BYE" => self.reply(id, message, 200, b"OK", media),
                _ => self.reply(id, message, 481, b"Call/Transaction Does Not Exist", media),
            };
        }
        match method {
            b"BYE" => {
                self.reply(id, message, 200, b"OK", media);
                if let Some((key, leg)) = owner {
                    // A callee whose 2xx never reached us may hang up in
                    // what is still an early dialog here. Our INVITE has no
                    // final response then, and none may ever come.
                    let unanswered_callee = self.calls.get(&key).is_some_and(|slot| {
                        slot.call.role(leg) == Some(Role::Callee)
                            && !slot.legs[leg].answered
                            && !slot.legs[leg].final_done
                    });
                    if let Some(sip) = self.leg_mut(key, leg) {
                        sip.ended = true;
                    }
                    if unanswered_callee {
                        self.cancel_callee(key, leg, media);
                    }
                    // A caller that hangs up in the early dialog: its INVITE
                    // still gets its final response (RFC 3261 15.1.2).
                    let unanswered_caller = self
                        .calls
                        .get(&key)
                        .is_some_and(|slot| slot.call.role(leg) == Some(Role::Caller));
                    if unanswered_caller {
                        self.final_to_caller(key, leg, 487, b"Request Terminated", None, media);
                    }
                    self.ended_by(key, Some(leg));
                    self.call_event(key, leg, Event::Ended(Cause::Normal), media);
                }
            }
            b"INVITE" | b"UPDATE" if method == b"INVITE" || !message.body.is_empty() => {
                let reply =
                    owner.and_then(|(key, leg)| self.reoffer(key, leg, message.body, media));
                let (code, reason, body) = match &reply {
                    Some(sdp) => (200, &b"OK"[..], sdp.as_bytes()),
                    None => (488, &b"Not Acceptable Here"[..], &b""[..]),
                };
                // Ours as the dialog has it: `sips:` where it began so
                // (RFC 5630 5.1.2).
                let contact = self.dialogs.contact(dialog).unwrap_or_default().to_vec();
                let mut writer = self.response_to(message, code, reason, None);
                if code == 200 {
                    writer.header("Contact", &contact);
                    let kind = if method == b"INVITE" {
                        sip_dialog::Refresh::Invite
                    } else {
                        sip_dialog::Refresh::Update
                    };
                    self.dialogs.write_session_answer(dialog, kind, &mut writer);
                    if !body.is_empty() {
                        writer.header("Content-Type", b"application/sdp");
                    }
                }
                let response = writer.finish(body);
                self.respond(id, code, &response, media);
                let mut actions = std::mem::take(&mut self.dialog_actions);
                self.dialogs.responded(
                    dialog,
                    method,
                    message.cseq.number,
                    code,
                    &response,
                    &mut actions,
                );
                self.dialog_done(&mut actions, media);
                self.dialog_actions = actions;
            }
            b"PRACK" => {
                let acked = owner.is_some_and(|(key, leg)| self.prack(key, leg, message));
                let (code, reason) = if acked {
                    (200, &b"OK"[..])
                } else {
                    (481, &b"Call/Transaction Does Not Exist"[..])
                };
                let response = self.response_to(message, code, reason, None).finish(b"");
                self.respond(id, code, &response, media);
                if let Some((key, leg)) = owner.filter(|_| acked) {
                    self.release_held(key, leg, media);
                }
            }
            b"INFO" => self.signal_in(id, message, signal::Kind::Info, owner, media),
            b"MESSAGE" => self.signal_in(id, message, signal::Kind::Message, owner, media),
            // Any other method the core does not handle.
            _ if !matches!(method, b"UPDATE" | b"OPTIONS") => {
                self.not_implemented(id, message, media)
            }
            // An UPDATE with no offer refreshes the session; OPTIONS asks
            // what we can do.
            _ => {
                let mut writer = self.response_to(message, 200, b"OK", None);
                if method == b"OPTIONS" {
                    writer.header("Allow", ALLOW);
                }
                if method == b"UPDATE" {
                    self.dialogs.write_session_answer(
                        dialog,
                        sip_dialog::Refresh::Update,
                        &mut writer,
                    );
                }
                let response = writer.finish(b"");
                self.respond(id, 200, &response, media);
                let mut actions = std::mem::take(&mut self.dialog_actions);
                self.dialogs.responded(
                    dialog,
                    method,
                    message.cseq.number,
                    200,
                    &response,
                    &mut actions,
                );
                self.dialog_done(&mut actions, media);
                self.dialog_actions = actions;
            }
        }
    }

    /// The ACK for our 2xx. After a late offer it carries the caller's
    /// answer (RFC 3264 and RFC 3261 13.2.1); without one the call ends.
    fn ack_received<M: Media>(&mut self, dialog: DialogId, body: &[u8], media: &mut M) {
        let Some(&(key, leg)) = self.by_dialog.get(&dialog) else {
            return;
        };
        let Some(sip) = self.leg_mut(key, leg) else {
            return;
        };
        if !sip.late {
            return;
        }
        sip.late = false;
        match sip.media.read_answer(body) {
            Ok(answer) => self.call_event(key, leg, Event::Answered(answer), media),
            Err(cause) => self.end_call(key, cause, media),
        }
    }

    /// Sends a late-offer callee the ACK it waits for, with our answer if
    /// there is one.
    fn send_late_ack<M: Media>(&mut self, key: u64, leg: LegId, sdp: Option<&str>, media: &mut M) {
        let Some(dialog) = self
            .leg_mut(key, leg)
            .and_then(|sip| sip.pending_ack.take())
        else {
            return;
        };
        let Some(flow) = self.dialogs.flow(dialog) else {
            return;
        };
        let via = format!(
            "SIP/2.0/{} {};branch={};rport",
            flow.protocol.via(),
            self.host_port(flow),
            self.idents.branch()
        );
        let extra: &[(&str, &[u8])] = if sdp.is_some() {
            &[("Content-Type", b"application/sdp")]
        } else {
            &[]
        };
        let mut actions = Vec::new();
        if let Ok(ack) = self.dialogs.ack(
            dialog,
            via.as_bytes(),
            extra,
            sdp.unwrap_or("").as_bytes(),
            &mut actions,
        ) {
            let ack = ack.to_vec();
            self.send_to(&ack, flow, Some((key, leg)));
        }
        self.dialog_done(&mut actions, media);
    }

    // ---- Responses ----

    fn response<M: Media>(
        &mut self,
        id: TransactionId,
        message: &Message<'_>,
        from: Flow,
        media: &mut M,
    ) {
        if self.register_tx.contains_key(&id) {
            return self.register_response(id, message, media);
        }
        let (key, leg) = match self.client_tx.get(&id) {
            Some(&(key, leg, Sent::Invite)) => (key, leg),
            Some(&(_, _, Sent::Refresh(_))) => {
                // The dialog layer acknowledges a 2xx, waits after 491, retries
                // after 422, and ends the dialog on 408 or 481.
                let mut actions = std::mem::take(&mut self.dialog_actions);
                let contact = self.contact(from, false);
                let outcome = self.dialogs.receive_response(
                    message,
                    contact.as_bytes(),
                    from,
                    false,
                    &mut actions,
                );
                self.dialog_done(&mut actions, media);
                self.dialog_actions = actions;
                // The call ended while the refresh was out, so its 2xx made
                // a new dialog that no call owns.
                if let DialogResponse::Deliver(dialog) = outcome {
                    if !self.by_dialog.contains_key(&dialog) {
                        self.bye_in(dialog, media);
                    }
                }
                return;
            }
            Some(&(_, _, Sent::Pass(signal))) => {
                return self.far_side_answered(signal, message, media);
            }
            Some(&(key, leg, Sent::Former(cancelled))) => {
                return self.former_response(id, key, leg, cancelled, message, from, media);
            }
            _ => return,
        };
        let StartLine::Response { code, .. } = message.start_line else {
            return;
        };
        if code == 100 {
            // A provisional response too: CANCEL may go after it (RFC 3261
            // 9.1), and one already waiting goes now. It does not move
            // Timer C on, which only a provisional above 100 does (16.7).
            let waiting = self.leg_mut(key, leg).is_some_and(|sip| {
                sip.provisional = true;
                std::mem::take(&mut sip.cancel_waiting)
            });
            if waiting {
                self.send_cancel(key, leg, media);
            }
            return;
        }
        let mut actions = std::mem::take(&mut self.dialog_actions);
        // A `sips:` target's dialog is secure: our INVITE went over TLS
        // with a `sips:` Request-URI (RFC 3261 12.1.2).
        let sips = self
            .calls
            .get(&key)
            .and_then(|slot| slot.legs.get(leg))
            .is_some_and(|sip| sip.sips);
        let contact = self.contact(from, sips);
        let outcome =
            self.dialogs
                .receive_response(message, contact.as_bytes(), from, sips, &mut actions);
        // One fork too many of this INVITE (SR-10): dropped.
        if outcome == DialogResponse::TooManyForks {
            self.dialog_done(&mut actions, media);
            self.dialog_actions = actions;
            return;
        }
        // The fork that sent it: the dialog its To tag names.
        let fork = match outcome {
            DialogResponse::Deliver(dialog) => Some(dialog),
            _ => None,
        };
        let is_2xx = (200..300).contains(&code);
        // A 2xx that made no dialog, as one without a To tag (RFC 3261
        // 8.2.6.2): nothing could reach the callee in it, so it is no answer.
        if is_2xx && !matches!(outcome, DialogResponse::Deliver(_)) {
            self.dialog_done(&mut actions, media);
            self.dialog_actions = actions;
            return;
        }
        if let DialogResponse::Deliver(dialog) = outcome {
            // The call takes one answer: the first 2xx, while the leg still
            // wants one. Any other 2xx that makes a dialog is one the call
            // cannot use: another fork that answered too, an answer that
            // came as we cancelled, or a repeat after we ended its dialog,
            // which the dialog layer builds anew. Each is acknowledged, so
            // the callee stops resending, and ended with BYE in its own
            // dialog (RFC 3261 13.2.2.4).
            let wanted = !is_2xx
                || self
                    .calls
                    .get(&key)
                    .is_some_and(|slot| !slot.legs[leg].ended && !slot.legs[leg].answered);
            if !wanted {
                if let Some(sip) = self.leg_mut(key, leg) {
                    // Our INVITE has its final response.
                    sip.answered = true;
                    sip.final_done = true;
                }
                self.dialog_done(&mut actions, media);
                self.dialog_actions = actions;
                // A late-offer callee's ACK was held back for our answer.
                self.send_late_ack(key, leg, None, media);
                self.bye_in(dialog, media);
                self.release_if_done(key);
                return;
            }
            self.by_dialog.insert(dialog, (key, leg));
            if let Some(sip) = self.leg_mut(key, leg) {
                if is_2xx {
                    // The fork that answered, whichever rang first.
                    sip.dialog = Some(dialog);
                } else if code > 100 {
                    sip.dialog.get_or_insert(dialog);
                }
            }
        }
        self.dialog_done(&mut actions, media);
        self.dialog_actions = actions;

        let Some(&SipLeg {
            ended,
            cancel_waiting,
            answered,
            ..
        }) = self.leg_mut(key, leg).map(|sip| &*sip)
        else {
            return;
        };
        if ended {
            // The call gave up on this callee already.
            if (101..200).contains(&code) && cancel_waiting {
                if let Some(sip) = self.leg_mut(key, leg) {
                    sip.cancel_waiting = false;
                    sip.provisional = true;
                }
                self.send_cancel(key, leg, media);
            } else if code >= 300 {
                if let Some(sip) = self.leg_mut(key, leg) {
                    sip.final_done = true;
                }
            }
            self.release_if_done(key);
            return;
        }
        match code {
            101..=199 => {
                // A reliable provisional response gets PRACK once; its
                // repeats are ignored (RFC 3262 4).
                let reliable = message
                    .header_values(HeaderId::Require)
                    .any(|value| value.eq_ignore_ascii_case(b"100rel"));
                let rseq = message
                    .header_named(b"RSeq")
                    .and_then(|header| leading_number(header.value))
                    .filter(|_| reliable);
                // Each fork counts its own, and is acknowledged in its own
                // dialog (SR-4). Without a dialog there is none to send in.
                if let (Some(rseq), Some(dialog)) = (rseq, fork) {
                    let Some(sip) = self.leg_mut(key, leg) else {
                        return;
                    };
                    let known = sip.fork(dialog);
                    if known.last_rseq.is_some_and(|last| rseq <= last) {
                        return;
                    }
                    known.last_rseq = Some(rseq);
                    self.send_prack(key, leg, dialog, rseq, message.cseq.number, media);
                }
                let now = self.now;
                let timer_c = self.config.timer_c;
                let answer = self.leg_mut(key, leg).and_then(|sip| {
                    sip.provisional = true;
                    sip.no_answer_at = Some(now + timer_c);
                    if message.body.is_empty() {
                        return None;
                    }
                    let answer = sip.media.read_answer(message.body).ok()?;
                    // Kept: this fork's 2xx need not say it again (SR-2).
                    if let Some(dialog) = fork {
                        sip.fork(dialog).answer = Some(answer.clone());
                    }
                    Some(answer)
                });
                self.call_event(key, leg, Event::Progress(answer), media);
            }
            200..=299 => {
                if answered {
                    return;
                }
                let Some(result) = self.leg_mut(key, leg).map(|sip| {
                    sip.answered = true;
                    sip.final_done = true;
                    let forks = std::mem::take(&mut sip.forks);
                    if sip.late {
                        // A late offer: the 2xx carries the callee's offer.
                        sip.media.read_offer(message.body)
                    } else if message.body.is_empty() {
                        // The answer this fork gave in a provisional
                        // response stands (RFC 3261 13.2.1, SR-2).
                        forks
                            .into_iter()
                            .find(|known| Some(known.dialog) == fork)
                            .and_then(|known| known.answer)
                            .ok_or(Cause::NotAcceptable)
                    } else {
                        sip.media.read_answer(message.body)
                    }
                }) else {
                    return;
                };
                match result {
                    Ok(answer) => self.call_event(key, leg, Event::Answered(answer), media),
                    Err(cause) => {
                        if let Some(sip) = self.leg_mut(key, leg) {
                            sip.ended = true;
                        }
                        self.send_bye(key, leg, media);
                        self.ended_by(key, None);
                        self.call_event(key, leg, Event::Ended(cause), media);
                    }
                }
            }
            _ => {
                // A 503 sends a callee by name on to its next address (RFC
                // 3263 4.3); its transaction acknowledges it.
                if code == 503 && self.try_next(key, leg, cause_of_status(code), media) {
                    return;
                }
                if let Some(sip) = self.leg_mut(key, leg) {
                    sip.final_done = true;
                    sip.ended = true;
                }
                self.ended_by(key, Some(leg));
                self.call_event(key, leg, Event::Ended(cause_of_status(code)), media);
            }
        }
    }

    /// A response to the INVITE of an attempt let go (`try_next`): a
    /// provisional one has it cancelled, once; a 2xx is acknowledged and
    /// its dialog ended, as any answer the call cannot use (RFC 3261
    /// 13.2.2.4); its transaction acknowledges any other final one.
    #[allow(clippy::too_many_arguments)]
    fn former_response<M: Media>(
        &mut self,
        id: TransactionId,
        key: u64,
        leg: LegId,
        cancelled: bool,
        message: &Message<'_>,
        from: Flow,
        media: &mut M,
    ) {
        let StartLine::Response { code, .. } = message.start_line else {
            return;
        };
        if code < 200 {
            if !cancelled {
                if let Some(entry) = self.client_tx.get_mut(&id) {
                    entry.2 = Sent::Former(true);
                }
                self.cancel_former(id, key, leg, media);
            }
            return;
        }
        if code >= 300 {
            return;
        }
        let sips = self
            .calls
            .get(&key)
            .and_then(|slot| slot.legs.get(leg))
            .is_some_and(|sip| sip.sips);
        let mut actions = std::mem::take(&mut self.dialog_actions);
        let contact = self.contact(from, sips);
        let outcome =
            self.dialogs
                .receive_response(message, contact.as_bytes(), from, sips, &mut actions);
        self.dialog_done(&mut actions, media);
        self.dialog_actions = actions;
        if let DialogResponse::Deliver(dialog) = outcome {
            if !self.by_dialog.contains_key(&dialog) {
                self.bye_in(dialog, media);
            }
        }
    }

    /// A response whose transaction is gone. A repeated 2xx in a dialog we
    /// hold is acknowledged again by the dialog layer. A 2xx that makes a
    /// new dialog answers an INVITE we gave up on: it is acknowledged and the
    /// dialog ended with BYE (RFC 3261 13.2.2.4). Anything else is dropped,
    /// so no dialog is made that nothing would end.
    fn stray_response<M: Media>(&mut self, message: &Message<'_>, from: Flow, media: &mut M) {
        let StartLine::Response { code, .. } = message.start_line else {
            return;
        };
        if !(200..300).contains(&code) || message.cseq.method != b"INVITE" {
            return;
        }
        // Only for an INVITE we sent: anyone can send a 2xx, and answering
        // it would send our ACK and BYE where they chose (RFC 4475 3.3.10).
        if !message
            .top_via
            .branch
            .is_some_and(|branch| self.idents.made_here(branch))
        {
            return;
        }
        // Never for an early dialog (TF-19): while our INVITE lives, its
        // answer matches it, and when it is gone, so are its early dialogs
        // (`end_early_forks`). A 2xx that matched nothing cannot answer a
        // call still ringing, and would confirm its dialog unseen.
        if self
            .dialogs
            .of_response(message)
            .is_some_and(|dialog| self.dialogs.state(dialog) == Some(sip_dialog::State::Early))
        {
            return;
        }
        let mut actions = std::mem::take(&mut self.dialog_actions);
        let contact = self.contact(from, false);
        let outcome =
            self.dialogs
                .receive_response(message, contact.as_bytes(), from, false, &mut actions);
        self.dialog_done(&mut actions, media);
        self.dialog_actions = actions;
        if let DialogResponse::Deliver(dialog) = outcome {
            if !self.by_dialog.contains_key(&dialog) {
                self.bye_in(dialog, media);
            }
        }
    }

    // ---- Calls ----

    fn call_event<M: Media>(&mut self, key: u64, leg: LegId, event: Event, media: &mut M) {
        let Some(slot) = self.calls.get_mut(&key) else {
            return;
        };
        let mut out = Vec::new();
        slot.call.event(leg, event, media, &mut out);
        self.call_actions(key, out, media);
    }

    /// Sets a dialog timer. One due later than 64*T1 wakes every 64*T1 and
    /// goes on only while its dialog lives, as Timer C does
    /// (`no_answer_check`), so no timer outlives its dialog by more.
    fn set_dialog_timer(&mut self, id: DialogId, timer: DialogTimer, after: Duration) {
        let check = self.config.timers.t1 * 64;
        if after <= check {
            self.wheel.set(self.now, after, Due::Dialog(id, timer));
        } else {
            let left = (after - check).as_millis().min(u128::from(u32::MAX)) as u32;
            self.wheel
                .set(self.now, check, Due::DialogLater(id, timer, left));
        }
    }

    /// Notes whose side ended the call: a leg, or the node (`None`).
    fn ended_by(&mut self, key: u64, by: Option<LegId>) {
        if let Some(slot) = self.calls.get_mut(&key) {
            slot.ended_by = by;
        }
    }

    /// The node ends the call.
    fn end_call<M: Media>(&mut self, key: u64, cause: Cause, media: &mut M) {
        let Some(slot) = self.calls.get_mut(&key) else {
            return;
        };
        slot.ended_by = None;
        let mut out = Vec::new();
        slot.call.end(cause, media, &mut out);
        self.call_actions(key, out, media);
    }

    /// A held call goes on (`Actions::hold_call`): where a module has
    /// said meanwhile, to the node as its far end, or by the node's
    /// route. Nothing for a call that is not held.
    pub(crate) fn release_hold<M: Media>(&mut self, key: u64, media: &mut M) {
        let Some(slot) = self.calls.get_mut(&key).filter(|slot| slot.waits()) else {
            return;
        };
        slot.held = false;
        self.call_actions(key, vec![CallAction::Route(None)], media);
    }

    /// The node gives up the call's callees, those being called or the
    /// one joined (`Actions::end_callee`).
    pub(crate) fn end_callee<M: Media>(&mut self, key: u64, cause: Cause, media: &mut M) {
        let Some(slot) = self.calls.get_mut(&key).filter(|slot| !slot.done) else {
            return;
        };
        let callees: Vec<LegId> = (0..slot.legs.len())
            .filter(|&leg| {
                slot.call.role(leg) == Some(Role::Callee)
                    && matches!(
                        slot.call.leg_state(leg),
                        Some(LegState::Connecting | LegState::Early | LegState::Active)
                    )
            })
            .collect();
        if callees.is_empty() {
            return;
        }
        slot.ended_by = None;
        let mut out = Vec::new();
        for callee in callees {
            slot.call.leave(callee, cause, media, &mut out);
        }
        self.call_actions(key, out, media);
    }

    /// A held call's time is up (`HOLD_LIMIT`): one whose callees are all
    /// gone ends with the last one's cause; a new one goes by the node's
    /// route.
    pub(crate) fn hold_over<M: Media>(&mut self, key: u64, media: &mut M) {
        let Some(slot) = self.calls.get_mut(&key).filter(|slot| slot.waits()) else {
            return;
        };
        if let Some(until) = slot.hold_until.filter(|&until| until > self.now) {
            // Held again since: its own time.
            let left = until - self.now;
            return self.wheel.set(self.now, left, Due::Held(key));
        }
        match slot.failed {
            Some(cause) => {
                slot.held = false;
                let mut out = Vec::new();
                slot.call.end(cause, media, &mut out);
                self.call_actions(key, out, media);
            }
            None => self.release_hold(key, media),
        }
    }

    /// No callee of a call not answered yet is left: the last is `leg`,
    /// or none could be dialed. The modules are told, and one may hold
    /// the call to try another target (`Kind::CalleeEnded`); else it
    /// ends with `cause`.
    fn no_callee_left<M: Media>(
        &mut self,
        key: u64,
        leg: Option<LegId>,
        cause: Cause,
        media: &mut M,
        out: &mut Vec<CallAction>,
    ) {
        if let Some(slot) = self.calls.get_mut(&key) {
            slot.failed = Some(cause);
        }
        self.callee_ended(key, leg, cause, media);
        if let Some(slot) = self.calls.get_mut(&key) {
            if !slot.done && slot.call.state() == session::CallState::Routing && !slot.held {
                slot.call.end(cause, media, out);
            }
        }
    }

    /// Calls `targets` for a call, all at once (`Actions::dial`,
    /// `Actions::dial_all`): each a URI whose host is an address, over
    /// its transport, or the node's route, with the caller's From. For a
    /// new call, or one held, they are where it goes; for one the node
    /// answered, they pass it on; beside callees still called, they are
    /// called too. Targets that cannot be dialed are left out, and a list
    /// longer than `Calling::most_targets` is not called; where none can
    /// be, the modules are told the callee is gone.
    pub(crate) fn dial_on<M: Media>(&mut self, key: u64, targets: Vec<Target>, media: &mut M) {
        let node = self.config.calling.options;
        let reachable: Vec<Reached> = if targets.len() > self.config.calling.most_targets {
            Vec::new()
        } else {
            targets
                .into_iter()
                .filter_map(|target| self.reached(&target, node))
                .collect()
        };
        // A new call, in answer to its start: where it goes when it is
        // routed, in a moment. Or one held for this, which goes now.
        if let Some(slot) = self.calls.get_mut(&key) {
            let new = slot.call.state() == session::CallState::New;
            if !slot.done && (new || slot.waits()) {
                slot.targets.get_or_insert_with(Vec::new).extend(reachable);
                if !new {
                    self.release_hold(key, media);
                }
                return;
            }
        }
        let Some(slot) = self.calls.get(&key).filter(|slot| !slot.done) else {
            return;
        };
        if reachable.is_empty() || !slot.call.can_dial() {
            // Told only where no callee is called: the others go on.
            if slot.call.callee().is_none() {
                self.callee_ended(key, None, Cause::Unreachable, media);
            }
            return;
        }
        let mut out = Vec::new();
        for target in reachable {
            self.add_callee(key, target, media, &mut out);
        }
        self.call_actions(key, out, media);
    }

    /// `target` as it is dialed, over the node's `node` options; `None`
    /// where it cannot be. A host that is a name is looked up where the
    /// options let it (`signal::Options::names`), and one DNS already
    /// says has no address cannot be dialed either. The route keeps its
    /// own certificate check unless the module gives one.
    fn reached(&self, target: &Target, node: signal::Options) -> Option<Reached> {
        let options = target.options.or(node);
        let tls_domain = target.tls_domain.as_deref();
        let Some(uri) = &target.uri else {
            let flow = self.route();
            self.advertise(Family::of(flow.peer.ip()))?;
            let expect = expect_of(target.options.tls, tls_domain, None);
            return Some(Reached {
                user: None,
                flow,
                options,
                sips: false,
                aimed: aimed(expect, None),
            });
        };
        if let Some((user, flow, sips)) = target_of(uri.as_bytes()) {
            self.advertise(Family::of(flow.peer.ip()))?;
            let expect = expect_of(options.tls, tls_domain, None);
            return Some(Reached {
                user: Some(user),
                flow,
                options,
                sips,
                aimed: aimed(expect, None),
            });
        }
        let names = self
            .config
            .calling
            .names
            .as_ref()
            .filter(|_| options.names == Some(true))?;
        let NameTarget {
            user,
            target: name,
            request_uri,
        } = name_target_of(uri.as_bytes())?;
        let seed = random_u64();
        let plan = names.locate(&name, self.can(names), self.now, self.now, seed);
        if plan.settled && plan.hops.is_empty() {
            return None;
        }
        let hop = plan.hops.first().copied();
        // Its family is guessed until DNS has its address.
        let family = hop.map_or(
            if self.config.advertise_v4.is_some() {
                Family::V4
            } else {
                Family::V6
            },
            |hop| Family::of(hop.address.ip()),
        );
        let flow = hop.map_or(
            Flow {
                protocol: if name.sips {
                    Protocol::Tls
                } else {
                    Protocol::Udp
                },
                peer: SocketAddr::new(IpAddr::from([0, 0, 0, 0]), 0),
                connection: 0,
            },
            flow_of,
        );
        let expect = expect_of(options.tls, tls_domain, Some(name.host.as_str()));
        let sips = name.sips;
        Some(Reached {
            user: Some(user),
            flow,
            options,
            sips,
            aimed: aimed(
                expect,
                Some(Located {
                    target: name,
                    uri: request_uri,
                    since: self.now,
                    seed,
                    hop,
                    tried: Vec::new(),
                    family,
                    offer: None,
                    call_id: None,
                    attempt: 0,
                    response: options.response,
                    connect: options.connect,
                    failed: Cause::Unreachable,
                    waiting_since: None,
                    look_at: None,
                }),
            ),
        })
    }

    /// A callee leg toward a target, dialed, with its times set.
    fn add_callee<M: Media>(
        &mut self,
        key: u64,
        target: Reached,
        media: &mut M,
        out: &mut Vec<CallAction>,
    ) {
        let tag = self.idents.token();
        let Some(slot) = self.calls.get_mut(&key) else {
            return;
        };
        let callee = slot.call.add_leg(Role::Callee);
        let mut leg = SipLeg::new(
            SipMedia::new(random_u64()),
            target.flow,
            tag,
            Box::default(),
            None,
        );
        leg.user = target.user;
        leg.sips = target.sips;
        // A callee by name: its family as DNS has it, or guessed.
        let located = target
            .aimed
            .as_ref()
            .and_then(|aimed| aimed.name.as_ref())
            .map(|located| (located.hop.is_some(), located.family));
        leg.aimed = target.aimed;
        slot.legs.push(leg);
        slot.failed = None;
        let options = target.options;
        let streamed = target.flow.protocol != Protocol::Udp;
        for (time, limit) in [
            (options.ring, Limit::Ring),
            (options.response, Limit::Response),
            (options.connect.filter(|_| streamed), Limit::Connect),
        ] {
            // A callee by name has its response and connect times at each
            // address (`send_invite`).
            if located.is_some() && limit != Limit::Ring {
                continue;
            }
            if let Some(time) = time {
                self.wheel
                    .set(self.now, time, Due::Callee(key, callee, limit, 0));
            }
        }
        let family = match located {
            Some((known, family)) => {
                if !known {
                    self.wait_for_names(key, callee);
                }
                family
            }
            None => Family::of(target.flow.peer.ip()),
        };
        if let Some(slot) = self.calls.get_mut(&key) {
            slot.call.dial(callee, family, media, out);
        }
    }

    /// A callee by name waits for DNS: it looks again with news of the
    /// node's names (`names_changed`), and after a while in any case
    /// (`Due::Locate`).
    fn wait_for_names(&mut self, key: u64, leg: LegId) {
        let now = self.now;
        let wait = self
            .config
            .calling
            .names
            .as_ref()
            .map_or(Duration::from_secs(1), |names| names.limits().wait);
        let Some(located) = self
            .calls
            .get_mut(&key)
            .and_then(|slot| slot.legs.get_mut(leg))
            .and_then(|sip| sip.aimed.as_mut())
            .and_then(|aimed| aimed.name.as_mut())
        else {
            return;
        };
        located.waiting_since.get_or_insert(now);
        if located.look_at.is_none() {
            located.look_at = Some(now + wait);
            self.wheel.set(now, wait, Due::Locate(key, leg));
        }
        if !self.locating.contains(&(key, leg)) {
            self.locating.push((key, leg));
        }
    }

    /// The node's names have news (`names::Names::news`): each callee
    /// waiting for DNS looks again, and is called at its address, or
    /// given up where it has none.
    pub fn names_changed<M: Media>(&mut self, now: Instant, media: &mut M) {
        let Some(news) = self.config.calling.names.as_ref().map(names::Names::news) else {
            return;
        };
        if news == self.names_seen {
            return;
        }
        self.names_seen = news;
        self.now = now;
        for (key, leg) in std::mem::take(&mut self.locating) {
            self.look_again(key, leg, media);
        }
        for naming in std::mem::take(&mut self.naming) {
            if let Some(naming) = self.look_up_dialog(naming) {
                self.naming.push(naming);
            }
        }
        if self.replies.iter().any(|reply| reply.waiting) {
            let (waiting, rest) = std::mem::take(&mut self.replies)
                .into_iter()
                .partition::<Vec<Kept>, _>(|reply| reply.waiting);
            self.replies = rest.into();
            for reply in waiting {
                self.reply_onward(reply);
            }
        }
        self.registrars_named(media);
    }

    /// Whether names in requests that come to the node are looked up.
    fn names_in(&self) -> bool {
        self.config.calling.names_in && self.config.calling.names.is_some()
    }

    /// An incoming dialog over a stream whose peer is a name: its flow
    /// goes where DNS says the name leads, now or once DNS answers
    /// (`names_changed`); until then, and where DNS has nothing, where
    /// the request's answers go. Its connection is kept while it lasts.
    fn name_dialog(&mut self, dialog: DialogId, target: sip_dns::Target) {
        let naming = Naming {
            dialog,
            target,
            since: self.now,
            seed: random_u64(),
        };
        if let Some(naming) = self.look_up_dialog(naming) {
            let now = self.now;
            self.naming
                .retain(|waiting| now < waiting.since + LOCATE_WITHIN);
            self.naming.push(naming);
        }
    }

    /// Moves a dialog's flow to the first address its peer's name leads
    /// to, where DNS has one; the dialog back where it still waits, for
    /// `LOCATE_WITHIN` at the most.
    fn look_up_dialog(&mut self, naming: Naming) -> Option<Naming> {
        let names = self.config.calling.names.clone()?;
        let flow = self.dialogs.flow(naming.dialog)?;
        let can = self.can(&names);
        let plan = names.locate(&naming.target, can, self.now, naming.since, naming.seed);
        if let Some(hop) = plan.hops.first() {
            let peer = canonical(hop.address);
            self.dialogs.set_flow(naming.dialog, Flow { peer, ..flow });
            return None;
        }
        (!plan.settled && self.now < naming.since + LOCATE_WITHIN).then_some(naming)
    }

    /// With names in looked up, a request over a stream whose top Via
    /// names a host: its responses are kept (`keep_reply`).
    fn note_via(&mut self, id: TransactionId, message: &Message<'_>, from: Flow) {
        if from.protocol == Protocol::Udp || !self.names_in() {
            return;
        }
        if let Some(target) = via_target(message, from.protocol) {
            self.via_named.insert(id, target);
        }
    }

    /// Keeps a response sent to a request whose Via names a host, for 64 ×
    /// T1, so it can go where the name leads if it cannot be delivered;
    /// `MOST_REPLIES` at the most.
    fn keep_reply(&mut self, id: TransactionId, via: sip_dns::Target, bytes: Box<[u8]>, to: Flow) {
        let now = self.now;
        while self.replies.front().is_some_and(|reply| reply.until <= now) {
            self.replies.pop_front();
        }
        if self.replies.len() >= MOST_REPLIES {
            self.replies.pop_front();
        }
        self.replies.push_back(Kept {
            id,
            via,
            bytes,
            to,
            tried: Vec::new(),
            since: None,
            seed: 0,
            waiting: false,
            until: now + self.config.timers.t1 * 64,
        });
    }

    /// The responses kept that went to `peer` over `protocol`, which could
    /// not be delivered: the latest of each transaction goes on to the
    /// next address its Via's name leads to (RFC 3261 18.2.2, RFC 3263 5).
    fn replies_failed(&mut self, protocol: Protocol, peer: SocketAddr) {
        if self.replies.is_empty() {
            return;
        }
        let now = self.now;
        let mut failed: Vec<Kept> = Vec::new();
        for reply in std::mem::take(&mut self.replies) {
            if reply.until <= now {
                continue;
            }
            if !reply.waiting && reply.to.protocol == protocol && reply.to.peer == peer {
                failed.push(reply);
            } else {
                self.replies.push_back(reply);
            }
        }
        let mut seen = Vec::new();
        failed.reverse();
        failed.retain(|reply| {
            let first = !seen.contains(&reply.id);
            seen.push(reply.id);
            first
        });
        for mut reply in failed.into_iter().rev() {
            reply.tried.push(peer);
            self.reply_onward(reply);
        }
    }

    /// Sends a kept response to the first address its Via's name leads to
    /// that it has not failed at, and keeps it again; it waits where DNS
    /// has not answered, and is let go where no address is left.
    fn reply_onward(&mut self, mut reply: Kept) {
        let Some(names) = self.config.calling.names.clone() else {
            return;
        };
        let since = match reply.since {
            Some(since) => since,
            None => {
                reply.seed = random_u64();
                *reply.since.insert(self.now)
            }
        };
        let can = self.can(&names);
        let plan = names.locate(&reply.via, can, self.now, since, reply.seed);
        let next =
            plan.hops.iter().map(|&hop| flow_of(hop)).find(|flow| {
                flow.protocol == reply.to.protocol && !reply.tried.contains(&flow.peer)
            });
        reply.until = self.now + self.config.timers.t1 * 64;
        match next {
            Some(to) => {
                let check = self.config.calling.options.tls;
                let expect = (to.protocol == Protocol::Tls)
                    .then(|| expect_of(check, None, Some(reply.via.host.as_str())))
                    .flatten();
                match &expect {
                    Some(expect) => self.transport.send_checked(&reply.bytes, to, expect),
                    None => self.transport.send(&reply.bytes, to),
                }
                reply.to = to;
                reply.waiting = false;
                self.replies.push_back(reply);
            }
            None if plan.settled => {}
            None => {
                reply.waiting = true;
                self.replies.push_back(reply);
            }
        }
    }

    /// A callee by name that waits for DNS looks again: it goes on to its
    /// next address where one is known, or is given up where none is
    /// left, or it has waited `LOCATE_WITHIN`.
    fn look_again<M: Media>(&mut self, key: u64, leg: LegId, media: &mut M) {
        let waiting = self
            .calls
            .get(&key)
            .filter(|slot| !slot.done)
            .and_then(|slot| slot.legs.get(leg))
            .filter(|sip| !sip.ended && !sip.answered)
            .and_then(|sip| sip.aimed.as_ref()?.name.as_ref())
            .filter(|located| located.hop.is_none())
            .map(|located| (located.waiting_since, located.failed));
        let Some((since, failed)) = waiting else {
            return;
        };
        let late = since.is_some_and(|since| self.now >= since + LOCATE_WITHIN);
        if late || !self.advance(key, leg, media) {
            if let Some(sip) = self.leg_mut(key, leg) {
                sip.ended = true;
            }
            self.locating.retain(|&entry| entry != (key, leg));
            self.ended_by(key, None);
            self.call_event(key, leg, Event::Ended(failed), media);
        }
    }

    /// A callee by name goes on to the first address of its name it has
    /// not tried, as DNS has it now: its attempt goes there, once the
    /// call has started it. Where none is known yet, it waits for DNS;
    /// `false` where none is left.
    fn advance<M: Media>(&mut self, key: u64, leg: LegId, media: &mut M) -> bool {
        let Some(names) = self.config.calling.names.clone() else {
            return false;
        };
        let can = self.can(&names);
        let now = self.now;
        let Some(located) = self.located_mut(key, leg) else {
            return false;
        };
        let plan = names.locate(&located.target, can, now, located.since, located.seed);
        let Some(hop) = plan
            .hops
            .into_iter()
            .find(|hop| !located.tried.contains(hop))
        else {
            if plan.settled {
                return false;
            }
            self.wait_for_names(key, leg);
            return true;
        };
        located.hop = Some(hop);
        located.waiting_since = None;
        let offer = located.offer.clone();
        let family = Family::of(hop.address.ip());
        let other_family = located.family != family;
        if let Some(sip) = self.leg_mut(key, leg) {
            sip.peer = flow_of(hop);
        }
        self.locating.retain(|&entry| entry != (key, leg));
        // Not started by the call yet: it starts there (`send_invite`).
        let Some(offer) = offer else {
            return true;
        };
        if other_family {
            // Its media is offered again in the family of the address,
            // which starts it; one that has rung keeps its offer.
            let mut out = Vec::new();
            if let Some(slot) = self.calls.get_mut(&key) {
                slot.call.redial(leg, family, media, &mut out);
            }
            if !out.is_empty() {
                if let Some(located) = self.located_mut(key, leg) {
                    located.family = family;
                }
                self.call_actions(key, out, media);
                return true;
            }
        }
        self.send_invite(key, leg, &offer, media);
        true
    }

    /// An attempt at a callee by name failed with `cause` before an
    /// answer: by a 503, a transport failure, or silence (RFC 3263 4.3).
    /// Its INVITE is let go (`Sent::Former`) and the next address is
    /// tried. `false` where none is left, and for any other callee.
    fn try_next<M: Media>(&mut self, key: u64, leg: LegId, cause: Cause, media: &mut M) -> bool {
        let Some(sip) = self.leg_mut(key, leg) else {
            return false;
        };
        if sip.ended || sip.answered {
            return false;
        }
        let Some(located) = sip.aimed.as_mut().and_then(|aimed| aimed.name.as_mut()) else {
            return false;
        };
        if let Some(hop) = located.hop.take() {
            located.tried.push(hop);
        }
        located.failed = cause;
        located.attempt = located.attempt.wrapping_add(1);
        let former = sip.invite_tx.take();
        sip.provisional = false;
        sip.cancel_waiting = false;
        sip.final_done = false;
        sip.forks.clear();
        sip.dialog = None;
        sip.no_answer_at = None;
        if let Some(entry) = former.and_then(|id| self.client_tx.get_mut(&id)) {
            entry.2 = Sent::Former(false);
        }
        self.advance(key, leg, media)
    }

    /// CANCEL for the INVITE of an attempt let go, which a provisional
    /// response says reached its callee (RFC 3261 9.1).
    fn cancel_former<M: Media>(&mut self, id: TransactionId, key: u64, leg: LegId, media: &mut M) {
        let Some((invite, peer)) = self.transactions.outgoing(id) else {
            return;
        };
        let invite = invite.to_vec();
        let Some((cancel, branch)) = self.cancel_for(&invite) else {
            return;
        };
        let mut actions = std::mem::take(&mut self.tx_actions);
        let cancel_id = self.transactions.send_request(
            b"CANCEL",
            &branch,
            &cancel,
            peer,
            peer.reliability(),
            &mut actions,
        );
        self.track_stream(cancel_id, peer);
        self.client_tx.insert(cancel_id, (key, leg, Sent::Other));
        self.tx_done(&mut actions, None, media);
        self.tx_actions = actions;
        let give_up = self.config.timers.t1 * 64;
        self.wheel.set(self.now, give_up, Due::FormerGiveUp(id));
    }

    /// No final response 64*T1 after the CANCEL of an attempt let go: its
    /// INVITE is given up (RFC 3261 9.1).
    fn former_give_up<M: Media>(&mut self, id: TransactionId, media: &mut M) {
        if !matches!(self.client_tx.get(&id), Some((_, _, Sent::Former(_)))) {
            return;
        }
        let mut actions = std::mem::take(&mut self.tx_actions);
        self.transactions.transport_failed(id, &mut actions);
        self.tx_done(&mut actions, None, media);
        self.tx_actions = actions;
    }

    /// A callee's time is up (`signal::Options`). Its ring time gives it
    /// up as not answering, unless it has answered; its response time as
    /// unreachable, unless it has said anything, if only 100; its connect
    /// time likewise, unless its connection is open.
    fn callee_limit<M: Media>(
        &mut self,
        key: u64,
        leg: LegId,
        limit: Limit,
        attempt: u16,
        media: &mut M,
    ) {
        let Some(slot) = self.calls.get_mut(&key).filter(|slot| !slot.done) else {
            return;
        };
        let calling = slot.call.role(leg) == Some(Role::Callee)
            && matches!(
                slot.call.leg_state(leg),
                Some(LegState::Connecting | LegState::Early)
            );
        let Some(sip) = slot.legs.get(leg).filter(|_| calling) else {
            return;
        };
        // A callee by name has its response and connect times for each
        // attempt; an earlier one's are let go.
        let located = sip
            .aimed
            .as_ref()
            .and_then(|aimed| aimed.name.as_ref())
            .map(|located| located.attempt);
        if limit != Limit::Ring && located.is_some_and(|current| current != attempt) {
            return;
        }
        let silent = sip
            .invite_tx
            .is_none_or(|id| self.transactions.unanswered(id));
        let cause = match limit {
            Limit::Ring => Cause::NoAnswer,
            // As at Timer B, and as a connection that fails.
            Limit::Response if silent => Cause::NoAnswer,
            Limit::Connect if silent && !self.transport.ready(sip.peer) => Cause::Overload,
            _ => return,
        };
        if limit != Limit::Ring && located.is_some() && self.try_next(key, leg, cause, media) {
            return;
        }
        let Some(slot) = self.calls.get_mut(&key) else {
            return;
        };
        slot.ended_by = None;
        let mut out = Vec::new();
        slot.call.leave(leg, cause, media, &mut out);
        self.call_actions(key, out, media);
    }

    fn call_actions<M: Media>(&mut self, key: u64, mut out: Vec<CallAction>, media: &mut M) {
        let mut index = 0;
        while index < out.len() {
            match out[index].clone() {
                CallAction::Route(None)
                    if self
                        .calls
                        .get(&key)
                        .is_some_and(|slot| slot.held && !slot.here && slot.targets.is_none()) =>
                {
                    // A module decides, in its own time; not for ever.
                    if let Some(slot) = self.calls.get_mut(&key) {
                        slot.hold_until = Some(self.now + HOLD_LIMIT);
                    }
                    self.wheel.set(self.now, HOLD_LIMIT, Due::Held(key));
                }
                CallAction::Route(None) if self.calls.get(&key).is_some_and(|slot| slot.here) => {
                    // The node is the far end: no target.
                    if let Some(slot) = self.calls.get_mut(&key) {
                        slot.call.answer(media, &mut out);
                    }
                }
                CallAction::Route(None) => {
                    // Where a module said, all at once, or the node's one
                    // route.
                    let chosen = self
                        .calls
                        .get_mut(&key)
                        .and_then(|slot| slot.targets.take());
                    if let Some(targets) = chosen {
                        if targets.is_empty() {
                            self.no_callee_left(key, None, Cause::Unreachable, media, &mut out);
                        }
                        for target in targets {
                            self.add_callee(key, target, media, &mut out);
                        }
                        index += 1;
                        continue;
                    }
                    let route = self.route();
                    if self.advertise(Family::of(route.peer.ip())).is_none() {
                        self.no_callee_left(key, None, Cause::Unreachable, media, &mut out);
                    } else {
                        let target = Reached {
                            user: None,
                            flow: route,
                            options: self.config.calling.options,
                            sips: false,
                            aimed: None,
                        };
                        self.add_callee(key, target, media, &mut out);
                    }
                }
                CallAction::Route(Some(cause)) => {
                    // No callee is left before an answer.
                    let gone = self.calls.get(&key).and_then(|slot| slot.call.last_gone());
                    self.no_callee_left(key, gone, cause, media, &mut out);
                }
                CallAction::Leg(leg, command) => self.command(key, leg, command, media),
                CallAction::Joined(leg) => self.callee_answered(key, leg, media),
                CallAction::Left(leg, cause) => self.callee_ended(key, Some(leg), cause, media),
                CallAction::Progress(leg, early) => self.callee_progress(key, leg, early, media),
                CallAction::Done(cause) => {
                    self.stats.calls_ended += 1;
                    self.setup_over(key);
                    self.call_ended(key, cause, media);
                    if let Some(slot) = self.calls.get_mut(&key) {
                        slot.done = true;
                        for leg in &slot.legs {
                            if let Some(id) = leg.invite_tx {
                                self.server_tx.remove(&id);
                            }
                        }
                        // Only this call's endpoints: no scan of every call.
                        for endpoint in slot.endpoints.drain(..) {
                            self.by_endpoint.remove(&endpoint);
                        }
                    }
                    self.release_if_done(key);
                }
            }
            index += 1;
        }
        // Map the call's relay endpoints, for media timeouts.
        if let Some(slot) = self.calls.get_mut(&key) {
            for leg in 0..slot.legs.len() {
                for endpoint in slot.call.endpoints(leg) {
                    if self.by_endpoint.insert(endpoint.id, key).is_none() {
                        slot.endpoints.push(endpoint.id);
                    }
                }
            }
        }
    }

    fn command<M: Media>(&mut self, key: u64, leg: LegId, command: Command, media: &mut M) {
        let Some(slot) = self.calls.get(&key) else {
            return;
        };
        match (slot.call.role(leg), command) {
            (Some(Role::Caller), Command::Provisional(answer)) => {
                // The caller is told that it rings, and that early media
                // comes, once each: not again for each callee of a ring
                // group, nor for each repeat, unless it has heard nothing
                // for a while.
                let now = self.now;
                let Some(slot) = self.calls.get_mut(&key) else {
                    return;
                };
                let early = answer.is_some();
                let news = (early && !slot.told_early)
                    || slot
                        .told
                        .is_none_or(|at| now.saturating_duration_since(at) >= TELL_AGAIN);
                if !news {
                    return;
                }
                slot.told = Some(now);
                slot.told_early |= early;
                let sdp = answer.and_then(|answer| {
                    self.leg_mut(key, leg)
                        .map(|sip| sip.media.write_answer(&answer).to_owned())
                });
                match sdp {
                    Some(sdp) => {
                        self.respond_caller(key, leg, 183, b"Session Progress", Some(&sdp), media)
                    }
                    None => self.respond_caller(key, leg, 180, b"Ringing", None, media),
                }
            }
            (Some(Role::Caller), Command::Answer(answer)) => {
                self.stats.calls_answered += 1;
                self.setup_over(key);
                self.call_answered(key, media);
                // After a late offer, our 2xx carries our offer instead.
                let Some(sdp) = self.leg_mut(key, leg).map(|sip| {
                    if sip.late {
                        sip.media.write_offer(&answer).to_owned()
                    } else {
                        sip.media.write_answer(&answer).to_owned()
                    }
                }) else {
                    return;
                };
                self.respond_caller(key, leg, 200, b"OK", Some(&sdp), media);
            }
            (Some(Role::Caller), Command::End(cause)) => {
                let done = self.leg_mut(key, leg).map(|sip| {
                    sip.ended = true;
                    sip.final_done
                });
                if done == Some(false) {
                    let (code, reason) = status_of_cause(cause);
                    // Our own congestion: retry later, like a busy core.
                    // A callee's 503 carries no Retry-After of ours.
                    let retry_after = match cause {
                        Cause::Congestion => {
                            self.stats.media_refused += 1;
                            Some(self.config.admission.retry_after)
                        }
                        Cause::Shutdown => Some(self.config.admission.retry_after),
                        _ => None,
                    };
                    self.final_to_caller(key, leg, code, reason.as_bytes(), retry_after, media);
                } else {
                    self.send_bye(key, leg, media);
                }
            }
            (Some(Role::Callee), Command::Start(offer)) => {
                let Some(sdp) = self.leg_mut(key, leg).map(|sip| match &offer {
                    Some(offer) => sip.media.write_offer(offer).to_owned(),
                    None => {
                        sip.late = true;
                        String::new()
                    }
                }) else {
                    return;
                };
                self.send_invite(key, leg, &sdp, media);
            }
            (Some(Role::Callee), Command::Answer(answer)) => {
                // Our answer to a late-offer callee, in its ACK.
                let Some(sdp) = self.leg_mut(key, leg).map(|sip| {
                    sip.late = false;
                    sip.media.write_answer(&answer).to_owned()
                }) else {
                    return;
                };
                self.send_late_ack(key, leg, Some(&sdp), media);
            }
            (Some(Role::Callee), Command::End(_)) => {
                let Some(sip) = self.leg_mut(key, leg) else {
                    return;
                };
                sip.ended = true;
                if sip.answered {
                    // A 2xx is acknowledged before BYE, even with no answer.
                    self.send_late_ack(key, leg, None, media);
                    self.send_bye(key, leg, media);
                } else {
                    self.cancel_callee(key, leg, media);
                }
            }
            _ => {}
        }
    }

    // ---- Building and sending ----

    /// A provisional or 2xx response to the caller's INVITE, creating the
    /// dialog on the first one.
    fn respond_caller<M: Media>(
        &mut self,
        key: u64,
        leg: LegId,
        code: u16,
        reason: &[u8],
        sdp: Option<&str>,
        media: &mut M,
    ) {
        // RFC 3262: a reliable provisional response when the caller requires
        // it, or supports it and the response carries SDP. One at a time; a
        // 2xx waits while one with SDP is unacknowledged.
        let Some(sip) = self.leg_mut(key, leg) else {
            return;
        };
        let provisional = (101..200).contains(&code);
        let reliable = provisional && (sip.rel_required || (sip.rel_supported && sdp.is_some()));
        if let Some(pending) = &sip.reliable {
            if reliable || ((200..300).contains(&code) && pending.sdp) {
                sip.held.push_back(Held {
                    code,
                    reason: reason.to_vec(),
                    sdp: sdp.map(str::to_owned),
                });
                return;
            }
        }
        let rseq = reliable.then(|| {
            if sip.next_rseq == 0 {
                // RFC 3262 3: a random start, below 2^31.
                sip.next_rseq = (random_u64() as u32 & 0x3fff_ffff) | 1;
            }
            let rseq = sip.next_rseq;
            sip.next_rseq = sip.next_rseq.wrapping_add(1);
            rseq
        });
        let Some(sip) = self.calls.get(&key).map(|slot| &slot.legs[leg]) else {
            return;
        };
        let (Some(tx), peer, dialog, cseq) = (sip.invite_tx, sip.peer, sip.dialog, sip.cseq) else {
            return;
        };
        let mut writer = Writer::response_with(code, reason, &sip.head);
        let contact = self.contact(peer, sip.sips);
        writer.header("Contact", contact.as_bytes());
        if (200..300).contains(&code) {
            if let Some(dialog) = dialog {
                self.dialogs
                    .write_session_answer(dialog, sip_dialog::Refresh::Invite, &mut writer);
            }
        }
        if let Some(rseq) = rseq {
            writer.header("Require", b"100rel");
            writer.header("RSeq", rseq.to_string().as_bytes());
        }
        if sdp.is_some() {
            writer.header("Content-Type", b"application/sdp");
        }
        let response = writer.finish(sdp.unwrap_or("").as_bytes());
        self.respond(tx, code, &response, media);
        if let Some(rseq) = rseq {
            let t1 = self.config.timers.t1;
            let now = self.now;
            if let Some(sip) = self.leg_mut(key, leg) {
                sip.reliable = Some(Reliable {
                    rseq,
                    cseq,
                    response: response.clone().into(),
                    interval: t1,
                    deadline: now + t1 * 64,
                    sdp: sdp.is_some(),
                });
            }
            self.wheel.set(now, t1, Due::Reliable(key, leg, rseq));
        }
        if let Some(dialog) = dialog {
            let mut actions = std::mem::take(&mut self.dialog_actions);
            self.dialogs
                .responded(dialog, b"INVITE", cseq, code, &response, &mut actions);
            self.dialog_done(&mut actions, media);
            self.dialog_actions = actions;
        }
        if code >= 200 {
            if let Some(sip) = self.leg_mut(key, leg) {
                sip.final_done = true;
                sip.answered = code < 300;
            }
        }
    }

    /// A final error response to the caller's INVITE.
    fn final_to_caller<M: Media>(
        &mut self,
        key: u64,
        leg: LegId,
        code: u16,
        reason: &[u8],
        retry_after: Option<u32>,
        media: &mut M,
    ) {
        let Some(sip) = self.leg_mut(key, leg) else {
            return;
        };
        if sip.final_done {
            return;
        }
        sip.final_done = true;
        let (Some(tx), dialog, cseq) = (sip.invite_tx, sip.dialog, sip.cseq) else {
            return;
        };
        let mut writer = Writer::response_with(code, reason, &sip.head);
        if let Some(seconds) = retry_after {
            writer.header("Retry-After", seconds.to_string().as_bytes());
        }
        let response = writer.finish(b"");
        self.respond(tx, code, &response, media);
        if let Some(dialog) = dialog {
            let mut actions = std::mem::take(&mut self.dialog_actions);
            self.dialogs
                .responded(dialog, b"INVITE", cseq, code, &response, &mut actions);
            self.dialog_done(&mut actions, media);
            self.dialog_actions = actions;
        }
    }

    fn send_invite<M: Media>(&mut self, key: u64, leg: LegId, sdp: &str, media: &mut M) {
        // A callee by name: every attempt repeats its offer, Request-URI
        // and Call-ID (RFC 3263 4.3); while DNS is asked, it waits.
        let mut by_name = None;
        if let Some(located) = self.located_mut(key, leg) {
            located.offer = Some(sdp.into());
            if located.hop.is_none() {
                return self.wait_for_names(key, leg);
            }
            by_name = Some((
                located.uri.clone(),
                located.call_id.clone(),
                located.attempt,
                located.response,
                located.connect,
            ));
        }
        let Some(slot) = self.calls.get(&key) else {
            return;
        };
        let target = slot.legs[leg].peer;
        let sips = slot.legs[leg].sips;
        let tag = slot.legs[leg].tag.clone();
        let user = slot.legs[leg]
            .user
            .clone()
            .unwrap_or_else(|| slot.dial.user.clone());
        let from_uri = slot.dial.from.clone();
        let max_forwards = slot.dial.max_forwards;
        let host = self.host_port(target);
        // A `sips:` URI says TLS itself, with no transport (RFC 5630 5.1.1).
        let mut uri = if sips {
            b"sips:".to_vec()
        } else {
            b"sip:".to_vec()
        };
        if !user.is_empty() {
            uri.extend_from_slice(&user);
            uri.push(b'@');
        }
        uri.extend_from_slice(display_address(target.peer).as_bytes());
        if !sips {
            uri.extend_from_slice(target.protocol.uri_parameter().as_bytes());
        }
        if let Some((written, ..)) = &by_name {
            uri = written.to_vec();
        }
        let branch = self.idents.branch();
        let call_id = match by_name
            .as_ref()
            .and_then(|(_, call_id, ..)| call_id.as_deref())
        {
            Some(call_id) => call_id.to_string(),
            None => self.idents.token(),
        };
        if let Some(located) = self.located_mut(key, leg) {
            located.call_id = Some(call_id.as_str().into());
        }
        let contact = self.contact(target, sips);
        let via = format!(
            "SIP/2.0/{} {host};branch={branch};rport",
            target.protocol.via()
        );
        let mut writer = Writer::request(b"INVITE", &uri);
        writer.header("Via", via.as_bytes());
        writer.header("Max-Forwards", max_forwards.to_string().as_bytes());
        writer.header_parts("From", &[b"<", &from_uri, b">;tag=", tag.as_bytes()]);
        writer.header_parts("To", &[b"<", &uri, b">"]);
        writer.header("Call-ID", call_id.as_bytes());
        writer.header("CSeq", b"1 INVITE");
        writer.header("Contact", contact.as_bytes());
        self.dialogs.write_session_offer(&mut writer, None);
        if !sdp.is_empty() {
            // Not with a late offer: a reliable 18x could then carry an
            // offer, whose answer would have to go in the PRACK.
            writer.header("Supported", b"100rel");
            writer.header("Content-Type", b"application/sdp");
        }
        let invite = writer.finish(sdp.as_bytes());
        let mut actions = std::mem::take(&mut self.tx_actions);
        let id = self.transactions.send_request(
            b"INVITE",
            branch.as_bytes(),
            &invite,
            target,
            target.reliability(),
            &mut actions,
        );
        self.track_stream(id, target);
        self.client_tx.insert(id, (key, leg, Sent::Invite));
        let now = self.now;
        let timer_c = self.config.timer_c;
        if let Some(sip) = self.leg_mut(key, leg) {
            sip.invite = invite.into();
            sip.invite_tx = Some(id);
            sip.no_answer_at = Some(now + timer_c);
        }
        let check = self.no_answer_check(timer_c);
        self.wheel.set(now, check, Due::NoAnswer(key, leg));
        // A callee by name has its response and connect times at each
        // address.
        if let Some((_, _, attempt, response, connect)) = by_name {
            let streamed = target.protocol != Protocol::Udp;
            for (time, limit) in [
                (response, Limit::Response),
                (connect.filter(|_| streamed), Limit::Connect),
            ] {
                if let Some(time) = time {
                    self.wheel
                        .set(now, time, Due::Callee(key, leg, limit, attempt));
                }
            }
        }
        self.tx_done(&mut actions, None, media);
        self.tx_actions = actions;
    }

    /// Gives up on a callee's INVITE that has no final response: CANCEL now
    /// if a provisional response came, or as soon as one comes (RFC 3261
    /// 9.1).
    fn cancel_callee<M: Media>(&mut self, key: u64, leg: LegId, media: &mut M) {
        let Some(sip) = self.leg_mut(key, leg) else {
            return;
        };
        if sip.provisional {
            self.send_cancel(key, leg, media);
        } else {
            sip.cancel_waiting = true;
        }
    }

    /// CANCEL for our INVITE: the same Request-URI, Via, From, To, Call-ID
    /// and CSeq number (RFC 3261 9.1).
    fn send_cancel<M: Media>(&mut self, key: u64, leg: LegId, media: &mut M) {
        let Some(sip) = self.calls.get(&key).map(|slot| &slot.legs[leg]) else {
            return;
        };
        let peer = sip.peer;
        // Our INVITE cannot be read again only if we wrote it wrong
        // (TF-20): with no CANCEL to send, it is given up at once, so
        // nothing waits on it for ever.
        let Some((cancel, branch)) = self.cancel_for(&sip.invite) else {
            return self.cancel_give_up(key, leg, media);
        };
        let mut actions = std::mem::take(&mut self.tx_actions);
        let id = self.transactions.send_request(
            b"CANCEL",
            &branch,
            &cancel,
            peer,
            peer.reliability(),
            &mut actions,
        );
        self.track_stream(id, peer);
        self.client_tx.insert(id, (key, leg, Sent::Other));
        self.tx_done(&mut actions, None, media);
        self.tx_actions = actions;
        let give_up = self.config.timers.t1 * 64;
        self.wheel
            .set(self.now, give_up, Due::CancelGiveUp(key, leg));
    }

    /// CANCEL for our INVITE `invite`, and its branch: the same
    /// Request-URI, Via, From, To, Call-ID and CSeq number (RFC 3261 9.1).
    fn cancel_for(&self, invite: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        let invite = parse_datagram(invite, &self.limits).ok()?;
        let (StartLine::Request { uri, .. }, Some(branch)) =
            (invite.start_line, invite.top_via.branch)
        else {
            return None;
        };
        let mut writer = Writer::request(b"CANCEL", uri);
        writer.copy(&invite, HeaderId::Via);
        writer.header("Max-Forwards", b"70");
        writer.copy(&invite, HeaderId::From);
        writer.copy(&invite, HeaderId::To);
        writer.copy(&invite, HeaderId::CallId);
        writer.header_parts(
            "CSeq",
            &[invite.cseq.number.to_string().as_bytes(), b" CANCEL"],
        );
        Some((writer.finish(b"").to_vec(), branch.to_vec()))
    }

    /// No final response 64*T1 after our CANCEL: the callee is gone, so the
    /// INVITE is given up (RFC 3261 9.1), and with it the call's slot.
    fn cancel_give_up<M: Media>(&mut self, key: u64, leg: LegId, media: &mut M) {
        let Some(sip) = self.calls.get(&key).map(|slot| &slot.legs[leg]) else {
            return;
        };
        if sip.final_done {
            return;
        }
        let Some(id) = sip.invite_tx else {
            return;
        };
        // Read before the transaction ends, which may release the slot.
        let invite = self.leg_mut(key, leg).map(|sip| {
            sip.final_done = true;
            sip.invite.clone()
        });
        let mut actions = std::mem::take(&mut self.tx_actions);
        self.transactions.transport_failed(id, &mut actions);
        self.tx_done(&mut actions, None, media);
        self.tx_actions = actions;
        self.end_early_forks(invite.as_deref(), media);
        self.release_if_done(key);
    }

    /// Ends the early dialogs that provisional responses with a tag made,
    /// one for each fork, to our INVITE `invite`, when no final response
    /// will end them.
    fn end_early_forks<M: Media>(&mut self, invite: Option<&[u8]>, media: &mut M) {
        let Some(Ok(invite)) = invite.map(|invite| parse_datagram(invite, &self.limits)) else {
            return;
        };
        if let Some(tag) = invite.from_tag {
            let mut actions = std::mem::take(&mut self.dialog_actions);
            self.dialogs
                .end_early_forks(invite.call_id, tag, &mut actions);
            self.dialog_done(&mut actions, media);
            self.dialog_actions = actions;
        }
    }

    /// Removes an ended call once no callee INVITE of it waits for a final
    /// response. Until then, a late 1xx still gets its CANCEL and a late 2xx
    /// its BYE.
    fn release_if_done(&mut self, key: u64) {
        let Some(slot) = self.calls.get(&key) else {
            return;
        };
        if !slot.done {
            return;
        }
        let waiting = slot.legs.iter().any(|leg| {
            !leg.final_done
                && leg
                    .invite_tx
                    .is_some_and(|id| self.client_tx.contains_key(&id))
        });
        if !waiting {
            self.calls.remove(&key);
        }
    }

    fn send_bye<M: Media>(&mut self, key: u64, leg: LegId, media: &mut M) {
        let Some(dialog) = self.calls.get(&key).and_then(|slot| slot.legs[leg].dialog) else {
            return;
        };
        if self.dialogs.stored_2xx(dialog).is_some() {
            // Our 2xx is not acknowledged yet. A BYE now would end the
            // dialog the caller may not know of (RFC 3261 15).
            self.bye_after_ack.insert(dialog, ());
            return;
        }
        if let Some(id) = self.bye_in(dialog, media) {
            self.client_tx.insert(id, (key, leg, Sent::Other));
        }
    }

    /// Sends BYE in a dialog, which ends it, and returns its transaction.
    fn bye_in<M: Media>(&mut self, dialog: DialogId, media: &mut M) -> Option<TransactionId> {
        let flow = self.dialogs.flow(dialog)?;
        let branch = self.idents.branch();
        let via = format!(
            "SIP/2.0/{} {};branch={branch};rport",
            flow.protocol.via(),
            self.host_port(flow)
        );
        let mut actions = std::mem::take(&mut self.dialog_actions);
        let request = self
            .dialogs
            .request(dialog, b"BYE", via.as_bytes(), &[], b"", &mut actions);
        self.dialog_done(&mut actions, media);
        self.dialog_actions = actions;
        let request = request.ok()?;
        let mut actions = std::mem::take(&mut self.tx_actions);
        let id = self.transactions.send_request(
            b"BYE",
            branch.as_bytes(),
            &request,
            flow,
            flow.reliability(),
            &mut actions,
        );
        self.track_stream(id, flow);
        self.tx_done(&mut actions, None, media);
        self.tx_actions = actions;
        Some(id)
    }

    /// The SDP to answer a re-offer with, or `None` for 488. A refresh with
    /// the same `o=` version, or a re-INVITE with no SDP, gets our last SDP
    /// again; a changed offer goes to the call, which answers it locally.
    fn reoffer<M: Media>(
        &mut self,
        key: u64,
        leg: LegId,
        body: &[u8],
        media: &mut M,
    ) -> Option<String> {
        let slot = self.calls.get_mut(&key)?;
        let sip = &mut slot.legs[leg].media;
        if body.is_empty() {
            return Some(sip.last_sent().to_owned());
        }
        if let Ok(Reoffer::Unchanged(sdp)) = sip.reoffer(body) {
            return Some(sdp.to_owned());
        }
        let offer = sip.read_offer(body).ok()?;
        let answer = slot.call.reoffer(leg, &offer, media).ok()?;
        Some(slot.legs[leg].media.write_answer(&answer).to_owned())
    }

    /// Matches a PRACK's RAck to the reliable response waiting for it.
    fn prack(&mut self, key: u64, leg: LegId, message: &Message<'_>) -> bool {
        let rack = message
            .header_named(b"RAck")
            .map(|header| header.value.to_vec())
            .unwrap_or_default();
        let mut parts = rack
            .split(|byte| byte.is_ascii_whitespace())
            .filter(|part| !part.is_empty());
        let (Some(rseq), Some(cseq), Some(method)) = (
            parts.next().and_then(leading_number),
            parts.next().and_then(leading_number),
            parts.next(),
        ) else {
            return false;
        };
        let Some(sip) = self.leg_mut(key, leg) else {
            return false;
        };
        match &sip.reliable {
            Some(pending)
                if pending.rseq == rseq && pending.cseq == cseq && method == b"INVITE" =>
            {
                sip.reliable = None;
                true
            }
            _ => false,
        }
    }

    /// Sends responses held for a PRACK, up to the next reliable one.
    fn release_held<M: Media>(&mut self, key: u64, leg: LegId, media: &mut M) {
        loop {
            let Some(sip) = self.leg_mut(key, leg) else {
                return;
            };
            if sip.reliable.is_some() || sip.final_done {
                return;
            }
            let Some(held) = sip.held.pop_front() else {
                return;
            };
            self.respond_caller(
                key,
                leg,
                held.code,
                &held.reason,
                held.sdp.as_deref(),
                media,
            );
        }
    }

    /// Resends a reliable provisional response, or fails the call when no
    /// PRACK came in 64*T1 (RFC 3262 3).
    fn reliable_timer<M: Media>(&mut self, key: u64, leg: LegId, rseq: u32, media: &mut M) {
        let now = self.now;
        let Some(sip) = self.leg_mut(key, leg) else {
            return;
        };
        let Some(pending) = sip.reliable.as_mut().filter(|pending| pending.rseq == rseq) else {
            return;
        };
        if sip.final_done {
            // A final response went out meanwhile, as a 2xx may when this
            // one carried no SDP. It ends the resends (RFC 3262 3), and
            // the call goes on, or has ended already.
            sip.reliable = None;
            sip.held.clear();
            return;
        }
        if now >= pending.deadline {
            sip.reliable = None;
            sip.held.clear();
            return self.end_call(key, Cause::Internal, media);
        }
        pending.interval *= 2;
        // The next resend, or the deadline if that comes first.
        let wait = pending
            .interval
            .min(pending.deadline.saturating_duration_since(now));
        let (bytes, peer) = (pending.response.to_vec(), sip.peer);
        self.transport.send(&bytes, peer);
        self.wheel.set(now, wait, Due::Reliable(key, leg, rseq));
    }

    /// Timer C ran out: a callee rang for too long with no final response,
    /// as when it, or the caller, has gone. Cancel it and end the attempt.
    fn no_answer_timer<M: Media>(&mut self, key: u64, leg: LegId, media: &mut M) {
        let now = self.now;
        let Some(sip) = self.leg_mut(key, leg) else {
            return;
        };
        if sip.ended || sip.answered || sip.final_done {
            return;
        }
        let Some(at) = sip.no_answer_at else {
            return;
        };
        if now < at {
            // Not due yet: a provisional response moved it on, or it is
            // looked at every 64*T1. Timers are never cancelled, so look
            // again later.
            let check = self.no_answer_check(at - now);
            self.wheel.set(now, check, Due::NoAnswer(key, leg));
            return;
        }
        sip.ended = true;
        self.cancel_callee(key, leg, media);
        self.ended_by(key, None);
        self.call_event(key, leg, Event::Ended(Cause::NoAnswer), media);
    }

    /// How long until Timer C is looked at, for a time `left` until it is
    /// due: at most 64*T1. An answered call's timer, which the wheel cannot
    /// cancel, then waits 32 s in the queues and not the whole Timer C of
    /// 181 s; a callee that rings long costs one look every 32 s. 64*T1 is
    /// a length the wheel already has a queue for.
    fn no_answer_check(&self, left: Duration) -> Duration {
        left.min(self.config.timers.t1 * 64)
    }

    /// PRACK for a callee's reliable provisional response (RFC 3262 4), in
    /// the dialog of the fork that sent it.
    fn send_prack<M: Media>(
        &mut self,
        key: u64,
        leg: LegId,
        dialog: DialogId,
        rseq: u32,
        cseq: u32,
        media: &mut M,
    ) {
        let Some(flow) = self.dialogs.flow(dialog) else {
            return;
        };
        let branch = self.idents.branch();
        let via = format!(
            "SIP/2.0/{} {};branch={branch};rport",
            flow.protocol.via(),
            self.host_port(flow)
        );
        let rack = format!("{rseq} {cseq} INVITE");
        let mut actions = std::mem::take(&mut self.dialog_actions);
        let request = self.dialogs.request(
            dialog,
            b"PRACK",
            via.as_bytes(),
            &[("RAck", rack.as_bytes())],
            b"",
            &mut actions,
        );
        self.dialog_done(&mut actions, media);
        self.dialog_actions = actions;
        let Ok(request) = request else {
            return;
        };
        let mut actions = std::mem::take(&mut self.tx_actions);
        let id = self.transactions.send_request(
            b"PRACK",
            branch.as_bytes(),
            &request,
            flow,
            flow.reliability(),
            &mut actions,
        );
        self.track_stream(id, flow);
        self.client_tx.insert(id, (key, leg, Sent::Other));
        self.tx_done(&mut actions, None, media);
        self.tx_actions = actions;
    }

    /// A session refresh (RFC 4028): a re-INVITE with the SDP we last sent
    /// this leg, unchanged, so the other side has nothing to renegotiate.
    fn send_refresh<M: Media>(&mut self, dialog: DialogId, media: &mut M) {
        let Some(&(key, leg)) = self.by_dialog.get(&dialog) else {
            return;
        };
        let Some(sdp) = self
            .calls
            .get(&key)
            .map(|slot| slot.legs[leg].media.last_sent().to_owned())
        else {
            return;
        };
        let Some(flow) = self.dialogs.flow(dialog) else {
            return;
        };
        let branch = self.idents.branch();
        let via = format!(
            "SIP/2.0/{} {};branch={branch};rport",
            flow.protocol.via(),
            self.host_port(flow)
        );
        let mut actions = std::mem::take(&mut self.dialog_actions);
        let request = self.dialogs.request(
            dialog,
            b"INVITE",
            via.as_bytes(),
            &[("Content-Type", b"application/sdp")],
            sdp.as_bytes(),
            &mut actions,
        );
        self.dialog_done(&mut actions, media);
        self.dialog_actions = actions;
        let Ok(request) = request else {
            // A re-INVITE is in progress either way; it refreshes the session.
            return;
        };
        let mut actions = std::mem::take(&mut self.tx_actions);
        let id = self.transactions.send_request(
            b"INVITE",
            branch.as_bytes(),
            &request,
            flow,
            flow.reliability(),
            &mut actions,
        );
        self.track_stream(id, flow);
        self.client_tx.insert(id, (key, leg, Sent::Refresh(dialog)));
        self.tx_done(&mut actions, None, media);
        self.tx_actions = actions;
    }

    /// An error from waiting on or reading the socket. It is counted. One
    /// that leaves the socket unusable is returned, and ends `run`; any
    /// other passes, and the core goes on.
    pub fn socket_error(&mut self, error: std::io::Error) -> std::io::Result<()> {
        self.stats.socket_errors += 1;
        if udp_batch::is_fatal(&error) {
            return Err(error);
        }
        Ok(())
    }

    /// Starts a response to the request being handled, whose top Via says
    /// where it came from.
    ///
    /// Every response but `100` carries a To tag (RFC 3261 8.2.6.2): ours
    /// when the request's To had none and the caller gives none.
    pub(crate) fn response_to(
        &mut self,
        message: &Message<'_>,
        code: u16,
        reason: &[u8],
        to_tag: Option<&[u8]>,
    ) -> Writer {
        let ours = (to_tag.is_none() && message.to_tag.is_none() && code > 100)
            .then(|| self.idents.token());
        let to_tag = to_tag.or(ours.as_ref().map(|tag| tag.as_bytes()));
        Writer::response_to(message, self.source.peer, code, reason, to_tag)
    }

    /// A response with no body to a request we will not pass on.
    fn reply<M: Media>(
        &mut self,
        id: TransactionId,
        message: &Message<'_>,
        code: u16,
        reason: &[u8],
        media: &mut M,
    ) {
        let response = self.response_to(message, code, reason, None).finish(b"");
        self.respond(id, code, &response, media);
    }

    fn respond<M: Media>(&mut self, id: TransactionId, code: u16, response: &[u8], media: &mut M) {
        let mut actions = std::mem::take(&mut self.tx_actions);
        self.transactions.respond(id, code, response, &mut actions);
        self.tx_done(&mut actions, None, media);
        self.tx_actions = actions;
    }

    // ---- Actions from the layers below ----

    fn tx_done<M: Media>(
        &mut self,
        actions: &mut Vec<TxAction>,
        response: Option<&Message<'_>>,
        media: &mut M,
    ) {
        for action in std::mem::take(actions) {
            match action {
                TxAction::Send(id) => {
                    if let Some((bytes, to)) = self.transactions.outgoing(id) {
                        let leg = self.client_tx.get(&id).map(|&(key, leg, _)| (key, leg));
                        let expect = match self.register_tx.get(&id) {
                            Some(registration) => {
                                trunks::expect_for(&self.registrations, *registration, to)
                            }
                            None => expect_for(&self.calls, leg, to),
                        };
                        match expect {
                            Some(expect) => self.transport.send_checked(bytes, to, expect),
                            None => self.transport.send(bytes, to),
                        }
                        let kept = self
                            .via_named
                            .get(&id)
                            .map(|via| (via.clone(), Box::<[u8]>::from(bytes), to));
                        self.transactions.sent(id);
                        if let Some((via, bytes, to)) = kept {
                            self.keep_reply(id, via, bytes, to);
                        }
                    }
                }
                TxAction::SendAck(id) => {
                    if let Some(response) = response {
                        self.ack_error(id, response);
                    }
                }
                TxAction::SetTimer(id, timer, after) => {
                    self.wheel.set(self.now, after, Due::Tx(id, timer));
                }
                TxAction::TimedOut(id) => {
                    if self.register_tx.contains_key(&id) {
                        self.register_timed_out(id, media);
                    }
                    if let Some(&(_, _, Sent::Refresh(dialog))) = self.client_tx.get(&id) {
                        let mut more = Vec::new();
                        self.dialogs.request_failed(dialog, &mut more);
                        self.dialog_done(&mut more, media);
                    }
                    if let Some(&(_, _, Sent::Pass(signal))) = self.client_tx.get(&id) {
                        self.far_side_silent(signal, media);
                    }
                    if let Some(&(key, leg, Sent::Invite)) = self.client_tx.get(&id) {
                        let live = self
                            .leg_mut(key, leg)
                            .is_some_and(|sip| !sip.ended && !sip.answered);
                        // No response at all: a callee by name goes on to
                        // its next address (RFC 3263 4.3).
                        if live && !self.try_next(key, leg, Cause::NoAnswer, media) {
                            if let Some(sip) = self.leg_mut(key, leg) {
                                sip.ended = true;
                            }
                            self.ended_by(key, None);
                            self.call_event(key, leg, Event::Ended(Cause::NoAnswer), media);
                        }
                    }
                }
                TxAction::Terminated(id) => {
                    self.untrack_stream(id);
                    self.via_named.remove(&id);
                    self.register_tx.remove(&id);
                    let client = self.client_tx.remove(&id);
                    self.server_tx.remove(&id);
                    if let Some((key, leg, Sent::Invite)) = client {
                        // Our INVITE is over. If the call never had its
                        // final response, whatever ended the transaction,
                        // the early dialogs of its forks end with it.
                        let unanswered = self.leg_mut(key, leg).and_then(|sip| {
                            (!sip.final_done).then(|| {
                                sip.final_done = true;
                                sip.invite.clone()
                            })
                        });
                        if unanswered.is_some() {
                            self.end_early_forks(unanswered.as_deref(), media);
                        }
                        self.release_if_done(key);
                    }
                }
                TxAction::SendLateTrying(id) => {
                    // Only a signal waits this long for its answer; every
                    // other non-INVITE is answered at once.
                    self.late_trying(id, media);
                }
            }
        }
    }

    fn dialog_done<M: Media>(&mut self, actions: &mut Vec<DialogAction>, media: &mut M) {
        for action in std::mem::take(actions) {
            match action {
                DialogAction::Resend2xx(id) => {
                    if let Some((bytes, to)) = self.dialogs.stored_2xx(id) {
                        let bytes = bytes.to_vec();
                        self.transport.send(&bytes, to);
                    }
                }
                DialogAction::SendAck(id) => {
                    // A late-offer callee's ACK carries our answer, which
                    // waits for the caller's ACK.
                    if let Some(&(key, leg)) = self.by_dialog.get(&id) {
                        let callee = self
                            .calls
                            .get(&key)
                            .is_some_and(|slot| slot.call.role(leg) == Some(Role::Callee));
                        if let Some(sip) = self.leg_mut(key, leg).filter(|sip| callee && sip.late) {
                            sip.pending_ack = Some(id);
                            continue;
                        }
                    }
                    let Some(flow) = self.dialogs.flow(id) else {
                        continue;
                    };
                    let via = format!(
                        "SIP/2.0/{} {};branch={};rport",
                        flow.protocol.via(),
                        self.host_port(flow),
                        self.idents.branch()
                    );
                    let mut more = Vec::new();
                    if let Ok(ack) = self.dialogs.ack(id, via.as_bytes(), &[], b"", &mut more) {
                        let ack = ack.to_vec();
                        let leg = self.by_dialog.get(&id).copied();
                        self.send_to(&ack, flow, leg);
                    }
                    actions.extend(more);
                }
                DialogAction::ResendAck(id) => {
                    if let Some((bytes, to)) = self.dialogs.stored_ack(id) {
                        let bytes = bytes.to_vec();
                        let leg = self.by_dialog.get(&id).copied();
                        self.send_to(&bytes, to, leg);
                    }
                }
                DialogAction::SetTimer(id, timer, after) => {
                    self.set_dialog_timer(id, timer, after);
                }
                DialogAction::NoAck(id) => {
                    if self.bye_after_ack.remove(&id).is_some() {
                        self.bye_in(id, media);
                    }
                    if let Some(&(key, _)) = self.by_dialog.get(&id) {
                        self.end_call(key, Cause::Internal, media);
                    }
                }
                DialogAction::SessionExpired(id) => {
                    // No refresh came: the other side is gone (RFC 4028 10).
                    if let Some(&(key, _)) = self.by_dialog.get(&id) {
                        self.end_call(key, Cause::Unreachable, media);
                    }
                }
                DialogAction::RefreshSession(id)
                | DialogAction::RetryRefresh(id, sip_dialog::Refresh::Invite) => {
                    self.send_refresh(id, media);
                }
                DialogAction::RetryRefresh(_, sip_dialog::Refresh::Update) => {
                    // We refresh with re-INVITE only.
                }
                DialogAction::Terminated(id, ended) => {
                    self.bye_after_ack.remove(&id);
                    if let Some((key, leg)) = self.by_dialog.remove(&id) {
                        // A refresh got 408 or 481, or timed out: the peer has
                        // lost the dialog (RFC 3261 12.2.1.2).
                        if ended == Ended::Gone {
                            if let Some(sip) = self.leg_mut(key, leg) {
                                sip.ended = true;
                            }
                            self.ended_by(key, None);
                            self.call_event(key, leg, Event::Ended(Cause::Unreachable), media);
                        }
                    }
                }
            }
        }
        // Timers set while handling ACK actions above.
        if !actions.is_empty() {
            let mut more = std::mem::take(actions);
            self.dialog_done(&mut more, media);
        }
    }

    /// ACK for a non-2xx final response to our INVITE (RFC 3261 17.1.1.3):
    /// the INVITE's Request-URI, top Via, From, Call-ID and CSeq number, and
    /// the response's To.
    fn ack_error(&mut self, id: TransactionId, response: &Message<'_>) {
        let Some((invite, to)) = self.transactions.outgoing(id) else {
            return;
        };
        let invite = invite.to_vec();
        let Ok(invite) = parse_datagram(&invite, &self.limits) else {
            return;
        };
        let StartLine::Request { uri, .. } = invite.start_line else {
            return;
        };
        let mut writer = Writer::request(b"ACK", uri);
        if let Some(via) = invite.header(HeaderId::Via) {
            writer.header("Via", via.value);
        }
        writer.header("Max-Forwards", b"70");
        writer.copy(&invite, HeaderId::From);
        writer.copy(response, HeaderId::To);
        writer.copy(&invite, HeaderId::CallId);
        writer.header_parts(
            "CSeq",
            &[invite.cseq.number.to_string().as_bytes(), b" ACK"],
        );
        let ack = writer.finish(b"");
        let leg = self.client_tx.get(&id).map(|&(key, leg, _)| (key, leg));
        self.send_to(&ack, to, leg);
    }

    // ---- Small helpers ----

    /// Sends to `to`, a message for `leg` where it is one: over TLS
    /// checked as its callee asks (`Aimed::expect`).
    fn send_to(&mut self, bytes: &[u8], to: Flow, leg: Option<(u64, LegId)>) {
        match expect_for(&self.calls, leg, to) {
            Some(expect) => self.transport.send_checked(bytes, to, expect),
            None => self.transport.send(bytes, to),
        }
    }

    /// A callee by name, as it stands.
    fn located_mut(&mut self, key: u64, leg: LegId) -> Option<&mut Located> {
        self.calls
            .get_mut(&key)?
            .legs
            .get_mut(leg)?
            .aimed
            .as_mut()?
            .name
            .as_mut()
    }

    /// What the node can reach by a name: its transports, and the families
    /// it has an address in.
    fn can(&self, names: &names::Names) -> sip_dns::Can {
        sip_dns::Can {
            udp: true,
            tcp: true,
            tls: names.tls(),
            v4: self.config.advertise_v4.is_some(),
            v6: self.config.advertise_v6.is_some(),
        }
    }

    fn leg_mut(&mut self, key: u64, leg: LegId) -> Option<&mut SipLeg> {
        self.calls.get_mut(&key)?.legs.get_mut(leg)
    }

    fn advertise(&self, family: Family) -> Option<IpAddr> {
        match family {
            Family::V4 => self.config.advertise_v4,
            Family::V6 => self.config.advertise_v6,
        }
    }

    /// Our address and port toward `peer`, in its family and over its
    /// protocol.
    fn host_port(&self, peer: Flow) -> Rc<str> {
        self.ours(peer, false).0.clone()
    }

    /// Our Contact toward `peer`, in angle brackets: a `sips:` URI where
    /// `sips`, which is over TLS whatever `peer`'s protocol.
    fn contact(&self, peer: Flow, sips: bool) -> Rc<str> {
        self.ours(peer, sips).1.clone()
    }

    fn ours(&self, peer: Flow, sips: bool) -> &(Rc<str>, Rc<str>) {
        let entry = match (peer.protocol, sips) {
            (_, true) => 3,
            (Protocol::Udp, false) => 0,
            (Protocol::Tcp, false) => 1,
            (Protocol::Tls, false) => 2,
        };
        &self.ours[usize::from(Family::of(peer.peer.ip()) == Family::V6)][entry]
    }

    /// Where new calls go: the route, over its protocol, on no connection
    /// yet.
    fn route(&self) -> Flow {
        Flow {
            protocol: self.config.route_protocol,
            peer: self.config.route,
            connection: 0,
        }
    }
}

impl SipLeg {
    /// What is kept for the fork with this dialog, made on first use. The
    /// dialog layer limits the forks of one INVITE (`MAX_EARLY_FORKS`).
    fn fork(&mut self, dialog: DialogId) -> &mut Fork {
        let at = match self.forks.iter().position(|fork| fork.dialog == dialog) {
            Some(at) => at,
            None => {
                self.forks.push(Fork {
                    dialog,
                    last_rseq: None,
                    answer: None,
                });
                self.forks.len() - 1
            }
        };
        &mut self.forks[at]
    }

    fn new(
        media: SipMedia,
        peer: Flow,
        tag: String,
        invite: Box<[u8]>,
        invite_tx: Option<TransactionId>,
    ) -> Self {
        Self {
            media,
            peer,
            tag,
            invite,
            invite_tx,
            dialog: None,
            final_done: false,
            answered: false,
            provisional: false,
            cancel_waiting: false,
            ended: false,
            late: false,
            pending_ack: None,
            head: Box::default(),
            cseq: 1,
            rel_supported: false,
            rel_required: false,
            // Drawn on first use; most calls never send a reliable 18x.
            next_rseq: 0,
            reliable: None,
            held: std::collections::VecDeque::new(),
            forks: Vec::new(),
            no_answer_at: None,
            user: None,
            sips: false,
            aimed: None,
        }
    }
}

/// Maps keyed by values this core makes itself (transaction, dialog, call
/// and relay endpoint IDs), which no peer can choose. So a fast hasher is
/// safe, and the default one, built to resist chosen keys, is not needed.
type Map<K, V> = HashMap<K, V, BuildHasherDefault<IdHasher>>;

/// Multiply and rotate, as in the Fx hash used inside rustc.
#[derive(Default)]
struct IdHasher(u64);

impl Hasher for IdHasher {
    /// Rotated, as rustc's own hash has been since its version 2: a map
    /// picks a bucket by the low bits, and a product's low bits depend only
    /// on the key's low bits. An ID with its core in the low byte, such as
    /// a call's or a relay leg's, then fell into a 256th of the buckets.
    fn finish(&self) -> u64 {
        self.0.rotate_left(26)
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.write_u64(u64::from(byte));
        }
    }

    fn write_u64(&mut self, value: u64) {
        self.0 = (self.0.rotate_left(5) ^ value).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }

    fn write_u32(&mut self, value: u32) {
        self.write_u64(u64::from(value));
    }

    fn write_usize(&mut self, value: usize) {
        self.write_u64(value as u64);
    }
}

/// Where the answers to a request on a stream go once its connection has
/// closed: the address it came from with the port its top Via names, or
/// the protocol's default (RFC 3261 18.2.2). The connection itself is used
/// while it is open (`Flow`). On UDP, the flow it came on.
fn reply_flow(message: &Message<'_>, from: Flow) -> Flow {
    if from.protocol == Protocol::Udp {
        return from;
    }
    let port = message.top_via.port.unwrap_or(default_port(from.protocol));
    Flow {
        peer: SocketAddr::new(from.peer.ip(), port),
        ..from
    }
}

/// Where our requests in the dialog a request makes go once its
/// connection has closed: its top Record-Route, or with none its Contact
/// (RFC 3261 12.2.1.1), where that names an IP address; else where its
/// answers go. Where it names a host and `names` is on, what is looked up
/// for it as well, over the same transport. On UDP the flow it came on,
/// as before.
fn dialog_target(
    message: &Message<'_>,
    reply: Flow,
    names: bool,
) -> (Flow, Option<sip_dns::Target>) {
    if reply.protocol == Protocol::Udp {
        return (reply, None);
    }
    let first = |id| message.header_values(id).next().and_then(uri_of);
    let Some(uri) = first(HeaderId::RecordRoute).or_else(|| first(HeaderId::Contact)) else {
        return (reply, None);
    };
    if let Some(peer) = uri_address(uri, default_port(reply.protocol)) {
        let peer = canonical(peer);
        return (Flow { peer, ..reply }, None);
    }
    let named = names
        .then(|| name_target_of(uri))
        .flatten()
        .map(|named| sip_dns::Target {
            transport: Some(dns_transport(reply.protocol)),
            sips: reply.protocol == Protocol::Tls,
            ..named.target
        });
    (reply, named)
}

/// What a request's top Via is looked up as for its responses, where it
/// names a host (RFC 3263 5): at its port, or by SRV for `protocol`
/// where it has none.
fn via_target(message: &Message<'_>, protocol: Protocol) -> Option<sip_dns::Target> {
    let host = core::str::from_utf8(message.top_via.host).ok()?;
    if host.starts_with('[') || host.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(sip_dns::Target {
        host: sip_dns::Name::new(host)?,
        port: message.top_via.port,
        transport: Some(dns_transport(protocol)),
        sips: protocol == Protocol::Tls,
    })
}

fn dns_transport(protocol: Protocol) -> sip_dns::Transport {
    match protocol {
        Protocol::Udp => sip_dns::Transport::Udp,
        Protocol::Tcp => sip_dns::Transport::Tcp,
        Protocol::Tls => sip_dns::Transport::Tls,
    }
}

fn default_port(protocol: Protocol) -> u16 {
    match protocol {
        Protocol::Tls => 5061,
        _ => 5060,
    }
}

/// The address a SIP URI names, if its host is an IP address:
/// `sip:user@192.0.2.1:5070;transport=tcp`, `sip:[2001:db8::1]`.
fn uri_address(uri: &[u8], default_port: u16) -> Option<SocketAddr> {
    let text = std::str::from_utf8(uri).ok()?;
    let rest = text
        .strip_prefix("sip:")
        .or_else(|| text.strip_prefix("sips:"))?;
    let rest = rest.rsplit_once('@').map_or(rest, |(_, host)| host);
    let end = rest.find([';', '?', '>']).unwrap_or(rest.len());
    let host_port = &rest[..end];
    if let Some(bracketed) = host_port.strip_prefix('[') {
        let (ip, after) = bracketed.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(port) => port.parse().ok()?,
            None if after.is_empty() => default_port,
            None => return None,
        };
        return Some(SocketAddr::new(IpAddr::V6(ip.parse().ok()?), port));
    }
    let (host, port) = match host_port.rsplit_once(':') {
        Some((host, port)) => (host, port.parse().ok()?),
        None => (host_port, default_port),
    };
    Some(SocketAddr::new(IpAddr::V4(host.parse().ok()?), port))
}

/// A URI our own messages can carry in angle brackets: a scheme we take,
/// and no character that would end it or the header early.
fn plain_uri(uri: &[u8]) -> bool {
    let lower = |prefix: &[u8]| {
        uri.len() > prefix.len() && uri[..prefix.len()].eq_ignore_ascii_case(prefix)
    };
    (lower(b"sip:") || lower(b"sips:") || lower(b"tel:"))
        && uri
            .iter()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'<' | b'>' | b'"'))
}

/// Whether a dialed user can go into our Request-URI as it is: the
/// characters RFC 3261 25.1 allows in `user` (unreserved, escaped and
/// user-unreserved).
fn plain_user(user: &[u8]) -> bool {
    user.iter().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_'
                    | b'.'
                    | b'!'
                    | b'~'
                    | b'*'
                    | b'\''
                    | b'('
                    | b')'
                    | b'%'
                    | b'&'
                    | b'='
                    | b'+'
                    | b'$'
                    | b','
                    | b';'
                    | b'?'
                    | b'/'
            )
    })
}

/// An IPv4 peer on a dual-stack socket appears as `::ffff:a.b.c.d`.
pub fn canonical(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

/// `host:port`, with brackets for IPv6.
fn display_address(address: SocketAddr) -> String {
    address.to_string()
}

/// The leading number of a value such as `1800;refresher=uac`.
fn leading_number(value: &[u8]) -> Option<u32> {
    let end = value
        .iter()
        .position(|&byte| byte == b';')
        .unwrap_or(value.len());
    std::str::from_utf8(&value[..end]).ok()?.trim().parse().ok()
}

/// The user and the address of a target a module gives, `sip:user@host`
/// or `sip:host` with an address for its host and a port or its
/// transport's, and whether it is `sips:`; `None` for one that is not
/// so. A `sips:` target goes over TLS, its transport TCP or none (RFC
/// 3261 26.2.2); `tls` is read as TLS too, though it is no longer to be
/// used (RFC 5630 3.1.4).
fn target_of(target: &[u8]) -> Option<(Box<[u8]>, Flow, bool)> {
    let user = user_of(target);
    if !plain_user(user) {
        return None;
    }
    let (rest, sips) = match target.strip_prefix(b"sips:") {
        Some(rest) => (rest, true),
        None => (target.strip_prefix(b"sip:")?, false),
    };
    let host = match rest.iter().position(|&byte| byte == b'@') {
        Some(at) => &rest[at + 1..],
        None => rest,
    };
    let host = core::str::from_utf8(host).ok()?;
    let host = host.split(['?', '>']).next().unwrap_or(host);
    let mut parts = host.split(';');
    let host = parts.next().unwrap_or(host);
    // Its transport parameter, UDP where it has none (RFC 3263 4.1);
    // for `sips:`, TLS.
    let mut protocol = if sips { Protocol::Tls } else { Protocol::Udp };
    for parameter in parts {
        let (name, value) = parameter.split_once('=').unwrap_or((parameter, ""));
        if name.trim().eq_ignore_ascii_case("transport") {
            protocol = match (value.trim().to_ascii_lowercase().as_str(), sips) {
                ("udp", false) => Protocol::Udp,
                ("tcp", false) => Protocol::Tcp,
                ("tls", _) | ("tcp", true) => Protocol::Tls,
                _ => return None,
            };
        }
    }
    let port = match protocol {
        Protocol::Tls => 5061,
        Protocol::Udp | Protocol::Tcp => 5060,
    };
    let peer = host.parse::<SocketAddr>().ok().or_else(|| {
        let ip = host.trim_start_matches('[').trim_end_matches(']');
        Some(SocketAddr::new(ip.parse().ok()?, port))
    })?;
    Some((
        user.into(),
        Flow {
            protocol,
            peer,
            connection: 0,
        },
        sips,
    ))
}

/// A target whose host is a name, as `name_target_of` reads it.
struct NameTarget {
    user: Box<[u8]>,
    /// What is looked up for it (RFC 3263 4.1: its port and transport as
    /// the URI gives them).
    target: sip_dns::Target,
    /// Our Request-URI, which keeps the name as written.
    request_uri: Box<[u8]>,
}

/// A target whose host is a name. `None` for one whose host is an
/// address, or that cannot be dialed, as `target_of` says.
fn name_target_of(uri: &[u8]) -> Option<NameTarget> {
    use sip_dns::Transport;
    let user = user_of(uri);
    if !plain_user(user) {
        return None;
    }
    let (rest, sips) = match uri.strip_prefix(b"sips:") {
        Some(rest) => (rest, true),
        None => (uri.strip_prefix(b"sip:")?, false),
    };
    let host = match rest.iter().position(|&byte| byte == b'@') {
        Some(at) => &rest[at + 1..],
        None => rest,
    };
    let host = core::str::from_utf8(host).ok()?;
    let host = host.split(['?', '>']).next().unwrap_or(host);
    let mut parts = host.split(';');
    let host_port = parts.next()?;
    let mut transport = None;
    for parameter in parts {
        let (name, value) = parameter.split_once('=').unwrap_or((parameter, ""));
        if name.trim().eq_ignore_ascii_case("transport") {
            transport = Some(match (value.trim().to_ascii_lowercase().as_str(), sips) {
                ("udp", false) => Transport::Udp,
                ("tcp", false) => Transport::Tcp,
                ("tls", _) | ("tcp", true) => Transport::Tls,
                _ => return None,
            });
        }
    }
    let (name, port) = match host_port.rsplit_once(':') {
        Some((name, port)) => (
            name,
            Some(port.parse::<u16>().ok().filter(|&port| port > 0)?),
        ),
        None => (host_port, None),
    };
    if name.starts_with('[') || name.parse::<IpAddr>().is_ok() {
        return None;
    }
    let name = sip_dns::Name::new(name)?;
    let mut request = if sips {
        b"sips:".to_vec()
    } else {
        b"sip:".to_vec()
    };
    if !user.is_empty() {
        request.extend_from_slice(user);
        request.push(b'@');
    }
    request.extend_from_slice(host_port.as_bytes());
    // A `sips:` URI says TLS itself (RFC 5630 5.1.1).
    match transport.filter(|_| !sips) {
        Some(Transport::Udp) => request.extend_from_slice(b";transport=udp"),
        Some(Transport::Tcp) => request.extend_from_slice(b";transport=tcp"),
        Some(Transport::Tls) => request.extend_from_slice(b";transport=tls"),
        None => {}
    }
    Some(NameTarget {
        user: user.into(),
        target: sip_dns::Target {
            host: name,
            port,
            transport,
            sips,
        },
        request_uri: request.into(),
    })
}

/// Where a hop DNS found goes.
fn flow_of(hop: sip_dns::Hop) -> Flow {
    Flow {
        protocol: match hop.transport {
            sip_dns::Transport::Udp => Protocol::Udp,
            sip_dns::Transport::Tcp => Protocol::Tcp,
            sip_dns::Transport::Tls => Protocol::Tls,
        },
        peer: canonical(hop.address),
        connection: 0,
    }
}

/// What a callee's certificate must show over TLS, as `check` says: the
/// domain is its `tls_domain`, or else its host where that is a name. With
/// no check, such a domain; for an address with none, the default.
fn expect_of(check: Option<Check>, tls_domain: Option<&str>, host: Option<&str>) -> Option<Expect> {
    let domain = tls_domain
        .or(host)
        .map(|domain| Expect::Domain(domain.to_ascii_lowercase().into()));
    match check {
        None => domain,
        Some(Check::Nothing) => Some(Expect::Nothing),
        Some(Check::Chain) => Some(Expect::Chain),
        Some(Check::Address) => Some(Expect::Address),
        Some(Check::Domain) => Some(domain.unwrap_or(Expect::Address)),
    }
}

/// What a callee keeps beside its address, where it keeps anything.
fn aimed(expect: Option<Expect>, name: Option<Located>) -> Option<Box<Aimed>> {
    (expect.is_some() || name.is_some()).then(|| Box::new(Aimed { expect, name }))
}

/// What the certificate of `leg`'s callee must show, for a message to it
/// over TLS; `None` for the default.
fn expect_for(calls: &Map<u64, CallSlot>, leg: Option<(u64, LegId)>, to: Flow) -> Option<&Expect> {
    if to.protocol != Protocol::Tls {
        return None;
    }
    let (key, leg) = leg?;
    calls
        .get(&key)?
        .legs
        .get(leg)?
        .aimed
        .as_ref()?
        .expect
        .as_ref()
}

/// The user part of a SIP URI, or nothing.
fn user_of(uri: &[u8]) -> &[u8] {
    let rest = uri
        .strip_prefix(b"sips:")
        .or_else(|| uri.strip_prefix(b"sip:"))
        .unwrap_or(uri);
    match rest.iter().position(|&byte| byte == b'@') {
        Some(at) => &rest[..at],
        None => &[],
    }
}

fn random_u64() -> u64 {
    let mut bytes = [0u8; 8];
    let _ = getrandom::getrandom(&mut bytes);
    u64::from_be_bytes(bytes) >> 1
}

/// A UDP socket as the transport. On a dual-stack IPv6 socket, IPv4 peers
/// are written as IPv4-mapped addresses.
pub struct Udp {
    pub socket: std::net::UdpSocket,
    dual_stack: bool,
    /// What the core sent while handling a batch, sent with `flush`.
    queue: udp_batch::Sender,
}

impl Udp {
    pub fn new(socket: std::net::UdpSocket) -> std::io::Result<Self> {
        let dual_stack = socket.local_addr()?.is_ipv6();
        Ok(Self {
            socket,
            dual_stack,
            queue: udp_batch::Sender::default(),
        })
    }

    /// Sends what is queued, with one system call per batch.
    pub fn flush(&mut self) {
        if !self.queue.is_empty() {
            self.queue.flush(&self.socket);
        }
    }

    /// Datagrams the kernel refused to send.
    pub fn send_errors(&self) -> u64 {
        self.queue.errors
    }
}

impl Transport for Udp {
    /// Sends to UDP flows; a socket has no streams, so others are dropped.
    fn send(&mut self, bytes: &[u8], to: Flow) {
        if to.protocol != Protocol::Udp {
            return;
        }
        let to = to.peer;
        let to = match (self.dual_stack, to.ip()) {
            (true, IpAddr::V4(v4)) => SocketAddr::new(IpAddr::V6(v4.to_ipv6_mapped()), to.port()),
            _ => to,
        };
        self.queue.queue(bytes, to);
    }
}

/// The receive buffer `run` asks for on its socket.
pub const RECEIVE_BUFFER: usize = 8 << 20;

/// Asks for a receive buffer of `RECEIVE_BUFFER` on `socket`, and returns
/// the bytes the kernel keeps for data. It holds a burst while the core is
/// busy, as when it waits on the relay: the default of about 200 KB held
/// some 200 messages, and lost calls at 4,000 a second. Above the system limit,
/// `net.core.rmem_max`, it needs `CAP_NET_ADMIN`; without it the kernel
/// gives its limit.
pub fn size_receive_buffer(socket: &std::net::UdpSocket) -> std::io::Result<usize> {
    // The kernel reports twice what it keeps for data.
    Ok(udp_batch::set_receive_buffer(socket, RECEIVE_BUFFER)? / 2)
}

/// How many full receive batches `run` handles in a row before it fires
/// timers and reads relay events: 256 datagrams, a few milliseconds of work.
/// Without a limit, a core that datagrams reach faster than it handles them
/// never left its receive loop, so nothing was resent or timed out while it
/// was busiest.
pub const BATCHES_PER_TURN: usize = 8;

/// The transport of `run`: the UDP socket, and the streams.
pub struct Net {
    pub udp: Udp,
    pub streams: Streams,
    /// Which core this is, and what it sent on connections another core
    /// holds, for that core to send.
    core: u8,
    outbox: Vec<(u8, Vec<u8>, Flow)>,
}

impl Net {
    /// Sends what is queued, on the socket and the streams.
    pub fn flush(&mut self) {
        self.udp.flush();
        self.streams.flush();
    }
}

impl Transport for Net {
    fn ready(&self, to: Flow) -> bool {
        to.protocol == Protocol::Udp || self.streams.ready(to)
    }

    fn send(&mut self, bytes: &[u8], to: Flow) {
        match to.protocol {
            Protocol::Udp => self.udp.send(bytes, to),
            Protocol::Tcp | Protocol::Tls => {
                let holder = streams::core_of(to.connection);
                if to.connection != 0 && holder != self.core {
                    self.outbox.push((holder, bytes.to_vec(), to));
                } else {
                    self.streams.send(bytes, to);
                }
            }
        }
    }

    /// Over TLS on a connection of this core's, checked as `expect` asks.
    /// A connection another core holds carried its dialog's first
    /// message, checked then.
    fn send_checked(&mut self, bytes: &[u8], to: Flow, expect: &streams::Expect) {
        let holder = streams::core_of(to.connection);
        if to.protocol != Protocol::Tls || (to.connection != 0 && holder != self.core) {
            return self.send(bytes, to);
        }
        self.streams.send_checked(bytes, to, Some(expect));
    }
}

/// How a node stops, shared by its cores: at once with `now`, or by a
/// drain with `drain`. A drain refuses new calls and lets the calls in
/// progress go on until each core holds none, when the node stops by
/// itself; at the deadline every call left is ended, and the node stops
/// once their peers have answered, or `LINGER` later at the most.
///
/// It also carries the cores' counts as they stand, each published about
/// once a second (`stats`), so whoever runs the node can report while it
/// runs, and not only what `run` returns at the end.
#[derive(Debug, Default)]
pub struct Stop {
    /// Each core's counts as it last published them.
    published: std::sync::Mutex<Vec<(u8, Stats)>>,
    now: std::sync::atomic::AtomicBool,
    /// The drain's deadline, once one began.
    drain: std::sync::OnceLock<Instant>,
    /// Cores drained now; the last one to be drained stops the node.
    drained: std::sync::atomic::AtomicUsize,
}

/// How long a node waits past its drain's deadline for the peers of the
/// calls it ended: our BYE over UDP is resent after 0.5 and 1.5 s, so one
/// lost datagram still gets through.
pub const LINGER: Duration = Duration::from_secs(2);

impl Stop {
    pub fn new() -> Self {
        Self::default()
    }

    /// Stops the node at once: every core leaves its loop, whatever it
    /// holds.
    pub fn now(&self) {
        self.now.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// Starts a drain with `within` to run. A drain already begun keeps its
    /// own deadline.
    pub fn drain(&self, within: Duration) {
        let _ = self.drain.set(Instant::now() + within);
    }

    /// Whether the node stops now.
    pub fn stopped(&self) -> bool {
        self.now.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The drain's deadline, once one began.
    pub fn draining(&self) -> Option<Instant> {
        self.drain.get().copied()
    }

    /// The node's counts while it runs: every core's, as last published,
    /// added up. At most about a second old.
    pub fn stats(&self) -> Stats {
        let published = self
            .published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut total = Stats::default();
        for (_, stats) in published.iter() {
            cores::add(&mut total, stats);
        }
        total
    }

    /// One core's counts as they stand now.
    fn publish(&self, core: u8, stats: Stats) {
        let mut published = self
            .published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match published.iter_mut().find(|(number, _)| *number == core) {
            Some(entry) => entry.1 = stats,
            None => published.push((core, stats)),
        }
    }

    /// One core of `cores` is drained now, or no longer. The last to be
    /// drained stops the node.
    fn core_drained(&self, drained: bool, cores: usize) {
        use std::sync::atomic::Ordering;
        if drained {
            if self.drained.fetch_add(1, Ordering::SeqCst) + 1 >= cores {
                self.now();
            }
        } else {
            self.drained.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// Where one core is in the node's drain (`Stop`).
#[derive(Default)]
struct Draining {
    started: bool,
    ended_calls: bool,
    /// Counted in `Stop::drained`.
    drained: bool,
}

impl Draining {
    /// One turn of the drain, after the core's other work: refuse new
    /// calls, end every call at the deadline, tell `stop` whether this core
    /// is drained, and stop the node once the deadline and `LINGER` passed.
    fn turn<T: Transport, M: Media>(
        &mut self,
        stop: &Stop,
        cores: usize,
        core: &mut Core<T>,
        media: &mut M,
        now: Instant,
    ) {
        let Some(until) = stop.draining() else {
            return;
        };
        if !std::mem::replace(&mut self.started, true) {
            core.drain();
        }
        if now >= until && !std::mem::replace(&mut self.ended_calls, true) {
            core.end_every_call(media);
        }
        let drained = core.drained();
        if drained != self.drained {
            self.drained = drained;
            stop.core_drained(drained, cores);
        }
        if now >= until + LINGER {
            stop.now();
        }
    }
}

/// Runs one signaling core on `socket` until `stop` says: datagrams,
/// timers and relay events in one loop. Datagrams come in batches: one
/// poll waits for the first or the next timer, one `recvmmsg` reads up to
/// 32, and what the core sent meanwhile goes out with one `sendmmsg`
/// (`udp-batch`).
pub fn run(
    config: Config,
    socket: std::net::UdpSocket,
    relay: &media_relay::Relay,
    events: &std::sync::mpsc::Receiver<media_relay::Event>,
    stop: &Stop,
) -> std::io::Result<Stats> {
    run_with(
        config,
        socket,
        StreamConfig::default(),
        relay,
        events,
        stop,
        signals::none(),
    )
}

/// How long `run` pauses after a socket error that passes, so one that
/// keeps coming costs little CPU while timers still run nearly on time.
const SOCKET_ERROR_PAUSE: Duration = Duration::from_millis(1);

/// How often `run` closes streams that took too long to open, or idled.
const SWEEP_EVERY: Duration = Duration::from_secs(1);

/// `run`, with TCP and TLS as `streams` says (`streams`), and modules that
/// consume signals (`signal::Module`), in the order they are asked. The
/// socket and every stream share one readiness poll (`mio`); the poll
/// reports a change, so a socket or stream read only in part is read
/// again before the loop waits.
pub fn run_with(
    config: Config,
    socket: std::net::UdpSocket,
    streams: StreamConfig,
    relay: &media_relay::Relay,
    events: &std::sync::mpsc::Receiver<media_relay::Event>,
    stop: &Stop,
    modules: Vec<Box<dyn signal::Module>>,
) -> std::io::Result<Stats> {
    run_core(
        config,
        socket,
        streams,
        relay,
        Some(events),
        stop,
        modules,
        mio::Poll::new()?,
        None,
    )
}

/// One core's loop, alone or beside others (`mesh`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_core(
    config: Config,
    socket: std::net::UdpSocket,
    streams: StreamConfig,
    relay: &media_relay::Relay,
    events: Option<&std::sync::mpsc::Receiver<media_relay::Event>>,
    stop: &Stop,
    modules: Vec<Box<dyn signal::Module>>,
    mut poll: mio::Poll,
    mut mesh: Option<cores::Mesh>,
) -> std::io::Result<Stats> {
    use std::os::fd::AsRawFd;
    let fd = socket.as_raw_fd();
    poll.registry().register(
        &mut mio::unix::SourceFd(&fd),
        streams::UDP,
        mio::Interest::READABLE,
    )?;
    let number = config.core;
    // DNS answers wake this core, which looks at its callees by name.
    if let Some(names) = &config.calling.names {
        let waker = match &mesh {
            Some(mesh) => mesh.waker(),
            None => std::sync::Arc::new(mio::Waker::new(poll.registry(), cores::WAKER)?),
        };
        names.wake_me(waker);
    }
    let streams = Streams::for_core(
        streams,
        poll.registry().try_clone()?,
        number,
        mesh.is_some(),
    )?;
    let net = Net {
        udp: Udp::new(socket.try_clone()?)?,
        streams,
        core: number,
        outbox: Vec::new(),
    };
    let mut core = Core::with_modules(config, net, Instant::now(), modules);
    if let Some(mesh) = &mesh {
        core.steer(mesh.steering.clone());
    }
    // Commands to the relay wake its workers once per batch, at the flushes
    // below, not once each: a call sends about ten.
    let mut media = relay.quiet();
    // The drop count is an observation; a kernel without it still runs.
    let _ = udp_batch::count_drops(&socket);
    let _ = size_receive_buffer(&socket);
    // One byte over the parser's limit, so a datagram too large is seen as
    // such, as with a larger buffer, and refused.
    let mut receiver = udp_batch::Receiver::new(Limits::default().max_datagram + 1);
    let mut ready = mio::Events::with_capacity(256);
    // Datagrams may be waiting from before the socket was registered, and
    // messages from other cores.
    let mut udp_ready = true;
    let mut mail = mesh.is_some();
    let mut swept = Instant::now();
    let cores = mesh
        .as_ref()
        .map_or(1, |mesh| usize::from(mesh.steering.cores()));
    let mut draining = Draining::default();
    while !stop.stopped() {
        let now = Instant::now();
        let wait = if udp_ready || mail || core.transport().streams.pending() {
            Duration::ZERO
        } else {
            core.next_timer()
                .map_or(Duration::from_millis(20), |due| {
                    due.saturating_duration_since(now)
                })
                .min(Duration::from_millis(20))
        };
        // Rounded up to the millisecond, as the poll counts in them, so
        // a timer due in under one does not spin the loop.
        let mut wait = Duration::from_millis(wait.as_micros().div_ceil(1_000) as u64);
        // Other cores wake this one only while it sleeps.
        if let Some(mesh) = &mut mesh {
            if !wait.is_zero() && !mesh.sleep() {
                wait = Duration::ZERO;
                mail = true;
            }
        }
        let polled = poll.poll(&mut ready, Some(wait));
        if let Some(mesh) = &mut mesh {
            mesh.awake();
        }
        match polled {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => {
                core.socket_error(error)?;
                std::thread::sleep(SOCKET_ERROR_PAUSE);
            }
        }
        let now = Instant::now();
        for event in ready.iter() {
            if event.token() == streams::UDP {
                udp_ready = true;
            } else if event.token() == cores::WAKER {
                mail = true;
            } else {
                let readable = event.is_readable() || event.is_read_closed() || event.is_error();
                let writable = event.is_writable() || event.is_error();
                core.transport()
                    .streams
                    .event(event.token(), readable, writable, now);
            }
        }
        if udp_ready {
            let mut emptied = false;
            // Under a storm every batch comes back full. After a few in a
            // row, timers, relay events and the stop flag get their turn.
            for _ in 0..BATCHES_PER_TURN {
                let count = match receiver.receive(&socket) {
                    Ok(count) => count,
                    Err(error) => {
                        core.socket_error(error)?;
                        std::thread::sleep(SOCKET_ERROR_PAUSE);
                        break;
                    }
                };
                for index in 0..count {
                    if let Some(datagram) = receiver.datagram(index) {
                        core.receive(datagram.bytes, datagram.from, Instant::now(), &mut media);
                    }
                }
                core.transport().flush();
                media.flush();
                if let Some(mesh) = &mut mesh {
                    mesh.post(&mut core);
                }
                if count < udp_batch::BATCH {
                    emptied = true;
                    break;
                }
            }
            core.receive_drops(receiver.drops(), Instant::now());
            if emptied {
                udp_ready = false;
                core.caught_up();
            }
        }
        receive_streams(&mut core, &mut media);
        // On every turn, also when nothing woke this core: a core that
        // datagrams keep busy never sleeps, so nobody wakes it (SR-1).
        if let Some(mesh) = &mut mesh {
            mail = mesh.take(&mut core, &mut media);
        }
        let now = Instant::now();
        if now.duration_since(swept) >= SWEEP_EVERY {
            swept = now;
            core.transport().streams.sweep(now);
            let mut stats = core.stats();
            stats.streams = core.transport().streams.stats();
            if let Some(mesh) = &mesh {
                stats.forward_drops = mesh.drops;
            }
            stop.publish(number, stats);
        }
        let failures = core.transport().streams.take_failures();
        for (protocol, peer) in failures {
            core.transport_failed(protocol, peer, now, &mut media);
            if let Some(mesh) = &mut mesh {
                mesh.tell_all(cores::Mail::Failed(protocol, peer));
            }
        }
        core.timers(now, &mut media);
        core.names_changed(now, &mut media);
        core.trunks_changed(now, &mut media);
        if let Some(events) = events {
            while let Ok(event) = events.try_recv() {
                // The core that owns the leg's call acts; the others do
                // not know the leg.
                match event {
                    media_relay::Event::MediaTimeout { leg } => {
                        core.media_timeout(leg, &mut media);
                        if let Some(mesh) = &mut mesh {
                            mesh.tell_all(cores::Mail::MediaTimeout(leg));
                        }
                    }
                    media_relay::Event::Key {
                        leg,
                        event,
                        held_ms,
                    } => {
                        core.key_from_media(leg, event, held_ms, &mut media);
                        if let Some(mesh) = &mut mesh {
                            mesh.tell_all(cores::Mail::Key(leg, event, held_ms));
                        }
                    }
                    media_relay::Event::Heard { leg, stage, report } => {
                        core.heard_from_media(leg, stage, report.bytes(), &mut media);
                        if let Some(mesh) = &mut mesh {
                            mesh.tell_all(cores::Mail::Heard(leg, stage, report));
                        }
                    }
                    media_relay::Event::Latched { .. } => {}
                }
            }
        }
        draining.turn(stop, cores, &mut core, &mut media, now);
        core.transport().flush();
        media.flush();
        if let Some(mesh) = &mut mesh {
            mesh.post(&mut core);
        }
    }
    let mut stats = core.stats();
    stats.streams = core.transport().streams.stats();
    if let Some(mesh) = &mesh {
        stats.forward_drops = mesh.drops;
    }
    stop.publish(number, stats);
    Ok(stats)
}

/// Hands every stream's bytes to the core, one turn's share each.
fn receive_streams<M: Media>(core: &mut Core<Net>, media: &mut M) {
    let mut turns = 0;
    while let Some((id, flow, input)) = core.transport().streams.next_input(Instant::now()) {
        let mut taken = 0;
        let mut close = false;
        while taken < input.len() {
            match core.receive_stream(&input[taken..], flow, Instant::now(), media) {
                Taken::Bytes(count) => taken += count,
                Taken::Incomplete => break,
                Taken::Close => {
                    close = true;
                    break;
                }
            }
        }
        core.transport().streams.taken(id, input, taken, close);
        core.transport().flush();
        // A connection read in part comes back; the UDP socket and the
        // timers get their turn in between.
        turns += 1;
        if turns >= 64 {
            break;
        }
    }
}

/// The methods `new_request` handles; any other gets 501.
fn handles(method: &[u8]) -> bool {
    matches!(
        method,
        b"INVITE" | b"CANCEL" | b"OPTIONS" | b"BYE" | b"INFO" | b"MESSAGE" | b"UPDATE" | b"PRACK"
    )
}

/// A Request-URI we can take: SIP, SIPS or a telephone number (RFC 3261
/// 8.2.2.1; RFC 4475 3.3.2 and 3.3.3).
fn usable_scheme(uri: &[u8]) -> bool {
    [&b"sip"[..], b"sips", b"tel"]
        .iter()
        .any(|known| has_scheme(uri, known))
}

/// Whether `uri`'s scheme is `scheme`, in any case.
fn has_scheme(uri: &[u8], scheme: &[u8]) -> bool {
    uri.len() > scheme.len()
        && uri[scheme.len()] == b':'
        && uri[..scheme.len()].eq_ignore_ascii_case(scheme)
}

/// The option tags in Require that we do not support, for Unsupported:
/// empty when there are none (RFC 3261 8.2.2.3).
fn unsupported_requires(message: &Message<'_>) -> Vec<u8> {
    let mut unsupported = Vec::new();
    for header in message.headers_of(HeaderId::Require) {
        for tag in list_values(header.value) {
            if SUPPORTED
                .iter()
                .any(|known| tag.eq_ignore_ascii_case(known))
            {
                continue;
            }
            if !unsupported.is_empty() {
                unsupported.extend_from_slice(b", ");
            }
            unsupported.extend_from_slice(tag);
        }
    }
    unsupported
}

/// The media type of a Content-Type value, without parameters.
fn media_type(value: &[u8]) -> &[u8] {
    let end = value
        .iter()
        .position(|&byte| byte == b';')
        .unwrap_or(value.len());
    trim_ascii(&value[..end])
}

fn trim_ascii(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map_or(start, |at| at + 1);
    &bytes[start..end]
}

/// The body is SDP. A body with no Content-Type is taken as SDP, as
/// callers that leave it out mean.
fn is_sdp(message: &Message<'_>) -> bool {
    message
        .header(HeaderId::ContentType)
        .is_none_or(|header| media_type(header.value).eq_ignore_ascii_case(b"application/sdp"))
}

/// The caller can read SDP: no Accept, or one that names it or a range
/// that holds it. An empty Accept accepts nothing (RFC 3261 20.1).
fn accepts_sdp(message: &Message<'_>) -> bool {
    let mut any = false;
    for header in message
        .headers()
        .filter(|header| header.name.eq_ignore_ascii_case(b"Accept"))
    {
        any = true;
        for range in list_values(header.value) {
            let range = media_type(range);
            if [&b"application/sdp"[..], b"application/*", b"*/*"]
                .iter()
                .any(|ok| range.eq_ignore_ascii_case(ok))
            {
                return true;
            }
        }
    }
    !any
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::hash::BuildHasher;

    /// IDs that name their core in the low byte (calls, relay legs) spread
    /// over a map's buckets: the map picks a bucket by the hash's low bits.
    #[test]
    fn ids_with_a_core_in_the_low_byte_spread_over_the_buckets() {
        let build = BuildHasherDefault::<IdHasher>::default();
        let buckets: std::collections::HashSet<u64> = (0..1024u64)
            .map(|n| build.hash_one((n << 8) | 3) & 1023)
            .collect();
        assert!(
            buckets.len() > 600,
            "1,024 IDs in {} of 1,024 buckets",
            buckets.len()
        );
    }
}
