//! The signal bus of a signaling core: information
//! that arrives beside a call's media, as a typed value, and the modules
//! that consume it.
//!
//! - A **signal** is one piece of such information: its kind, the call and
//!   leg it came on if any, who sent it and to whom, and its content. It
//!   names no protocol: a SIP INFO or MESSAGE becomes one today, and other
//!   sources can later.
//! - A **module** is code compiled into telesto. It names the
//!   kinds it wants once, and the core calls it for those and no others:
//!   finding the modules of a signal is one step in a small table, however
//!   many modules there are.
//! - **The consumer answers.** A module's verdict becomes the answer to the
//!   sender: taken, with the answer; taken, with the answer to come later;
//!   or not mine, and the next module is asked. If none takes it, the sender
//!   is told nobody did.
//! - **In a bridge** a signal is passed over to the other leg, whose answer
//!   goes back to the sender. Modules of its kind get a copy, marked
//!   `passed_on`, and their verdict is not used.
//!
//! **No locks.** A module is owned by one signaling core and runs on its
//! thread, one signal at a time. What a module wants done goes into
//! `Actions`, which the core carries out after the module has returned, so
//! a module is never entered again while it runs.
//!
//! **A module never blocks.** Work that takes time goes to another thread
//! through a queue of the module's own; the module answers `Verdict::Later`
//! and gives the answer from `Module::poll`, which the core calls on every
//! turn. An answer that does not come in time is given by the core.
//!
//! **Call events** are signals too: a call started, was answered, ended.
//! They have no sender waiting, so the verdict on them is not used and
//! every module they are for gets them.
//!
//! **Following a call.** A module that wants one call, not every call,
//! follows it with `Actions::follow`. From then on it is asked for every
//! signal on that call, whatever kinds it named, before the modules of the
//! kind, until the call ends or it stops with `Actions::unfollow`. The
//! followers are kept with the call, so calls nobody follows cost nothing.
//!
//! **Modules use each other.** A module that offers something has a name,
//! and another module sends it a word by that name (`Actions::word`); what
//! it has to say back goes to the sender's place (`Actions::word_back`).
//! So a detection module offers its detection, and a script module, or
//! any other, uses it.
//!
//! **Not here yet:** modules for scripts and for consumers outside
//! telesto.

#![forbid(unsafe_code)]

pub use audio::{Report, Stage};
use std::time::{Duration, Instant};

/// What kind of signal it is. More kinds can be added; a module that does
/// not name a kind never sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Kind {
    /// Information within a session, which changes nothing about it: SIP
    /// INFO (RFC 6086).
    Info,
    /// A message, within a session or outside any: SIP MESSAGE (RFC 3428).
    Message,
    /// A call started: its first signal. `leg` is the caller's leg, `from`
    /// and `to` are the caller and what it dialed.
    CallStarted,
    /// A call was answered. `leg` is the leg that answered; `None` when
    /// the node answered it itself (`Actions::answer_call`).
    CallAnswered,
    /// A call ended, with its `cause`: its last signal. Every call that
    /// started ends once. `leg` is the leg whose side ended it, by hanging
    /// up, cancelling or refusing; `None` when the node ended it (no answer
    /// in time, media timeout, session expiry, congestion, a peer gone).
    CallEnded,
    /// A new call turned away before it was a call: no `call`, no `leg`,
    /// and no other event. `from`, `to` and `wire_id` are the caller's,
    /// `code` the status it was given, `cause` why.
    CallRefused,
    /// A key was pressed on a leg of a call and released: DTMF.
    /// `key` says which and for how long. It is the same signal whatever
    /// carried the key press: RTP events (RFC 4733) or a SIP INFO.
    Key,
    /// A module's stage that hears the audio from a leg of a call
    /// (`Actions::listen`) has something to report. `heard` is
    /// its report. It goes to the module that gave the stage and to no
    /// other, whatever kinds it named.
    Heard,
    /// A word from another module (`Actions::word`): a request to a
    /// module that offers something under its name, or what that module
    /// has to say back. `body` is the word, `from` the name of the
    /// module that sent it, `module` its place, to answer it by. It goes
    /// to the module it is for and to no other, whatever kinds it named.
    Word,
    /// A call the node answered itself was passed on (`Actions::dial`),
    /// and the callee answered: the two are joined. `leg` is the
    /// callee's, `wire_id` its name on the wire.
    CalleeAnswered,
    /// No callee of a call is left: the last one called is gone, before
    /// its answer or after, with its `cause`. `leg` is that callee's, or
    /// `None` where none could be dialed. Callees called together
    /// (`Actions::dial_all`) are told of once, when the last is gone.
    /// A call the node answered goes on with the caller alone. Another,
    /// which has no answer yet, ends with that cause, unless a module
    /// holds it in answer (`Actions::hold_call`) to try another target.
    CalleeEnded,
    /// A callee reports progress before its answer. `body` is
    /// the word for it: `ringing`, which is signalling alone, with no
    /// audio; or `media`, when the callee sends audio before its answer
    /// and that is carried to the caller. Other legs than SIP's may have
    /// further words. `leg` is the callee's. For any call, also one the
    /// node did not answer; the node plays no tone of its own for it.
    CalleeProgress,
}

impl Kind {
    /// How many kinds there are: the size of a table indexed by `index`.
    pub const COUNT: usize = 12;

    pub fn index(self) -> usize {
        match self {
            Kind::Info => 0,
            Kind::Message => 1,
            Kind::CallStarted => 2,
            Kind::CallAnswered => 3,
            Kind::CallEnded => 4,
            Kind::CallRefused => 5,
            Kind::Key => 6,
            Kind::Heard => 7,
            Kind::Word => 8,
            Kind::CalleeAnswered => 9,
            Kind::CalleeEnded => 10,
            Kind::CalleeProgress => 11,
        }
    }

    /// Something that happened to a call, which nobody waits to have
    /// answered and which cannot be sent.
    pub fn is_event(self) -> bool {
        matches!(
            self,
            Kind::CallStarted
                | Kind::CallAnswered
                | Kind::CallEnded
                | Kind::CallRefused
                | Kind::Key
                | Kind::Heard
                | Kind::Word
                | Kind::CalleeAnswered
                | Kind::CalleeEnded
                | Kind::CalleeProgress
        )
    }
}

/// Why a call ended, independent of protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Cause {
    /// One side hung up.
    Normal,
    Busy,
    NoAnswer,
    Unreachable,
    Rejected,
    /// The caller gave up before an answer.
    Cancelled,
    /// No shared codec or usable stream.
    NotAcceptable,
    MediaTimeout,
    /// The far side is overloaded.
    Overload,
    /// This node is out of media ports or queue space.
    Congestion,
    /// This node is stopping.
    Shutdown,
    Internal,
}

/// A key press: one of the sixteen DTMF keys, and how long it was held.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    /// The key as a character: `0` to `9`, `*`, `#`, `A` to `D`.
    pub key: u8,
    /// Milliseconds it was held; 0 where what carried it did not say.
    pub held_ms: u32,
}

impl Key {
    /// The key of a DTMF event number, 0 to 15 (RFC 4733 3.2).
    pub fn of_event(event: u8) -> Option<u8> {
        b"0123456789*#ABCD".get(usize::from(event)).copied()
    }

    /// The DTMF event number of a key.
    pub fn event(self) -> u8 {
        b"0123456789*#ABCD"
            .iter()
            .position(|&key| key == self.key)
            .unwrap_or(0) as u8
    }
}

/// Names one signal that waits for its answer. An answer for a signal that
/// has been answered, or given up, is ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignalId(pub u64);

/// One signal, as a module sees it. It borrows from the message it came in,
/// so a module copies what it keeps.
#[derive(Clone, Copy, Debug)]
pub struct Signal<'a> {
    pub id: SignalId,
    pub kind: Kind,
    /// The call it came on, and the leg of that call. `None` outside any
    /// session.
    pub call: Option<u64>,
    pub leg: Option<usize>,
    /// It was passed over to the other leg of a bridge: this is a copy, and
    /// the verdict is not used.
    pub passed_on: bool,
    /// Why the call ended: `Kind::CallEnded` only.
    pub cause: Option<Cause>,
    /// The sender and the destination, as URIs. Empty for
    /// `Kind::CallAnswered` and `Kind::CallEnded`.
    pub from: &'a [u8],
    pub to: &'a [u8],
    /// The call came securely, as SIP says it (a `sips:` URI over TLS,
    /// RFC 3261 12.1.1): `Kind::CallStarted` only.
    pub secure: bool,
    /// The type of `body`, such as `application/json`; empty with no body.
    pub content_type: &'a [u8],
    pub body: &'a [u8],
    /// The leg's own name on the wire, for matching a call to a trace
    /// (SIP's Call-ID): the caller's leg on `Kind::CallStarted` and
    /// `Kind::CallRefused`, the leg that answered on `Kind::CallAnswered`,
    /// the last callee leg tried on `Kind::CallEnded`. Empty otherwise.
    pub wire_id: &'a [u8],
    /// The final status the caller was given, in its protocol (a SIP
    /// status): on `Kind::CallEnded` of a call never answered, and on
    /// `Kind::CallRefused`.
    pub code: Option<u16>,
    /// The key pressed: `Kind::Key` only.
    pub key: Option<Key>,
    /// What the module's stage reports of the leg's audio, as the stage
    /// wrote it: `Kind::Heard` only.
    pub heard: Option<&'a [u8]>,
    /// The module that sent this word, by its place, for
    /// `Actions::word_back`: `Kind::Word` only.
    pub module: Option<usize>,
}

/// An answer to a signal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// A SIP status code: 200 for taken and done.
    pub code: u16,
    pub reason: String,
    /// The type of `body`; empty with no body.
    pub content_type: String,
    pub body: Vec<u8>,
}

impl Reply {
    /// Taken and done.
    pub fn ok() -> Self {
        Self::status(200, "OK")
    }

    /// An answer with this status and no content.
    pub fn status(code: u16, reason: &str) -> Self {
        Self {
            code,
            reason: reason.to_string(),
            content_type: String::new(),
            body: Vec::new(),
        }
    }

    /// The same answer, with content.
    pub fn with_body(mut self, content_type: &str, body: &[u8]) -> Self {
        self.content_type = content_type.to_string();
        self.body = body.to_vec();
        self
    }
}

/// What a module says to a signal. For a call event, and for a copy of a
/// signal that was passed on, it is not used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Taken: this is the answer.
    Taken(Reply),
    /// Taken: the answer comes later, with `Actions::answer` and the
    /// signal's `id`.
    Later,
    /// Not for this module: ask the next one.
    NotMine,
}

/// A module's stage for a leg's audio, on its way to the media side.
pub struct Given(pub Box<dyn Stage>);

impl std::fmt::Debug for Given {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Stage")
    }
}

/// Which module a word is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum To {
    /// The module of this name (`Module::name`).
    Name(String),
    /// The module at this place: the sender of a word, from
    /// `Signal::module`.
    Module(usize),
}

/// What a module wants the core to do, carried out after it has returned.
#[derive(Debug)]
pub enum Action {
    /// The answer to a signal taken with `Verdict::Later`.
    Answer(SignalId, Reply),
    /// Send a signal to one leg of a call. It is sent only if that leg is in
    /// a session.
    Send {
        call: u64,
        leg: usize,
        kind: Kind,
        content_type: String,
        body: Vec<u8>,
    },
    /// Ask this module for every signal on this call from now on, whatever
    /// kinds it named. A call that is over cannot be followed.
    Follow(u64),
    /// Stop following this call.
    Unfollow(u64),
    /// A word for another module (`Actions::word`, `Actions::word_back`).
    Word {
        to: To,
        call: Option<u64>,
        leg: Option<usize>,
        body: Vec<u8>,
    },
    /// Give a word to this module's stage on one leg of a call
    /// (`Actions::tell`).
    Tell {
        call: u64,
        leg: usize,
        word: Vec<u8>,
    },
    /// Have a stage hear the audio from one leg of a call
    /// (`Actions::listen`); with no stage, stop.
    Listen {
        call: u64,
        leg: usize,
        stage: Option<Given>,
    },
    /// Answer this call here, with the node as its far end
    /// (`Actions::answer_call`).
    AnswerCall(u64),
    /// End this call, with this cause (`Actions::end_call`).
    EndCall(u64, Cause),
    /// Call these targets for a call, all at once (`Actions::dial`,
    /// `Actions::dial_all`).
    Dial { call: u64, targets: Vec<Target> },
    /// Give up the callees of this call (`Actions::end_callee`).
    EndCallee(u64, Cause),
    /// Hold this new call while the module decides (`Actions::hold_call`).
    HoldCall(u64),
    /// Let a held call go by the node's route (`Actions::route_call`).
    RouteCall(u64),
}

/// Where a call goes: a target's URI, or the node's route, with what a
/// call to it may take.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Target {
    /// `"sip:user@address"`, with `;transport=tcp` or `tls` for those, or
    /// `"sip:user@host"` with a name, where names are looked up
    /// (`Options::names`); `None` for the node's route, as dialed.
    pub uri: Option<String>,
    pub options: Options,
    /// The domain its certificate must name over TLS where it does not
    /// name the target's host (`Check::Domain`): the operator's word for a
    /// peer whose certificate deviates from its name.
    pub tls_domain: Option<String>,
}

impl Target {
    /// The node's route, as dialed, with these options.
    pub fn route(options: Options) -> Self {
        Self {
            uri: None,
            options,
            tls_domain: None,
        }
    }

    /// A URI, with these options.
    pub fn with(uri: &str, options: Options) -> Self {
        Self {
            uri: Some(uri.to_string()),
            options,
            tls_domain: None,
        }
    }
}

impl From<&str> for Target {
    fn from(uri: &str) -> Self {
        Self::with(uri, Options::default())
    }
}

/// What a callee's certificate must show over TLS, beside encryption.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    /// Nothing: any certificate.
    Nothing,
    /// A chain to the node's roots that holds now.
    Chain,
    /// That, and the address connected to among its IP addresses.
    Address,
    /// That, and the target's host, or its `tls_domain`, among its SIP
    /// domain identities (RFC 5922).
    Domain,
}

impl Check {
    /// The check named `none`, `chain`, `address` or `domain`.
    pub fn named(name: &str) -> Option<Self> {
        Some(match name {
            "none" => Self::Nothing,
            "chain" => Self::Chain,
            "address" => Self::Address,
            "domain" => Self::Domain,
            _ => return None,
        })
    }
}

/// How a call to a target is made, and how long it may take. Each that
/// is `None` is the node's (its settings); a callee is given up when its
/// time is up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// For its answer, from when it is dialed; then it is given up as
    /// `Cause::NoAnswer`.
    pub ring: Option<Duration>,
    /// For its first response, a 100 included, from when it is dialed;
    /// then it is given up as `Cause::NoAnswer`, as at Timer B.
    pub response: Option<Duration>,
    /// For a connection to it to open, over TCP or TLS, from when it is
    /// dialed; then it is given up as `Cause::Overload`, as when a
    /// connection fails. It can only
    /// shorten the node's time for a connection, which every call to
    /// that address shares.
    pub connect: Option<Duration>,
    /// Whether a target's host may be a name, looked up in DNS (RFC
    /// 3263); where it may not, such a target cannot be dialed.
    pub names: Option<bool>,
    /// What its certificate must show over TLS; where `None`, a name
    /// target's domain, and an address target's address or, for the
    /// route, its name.
    pub tls: Option<Check>,
}

impl Options {
    /// Each of these, or where it is `None`, that of `under`.
    pub fn or(self, under: Options) -> Options {
        Options {
            ring: self.ring.or(under.ring),
            response: self.response.or(under.response),
            connect: self.connect.or(under.connect),
            names: self.names.or(under.names),
            tls: self.tls.or(under.tls),
        }
    }
}

/// The actions of one module call.
#[derive(Default)]
pub struct Actions(Vec<Action>);

impl Actions {
    pub fn answer(&mut self, id: SignalId, reply: Reply) {
        self.0.push(Action::Answer(id, reply));
    }

    pub fn send(&mut self, call: u64, leg: usize, kind: Kind, content_type: &str, body: &[u8]) {
        self.0.push(Action::Send {
            call,
            leg,
            kind,
            content_type: content_type.to_string(),
            body: body.to_vec(),
        });
    }

    /// Follow a call: this module is asked for every signal on it, before
    /// the modules of the signal's kind, until the call ends. It gets the
    /// call's `Kind::CallEnded` last, once.
    ///
    /// Actions are carried out as soon as the module returns, so following
    /// in answer to a signal of that call always takes. A call that is
    /// over cannot be followed and nothing is said about it: a module that
    /// decides later follows first and stops with `unfollow`.
    pub fn follow(&mut self, call: u64) {
        self.0.push(Action::Follow(call));
    }

    pub fn unfollow(&mut self, call: u64) {
        self.0.push(Action::Unfollow(call));
    }

    /// Tap the audio of one leg of a call: the media side
    /// decodes what the leg sends and gives it to `stage`, one channel at
    /// 8 kHz, marked where it was made up for time of which nothing
    /// arrived. What is listened for, and how, is the stage's: a
    /// detector of tones or of key presses in the audio, a demodulator,
    /// or a copy to a thread of the module's own. A stage may also send
    /// audio of its own toward the leg; in a bridge it is mixed into
    /// what the other leg sends that way, or takes its place where the
    /// stage says it needs the line to itself.
    ///
    /// The stage runs on the media core, not here (`Stage`). Each report
    /// it gives comes to this module as a `Kind::Heard` signal with the
    /// call and the leg. The call's audio passes as before. A module has
    /// one stage a leg: another from it takes that one's place. Several
    /// modules may listen to one leg, each with its own stage, up to four;
    /// one more is dropped. A stage hears until the call ends or
    /// `stop_listening`; it follows the leg through a change of codec. A
    /// leg whose codec the node cannot decode is not heard, and the
    /// stage is dropped.
    pub fn listen(&mut self, call: u64, leg: usize, stage: Box<dyn Stage>) {
        self.0.push(Action::Listen {
            call,
            leg,
            stage: Some(Given(stage)),
        });
    }

    /// Sends a word to the module of the name `to`: a request to what
    /// that module offers. It comes to it as a `Kind::Word` signal with
    /// `body`, `call` and `leg` as given here and this module's name and
    /// place. What the words mean is the offering module's to say. A
    /// word for a name no module has goes nowhere. Words are carried at
    /// once, in order; a chain of words in answer to words is cut off
    /// after a number of them, so two modules cannot keep a core busy.
    pub fn word(&mut self, to: &str, call: Option<u64>, leg: Option<usize>, body: &[u8]) {
        self.0.push(Action::Word {
            to: To::Name(to.to_string()),
            call,
            leg,
            body: body.to_vec(),
        });
    }

    /// Sends a word to the module at the place `module`, as a word's
    /// `Signal::module` gives it: the way back to whoever asked, with or
    /// without a name.
    pub fn word_back(&mut self, module: usize, call: Option<u64>, leg: Option<usize>, body: &[u8]) {
        self.0.push(Action::Word {
            to: To::Module(module),
            call,
            leg,
            body: body.to_vec(),
        });
    }

    /// Gives a word to the stage this module has on a leg of a call
    /// (`Stage::tell`): what it is to listen for now, or to send toward
    /// the leg. Its meaning is the stage's own. It reaches the stage
    /// after what was told before, and a stage given in the same turn.
    pub fn tell(&mut self, call: u64, leg: usize, word: &[u8]) {
        self.0.push(Action::Tell {
            call,
            leg,
            word: word.to_vec(),
        });
    }

    pub fn stop_listening(&mut self, call: u64, leg: usize) {
        self.0.push(Action::Listen {
            call,
            leg,
            stage: None,
        });
    }

    /// Answers a call here: the node is the far end of the call, which
    /// is not passed on to anyone. Asked in answer to the call's
    /// `Kind::CallStarted`, before the call has gone anywhere; later it
    /// does nothing. The caller is answered with a codec the node can
    /// decode, so its leg, 0, can be heard and sent to by stages
    /// (`listen`), and its key presses come as `Kind::Key`. The call's
    /// `Kind::CallAnswered` has no leg. A call that cannot be answered so
    /// ends, as one whose caller sent no offer.
    pub fn answer_call(&mut self, call: u64) {
        self.0.push(Action::AnswerCall(call));
    }

    /// Ends a call, as the node's own doing: one answered is hung up,
    /// one not yet answered is refused. `cause` is why, for the call's
    /// record and for the status a caller not yet answered is given:
    /// normal, busy, no answer, unreachable, rejected or not acceptable;
    /// any other counts as normal. Nothing for a call that is over.
    pub fn end_call(&mut self, call: u64, cause: Cause) {
        self.0.push(Action::EndCall(call, cause));
    }

    /// Passes a call the node answered itself (`answer_call`) on to
    /// `target`, a URI with an address for its host, as
    /// `sip:desk@192.0.2.10` or `sip:desk@192.0.2.10:5070`: the node
    /// calls it, and when it answers the caller and it are joined. The
    /// caller is told nothing and hears the node until then. What
    /// becomes of it comes as `Kind::CalleeAnswered` and
    /// `Kind::CalleeEnded`; when the callee is gone the call goes on
    /// with the caller alone and can be passed on again. A target that
    /// cannot be dialed, or a call that is not the node's to pass on, gets
    /// `Kind::CalleeEnded` with no leg.
    ///
    /// Asked in answer to a call's `Kind::CallStarted`, it says where
    /// the new call goes in place of the node's route: the caller is
    /// answered when the target answers, as for any call, and a target
    /// that cannot be dialed ends the call as unreachable. Asked in
    /// answer to the `Kind::CalleeEnded` of a call not answered yet, or
    /// while it is held for it, it tries the target in the same call.
    ///
    /// Asked again while callees of the call are still called, it calls
    /// this one beside them (`dial_all`).
    pub fn dial(&mut self, call: u64, target: &str) {
        self.dial_all(call, vec![Target::from(target)]);
    }

    /// Calls several targets at once, each as `dial` calls one: the
    /// first to answer is joined and the others are cancelled. The caller
    /// hears one callee's early media at a time. A target that cannot be
    /// dialed is left out; when none can be, it is as for `dial`. A
    /// list longer than the node takes at once is not called at all, as
    /// for a target that cannot be dialed. `Kind::CalleeEnded` comes
    /// once, when none is left. Each target has its own options.
    pub fn dial_all(&mut self, call: u64, targets: Vec<Target>) {
        self.0.push(Action::Dial { call, targets });
    }

    /// Gives up the callees of a call: those being called, or the one
    /// joined. Each is cancelled or hung up, with `cause` as for
    /// `end_call`. A call the node answered goes on with the caller
    /// alone (`Kind::CalleeEnded`); another goes the way it goes when
    /// its callee ends by itself. This is how a module sets its own
    /// limit to the time a callee may ring. Nothing for a call with no
    /// callee.
    pub fn end_callee(&mut self, call: u64, cause: Cause) {
        self.0.push(Action::EndCallee(call, cause));
    }

    /// Holds a new call while the module decides where it goes: asked in
    /// answer to the call's `Kind::CallStarted`, it keeps the call from
    /// going by the node's route. The caller has been told that its call
    /// is being dealt with and is told nothing more; nothing is played
    /// to it. The module then says `dial` for a target of its choice,
    /// `route_call` for the node's route, `answer_call` or `end_call`.
    /// A call nobody decided for goes by the node's route after the
    /// core's limit, so a module cannot keep a call for ever. Nothing
    /// for a call that has gone somewhere already.
    ///
    /// Asked in answer to the `Kind::CalleeEnded` of a call not answered
    /// yet, whose callees are all gone, it keeps that call from ending,
    /// for the module to try another target the same way. Nobody deciding,
    /// the call ends with the callee's cause after the core's limit.
    pub fn hold_call(&mut self, call: u64) {
        self.0.push(Action::HoldCall(call));
    }

    /// Lets a held call (`hold_call`) go by the node's route. Nothing
    /// for a call that is not held.
    pub fn route_call(&mut self, call: u64) {
        self.0.push(Action::RouteCall(call));
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Takes the actions out, for the core to carry out.
    pub fn take(&mut self) -> Vec<Action> {
        std::mem::take(&mut self.0)
    }
}

/// A consumer of signals, compiled into telesto. One instance belongs to
/// one signaling core.
pub trait Module {
    /// The kinds this module wants. Asked once, when the core starts.
    fn kinds(&self) -> &[Kind];

    /// The name under which other modules reach this one with a word
    /// (`Actions::word`), if it offers them something. Asked once, when
    /// the core starts. As given here it has none.
    fn name(&self) -> &str {
        ""
    }

    /// One signal of a kind the module named. It must not block.
    fn signal(&mut self, signal: &Signal<'_>, actions: &mut Actions) -> Verdict;

    /// Called on every turn of the core, for answers and signals that come
    /// from the module's own work elsewhere. It must not block.
    fn poll(&mut self, _now: Instant, _actions: &mut Actions) {}
}

/// Which modules get which kind: built once from what the modules name.
pub struct Table {
    by_kind: [Vec<usize>; Kind::COUNT],
}

impl Table {
    /// `modules` in the order they are asked.
    pub fn new(modules: &[Box<dyn Module>]) -> Self {
        let mut by_kind: [Vec<usize>; Kind::COUNT] = Default::default();
        for (index, module) in modules.iter().enumerate() {
            for kind in module.kinds() {
                let list = &mut by_kind[kind.index()];
                if !list.contains(&index) {
                    list.push(index);
                }
            }
        }
        Self { by_kind }
    }

    /// The modules that want `kind`, in the order they are asked.
    pub fn of(&self, kind: Kind) -> &[usize] {
        &self.by_kind[kind.index()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Wants(Vec<Kind>);

    impl Module for Wants {
        fn kinds(&self) -> &[Kind] {
            &self.0
        }
        fn signal(&mut self, _: &Signal<'_>, _: &mut Actions) -> Verdict {
            Verdict::NotMine
        }
    }

    #[test]
    fn the_table_lists_the_modules_of_each_kind_in_their_order() {
        let modules: Vec<Box<dyn Module>> = vec![
            Box::new(Wants(vec![Kind::Message])),
            Box::new(Wants(vec![Kind::Info, Kind::Message, Kind::Info])),
            Box::new(Wants(vec![])),
            Box::new(Wants(vec![Kind::Info])),
        ];
        let table = Table::new(&modules);
        assert_eq!(table.of(Kind::Info), [1, 3]);
        assert_eq!(table.of(Kind::Message), [0, 1]);
        assert!(Table::new(&[]).of(Kind::Info).is_empty());
    }

    #[test]
    fn every_kind_has_its_own_place_in_the_table() {
        let kinds = [
            Kind::Info,
            Kind::Message,
            Kind::CallStarted,
            Kind::CallAnswered,
            Kind::CallEnded,
            Kind::CallRefused,
            Kind::Key,
            Kind::Heard,
            Kind::Word,
            Kind::CalleeAnswered,
            Kind::CalleeEnded,
            Kind::CalleeProgress,
        ];
        assert_eq!(kinds.len(), Kind::COUNT);
        for (place, kind) in kinds.iter().enumerate() {
            assert_eq!(kind.index(), place);
            assert_eq!(kind.is_event(), place >= 2);
        }
    }
}
