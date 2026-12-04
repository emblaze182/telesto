//! One call in relay mode: legs, their states, and the media joining them
//! (6, 7 and 11). It does no I/O: input is an
//! event from a leg or a call from the layer above, and output is a list of
//! actions, as in the dialog layer. Media work goes through the `Media` trait,
//! which the relay implements.
//!
//! - A call holds a list of legs, not a pair. It relays between one
//!   caller and one callee at a time; listeners and more parties are added on
//!   this base later.
//! - Several callees may be called at once. The first to answer is joined,
//!   and the others are cancelled. The caller hears one callee's early
//!   media at a time: the first to send it, and when that one is gone,
//!   another that sent it meanwhile.
//! - Each leg holds a list of streams. Only audio is relayed; other streams
//!   keep their place and are refused.
//! - The callee gets the caller's offer with our addresses and our keys, and
//!   the caller's receive parameters (RFC 7587). The caller's answer carries
//!   the callee's choice and the callee's receive parameters.
//! - A callee that fails before answering lets the layer above try the next
//!   target, and the caller sees only provisional responses. After
//!   early media, the caller's answer is fixed, so a later callee must fit it.

use crate::stream::{Cause, Codec, Description, Direction, Format, Srtp, Stream};
use crate::{
    Endpoint, Family, Listening, Media, MediaError, Stage, Tap, Transcoding, Wishes, MOST_STAGES,
};

/// A leg's position in its call. Legs are never removed while the call lives.
pub type LegId = usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The leg whose offer started the call.
    Caller,
    /// A leg the call dials.
    Callee,
}

/// Call states. A call ends in one step, so Ending is
/// not held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallState {
    /// Waiting for the caller's offer.
    New,
    /// The layer above is choosing a target.
    Routing,
    Connecting,
    Early,
    Active,
    Done,
}

/// Leg states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegState {
    New,
    Connecting,
    Early,
    Active,
    Ended,
}

/// Commands to a leg (the leg contract).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Start an outgoing leg with this offer, or with none for a late offer.
    Start(Option<Description>),
    /// Send a provisional response, with the answer for early media if any.
    Provisional(Option<Description>),
    /// Answer the leg's offer with this description. For a late offer, the
    /// caller gets our offer this way in its 2xx, and the callee our answer
    /// in its ACK.
    Answer(Description),
    /// End the leg. Before an answer this is a final error response or a
    /// cancel; after it, a hangup.
    End(Cause),
}

/// Events from a leg (the leg contract).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The caller's offer. `None` is a late offer.
    Offer(Option<Description>),
    /// The callee is alerting, with its answer for early media if any.
    Progress(Option<Description>),
    /// The callee answered. For a late offer, its 2xx carried the offer;
    /// from the caller, this is its answer in the ACK.
    Answered(Description),
    /// The leg ended on its own side.
    Ended(Cause),
}

/// What the layer above must do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Carry out this command on the leg.
    Leg(LegId, Command),
    /// Choose a target: add a callee and call `dial`, or call `end`. The
    /// cause is that of the callee that just failed, if any.
    Route(Option<Cause>),
    /// The call is over and its media is released. Write the record.
    Done(Cause),
    /// A call the node answered itself is joined to this callee, which
    /// answered (`dial` after `answer`). The caller is told nothing.
    Joined(LegId),
    /// This callee of a call the node answered itself is gone, before
    /// its answer or after: the call goes on with the caller alone.
    Left(LegId, Cause),
    /// This callee reports progress before its answer: it
    /// rings, which is signalling alone (`false`), or it sends early
    /// media, which is carried to the caller (`true`). For the modules
    /// to know; what the caller is sent is its own command.
    Progress(LegId, bool),
}

struct Leg {
    role: Role,
    state: LegState,
    /// The relay endpoint of each relayed stream, in the order of
    /// `Call::relayed`. Empty until the leg has media.
    endpoints: Vec<Endpoint>,
    /// What we sent this leg: our offer to a callee, or our answer to the
    /// caller, and later our answers to its re-offers.
    sent: Option<Description>,
    /// What the leg sent us last: the caller's offer, the callee's answer,
    /// or a later re-offer.
    remote: Option<Description>,
    /// The address family its signaling and media use.
    family: Option<Family>,
    /// The codecs this leg uses on each relayed stream, by codec and
    /// clock. The same as its peer's when the stream is relayed as it is;
    /// its own when the stream is transcoded.
    codecs: Vec<Vec<(Codec, u32)>>,
    /// Whether the leg made the last offer between it and us, so that
    /// what is in use with it is our answer; else it is its answer.
    offered: bool,
    /// The stages that hear this leg's audio, each by its
    /// number. One asked for before the leg's audio is known waits here
    /// with its number; one the media side has is here by number alone.
    /// Empty, and no allocation, for a leg nobody listens to.
    listens: Vec<(u32, Option<Box<dyn Stage>>)>,
    /// A callee's answer for early media while another callee's is
    /// carried to the caller: carried in its turn if that one goes.
    early: Option<Description>,
}

/// One call.
pub struct Call {
    state: CallState,
    legs: Vec<Leg>,
    /// The media core of all the call's streams.
    core: Option<usize>,
    /// The leg whose offer the call relays: the caller, or for a late offer
    /// (an INVITE with no SDP) the callee, whose 2xx carries the offer.
    offerer: Option<LegId>,
    /// That offer, every stream in its place.
    offer: Description,
    /// Positions in the offer of the streams the call relays. The other
    /// leg's streams are these, in this order.
    relayed: Vec<usize>,
    /// The callee whose media is bridged to the caller's.
    bridged: Option<LegId>,
    /// Which of the relayed streams are transcoded: the two legs share no
    /// codec, and each has its own.
    transcoded: Vec<bool>,
    /// The call was answered here: this node is its far end, and the
    /// caller is its only leg.
    here: bool,
    /// The callee that ended last.
    gone: Option<LegId>,
    cause: Option<Cause>,
}

impl Default for Call {
    fn default() -> Self {
        Self::new()
    }
}

impl Call {
    pub fn new() -> Self {
        Self {
            state: CallState::New,
            legs: Vec::with_capacity(2),
            core: None,
            offerer: None,
            offer: Description::default(),
            relayed: Vec::new(),
            bridged: None,
            transcoded: Vec::new(),
            here: false,
            gone: None,
            cause: None,
        }
    }

    pub fn state(&self) -> CallState {
        self.state
    }

    pub fn leg_state(&self, leg: LegId) -> Option<LegState> {
        self.legs.get(leg).map(|leg| leg.state)
    }

    pub fn role(&self, leg: LegId) -> Option<Role> {
        self.legs.get(leg).map(|leg| leg.role)
    }

    /// Whether the call is on hold: some audio stream of a leg in the
    /// call, in what the leg last sent us or we last sent it, flows
    /// another way than both. A side then held sends no media, and often
    /// neither does the one that holds, so silence says nothing.
    pub fn held(&self) -> bool {
        self.legs
            .iter()
            .filter(|leg| leg.state == LegState::Active)
            .flat_map(|leg| [&leg.sent, &leg.remote])
            .flatten()
            .flat_map(|description| &description.streams)
            .any(|stream| stream.is_active_audio() && stream.direction != Direction::SendRecv)
    }

    /// Where a key press goes toward a leg as telephone events: the leg's
    /// relay endpoint and its number for events. `None` for a leg that
    /// has no telephone events in its session with us; a key press goes
    /// to it some other way.
    pub fn events_toward(&self, leg: LegId) -> Option<(u64, u8)> {
        let state = self.legs.get(leg)?;
        let (sent, remote) = (state.sent.as_ref()?, state.remote.as_ref()?);
        // What is in use is the answer: ours to a leg that offered, in
        // its own numbers, or the leg's to us.
        let in_use = if state.offered { sent } else { remote };
        let (at, stream) = in_use
            .streams
            .iter()
            .enumerate()
            .find(|(_, stream)| stream.is_active_audio())?;
        let clock = stream.audio_clock()?;
        let event =
            |format: &&Format| format.codec == Codec::TelephoneEvent && format.clock_rate == clock;
        let number = stream.formats.iter().find(event)?.number;
        // Both descriptions name them.
        for description in [sent, remote] {
            description.streams.get(at)?.formats.iter().find(event)?;
        }
        Some((state.endpoints.first()?.id, number))
    }

    /// Has `stage` hear the audio from a leg under `number`, or with
    /// `None` stops the stage of that number. It lasts for the
    /// call: a leg that has no media yet is heard once it has, and a leg
    /// whose codec or numbers change is heard on, by the same stages. A
    /// leg has up to `MOST_STAGES` stages; one of the same number is
    /// replaced. Returns whether the stage is there after: not one too
    /// many, nor where the media side refused.
    pub fn listen<M: Media>(
        &mut self,
        leg: LegId,
        number: u32,
        stage: Option<Box<dyn Stage>>,
        media: &mut M,
    ) -> bool {
        let Some(state) = self.legs.get_mut(leg) else {
            return false;
        };
        let known = state.listens.iter().position(|(known, _)| *known == number);
        match (stage, known) {
            (Some(stage), Some(place)) => state.listens[place].1 = Some(stage),
            (Some(stage), None) if state.listens.len() < MOST_STAGES => {
                state.listens.push((number, Some(stage)));
            }
            (Some(_), None) => return false,
            (None, Some(place)) => {
                // One that only waited was never the media side's.
                let (_, waiting) = state.listens.remove(place);
                if let (None, Some(endpoint)) = (waiting, state.endpoints.first()) {
                    let _ = media.set_listen(endpoint.id, Tap::Remove(number));
                }
                return false;
            }
            (None, None) => return false,
        }
        self.tap(leg, false, media);
        self.listens(leg, number)
    }

    /// Gives a word to the stage of `number` on a leg (`Stage::tell`):
    /// what it is to listen for now, or to send. Nothing where there is
    /// no such stage.
    pub fn tell<M: Media>(&mut self, leg: LegId, number: u32, word: &[u8], media: &mut M) {
        let Some(state) = self.legs.get_mut(leg) else {
            return;
        };
        match state.listens.iter_mut().find(|(known, _)| *known == number) {
            // One that waits for the leg's audio is still here.
            Some((_, Some(stage))) => stage.tell(word),
            Some((_, None)) => {
                if let Some(endpoint) = state.endpoints.first() {
                    let _ = media.set_listen(endpoint.id, Tap::Tell(number, word.into()));
                }
            }
            None => {}
        }
    }

    /// Whether the stage of `number` hears a leg's audio, or is to once
    /// the audio is known.
    pub fn listens(&self, leg: LegId, number: u32) -> bool {
        self.legs
            .get(leg)
            .is_some_and(|leg| leg.listens.iter().any(|(known, _)| *known == number))
    }

    /// Brings a leg's listening tap to the audio the leg sends now:
    /// with `moved`, the stages the media side has follow to it; stages
    /// that wait are given to the media side. A leg whose audio is not
    /// known yet is left as it is. Where the media side refuses a stage,
    /// as for a codec it cannot decode or with no room in its queue, the
    /// stage is dropped and the call goes on without it.
    fn tap<M: Media>(&mut self, leg: LegId, moved: bool, media: &mut M) {
        if self.legs.get(leg).is_none_or(|leg| leg.listens.is_empty()) {
            return;
        }
        let audio = self.audio_from(leg);
        let state = &mut self.legs[leg];
        let (Some(endpoint), Some(audio)) = (state.endpoints.first(), audio) else {
            return;
        };
        if moved && state.listens.iter().any(|(_, waiting)| waiting.is_none()) {
            let _ = media.set_listen(endpoint.id, Tap::Follow(audio));
        }
        state
            .listens
            .retain_mut(|(number, waiting)| match waiting.take() {
                Some(stage) => media
                    .set_listen(endpoint.id, Tap::Stage(audio, *number, stage))
                    .is_ok(),
                None => true,
            });
    }

    /// The codec of the audio a leg sends us, the number it sends it
    /// with, which is the one we gave it in our offer or our answer, and
    /// the number it takes it with: its own, in what is in use with it.
    fn audio_from(&self, leg: LegId) -> Option<Listening> {
        let state = self.legs.get(leg)?;
        let &(codec, clock) = state
            .codecs
            .first()?
            .iter()
            .find(|(codec, _)| *codec != Codec::TelephoneEvent)?;
        let stream = state
            .sent
            .as_ref()?
            .streams
            .iter()
            .find(|stream| stream.is_active_audio())?;
        let is_audio = |format: &&Format| format.codec == codec && format.clock_rate == clock;
        let number = stream.formats.iter().find(is_audio)?.number;
        let in_use = if state.offered {
            state.sent.as_ref()?
        } else {
            state.remote.as_ref()?
        };
        let toward = in_use
            .streams
            .iter()
            .find(|stream| stream.is_active_audio())?;
        Some(Listening {
            codec,
            number,
            send_number: toward.formats.iter().find(is_audio)?.number,
        })
    }

    /// The relay endpoints of a leg, one per relayed stream.
    pub fn endpoints(&self, leg: LegId) -> &[Endpoint] {
        self.legs.get(leg).map_or(&[], |leg| &leg.endpoints)
    }

    /// Sets the address family of a leg, from where its signaling comes
    /// from. Media for a leg whose SDP has no address uses it.
    pub fn set_family(&mut self, leg: LegId, family: Family) {
        if let Some(leg) = self.legs.get_mut(leg) {
            leg.family = Some(family);
        }
    }

    /// Adds a leg. The caller's offer starts the call.
    pub fn add_leg(&mut self, role: Role) -> LegId {
        self.legs.push(Leg {
            role,
            state: LegState::New,
            endpoints: Vec::new(),
            sent: None,
            remote: None,
            family: None,
            codecs: Vec::new(),
            offered: false,
            listens: Vec::new(),
            early: None,
        });
        self.legs.len() - 1
    }

    /// Handles an event from a leg.
    pub fn event<M: Media>(
        &mut self,
        leg: LegId,
        event: Event,
        media: &mut M,
        out: &mut Vec<Action>,
    ) {
        let Some(state) = self.leg_state(leg) else {
            return;
        };
        if state == LegState::Ended || self.state == CallState::Done {
            return;
        }
        match (self.legs[leg].role, event) {
            (Role::Caller, Event::Offer(offer)) => self.caller_offer(leg, offer, media, out),
            (Role::Caller, Event::Answered(answer)) => self.late_answer(leg, answer, media, out),
            (Role::Caller, Event::Ended(cause)) => {
                self.legs[leg].state = LegState::Ended;
                self.finish(cause, media, out);
            }
            (Role::Callee, Event::Progress(answer)) => self.progress(leg, answer, media, out),
            (Role::Callee, Event::Answered(answer)) => self.answered(leg, answer, media, out),
            (Role::Callee, Event::Ended(cause)) => self.callee_ended(leg, cause, media, out),
            // Anything else breaks the contract and is ignored.
            _ => {}
        }
    }

    /// Whether the call is one the node answered itself and has no
    /// callee now, tried or joined: it can be passed on, one callee at a
    /// time.
    pub fn can_pass_on(&self) -> bool {
        self.here
            && self.state == CallState::Active
            && !self.legs.iter().any(|leg| {
                leg.role == Role::Callee && !matches!(leg.state, LegState::New | LegState::Ended)
            })
    }

    /// Whether a callee can be dialed now: after `Action::Route`; beside
    /// callees that are still being called, none of which has answered;
    /// or for a call the node answered, when no callee is joined to it.
    pub fn can_dial(&self) -> bool {
        if self.here {
            return self.state == CallState::Active
                && !self
                    .legs
                    .iter()
                    .any(|leg| leg.role == Role::Callee && leg.state == LegState::Active);
        }
        match self.state {
            CallState::Routing => true,
            CallState::Connecting | CallState::Early => self.trying(None),
            _ => false,
        }
    }

    /// The callee that ended last, the one whose cause `Action::Route`
    /// or `Action::Left` gives.
    pub fn last_gone(&self) -> Option<LegId> {
        self.gone
    }

    /// Whether a callee other than `except` is still being called.
    fn trying(&self, except: Option<LegId>) -> bool {
        self.legs.iter().enumerate().any(|(index, leg)| {
            Some(index) != except
                && leg.role == Role::Callee
                && matches!(leg.state, LegState::Connecting | LegState::Early)
        })
    }

    /// Dials a callee added after `Action::Route`, or after `answer` to
    /// pass the call on (`Action::Joined`, `Action::Left`), or beside
    /// callees still being called (`can_dial`). `family` is the address
    /// family the target is reached over, which its media uses too.
    pub fn dial<M: Media>(
        &mut self,
        callee: LegId,
        family: Family,
        media: &mut M,
        out: &mut Vec<Action>,
    ) {
        // For a call the node answered, the caller's call goes on.
        let passing_on = self.here;
        if !self.can_dial()
            || self.role(callee) != Some(Role::Callee)
            || self.leg_state(callee) != Some(LegState::New)
        {
            return;
        }
        self.legs[callee].family = Some(family);
        if self.offerer.is_none() {
            // A late offer: the callee gets no offer either, and its 2xx
            // will carry one.
            self.legs[callee].state = LegState::Connecting;
            self.state = CallState::Connecting;
            return out.push(Action::Leg(callee, Command::Start(None)));
        }
        let Some(caller) = self.caller() else { return };
        match self.offer_for(caller, callee, media) {
            Ok(offer) => {
                self.legs[callee].sent = Some(offer.clone());
                self.legs[callee].state = LegState::Connecting;
                if !passing_on {
                    self.state = if self.caller_answer().is_some() {
                        CallState::Early
                    } else {
                        CallState::Connecting
                    };
                }
                out.push(Action::Leg(callee, Command::Start(Some(offer))));
            }
            Err(error) => {
                self.release(callee, media);
                self.legs[callee].state = LegState::Ended;
                self.gone = Some(callee);
                if self.trying(None) {
                    // The others called beside it go on.
                } else if passing_on {
                    out.push(Action::Left(callee, cause_of(error)));
                } else {
                    self.finish(cause_of(error), media, out);
                }
            }
        }
    }

    /// Offers a callee again for an attempt at an address in another
    /// family (RFC 3263 4.3, a name with addresses in both): its relay
    /// endpoints are let go, new ones taken in `family`, and it starts
    /// again with the new offer. Only a callee being called that has said
    /// nothing yet; one with a late offer has no endpoints, and starts
    /// again with none.
    pub fn redial<M: Media>(
        &mut self,
        callee: LegId,
        family: Family,
        media: &mut M,
        out: &mut Vec<Action>,
    ) {
        if self.role(callee) != Some(Role::Callee)
            || self.leg_state(callee) != Some(LegState::Connecting)
            || self.legs[callee].family == Some(family)
            || self.legs[callee].early.is_some()
            || self.legs[callee].remote.is_some()
        {
            return;
        }
        self.legs[callee].family = Some(family);
        if self.offerer.is_none() {
            return out.push(Action::Leg(callee, Command::Start(None)));
        }
        let Some(caller) = self.caller() else { return };
        self.release(callee, media);
        match self.offer_for(caller, callee, media) {
            Ok(offer) => {
                self.legs[callee].sent = Some(offer.clone());
                out.push(Action::Leg(callee, Command::Start(Some(offer))));
            }
            Err(error) => {
                self.release(callee, media);
                out.push(Action::Leg(callee, Command::End(cause_of(error))));
                self.callee_ended(callee, cause_of(error), media, out);
            }
        }
    }

    /// Answers the caller here, after `Action::Route` and in place of
    /// `dial`: this node is the far end of the call, which has no callee.
    /// The caller is answered with the first codec of its offer
    /// that the node can decode, so its audio can be heard by stages
    /// (`listen`), and with its telephone events, which end here. A call
    /// that cannot be answered so is ended: one with no offer, which
    /// would need an offer of ours, one whose caller already has an
    /// answer from early media, or one with no codec we decode.
    pub fn answer<M: Media>(&mut self, media: &mut M, out: &mut Vec<Action>) {
        if self.state != CallState::Routing {
            return;
        }
        let Some(caller) = self.caller() else { return };
        if self.offerer != Some(caller) || self.legs[caller].sent.is_some() {
            return self.finish(Cause::NotAcceptable, media, out);
        }
        match self.answer_here(caller, media) {
            Ok(answer) => {
                self.legs[caller].sent = Some(answer.clone());
                self.legs[caller].offered = true;
                self.legs[caller].state = LegState::Active;
                self.state = CallState::Active;
                self.here = true;
                self.tap(caller, true, media);
                out.push(Action::Leg(caller, Command::Answer(answer)));
            }
            Err(cause) => self.finish(cause, media, out),
        }
    }

    /// Our answer to the caller of a call that ends here, with its
    /// endpoints set up on the media side and joined to nothing.
    fn answer_here<M: Media>(
        &mut self,
        caller: LegId,
        media: &mut M,
    ) -> Result<Description, Cause> {
        let core = *self.core.get_or_insert_with(|| media.pick_core());
        if self.legs[caller].endpoints.is_empty() {
            let family = self.offer.streams[self.relayed[0]]
                .address
                .map_or(Family::V4, |address| Family::of(address.ip()));
            for _ in 0..self.relayed.len() {
                let endpoint = media.add(core, family).map_err(cause_of)?;
                self.legs[caller].endpoints.push(endpoint);
            }
        }
        let mut answer = Description {
            streams: self
                .offer
                .streams
                .iter()
                .map(|stream| Stream::refused(stream.kind))
                .collect(),
        };
        let mut codecs = vec![Vec::new(); self.relayed.len()];
        let mut answered = false;
        for (k, &index) in self.relayed.iter().enumerate() {
            let offered = &self.offer.streams[index];
            let Some(audio) = offered.formats.iter().find(|format| transcodable(format)) else {
                continue;
            };
            let events = offered.formats.iter().find(|format| {
                format.codec == Codec::TelephoneEvent && format.clock_rate == audio.clock_rate
            });
            let srtp = match offered.srtp {
                Some(srtp) => Some(Srtp {
                    suite: srtp.suite,
                    key: media.new_key().map_err(cause_of)?,
                }),
                None => None,
            };
            let endpoint = self.legs[caller].endpoints[k];
            let result = (|| {
                media.set_srtp(
                    endpoint.id,
                    offered
                        .srtp
                        .zip(srtp)
                        .map(|(theirs, ours)| (ours.suite, theirs.key, ours.key)),
                )?;
                media.set_clock_rate(endpoint.id, audio.clock_rate)?;
                media.set_events(endpoint.id, events.map(|format| format.number), false)?;
                media.set_rtcp(endpoint.id, offered.rtcp)
            })();
            result.map_err(cause_of)?;
            codecs[k] = [Some(audio), events]
                .into_iter()
                .flatten()
                .map(|format| (format.codec, format.clock_rate))
                .collect();
            answer.streams[index] = Stream {
                kind: offered.kind,
                direction: offered.direction.answer(),
                // What we decode is heard at 8 kHz, and we say so.
                formats: std::iter::once(Format {
                    params: our_params(audio.codec, false),
                    ..audio.clone()
                })
                .chain(events.cloned())
                .collect(),
                address: Some(endpoint.address),
                srtp,
                rtcp: offered.rtcp,
                ptime: None,
                maxptime: None,
            };
            answered = true;
        }
        if !answered {
            return Err(Cause::NotAcceptable);
        }
        self.legs[caller].codecs = codecs;
        Ok(answer)
    }

    /// Ends the call from above: no route left, a timeout, or an operator.
    pub fn end<M: Media>(&mut self, cause: Cause, media: &mut M, out: &mut Vec<Action>) {
        if self.state != CallState::Done {
            self.finish(cause, media, out);
        }
    }

    fn caller(&self) -> Option<LegId> {
        self.legs.iter().position(|leg| leg.role == Role::Caller)
    }

    /// Our answer to the caller, once sent.
    fn caller_answer(&self) -> Option<&Description> {
        self.legs[self.caller()?].sent.as_ref()
    }

    fn caller_offer<M: Media>(
        &mut self,
        leg: LegId,
        offer: Option<Description>,
        media: &mut M,
        out: &mut Vec<Action>,
    ) {
        if self.state != CallState::New {
            return;
        }
        self.legs[leg].state = LegState::Connecting;
        let Some(offer) = offer else {
            // A late offer. The callee's 2xx will carry the offer.
            self.state = CallState::Routing;
            return out.push(Action::Route(None));
        };
        self.offerer = Some(leg);
        self.relayed = offer
            .streams
            .iter()
            .enumerate()
            .filter(|(_, stream)| stream.is_active_audio())
            .map(|(index, _)| index)
            .collect();
        self.legs[leg].remote = Some(offer.clone());
        self.offer = offer;
        if self.relayed.is_empty() {
            return self.finish(Cause::NotAcceptable, media, out);
        }
        self.state = CallState::Routing;
        out.push(Action::Route(None));
    }

    /// Our offer to the other leg: the offerer's relayed streams, with that
    /// leg's addresses and our keys. The offerer's receive parameters pass
    /// unchanged (RFC 7587).
    fn offer_for<M: Media>(
        &mut self,
        offerer: LegId,
        other: LegId,
        media: &mut M,
    ) -> Result<Description, MediaError> {
        let core = *self.core.get_or_insert_with(|| media.pick_core());
        if self.legs[offerer].endpoints.is_empty() {
            // The family of the offerer's first relayed stream, for all of
            // them.
            let family = self.offer.streams[self.relayed[0]]
                .address
                .map_or(Family::V4, |address| Family::of(address.ip()));
            for _ in 0..self.relayed.len() {
                let endpoint = media.add(core, family)?;
                self.legs[offerer].endpoints.push(endpoint);
            }
        }
        let family = self.legs[other].family.unwrap_or(Family::V4);
        let mut description = Description::default();
        for &index in &self.relayed {
            let endpoint = media.add(core, family)?;
            self.legs[other].endpoints.push(endpoint);
            let offered = &self.offer.streams[index];
            let srtp = match offered.srtp {
                Some(srtp) => Some(Srtp {
                    suite: srtp.suite,
                    key: media.new_key()?,
                }),
                None => None,
            };
            let mut stream = Stream {
                address: Some(endpoint.address),
                srtp,
                rtcp: true,
                ..offered.clone()
            };
            offer_transcodable(&mut stream.formats);
            offer_events(&mut stream.formats);
            description.streams.push(stream);
        }
        Ok(description)
    }

    fn progress<M: Media>(
        &mut self,
        callee: LegId,
        answer: Option<Description>,
        media: &mut M,
        out: &mut Vec<Action>,
    ) {
        if !matches!(
            self.legs[callee].state,
            LegState::Connecting | LegState::Early
        ) {
            return;
        }
        let Some(caller) = self.caller() else { return };
        self.legs[callee].state = LegState::Early;
        // The caller of a call the node answered has its answer and
        // cannot be told that the callee rings; the layer above is. The
        // callee's early media is carried to it as on any call:
        // the two are joined with what the caller already has.
        if self.here {
            let Some(answer) = answer else {
                return out.push(Action::Progress(callee, false));
            };
            if self.bridged.is_some_and(|leg| leg != callee) {
                // Another callee's early media is carried; this one's
                // waits.
                self.legs[callee].early = Some(answer);
                return out.push(Action::Progress(callee, false));
            }
            if self.bridged != Some(callee) {
                if let Err(cause) = self.connect(callee, &answer, media) {
                    out.push(Action::Leg(callee, Command::End(cause)));
                    return self.callee_ended(callee, cause, media, out);
                }
            }
            return out.push(Action::Progress(callee, true));
        }
        // With a late offer, SDP in a provisional response is not an offer
        // we can use without PRACK (RFC 3261 13.2.1).
        let answer = answer.filter(|_| self.offerer.is_some());
        let early = match answer {
            Some(answer) if self.bridged.is_some_and(|leg| leg != callee) => {
                // Another callee's early media is carried; this one's
                // waits, and the caller keeps the answer it has.
                self.legs[callee].early = Some(answer);
                out.push(Action::Progress(callee, false));
                let early = self.caller_answer().cloned();
                return out.push(Action::Leg(caller, Command::Provisional(early)));
            }
            Some(answer) if self.bridged != Some(callee) => {
                match self.connect(callee, &answer, media) {
                    Ok(()) => {
                        self.state = CallState::Early;
                        self.caller_answer().cloned()
                    }
                    Err(cause) => {
                        out.push(Action::Leg(callee, Command::End(cause)));
                        return self.callee_ended(callee, cause, media, out);
                    }
                }
            }
            // Early media already flows; repeat the same answer.
            Some(_) => self.caller_answer().cloned(),
            None => None,
        };
        out.push(Action::Progress(callee, early.is_some()));
        out.push(Action::Leg(caller, Command::Provisional(early)));
    }

    fn answered<M: Media>(
        &mut self,
        callee: LegId,
        answer: Description,
        media: &mut M,
        out: &mut Vec<Action>,
    ) {
        if !matches!(
            self.legs[callee].state,
            LegState::Connecting | LegState::Early
        ) {
            return;
        }
        let Some(caller) = self.caller() else { return };
        if self.offerer.is_none() {
            return self.late_offer(caller, callee, answer, media, out);
        }
        // Joined already by early media, unless this answer is another:
        // behind one callee leg, another phone may answer than the one
        // that sent early media, with its own keys and numbers (SR-3). It
        // must fit the answer the caller already has.
        let joined =
            self.bridged == Some(callee) && self.legs[callee].remote.as_ref() == Some(&answer);
        if !joined {
            let rejoined = self.bridged == Some(callee);
            if let Err(cause) = self.connect(callee, &answer, media) {
                out.push(Action::Leg(callee, Command::End(cause)));
                return self.callee_ended(callee, cause, media, out);
            }
            // Joined before to another phone: the one that answered is
            // heard at once, without the wait for the first to fall
            // silent. After its keys are set, so the first cannot latch
            // again where there are keys.
            if rejoined {
                for endpoint in &self.legs[callee].endpoints {
                    media.relatch(endpoint.id);
                }
            }
        }
        self.legs[callee].state = LegState::Active;
        self.cancel_others(callee, media, out);
        if self.here {
            // The caller has its answer, from the node.
            return out.push(Action::Joined(callee));
        }
        self.legs[caller].state = LegState::Active;
        self.state = CallState::Active;
        let answer = self.caller_answer().cloned().unwrap_or_default();
        out.push(Action::Leg(caller, Command::Answer(answer)));
    }

    /// The callees still being called beside `winner`, which answered,
    /// lose: they are cancelled and their media released.
    fn cancel_others<M: Media>(&mut self, winner: LegId, media: &mut M, out: &mut Vec<Action>) {
        for index in 0..self.legs.len() {
            let leg = &mut self.legs[index];
            if index != winner
                && leg.role == Role::Callee
                && matches!(leg.state, LegState::Connecting | LegState::Early)
            {
                leg.state = LegState::Ended;
                leg.early = None;
                out.push(Action::Leg(index, Command::End(Cause::Cancelled)));
                self.release(index, media);
            }
        }
    }

    /// A late offer: the callee's 2xx carried the offer. We offer its relayed
    /// streams to the caller in our 2xx; the caller's ACK answers.
    fn late_offer<M: Media>(
        &mut self,
        caller: LegId,
        callee: LegId,
        offer: Description,
        media: &mut M,
        out: &mut Vec<Action>,
    ) {
        self.relayed = offer
            .streams
            .iter()
            .enumerate()
            .filter(|(_, stream)| stream.is_active_audio())
            .map(|(index, _)| index)
            .collect();
        self.offerer = Some(callee);
        self.legs[callee].remote = Some(offer.clone());
        self.offer = offer;
        self.legs[callee].state = LegState::Active;
        self.cancel_others(callee, media, out);
        self.legs[caller].state = LegState::Active;
        self.state = CallState::Active;
        if self.relayed.is_empty() {
            return self.finish(Cause::NotAcceptable, media, out);
        }
        match self.offer_for(callee, caller, media) {
            Ok(to_caller) => {
                self.legs[caller].sent = Some(to_caller.clone());
                out.push(Action::Leg(caller, Command::Answer(to_caller)));
            }
            Err(error) => self.finish(cause_of(error), media, out),
        }
    }

    /// The caller's answer to our late-offer 2xx, from its ACK. The callee
    /// gets our answer in its ACK.
    fn late_answer<M: Media>(
        &mut self,
        caller: LegId,
        answer: Description,
        media: &mut M,
        out: &mut Vec<Action>,
    ) {
        let Some(callee) = self.offerer.filter(|&leg| leg != caller) else {
            return;
        };
        if self.bridged.is_some() || self.legs[callee].sent.is_some() {
            return;
        }
        match self.connect(caller, &answer, media) {
            Ok(()) => {
                let to_callee = self.legs[callee].sent.clone().unwrap_or_default();
                out.push(Action::Leg(callee, Command::Answer(to_callee)));
            }
            Err(cause) => self.finish(cause, media, out),
        }
    }

    /// A callee ended. Before an answer, the layer above may try another
    /// target; after it, the call ends.
    fn callee_ended<M: Media>(
        &mut self,
        callee: LegId,
        cause: Cause,
        media: &mut M,
        out: &mut Vec<Action>,
    ) {
        if self.here && self.state == CallState::Active {
            return self.left(callee, cause, media, out);
        }
        if self.legs[callee].state == LegState::Active {
            self.legs[callee].state = LegState::Ended;
            return self.finish(cause, media, out);
        }
        self.legs[callee].state = LegState::Ended;
        self.legs[callee].early = None;
        self.release(callee, media);
        self.gone = Some(callee);
        if self.bridged == Some(callee) {
            self.bridged = None;
            self.carry_waiting_early(media, out);
        }
        if !self.trying(None) && matches!(self.state, CallState::Connecting | CallState::Early) {
            self.state = CallState::Routing;
            out.push(Action::Route(Some(cause)));
        }
    }

    /// The early media of a callee still called, which waited while
    /// another's was carried, is carried now that that one is gone.
    fn carry_waiting_early<M: Media>(&mut self, media: &mut M, out: &mut Vec<Action>) {
        let waiting = self.legs.iter().position(|leg| {
            leg.role == Role::Callee
                && matches!(leg.state, LegState::Connecting | LegState::Early)
                && leg.early.is_some()
        });
        let Some(next) = waiting else { return };
        let Some(answer) = self.legs[next].early.take() else {
            return;
        };
        match self.connect(next, &answer, media) {
            Ok(()) => out.push(Action::Progress(next, true)),
            Err(cause) => {
                out.push(Action::Leg(next, Command::End(cause)));
                self.callee_ended(next, cause, media, out);
            }
        }
    }

    /// The callee that is being called or is joined, if there is one.
    pub fn callee(&self) -> Option<LegId> {
        self.legs.iter().position(|leg| {
            leg.role == Role::Callee
                && matches!(
                    leg.state,
                    LegState::Connecting | LegState::Early | LegState::Active
                )
        })
    }

    /// Gives a callee up, as the node's own doing: one still called is
    /// cancelled, one that answered is hung up. What follows is what
    /// follows when a callee ends by itself: a call the node answered
    /// goes on with the caller alone (`Action::Left`), another asks for
    /// its next target before an answer, and is over after one.
    pub fn leave<M: Media>(
        &mut self,
        callee: LegId,
        cause: Cause,
        media: &mut M,
        out: &mut Vec<Action>,
    ) {
        if self.role(callee) != Some(Role::Callee)
            || !matches!(
                self.legs[callee].state,
                LegState::Connecting | LegState::Early | LegState::Active
            )
        {
            return;
        }
        out.push(Action::Leg(callee, Command::End(cause)));
        self.callee_ended(callee, cause, media, out);
    }

    /// A callee of a call the node answered is gone: the caller is with
    /// the node again, as after `answer`.
    fn left<M: Media>(
        &mut self,
        callee: LegId,
        cause: Cause,
        media: &mut M,
        out: &mut Vec<Action>,
    ) {
        self.legs[callee].state = LegState::Ended;
        self.legs[callee].early = None;
        self.release(callee, media);
        self.gone = Some(callee);
        if self.bridged == Some(callee) {
            self.bridged = None;
            if let Some(caller) = self.caller() {
                // What arrives from the caller ends here again: no
                // stage toward a peer, and its events are ours.
                let events = self.events_toward(caller).map(|(_, number)| number);
                for (k, endpoint) in self.legs[caller].endpoints.iter().enumerate() {
                    if self.transcoded.get(k).copied().unwrap_or(false) {
                        let _ = media.set_transcode(endpoint.id, None);
                    }
                    let _ = media.set_events(endpoint.id, events.filter(|_| k == 0), false);
                }
            }
            self.transcoded.clear();
            self.carry_waiting_early(media, out);
        }
        // Told once no callee is left: the others called beside it go on.
        if !self.trying(None) {
            out.push(Action::Left(callee, cause));
        }
    }

    /// Joins an answer to the offer it answers: works out our answer to the
    /// offerer, unless early media already fixed it, and sets up the relay.
    /// The offerer is the caller, or the callee for a late offer.
    fn connect<M: Media>(
        &mut self,
        answerer: LegId,
        answer: &Description,
        media: &mut M,
    ) -> Result<(), Cause> {
        let offerer = self.offerer.ok_or(Cause::Internal)?;
        let sent = self.legs[answerer].sent.clone().ok_or(Cause::Internal)?;
        if answer.streams.len() != self.relayed.len() || sent.streams.len() != self.relayed.len() {
            return Err(Cause::NotAcceptable);
        }
        let fixed = self.legs[offerer].sent.clone();
        let mut offerer_answer = fixed.clone().unwrap_or_else(|| Description {
            streams: self
                .offer
                .streams
                .iter()
                .map(|stream| Stream::refused(stream.kind))
                .collect(),
        });
        let mut joined = false;
        let mut codecs_offerer = vec![Vec::new(); self.relayed.len()];
        let mut codecs_answerer = vec![Vec::new(); self.relayed.len()];
        let mut transcoded = vec![false; self.relayed.len()];
        for (k, &index) in self.relayed.iter().enumerate() {
            let offered = &self.offer.streams[index];
            let to_answerer = &sent.streams[k];
            let got = &answer.streams[k];
            if !got.is_active_audio() || to_answerer.srtp.is_some() != got.srtp.is_some() {
                continue;
            }
            // Formats the offerer side allows: its offer, or the answer it has.
            let offerer_side = match &fixed {
                Some(fixed) => &fixed.streams[index].formats,
                None => &offered.formats,
            };
            let mut chosen: Vec<(&Format, &Format, &Format)> = Vec::new();
            for format in &got.formats {
                let ours = to_answerer.formats.iter().find(|f| same(f, format));
                let theirs = offerer_side.iter().find(|f| same(f, format));
                if let (Some(ours), Some(theirs)) = (ours, theirs) {
                    chosen.push((theirs, ours, format));
                }
            }
            let shared = chosen
                .iter()
                .find(|(_, _, format)| format.codec != Codec::TelephoneEvent)
                .map(|(_, _, format)| format.clock_rate);
            // No codec in common: each side keeps one of its own, and the
            // relay transcodes between them. A bridge
            // prefers to relay, so only then.
            let apart = if shared.is_none() {
                match transcode_pair(offerer_side, &to_answerer.formats, &got.formats) {
                    Some(pair) => Some(pair),
                    None => continue,
                }
            } else {
                None
            };
            if let Some(pair) = &apart {
                // Only the two codecs, and events if both sides have them.
                chosen.clear();
                chosen.push(pair.audio);
                chosen.extend(pair.events);
            }
            let clocks = match &apart {
                Some(pair) => (pair.audio.0.clock_rate, pair.audio.2.clock_rate),
                None => {
                    let clock = shared.unwrap_or(8_000);
                    (clock, clock)
                }
            };
            // Telephone events of each side, on the clock of its audio.
            // Both sides have them: they pass. One side only: that side
            // may still send them, and they are turned into what the
            // other has.
            let is_event = |format: &Format| format.codec == Codec::TelephoneEvent;
            let events_shared = chosen.iter().any(|(_, _, format)| is_event(format));
            let events_offerer: Option<&Format> = chosen
                .iter()
                .find(|(_, _, format)| is_event(format))
                .map(|(theirs, _, _)| *theirs)
                .or_else(|| {
                    offerer_side
                        .iter()
                        .find(|f| is_event(f) && f.clock_rate == clocks.0)
                });
            let events_answerer: Option<(&Format, &Format)> = chosen
                .iter()
                .find(|(_, _, format)| is_event(format))
                .map(|(_, ours, format)| (*ours, *format))
                .or_else(|| {
                    got.formats
                        .iter()
                        .filter(|f| is_event(f) && f.clock_rate == clocks.1)
                        .find_map(|format| {
                            let ours = to_answerer.formats.iter().find(|f| same(f, format))?;
                            Some((ours, format))
                        })
                });
            if fixed.is_none() {
                let srtp = match offered.srtp {
                    Some(srtp) => Some(Srtp {
                        suite: srtp.suite,
                        key: media.new_key().map_err(cause_of)?,
                    }),
                    None => None,
                };
                offerer_answer.streams[index] = Stream {
                    kind: offered.kind,
                    // We pass on what the answerer does (RFC 3264 6.1).
                    direction: got.direction,
                    formats: chosen
                        .iter()
                        .map(|(offerer_format, _, format)| Format {
                            // Receive parameters are the answerer's where
                            // its packets pass on as they are, and ours
                            // where we decode the offerer's.
                            params: if apart.is_some() && format.codec != offerer_format.codec {
                                our_params(offerer_format.codec, format.codec == Codec::G722)
                            } else {
                                format.params.clone()
                            },
                            ..(*offerer_format).clone()
                        })
                        // The offerer's events, where the answerer has
                        // none: it may send them to us.
                        .chain(
                            events_offerer
                                .filter(|_| !events_shared)
                                .map(|format| (*format).clone()),
                        )
                        .collect(),
                    address: Some(self.legs[offerer].endpoints[k].address),
                    srtp,
                    rtcp: offered.rtcp,
                    ptime: got.ptime,
                    maxptime: got.maxptime,
                };
            }
            let ours_to_offerer = offerer_answer.streams[index].srtp;
            let a = self.legs[offerer].endpoints[k].id;
            let b = self.legs[answerer].endpoints[k].id;
            // The offerer sends with the numbers of our answer, which are its
            // own; the answerer expects those of its answer.
            let from_offerer: Vec<(u8, u8)> = chosen
                .iter()
                .map(|(offerer_format, _, format)| (offerer_format.number, format.number))
                .collect();
            // The answerer sends with the numbers of our offer.
            let from_answerer: Vec<(u8, u8)> = chosen
                .iter()
                .map(|(offerer_format, ours, _)| (ours.number, offerer_format.number))
                .collect();
            let result = (|| {
                media.map_payload_types(a, &from_offerer)?;
                media.map_payload_types(b, &from_answerer)?;
                // A caller the node answered has its keys in use: setting
                // them again would start their counters afresh.
                if !self.here {
                    media.set_srtp(
                        a,
                        offered
                            .srtp
                            .zip(ours_to_offerer)
                            .map(|(theirs, ours)| (ours.suite, theirs.key, ours.key)),
                    )?;
                }
                media.set_srtp(
                    b,
                    got.srtp
                        .zip(to_answerer.srtp)
                        .map(|(theirs, ours)| (ours.suite, theirs.key, ours.key)),
                )?;
                media.set_clock_rate(a, clocks.0)?;
                media.set_clock_rate(b, clocks.1)?;
                // Each side's number for telephone events, as it sends
                // them: the offerer its own, the answerer ours. Where
                // only one side has events, they end at the relay.
                media.set_events(a, events_offerer.map(|f| f.number), events_shared)?;
                media.set_events(
                    b,
                    events_answerer.map(|(ours, _)| ours.number),
                    events_shared,
                )?;
                media.set_rtcp(a, offered.rtcp)?;
                media.set_rtcp(b, got.rtcp)?;
                // The stage of each way, or none: a stream joined before
                // to another answer may have had one.
                let was = self.transcoded.get(k).copied().unwrap_or(false);
                if apart.is_some() || was {
                    let (theirs, ours, format) = chosen[0];
                    let events = chosen.get(1).copied();
                    media.set_transcode(
                        a,
                        apart.as_ref().map(|_| Transcoding {
                            from: theirs.codec,
                            from_number: theirs.number,
                            to: format.codec,
                            to_number: format.number,
                            event_number: events.map(|(theirs, _, _)| theirs.number),
                            wishes: wishes_of(format),
                        }),
                    )?;
                    media.set_transcode(
                        b,
                        apart.as_ref().map(|_| Transcoding {
                            from: format.codec,
                            from_number: ours.number,
                            to: theirs.codec,
                            to_number: theirs.number,
                            event_number: events.map(|(_, ours, _)| ours.number),
                            wishes: wishes_of(theirs),
                        }),
                    )?;
                }
                media.bridge(a, b)
            })();
            result.map_err(cause_of)?;
            // Each side's events stay in its session through a re-offer,
            // shared or not.
            let own_events = |format: Option<&Format>| {
                format
                    .filter(|_| !events_shared)
                    .map(|format| (format.codec, format.clock_rate))
            };
            codecs_offerer[k] = chosen
                .iter()
                .map(|(theirs, _, _)| (theirs.codec, theirs.clock_rate))
                .chain(own_events(events_offerer))
                .collect();
            codecs_answerer[k] = chosen
                .iter()
                .map(|(_, _, format)| (format.codec, format.clock_rate))
                .chain(own_events(events_answerer.map(|(_, format)| format)))
                .collect();
            transcoded[k] = apart.is_some();
            joined = true;
        }
        if !joined {
            return Err(Cause::NotAcceptable);
        }
        if fixed.is_none() {
            self.legs[offerer].sent = Some(offerer_answer);
        }
        self.legs[answerer].remote = Some(answer.clone());
        self.legs[offerer].offered = true;
        self.legs[answerer].offered = false;
        self.legs[offerer].codecs = codecs_offerer;
        self.legs[answerer].codecs = codecs_answerer;
        self.transcoded = transcoded;
        self.bridged = Some(if self.role(offerer) == Some(Role::Caller) {
            answerer
        } else {
            offerer
        });
        for leg in [offerer, answerer] {
            self.tap(leg, true, media);
        }
        Ok(())
    }

    /// A re-offer from an answered leg, answered here without involving the
    /// other leg: a change of direction (hold), address, key or format
    /// numbers is taken up by the relay. A re-offer that drops the codec in
    /// use, adds streams or changes security is refused with
    /// `NotAcceptable`, and the session stays as it was (RFC 3261 14.2).
    /// Changing codecs needs transcoding (1B) or passing the offer on.
    pub fn reoffer<M: Media>(
        &mut self,
        leg: LegId,
        offer: &Description,
        media: &mut M,
    ) -> Result<Description, Cause> {
        let caller = self.caller().ok_or(Cause::Internal)?;
        if self.state != CallState::Active {
            return Err(Cause::NotAcceptable);
        }
        let peer = match self.bridged {
            Some(callee) if leg == caller => Some(callee),
            Some(callee) if leg == callee => Some(caller),
            // A call answered here has no other leg.
            None if self.here && leg == caller => None,
            _ => return Err(Cause::NotAcceptable),
        };
        let sent = self.legs[leg].sent.clone().ok_or(Cause::Internal)?;
        let remote = self.legs[leg].remote.clone().ok_or(Cause::Internal)?;
        if offer.streams.len() != sent.streams.len() {
            return Err(Cause::NotAcceptable);
        }
        let offerer = self.offerer;
        let position = |of: LegId, k: usize| {
            if Some(of) == offerer {
                self.relayed[k]
            } else {
                k
            }
        };
        let number = |description: &Option<Description>, at: usize, codec: (Codec, u32)| {
            description
                .as_ref()?
                .streams
                .get(at)?
                .formats
                .iter()
                .find(|f| (f.codec, f.clock_rate) == codec)
                .map(|f| f.number)
        };
        let mut answer = sent.clone();
        // Relay changes, applied only once the whole re-offer is acceptable.
        let mut maps = Vec::new();
        let mut keys = Vec::new();
        let mut rtcp = Vec::new();
        let mut events = Vec::new();
        for k in 0..self.relayed.len() {
            let at = position(leg, k);
            let new = &offer.streams[at];
            let before = &sent.streams[at];
            if !before.is_active_audio() {
                continue;
            }
            if new.formats.is_empty() {
                // The leg removed the stream; it stays refused.
                answer.streams[at] = Stream::refused(new.kind);
                continue;
            }
            if new.srtp.is_some() != remote.streams[at].srtp.is_some() {
                return Err(Cause::NotAcceptable);
            }
            let codecs = &self.legs[leg].codecs[k];
            let transcoded = self.transcoded.get(k).copied().unwrap_or(false);
            let mut formats = Vec::new();
            for &codec in codecs {
                let Some(theirs) = new
                    .formats
                    .iter()
                    .find(|f| (f.codec, f.clock_rate) == codec)
                else {
                    if codec.0 == Codec::TelephoneEvent {
                        continue;
                    }
                    return Err(Cause::NotAcceptable);
                };
                // A transcoded stream's stage reads the numbers it was
                // set up with; new ones are not taken up yet.
                let known = before
                    .formats
                    .iter()
                    .find(|f| (f.codec, f.clock_rate) == codec)
                    .map(|f| f.number);
                if transcoded && known != Some(theirs.number) {
                    return Err(Cause::NotAcceptable);
                }
                let params = before
                    .formats
                    .iter()
                    .find(|f| (f.codec, f.clock_rate) == codec)
                    .and_then(|f| f.params.clone());
                formats.push(Format {
                    params,
                    ..theirs.clone()
                });
            }
            let endpoint = self.legs[leg].endpoints[k].id;
            if let Some(peer) = peer {
                let peer_endpoint = self.legs[peer].endpoints[k].id;
                let peer_at = position(peer, k);
                // The leg now sends and expects its new numbers; the peer
                // still sends with the numbers we gave it, and expects
                // its own.
                let from_leg: Vec<(u8, u8)> = formats
                    .iter()
                    .filter_map(|f| {
                        let codec = (f.codec, f.clock_rate);
                        Some((f.number, number(&self.legs[peer].remote, peer_at, codec)?))
                    })
                    .collect();
                let from_peer: Vec<(u8, u8)> = formats
                    .iter()
                    .filter_map(|f| {
                        let codec = (f.codec, f.clock_rate);
                        Some((number(&self.legs[peer].sent, peer_at, codec)?, f.number))
                    })
                    .collect();
                maps.push((endpoint, from_leg));
                maps.push((peer_endpoint, from_peer));
            }
            let mut srtp = before.srtp;
            if let (Some(theirs), Some(ours)) = (new.srtp, before.srtp) {
                if Some(theirs) != remote.streams[at].srtp {
                    // A new key from the leg: a new one from us too, so no
                    // keystream is ever reused with fresh counters.
                    let fresh = Srtp {
                        suite: ours.suite,
                        key: media.new_key().map_err(cause_of)?,
                    };
                    keys.push((endpoint, (fresh.suite, theirs.key, fresh.key)));
                    srtp = Some(fresh);
                }
            }
            rtcp.push((endpoint, new.rtcp));
            // The leg's number for telephone events may be new. Whether
            // they pass on is as before: the peer has them or it has not.
            let clock = formats
                .iter()
                .find(|f| f.codec != Codec::TelephoneEvent)
                .map(|f| f.clock_rate);
            let number = formats
                .iter()
                .find(|f| f.codec == Codec::TelephoneEvent && Some(f.clock_rate) == clock)
                .map(|f| f.number);
            let pass = peer.is_some_and(|peer| self.events_toward(peer).is_some());
            events.push((endpoint, number, pass));
            answer.streams[at] = Stream {
                direction: new.direction.answer(),
                formats,
                srtp,
                ..before.clone()
            };
        }
        let result = (|| {
            for (endpoint, pairs) in &maps {
                media.map_payload_types(*endpoint, pairs)?;
            }
            for (endpoint, keys) in &keys {
                media.set_srtp(*endpoint, Some(*keys))?;
            }
            for (endpoint, enabled) in &rtcp {
                media.set_rtcp(*endpoint, *enabled)?;
            }
            for (endpoint, number, pass) in &events {
                media.set_events(*endpoint, *number, *pass)?;
            }
            Ok(())
        })();
        result.map_err(cause_of)?;
        if Some(leg) == self.offerer {
            self.offer = offer.clone();
        }
        self.legs[leg].remote = Some(offer.clone());
        self.legs[leg].sent = Some(answer.clone());
        self.legs[leg].offered = true;
        self.tap(leg, true, media);
        Ok(answer)
    }

    /// Ends every leg still up with `cause`, releases all media, and closes
    /// the call.
    fn finish<M: Media>(&mut self, cause: Cause, media: &mut M, out: &mut Vec<Action>) {
        let cause = *self.cause.get_or_insert(cause);
        for index in 0..self.legs.len() {
            if self.legs[index].state != LegState::Ended {
                self.legs[index].state = LegState::Ended;
                out.push(Action::Leg(index, Command::End(cause)));
            }
            self.release(index, media);
        }
        self.bridged = None;
        self.state = CallState::Done;
        out.push(Action::Done(cause));
    }

    fn release<M: Media>(&mut self, leg: LegId, media: &mut M) {
        for endpoint in self.legs[leg].endpoints.drain(..) {
            media.remove(endpoint.id);
        }
    }
}

/// Formats match by codec and clock; the numbers are each leg's own.
fn same(a: &Format, b: &Format) -> bool {
    a.codec == b.codec && a.clock_rate == b.clock_rate
}

/// The codecs the relay can transcode between, each with the payload
/// type and the clock we offer it under: the static numbers of G.711 and
/// G.722 (RFC 3551 6), and for Opus a number of the dynamic range, or the
/// next free one. In the order we add them to an offer: G.722 costs less
/// to transcode than Opus, so it comes before it.
const TRANSCODABLE: [(Codec, u8, u32); 4] = [
    (Codec::Pcmu, 0, 8_000),
    (Codec::Pcma, 8, 8_000),
    (Codec::G722, 9, 8_000),
    (Codec::Opus, 111, 48_000),
];

/// What we say of Opus where we transcode it (RFC 7587 6.1): the linear
/// audio between the codecs runs at the other codec's rate, G.711's
/// 8 kHz or G.722's 16 kHz, so we play nothing above half of that and
/// send nothing above it. A peer that heeds this sends no more, which
/// costs both sides least.
const OPUS_PARAMS: [&str; 2] = [
    "maxplaybackrate=8000;sprop-maxcapturerate=8000",
    "maxplaybackrate=16000;sprop-maxcapturerate=16000",
];

/// What a side wishes of our encoder, from the receive parameters it
/// gave for the codec we send it. For Opus (RFC 7587 6.1): the most bits
/// a second, within what the format allows, whether pauses may be left
/// unsent, and whether it can use low-rate copies.
fn wishes_of(format: &Format) -> Wishes {
    let mut wishes = Wishes::default();
    if format.codec != Codec::Opus {
        return wishes;
    }
    let params = format.params.as_deref().unwrap_or("");
    for (name, value) in params.split(';').filter_map(|part| part.split_once('=')) {
        let (name, value) = (name.trim(), value.trim());
        if name.eq_ignore_ascii_case("maxaveragebitrate") {
            wishes.max_bitrate = value
                .parse()
                .ok()
                .filter(|bitrate| (6_000..=510_000).contains(bitrate));
        } else if name.eq_ignore_ascii_case("usedtx") {
            wishes.pauses_unsent = value == "1";
        } else if name.eq_ignore_ascii_case("useinbandfec") {
            wishes.copies = value == "1";
        }
    }
    wishes
}

/// The receive parameters we give for a codec we transcode; `wide` says
/// the codec on the other side is G.722.
fn our_params(codec: Codec, wide: bool) -> Option<Box<str>> {
    (codec == Codec::Opus).then(|| OPUS_PARAMS[usize::from(wide)].into())
}

fn transcodable(format: &Format) -> bool {
    TRANSCODABLE
        .iter()
        .any(|&(codec, _, clock)| format.codec == codec && format.clock_rate == clock)
}

/// Adds to an offer we pass on the codecs we could transcode its audio
/// to, after its own, so a side that shares one of the offer's codecs
/// still picks that, and one that shares none can answer at all. Nothing
/// is added to an offer we could not transcode from.
fn offer_transcodable(formats: &mut Vec<Format>) {
    // The offer's first codec we can transcode is the one we would
    // transcode from: it sets the rate we would ask of Opus.
    let Some(from) = formats.iter().find(|format| transcodable(format)) else {
        return;
    };
    let wide = from.codec == Codec::G722;
    for (codec, number, clock_rate) in TRANSCODABLE {
        if formats.iter().any(|format| format.codec == codec) {
            continue;
        }
        let taken = |number: u8| formats.iter().any(|format| format.number == number);
        // A static number means its codec and nothing else; a dynamic
        // one gives way to the next that is free.
        let number = if !taken(number) {
            number
        } else if codec == Codec::Opus {
            match (96..=127).find(|&number| !taken(number)) {
                Some(number) => number,
                None => continue,
            }
        } else {
            continue;
        };
        formats.push(Format {
            number,
            codec,
            clock_rate,
            params: our_params(codec, wide),
        });
    }
}

/// Adds telephone events to an offer we pass on, on the clock of each of
/// its codecs that has none (RFC 4733 2.1: events run on their stream's
/// clock). A side can then send its key presses as events whichever codec
/// the answer takes, and whether or not the other side has events: where
/// it has none, the key press is turned into what it has.
fn offer_events(formats: &mut Vec<Format>) {
    let events = formats
        .iter()
        .find(|format| format.codec == Codec::TelephoneEvent)
        .cloned()
        .unwrap_or(Format {
            number: 101,
            codec: Codec::TelephoneEvent,
            clock_rate: 8_000,
            params: Some("0-15".into()),
        });
    for (clock_rate, number) in [(8_000, 101), (48_000, 110)] {
        let is_event = |format: &Format| format.codec == Codec::TelephoneEvent;
        let needed = formats
            .iter()
            .any(|format| !is_event(format) && format.clock_rate == clock_rate);
        let there = formats
            .iter()
            .any(|format| is_event(format) && format.clock_rate == clock_rate);
        if !needed || there {
            continue;
        }
        let taken = |number: u8| formats.iter().any(|format| format.number == number);
        let Some(number) = [number].into_iter().chain(96..=127).find(|&n| !taken(n)) else {
            continue;
        };
        formats.push(Format {
            number,
            clock_rate,
            ..events.clone()
        });
    }
}

/// The formats of a stream to transcode: each as the offerer's, ours
/// toward the answerer, and the answerer's.
struct Apart<'a> {
    audio: (&'a Format, &'a Format, &'a Format),
    /// Telephone events, when both sides have them.
    events: Option<(&'a Format, &'a Format, &'a Format)>,
}

/// For two sides with no codec in common: the first codec of each that
/// the relay can transcode. The answerer's must be one we offered it.
/// Events pass beside it when both sides have them, whatever their clock.
fn transcode_pair<'a>(
    offerer_side: &'a [Format],
    to_answerer: &'a [Format],
    answered: &'a [Format],
) -> Option<Apart<'a>> {
    // The offerer's first format that is `theirs`, and the answerer's
    // first that is `wanted` and that we offered.
    let pick = |theirs: &dyn Fn(&Format) -> bool, wanted: &dyn Fn(&Format) -> bool| {
        let theirs = offerer_side.iter().find(|f| theirs(f))?;
        let (ours, format) = answered.iter().filter(|f| wanted(f)).find_map(|format| {
            let ours = to_answerer.iter().find(|ours| same(ours, format))?;
            Some((ours, format))
        })?;
        Some((theirs, ours, format))
    };
    let audio = pick(&transcodable, &transcodable)?;
    // Events on the clock of each side's audio first, as its stream
    // carries them; else whichever it has.
    let event = |format: &Format| format.codec == Codec::TelephoneEvent;
    let theirs_on_clock = |f: &Format| event(f) && f.clock_rate == audio.0.clock_rate;
    let on_clock = |f: &Format| event(f) && f.clock_rate == audio.2.clock_rate;
    let has = |formats: &[Format], wanted: &dyn Fn(&Format) -> bool| formats.iter().any(wanted);
    let theirs: &dyn Fn(&Format) -> bool = if has(offerer_side, &theirs_on_clock) {
        &theirs_on_clock
    } else {
        &event
    };
    let events = pick(theirs, &on_clock).or_else(|| pick(theirs, &event));
    Some(Apart { audio, events })
}

fn cause_of(error: MediaError) -> Cause {
    match error {
        MediaError::Overload => Cause::Congestion,
        MediaError::NoFamily => Cause::NotAcceptable,
        MediaError::Internal => Cause::Internal,
    }
}
