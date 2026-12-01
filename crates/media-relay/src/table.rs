//! The legs of one media core, and what to do with each packet. No I/O and no
//! clock: the worker passes in the time, so every path can be tested exactly.
//!
//! Legs live in slots, and a slot index is also the socket's epoll token. So
//! the packet path finds its leg and its peer by index, with no hashing.

use crate::listen::{Change, Listener};
use crate::rtcp::{self, Heard, Reception, Sending};
use crate::rtp::{self, Header, Invalid};
use crate::transcode::Transcoder;
use audio::Report;
use srtp::{DefaultBackend, MasterKey, Suite};
use std::net::SocketAddr;

/// SRTP for one leg: what the remote side sends us, and what we send it. Each
/// leg has its own keys.
pub struct LegSrtp {
    suite: Suite,
    /// The keys the state below was made from, so that the same key set
    /// again is known and its state kept (`Table::set_srtp`).
    inbound: MasterKey,
    outbound: MasterKey,
    receiver: srtp::Receiver<DefaultBackend>,
    sender: srtp::Sender<DefaultBackend>,
}

impl LegSrtp {
    /// `inbound` is the key the remote side offered for what it sends;
    /// `outbound` is ours, for what we send it. Key derivation happens here,
    /// so callers do it off the media core.
    pub fn new(suite: Suite, inbound: &MasterKey, outbound: &MasterKey) -> Self {
        Self {
            suite,
            inbound: *inbound,
            outbound: *outbound,
            receiver: srtp::Receiver::new(suite, inbound),
            sender: srtp::Sender::new(suite, outbound),
        }
    }
}

/// Relay settings that the packet path reads, in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    /// A new source or SSRC is accepted only after this much silence.
    pub rebind_after_ms: u64,
    /// No packet for this long raises a media timeout event.
    pub media_timeout_ms: u64,
}

/// What became of one packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// RTCP from the leg's remote side, read and ended here.
    Ended,
    /// Send the first `length` bytes, rewritten and protected for the peer,
    /// from the peer leg's socket to its source.
    Forward {
        slot: usize,
        to: SocketAddr,
        length: usize,
    },
    /// Taken by the leg's transcode stage, with nothing to send yet: less
    /// than a frame of audio is held. Or it ended here as it should:
    /// telephone events the peer has none of, and the audio of a leg
    /// that is heard and has no peer.
    Held,
    Drop(DropReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    Invalid(Invalid),
    /// From a source or SSRC other than the latched one, before the stream
    /// was silent long enough to allow a change.
    WrongSource,
    /// The leg has no peer yet.
    NoPeer,
    /// The peer has not sent a packet yet, so its address is unknown.
    PeerNotLatched,
    /// Failed SRTP: unauthenticated, replayed, or no room for the tag.
    Srtp(srtp::Error),
    /// RTCP from other than the latched source, or failing the checks of
    /// RFC 3550 appendix A.2.
    Rtcp,
    /// On a leg that transcodes: older than audio already decoded.
    Late,
    /// On a leg that transcodes: the codec could not read the payload, or
    /// could not write its own.
    Transcode,
}

/// Something the call core should hear about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The leg's first packet, or a change of source after silence.
    Latched { leg: u64, source: SocketAddr },
    /// No packet for the media timeout. Raised again after each further
    /// timeout of silence, so one that is lost on its way is made up for.
    MediaTimeout { leg: u64 },
    /// A key was pressed on the leg's remote side and released (DTMF as
    /// RTP events, RFC 4733): the event's number, 0 to 15, and how long
    /// the key was held.
    Key { leg: u64, event: u8, held_ms: u32 },
    /// A stage of the leg's listening tap, known by its number, reports
    /// something it heard from the leg's remote side (`listen`).
    Heard {
        leg: u64,
        stage: u32,
        report: Report,
    },
}

/// A key press being followed on a leg: the RTP timestamp its event
/// began at, the key, how long it has lasted in this event and in the
/// events before that this one carries on, in units of the leg's clock,
/// and whether it was reported.
#[derive(Clone, Copy)]
struct Pressing {
    timestamp: u32,
    event: u8,
    units: u32,
    before: u32,
    reported: bool,
}

/// How long after a tap last sent toward a leg the peer's packets toward
/// it are still held back: two packets' time, so a late tick of ours
/// lets none of the peer's through between two of ours.
const SPEECH_HOLDS_MS: u64 = 40;

/// Key presses a leg may report in a second. A person presses a few; a
/// machine that dials sends ten or so.
const KEYS_A_SECOND: u32 = 20;

/// The stream we send toward one leg's remote side. Offsets keep sequence and
/// timestamp continuous when the stream we relay changes SSRC.
#[derive(Clone, Copy, Debug)]
struct Outgoing {
    ssrc: u32,
    last_sequence: u16,
    last_timestamp: u32,
    /// The incoming SSRC the offsets were set for, if any yet.
    from_ssrc: Option<u32>,
    sequence_offset: u16,
    timestamp_offset: u32,
}

/// One leg: a local port and the remote side behind it.
struct Leg {
    id: u64,
    peer: Option<usize>,
    /// The latched remote source and its SSRC.
    source: Option<(SocketAddr, u32)>,
    last_seen_ms: Option<u64>,
    /// When a media timeout was last raised for the silence that lasts.
    timed_out_ms: Option<u64>,
    created_ms: u64,
    outgoing: Outgoing,
    /// Payload type in this leg's packets, mapped to the type the peer expects.
    payload_map: [u8; 128],
    /// Boxed, so plain RTP legs stay small.
    srtp: Option<Box<LegSrtp>>,
    /// The transcode stage for what arrives on this leg, if its peer takes
    /// another codec (`transcode`).
    transcode: Option<Box<Transcoder>>,
    /// The listening tap on what arrives on this leg, if it has one
    /// (`listen`).
    listen: Option<Box<Listener>>,
    /// When the tap last sent audio of its stages toward this leg's
    /// remote side: what the peer sends toward it is held back for a
    /// short time after. And whether what is relayed toward this leg
    /// next must find its place in our stream anew.
    spoke_ms: Option<u64>,
    resync: bool,
    /// RTCP: the stream the remote side sends us, the one we send it, and
    /// what it last reported (`rtcp.rs`).
    reception: Reception,
    sending: Sending,
    heard: Heard,
    /// The RTP clock of this leg's payload, for jitter and the SR.
    clock_rate: u32,
    /// The payload type of telephone events from this leg's remote side,
    /// if it has them, and whether they pass on to the peer: not where the
    /// peer has none, and they are turned into something it has. The key
    /// press being followed; and the second in which key presses are
    /// counted, with their count.
    event_type: Option<u8>,
    events_pass: bool,
    pressing: Option<Pressing>,
    keys_since_ms: u64,
    keys_reported: u32,
    /// Whether we send RTCP toward this leg. Off when its SDP lacked
    /// `a=rtcp-mux` (RFC 5761 5.1.1).
    rtcp: bool,
    /// Our CNAME toward this leg: 24 hex digits of a random 96-bit value, as
    /// RFC 7022 asks.
    cname: [u8; 24],
    next_report_ms: u64,
    /// For the random part of the report interval (RFC 3550 6.2).
    random: u64,
}

/// Counts for one core.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub forwarded: u64,
    pub invalid: u64,
    pub rtcp: u64,
    pub wrong_source: u64,
    pub no_peer: u64,
    pub not_latched: u64,
    pub srtp_failed: u64,
    /// RTCP refused: not from the latched source, unauthenticated or malformed.
    pub rtcp_refused: u64,
    /// Datagrams larger than the receive buffer, which the kernel cut
    /// short. Dropped: forwarding one would pass on a broken packet.
    pub truncated: u64,
    pub reports_sent: u64,
    /// Packets sent by a transcode stage; counted in `forwarded` too.
    pub transcoded: u64,
    /// Dropped on a leg that transcodes: late, or not readable.
    pub transcode_dropped: u64,
    /// Key presses reported, and those not reported because a leg sent
    /// more in a second than it may.
    pub keys: u64,
    pub keys_dropped: u64,
    /// Key presses sent as telephone events of our own making.
    pub keys_sent: u64,
    /// Reports of the stages of listening taps.
    pub heard: u64,
    /// Packets of audio the stages of taps sent toward their legs, and
    /// packets from a peer that did not pass as they were while they
    /// did: mixed in, or left out.
    pub spoken: u64,
    pub held_for_speech: u64,
}

impl Leg {
    /// Follows the key presses in this leg's telephone events (RFC 4733
    /// 2.5): a key is reported once, when a packet says it was released,
    /// or when what follows shows that it was and the packets that said
    /// so were lost.
    fn follow_keys(
        &mut self,
        header: &Header,
        payload: &[u8],
        now_ms: u64,
        events: &mut Vec<Event>,
        counters: &mut Counters,
    ) {
        let is_key =
            Some(header.payload_type) == self.event_type && payload.len() >= 4 && payload[0] < 16;
        let mut released = None;
        if !is_key {
            // Other packets again: a key not yet reported was released.
            if let Some(pressing) = self.pressing.as_mut().filter(|p| !p.reported) {
                pressing.reported = true;
                released = Some(*pressing);
            }
        } else {
            let event = payload[0];
            let end = payload[1] & 0x80 != 0;
            let units = u32::from(u16::from_be_bytes([payload[2], payload[3]]));
            let began = header.timestamp;
            let mut next = Pressing {
                timestamp: began,
                event,
                units,
                before: 0,
                reported: false,
            };
            match self.pressing {
                // More of the same event.
                Some(now) if now.timestamp == began => {
                    next = Pressing {
                        units: now.units.max(units),
                        ..now
                    };
                }
                // An older event's packet, come late.
                Some(now) if (began.wrapping_sub(now.timestamp) as i32) < 0 => return,
                // A key held on past what one event can say: the next
                // event starts where the last one ended.
                Some(now)
                    if !now.reported
                        && now.event == event
                        && began == now.timestamp.wrapping_add(now.units) =>
                {
                    next.before = now.before + now.units;
                }
                // Another key: the one before was released.
                Some(now) if !now.reported => released = Some(now),
                _ => {}
            }
            if end && !next.reported {
                next.reported = true;
                // The key before, if its end was lost, comes first.
                if let Some(before) = released.take() {
                    self.report_key(before, now_ms, events, counters);
                }
                released = Some(next);
            }
            self.pressing = Some(next);
        }
        if let Some(pressing) = released {
            self.report_key(pressing, now_ms, events, counters);
        }
    }

    fn report_key(
        &mut self,
        pressing: Pressing,
        now_ms: u64,
        events: &mut Vec<Event>,
        counters: &mut Counters,
    ) {
        if now_ms.saturating_sub(self.keys_since_ms) >= 1_000 {
            self.keys_since_ms = now_ms;
            self.keys_reported = 0;
        }
        if self.keys_reported >= KEYS_A_SECOND {
            counters.keys_dropped += 1;
            return;
        }
        self.keys_reported += 1;
        counters.keys += 1;
        let units = u64::from(pressing.before) + u64::from(pressing.units);
        events.push(Event::Key {
            leg: self.id,
            event: pressing.event,
            held_ms: (units * 1_000 / u64::from(self.clock_rate.max(1))) as u32,
        });
    }
}

/// All legs of one media core.
pub struct Table {
    timing: Timing,
    slots: Vec<Option<Leg>>,
    free: Vec<usize>,
    /// The legs whose taps may send, asked every 20 ms (`speak`).
    speakers: Vec<usize>,
    pub counters: Counters,
}

impl Table {
    pub fn new(timing: Timing) -> Self {
        Self {
            timing,
            slots: Vec::new(),
            free: Vec::new(),
            speakers: Vec::new(),
            counters: Counters::default(),
        }
    }

    pub fn len(&self) -> usize {
        self.slots.len() - self.free.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Adds a leg and returns its slot. `ssrc`, `sequence` and `timestamp` start
    /// the stream we send toward it, and should be random (RFC 3550 5.1), as
    /// should `cname`, our RTCP CNAME toward it (RFC 7022).
    pub fn add(
        &mut self,
        id: u64,
        ssrc: u32,
        sequence: u16,
        timestamp: u32,
        cname: [u8; 12],
        now_ms: u64,
    ) -> usize {
        let mut hex = [0u8; 24];
        for (pair, byte) in hex.chunks_exact_mut(2).zip(cname) {
            pair[0] = b"0123456789abcdef"[usize::from(byte >> 4)];
            pair[1] = b"0123456789abcdef"[usize::from(byte & 0x0f)];
        }
        let mut random = u64::from_be_bytes(cname[..8].try_into().expect("8 bytes")) | 1;
        let first_report = now_ms + interval(&mut random) / 2;
        let mut payload_map = [0u8; 128];
        for (index, entry) in payload_map.iter_mut().enumerate() {
            *entry = index as u8;
        }
        let leg = Leg {
            id,
            peer: None,
            source: None,
            last_seen_ms: None,
            timed_out_ms: None,
            created_ms: now_ms,
            outgoing: Outgoing {
                ssrc,
                last_sequence: sequence.wrapping_sub(1),
                last_timestamp: timestamp,
                from_ssrc: None,
                sequence_offset: 0,
                timestamp_offset: 0,
            },
            payload_map,
            srtp: None,
            transcode: None,
            listen: None,
            spoke_ms: None,
            resync: false,
            reception: Reception::default(),
            sending: Sending::default(),
            heard: Heard::default(),
            clock_rate: 48_000,
            event_type: None,
            events_pass: true,
            pressing: None,
            keys_since_ms: 0,
            keys_reported: 0,
            rtcp: true,
            cname: hex,
            next_report_ms: first_report,
            random,
        };
        match self.free.pop() {
            Some(slot) => {
                self.slots[slot] = Some(leg);
                slot
            }
            None => {
                self.slots.push(Some(leg));
                self.slots.len() - 1
            }
        }
    }

    /// Removes a leg. Its peer stays, with no peer.
    pub fn remove(&mut self, slot: usize) {
        if let Some(leg) = self.slots.get_mut(slot).and_then(Option::take) {
            if let Some(peer) = leg.peer.and_then(|peer| self.slots[peer].as_mut()) {
                peer.peer = None;
            }
            self.speakers.retain(|&known| known != slot);
            self.free.push(slot);
        }
    }

    /// Joins two legs, so each relays to the other.
    pub fn bridge(&mut self, a: usize, b: usize) {
        if a == b || self.slots.get(a).and_then(Option::as_ref).is_none() {
            return;
        }
        if self.slots.get(b).and_then(Option::as_ref).is_none() {
            return;
        }
        for (from, to) in [(a, b), (b, a)] {
            let leg = self.slots[from].as_mut().expect("checked above");
            if let Some(old) = leg.peer.replace(to) {
                if old != to {
                    if let Some(old) = self.slots[old].as_mut() {
                        old.peer = None;
                    }
                }
            }
        }
    }

    /// Maps payload types in packets from this leg to those its peer expects.
    pub fn map_payload_types(&mut self, slot: usize, pairs: &[(u8, u8)]) {
        if let Some(leg) = self.slots.get_mut(slot).and_then(Option::as_mut) {
            for &(from, to) in pairs {
                leg.payload_map[usize::from(from & 0x7f)] = to & 0x7f;
            }
        }
    }

    /// Turns SRTP on for a leg, or off with `None`. A new key, as from a
    /// re-INVITE, starts new SRTP state for its direction. A key that is
    /// the one in use goes on with the state it has: its counters must
    /// never start afresh (RFC 3711 9.1), and what was received under it
    /// stays known, so it cannot be replayed. Keys are set again as they
    /// are when a second answer follows early media.
    pub fn set_srtp(&mut self, slot: usize, srtp: Option<Box<LegSrtp>>) {
        if let Some(leg) = self.slots.get_mut(slot).and_then(Option::as_mut) {
            let mut srtp = srtp;
            if let (Some(old), Some(new)) = (leg.srtp.as_mut(), srtp.as_mut()) {
                if old.suite == new.suite {
                    if old.inbound == new.inbound {
                        std::mem::swap(&mut old.receiver, &mut new.receiver);
                    }
                    if old.outbound == new.outbound {
                        std::mem::swap(&mut old.sender, &mut new.sender);
                    }
                }
            }
            leg.srtp = srtp;
        }
    }

    /// Sets or removes the transcode stage for what arrives on this leg.
    pub fn set_transcode(&mut self, slot: usize, stage: Option<Box<Transcoder>>) {
        if let Some(leg) = self.slots.get_mut(slot).and_then(Option::as_mut) {
            leg.transcode = stage;
        }
    }

    /// Changes the listening tap on what arrives on this leg (`Tap`).
    pub fn set_listen(&mut self, slot: usize, change: Change) {
        if let Some(leg) = self.slots.get_mut(slot).and_then(Option::as_mut) {
            change.apply(&mut leg.listen);
            let speaks = leg.listen.as_ref().is_some_and(|tap| tap.speaks());
            self.speakers.retain(|&known| known != slot);
            if speaks {
                self.speakers.push(slot);
            }
        }
    }

    /// The legs whose taps may send: `speak` is to be called for each
    /// every 20 ms.
    pub fn speakers(&self) -> &[usize] {
        &self.speakers
    }

    /// Writes the next 20 ms of what the stages of a leg's tap send
    /// toward the leg's remote side into `buffer` as a packet of our
    /// stream to it, protected if the leg has SRTP, and returns where to
    /// send it and its length. `None` when no stage has audio now, or
    /// the leg's remote side has not been heard: the stages are then not
    /// asked, and keep what they have.
    pub fn speak(
        &mut self,
        slot: usize,
        buffer: &mut [u8],
        now_ms: u64,
        now_ns: u64,
    ) -> Option<(SocketAddr, usize)> {
        let leg = self.slots.get_mut(slot).and_then(Option::as_mut)?;
        let (to, _) = leg.source?;
        let tap = leg.listen.as_mut()?;
        let room = buffer.len().checked_sub(srtp::MAX_OVERHEAD)?;
        let (payload, spoke) = tap.speak(buffer.get_mut(12..room)?)?;
        // A burst begins where nothing of ours was sent for a while.
        let first = leg
            .spoke_ms
            .is_none_or(|at| now_ms.saturating_sub(at) >= SPEECH_HOLDS_MS);
        if spoke {
            leg.spoke_ms = Some(now_ms);
        } else if first {
            // The last of the peer's audio that waited to be mixed, and
            // the peer's packets pass again already: it has no place.
            return None;
        }
        // What is relayed after our audio follows on from it.
        leg.resync = true;
        let out = &mut leg.outgoing;
        out.from_ssrc = None;
        out.last_sequence = out.last_sequence.wrapping_add(1);
        out.last_timestamp = out.last_timestamp.wrapping_add(leg.clock_rate / 50);
        buffer[0] = 0x80;
        rtp::rewrite(
            &mut buffer[..12],
            &Header {
                marker: first && spoke,
                payload_type: tap.spec.send_payload_type,
                sequence: out.last_sequence,
                timestamp: out.last_timestamp,
                ssrc: out.ssrc,
            },
        );
        let mut length = 12 + payload;
        let sending = &mut leg.sending;
        sending.packets = sending.packets.wrapping_add(1);
        sending.octets = sending.octets.wrapping_add(payload as u32);
        sending.last_timestamp = out.last_timestamp;
        sending.last_sent_ns = now_ns;
        if let Some(srtp) = leg.srtp.as_mut() {
            length = srtp.sender.protect_rtp(buffer, length).ok()?;
        }
        self.counters.spoken += 1;
        Some((to, length))
    }

    /// Sets the RTP clock rate of the payload this leg sends and receives:
    /// 48,000 for Opus, the default, and 8,000 for G.711.
    pub fn set_clock_rate(&mut self, slot: usize, hertz: u32) {
        if let Some(leg) = self.slots.get_mut(slot).and_then(Option::as_mut) {
            leg.clock_rate = hertz.max(1);
        }
    }

    /// Sets or forgets the payload type of telephone events from this
    /// leg's remote side. With one set, its key presses are reported
    /// (`Event::Key`). `pass` says whether the events go on to the peer
    /// as they are; without, they end here.
    pub fn set_event_payload_type(&mut self, slot: usize, payload_type: Option<u8>, pass: bool) {
        if let Some(leg) = self.slots.get_mut(slot).and_then(Option::as_mut) {
            leg.event_type = payload_type;
            leg.events_pass = pass;
            leg.pressing = None;
        }
    }

    /// Writes one packet of a key press toward a leg's remote side into
    /// `buffer`, protected if the leg has SRTP, and returns where to send
    /// it and its length: the event's last packet (RFC 4733 2.5.1.2), for
    /// a key that was pressed and released already. The caller sends it
    /// three times by calling this three times, `first` on the first.
    /// `None` if the leg's remote side has not been heard.
    #[allow(clippy::too_many_arguments)] // One packet and where it goes.
    pub fn write_key(
        &mut self,
        slot: usize,
        payload_type: u8,
        event: u8,
        held_ms: u32,
        first: bool,
        buffer: &mut [u8],
        now_ns: u64,
    ) -> Option<(SocketAddr, usize)> {
        let leg = self.slots.get_mut(slot).and_then(Option::as_mut)?;
        let (to, _) = leg.source?;
        // A key whose length was not said is given a tenth of a second.
        let held_ms = if held_ms == 0 { 100 } else { held_ms };
        let units = (u64::from(held_ms) * u64::from(leg.clock_rate) / 1_000).min(0xffff) as u16;
        let out = &mut leg.outgoing;
        // Our stream goes on by one packet; what is relayed after it
        // follows on.
        out.last_sequence = out.last_sequence.wrapping_add(1);
        out.sequence_offset = out.sequence_offset.wrapping_add(1);
        let packet = buffer.get_mut(..16 + srtp::MAX_OVERHEAD)?;
        packet[0] = 0x80;
        rtp::rewrite(
            &mut packet[..12],
            &Header {
                marker: first,
                payload_type,
                sequence: out.last_sequence,
                timestamp: out.last_timestamp,
                ssrc: out.ssrc,
            },
        );
        // The key, the end bit with a volume of -10 dBm0, and the length.
        packet[12] = event;
        packet[13] = 0x80 | 10;
        packet[14..16].copy_from_slice(&units.to_be_bytes());
        let mut length = 16;
        let sending = &mut leg.sending;
        sending.packets = sending.packets.wrapping_add(1);
        sending.octets = sending.octets.wrapping_add(4);
        sending.last_sent_ns = now_ns;
        if let Some(srtp) = leg.srtp.as_mut() {
            length = srtp.sender.protect_rtp(packet, length).ok()?;
        }
        self.counters.keys_sent += u64::from(first);
        Some((to, length))
    }

    /// Turns our RTCP reports toward this leg on or off. Reports the leg
    /// sends us are still read.
    pub fn set_rtcp(&mut self, slot: usize, enabled: bool) {
        if let Some(leg) = self.slots.get_mut(slot).and_then(Option::as_mut) {
            leg.rtcp = enabled;
        }
    }

    pub fn leg_id(&self, slot: usize) -> Option<u64> {
        Some(self.slots.get(slot)?.as_ref()?.id)
    }

    /// Decides what to do with the packet in `buffer[..length]` that arrived
    /// on `slot` from `source`. A packet to forward is rewritten in place, and
    /// protected if the peer uses SRTP, so `buffer` needs `srtp::MAX_OVERHEAD`
    /// bytes of room after it. `arrival_ns` is the kernel's arrival time, in
    /// nanoseconds since the Unix epoch.
    #[allow(clippy::too_many_arguments)]
    pub fn process(
        &mut self,
        slot: usize,
        source: SocketAddr,
        buffer: &mut [u8],
        length: usize,
        now_ms: u64,
        arrival_ns: u64,
        events: &mut Vec<Event>,
    ) -> Decision {
        // RTCP, told apart by its clear second byte, is ended here.
        if rtp::is_rtcp(&buffer[..length]) {
            return self.receive_rtcp(slot, source, &mut buffer[..length], arrival_ns);
        }
        let Some(leg) = self.slots.get_mut(slot).and_then(Option::as_mut) else {
            return Decision::Drop(DropReason::NoPeer);
        };
        // With SRTP, a packet is checked before anything else, so only an
        // authenticated packet can latch.
        let mut length = length;
        if let Some(srtp) = leg.srtp.as_mut() {
            match srtp.receiver.unprotect_rtp(&mut buffer[..length]) {
                Ok(plain) => length = plain,
                Err(error) => {
                    self.counters.srtp_failed += 1;
                    return Decision::Drop(DropReason::Srtp(error));
                }
            }
        }
        let packet = &mut buffer[..length];
        let header = match rtp::parse(packet) {
            Ok(header) => header,
            Err(invalid) => {
                if invalid == Invalid::Rtcp {
                    self.counters.rtcp += 1;
                } else {
                    self.counters.invalid += 1;
                }
                return Decision::Drop(DropReason::Invalid(invalid));
            }
        };
        let rebind_after = self.timing.rebind_after_ms;

        // Symmetric RTP: latch the first valid source, then accept a change
        // only after silence, so a spoofed source cannot take over a live call.
        match leg.source {
            Some(latched) if latched == (source, header.ssrc) => {}
            Some(_)
                if leg
                    .last_seen_ms
                    .is_some_and(|seen| now_ms.saturating_sub(seen) < rebind_after) =>
            {
                self.counters.wrong_source += 1;
                return Decision::Drop(DropReason::WrongSource);
            }
            latched => {
                leg.source = Some((source, header.ssrc));
                if latched.map(|(address, _)| address) != Some(source) {
                    events.push(Event::Latched {
                        leg: leg.id,
                        source,
                    });
                }
            }
        }
        leg.last_seen_ms = Some(now_ms);
        leg.timed_out_ms = None;
        leg.reception.update(
            header.ssrc,
            header.sequence,
            header.timestamp,
            rtcp::to_units(arrival_ns, leg.clock_rate),
        );
        if leg.event_type.is_some() {
            let payload = &packet[rtp::payload_range(packet)];
            leg.follow_keys(&header, payload, now_ms, events, &mut self.counters);
            if !leg.events_pass && Some(header.payload_type) == leg.event_type {
                // The peer has no telephone events: these end here.
                return Decision::Held;
            }
        }
        if let Some(tap) = leg
            .listen
            .as_mut()
            .filter(|tap| tap.spec.payload_type == header.payload_type)
        {
            let payload = &packet[rtp::payload_range(packet)];
            let (id, counters) = (leg.id, &mut self.counters);
            tap.hear(&header, payload, leg.clock_rate, |stage, report| {
                counters.heard += 1;
                events.push(Event::Heard {
                    leg: id,
                    stage,
                    report,
                });
            });
        }
        let payload_type = leg.payload_map[usize::from(header.payload_type)];
        if leg.transcode.is_some() {
            return self.transcode(
                slot,
                header,
                payload_type,
                buffer,
                length,
                now_ms,
                arrival_ns,
            );
        }
        // One 20 ms frame in this payload's clock: 960 for Opus, 160 for
        // G.711.
        let frame = leg.clock_rate / 50;

        let Some(peer_slot) = leg.peer else {
            // A leg that is heard and joined to nothing is the end of a
            // call the node answered itself: its audio ends at the tap.
            if leg
                .listen
                .as_ref()
                .is_some_and(|tap| tap.spec.payload_type == header.payload_type)
            {
                return Decision::Held;
            }
            self.counters.no_peer += 1;
            return Decision::Drop(DropReason::NoPeer);
        };
        let Some(peer) = self.slots[peer_slot].as_mut() else {
            self.counters.no_peer += 1;
            return Decision::Drop(DropReason::NoPeer);
        };
        let Some((to, _)) = peer.source else {
            self.counters.not_latched += 1;
            return Decision::Drop(DropReason::PeerNotLatched);
        };
        let speaking = peer
            .spoke_ms
            .is_some_and(|at| now_ms.saturating_sub(at) < SPEECH_HOLDS_MS);
        if let Some(tap) = peer
            .listen
            .as_mut()
            .filter(|tap| speaking && tap.spec.send_payload_type == payload_type)
        {
            // The peer's tap is sending toward it: our audio does not
            // pass as it is, but is mixed into the tap's, or left out.
            // What is not the audio, as telephone events, passes.
            tap.peer_audio(&packet[rtp::payload_range(packet)]);
            self.counters.held_for_speech += 1;
            return Decision::Held;
        }
        // What follows our tap's audio has found its place by `from_ssrc`.
        peer.resync = false;

        let out = &mut peer.outgoing;
        let mut marker = header.marker;
        if out.from_ssrc != Some(header.ssrc) {
            // A new incoming stream continues ours: the next sequence number,
            // and a timestamp one 20 ms frame on. The marker tells the
            // receiver to resynchronize.
            out.sequence_offset = out
                .last_sequence
                .wrapping_add(1)
                .wrapping_sub(header.sequence);
            out.timestamp_offset = out
                .last_timestamp
                .wrapping_add(frame)
                .wrapping_sub(header.timestamp);
            out.from_ssrc = Some(header.ssrc);
            marker = true;
        }
        let rewritten = Header {
            marker,
            payload_type,
            sequence: header.sequence.wrapping_add(out.sequence_offset),
            timestamp: header.timestamp.wrapping_add(out.timestamp_offset),
            ssrc: out.ssrc,
        };
        // Track the newest values, so a later switch continues from them.
        if (rewritten.sequence.wrapping_sub(out.last_sequence) as i16) > 0 {
            out.last_sequence = rewritten.sequence;
            out.last_timestamp = rewritten.timestamp;
        }
        rtp::rewrite(packet, &rewritten);
        let sending = &mut peer.sending;
        sending.packets = sending.packets.wrapping_add(1);
        sending.octets = sending
            .octets
            .wrapping_add(rtp::payload_length(packet) as u32);
        sending.last_timestamp = rewritten.timestamp;
        sending.last_sent_ns = arrival_ns;
        if let Some(srtp) = peer.srtp.as_mut() {
            match srtp.sender.protect_rtp(buffer, length) {
                Ok(protected) => length = protected,
                Err(error) => {
                    self.counters.srtp_failed += 1;
                    return Decision::Drop(DropReason::Srtp(error));
                }
            }
        }
        self.counters.forwarded += 1;
        Decision::Forward {
            slot: peer_slot,
            to,
            length,
        }
    }

    /// A packet on a leg with a transcode stage (`transcode`): decoded,
    /// and what makes whole frames encoded for the peer, in a stream of our
    /// own. `mapped` is the packet's payload type as the peer names it,
    /// for what is not the stage's audio.
    #[allow(clippy::too_many_arguments)]
    fn transcode(
        &mut self,
        slot: usize,
        header: Header,
        mapped: u8,
        buffer: &mut [u8],
        length: usize,
        now_ms: u64,
        arrival_ns: u64,
    ) -> Decision {
        let Some(leg) = self.slots.get_mut(slot).and_then(Option::as_mut) else {
            return Decision::Drop(DropReason::NoPeer);
        };
        let in_clock = leg.clock_rate;
        let peer_slot = leg.peer;
        // Out of the leg while its peer is borrowed, and back after.
        let Some(mut stage) = leg.transcode.take() else {
            return Decision::Drop(DropReason::Transcode);
        };
        let decision = self.transcode_with(
            &mut stage, peer_slot, in_clock, header, mapped, buffer, length, now_ms, arrival_ns,
        );
        if let Some(leg) = self.slots.get_mut(slot).and_then(Option::as_mut) {
            leg.transcode = Some(stage);
        }
        decision
    }

    #[allow(clippy::too_many_arguments)]
    fn transcode_with(
        &mut self,
        stage: &mut Transcoder,
        peer_slot: Option<usize>,
        in_clock: u32,
        header: Header,
        mapped: u8,
        buffer: &mut [u8],
        length: usize,
        now_ms: u64,
        arrival_ns: u64,
    ) -> Decision {
        let Some(peer_slot) = peer_slot else {
            self.counters.no_peer += 1;
            return Decision::Drop(DropReason::NoPeer);
        };
        let Some(peer) = self.slots[peer_slot].as_mut() else {
            self.counters.no_peer += 1;
            return Decision::Drop(DropReason::NoPeer);
        };
        let Some((to, _)) = peer.source else {
            self.counters.not_latched += 1;
            return Decision::Drop(DropReason::PeerNotLatched);
        };
        // While the peer's tap sends toward it, our audio is mixed into
        // the tap's or left out; after, the stream is taken up as a new
        // one.
        let speaking = peer
            .spoke_ms
            .is_some_and(|at| now_ms.saturating_sub(at) < SPEECH_HOLDS_MS);
        let resync = !speaking && std::mem::take(&mut peer.resync);
        let out_clock = peer.clock_rate;
        let out = &mut peer.outgoing;
        if stage.from_ssrc != Some(header.ssrc) || resync {
            // A new arriving stream continues ours one frame on; what was
            // held of the old one is gone.
            stage.from_ssrc = Some(header.ssrc);
            stage.last_sequence = None;
            stage.pcm.clear();
            stage.base_in = header.timestamp;
            stage.next_in = header.timestamp;
            stage.base_out = out.last_timestamp.wrapping_add(out_clock / 50);
            stage.mark = true;
        }
        // An arriving timestamp on the peer's clock. The difference to the
        // base is small, and may be negative.
        let on_out_clock = |stage: &Transcoder, timestamp: u32| {
            let ahead = i64::from(timestamp.wrapping_sub(stage.base_in) as i32);
            stage
                .base_out
                .wrapping_add((ahead * i64::from(out_clock) / i64::from(in_clock.max(1))) as u32)
        };
        let range = rtp::payload_range(&buffer[..length]);
        let (marker, timestamp, written);
        if header.payload_type != stage.spec.from_payload_type {
            // Not the stage's audio: passed as it is, in our stream.
            if Some(header.payload_type) == stage.spec.event_payload_type
                && in_clock != out_clock
                && range.len() >= 4
            {
                // RFC 4733 2.3: the duration, in timestamp units.
                let at = range.start + 2;
                let duration = u64::from(u16::from_be_bytes([buffer[at], buffer[at + 1]]));
                let scaled = (duration * u64::from(out_clock) / u64::from(in_clock.max(1)))
                    .min(u64::from(u16::MAX)) as u16;
                buffer[at..at + 2].copy_from_slice(&scaled.to_be_bytes());
            }
            marker = header.marker;
            timestamp = on_out_clock(stage, header.timestamp);
            written = length;
            rtp::rewrite(
                &mut buffer[..length],
                &Header {
                    marker,
                    payload_type: mapped,
                    sequence: out.last_sequence.wrapping_add(1),
                    timestamp,
                    ssrc: out.ssrc,
                },
            );
            out.last_sequence = out.last_sequence.wrapping_add(1);
        } else {
            let behind = header.timestamp.wrapping_sub(stage.next_in) as i32;
            if behind < 0 {
                self.counters.transcode_dropped += 1;
                return Decision::Drop(DropReason::Late);
            }
            let (decoder_rate, encoder_rate) = stage.rates();
            // Samples as timestamp units on the arriving clock: one for
            // one for G.711, 3 or 6 for one with Opus at 16 or 8 kHz, and
            // one for two with G.722, whose clock counts pairs.
            let units_in = |samples: u32| {
                (u64::from(samples) * u64::from(in_clock) / u64::from(decoder_rate.hertz())) as u32
            };
            if behind > 0 {
                // Packets missing before this one, of up to 120 ms in
                // whole tens: the decoder makes the time up if it can.
                // Else it is a pause, or a loss left to the peer: what
                // was held does not join what comes now.
                let lost = stage
                    .last_sequence
                    .is_some_and(|last| header.sequence.wrapping_sub(last) > 1);
                let gap = (u64::from(behind as u32) * u64::from(decoder_rate.hertz())
                    / u64::from(in_clock.max(1))) as u32;
                let ten = decoder_rate.hertz() / 100;
                let made = if lost && gap <= 12 * ten && gap.is_multiple_of(ten) {
                    stage.recover(&buffer[range.clone()], gap as usize)
                } else {
                    0
                };
                if made == 0 {
                    stage.pcm.clear();
                }
            }
            stage.last_sequence = Some(header.sequence);
            let held = stage.pcm.len() as u32;
            let Some(decoded) = stage.decode(&buffer[range.clone()]) else {
                self.counters.transcode_dropped += 1;
                return Decision::Drop(DropReason::Transcode);
            };
            stage.next_in = header.timestamp.wrapping_add(units_in(decoded as u32));
            let first_in = header.timestamp.wrapping_sub(units_in(held));
            timestamp = on_out_clock(stage, first_in);
            let Some(room) = buffer.get_mut(12..) else {
                return Decision::Drop(DropReason::Transcode);
            };
            let Some((frames, payload)) = stage.encode(room) else {
                self.counters.transcode_dropped += 1;
                return Decision::Drop(DropReason::Transcode);
            };
            if frames == 0 || payload == 0 {
                // Frames for which the codec sends nothing are a pause:
                // what comes after starts a talkspurt for the peer.
                stage.mark |= frames > 0;
                return Decision::Held;
            }
            if speaking {
                // As the peer would have got it, in its codec.
                if let Some(tap) = peer.listen.as_mut() {
                    tap.peer_audio(&buffer[12..12 + payload]);
                }
                self.counters.held_for_speech += 1;
                return Decision::Held;
            }
            let frames = frames as u32;
            stage.base_in = first_in.wrapping_add(units_in(frames * decoder_rate.frame() as u32));
            stage.base_out = timestamp.wrapping_add(
                (u64::from(frames * encoder_rate.frame() as u32) * u64::from(out_clock)
                    / u64::from(encoder_rate.hertz())) as u32,
            );
            marker = std::mem::take(&mut stage.mark);
            written = 12 + payload;
            // A plain header of our own: no CSRCs, extension or padding.
            buffer[0] = 0x80;
            rtp::rewrite(
                &mut buffer[..12],
                &Header {
                    marker,
                    payload_type: stage.spec.to_payload_type,
                    sequence: out.last_sequence.wrapping_add(1),
                    timestamp,
                    ssrc: out.ssrc,
                },
            );
            out.last_sequence = out.last_sequence.wrapping_add(1);
            out.last_timestamp = timestamp;
            self.counters.transcoded += 1;
        }
        let mut length = written;
        let sending = &mut peer.sending;
        sending.packets = sending.packets.wrapping_add(1);
        sending.octets = sending
            .octets
            .wrapping_add(rtp::payload_length(&buffer[..length]) as u32);
        sending.last_timestamp = timestamp;
        sending.last_sent_ns = arrival_ns;
        if let Some(srtp) = peer.srtp.as_mut() {
            match srtp.sender.protect_rtp(buffer, length) {
                Ok(protected) => length = protected,
                Err(error) => {
                    self.counters.srtp_failed += 1;
                    return Decision::Drop(DropReason::Srtp(error));
                }
            }
        }
        self.counters.forwarded += 1;
        Decision::Forward {
            slot: peer_slot,
            to,
            length,
        }
    }

    /// Reads RTCP from a leg's remote side, after SRTCP if the leg has SRTP.
    /// Only the latched source is heard, so a stranger cannot feed reports.
    fn receive_rtcp(
        &mut self,
        slot: usize,
        source: SocketAddr,
        packet: &mut [u8],
        arrival_ns: u64,
    ) -> Decision {
        let Some(leg) = self.slots.get_mut(slot).and_then(Option::as_mut) else {
            return Decision::Drop(DropReason::NoPeer);
        };
        if leg.source.map(|(address, _)| address) != Some(source) {
            self.counters.rtcp_refused += 1;
            return Decision::Drop(DropReason::Rtcp);
        }
        let mut length = packet.len();
        if let Some(srtp) = leg.srtp.as_mut() {
            match srtp.receiver.unprotect_rtcp(packet) {
                Ok(plain) => length = plain,
                Err(error) => {
                    self.counters.rtcp_refused += 1;
                    return Decision::Drop(DropReason::Srtp(error));
                }
            }
        }
        if rtcp::read(
            &packet[..length],
            leg.outgoing.ssrc,
            arrival_ns,
            &mut leg.heard,
        )
        .is_err()
        {
            self.counters.rtcp_refused += 1;
            return Decision::Drop(DropReason::Rtcp);
        }
        self.counters.rtcp += 1;
        // What it lost of our stream goes to the encoder that makes that
        // stream: the stage of the leg's peer, if it transcodes.
        let (reported, lost, peer) = (leg.heard.reported, leg.heard.fraction_lost, leg.peer);
        if reported {
            let stage = peer
                .and_then(|peer| self.slots.get_mut(peer))
                .and_then(Option::as_mut)
                .and_then(|peer| peer.transcode.as_mut());
            if let Some(stage) = stage {
                stage.heard_loss(lost);
            }
        }
        Decision::Ended
    }

    /// Adds the slots whose RTCP report is due to `due`, and sets when each
    /// is due next. Call `write_report` for each.
    pub fn reports_due(&mut self, now_ms: u64, due: &mut Vec<usize>) {
        for (slot, leg) in self.slots.iter_mut().enumerate() {
            let Some(leg) = leg else { continue };
            if now_ms >= leg.next_report_ms {
                leg.next_report_ms = now_ms + interval(&mut leg.random);
                if leg.source.is_some() && leg.rtcp {
                    due.push(slot);
                }
            }
        }
    }

    /// Writes the RTCP report toward a leg into `buffer`, protected if the
    /// leg has SRTP, and returns where to send it and its length. `None` if
    /// the leg's remote side has not been heard, so its address is unknown.
    /// `buffer` needs `rtcp::MAX_REPORT + srtp::MAX_OVERHEAD` bytes.
    /// `now_ns` is the wall clock, in nanoseconds since the Unix epoch.
    pub fn write_report(
        &mut self,
        slot: usize,
        now_ns: u64,
        buffer: &mut [u8],
    ) -> Option<(SocketAddr, usize)> {
        let leg = self.slots.get(slot)?.as_ref()?;
        if !leg.rtcp {
            return None;
        }
        let peer = leg.peer;
        // What the far side reported about the stream we send it, for the
        // whole path's loss and jitter.
        let far = peer
            .and_then(|peer| self.slots.get(peer)?.as_ref())
            .filter(|peer| peer.heard.reported)
            .map(|peer| (peer.heard.fraction_lost, peer.heard.jitter, peer.clock_rate));
        let leg = self.slots.get_mut(slot)?.as_mut()?;
        let (to, _) = leg.source?;

        let block = leg.reception.ssrc().map(|ssrc| {
            let own = leg.reception.take_fraction_lost();
            let mut fraction_lost = own;
            let mut jitter = leg.reception.jitter();
            if let Some((far_lost, far_jitter, far_clock)) = far {
                fraction_lost = rtcp::combine_loss(own, far_lost);
                let scaled =
                    u64::from(far_jitter) * u64::from(leg.clock_rate) / u64::from(far_clock.max(1));
                jitter = jitter.saturating_add(scaled.min(u64::from(u32::MAX)) as u32);
            }
            let (lsr, dlsr) = if leg.heard.lsr == 0 {
                (0, 0)
            } else {
                (
                    leg.heard.lsr,
                    rtcp::dlsr(now_ns.saturating_sub(leg.heard.sr_arrival_ns)),
                )
            };
            rtcp::Block {
                ssrc,
                fraction_lost,
                cumulative_lost: leg.reception.cumulative_lost(),
                extended_max: leg.reception.extended_max(),
                jitter,
                lsr,
                dlsr,
            }
        });
        let sending = leg.sending;
        let sender = (sending.packets > 0).then(|| {
            let since = now_ns.saturating_sub(sending.last_sent_ns);
            let timestamp = sending
                .last_timestamp
                .wrapping_add(rtcp::to_units(since, leg.clock_rate));
            (rtcp::ntp(now_ns), timestamp, sending)
        });
        let report = rtcp::Report {
            ssrc: leg.outgoing.ssrc,
            cname: &leg.cname,
            sender,
            block,
        };
        let mut length = rtcp::write_report(&report, buffer);
        if let Some(srtp) = leg.srtp.as_mut() {
            length = srtp.sender.protect_rtcp(buffer, length).ok()?;
        }
        self.counters.reports_sent += 1;
        Some((to, length))
    }

    /// Raises a media timeout for each leg silent for too long, and again
    /// after each further timeout of silence. A leg that never sent counts
    /// from when it was added.
    pub fn sweep(&mut self, now_ms: u64, events: &mut Vec<Event>) {
        let timeout = self.timing.media_timeout_ms;
        for leg in self.slots.iter_mut().flatten() {
            let since = leg
                .timed_out_ms
                .or(leg.last_seen_ms)
                .unwrap_or(leg.created_ms);
            if now_ms.saturating_sub(since) >= timeout {
                leg.timed_out_ms = Some(now_ms);
                events.push(Event::MediaTimeout { leg: leg.id });
            }
        }
    }

    /// Forgets the source this leg is latched to, so the next valid packet
    /// latches anew, with no wait for silence: for a leg whose remote side
    /// is now another phone, as when another fork answers than the one
    /// that sent early media. With SRTP a packet must still authenticate
    /// with the new phone's key first.
    pub fn forget_source(&mut self, slot: usize) {
        if let Some(leg) = self.slots.get_mut(slot).and_then(Option::as_mut) {
            leg.source = None;
        }
    }
}

/// The next report interval in ms: the deterministic interval times a random
/// factor in [0.5, 1.5] (RFC 3550 6.3.1). Without timer reconsideration, its
/// 1/1.21828 compensation does not apply.
fn interval(random: &mut u64) -> u64 {
    *random ^= *random << 13;
    *random ^= *random >> 7;
    *random ^= *random << 17;
    rtcp::REPORT_INTERVAL_MS / 2 + *random % rtcp::REPORT_INTERVAL_MS
}
