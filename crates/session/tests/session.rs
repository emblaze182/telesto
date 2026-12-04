//! A call from SDP offer to SDP answer, with a fake media side that records
//! what the relay would be told.

use session::{
    Action, Call, CallState, Cause, Codec, Command, Description, Endpoint, Event, Family, Kind,
    LegState, Listening, Media, MediaError, Reoffer, Report, Role, SipMedia, Stage, Tap,
    Transcoding, Wishes,
};
use srtp::{MasterKey, Suite};
use std::collections::HashMap;

#[derive(Default)]
struct FakeMedia {
    next: u64,
    live: Vec<u64>,
    maps: HashMap<u64, Vec<(u8, u8)>>,
    srtp: HashMap<u64, Option<(Suite, MasterKey, MasterKey)>>,
    clock: HashMap<u64, u32>,
    rtcp: HashMap<u64, bool>,
    bridges: Vec<(u64, u64)>,
    transcodes: HashMap<u64, Transcoding>,
    events: HashMap<u64, Option<u8>>,
    events_pass: HashMap<u64, bool>,
    /// The listening taps in place, each with the audio it hears and its
    /// stages by number and name, and how often the media side was told
    /// of a tap.
    taps: HashMap<u64, (Listening, Vec<(u32, u8)>)>,
    taps_set: usize,
    /// Listening is refused.
    deaf: bool,
    /// Words for stages the media side has: endpoint, number, word.
    tells: Vec<(u64, u32, Vec<u8>)>,
    /// Refuse new endpoints after this many.
    limit: Option<usize>,
    keys: u8,
    /// No IPv6 media addresses.
    no_v6: bool,
}

impl Media for FakeMedia {
    fn pick_core(&mut self) -> usize {
        0
    }
    fn add(&mut self, _core: usize, family: Family) -> Result<Endpoint, MediaError> {
        if self.limit.is_some_and(|limit| self.live.len() >= limit) {
            return Err(MediaError::Overload);
        }
        let host = match family {
            Family::V4 => "203.0.113.1",
            Family::V6 if self.no_v6 => return Err(MediaError::NoFamily),
            Family::V6 => "[2001:db8::1]",
        };
        self.next += 1;
        self.live.push(self.next);
        Ok(Endpoint {
            id: self.next,
            address: format!("{host}:{}", 30_000 + self.next * 2)
                .parse()
                .unwrap(),
        })
    }
    fn map_payload_types(&mut self, endpoint: u64, pairs: &[(u8, u8)]) -> Result<(), MediaError> {
        self.maps.insert(endpoint, pairs.to_vec());
        Ok(())
    }
    fn set_srtp(
        &mut self,
        endpoint: u64,
        keys: Option<(Suite, MasterKey, MasterKey)>,
    ) -> Result<(), MediaError> {
        self.srtp.insert(endpoint, keys);
        Ok(())
    }
    fn set_events(
        &mut self,
        endpoint: u64,
        number: Option<u8>,
        pass: bool,
    ) -> Result<(), MediaError> {
        self.events.insert(endpoint, number);
        self.events_pass.insert(endpoint, pass);
        Ok(())
    }

    fn set_clock_rate(&mut self, endpoint: u64, hertz: u32) -> Result<(), MediaError> {
        self.clock.insert(endpoint, hertz);
        Ok(())
    }
    fn set_rtcp(&mut self, endpoint: u64, enabled: bool) -> Result<(), MediaError> {
        self.rtcp.insert(endpoint, enabled);
        Ok(())
    }
    fn bridge(&mut self, a: u64, b: u64) -> Result<(), MediaError> {
        self.bridges.push((a, b));
        Ok(())
    }
    fn set_transcode(
        &mut self,
        endpoint: u64,
        stage: Option<Transcoding>,
    ) -> Result<(), MediaError> {
        match stage {
            Some(stage) => self.transcodes.insert(endpoint, stage),
            None => self.transcodes.remove(&endpoint),
        };
        Ok(())
    }
    fn set_listen(&mut self, endpoint: u64, tap: Tap) -> Result<(), MediaError> {
        if self.deaf {
            return Err(MediaError::Internal);
        }
        self.taps_set += 1;
        match tap {
            Tap::Stage(audio, number, mut stage) => {
                // The stage says its name when it hears nothing.
                let name = stage.hear(&[], false).unwrap().bytes()[0];
                let tap = self.taps.entry(endpoint).or_insert((audio, Vec::new()));
                tap.0 = audio;
                tap.1.retain(|(known, _)| *known != number);
                tap.1.push((number, name));
            }
            Tap::Follow(audio) => {
                if let Some(tap) = self.taps.get_mut(&endpoint) {
                    tap.0 = audio;
                }
            }
            Tap::Tell(number, word) => self.tells.push((endpoint, number, word.to_vec())),
            Tap::Remove(number) => {
                if let Some(tap) = self.taps.get_mut(&endpoint) {
                    tap.1.retain(|(known, _)| *known != number);
                    if tap.1.is_empty() {
                        self.taps.remove(&endpoint);
                    }
                }
            }
        }
        Ok(())
    }
    fn remove(&mut self, endpoint: u64) {
        self.live.retain(|&id| id != endpoint);
        self.taps.remove(&endpoint);
    }
    fn new_key(&mut self) -> Result<MasterKey, MediaError> {
        self.keys += 1;
        Ok(MasterKey::from_bytes(&[self.keys; 30]))
    }
}

/// A phone's offer: Opus, PCMU, DTMF events and an unknown codec, SDES,
/// rtcp-mux, then a video stream.
const PHONE_OFFER: &str = "v=0\r\n\
o=phone 100 1 IN IP4 192.0.2.10\r\n\
s=-\r\n\
c=IN IP4 192.0.2.10\r\n\
t=0 0\r\n\
m=audio 40000 RTP/SAVP 111 0 101 18\r\n\
a=rtpmap:111 opus/48000/2\r\n\
a=fmtp:111 useinbandfec=1; maxaveragebitrate=24000\r\n\
a=rtpmap:101 telephone-event/48000\r\n\
a=fmtp:101 0-15\r\n\
a=rtpmap:18 G729/8000\r\n\
a=ptime:20\r\n\
a=sendrecv\r\n\
a=rtcp-mux\r\n\
a=crypto:7 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz\r\n\
m=video 40002 RTP/AVP 96\r\n\
a=rtpmap:96 VP8/90000\r\n";

/// A peer answer choosing Opus as payload type 109, with events as 100, its
/// own receive limits, and no rtcp-mux. The key line is filled in per test.
fn peer_answer(port: u16, crypto: &str) -> String {
    format!(
        "v=0\r\n\
o=peer 200 1 IN IP4 198.51.100.20\r\n\
s=-\r\n\
c=IN IP4 198.51.100.20\r\n\
t=0 0\r\n\
m=audio {port} RTP/SAVP 109 100\r\n\
a=rtpmap:109 opus/48000/2\r\n\
a=fmtp:109 maxplaybackrate=16000\r\n\
a=rtpmap:100 telephone-event/48000\r\n\
a=sendrecv\r\n\
{crypto}"
    )
}

fn legs_commands(out: &[Action]) -> Vec<(usize, Command)> {
    out.iter()
        .filter_map(|action| match action {
            Action::Leg(leg, command) => Some((*leg, command.clone())),
            _ => None,
        })
        .collect()
}

/// Caller offer in, route, dial: returns the call, the legs, the SIP sides
/// and the SDP of our offer to the callee.
struct Setup {
    call: Call,
    media: FakeMedia,
    caller: usize,
    callee: usize,
    caller_sip: SipMedia,
    callee_sip: SipMedia,
    offer_to_callee: String,
}

fn setup() -> Setup {
    let mut media = FakeMedia::default();
    let mut call = Call::new();
    let mut caller_sip = SipMedia::new(1);
    let mut callee_sip = SipMedia::new(2);
    let caller = call.add_leg(Role::Caller);
    let offer = caller_sip.read_offer(PHONE_OFFER.as_bytes()).unwrap();
    assert_eq!(offer.streams.len(), 2);
    assert_eq!(offer.streams[1].kind, Kind::Video);
    assert!(offer.streams[1].formats.is_empty(), "video refused for now");
    let codecs: Vec<Codec> = offer.streams[0].formats.iter().map(|f| f.codec).collect();
    assert_eq!(codecs, [Codec::Opus, Codec::Pcmu, Codec::TelephoneEvent]);

    let mut out = Vec::new();
    call.event(caller, Event::Offer(Some(offer)), &mut media, &mut out);
    assert_eq!(out, [Action::Route(None)]);
    assert_eq!(call.state(), CallState::Routing);

    out.clear();
    let callee = call.add_leg(Role::Callee);
    call.dial(callee, Family::V4, &mut media, &mut out);
    let commands = legs_commands(&out);
    let [(leg, Command::Start(Some(offer)))] = &commands[..] else {
        panic!("{out:?}")
    };
    assert_eq!(*leg, callee);
    assert_eq!(
        offer.streams.len(),
        1,
        "only relayed streams go to the callee"
    );
    let offer_to_callee = callee_sip.write_offer(offer).to_owned();
    Setup {
        call,
        media,
        caller,
        callee,
        caller_sip,
        callee_sip,
        offer_to_callee,
    }
}

const PEER_KEY: &str =
    "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:NzB4d1BINUAvLEw6UzF3WSJ+PSdFcGdUJShpX1Zj\r\n";

#[test]
fn bridges_a_phone_to_a_peer() {
    let mut s = setup();
    // Our offer carries the caller's formats and receive limits, our key
    // and rtcp-mux, and no video. After the caller's formats comes what
    // we could transcode its G.711 to: A-law, as payload type 8; and its
    // events, which it has on Opus's clock, on G.711's clock too.
    let offer = &s.offer_to_callee;
    assert!(
        offer.contains("m=audio 30004 RTP/SAVP 111 0 101 8 9 96\r\n"),
        "{offer}"
    );
    assert!(offer.contains("a=fmtp:111 useinbandfec=1; maxaveragebitrate=24000\r\n"));
    assert!(offer.contains("a=rtcp-mux\r\n"));
    assert!(offer.contains("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:"));
    assert!(!offer.contains("video"));

    let answer = s
        .callee_sip
        .read_answer(peer_answer(50_000, PEER_KEY).as_bytes())
        .unwrap();
    let mut out = Vec::new();
    s.call
        .event(s.callee, Event::Progress(None), &mut s.media, &mut out);
    assert_eq!(
        legs_commands(&out),
        [(s.caller, Command::Provisional(None))]
    );
    out.clear();
    s.call
        .event(s.callee, Event::Answered(answer), &mut s.media, &mut out);
    let commands = legs_commands(&out);
    let [(leg, Command::Answer(answer))] = &commands[..] else {
        panic!("{out:?}")
    };
    assert_eq!(*leg, s.caller);
    assert_eq!(s.call.state(), CallState::Active);

    // The caller's answer: its own numbers, the peer's receive limits, the
    // offered crypto tag, rtcp-mux as offered, and video refused.
    let sdp = s.caller_sip.write_answer(answer).to_owned();
    assert!(sdp.contains("m=audio 30002 RTP/SAVP 111 101\r\n"), "{sdp}");
    assert!(sdp.contains("a=fmtp:111 maxplaybackrate=16000\r\n"));
    assert!(!sdp.contains("useinbandfec"));
    assert!(sdp.contains("a=crypto:7 AES_CM_128_HMAC_SHA1_80 inline:"));
    assert!(sdp.contains("a=rtcp-mux\r\n"));
    assert!(sdp.contains("m=video 0 RTP/AVP 96\r\n"));
    assert!(
        !sdp.contains("a=ptime:20\r\n"),
        "ptime is the peer's, which gave none"
    );

    // The relay: numbers mapped each way, keys per leg, Opus clock, RTCP
    // off toward the peer, which lacks rtcp-mux.
    let a = s.call.endpoints(s.caller)[0].id;
    let b = s.call.endpoints(s.callee)[0].id;
    assert_eq!(s.media.bridges, [(a, b)]);
    assert_eq!(s.media.maps[&a], [(111, 109), (101, 100)]);
    assert_eq!(s.media.maps[&b], [(111, 111), (101, 101)]);
    assert_eq!(s.media.clock[&a], 48_000);
    assert!(s.media.rtcp[&a]);
    assert!(!s.media.rtcp[&b]);
    let (_, inbound_a, outbound_a) = s.media.srtp[&a].unwrap();
    let (_, inbound_b, outbound_b) = s.media.srtp[&b].unwrap();
    assert_ne!(inbound_a, outbound_a);
    assert_ne!(inbound_b, outbound_b);
    assert_ne!(outbound_a, outbound_b, "a key per leg");

    // A session refresh with the same o= version gets the same SDP.
    match s.caller_sip.reoffer(PHONE_OFFER.as_bytes()).unwrap() {
        Reoffer::Unchanged(text) => assert_eq!(text, sdp),
        other => panic!("{other:?}"),
    }

    // The caller hangs up: the callee gets BYE, and media is released.
    out.clear();
    s.call.event(
        s.caller,
        Event::Ended(Cause::Normal),
        &mut s.media,
        &mut out,
    );
    assert_eq!(
        out,
        [
            Action::Leg(s.callee, Command::End(Cause::Normal)),
            Action::Done(Cause::Normal)
        ]
    );
    assert!(s.media.live.is_empty());
    assert_eq!(s.call.state(), CallState::Done);
}

#[test]
fn a_failed_target_moves_to_the_next_and_early_media_fixes_the_answer() {
    let mut s = setup();
    let mut out = Vec::new();
    // First target: busy. The layer above is asked for another.
    s.call
        .event(s.callee, Event::Ended(Cause::Busy), &mut s.media, &mut out);
    assert_eq!(out, [Action::Route(Some(Cause::Busy))]);
    assert_eq!(s.media.live.len(), 1, "only the caller's endpoint is left");

    // Second target: early media, then failure.
    out.clear();
    let second = s.call.add_leg(Role::Callee);
    s.call.dial(second, Family::V4, &mut s.media, &mut out);
    let mut second_sip = SipMedia::new(3);
    let Command::Start(Some(offer)) = &legs_commands(&out)[0].1 else {
        panic!()
    };
    second_sip.write_offer(offer);
    let early = second_sip
        .read_answer(peer_answer(50_002, PEER_KEY).as_bytes())
        .unwrap();
    out.clear();
    s.call
        .event(second, Event::Progress(Some(early)), &mut s.media, &mut out);
    let commands = legs_commands(&out);
    let [(_, Command::Provisional(Some(fixed)))] = &commands[..] else {
        panic!("{out:?}")
    };
    let fixed = fixed.clone();
    out.clear();
    s.call.event(
        second,
        Event::Ended(Cause::NoAnswer),
        &mut s.media,
        &mut out,
    );
    assert_eq!(out, [Action::Route(Some(Cause::NoAnswer))]);

    // Third target answers with a codec we do not handle. That can be
    // neither relayed nor transcoded: the target is ended with 488. (An
    // answer of PCMU would be transcoded to the caller's Opus.)
    out.clear();
    let third = s.call.add_leg(Role::Callee);
    s.call.dial(third, Family::V4, &mut s.media, &mut out);
    assert_eq!(s.call.state(), CallState::Early);
    let mut third_sip = SipMedia::new(4);
    let Command::Start(Some(offer)) = &legs_commands(&out)[0].1 else {
        panic!()
    };
    third_sip.write_offer(offer);
    let pcmu = format!(
        "v=0\r\no=x 1 1 IN IP4 198.51.100.30\r\ns=-\r\nc=IN IP4 198.51.100.30\r\nt=0 0\r\n\
m=audio 50004 RTP/SAVP 18\r\na=rtpmap:18 G729/8000\r\n{PEER_KEY}"
    );
    let answer = third_sip.read_answer(pcmu.as_bytes()).unwrap();
    out.clear();
    s.call
        .event(third, Event::Answered(answer), &mut s.media, &mut out);
    assert_eq!(
        out,
        [
            Action::Leg(third, Command::End(Cause::NotAcceptable)),
            Action::Route(Some(Cause::NotAcceptable))
        ]
    );

    // No more targets: the caller gets the last cause.
    out.clear();
    s.call.end(Cause::NotAcceptable, &mut s.media, &mut out);
    assert_eq!(
        out,
        [
            Action::Leg(s.caller, Command::End(Cause::NotAcceptable)),
            Action::Done(Cause::NotAcceptable)
        ]
    );
    assert!(s.media.live.is_empty());
    assert_eq!(fixed.streams[0].formats[0].codec, Codec::Opus);
}

#[test]
fn a_caller_cancel_cancels_the_callee() {
    let mut s = setup();
    let mut out = Vec::new();
    s.call.event(
        s.caller,
        Event::Ended(Cause::Cancelled),
        &mut s.media,
        &mut out,
    );
    assert_eq!(
        out,
        [
            Action::Leg(s.callee, Command::End(Cause::Cancelled)),
            Action::Done(Cause::Cancelled)
        ]
    );
    assert_eq!(s.call.leg_state(s.callee), Some(LegState::Ended));
    // Late events from the callee do nothing.
    out.clear();
    s.call.event(
        s.callee,
        Event::Answered(Description::default()),
        &mut s.media,
        &mut out,
    );
    assert!(out.is_empty());
}

#[test]
fn a_wrong_answer_key_refuses_the_stream() {
    let mut s = setup();
    // The answer echoes a tag we never offered.
    let wrong = PEER_KEY.replace("crypto:1", "crypto:2");
    let answer = s
        .callee_sip
        .read_answer(peer_answer(50_000, &wrong).as_bytes())
        .unwrap();
    assert!(answer.streams[0].formats.is_empty());
    let mut out = Vec::new();
    s.call
        .event(s.callee, Event::Answered(answer), &mut s.media, &mut out);
    assert_eq!(
        out[0],
        Action::Leg(s.callee, Command::End(Cause::NotAcceptable))
    );
}

#[test]
fn offers_with_nothing_to_relay_are_refused() {
    for offer in [
        // Video only.
        "v=0\r\no=x 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n\
m=video 4000 RTP/AVP 96\r\na=rtpmap:96 VP8/90000\r\n",
        // Only codecs we do not handle.
        "v=0\r\no=x 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n\
m=audio 4000 RTP/AVP 18\r\n",
        // SRTP with no usable key.
        "v=0\r\no=x 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n\
m=audio 4000 RTP/SAVP 0\r\n",
    ] {
        let mut media = FakeMedia::default();
        let mut call = Call::new();
        let caller = call.add_leg(Role::Caller);
        let description = SipMedia::new(1).read_offer(offer.as_bytes()).unwrap();
        let mut out = Vec::new();
        call.event(
            caller,
            Event::Offer(Some(description)),
            &mut media,
            &mut out,
        );
        assert_eq!(
            out,
            [
                Action::Leg(caller, Command::End(Cause::NotAcceptable)),
                Action::Done(Cause::NotAcceptable)
            ],
            "{offer}"
        );
    }
}

#[test]
fn no_ports_is_congestion() {
    let mut media = FakeMedia {
        limit: Some(1),
        ..FakeMedia::default()
    };
    let mut call = Call::new();
    let caller = call.add_leg(Role::Caller);
    let description = SipMedia::new(1).read_offer(PHONE_OFFER.as_bytes()).unwrap();
    let mut out = Vec::new();
    call.event(
        caller,
        Event::Offer(Some(description)),
        &mut media,
        &mut out,
    );
    out.clear();
    let callee = call.add_leg(Role::Callee);
    call.dial(callee, Family::V4, &mut media, &mut out);
    assert_eq!(
        out,
        [
            Action::Leg(caller, Command::End(Cause::Congestion)),
            Action::Done(Cause::Congestion)
        ]
    );
    assert!(media.live.is_empty(), "nothing leaks");
}

#[test]
fn plain_rtp_stays_plain() {
    let offer = "v=0\r\no=x 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n\
m=audio 4000 RTP/AVP 8 0\r\n";
    let mut media = FakeMedia::default();
    let mut call = Call::new();
    let caller = call.add_leg(Role::Caller);
    let mut caller_sip = SipMedia::new(1);
    let description = caller_sip.read_offer(offer.as_bytes()).unwrap();
    let mut out = Vec::new();
    call.event(
        caller,
        Event::Offer(Some(description)),
        &mut media,
        &mut out,
    );
    let callee = call.add_leg(Role::Callee);
    out.clear();
    call.dial(callee, Family::V4, &mut media, &mut out);
    let Command::Start(Some(to_callee)) = &legs_commands(&out)[0].1 else {
        panic!()
    };
    let mut callee_sip = SipMedia::new(2);
    let written = callee_sip.write_offer(to_callee).to_owned();
    assert!(
        written.contains("m=audio 30004 RTP/AVP 8 0 9 111 101 110\r\n"),
        "{written}"
    );
    assert!(!written.contains("crypto"));
    let answer = callee_sip
        .read_answer(
            b"v=0\r\no=y 1 1 IN IP4 198.51.100.1\r\ns=-\r\nc=IN IP4 198.51.100.1\r\nt=0 0\r\n\
m=audio 5000 RTP/AVP 0\r\na=rtcp-mux\r\n",
        )
        .unwrap();
    out.clear();
    call.event(callee, Event::Answered(answer), &mut media, &mut out);
    let Command::Answer(answer) = &legs_commands(&out)[0].1 else {
        panic!("{out:?}")
    };
    let sdp = caller_sip.write_answer(answer).to_owned();
    assert!(sdp.contains("m=audio 30002 RTP/AVP 0\r\n"), "{sdp}");
    assert!(!sdp.contains("rtcp-mux"), "the offer had none");
    let a = call.endpoints(caller)[0].id;
    assert_eq!(media.clock[&a], 8_000);
    assert_eq!(media.srtp[&a], None);
    assert!(!media.rtcp[&a]);
}

/// Damaged offers never panic, and either fail or give a description.
#[test]
fn damaged_offers_do_not_panic() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let base = PHONE_OFFER.as_bytes();
    for _ in 0..20_000 {
        let mut bytes = base.to_vec();
        for _ in 0..(next() % 8 + 1) {
            let at = (next() as usize) % bytes.len();
            match next() % 3 {
                0 => bytes[at] = next() as u8,
                1 => {
                    bytes.remove(at);
                }
                _ => bytes.insert(at, next() as u8),
            }
        }
        let mut sip = SipMedia::new(1);
        if let Ok(description) = sip.read_offer(&bytes) {
            let mut media = FakeMedia::default();
            let mut call = Call::new();
            let caller = call.add_leg(Role::Caller);
            let mut out = Vec::new();
            call.event(
                caller,
                Event::Offer(Some(description)),
                &mut media,
                &mut out,
            );
            if call.state() == CallState::Routing {
                let callee = call.add_leg(Role::Callee);
                call.dial(callee, Family::V4, &mut media, &mut out);
            }
            let _ = sip.write_answer(&Description::default());
        }
    }
}

/// An IPv6 phone calls an IPv4 peer: each side's SDP is in its own family.
#[test]
fn an_ipv6_caller_reaches_an_ipv4_callee() {
    let offer =
        "v=0\r\no=x 1 1 IN IP6 2001:db8:a::10\r\ns=-\r\nc=IN IP6 2001:db8:a::10\r\nt=0 0\r\n\
m=audio 4000 RTP/AVP 111\r\na=rtpmap:111 opus/48000/2\r\na=rtcp-mux\r\n";
    let mut media = FakeMedia::default();
    let mut call = Call::new();
    let caller = call.add_leg(Role::Caller);
    let mut caller_sip = SipMedia::new(1);
    let description = caller_sip.read_offer(offer.as_bytes()).unwrap();
    assert!(description.streams[0].address.unwrap().is_ipv6());
    let mut out = Vec::new();
    call.event(
        caller,
        Event::Offer(Some(description)),
        &mut media,
        &mut out,
    );
    let callee = call.add_leg(Role::Callee);
    out.clear();
    call.dial(callee, Family::V4, &mut media, &mut out);
    let Command::Start(Some(to_callee)) = &legs_commands(&out)[0].1 else {
        panic!("{out:?}")
    };
    let mut callee_sip = SipMedia::new(2);
    let written = callee_sip.write_offer(to_callee).to_owned();
    assert!(written.contains("c=IN IP4 203.0.113.1\r\n"), "{written}");
    let answer = callee_sip
        .read_answer(
            b"v=0\r\no=y 1 1 IN IP4 198.51.100.1\r\ns=-\r\nc=IN IP4 198.51.100.1\r\nt=0 0\r\n\
m=audio 5000 RTP/AVP 111\r\na=rtpmap:111 opus/48000/2\r\n",
        )
        .unwrap();
    out.clear();
    call.event(callee, Event::Answered(answer), &mut media, &mut out);
    let Command::Answer(answer) = &legs_commands(&out)[0].1 else {
        panic!("{out:?}")
    };
    let sdp = caller_sip.write_answer(answer).to_owned();
    assert!(sdp.contains("o=- 1 1 IN IP6 2001:db8::1\r\n"), "{sdp}");
    assert!(sdp.contains("c=IN IP6 2001:db8::1\r\n"), "{sdp}");
}

/// A node with no IPv6 media address cannot take an IPv6 caller.
#[test]
fn an_ipv6_caller_without_ipv6_media_is_refused() {
    let offer =
        "v=0\r\no=x 1 1 IN IP6 2001:db8:a::10\r\ns=-\r\nc=IN IP6 2001:db8:a::10\r\nt=0 0\r\n\
m=audio 4000 RTP/AVP 0\r\n";
    let mut media = FakeMedia {
        no_v6: true,
        ..FakeMedia::default()
    };
    let mut call = Call::new();
    let caller = call.add_leg(Role::Caller);
    let description = SipMedia::new(1).read_offer(offer.as_bytes()).unwrap();
    let mut out = Vec::new();
    call.event(
        caller,
        Event::Offer(Some(description)),
        &mut media,
        &mut out,
    );
    let callee = call.add_leg(Role::Callee);
    out.clear();
    call.dial(callee, Family::V4, &mut media, &mut out);
    assert_eq!(
        out,
        [
            Action::Leg(caller, Command::End(Cause::NotAcceptable)),
            Action::Done(Cause::NotAcceptable)
        ]
    );
}

/// Answers the callee in a `setup()` call and returns its answer as read.
fn answer_call(s: &mut Setup) {
    let answer = s
        .callee_sip
        .read_answer(peer_answer(50_000, PEER_KEY).as_bytes())
        .unwrap();
    let mut out = Vec::new();
    s.call
        .event(s.callee, Event::Answered(answer), &mut s.media, &mut out);
    let Command::Answer(answer) = &legs_commands(&out)[0].1 else {
        panic!("{out:?}")
    };
    s.caller_sip.write_answer(answer);
}

#[test]
fn the_caller_holds_with_a_new_key_and_new_numbers() {
    let mut s = setup();
    answer_call(&mut s);
    let first = s.caller_sip.last_sent().to_owned();
    let a = s.call.endpoints(s.caller)[0].id;
    let b = s.call.endpoints(s.callee)[0].id;

    // Hold: sendonly, Opus renumbered to 112, events to 102, a new key.
    let hold = PHONE_OFFER
        .replace("o=phone 100 1", "o=phone 100 2")
        .replace("RTP/SAVP 111 0 101 18", "RTP/SAVP 112 0 102")
        .replace("rtpmap:111", "rtpmap:112")
        .replace("fmtp:111", "fmtp:112")
        .replace("rtpmap:101", "rtpmap:102")
        .replace("fmtp:101", "fmtp:102")
        .replace("a=sendrecv", "a=sendonly")
        .replace(
            "inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz",
            "inline:QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNk",
        );
    let offer = s.caller_sip.read_offer(hold.as_bytes()).unwrap();
    let answer = s.call.reoffer(s.caller, &offer, &mut s.media).unwrap();
    let sdp = s.caller_sip.write_answer(&answer).to_owned();
    assert!(sdp.contains("m=audio 30002 RTP/SAVP 112 102\r\n"), "{sdp}");
    assert!(sdp.contains("a=recvonly\r\n"), "{sdp}");
    assert!(
        sdp.contains("a=fmtp:112 maxplaybackrate=16000\r\n"),
        "the peer's limits stay"
    );
    assert!(
        sdp.contains("o=- 1 2 IN IP4"),
        "a changed SDP raises the version: {sdp}"
    );
    assert_ne!(sdp, first);
    assert!(sdp.contains("m=video 0 "), "video stays refused");

    // The relay: the caller now sends 112 and 102; the peer's packets map to
    // them; a fresh key pair on the caller's side only.
    assert_eq!(s.media.maps[&a], [(112, 109), (102, 100)]);
    assert_eq!(s.media.maps[&b], [(111, 112), (101, 102)]);
    // Its key presses are looked for under its new number for events, and
    // a key press toward it is sent under that number.
    assert_eq!(s.media.events[&a], Some(102));
    assert_eq!(s.call.events_toward(s.caller), Some((a, 102)));
    assert_eq!(s.call.events_toward(s.callee), Some((b, 100)));
    let (_, inbound, _) = s.media.srtp[&a].unwrap();
    assert_eq!(
        inbound,
        MasterKey::from_bytes(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcd")
    );

    // The same SDP again is a refresh: the same answer, same version.
    match s.caller_sip.reoffer(hold.as_bytes()).unwrap() {
        Reoffer::Unchanged(text) => assert_eq!(text, sdp),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_reoffer_that_drops_the_codec_in_use_is_refused_and_changes_nothing() {
    let mut s = setup();
    answer_call(&mut s);
    let a = s.call.endpoints(s.caller)[0].id;
    let maps = s.media.maps[&a].clone();
    let pcmu_only = PHONE_OFFER
        .replace("o=phone 100 1", "o=phone 100 2")
        .replace("RTP/SAVP 111 0 101 18", "RTP/SAVP 0");
    let offer = s.caller_sip.read_offer(pcmu_only.as_bytes()).unwrap();
    assert_eq!(
        s.call.reoffer(s.caller, &offer, &mut s.media),
        Err(Cause::NotAcceptable)
    );
    assert_eq!(s.media.maps[&a], maps);
    // Plain RTP where SRTP was in use is refused too.
    let plain = PHONE_OFFER
        .replace("o=phone 100 1", "o=phone 100 3")
        .replace("RTP/SAVP", "RTP/AVP");
    let offer = s.caller_sip.read_offer(plain.as_bytes()).unwrap();
    assert_eq!(
        s.call.reoffer(s.caller, &offer, &mut s.media),
        Err(Cause::NotAcceptable)
    );
}

#[test]
fn the_callee_holds_and_resumes() {
    let mut s = setup();
    answer_call(&mut s);
    let b = s.call.endpoints(s.callee)[0].id;
    let hold = peer_answer(50_000, PEER_KEY)
        .replace("o=peer 200 1", "o=peer 200 2")
        .replace("a=sendrecv", "a=inactive");
    let offer = s.callee_sip.read_offer(hold.as_bytes()).unwrap();
    let answer = s.call.reoffer(s.callee, &offer, &mut s.media).unwrap();
    let sdp = s.callee_sip.write_answer(&answer).to_owned();
    assert!(sdp.contains("a=inactive\r\n"), "{sdp}");
    assert!(sdp.contains("m=audio 30004 RTP/SAVP 109 100\r\n"), "{sdp}");
    assert!(
        sdp.contains("a=fmtp:109 useinbandfec=1; maxaveragebitrate=24000\r\n"),
        "the caller's limits, under the callee's number: {sdp}"
    );
    assert!(sdp.contains("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:"));
    // Same key from the callee: our key and the relay's SRTP stay.
    let resume = hold
        .replace("o=peer 200 2", "o=peer 200 3")
        .replace("a=inactive", "a=sendrecv");
    let srtp_before = s.media.srtp[&b];
    let offer = s.callee_sip.read_offer(resume.as_bytes()).unwrap();
    let answer = s.call.reoffer(s.callee, &offer, &mut s.media).unwrap();
    assert!(s
        .callee_sip
        .write_answer(&answer)
        .contains("a=sendrecv\r\n"));
    assert_eq!(s.media.srtp[&b], srtp_before);
}

/// A late offer: the caller's INVITE has no SDP, so the callee's 2xx offers
/// and the caller's ACK answers.
#[test]
fn a_late_offer_runs_with_the_roles_reversed() {
    let mut media = FakeMedia::default();
    let mut call = Call::new();
    let caller = call.add_leg(Role::Caller);
    call.set_family(caller, Family::V4);
    let mut out = Vec::new();
    call.event(caller, Event::Offer(None), &mut media, &mut out);
    assert_eq!(out, [Action::Route(None)]);
    let callee = call.add_leg(Role::Callee);
    out.clear();
    call.dial(callee, Family::V4, &mut media, &mut out);
    assert_eq!(out, [Action::Leg(callee, Command::Start(None))]);
    assert!(media.live.is_empty(), "no media before an offer");

    // SDP in a 180 is no offer without PRACK.
    out.clear();
    let mut callee_sip = SipMedia::new(2);
    let early = callee_sip
        .read_offer(peer_answer(50_000, PEER_KEY).as_bytes())
        .unwrap();
    call.event(callee, Event::Progress(Some(early)), &mut media, &mut out);
    assert_eq!(
        out,
        [
            Action::Progress(callee, false),
            Action::Leg(caller, Command::Provisional(None))
        ]
    );

    // The callee's 2xx offers Opus and events, with SRTP.
    let offer = callee_sip
        .read_offer(peer_answer(50_000, PEER_KEY).as_bytes())
        .unwrap();
    out.clear();
    call.event(callee, Event::Answered(offer), &mut media, &mut out);
    let commands = legs_commands(&out);
    let [(leg, Command::Answer(to_caller))] = &commands[..] else {
        panic!("{out:?}")
    };
    assert_eq!(*leg, caller);
    let mut caller_sip = SipMedia::new(1);
    let sdp = caller_sip.write_offer(to_caller).to_owned();
    // Our offer names G.711 too, which we could transcode to.
    assert!(
        sdp.contains("m=audio 30004 RTP/SAVP 109 100 0 8 9 101\r\n"),
        "{sdp}"
    );
    assert!(
        sdp.contains("a=fmtp:109 maxplaybackrate=16000\r\n"),
        "the callee's limits"
    );

    // The caller's ACK answers with Opus only, as its payload type 109.
    let answer = format!(
        "v=0\r\no=a 5 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n\
m=audio 40000 RTP/SAVP 109\r\na=rtpmap:109 opus/48000/2\r\na=fmtp:109 useinbandfec=1\r\n\
a=rtcp-mux\r\n{}",
        "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz\r\n"
    );
    let answer = caller_sip.read_answer(answer.as_bytes()).unwrap();
    out.clear();
    call.event(caller, Event::Answered(answer), &mut media, &mut out);
    let commands = legs_commands(&out);
    let [(leg, Command::Answer(to_callee))] = &commands[..] else {
        panic!("{out:?}")
    };
    assert_eq!(*leg, callee);
    let sdp = callee_sip.write_answer(to_callee).to_owned();
    // The callee's telephone events are taken although the caller has
    // none: its key presses reach the caller some other way.
    assert!(sdp.contains("m=audio 30002 RTP/SAVP 109 100\r\n"), "{sdp}");
    assert!(
        sdp.contains("a=fmtp:109 useinbandfec=1\r\n"),
        "the caller's limits"
    );
    assert!(sdp.contains("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:"));

    let a = call.endpoints(caller)[0].id;
    let b = call.endpoints(callee)[0].id;
    assert_eq!(media.bridges, [(b, a)]);
    assert_eq!(media.maps[&a], [(109, 109)]);
    assert!(media.srtp[&a].is_some() && media.srtp[&b].is_some());
    assert_eq!(call.state(), CallState::Active);
}

// ---- Transcoding: the two sides share no codec ----

fn g711_sdp(who: &str, host: &str, port: u16, formats: &str) -> String {
    format!(
        "v=0\r\no={who} 1 1 IN IP4 {host}\r\ns=-\r\nc=IN IP4 {host}\r\nt=0 0\r\n\
m=audio {port} RTP/AVP {formats}\r\na=rtpmap:101 telephone-event/8000\r\na=rtcp-mux\r\n"
    )
}

/// A µ-law phone calls; the callee is dialed and answers with `answer`.
/// Returns the call's parts, our offer to the callee, and what the call
/// asked for when the answer came.
fn g711_call(answer_formats: &str) -> (FakeMedia, String, Vec<Action>, SipMedia) {
    call_between(
        &g711_sdp("phone", "192.0.2.10", 40_000, "0 101"),
        &g711_sdp("peer", "198.51.100.20", 50_000, answer_formats),
    )
}

/// An Opus phone's description, with `more` after the media line's own.
fn opus_sdp(who: &str, host: &str, port: u16, more: &str) -> String {
    format!(
        "v=0\r\no={who} 1 1 IN IP4 {host}\r\ns=-\r\nc=IN IP4 {host}\r\nt=0 0\r\n\
m=audio {port} RTP/AVP 111\r\na=rtpmap:111 opus/48000/2\r\n{more}a=rtcp-mux\r\n"
    )
}

/// A phone calls with `offer`; the callee is dialed and answers with
/// `answer`. Returns the same as `g711_call`.
fn call_between(offer: &str, answer: &str) -> (FakeMedia, String, Vec<Action>, SipMedia) {
    let (_, media, offer_to_callee, out, caller_sip) = call_heard(offer, answer, false);
    (media, offer_to_callee, out, caller_sip)
}

/// The same, with the call itself, and if `heard` with both legs
/// listened to from before the callee is dialed, by the stages 1 and 2.
fn call_heard(
    offer: &str,
    answer: &str,
    heard: bool,
) -> (Call, FakeMedia, String, Vec<Action>, SipMedia) {
    let mut media = FakeMedia::default();
    let mut call = Call::new();
    let caller = call.add_leg(Role::Caller);
    let mut caller_sip = SipMedia::new(1);
    let mut callee_sip = SipMedia::new(2);
    let offer = caller_sip.read_offer(offer.as_bytes()).unwrap();
    let mut out = Vec::new();
    call.event(caller, Event::Offer(Some(offer)), &mut media, &mut out);
    out.clear();
    let callee = call.add_leg(Role::Callee);
    if heard {
        assert!(call.listen(caller, 5, stage(1), &mut media));
        assert!(call.listen(callee, 5, stage(2), &mut media));
        assert!(media.taps.is_empty(), "no audio is known yet");
    }
    call.dial(callee, Family::V4, &mut media, &mut out);
    let commands = legs_commands(&out);
    let [(_, Command::Start(Some(offer)))] = &commands[..] else {
        panic!("{out:?}")
    };
    let offer_to_callee = callee_sip.write_offer(offer).to_owned();
    let answer = callee_sip.read_answer(answer.as_bytes()).unwrap();
    out.clear();
    call.event(callee, Event::Answered(answer), &mut media, &mut out);
    (call, media, offer_to_callee, out, caller_sip)
}

/// A stage that hears nothing, and says its name when asked.
struct Named(u8);

impl Stage for Named {
    fn hear(&mut self, _: &[i16], _: bool) -> Option<Report> {
        Some(Report::new(&[self.0]))
    }
    /// Told a name, it takes it.
    fn tell(&mut self, word: &[u8]) {
        self.0 = word[0];
    }
}

fn stage(name: u8) -> Option<Box<dyn Stage>> {
    Some(Box::new(Named(name)))
}

/// A tap's audio: the codec, the number the leg sends it with and the
/// number it takes it with.
fn audio(codec: Codec, number: u8, send_number: u8) -> Listening {
    Listening {
        codec,
        number,
        send_number,
    }
}

/// A leg that is listened to has a tap on the audio it sends us, under
/// the number it sends it with, and the stage that was given for it:
/// asked for before the call has media, it is set when the call is
/// joined; it follows the leg's new numbers in a re-offer with the same
/// stage; another stage of its number takes its place; and it is taken
/// away when asked.
#[test]
fn a_leg_listened_to_has_a_tap_that_follows_its_audio() {
    let mut s = setup();
    assert!(s.call.listen(s.caller, 5, stage(1), &mut s.media));
    assert!(s.media.taps.is_empty(), "no audio is known yet");
    assert!(s.call.listens(s.caller, 5));
    answer_call(&mut s);
    let a = s.call.endpoints(s.caller)[0].id;
    let b = s.call.endpoints(s.callee)[0].id;
    // The caller sends Opus as 111, its own number.
    assert_eq!(
        s.media.taps[&a],
        (audio(Codec::Opus, 111, 111), vec![(5, 1)])
    );
    assert!(
        !s.media.taps.contains_key(&b),
        "nobody asked for the callee"
    );
    assert_eq!(s.media.taps_set, 1);

    // The callee, asked for during the call: it sends with the number of
    // our offer to it, 111, not the 109 it wants to receive.
    assert!(s.call.listen(s.callee, 5, stage(2), &mut s.media));
    assert_eq!(
        s.media.taps[&b],
        (audio(Codec::Opus, 111, 109), vec![(5, 2)])
    );

    // The caller renumbers Opus to 112: the same stage hears on.
    let renumbered = PHONE_OFFER
        .replace("o=phone 100 1", "o=phone 100 2")
        .replace("RTP/SAVP 111 0 101 18", "RTP/SAVP 112 0 101")
        .replace("rtpmap:111", "rtpmap:112")
        .replace("fmtp:111", "fmtp:112");
    let offer = s.caller_sip.read_offer(renumbered.as_bytes()).unwrap();
    s.call.reoffer(s.caller, &offer, &mut s.media).unwrap();
    assert_eq!(
        s.media.taps[&a],
        (audio(Codec::Opus, 112, 112), vec![(5, 1)])
    );
    assert_eq!(
        s.media.taps[&b],
        (audio(Codec::Opus, 111, 109), vec![(5, 2)])
    );

    // Another stage under the caller's number takes the first one's place.
    assert!(s.call.listen(s.caller, 5, stage(3), &mut s.media));
    assert_eq!(
        s.media.taps[&a],
        (audio(Codec::Opus, 112, 112), vec![(5, 3)])
    );

    assert!(!s.call.listen(s.caller, 5, None, &mut s.media));
    assert!(!s.media.taps.contains_key(&a));
    assert!(!s.call.listens(s.caller, 5));
    assert!(s.media.taps.contains_key(&b));
}

/// Several tools on one leg: each has its stage under its own
/// number, up to four; one taken away leaves the others; and one asked
/// for before the call has media waits with the rest.
#[test]
fn several_stages_listen_to_one_leg() {
    let mut s = setup();
    assert!(s.call.listen(s.caller, 1, stage(11), &mut s.media));
    assert!(s.call.listen(s.caller, 2, stage(12), &mut s.media));
    // One that only waited is taken away without a word to the media
    // side.
    assert!(s.call.listen(s.caller, 9, stage(19), &mut s.media));
    assert!(!s.call.listen(s.caller, 9, None, &mut s.media));
    assert_eq!(s.media.taps_set, 0);
    answer_call(&mut s);
    let a = s.call.endpoints(s.caller)[0].id;
    assert_eq!(
        s.media.taps[&a],
        (audio(Codec::Opus, 111, 111), vec![(1, 11), (2, 12)])
    );

    assert!(s.call.listen(s.caller, 3, stage(13), &mut s.media));
    assert!(s.call.listen(s.caller, 4, stage(14), &mut s.media));
    // A fifth has no room, and the four stay.
    assert!(!s.call.listen(s.caller, 5, stage(15), &mut s.media));
    assert!(!s.call.listens(s.caller, 5));
    assert_eq!(s.media.taps[&a].1.len(), 4);

    assert!(!s.call.listen(s.caller, 2, None, &mut s.media));
    assert_eq!(s.media.taps[&a].1, [(1, 11), (3, 13), (4, 14)]);
    assert!(s.call.listen(s.caller, 5, stage(15), &mut s.media));
    assert_eq!(s.media.taps[&a].1, [(1, 11), (3, 13), (4, 14), (5, 15)]);
}

/// A word for a stage reaches it where it is: with the call while it
/// waits for the leg's audio, at the media side after; and one for a
/// stage that is not there goes nowhere.
#[test]
fn a_word_for_a_stage_reaches_it_where_it_is() {
    let mut s = setup();
    assert!(s.call.listen(s.caller, 5, stage(1), &mut s.media));
    s.call.tell(s.caller, 5, &[42], &mut s.media);
    s.call.tell(s.caller, 6, &[43], &mut s.media);
    assert!(s.media.tells.is_empty());
    answer_call(&mut s);
    let a = s.call.endpoints(s.caller)[0].id;
    // The stage took the name it was told while it waited.
    assert_eq!(s.media.taps[&a].1, [(5, 42)]);
    s.call.tell(s.caller, 5, &[7, 8], &mut s.media);
    s.call.tell(s.caller, 6, &[9], &mut s.media);
    s.call.tell(s.callee, 5, &[9], &mut s.media);
    assert_eq!(s.media.tells, [(a, 5, vec![7, 8])]);
}

/// On a transcoded call each leg is heard in its own codec.
#[test]
fn each_leg_of_a_transcoded_call_is_heard_in_its_own_codec() {
    let (_, media, _, _, _) = call_heard(
        &g711_sdp("phone", "192.0.2.10", 40_000, "0 101"),
        &g711_sdp("peer", "198.51.100.20", 50_000, "8 101"),
        true,
    );
    assert_eq!(media.taps[&1], (audio(Codec::Pcmu, 0, 0), vec![(5, 1)]));
    assert_eq!(media.taps[&2], (audio(Codec::Pcma, 8, 8), vec![(5, 2)]));
}

/// A call nobody listens to asks the media side for no tap, and a media
/// side that cannot listen leaves the call as it is, unheard.
#[test]
fn a_call_nobody_listens_to_costs_nothing_and_a_deaf_media_side_harms_none() {
    let mut s = setup();
    answer_call(&mut s);
    assert_eq!(s.media.taps_set, 0);
    s.media.deaf = true;
    assert!(!s.call.listen(s.caller, 5, stage(1), &mut s.media));
    assert!(s.media.taps.is_empty());
    assert!(!s.call.listens(s.caller, 5));
    assert_eq!(s.call.state(), CallState::Active);
}

/// A µ-law phone calls an A-law phone. Our offer to the callee adds A-law
/// after the caller's µ-law; the callee takes A-law, the caller is
/// answered with µ-law, and the relay is told to transcode each way, each
/// side with its own numbers, events passing beside.
#[test]
fn two_sides_with_no_codec_in_common_are_transcoded() {
    let (media, offer_to_callee, out, mut caller_sip) = g711_call("8 101");
    assert!(
        offer_to_callee.contains("m=audio 30004 RTP/AVP 0 101 8 9 111 110\r\n"),
        "{offer_to_callee}"
    );
    let commands = legs_commands(&out);
    let Some((_, Command::Answer(answer))) = commands
        .iter()
        .find(|(_, command)| matches!(command, Command::Answer(_)))
    else {
        panic!("{out:?}")
    };
    let codecs: Vec<(Codec, u8)> = answer.streams[0]
        .formats
        .iter()
        .map(|format| (format.codec, format.number))
        .collect();
    assert_eq!(codecs, [(Codec::Pcmu, 0), (Codec::TelephoneEvent, 101)]);
    let sdp = caller_sip.write_answer(answer).to_owned();
    assert!(sdp.contains("m=audio 30002 RTP/AVP 0 101\r\n"), "{sdp}");

    // Endpoint 1 is the caller's, 2 the callee's.
    assert_eq!(
        media.transcodes[&1],
        Transcoding {
            from: Codec::Pcmu,
            from_number: 0,
            to: Codec::Pcma,
            to_number: 8,
            event_number: Some(101),
            wishes: Wishes::default(),
        }
    );
    assert_eq!(
        media.transcodes[&2],
        Transcoding {
            from: Codec::Pcma,
            from_number: 8,
            to: Codec::Pcmu,
            to_number: 0,
            event_number: Some(101),
            wishes: Wishes::default(),
        }
    );
    assert_eq!((media.clock[&1], media.clock[&2]), (8_000, 8_000));
    assert_eq!(media.bridges, [(1, 2)]);
    // Events keep their numbers, which are the same on both sides here.
    assert!(media.maps[&1].contains(&(101, 101)));
}

/// A callee that takes the caller's codec is relayed as it is, although
/// our offer named another codec too: a bridge prefers to relay.
#[test]
fn a_shared_codec_is_relayed_and_not_transcoded() {
    for answer in ["0 101", "0 8 101", "8 0 101"] {
        let (media, _, out, _) = g711_call(answer);
        assert!(media.transcodes.is_empty(), "{answer}");
        assert!(media.maps[&1].contains(&(0, 0)), "{answer}");
        assert!(
            legs_commands(&out)
                .iter()
                .any(|(_, command)| matches!(command, Command::Answer(_))),
            "{answer}"
        );
    }
}

/// The answer the call gave the caller, as SDP.
fn answer_to_caller(out: &[Action], caller_sip: &mut SipMedia) -> String {
    let commands = legs_commands(out);
    let Some((_, Command::Answer(answer))) = commands
        .iter()
        .find(|(_, command)| matches!(command, Command::Answer(_)))
    else {
        panic!("{out:?}")
    };
    caller_sip.write_answer(answer).to_owned()
}

/// A µ-law phone calls a phone that has Opus only. Our offer to the
/// callee adds Opus after G.711, with a number of the dynamic range and
/// the rate we play; the callee takes it, the caller is answered with
/// µ-law, and the relay transcodes each way, each side on its own clock.
#[test]
fn a_g711_phone_and_an_opus_phone_are_transcoded() {
    let (media, offer_to_callee, out, mut caller_sip) = call_between(
        &g711_sdp("phone", "192.0.2.10", 40_000, "0 101"),
        &opus_sdp(
            "peer",
            "198.51.100.20",
            50_000,
            "a=fmtp:111 useinbandfec=1\r\na=rtpmap:110 telephone-event/48000\r\n",
        )
        .replace("RTP/AVP 111", "RTP/AVP 111 110"),
    );
    assert!(
        offer_to_callee.contains("m=audio 30004 RTP/AVP 0 101 8 9 111 110\r\n"),
        "{offer_to_callee}"
    );
    assert!(
        offer_to_callee.contains("a=rtpmap:111 opus/48000/2\r\n"),
        "{offer_to_callee}"
    );
    assert!(
        offer_to_callee.contains("a=fmtp:111 maxplaybackrate=8000;sprop-maxcapturerate=8000\r\n"),
        "{offer_to_callee}"
    );
    // Events are offered on Opus's clock too, for an Opus stream.
    assert!(
        offer_to_callee.contains("a=rtpmap:110 telephone-event/48000\r\n"),
        "{offer_to_callee}"
    );
    let sdp = answer_to_caller(&out, &mut caller_sip);
    assert!(sdp.contains("m=audio 30002 RTP/AVP 0 101\r\n"), "{sdp}");
    // The callee's Opus parameters are not the caller's business.
    assert!(!sdp.contains("fmtp:0"), "{sdp}");
    assert!(!sdp.contains("useinbandfec"), "{sdp}");
    assert_eq!(
        media.transcodes[&1],
        Transcoding {
            from: Codec::Pcmu,
            from_number: 0,
            to: Codec::Opus,
            to_number: 111,
            event_number: Some(101),
            // The callee said it can use copies.
            wishes: Wishes {
                copies: true,
                ..Wishes::default()
            },
        }
    );
    assert_eq!(
        media.transcodes[&2],
        Transcoding {
            from: Codec::Opus,
            from_number: 111,
            to: Codec::Pcmu,
            to_number: 0,
            event_number: Some(110),
            wishes: Wishes::default(),
        }
    );
    assert_eq!((media.clock[&1], media.clock[&2]), (8_000, 48_000));
    // Each side's key presses are looked for under its own number.
    assert_eq!((media.events[&1], media.events[&2]), (Some(101), Some(110)));
    // A key press passes with each side's number for it.
    assert!(media.maps[&1].contains(&(101, 110)));
    assert!(media.maps[&2].contains(&(110, 101)));
}

/// The other way: a phone with Opus only calls. Our offer to the callee
/// adds µ-law and A-law; a callee that takes µ-law is transcoded, and the
/// caller is answered with Opus under its own number, with the rate we
/// play in place of the callee's parameters.
#[test]
fn an_opus_phone_and_a_g711_phone_are_transcoded() {
    let (media, offer_to_callee, out, mut caller_sip) = call_between(
        &opus_sdp(
            "phone",
            "192.0.2.10",
            40_000,
            "a=fmtp:111 useinbandfec=1\r\n",
        )
        .replace("RTP/AVP 111", "RTP/AVP 109")
        .replace(":111", ":109"),
        &g711_sdp("peer", "198.51.100.20", 50_000, "0"),
    );
    assert!(
        offer_to_callee.contains("m=audio 30004 RTP/AVP 109 0 8 9 101 110\r\n"),
        "{offer_to_callee}"
    );
    let sdp = answer_to_caller(&out, &mut caller_sip);
    assert!(sdp.contains("m=audio 30002 RTP/AVP 109\r\n"), "{sdp}");
    assert!(
        sdp.contains("a=fmtp:109 maxplaybackrate=8000;sprop-maxcapturerate=8000\r\n"),
        "{sdp}"
    );
    assert_eq!(
        media.transcodes[&1],
        Transcoding {
            from: Codec::Opus,
            from_number: 109,
            to: Codec::Pcmu,
            to_number: 0,
            event_number: None,
            wishes: Wishes::default(),
        }
    );
    assert_eq!((media.clock[&1], media.clock[&2]), (48_000, 8_000));
}

/// Opus is offered under a number the offer does not use already.
#[test]
fn our_opus_takes_a_number_that_is_free() {
    let offer =
        g711_sdp("phone", "192.0.2.10", 40_000, "0 111").replace("rtpmap:101", "rtpmap:111");
    let (_, offer_to_callee, _, _) =
        call_between(&offer, &g711_sdp("peer", "198.51.100.20", 50_000, "0"));
    assert!(
        offer_to_callee.contains("m=audio 30004 RTP/AVP 0 111 8 9 96 110\r\n"),
        "{offer_to_callee}"
    );
    assert!(
        offer_to_callee.contains("a=rtpmap:96 opus/48000/2\r\n"),
        "{offer_to_callee}"
    );
}

/// What the Opus side wishes of our encoder reaches the relay: its limit
/// on the bitrate, and pauses left unsent. The G.711 side has no wishes.
#[test]
fn the_opus_sides_wishes_reach_our_encoder() {
    let (media, _, _, _) = call_between(
        &g711_sdp("phone", "192.0.2.10", 40_000, "0"),
        &opus_sdp(
            "peer",
            "198.51.100.20",
            50_000,
            "a=fmtp:111 useinbandfec=1; usedtx=1;maxaveragebitrate=12000\r\n",
        ),
    );
    assert_eq!(
        media.transcodes[&1].wishes,
        Wishes {
            max_bitrate: Some(12_000),
            pauses_unsent: true,
            copies: true,
        }
    );
    assert_eq!(media.transcodes[&2].wishes, Wishes::default());
    // A limit outside what the format allows is no limit.
    let (media, _, _, _) = call_between(
        &g711_sdp("phone", "192.0.2.10", 40_000, "0"),
        &opus_sdp(
            "peer",
            "198.51.100.20",
            50_000,
            "a=fmtp:111 maxaveragebitrate=100\r\n",
        ),
    );
    assert_eq!(media.transcodes[&1].wishes, Wishes::default());
}

/// Telephone events are each side's own matter. The callee is
/// always offered them; a caller that offered them is answered with them.
/// Where both sides have them they pass; where one side has them, they
/// end at the relay, and the call knows which side takes a key press as
/// events and which does not.
#[test]
fn each_side_has_its_telephone_events_whatever_the_other_has() {
    let bridged = |offer: &str, answer: &str| {
        let mut media = FakeMedia::default();
        let mut call = Call::new();
        let caller = call.add_leg(Role::Caller);
        let mut caller_sip = SipMedia::new(1);
        let mut callee_sip = SipMedia::new(2);
        let offer = caller_sip.read_offer(offer.as_bytes()).unwrap();
        let mut out = Vec::new();
        call.event(caller, Event::Offer(Some(offer)), &mut media, &mut out);
        out.clear();
        let callee = call.add_leg(Role::Callee);
        call.dial(callee, Family::V4, &mut media, &mut out);
        let commands = legs_commands(&out);
        let [(_, Command::Start(Some(offer)))] = &commands[..] else {
            panic!("{out:?}")
        };
        let offer_to_callee = callee_sip.write_offer(offer).to_owned();
        let answer = callee_sip.read_answer(answer.as_bytes()).unwrap();
        out.clear();
        call.event(callee, Event::Answered(answer), &mut media, &mut out);
        let answer = answer_to_caller(&out, &mut caller_sip);
        (call, media, offer_to_callee, answer)
    };
    let with_events = g711_sdp("phone", "192.0.2.10", 40_000, "0 101");
    let without = with_events
        .replace(" 101\r\n", "\r\n")
        .replace("a=rtpmap:101 telephone-event/8000\r\n", "");
    let peer = |sdp: &str| sdp.replace("192.0.2.10", "198.51.100.20");

    // Both have them: they pass, and each side takes a key press as events.
    let (call, media, _, _) = bridged(&with_events, &peer(&with_events));
    assert_eq!((media.events[&1], media.events[&2]), (Some(101), Some(101)));
    assert!(media.events_pass[&1] && media.events_pass[&2]);
    assert_eq!(
        (call.events_toward(0), call.events_toward(1)),
        (Some((1, 101)), Some((2, 101)))
    );

    // The caller alone: it is answered with them, they end at the relay,
    // and a key press toward the callee must go another way.
    let (call, media, _, answer) = bridged(&with_events, &peer(&without));
    assert!(answer.contains("RTP/AVP 0 101\r\n"), "{answer}");
    assert_eq!((media.events[&1], media.events[&2]), (Some(101), None));
    assert!(!media.events_pass[&1]);
    assert_eq!(
        (call.events_toward(0), call.events_toward(1)),
        (Some((1, 101)), None)
    );

    // The callee alone: it was offered them although the caller has none.
    let (call, media, offer, answer) = bridged(&without, &peer(&with_events));
    assert!(offer.contains("RTP/AVP 0 8 9 111 101 110\r\n"), "{offer}");
    assert!(answer.contains("RTP/AVP 0\r\n"), "{answer}");
    assert_eq!((media.events[&1], media.events[&2]), (None, Some(101)));
    assert!(!media.events_pass[&2]);
    assert_eq!(
        (call.events_toward(0), call.events_toward(1)),
        (None, Some((2, 101)))
    );

    // Neither.
    let (call, media, _, _) = bridged(&without, &peer(&without));
    assert_eq!((media.events[&1], media.events[&2]), (None, None));
    assert_eq!((call.events_toward(0), call.events_toward(1)), (None, None));
}

/// G.722: two phones that both have it are relayed in it; a
/// G.722 phone and a G.711 phone are transcoded; and where the caller has
/// G.722, Opus is offered and answered with 16 kHz as the rate we play,
/// since the audio between the two then runs at 16 kHz.
#[test]
fn g722_is_relayed_between_two_phones_that_have_it_and_transcoded_otherwise() {
    let g722 = |who: &str, host: &str, port: u16| g711_sdp(who, host, port, "9");
    // Both have it: relayed, on its clock of 8,000.
    let (media, offer, _, _) = call_between(
        &g722("phone", "192.0.2.10", 40_000),
        &g722("peer", "198.51.100.20", 50_000),
    );
    assert!(media.transcodes.is_empty());
    assert_eq!((media.clock[&1], media.clock[&2]), (8_000, 8_000));
    // What we add to a G.722 offer: G.711, and Opus at 16 kHz.
    assert!(offer.contains("RTP/AVP 9 0 8 111 101 110\r\n"), "{offer}");
    assert!(
        offer.contains("a=fmtp:111 maxplaybackrate=16000;sprop-maxcapturerate=16000\r\n"),
        "{offer}"
    );

    // A G.722 phone calls a µ-law phone.
    let (media, _, out, mut caller_sip) = call_between(
        &g722("phone", "192.0.2.10", 40_000),
        &g711_sdp("peer", "198.51.100.20", 50_000, "0"),
    );
    let sdp = answer_to_caller(&out, &mut caller_sip);
    assert!(sdp.contains("m=audio 30002 RTP/AVP 9\r\n"), "{sdp}");
    assert_eq!(
        (media.transcodes[&1].from, media.transcodes[&1].to),
        (Codec::G722, Codec::Pcmu)
    );
    assert_eq!(
        (media.transcodes[&2].from, media.transcodes[&2].to),
        (Codec::Pcmu, Codec::G722)
    );

    // An Opus phone calls a G.722 phone: answered with 16 kHz.
    let (media, _, out, mut caller_sip) = call_between(
        &opus_sdp("phone", "192.0.2.10", 40_000, ""),
        &g722("peer", "198.51.100.20", 50_000),
    );
    let sdp = answer_to_caller(&out, &mut caller_sip);
    assert!(
        sdp.contains("a=fmtp:111 maxplaybackrate=16000;sprop-maxcapturerate=16000\r\n"),
        "{sdp}"
    );
    assert_eq!(
        (media.transcodes[&1].from, media.transcodes[&1].to),
        (Codec::Opus, Codec::G722)
    );
    assert_eq!((media.clock[&1], media.clock[&2]), (48_000, 8_000));
}

/// Two phones that both have Opus are relayed, whatever else we added.
#[test]
fn opus_on_both_sides_is_relayed() {
    let (media, _, _, _) = call_between(
        &opus_sdp("phone", "192.0.2.10", 40_000, ""),
        &opus_sdp("peer", "198.51.100.20", 50_000, ""),
    );
    assert!(media.transcodes.is_empty());
    assert_eq!((media.clock[&1], media.clock[&2]), (48_000, 48_000));
    // Neither side has telephone events: none are looked for.
    assert_eq!((media.events[&1], media.events[&2]), (None, None));
}

/// A call the node answers itself: the caller's offer is
/// answered here, with one codec the node can decode and the caller's
/// telephone events, on one endpoint that is bridged to nothing. Events
/// end at the media side, a stage asked for before hears the leg, and
/// the leg holds, renumbers and hangs up as in any call.
#[test]
fn a_call_is_answered_here_with_no_other_leg() {
    let mut media = FakeMedia::default();
    let mut call = Call::new();
    let mut sip = SipMedia::new(1);
    let caller = call.add_leg(Role::Caller);
    let offer = sip.read_offer(PHONE_OFFER.as_bytes()).unwrap();
    let mut out = Vec::new();
    call.event(caller, Event::Offer(Some(offer)), &mut media, &mut out);
    assert_eq!(out, [Action::Route(None)]);
    assert!(call.listen(caller, 5, stage(1), &mut media));

    out.clear();
    call.answer(&mut media, &mut out);
    let commands = legs_commands(&out);
    let [(leg, Command::Answer(answer))] = &commands[..] else {
        panic!("{out:?}")
    };
    assert_eq!(out.len(), 1);
    assert_eq!(*leg, caller);
    assert_eq!(call.state(), CallState::Active);
    assert_eq!(call.leg_state(caller), Some(LegState::Active));
    assert_eq!(
        media.live.len(),
        1,
        "one endpoint, for the one audio stream"
    );
    assert!(media.bridges.is_empty());
    let a = call.endpoints(caller)[0];

    // Opus, the first codec of the offer that we can decode, and its
    // events; the video stream refused in its place.
    assert_eq!(answer.streams.len(), 2);
    let stream = &answer.streams[0];
    let formats: Vec<(Codec, u8)> = stream.formats.iter().map(|f| (f.codec, f.number)).collect();
    assert_eq!(formats, [(Codec::Opus, 111), (Codec::TelephoneEvent, 101)]);
    assert_eq!(stream.address, Some(a.address));
    assert!(stream.srtp.is_some(), "the caller offered SRTP");
    assert!(stream.rtcp);
    assert!(answer.streams[1].formats.is_empty());
    let sdp = sip.write_answer(answer).to_owned();
    assert!(sdp.contains("m=audio 30002 RTP/SAVP 111 101\r\n"), "{sdp}");
    assert!(sdp.contains("a=fmtp:111 maxplaybackrate=8000"), "{sdp}");

    // The media side: keys, the clock, events that end here, and the tap.
    assert!(media.srtp[&a.id].is_some());
    assert_eq!(media.clock[&a.id], 48_000);
    assert_eq!(media.events[&a.id], Some(101));
    assert!(!media.events_pass[&a.id]);
    assert_eq!(
        media.taps[&a.id],
        (audio(Codec::Opus, 111, 111), vec![(5, 1)])
    );
    assert_eq!(call.events_toward(caller), Some((a.id, 101)));

    // The caller renumbers Opus: the tap follows, and nothing else moves.
    let renumbered = PHONE_OFFER
        .replace("o=phone 100 1", "o=phone 100 2")
        .replace("RTP/SAVP 111 0 101 18", "RTP/SAVP 112 0 101")
        .replace("rtpmap:111", "rtpmap:112")
        .replace("fmtp:111", "fmtp:112");
    let offer = sip.read_offer(renumbered.as_bytes()).unwrap();
    let again = call.reoffer(caller, &offer, &mut media).unwrap();
    assert_eq!(again.streams[0].formats[0].number, 112);
    assert_eq!(
        media.taps[&a.id],
        (audio(Codec::Opus, 112, 112), vec![(5, 1)])
    );
    assert!(media.bridges.is_empty());

    // The caller hangs up: the call is over and its endpoint is gone.
    out.clear();
    call.event(caller, Event::Ended(Cause::Normal), &mut media, &mut out);
    assert_eq!(out, [Action::Done(Cause::Normal)]);
    assert!(media.live.is_empty());
}

/// The node ends a call it answered: the caller's leg is ended.
#[test]
fn the_node_hangs_up_a_call_it_answered() {
    let mut media = FakeMedia::default();
    let mut call = Call::new();
    let mut sip = SipMedia::new(1);
    let caller = call.add_leg(Role::Caller);
    let offer = sip
        .read_offer(g711_sdp("phone", "192.0.2.10", 40_000, "8 0 101").as_bytes())
        .unwrap();
    let mut out = Vec::new();
    call.event(caller, Event::Offer(Some(offer)), &mut media, &mut out);
    out.clear();
    call.answer(&mut media, &mut out);
    let commands = legs_commands(&out);
    let [(_, Command::Answer(answer))] = &commands[..] else {
        panic!("{out:?}")
    };
    // A-law, which the caller named first.
    assert_eq!(answer.streams[0].formats[0].codec, Codec::Pcma);
    let a = call.endpoints(caller)[0].id;
    assert_eq!(media.clock[&a], 8_000);
    assert!(media.srtp[&a].is_none(), "plain RTP stays plain");

    // Answering again changes nothing.
    out.clear();
    call.answer(&mut media, &mut out);
    assert!(out.is_empty());

    call.end(Cause::Normal, &mut media, &mut out);
    assert_eq!(
        out,
        [
            Action::Leg(caller, Command::End(Cause::Normal)),
            Action::Done(Cause::Normal)
        ]
    );
    assert!(media.live.is_empty());
}

/// What cannot be answered here is refused: an INVITE with no offer,
/// which would need an offer of our own, and a call with no ports left.
#[test]
fn a_call_that_cannot_be_answered_here_is_refused() {
    let mut media = FakeMedia::default();
    let mut call = Call::new();
    let caller = call.add_leg(Role::Caller);
    let mut out = Vec::new();
    call.event(caller, Event::Offer(None), &mut media, &mut out);
    out.clear();
    call.answer(&mut media, &mut out);
    assert_eq!(
        out,
        [
            Action::Leg(caller, Command::End(Cause::NotAcceptable)),
            Action::Done(Cause::NotAcceptable)
        ]
    );

    let mut media = FakeMedia {
        limit: Some(0),
        ..FakeMedia::default()
    };
    let mut call = Call::new();
    let mut sip = SipMedia::new(1);
    let caller = call.add_leg(Role::Caller);
    let offer = sip.read_offer(PHONE_OFFER.as_bytes()).unwrap();
    let mut out = Vec::new();
    call.event(caller, Event::Offer(Some(offer)), &mut media, &mut out);
    out.clear();
    call.answer(&mut media, &mut out);
    assert_eq!(
        out,
        [
            Action::Leg(caller, Command::End(Cause::Congestion)),
            Action::Done(Cause::Congestion)
        ]
    );
}

/// A call the node answered, with a G.711 caller that named A-law
/// first, and the callee leg the node then dials for it.
fn answered_here_and_dialed() -> (Call, FakeMedia, usize, usize, SipMedia, String) {
    let mut media = FakeMedia::default();
    let mut call = Call::new();
    let mut sip = SipMedia::new(1);
    let caller = call.add_leg(Role::Caller);
    let offer = sip
        .read_offer(g711_sdp("phone", "192.0.2.10", 40_000, "8 0 101").as_bytes())
        .unwrap();
    let mut out = Vec::new();
    call.event(caller, Event::Offer(Some(offer)), &mut media, &mut out);
    call.answer(&mut media, &mut out);
    out.clear();
    let callee = call.add_leg(Role::Callee);
    call.dial(callee, Family::V4, &mut media, &mut out);
    let commands = legs_commands(&out);
    let [(leg, Command::Start(Some(offer)))] = &commands[..] else {
        panic!("{out:?}")
    };
    assert_eq!(*leg, callee);
    let mut callee_sip = SipMedia::new(2);
    let offer_to_callee = callee_sip.write_offer(offer).to_owned();
    assert_eq!(call.state(), CallState::Active, "the caller's call goes on");
    (call, media, caller, callee, callee_sip, offer_to_callee)
}

/// A call the node answered is passed on: the node dials a
/// callee, and when it answers the two are joined with what the caller
/// already has. The caller is told nothing. When the callee leaves, the
/// caller is with the node again, heard and with its events ending here.
#[test]
fn a_call_the_node_answered_is_joined_to_a_callee_and_comes_back() {
    let (mut call, mut media, caller, callee, mut callee_sip, offer) = answered_here_and_dialed();
    assert!(offer.contains("m=audio 30004 RTP/AVP 8 0 101"), "{offer}");
    assert!(call.listen(caller, 5, stage(1), &mut media));
    let a = call.endpoints(caller)[0].id;
    let b = call.endpoints(callee)[0].id;

    // Ringing: the layer above is told, the caller is not, and
    // nothing is joined.
    let mut out = Vec::new();
    call.event(callee, Event::Progress(None), &mut media, &mut out);
    assert_eq!(out, [Action::Progress(callee, false)]);
    assert!(media.bridges.is_empty());
    assert_eq!(call.leg_state(callee), Some(LegState::Early));

    // Early media: carried to the caller, as on any call. The two are
    // joined with what the caller already has, and the caller's own
    // call is as it was.
    out.clear();
    let early = callee_sip
        .read_answer(g711_sdp("peer", "198.51.100.20", 50_000, "8 101").as_bytes())
        .unwrap();
    call.event(
        callee,
        Event::Progress(Some(early.clone())),
        &mut media,
        &mut out,
    );
    assert_eq!(out, [Action::Progress(callee, true)]);
    assert_eq!(media.bridges, [(a, b)]);
    assert_eq!(call.leg_state(callee), Some(LegState::Early));
    assert_eq!(call.state(), CallState::Active);
    // Said again: told again, joined once.
    out.clear();
    call.event(
        callee,
        Event::Progress(Some(early.clone())),
        &mut media,
        &mut out,
    );
    assert_eq!(out, [Action::Progress(callee, true)]);
    assert_eq!(media.bridges, [(a, b)]);

    // The callee answers, as it said: joined already, and the caller's
    // events pass on.
    out.clear();
    call.event(callee, Event::Answered(early), &mut media, &mut out);
    assert_eq!(out, [Action::Joined(callee)]);
    assert_eq!(media.bridges, [(a, b)]);
    assert!(media.transcodes.is_empty());
    assert!(media.events_pass[&a]);
    assert_eq!(call.leg_state(callee), Some(LegState::Active));
    assert_eq!(call.state(), CallState::Active);
    assert_eq!(media.taps[&a], (audio(Codec::Pcma, 8, 8), vec![(5, 1)]));

    // The callee hangs up: the caller stays, with the node.
    out.clear();
    call.event(callee, Event::Ended(Cause::Normal), &mut media, &mut out);
    assert_eq!(out, [Action::Left(callee, Cause::Normal)]);
    assert_eq!(call.state(), CallState::Active);
    assert_eq!(call.leg_state(caller), Some(LegState::Active));
    assert_eq!(media.live, [a]);
    assert!(!media.events_pass[&a], "the caller's events end here again");
    assert!(media.taps.contains_key(&a));

    // And can be passed on again, or hangs up.
    out.clear();
    let again = call.add_leg(Role::Callee);
    call.dial(again, Family::V4, &mut media, &mut out);
    assert!(matches!(
        &legs_commands(&out)[..],
        [(_, Command::Start(Some(_)))]
    ));
    out.clear();
    call.event(caller, Event::Ended(Cause::Normal), &mut media, &mut out);
    assert_eq!(
        out,
        [
            Action::Leg(again, Command::End(Cause::Normal)),
            Action::Done(Cause::Normal)
        ]
    );
    assert!(media.live.is_empty());
}

/// The callee has another codec than the caller was answered with: the
/// two are transcoded. And when it leaves, the stage is taken away.
#[test]
fn a_call_passed_on_is_transcoded_where_the_callee_has_another_codec() {
    let (mut call, mut media, caller, callee, mut callee_sip, _) = answered_here_and_dialed();
    let a = call.endpoints(caller)[0].id;
    let b = call.endpoints(callee)[0].id;
    let mut out = Vec::new();
    let answer = callee_sip
        .read_answer(g711_sdp("peer", "198.51.100.20", 50_000, "0 101").as_bytes())
        .unwrap();
    call.event(callee, Event::Answered(answer), &mut media, &mut out);
    assert_eq!(out, [Action::Joined(callee)]);
    assert_eq!(media.transcodes[&a].to, Codec::Pcmu);
    assert_eq!(media.transcodes[&b].to, Codec::Pcma);
    out.clear();
    call.event(callee, Event::Ended(Cause::Normal), &mut media, &mut out);
    assert!(!media.transcodes.contains_key(&a));
}

/// Callees that do not answer, or refuse, leave the caller with the
/// node once none is left; and one still ringing is ended with the call.
#[test]
fn a_callee_that_does_not_come_leaves_the_caller_with_the_node() {
    let (mut call, mut media, caller, callee, _, _) = answered_here_and_dialed();
    let a = call.endpoints(caller)[0].id;
    let mut out = Vec::new();
    // A second callee beside the one being called.
    let second = call.add_leg(Role::Callee);
    call.dial(second, Family::V4, &mut media, &mut out);
    assert!(
        matches!(&out[..], [Action::Leg(leg, Command::Start(Some(_)))] if *leg == second),
        "{out:?}"
    );
    out.clear();
    call.event(callee, Event::Ended(Cause::Busy), &mut media, &mut out);
    assert_eq!(out, [], "the second is still called");
    call.event(second, Event::Ended(Cause::NoAnswer), &mut media, &mut out);
    assert_eq!(out, [Action::Left(second, Cause::NoAnswer)]);
    assert_eq!(call.last_gone(), Some(second));
    assert_eq!(call.state(), CallState::Active);
    assert_eq!(media.live, [a]);

    // The node ends the call while the next one rings.
    out.clear();
    let next = call.add_leg(Role::Callee);
    call.dial(next, Family::V4, &mut media, &mut out);
    out.clear();
    call.end(Cause::Normal, &mut media, &mut out);
    assert_eq!(
        out,
        [
            Action::Leg(caller, Command::End(Cause::Normal)),
            Action::Leg(next, Command::End(Cause::Normal)),
            Action::Done(Cause::Normal)
        ]
    );
}

/// The layer above gives a callee up (`Call::leave`), as when its time
/// to answer is over: it is ended, and for a call the node answered the
/// caller is with the node again, also after early media.
#[test]
fn a_callee_given_up_is_ended_and_leaves_the_caller_with_the_node() {
    let (mut call, mut media, caller, callee, mut callee_sip, _) = answered_here_and_dialed();
    let a = call.endpoints(caller)[0].id;
    assert_eq!(call.callee(), Some(callee));
    let mut out = Vec::new();
    let early = callee_sip
        .read_answer(g711_sdp("peer", "198.51.100.20", 50_000, "0 101").as_bytes())
        .unwrap();
    call.event(callee, Event::Progress(Some(early)), &mut media, &mut out);
    assert_eq!(out, [Action::Progress(callee, true)]);
    assert_eq!(media.transcodes[&a].to, Codec::Pcmu);

    out.clear();
    call.leave(callee, Cause::NoAnswer, &mut media, &mut out);
    assert_eq!(
        out,
        [
            Action::Leg(callee, Command::End(Cause::NoAnswer)),
            Action::Left(callee, Cause::NoAnswer)
        ]
    );
    assert_eq!(call.callee(), None);
    assert_eq!(call.state(), CallState::Active);
    assert_eq!(media.live, [a]);
    assert!(!media.transcodes.contains_key(&a));
    assert!(!media.events_pass[&a], "the caller's events end here again");
    assert!(call.can_pass_on());

    // Nothing for one that is gone, or for the caller.
    out.clear();
    call.leave(callee, Cause::NoAnswer, &mut media, &mut out);
    call.leave(caller, Cause::NoAnswer, &mut media, &mut out);
    assert_eq!(out, []);
}

/// On a call that is not the node's, the layer above is told of a
/// callee's progress too, and a callee given up before its answer makes
/// the call ask for another target.
#[test]
fn progress_is_told_and_a_callee_given_up_asks_for_another_target() {
    let mut s = setup();
    let mut out = Vec::new();
    s.call
        .event(s.callee, Event::Progress(None), &mut s.media, &mut out);
    assert_eq!(
        out,
        [
            Action::Progress(s.callee, false),
            Action::Leg(s.caller, Command::Provisional(None))
        ]
    );
    out.clear();
    s.call
        .leave(s.callee, Cause::NoAnswer, &mut s.media, &mut out);
    assert_eq!(
        out,
        [
            Action::Leg(s.callee, Command::End(Cause::NoAnswer)),
            Action::Route(Some(Cause::NoAnswer))
        ]
    );
}

/// One more callee dialed beside those of a `setup()` call, with the SIP
/// side that wrote its offer.
fn dial_another(call: &mut Call, media: &mut FakeMedia, id: u64) -> (usize, SipMedia) {
    let mut out = Vec::new();
    let callee = call.add_leg(Role::Callee);
    call.dial(callee, Family::V4, media, &mut out);
    let commands = legs_commands(&out);
    let [(leg, Command::Start(Some(offer)))] = &commands[..] else {
        panic!("{out:?}")
    };
    assert_eq!(*leg, callee);
    let mut sip = SipMedia::new(id);
    sip.write_offer(offer);
    (callee, sip)
}

/// Several callees are called at once. One that fails while others are
/// still called changes nothing for the caller; the first to answer is
/// joined, and the others are cancelled and their media released.
#[test]
fn several_callees_are_called_at_once_and_the_first_to_answer_wins() {
    let mut s = setup();
    let (second, _) = dial_another(&mut s.call, &mut s.media, 3);
    let (third, mut third_sip) = dial_another(&mut s.call, &mut s.media, 4);
    assert_eq!(s.call.state(), CallState::Connecting);
    assert_eq!(
        s.media.live.len(),
        4,
        "the caller's and one for each callee"
    );

    let mut out = Vec::new();
    s.call
        .event(second, Event::Ended(Cause::Busy), &mut s.media, &mut out);
    assert!(out.is_empty(), "{out:?}");
    assert_eq!(s.media.live.len(), 3, "the busy callee's media is released");

    s.call
        .event(third, Event::Progress(None), &mut s.media, &mut out);
    assert_eq!(
        out,
        [
            Action::Progress(third, false),
            Action::Leg(s.caller, Command::Provisional(None))
        ]
    );
    out.clear();
    let answer = third_sip
        .read_answer(peer_answer(50_004, PEER_KEY).as_bytes())
        .unwrap();
    s.call
        .event(third, Event::Answered(answer), &mut s.media, &mut out);
    let commands = legs_commands(&out);
    assert!(
        matches!(
            &commands[..],
            [(first, Command::End(Cause::Cancelled)), (caller, Command::Answer(_))]
                if *first == s.callee && *caller == s.caller
        ),
        "{out:?}"
    );
    assert_eq!(s.call.state(), CallState::Active);
    assert_eq!(
        s.media.live.len(),
        2,
        "the cancelled callee's media is released"
    );
    assert_eq!(s.call.leg_state(s.callee), Some(LegState::Ended));
}

/// When the last of several callees fails, the call asks for another
/// target, with the cause of that one, and names its leg.
#[test]
fn when_no_callee_is_left_the_call_asks_for_a_target_and_names_the_last() {
    let mut s = setup();
    let (second, _) = dial_another(&mut s.call, &mut s.media, 3);
    let mut out = Vec::new();
    s.call
        .leave(s.callee, Cause::NoAnswer, &mut s.media, &mut out);
    assert_eq!(out, [Action::Leg(s.callee, Command::End(Cause::NoAnswer))]);
    assert_eq!(s.call.last_gone(), Some(s.callee));
    out.clear();
    s.call
        .event(second, Event::Ended(Cause::Busy), &mut s.media, &mut out);
    assert_eq!(out, [Action::Route(Some(Cause::Busy))]);
    assert_eq!(s.call.last_gone(), Some(second));
    assert_eq!(s.call.state(), CallState::Routing);
    assert_eq!(s.media.live.len(), 1, "only the caller's media is left");
}

/// The caller hears one callee's early media at a time: the first that
/// sends it. Another's waits, and is carried when the first is gone.
#[test]
fn one_callees_early_media_is_carried_and_another_takes_over_when_it_goes() {
    let mut s = setup();
    let (second, mut second_sip) = dial_another(&mut s.call, &mut s.media, 3);
    let a = s.call.endpoints(s.caller)[0].id;
    let b1 = s.call.endpoints(s.callee)[0].id;
    let b2 = s.call.endpoints(second)[0].id;

    let mut out = Vec::new();
    let early = s
        .callee_sip
        .read_answer(peer_answer(50_000, PEER_KEY).as_bytes())
        .unwrap();
    s.call.event(
        s.callee,
        Event::Progress(Some(early)),
        &mut s.media,
        &mut out,
    );
    let commands = legs_commands(&out);
    let [(_, Command::Provisional(Some(fixed)))] = &commands[..] else {
        panic!("{out:?}")
    };
    let fixed = fixed.clone();
    assert_eq!(s.media.bridges.last(), Some(&(a, b1)));

    out.clear();
    let second_early = second_sip
        .read_answer(peer_answer(50_002, PEER_KEY).as_bytes())
        .unwrap();
    s.call.event(
        second,
        Event::Progress(Some(second_early.clone())),
        &mut s.media,
        &mut out,
    );
    assert_eq!(
        out,
        [
            Action::Progress(second, false),
            Action::Leg(s.caller, Command::Provisional(Some(fixed.clone())))
        ],
        "the caller keeps the answer it has"
    );
    assert_eq!(s.media.bridges.last(), Some(&(a, b1)), "not carried yet");

    out.clear();
    s.call.event(
        s.callee,
        Event::Ended(Cause::NoAnswer),
        &mut s.media,
        &mut out,
    );
    assert_eq!(out, [Action::Progress(second, true)]);
    assert_eq!(s.media.bridges.last(), Some(&(a, b2)));

    out.clear();
    s.call.event(
        second,
        Event::Answered(second_early),
        &mut s.media,
        &mut out,
    );
    assert_eq!(
        legs_commands(&out),
        [(s.caller, Command::Answer(fixed))],
        "the answer is the one the caller has"
    );
}

/// With a late offer, the first callee's answer carries the offer: the
/// others still called are cancelled.
#[test]
fn a_late_offer_to_several_callees_is_taken_from_the_first_to_answer() {
    let mut media = FakeMedia::default();
    let mut call = Call::new();
    let caller = call.add_leg(Role::Caller);
    let mut out = Vec::new();
    call.event(caller, Event::Offer(None), &mut media, &mut out);
    out.clear();
    let first = call.add_leg(Role::Callee);
    call.dial(first, Family::V4, &mut media, &mut out);
    let second = call.add_leg(Role::Callee);
    call.dial(second, Family::V4, &mut media, &mut out);
    assert_eq!(
        out,
        [
            Action::Leg(first, Command::Start(None)),
            Action::Leg(second, Command::Start(None))
        ]
    );
    out.clear();
    let mut sip = SipMedia::new(3);
    let offer = sip
        .read_offer(g711_sdp("desk", "192.0.2.20", 40_000, "8").as_bytes())
        .unwrap();
    call.event(second, Event::Answered(offer), &mut media, &mut out);
    let commands = legs_commands(&out);
    assert!(
        matches!(
            &commands[..],
            [(cancelled, Command::End(Cause::Cancelled)), (to, Command::Answer(_))]
                if *cancelled == first && *to == caller
        ),
        "{out:?}"
    );
    assert_eq!(call.leg_state(first), Some(LegState::Ended));
}

/// A call the node answered is passed on to several callees at once:
/// one that fails while others are called is not told, the first to
/// answer is joined, and the others are cancelled.
#[test]
fn a_call_the_node_answered_is_passed_on_to_several_and_the_first_to_answer_is_joined() {
    let (mut call, mut media, _caller, first, _first_sip, _) = answered_here_and_dialed();
    assert!(!call.can_pass_on(), "a callee is being called");
    assert!(call.can_dial());
    let (second, mut second_sip) = dial_another(&mut call, &mut media, 3);
    let (third, _) = dial_another(&mut call, &mut media, 4);
    let mut out = Vec::new();
    call.event(first, Event::Ended(Cause::Busy), &mut media, &mut out);
    assert!(out.is_empty(), "{out:?}");
    let answer = second_sip
        .read_answer(g711_sdp("desk", "192.0.2.20", 40_002, "8").as_bytes())
        .unwrap();
    call.event(second, Event::Answered(answer), &mut media, &mut out);
    assert_eq!(
        out,
        [
            Action::Leg(third, Command::End(Cause::Cancelled)),
            Action::Joined(second)
        ]
    );
    assert!(!call.can_dial(), "one is joined");
    // Two endpoints for the caller's and the joined callee's audio.
    assert_eq!(media.live.len(), 2);
}

/// A callee tried at an address of the other family (RFC 3263 4.3, a
/// name with both) is offered again: its relay endpoints are let go and
/// new ones taken in that family, and it starts again. Not once it has
/// said anything, and not where the family is the same.
#[test]
fn a_callee_redialed_in_the_other_family_is_offered_again() {
    let mut s = setup();
    let before: Vec<u64> = s.call.endpoints(s.callee).iter().map(|e| e.id).collect();
    let mut out = Vec::new();
    s.call.redial(s.callee, Family::V4, &mut s.media, &mut out);
    assert!(out.is_empty(), "{out:?}");
    s.call.redial(s.callee, Family::V6, &mut s.media, &mut out);
    let commands = legs_commands(&out);
    let [(leg, Command::Start(Some(offer)))] = &commands[..] else {
        panic!("{out:?}")
    };
    assert_eq!(*leg, s.callee);
    let written = s.callee_sip.write_offer(offer).to_owned();
    assert!(written.contains("c=IN IP6 2001:db8::1\r\n"), "{written}");
    for id in &before {
        assert!(!s.media.live.contains(id), "endpoint {id} let go");
    }
    let after: Vec<u64> = s.call.endpoints(s.callee).iter().map(|e| e.id).collect();
    assert_eq!(after.len(), before.len());
    assert!(after.iter().all(|id| s.media.live.contains(id)));
    assert_eq!(s.call.leg_state(s.callee), Some(LegState::Connecting));

    // Once it rang, it stays as it is.
    let answer = s
        .callee_sip
        .read_answer(peer_answer(5000, PEER_KEY).as_bytes())
        .unwrap();
    out.clear();
    s.call.event(
        s.callee,
        Event::Progress(Some(answer)),
        &mut s.media,
        &mut out,
    );
    out.clear();
    s.call.redial(s.callee, Family::V4, &mut s.media, &mut out);
    assert!(out.is_empty(), "{out:?}");
}
