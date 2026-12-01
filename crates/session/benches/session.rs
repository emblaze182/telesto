//! Session layer cost per call: a phone's SDES offer through to the answer,
//! with a media side that does nothing, so only this crate is measured.
//!
//! Run with `cargo bench -p session`.

use criterion::{black_box, Criterion};
use session::{
    random_key, Call, Command, Endpoint, Event, Family, Media, MediaError, Role, SipMedia,
};
use srtp::{MasterKey, Suite};
use std::time::Duration;

const OFFER: &str = "v=0\r\n\
o=phone 100 1 IN IP4 192.0.2.10\r\n\
s=-\r\n\
c=IN IP4 192.0.2.10\r\n\
t=0 0\r\n\
m=audio 40000 RTP/SAVP 111 0 8 101\r\n\
a=rtpmap:111 opus/48000/2\r\n\
a=fmtp:111 useinbandfec=1; maxaveragebitrate=24000\r\n\
a=rtpmap:101 telephone-event/48000\r\n\
a=fmtp:101 0-15\r\n\
a=ptime:20\r\n\
a=sendrecv\r\n\
a=rtcp-mux\r\n\
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz\r\n";

const ANSWER: &str = "v=0\r\n\
o=peer 200 1 IN IP4 198.51.100.20\r\n\
s=-\r\n\
c=IN IP4 198.51.100.20\r\n\
t=0 0\r\n\
m=audio 50000 RTP/SAVP 111 101\r\n\
a=rtpmap:111 opus/48000/2\r\n\
a=fmtp:111 maxplaybackrate=16000\r\n\
a=rtpmap:101 telephone-event/48000\r\n\
a=sendrecv\r\n\
a=rtcp-mux\r\n\
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:NzB4d1BINUAvLEw6UzF3WSJ+PSdFcGdUJShpX1Zj\r\n";

/// Does nothing, with a fixed key, so the numbers are this crate's alone.
struct NoMedia(u64);

impl Media for NoMedia {
    fn pick_core(&mut self) -> usize {
        0
    }
    fn add(&mut self, _: usize, _: Family) -> Result<Endpoint, MediaError> {
        self.0 += 1;
        Ok(Endpoint {
            id: self.0,
            address: "203.0.113.1:30000".parse().unwrap(),
        })
    }
    fn map_payload_types(&mut self, _: u64, _: &[(u8, u8)]) -> Result<(), MediaError> {
        Ok(())
    }
    fn set_srtp(
        &mut self,
        _: u64,
        _: Option<(Suite, MasterKey, MasterKey)>,
    ) -> Result<(), MediaError> {
        Ok(())
    }
    fn set_clock_rate(&mut self, _: u64, _: u32) -> Result<(), MediaError> {
        Ok(())
    }
    fn set_rtcp(&mut self, _: u64, _: bool) -> Result<(), MediaError> {
        Ok(())
    }
    fn bridge(&mut self, _: u64, _: u64) -> Result<(), MediaError> {
        Ok(())
    }
    fn remove(&mut self, _: u64) {}
    fn new_key(&mut self) -> Result<MasterKey, MediaError> {
        Ok(MasterKey::from_bytes(&[7; 30]))
    }
}

/// One call: offer in, offer out, answer in, answer out, hangup.
fn call(media: &mut NoMedia, out: &mut Vec<session::Action>) -> usize {
    let mut caller_sip = SipMedia::new(1);
    let mut callee_sip = SipMedia::new(2);
    let mut call = Call::new();
    let caller = call.add_leg(Role::Caller);
    let offer = caller_sip.read_offer(OFFER.as_bytes()).unwrap();
    call.event(caller, Event::Offer(Some(offer)), media, out);
    let callee = call.add_leg(Role::Callee);
    out.clear();
    call.dial(callee, Family::V4, media, out);
    let Some(session::Action::Leg(_, Command::Start(Some(offer)))) = out.pop() else {
        panic!()
    };
    let mut length = callee_sip.write_offer(&offer).len();
    let answer = callee_sip.read_answer(ANSWER.as_bytes()).unwrap();
    out.clear();
    call.event(callee, Event::Answered(answer), media, out);
    let Some(session::Action::Leg(_, Command::Answer(answer))) = out.pop() else {
        panic!()
    };
    length += caller_sip.write_answer(&answer).len();
    out.clear();
    call.event(caller, Event::Ended(session::Cause::Normal), media, out);
    out.clear();
    length
}

fn main() {
    let mut criterion = Criterion::default()
        .measurement_time(Duration::from_secs(3))
        .warm_up_time(Duration::from_secs(1))
        .configure_from_args();

    let mut media = NoMedia(0);
    let mut out = Vec::new();
    criterion.bench_function("call/offer_to_hangup", |bencher| {
        bencher.iter(|| black_box(call(&mut media, &mut out)))
    });
    criterion.bench_function("parts/read_offer", |bencher| {
        bencher.iter(|| {
            let mut sip = SipMedia::new(1);
            black_box(sip.read_offer(black_box(OFFER.as_bytes())).unwrap());
        })
    });
    criterion.bench_function("parts/random_key", |bencher| {
        bencher.iter(|| black_box(random_key().unwrap()))
    });
    criterion.final_summary();
}
