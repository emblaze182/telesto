//! A signaling core given byte streams from both sides of a call, over
//! TCP, then an hour: it must not panic or stall, must take whole messages
//! only, and must hold nothing at the end.
//!
//! The input is the core target's: cut at each `\0\0\0`, the first byte
//! of each piece says which side's stream it goes on (even: the caller,
//! odd: the callee) and, above that, how many seconds pass before it. Each
//! piece is added to that side's stream, so a message may come in parts or
//! several at once; a stream the core closes starts again empty, as a new
//! connection. A piece with no bytes is a transport failure toward that
//! side (`Core::transport_failed`).
#![no_main]

use libfuzzer_sys::fuzz_target;
use session::{Endpoint, Family, Media, MediaError};
use sip_server::{Config, Core, Flow, Holding, Protocol, Taken, Transport};
use srtp::MasterKey;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

struct FakeMedia {
    next: u64,
    live: Vec<u64>,
}

impl Media for FakeMedia {
    fn pick_core(&mut self) -> usize {
        0
    }
    fn add(&mut self, _: usize, _: Family) -> Result<Endpoint, MediaError> {
        self.next += 1;
        self.live.push(self.next);
        Ok(Endpoint {
            id: self.next,
            address: SocketAddr::from(([192, 0, 2, 1], 20_000 + (self.next % 20_000) as u16)),
        })
    }
    fn map_payload_types(&mut self, _: u64, _: &[(u8, u8)]) -> Result<(), MediaError> {
        Ok(())
    }
    fn set_srtp(
        &mut self,
        _: u64,
        _: Option<(srtp::Suite, MasterKey, MasterKey)>,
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
    fn remove(&mut self, endpoint: u64) {
        self.live.retain(|&id| id != endpoint);
    }
    fn new_key(&mut self) -> Result<MasterKey, MediaError> {
        Ok(MasterKey::from_bytes(&[7; 30]))
    }
}

#[derive(Default)]
struct Discard;

impl Transport for Discard {
    fn send(&mut self, _: &[u8], _: Flow) {}
}

fn advance(core: &mut Core<Discard>, media: &mut FakeMedia, now: &mut Instant, by: Duration) {
    let end = *now + by;
    while let Some(due) = core.next_timer().filter(|due| *due <= end) {
        *now = due.max(*now);
        core.timers(*now, media);
    }
    *now = end;
}

fuzz_target!(|data: &[u8]| {
    let mut now = Instant::now();
    let config = Config {
        port: 5060,
        advertise_v4: Some("192.0.2.1".parse().unwrap()),
        advertise_v6: None,
        route: SocketAddr::from(([198, 51, 100, 20], 5060)),
        route_protocol: Protocol::Tcp,
        tcp_port: 5060,
        tls_port: 5061,
        timers: Default::default(),
        session_timers: Some(Default::default()),
        timer_c: sip_server::TIMER_C,
        core: 0,
        signals: Default::default(),
        admission: Default::default(),
        calling: Default::default(),
    };
    let mut core = Core::new(config, Discard, now);
    // The same tags and branches every run, so a finding repeats.
    core.reseed(1);
    let mut media = FakeMedia {
        next: 0,
        live: Vec::new(),
    };
    let peers = [
        SocketAddr::from(([192, 0, 2, 10], 40_000)),
        SocketAddr::from(([198, 51, 100, 20], 5060)),
    ];
    let mut streams: [Vec<u8>; 2] = Default::default();
    let mut connections = [1u64, 2];
    let mut rest = data;
    while !rest.is_empty() {
        let end = rest
            .windows(3)
            .position(|w| w == b"\0\0\0")
            .unwrap_or(rest.len());
        let (chunk, after) = rest.split_at(end);
        rest = after.get(3..).unwrap_or_default();
        let Some((&head, bytes)) = chunk.split_first() else {
            continue;
        };
        advance(
            &mut core,
            &mut media,
            &mut now,
            Duration::from_secs(u64::from(head >> 1)),
        );
        let side = usize::from(head & 1);
        if bytes.is_empty() {
            core.transport_failed(Protocol::Tcp, peers[side], now, &mut media);
            continue;
        }
        streams[side].extend_from_slice(bytes);
        let flow = Flow {
            protocol: Protocol::Tcp,
            peer: peers[side],
            connection: connections[side],
        };
        let mut taken = 0;
        while taken < streams[side].len() {
            match core.receive_stream(&streams[side][taken..], flow, now, &mut media) {
                Taken::Bytes(count) => {
                    assert!(count > 0, "took nothing, so the stream would stall");
                    taken += count;
                    assert!(taken <= streams[side].len(), "took more than there was");
                }
                Taken::Incomplete => break,
                Taken::Close => {
                    taken = streams[side].len();
                    connections[side] += 2;
                }
            }
        }
        streams[side].drain(..taken);
    }
    advance(&mut core, &mut media, &mut now, Duration::from_secs(3_600));
    assert_eq!(
        core.held(),
        Holding::default(),
        "the core holds what it should not"
    );
    assert!(media.live.is_empty(), "relay endpoints left");
});
