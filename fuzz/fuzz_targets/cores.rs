//! Three signaling cores of one node given datagrams from both sides of
//! calls, then an hour: no core may panic, and none may hold
//! anything at the end.
//!
//! The input is cut into datagrams at each `\0\0\0`, as for `core`, so its
//! seeds serve here too. The first byte of each says where it comes from
//! (bit 0: even the caller, odd the callee), whether what the cores handed
//! each other so far waits (bit 1) or is delivered now, newest first, and
//! above that how many seconds pass before it (0 to 63). The caller's
//! datagrams reach core 0 and the callee's core 1, as the kernel picks by
//! source address; the Call-ID hash gives core 2 calls too.
#![no_main]

use libfuzzer_sys::fuzz_target;
use session::{Endpoint, Family, Media, MediaError};
use sip_server::{Config, Core, Flow, Forward, Holding, Protocol, Steering, Transport};
use srtp::MasterKey;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const CORES: u8 = 3;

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

struct Node {
    cores: Vec<Core<Discard>>,
    media: FakeMedia,
    now: Instant,
    /// Messages on their way between cores.
    handed: Vec<(u8, Forward)>,
}

impl Node {
    fn collect(&mut self) {
        for core in &mut self.cores {
            self.handed.extend(core.forwarded());
        }
    }

    /// Delivers what is on its way, newest first; what that hands on
    /// again is delivered too.
    fn deliver(&mut self) {
        while let Some((owner, forward)) = self.handed.pop() {
            let core = &mut self.cores[usize::from(owner)];
            core.receive_forwarded(&forward, self.now, &mut self.media);
            self.collect();
        }
    }

    fn advance(&mut self, by: Duration) {
        let end = self.now + by;
        loop {
            let due = self
                .cores
                .iter()
                .filter_map(|core| core.next_timer())
                .min()
                .filter(|due| *due <= end);
            let Some(due) = due else {
                break;
            };
            self.now = due.max(self.now);
            for core in &mut self.cores {
                core.timers(self.now, &mut self.media);
            }
            self.collect();
        }
        self.now = end;
    }
}

fuzz_target!(|data: &[u8]| {
    let now = Instant::now();
    let steering = Steering::seeded(CORES, 1);
    let cores = (0..CORES)
        .map(|number| {
            let config = Config {
                port: 5060,
                advertise_v4: Some("192.0.2.1".parse().unwrap()),
                advertise_v6: None,
                route: SocketAddr::from(([198, 51, 100, 20], 5060)),
                route_protocol: Protocol::Udp,
                tcp_port: 5060,
                tls_port: 5061,
                timers: Default::default(),
                session_timers: Some(Default::default()),
                timer_c: sip_server::TIMER_C,
                core: number,
                signals: Default::default(),
                admission: Default::default(),
                calling: Default::default(),
            };
            let mut core = Core::new(config, Discard, now);
            // The same tags and branches every run, so a finding repeats.
            core.reseed(1 + u64::from(number));
            core.steer(steering.clone());
            core
        })
        .collect();
    let mut node = Node {
        cores,
        media: FakeMedia {
            next: 0,
            live: Vec::new(),
        },
        now,
        handed: Vec::new(),
    };
    let mut rest = data;
    while !rest.is_empty() {
        let end = rest
            .windows(3)
            .position(|w| w == b"\0\0\0")
            .unwrap_or(rest.len());
        let (chunk, after) = rest.split_at(end);
        rest = after.get(3..).unwrap_or_default();
        let Some((&head, datagram)) = chunk.split_first() else {
            continue;
        };
        if head & 2 == 0 {
            node.deliver();
        }
        node.advance(Duration::from_secs(u64::from(head >> 2)));
        let (from, core) = if head & 1 == 0 {
            (SocketAddr::from(([192, 0, 2, 10], 5060)), 0)
        } else {
            (SocketAddr::from(([198, 51, 100, 20], 5060)), 1)
        };
        let now = node.now;
        node.cores[core].receive(datagram, from, now, &mut node.media);
        node.collect();
    }
    node.deliver();
    node.advance(Duration::from_secs(3_600));
    node.deliver();
    for (number, core) in node.cores.iter().enumerate() {
        assert_eq!(
            core.held(),
            Holding::default(),
            "core {number} holds what it should not"
        );
    }
    assert!(node.media.live.is_empty(), "relay endpoints left");
});
