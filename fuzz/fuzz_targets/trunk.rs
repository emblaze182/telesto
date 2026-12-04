//! A trunk's registration, given any answers from its registrar: each
//! answer takes the headers that match our last REGISTER, then whatever
//! the input holds, so challenges, Contact, Expires, Min-Expires and
//! Retry-After are the fuzzer's. The core must not panic, every REGISTER
//! it sends must parse, and once the trunk is gone and time has passed it
//! must hold nothing. The digest reader also takes each answer whole as a
//! challenge, and answers what it reads.
//!
//! The input is cut into answers at each `\0\0\0`; the first byte of each
//! picks its status, and how many seconds pass before it (0 to 31).
#![no_main]

use libfuzzer_sys::fuzz_target;
use session::{Endpoint, Family, Media, MediaError};
use sip_message::{parse_datagram, Limits};
use sip_server::{Config, Core, Flow, Holding, Protocol, Transport};
use srtp::MasterKey;
use std::sync::Arc;
use std::time::{Duration, Instant};

struct NoMedia;

impl Media for NoMedia {
    fn pick_core(&mut self) -> usize {
        0
    }
    fn add(&mut self, _: usize, _: Family) -> Result<Endpoint, MediaError> {
        Err(MediaError::Overload)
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
    fn remove(&mut self, _: u64) {}
    fn new_key(&mut self) -> Result<MasterKey, MediaError> {
        Ok(MasterKey::from_bytes(&[7; 30]))
    }
}

/// Keeps the last REGISTER sent.
#[derive(Default)]
struct LastRegister(Option<Vec<u8>>);

impl Transport for LastRegister {
    fn send(&mut self, bytes: &[u8], _: Flow) {
        if bytes.starts_with(b"REGISTER ") {
            assert!(
                parse_datagram(bytes, &Limits::default()).is_ok(),
                "{}",
                String::from_utf8_lossy(bytes)
            );
            self.0 = Some(bytes.to_vec());
        }
    }
}

const STATUSES: [&str; 8] = [
    "200 OK",
    "401 Unauthorized",
    "407 Proxy Authentication Required",
    "423 Interval Too Brief",
    "503 Service Unavailable",
    "403 Forbidden",
    "408 Request Timeout",
    "100 Trying",
];

/// The lines of `request` named, as a response copies them.
fn copied(request: &str) -> String {
    let mut lines = String::new();
    for line in request.split("\r\n") {
        let name = line.split(':').next().unwrap_or("");
        if ["Via", "From", "To", "Call-ID", "CSeq"]
            .iter()
            .any(|each| name.eq_ignore_ascii_case(each))
        {
            lines.push_str(line);
            if name.eq_ignore_ascii_case("To") {
                lines.push_str(";tag=r");
            }
            lines.push_str("\r\n");
        }
    }
    lines
}

fn advance(core: &mut Core<LastRegister>, now: &mut Instant, by: Duration) {
    let end = *now + by;
    while let Some(due) = core.next_timer().filter(|due| *due <= end) {
        *now = due.max(*now);
        core.timers(*now, &mut NoMedia);
    }
    *now = end;
}

fuzz_target!(|data: &[u8]| {
    let mut now = Instant::now();
    let config = Config {
        port: 5060,
        advertise_v4: Some("192.0.2.1".parse().unwrap()),
        advertise_v6: None,
        route: "192.0.2.99:5060".parse().unwrap(),
        route_protocol: Protocol::Udp,
        tcp_port: 5060,
        tls_port: 5061,
        timers: Default::default(),
        session_timers: None,
        timer_c: sip_server::TIMER_C,
        core: 0,
        signals: Default::default(),
        admission: Default::default(),
        calling: Default::default(),
    };
    let mut core = Core::new(config, LastRegister::default(), now);
    core.reseed(1);
    let trunks = sip_server::trunks::read(
        r#"return { { name = "carrier", registrar = "sip:198.51.100.7", user = "5550100",
             password = "s3cret", expires = 600 } }"#,
        "trunks.lua",
        1,
    )
    .unwrap();
    core.set_trunks(Arc::new(trunks), now, &mut NoMedia);
    let registrar = "198.51.100.7:5060".parse().unwrap();
    let mut rest = data;
    while !rest.is_empty() {
        let end = rest
            .windows(3)
            .position(|window| window == b"\0\0\0")
            .unwrap_or(rest.len());
        let (answer, after) = rest.split_at(end);
        rest = after.get(3..).unwrap_or_default();
        let Some((&first, extra)) = answer.split_first() else {
            continue;
        };
        if let Some(challenge) = sip_digest::Challenge::read(answer) {
            for choice in sip_digest::choose(
                std::slice::from_ref(&challenge),
                &sip_digest::Policy::default(),
            ) {
                let _ = sip_digest::answer(
                    &choice,
                    &sip_digest::Credentials {
                        user: "u",
                        password: "p",
                    },
                    &sip_digest::Request {
                        method: "REGISTER",
                        uri: "sip:x",
                        body: extra,
                    },
                    "c",
                );
            }
        }
        advance(&mut core, &mut now, Duration::from_secs(u64::from(first >> 3)));
        let Some(request) = core.transport().0.clone() else {
            continue;
        };
        let request = String::from_utf8_lossy(&request).into_owned();
        let mut response = format!(
            "SIP/2.0 {}\r\n{}",
            STATUSES[usize::from(first & 7)],
            copied(&request)
        )
        .into_bytes();
        response.extend_from_slice(extra);
        response.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
        core.receive(&response, registrar, now, &mut NoMedia);
    }
    core.set_trunks(Arc::default(), now, &mut NoMedia);
    advance(&mut core, &mut now, Duration::from_secs(4 * 3_600));
    assert_eq!(core.registering(), 0);
    assert_eq!(core.held(), Holding::default());
});
