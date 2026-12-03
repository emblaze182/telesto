//! RFC 4475's torture messages (`tests/rfc4475/`, unchanged from the RFC's
//! own archive in its Appendix A; Copyright (C) The Internet Society, 2006) through the core, each with what the RFC expects of
//! an element in our place: the UAS toward a caller. Where the RFC leaves a
//! choice, the comment says which we take.

use session::{Endpoint, Family, Media, MediaError};
use sip_server::{Config, Core, Flow, Protocol, Transport};
use srtp::MasterKey;
use std::net::SocketAddr;
use std::time::Instant;

#[derive(Default)]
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
            address: format!("192.0.2.1:{}", 30_000 + self.next * 2)
                .parse()
                .unwrap(),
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
        Ok(MasterKey::from_bytes(&[9; 30]))
    }
}

#[derive(Default)]
struct Capture(Vec<(String, SocketAddr)>);

impl Transport for Capture {
    fn send(&mut self, bytes: &[u8], to: Flow) {
        let to = to.peer;
        self.0
            .push((String::from_utf8_lossy(bytes).into_owned(), to));
    }
}

/// What the core must do with one message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    /// One response with this status to the sender, and nothing else.
    Reply(u16),
    /// A new call: `100 Trying` to the sender and our INVITE to the route.
    Call,
    /// Nothing at all.
    Nothing,
}

use Expect::*;

const CASES: &[(&str, Expect)] = &[
    // 3.1.1, valid messages.
    // A valid INVITE, but its branch lacks the RFC 3261 cookie and RFC 2543
    // matching is not built (A-6): refused, not ignored.
    ("wsinv", Reply(400)),
    ("intmeth", Reply(501)),
    ("esc01", Call),
    ("escnull", Reply(501)),
    ("esc02", Reply(501)),
    ("lwsdisp", Reply(200)),
    // Read whole now that 70 Via values are, but its top Via has no
    // branch at all (A-6), so it is refused, as `wsinv` is.
    ("longreq", Reply(400)),
    // The REGISTER is read, the trailing INVITE ignored; no registrar here.
    ("dblreq", Reply(501)),
    ("semiuri", Reply(200)),
    ("transports", Reply(200)),
    // A MESSAGE nobody takes.
    ("mpart01", Reply(501)),
    // Responses that match nothing of ours.
    ("unreason", Nothing),
    ("noreason", Nothing),
    // 3.1.2, invalid messages.
    ("badinv01", Reply(400)),
    ("clerr", Reply(400)),
    ("ncl", Reply(400)),
    ("scalar02", Reply(400)),
    ("scalarlg", Nothing),
    ("quotbal", Reply(400)),
    // A broken start line: not SIP to us, so no reply.
    ("ltgtruri", Nothing),
    ("lwsruri", Nothing),
    ("lwsstart", Nothing),
    ("trws", Nothing),
    // Liberal, as the RFC allows: the escaped headers are not passed on.
    ("escruri", Call),
    // Liberal: we do not read Date.
    ("baddate", Call),
    ("regbadct", Reply(501)),
    // Liberal: we do not read the To URI.
    ("badaspec", Reply(200)),
    ("baddn", Reply(400)),
    // Its Via is SIP/7.0 too, so no reply can be addressed.
    ("badvers", Nothing),
    ("mismatch01", Reply(400)),
    // 400, which the RFC also allows.
    ("mismatch02", Reply(400)),
    ("bigcode", Nothing),
    // 3.2.1: the cookie with nothing after it; taken as a branch.
    ("badbranch", Reply(200)),
    // 3.3, application-layer semantics.
    ("insuf", Reply(400)),
    ("unkscm", Reply(416)),
    ("novelsc", Reply(416)),
    ("unksm2", Reply(501)),
    ("bext01", Reply(420)),
    ("invut", Reply(415)),
    ("regaut01", Reply(501)),
    ("multi01", Reply(400)),
    ("mcl01", Reply(400)),
    ("bcast", Nothing),
    // At its last hop a request that ends here is handled.
    ("zeromf", Reply(200)),
    ("cparam01", Reply(501)),
    ("cparam02", Reply(501)),
    ("regescrt", Reply(501)),
    ("sdp01", Reply(406)),
    // 3.4.1: no branch at all (A-6).
    ("inv2543", Reply(400)),
];

fn sender() -> SocketAddr {
    "192.0.2.10:5060".parse().unwrap()
}

fn route() -> SocketAddr {
    "198.51.100.20:5060".parse().unwrap()
}

fn core() -> Core<Capture> {
    Core::new(
        Config {
            port: 5060,
            advertise_v4: Some("192.0.2.1".parse().unwrap()),
            advertise_v6: None,
            route: route(),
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
        },
        Capture::default(),
        Instant::now(),
    )
}

fn message(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/rfc4475/{name}.dat", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|_| panic!("no {path}"))
}

/// What the core did, against what was expected; `None` when it matches.
fn check(name: &str, expect: Expect) -> Option<String> {
    let bytes = message(name);
    let mut core = core();
    core.receive(&bytes, sender(), Instant::now(), &mut FakeMedia::default());
    let sent = std::mem::take(&mut core.transport().0);
    let lines: Vec<String> = sent
        .iter()
        .map(|(text, to)| format!("{} -> {to}", text.lines().next().unwrap_or("")))
        .collect();
    let fine = match expect {
        Nothing => sent.is_empty(),
        Call => {
            sent.len() == 2
                && sent[0].0.starts_with("SIP/2.0 100 ")
                && sent[0].1 == sender()
                && sent[1].0.starts_with("INVITE ")
                && sent[1].1 == route()
        }
        Reply(code) => {
            sent.len() == 1
                && sent[0].0.starts_with(&format!("SIP/2.0 {code} "))
                && sent[0].1 == sender()
                && answers(&bytes, &sent[0].0)
        }
    };
    if !fine && std::env::var("TORTURE_SHOW").is_ok() {
        for (text, _) in &sent {
            eprintln!("{name}:\n{text}\n---");
        }
    }
    (!fine).then(|| format!("{name}: expected {expect:?}, sent {lines:?}"))
}

/// A response that names the request: its Call-ID and its top Via's
/// branch, where the request had them, and a To tag if it had a To.
fn answers(request: &[u8], response: &str) -> bool {
    // Folded lines read as one (RFC 3261 7.3.1).
    let unfold = |text: &str| text.replace("\r\n ", " ").replace("\r\n\t", " ");
    let request = unfold(&String::from_utf8_lossy(request));
    let response = &unfold(response);
    let value = |text: &str, names: &[&str]| -> Option<String> {
        text.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            names
                .iter()
                .any(|n| name.trim().eq_ignore_ascii_case(n))
                .then(|| value.trim().to_string())
        })
    };
    let call_id = value(&request, &["Call-ID", "i"]);
    if call_id.is_some() && value(response, &["Call-ID", "i"]) != call_id {
        return false;
    }
    let branch = |text: &str| {
        let via = value(text, &["Via", "v"])?;
        let at = via.find("branch=")?;
        Some(via[at + 7..].split([';', ',', ' ']).next()?.to_string())
    };
    let tagged = value(&request, &["To", "t"]).is_none()
        || value(response, &["To", "t"]).is_some_and(|to| to.contains("tag"));
    branch(&request) == branch(response) && tagged
}

#[test]
fn every_torture_message_gets_what_rfc_4475_expects() {
    let on_disk = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/rfc4475"))
        .unwrap()
        .count();
    assert_eq!(
        on_disk,
        CASES.len(),
        "every message in the folder has a case"
    );
    let wrong: Vec<String> = CASES
        .iter()
        .filter_map(|&(name, expect)| check(name, expect))
        .collect();
    assert!(
        wrong.is_empty(),
        "{} of {}:\n{}",
        wrong.len(),
        CASES.len(),
        wrong.join("\n")
    );
}
