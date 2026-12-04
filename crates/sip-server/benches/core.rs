//! Signaling cost per call through the whole stack on one core: parsing,
//! transactions, dialogs, SDP, the call and response building. The media
//! side does nothing, and the transport only keeps the last datagram.
//!
//! Run with `cargo bench -p sip-server`.

use criterion::{black_box, Criterion};
use session::{Endpoint, Family, Media, MediaError};
use sip_server::{Config, Core, Flow, Protocol, Transport};
use srtp::{MasterKey, Suite};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

struct NoMedia(u64);

impl Media for NoMedia {
    fn pick_core(&mut self) -> usize {
        0
    }
    fn add(&mut self, _: usize, _: Family) -> Result<Endpoint, MediaError> {
        self.0 += 1;
        Ok(Endpoint {
            id: self.0,
            address: "192.0.2.1:30000".parse().unwrap(),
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

/// Keeps every datagram sent since the last `take`.
#[derive(Default)]
struct Capture(Vec<Vec<u8>>);

impl Transport for Capture {
    fn send(&mut self, bytes: &[u8], _: Flow) {
        self.0.push(bytes.to_vec());
    }
}

const CALLER: &str = "192.0.2.10:5060";
const CALLEE: &str = "198.51.100.20:5060";

fn header<'a>(text: &'a str, name: &str) -> &'a str {
    text.lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
        })
        .unwrap()
}

fn response(request: &str, status: &str, tag: &str, body: &str) -> String {
    let mut text = format!("SIP/2.0 {status}\r\n");
    for name in ["Via", "From", "Call-ID", "CSeq"] {
        text.push_str(&format!("{name}: {}\r\n", header(request, name)));
    }
    let to = header(request, "To");
    if to.contains("tag=") {
        text.push_str(&format!("To: {to}\r\n"));
    } else {
        text.push_str(&format!("To: {to};tag={tag}\r\n"));
    }
    text.push_str(&format!("Contact: <sip:b@{CALLEE}>\r\n"));
    if !body.is_empty() {
        text.push_str("Content-Type: application/sdp\r\n");
    }
    text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    text
}

const SDP: &str = "v=0\r\no=p 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n\
m=audio 40000 RTP/AVP 111 0 101\r\na=rtpmap:111 opus/48000/2\r\n\
a=rtpmap:101 telephone-event/48000\r\na=rtcp-mux\r\n";

/// One call: INVITE in, INVITE out, 180, 200 and ACK each way, BYE each way.
fn call(core: &mut Core<Capture>, media: &mut NoMedia, number: u64, now: Instant) {
    let bye = answer(core, media, number, now);
    hang_up(core, media, &bye, now);
}

/// A call up to both ACKs. Returns the caller's BYE for later.
fn answer(core: &mut Core<Capture>, media: &mut NoMedia, number: u64, now: Instant) -> String {
    let caller: SocketAddr = CALLER.parse().unwrap();
    let callee: SocketAddr = CALLEE.parse().unwrap();
    let invite = format!(
        "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKa{number}\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a{number}\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: c{number}@test\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{CALLER}>\r\n\
Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{SDP}",
        SDP.len()
    );
    core.receive(invite.as_bytes(), caller, now, media);
    let sent = std::mem::take(&mut core.transport().0);
    let ours = String::from_utf8(sent.last().unwrap().clone()).unwrap();
    core.receive(
        response(&ours, "180 Ringing", "b", "").as_bytes(),
        callee,
        now,
        media,
    );
    core.receive(
        response(&ours, "200 OK", "b", SDP).as_bytes(),
        callee,
        now,
        media,
    );
    let sent = std::mem::take(&mut core.transport().0);
    let ok = sent
        .iter()
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        .find(|text| text.starts_with("SIP/2.0 200"))
        .unwrap();
    let to = header(&ok, "To").to_owned();
    let ack = format!(
        "ACK sip:telesto@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKk{number}\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a{number}\r\nTo: {to}\r\n\
Call-ID: c{number}@test\r\nCSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n"
    );
    core.receive(ack.as_bytes(), caller, now, media);
    core.transport().0.clear();
    ack.replace("ACK sip", "BYE sip")
        .replace("1 ACK", "2 BYE")
        .replace("bKk", "bKy")
}

fn hang_up(core: &mut Core<Capture>, media: &mut NoMedia, bye: &str, now: Instant) {
    let caller: SocketAddr = CALLER.parse().unwrap();
    let callee: SocketAddr = CALLEE.parse().unwrap();
    core.receive(bye.as_bytes(), caller, now, media);
    let sent = std::mem::take(&mut core.transport().0);
    let ours = sent
        .iter()
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        .find(|text| text.starts_with("BYE "))
        .unwrap();
    core.receive(
        response(&ours, "200 OK", "b", "").as_bytes(),
        callee,
        now,
        media,
    );
    core.transport().0.clear();
}

fn main() {
    let mut criterion = Criterion::default()
        .measurement_time(Duration::from_secs(5))
        .warm_up_time(Duration::from_secs(1))
        .configure_from_args();
    let start = Instant::now();
    let mut core = Core::new(
        Config {
            port: 5060,
            advertise_v4: Some("192.0.2.1".parse().unwrap()),
            advertise_v6: None,
            route: CALLEE.parse().unwrap(),
            route_protocol: Protocol::Udp,
            tcp_port: 5060,
            tls_port: 5061,
            timers: Default::default(),
            session_timers: Some(Default::default()),
            timer_c: sip_server::TIMER_C,
            core: 0,
            signals: Default::default(),
            admission: Default::default(),
            calling: Default::default(),
        },
        Capture::default(),
        start,
    );
    let mut media = NoMedia(0);
    let mut number = 0u64;
    criterion.bench_function("core/call", |bencher| {
        bencher.iter(|| {
            number += 1;
            // Time moves on, so old transaction and dialog timers fire and
            // their state is released, as in a real run.
            let now = start + Duration::from_millis(number);
            core.timers(now, &mut media);
            call(&mut core, &mut media, number, now);
            black_box(core.calls());
        })
    });
    assert_eq!(core.calls(), 0, "every call ended");

    // The same with 10,000 other calls up, as a busy core has.
    let mut busy = Core::new(
        Config {
            port: 5060,
            advertise_v4: Some("192.0.2.1".parse().unwrap()),
            advertise_v6: None,
            route: CALLEE.parse().unwrap(),
            route_protocol: Protocol::Udp,
            tcp_port: 5060,
            tls_port: 5061,
            timers: Default::default(),
            session_timers: Some(Default::default()),
            timer_c: sip_server::TIMER_C,
            core: 0,
            signals: Default::default(),
            admission: Default::default(),
            calling: Default::default(),
        },
        Capture::default(),
        start,
    );
    for held in 0..10_000u64 {
        answer(&mut busy, &mut media, 1_000_000 + held, start);
    }
    let mut late = 0u64;
    criterion.bench_function("core/call_with_10k_up", |bencher| {
        bencher.iter(|| {
            late += 1;
            // Time moves on as in the first case, so finished state is
            // released; the held calls' refreshes come only after 900 s.
            let now = start + Duration::from_millis(late);
            busy.timers(now, &mut media);
            call(&mut busy, &mut media, 2_000_000 + late, now);
            black_box(busy.calls());
        })
    });
    assert_eq!(busy.calls(), 10_000);

    // The phones' own work in `call`, on messages from one real call: what
    // `core/call` measures beyond the core.
    number += 1;
    let now = start + Duration::from_millis(number);
    core.timers(now, &mut media);
    let caller: SocketAddr = CALLER.parse().unwrap();
    let invite = format!(
        "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKa{number}\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a{number}\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: c{number}@test\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{CALLER}>\r\n\
Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{SDP}",
        SDP.len()
    );
    core.receive(invite.as_bytes(), caller, now, &mut media);
    let ours = String::from_utf8(core.transport().0.last().unwrap().clone()).unwrap();
    criterion.bench_function("peer/only", |bencher| {
        bencher.iter(|| {
            let invite = format!(
                "INVITE sip:4100@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKa{number}\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a{number}\r\nTo: <sip:4100@192.0.2.1>\r\n\
Call-ID: c{number}@test\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{CALLER}>\r\n\
Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{SDP}",
                SDP.len()
            );
            let copy = String::from_utf8(ours.as_bytes().to_vec()).unwrap();
            let ringing = response(&copy, "180 Ringing", "b", "");
            let ok = response(&copy, "200 OK", "b", SDP);
            let to = header(&ok, "To").to_owned();
            let ack = format!(
                "ACK sip:telesto@192.0.2.1 SIP/2.0\r\nVia: SIP/2.0/UDP {CALLER};branch=z9hG4bKk{number}\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.10>;tag=a{number}\r\nTo: {to}\r\n\
Call-ID: c{number}@test\r\nCSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n"
            );
            let bye = ack.replace("ACK sip", "BYE sip").replace("1 ACK", "2 BYE").replace("bKk", "bKy");
            let bye_ok = response(&copy, "200 OK", "b", "");
            black_box((invite, ringing, ok, ack, bye, bye_ok));
        })
    });
    // A trunk's refresh, as it comes every 48 minutes for an hour's
    // registration: REGISTER, the registrar's challenge, REGISTER with
    // its digest answer, and the 200. The registrar's two responses are
    // built in the loop, as the phones' messages are in `core/call`.
    let mut trunked = Core::new(
        Config {
            port: 5060,
            advertise_v4: Some("192.0.2.1".parse().unwrap()),
            advertise_v6: None,
            route: CALLEE.parse().unwrap(),
            route_protocol: Protocol::Udp,
            tcp_port: 5060,
            tls_port: 5061,
            timers: Default::default(),
            session_timers: Some(Default::default()),
            timer_c: sip_server::TIMER_C,
            core: 0,
            signals: Default::default(),
            admission: Default::default(),
            calling: Default::default(),
        },
        Capture::default(),
        start,
    );
    let trunks = sip_server::trunks::read(
        r#"return { { name = "carrier", registrar = "sip:198.51.100.7", user = "5550100",
             domain = "carrier.example", password = "s3cret" } }"#,
        "trunks.lua",
        1,
    )
    .unwrap();
    let registrar: SocketAddr = "198.51.100.7:5060".parse().unwrap();
    let cycle = |core: &mut Core<Capture>, at: Instant, media: &mut NoMedia| {
        let register = String::from_utf8(core.transport().0.pop().unwrap()).unwrap();
        let challenged = response(&register, "401 Unauthorized", "r", "").replacen(
            "Content-Length",
            "WWW-Authenticate: Digest realm=\"carrier.example\", \
nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", qop=\"auth\", algorithm=MD5\r\n\
Content-Length",
            1,
        );
        core.receive(challenged.as_bytes(), registrar, at, media);
        let answered = String::from_utf8(core.transport().0.pop().unwrap()).unwrap();
        let ok = response(&answered, "200 OK", "r", "").replacen(
            "Content-Length",
            "Expires: 3600\r\nContent-Length",
            1,
        );
        core.receive(ok.as_bytes(), registrar, at, media);
        core.transport().0.clear();
    };
    let mut at = start;
    trunked.set_trunks(std::sync::Arc::new(trunks), at, &mut media);
    cycle(&mut trunked, at, &mut media);
    criterion.bench_function("core/register", |bencher| {
        bencher.iter(|| {
            // The refresh is due: the timer sends it.
            at += Duration::from_secs(2_880);
            trunked.timers(at, &mut media);
            cycle(&mut trunked, at, &mut media);
            black_box(trunked.registering());
        })
    });
    assert_eq!(trunked.registering(), 1);

    criterion.final_summary();
}
