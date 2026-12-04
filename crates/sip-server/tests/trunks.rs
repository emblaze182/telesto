//! Registering to trunks, in process: the trunks file, REGISTER and its
//! digest answer, refreshes, backoff, a registrar by name, the drain, a
//! changed file, and one core per trunk.

use session::{Endpoint, Family, Media, MediaError};
use sip_dns::{Data, Key, Limits, Name, Outcome};
use sip_server::names::Names;
use sip_server::trunks::{self, Trunks};
use sip_server::{Calling, Config, Core, Expect, Flow, Protocol, Steering, Transport};
use srtp::{MasterKey, Suite};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Default)]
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
        Ok(MasterKey::from_bytes(&[9; 30]))
    }
}

/// What the core sent, with what a message over TLS expected of the
/// certificate.
#[derive(Default)]
struct Capture(Vec<(String, Flow, Option<Expect>)>);

impl Transport for Capture {
    fn send(&mut self, bytes: &[u8], to: Flow) {
        self.0
            .push((String::from_utf8_lossy(bytes).into_owned(), to, None));
    }

    fn send_checked(&mut self, bytes: &[u8], to: Flow, expect: &Expect) {
        self.0.push((
            String::from_utf8_lossy(bytes).into_owned(),
            to,
            Some(expect.clone()),
        ));
    }
}

const REGISTRAR: &str = "198.51.100.7:5060";

fn registrar() -> SocketAddr {
    REGISTRAR.parse().unwrap()
}

fn header<'a>(text: &'a str, name: &'a str) -> &'a str {
    headers(text, name)
        .next()
        .unwrap_or_else(|| panic!("no {name} in\n{text}"))
}

fn headers<'a>(text: &'a str, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    text.split("\r\n\r\n")
        .next()
        .unwrap()
        .lines()
        .filter_map(move |line| {
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
        })
}

/// The trunks of `text`, as the node reads its file.
fn read(text: &str) -> Trunks {
    trunks::read(text, "trunks.lua", trunks::MOST_TRUNKS).unwrap()
}

const CARRIER: &str = r#"return {
  { name = "carrier", registrar = "sip:198.51.100.7", user = "5550100",
    domain = "carrier.example", password = "s3cret", expires = 600 },
}"#;

struct Node {
    core: Core<Capture>,
    media: NoMedia,
    names: Names,
    now: Instant,
}

impl Node {
    fn new() -> Self {
        Self::core(0, None)
    }

    /// Core `core`, beside others as `steering` says.
    fn core(core: u8, steering: Option<Steering>) -> Self {
        let now = Instant::now();
        let names = Names::detached(Limits::default(), true);
        let mut node = Self {
            core: Core::new(
                Config {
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
                    core,
                    signals: Default::default(),
                    admission: Default::default(),
                    calling: Calling {
                        names: Some(names.clone()),
                        ..Calling::default()
                    },
                },
                Capture::default(),
                now,
            ),
            media: NoMedia,
            names,
            now,
        };
        if let Some(steering) = steering {
            node.core.steer(steering);
        }
        node
    }

    fn trunks(&mut self, text: &str) {
        self.core
            .set_trunks(Arc::new(read(text)), self.now, &mut self.media);
    }

    fn sent(&mut self) -> Vec<(String, Flow, Option<Expect>)> {
        std::mem::take(&mut self.core.transport().0)
    }

    /// The one REGISTER sent since the last look, and where it went.
    fn register(&mut self) -> (String, Flow) {
        let sent = self.sent();
        let registers: Vec<_> = sent
            .into_iter()
            .filter(|(text, ..)| text.starts_with("REGISTER "))
            .collect();
        assert_eq!(registers.len(), 1, "one REGISTER: {registers:#?}");
        let (text, flow, _) = registers.into_iter().next().unwrap();
        (text, flow)
    }

    fn nothing_sent(&mut self) {
        let sent = self.sent();
        assert!(sent.is_empty(), "sent: {sent:#?}");
    }

    /// The registrar answers `request` with `status` and `extra` header
    /// lines.
    fn answer(&mut self, request: &str, status: &str, extra: &str) {
        let mut text = format!("SIP/2.0 {status}\r\n");
        for name in ["Via", "From", "Call-ID", "CSeq"] {
            text.push_str(&format!("{name}: {}\r\n", header(request, name)));
        }
        text.push_str(&format!("To: {};tag=reg1\r\n", header(request, "To")));
        text.push_str(extra);
        text.push_str("Content-Length: 0\r\n\r\n");
        self.core
            .receive(text.as_bytes(), registrar(), self.now, &mut self.media);
    }

    /// Time passes, every timer due on the way firing at its time.
    fn advance(&mut self, by: Duration) {
        let end = self.now + by;
        while let Some(due) = self.core.next_timer().filter(|due| *due <= end) {
            self.now = due.max(self.now);
            self.core.timers(self.now, &mut self.media);
        }
        self.now = end;
        self.core.timers(self.now, &mut self.media);
    }

    /// Time passes until a REGISTER goes, `within` at most: when, and it.
    fn next_register(&mut self, within: Duration) -> (Duration, String, Flow) {
        let start = self.now;
        let end = start + within;
        loop {
            let due = self
                .core
                .next_timer()
                .filter(|due| *due <= end)
                .unwrap_or_else(|| panic!("no REGISTER within {within:?}"));
            self.now = due.max(self.now);
            self.core.timers(self.now, &mut self.media);
            let sent = self.sent();
            if let Some((text, flow, _)) = sent
                .into_iter()
                .find(|(text, ..)| text.starts_with("REGISTER "))
            {
                return (self.now - start, text, flow);
            }
        }
    }
}

const CHALLENGE: &str = "WWW-Authenticate: Digest realm=\"carrier.example\", \
nonce=\"n1\", qop=\"auth\", algorithm=MD5, opaque=\"op\"\r\n";

/// The `name` parameter of an Authorization value, unquoted.
fn param<'a>(value: &'a str, name: &str) -> &'a str {
    let start = value
        .find(&format!(" {name}="))
        .unwrap_or_else(|| panic!("no {name} in {value}"))
        + name.len()
        + 2;
    let rest = &value[start..];
    match rest.strip_prefix('"') {
        Some(quoted) => &quoted[..quoted.find('"').unwrap()],
        None => &rest[..rest.find(',').unwrap_or(rest.len())],
    }
}

/// What Authorization must say to `challenge` for a REGISTER to `uri`,
/// with the client nonce the core chose.
fn expected_answer(challenge: &str, uri: &str, user: &str, password: &str, sent: &str) -> String {
    let challenge = sip_digest::Challenge::read(challenge.as_bytes()).unwrap();
    let chosen = sip_digest::choose(
        std::slice::from_ref(&challenge),
        &sip_digest::Policy::default(),
    );
    sip_digest::answer(
        &chosen[0],
        &sip_digest::Credentials { user, password },
        &sip_digest::Request {
            method: "REGISTER",
            uri,
            body: b"",
        },
        param(sent, "cnonce"),
    )
}

/// A trunk registers from the SIP port as RFC 3261 10.2 says, answers
/// the registrar's challenge with the trunk's credentials, and refreshes
/// before the expiry the 200 gave, with the same Call-ID and a higher
/// CSeq each time.
#[test]
fn a_trunk_registers_with_digest_and_refreshes_before_its_expiry() {
    let mut node = Node::new();
    node.trunks(CARRIER);
    let (first, to) = node.register();
    assert_eq!(to, Flow::udp(registrar()));
    assert!(
        first.starts_with("REGISTER sip:198.51.100.7 SIP/2.0\r\n"),
        "{first}"
    );
    let via = header(&first, "Via");
    assert!(
        via.starts_with("SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK"),
        "{via}"
    );
    assert!(via.ends_with(";rport"), "{via}");
    let from = header(&first, "From");
    assert!(
        from.starts_with("<sip:5550100@carrier.example>;tag="),
        "{from}"
    );
    assert_eq!(header(&first, "To"), "<sip:5550100@carrier.example>");
    assert_eq!(header(&first, "Contact"), "<sip:5550100@192.0.2.1:5060>");
    assert_eq!(header(&first, "Expires"), "600");
    assert_eq!(header(&first, "CSeq"), "1 REGISTER");
    assert_eq!(header(&first, "Max-Forwards"), "70");
    assert!(headers(&first, "Authorization").next().is_none());
    let call_id = header(&first, "Call-ID").to_string();

    node.answer(&first, "401 Unauthorized", CHALLENGE);
    let (second, _) = node.register();
    assert_eq!(header(&second, "Call-ID"), call_id);
    assert_eq!(header(&second, "From"), from);
    assert_eq!(header(&second, "CSeq"), "2 REGISTER");
    assert_ne!(header(&second, "Via"), via, "a new branch");
    let authorization = header(&second, "Authorization");
    let challenge = CHALLENGE.split_once(": ").unwrap().1.trim_end();
    assert_eq!(
        authorization,
        expected_answer(
            challenge,
            "sip:198.51.100.7",
            "5550100",
            "s3cret",
            authorization
        )
    );
    assert_eq!(param(authorization, "uri"), "sip:198.51.100.7");
    assert_eq!(param(authorization, "opaque"), "op");

    // The registrar grants 120 s: the refresh goes with time to spare
    // for a REGISTER that has to be resent (Timer F, 32 s).
    node.answer(
        &second,
        "200 OK",
        "Contact: <sip:5550100@192.0.2.1:5060>;expires=120\r\n",
    );
    node.nothing_sent();
    let (after, third, _) = node.next_register(Duration::from_secs(120));
    assert_eq!(after, Duration::from_secs(87), "120 s less 33");
    assert_eq!(header(&third, "Call-ID"), call_id);
    assert_eq!(header(&third, "CSeq"), "3 REGISTER");
    assert!(
        headers(&third, "Authorization").next().is_none(),
        "a fresh challenge each time"
    );
    node.answer(&third, "401 Unauthorized", CHALLENGE);
    let (fourth, _) = node.register();
    assert_eq!(header(&fourth, "CSeq"), "4 REGISTER");
    // No Contact of ours in the 200: its Expires header counts.
    node.answer(&fourth, "200 OK", "Expires: 3600\r\n");
    let (after, ..) = node.next_register(Duration::from_secs(3600));
    assert_eq!(after, Duration::from_secs(2880), "four fifths of 3600 s");
}

/// A proxy and the registrar may both challenge: each answer stays on
/// the REGISTER once given, and each kind is answered once.
#[test]
fn a_proxy_challenge_and_the_registrars_are_both_answered() {
    let mut node = Node::new();
    node.trunks(CARRIER);
    let (first, _) = node.register();
    node.answer(
        &first,
        "407 Proxy Authentication Required",
        "Proxy-Authenticate: Digest realm=\"proxy.example\", nonce=\"p1\", qop=\"auth\"\r\n",
    );
    let (second, _) = node.register();
    let proxy = header(&second, "Proxy-Authorization").to_string();
    assert_eq!(param(&proxy, "realm"), "proxy.example");
    assert!(headers(&second, "Authorization").next().is_none());
    node.answer(&second, "401 Unauthorized", CHALLENGE);
    let (third, _) = node.register();
    assert_eq!(header(&third, "Proxy-Authorization"), proxy);
    assert_eq!(
        param(header(&third, "Authorization"), "realm"),
        "carrier.example"
    );
    node.answer(&third, "200 OK", "Expires: 600\r\n");
    node.nothing_sent();
}

/// Credentials the registrar refused are not sent again at once: the
/// trunk is tried again later. A stale nonce is answered again, as the
/// credentials were right.
#[test]
fn refused_credentials_wait_for_the_next_try_and_a_stale_nonce_is_answered() {
    let mut node = Node::new();
    node.trunks(CARRIER);
    let (first, _) = node.register();
    node.answer(&first, "401 Unauthorized", CHALLENGE);
    let (second, _) = node.register();
    node.answer(
        &second,
        "401 Unauthorized",
        "WWW-Authenticate: Digest realm=\"carrier.example\", nonce=\"n2\", stale=true, qop=\"auth\"\r\n",
    );
    let (third, _) = node.register();
    assert_eq!(param(header(&third, "Authorization"), "nonce"), "n2");
    node.answer(&third, "401 Unauthorized", CHALLENGE);
    node.nothing_sent();
    let (after, again, _) = node.next_register(Duration::from_secs(31));
    assert!(
        after >= Duration::from_secs(15) && after <= Duration::from_secs(30),
        "{after:?}"
    );
    assert!(headers(&again, "Authorization").next().is_none());
}

/// What the trunk's file allows decides which challenges are answered:
/// the algorithms, the qop, the realm and the methods.
#[test]
fn the_trunks_policy_decides_what_is_answered() {
    let cases = [
        // Only SHA-256, and the registrar offers MD5.
        (r#"algorithms = { "SHA-256" }"#, CHALLENGE, false),
        // Only auth-int, and the registrar offers auth.
        (r#"qop = { "auth-int" }"#, CHALLENGE, false),
        // Another realm.
        (r#"realm = "other.example""#, CHALLENGE, false),
        // No challenge to REGISTER is answered.
        (r#"answer = { "INVITE" }"#, CHALLENGE, false),
        (r#"answer = {}"#, CHALLENGE, false),
        // The realm and method named.
        (
            r#"realm = "carrier.example", answer = { "REGISTER" }"#,
            CHALLENGE,
            true,
        ),
        // A challenge with no qop, with "none" allowed, and without.
        (
            r#"qop = { "auth", "none" }"#,
            "WWW-Authenticate: Digest realm=\"carrier.example\", nonce=\"n1\"\r\n",
            true,
        ),
        (
            r#"qop = { "auth" }"#,
            "WWW-Authenticate: Digest realm=\"carrier.example\", nonce=\"n1\"\r\n",
            false,
        ),
    ];
    for (setting, challenge, answered) in cases {
        let mut node = Node::new();
        node.trunks(&format!(
            "return {{ {{ name = \"carrier\", registrar = \"sip:198.51.100.7\", user = \"5550100\", \
password = \"s3cret\", {setting} }} }}"
        ));
        let (first, _) = node.register();
        node.answer(&first, "401 Unauthorized", challenge);
        let sent = node.sent();
        assert_eq!(!sent.is_empty(), answered, "{setting}: {sent:#?}");
    }

    // Of two challenges, the algorithm the trunk prefers.
    let mut node = Node::new();
    node.trunks(
        r#"return { { name = "carrier", registrar = "sip:198.51.100.7", user = "5550100",
          password = "s3cret", algorithms = { "SHA-256", "MD5" } } }"#,
    );
    let (first, _) = node.register();
    node.answer(
        &first,
        "401 Unauthorized",
        &format!(
            "{CHALLENGE}WWW-Authenticate: Digest realm=\"carrier.example\", nonce=\"n9\", \
qop=\"auth\", algorithm=SHA-256\r\n"
        ),
    );
    let (second, _) = node.register();
    let authorization = header(&second, "Authorization");
    assert_eq!(param(authorization, "algorithm"), "SHA-256");
    assert_eq!(param(authorization, "nonce"), "n9");
}

/// A refused or unanswered REGISTER is tried again later, each time
/// about twice as long after, at most half an hour (RFC 5626 4.5).
#[test]
fn a_failed_registration_backs_off() {
    let mut node = Node::new();
    node.trunks(CARRIER);
    let (first, _) = node.register();
    node.answer(&first, "403 Forbidden", "");
    node.nothing_sent();
    let (after, second, _) = node.next_register(Duration::from_secs(31));
    assert!(after >= Duration::from_secs(15), "{after:?}");
    node.answer(&second, "404 Not Found", "");
    let (after, third, _) = node.next_register(Duration::from_secs(61));
    assert!(after >= Duration::from_secs(30), "{after:?}");
    // No answer at all: Timer F, then the wait.
    let started = node.now;
    let (_, fourth, _) = node.next_register(Duration::from_secs(32 + 121));
    assert_eq!(header(&fourth, "CSeq"), header(&third, "CSeq"), "resent");
    let mut last = fourth;
    loop {
        let (_, next, _) = node.next_register(Duration::from_secs(32 + 121));
        if header(&next, "CSeq") != header(&last, "CSeq") {
            assert!(node.now - started >= Duration::from_secs(32 + 60));
            last = next;
            break;
        }
        last = next;
    }
    // A success starts the count again.
    node.answer(&last, "200 OK", "Expires: 600\r\n");
    let (after, refresh, _) = node.next_register(Duration::from_secs(600));
    assert_eq!(after, Duration::from_secs(480));
    node.answer(&refresh, "500 Server Internal Error", "");
    let (after, ..) = node.next_register(Duration::from_secs(31));
    assert!(after >= Duration::from_secs(15), "{after:?}");

    // 503 with Retry-After waits that long at least.
    let mut node = Node::new();
    node.trunks(CARRIER);
    let (first, _) = node.register();
    node.answer(&first, "503 Service Unavailable", "Retry-After: 300\r\n");
    let (after, ..) = node.next_register(Duration::from_secs(301));
    assert_eq!(after, Duration::from_secs(300));
}

/// 423 says the least expiry the registrar takes: asked again with it,
/// at once (RFC 3261 10.2.8).
#[test]
fn interval_too_brief_asks_again_with_the_least() {
    let mut node = Node::new();
    node.trunks(CARRIER);
    let (first, _) = node.register();
    node.answer(&first, "423 Interval Too Brief", "Min-Expires: 1800\r\n");
    let (second, _) = node.register();
    assert_eq!(header(&second, "Expires"), "1800");
    assert_eq!(header(&second, "CSeq"), "2 REGISTER");
}

/// A drain takes every registration back with Expires: 0, answering its
/// challenge, and the core is not drained before the registrar has
/// answered.
#[test]
fn a_drain_takes_every_registration_back() {
    let mut node = Node::new();
    node.trunks(CARRIER);
    let (first, _) = node.register();
    node.answer(&first, "200 OK", "Expires: 600\r\n");
    node.core.drain();
    node.advance(Duration::from_millis(1));
    let (bye, _) = node.register();
    assert_eq!(header(&bye, "Expires"), "0");
    assert_eq!(header(&bye, "Contact"), "<sip:5550100@192.0.2.1:5060>");
    assert_eq!(header(&bye, "Call-ID"), header(&first, "Call-ID"));
    assert!(!node.core.drained());
    node.answer(&bye, "401 Unauthorized", CHALLENGE);
    let (answered, _) = node.register();
    assert_eq!(header(&answered, "Expires"), "0");
    assert!(!node.core.drained());
    node.answer(&answered, "200 OK", "");
    node.advance(Duration::from_millis(1));
    assert!(node.core.drained());
    node.nothing_sent();

    // Never registered: nothing to take back.
    let mut node = Node::new();
    node.trunks(CARRIER);
    let (first, _) = node.register();
    node.answer(&first, "403 Forbidden", "");
    node.core.drain();
    node.advance(Duration::from_millis(1));
    node.nothing_sent();
    assert!(node.core.drained());
}

/// A changed file: a trunk gone is taken back, a new one registered, a
/// changed one taken back and registered anew once that is done, and
/// one as it was left alone.
#[test]
fn a_changed_file_takes_back_what_went_and_registers_what_came() {
    let two = r#"return {
      { name = "a", registrar = "sip:198.51.100.7", user = "100" },
      { name = "b", registrar = "sip:198.51.100.7", user = "200" },
    }"#;
    let mut node = Node::new();
    node.trunks(two);
    let sent = node.sent();
    assert_eq!(sent.len(), 2);
    for (text, ..) in &sent {
        node.answer(text, "200 OK", "Expires: 600\r\n");
    }
    node.nothing_sent();
    // The same again: nothing.
    node.trunks(two);
    node.nothing_sent();

    node.trunks(
        r#"return {
      { name = "b", registrar = "sip:198.51.100.7", user = "200", expires = 900 },
      { name = "c", registrar = "sip:198.51.100.7", user = "300" },
    }"#,
    );
    let sent = node.sent();
    let user = |text: &str| header(text, "To").to_string();
    let mut said: Vec<(String, String)> = sent
        .iter()
        .map(|(text, ..)| (user(text), header(text, "Expires").to_string()))
        .collect();
    said.sort();
    assert_eq!(
        said,
        [
            ("<sip:100@198.51.100.7>".to_string(), "0".to_string()),
            ("<sip:200@198.51.100.7>".to_string(), "0".to_string()),
            ("<sip:300@198.51.100.7>".to_string(), "3600".to_string()),
        ]
    );
    let b_out = sent
        .iter()
        .find(|(text, ..)| user(text).contains(":200@"))
        .unwrap()
        .0
        .clone();
    node.answer(&b_out, "200 OK", "");
    let (b_in, _) = node.register();
    assert_eq!(header(&b_in, "Expires"), "900");
    assert_ne!(header(&b_in, "Call-ID"), header(&b_out, "Call-ID"));
}

fn key(name: &str, rtype: u16) -> Key {
    Key {
        name: Name::new(name).unwrap(),
        rtype,
    }
}

fn a(addresses: &[&str]) -> Outcome {
    Outcome::Records {
        ttl: 300,
        records: addresses
            .iter()
            .map(|address| Data::A(address.parse().unwrap()))
            .collect(),
    }
}

/// A registrar by name is looked up as RFC 3263 says, and on silence
/// its next address is tried; over TLS its certificate must name it.
#[test]
fn a_registrar_by_name_is_looked_up_and_its_next_address_tried() {
    let mut node = Node::new();
    node.trunks(
        r#"return { { name = "carrier", registrar = "sip:sip.carrier.example:5070;transport=tcp",
          user = "5550100" } }"#,
    );
    node.nothing_sent();
    assert_eq!(
        node.names.take_asks(),
        [key("sip.carrier.example", sip_dns::wire::A)]
    );
    node.names.answered(
        &key("sip.carrier.example", sip_dns::wire::A),
        a(&["198.51.100.8", "198.51.100.9"]),
        node.now,
    );
    node.core.names_changed(node.now, &mut node.media);
    let (first, to) = node.register();
    assert_eq!(to.protocol, Protocol::Tcp);
    assert_eq!(to.peer, "198.51.100.8:5070".parse().unwrap());
    assert!(
        first.starts_with("REGISTER sip:sip.carrier.example:5070;transport=tcp SIP/2.0\r\n"),
        "{first}"
    );
    assert_eq!(header(&first, "To"), "<sip:5550100@sip.carrier.example>");
    assert_eq!(
        header(&first, "Contact"),
        "<sip:5550100@192.0.2.1:5060;transport=tcp>"
    );
    // The connection fails: the next address, at once.
    node.core
        .transport_failed(Protocol::Tcp, to.peer, node.now, &mut node.media);
    let (second, to) = node.register();
    assert_eq!(to.peer, "198.51.100.9:5070".parse().unwrap());
    assert_eq!(header(&second, "Call-ID"), header(&first, "Call-ID"));

    // sips: over TLS, its certificate checked for the registrar's name.
    let mut node = Node::new();
    node.trunks(
        r#"return { { name = "carrier", registrar = "sips:198.51.100.7", user = "5550100" } }"#,
    );
    let sent = node.sent();
    assert_eq!(sent.len(), 1);
    let (text, to, _) = &sent[0];
    assert_eq!(to.protocol, Protocol::Tls);
    assert_eq!(to.peer, "198.51.100.7:5061".parse().unwrap());
    assert_eq!(header(text, "Contact"), "<sips:5550100@192.0.2.1:5061>");
    assert_eq!(header(text, "To"), "<sips:5550100@198.51.100.7>");
    let mut node = Node::new();
    node.trunks(
        r#"return { { name = "carrier", registrar = "sips:198.51.100.7", user = "5550100",
          tls = "domain", tls_domain = "carrier.example" } }"#,
    );
    let sent = node.sent();
    assert_eq!(sent[0].2, Some(Expect::Domain("carrier.example".into())));
}

/// Every core reads the same trunks, and each trunk is registered by
/// one of them.
#[test]
fn each_trunk_is_registered_by_one_core() {
    let mut text = String::from("return {\n");
    for n in 0..16 {
        text.push_str(&format!(
            "{{ name = \"t{n}\", registrar = \"sip:198.51.100.7\", user = \"{n}\" }},\n"
        ));
    }
    text.push('}');
    let steering = Steering::seeded(4, 7);
    let mut users = Vec::new();
    let mut busy = 0;
    for core in 0..4 {
        let mut node = Node::core(core, Some(steering.clone()));
        node.trunks(&text);
        let sent = node.sent();
        busy += usize::from(!sent.is_empty());
        for (text, ..) in sent {
            users.push(header(&text, "To").to_string());
        }
    }
    users.sort();
    users.dedup();
    assert_eq!(users.len(), 16, "each once");
    assert!(busy > 1, "spread over the cores");
}

/// The file is checked whole, and what is wrong is named.
#[test]
fn the_trunks_file_is_checked() {
    let wrong = |text: &str| trunks::read(text, "trunks.lua", 3).unwrap_err();
    let one = |fields: &str| {
        wrong(&format!(
            "return {{ {{ name = \"t\", registrar = \"sip:198.51.100.7\", user = \"1\", {fields} }} }}"
        ))
    };
    let cases: [(String, &str); 17] = [
        (wrong("return 5"), "should return a list of trunks"),
        (
            wrong("return { carrier = {} }"),
            "should return a list of trunks",
        ),
        (wrong("return { {} }"), "trunk 1: has no name"),
        (
            wrong(r#"return { { name = "a b", registrar = "sip:198.51.100.7", user = "1" } }"#),
            "name",
        ),
        (
            wrong(r#"return { { name = "t", user = "1" } }"#),
            "trunk 1 (t): has no registrar",
        ),
        (
            wrong(r#"return { { name = "t", registrar = "sip:198.51.100.7" } }"#),
            "has no user",
        ),
        (
            wrong(r#"return { { name = "t", registrar = "sip:x@198.51.100.7", user = "1" } }"#),
            "registrar",
        ),
        (
            wrong(r#"return { { name = "t", registrar = "http://x", user = "1" } }"#),
            "registrar",
        ),
        (one("pasword = \"x\""), "no field 'pasword'"),
        (one("expires = 0"), "expires"),
        (one("algorithms = { \"SHA-1\" }"), "algorithms"),
        (one("qop = { \"auth-conf\" }"), "qop"),
        (one("tls = \"strict\""), "tls"),
        (one("password = \"a\\nb\""), "password"),
        (
            wrong(
                r#"return { { name = "t", registrar = "sip:198.51.100.7", user = "1" },
                            { name = "t", registrar = "sip:198.51.100.7", user = "2" } }"#,
            ),
            "trunk 2 (t): the name is another trunk's too",
        ),
        (
            wrong(
                r#"return { { name = "a", registrar = "sip:198.51.100.7", user = "1" },
                            { name = "b", registrar = "sip:198.51.100.8", user = "1" } }"#,
            ),
            "contact_user '1' is trunk a's too",
        ),
        (
            wrong(
                r#"local t = {}
                   for n = 1, 4 do t[n] = { name = "t" .. n, registrar = "sip:198.51.100.7", user = "" .. n } end
                   return t"#,
            ),
            "4 trunks, more than the 3 the node takes (--most-trunks)",
        ),
    ];
    for (error, part) in cases {
        assert!(error.starts_with("trunks.lua: "), "{error}");
        assert!(error.contains(part), "{error:?} should say {part:?}");
    }
    // The password is never in an error, nor in what is printed of a
    // trunk.
    let read = trunks::read(
        r#"return { { name = "t", registrar = "sip:198.51.100.7", user = "1", password = "hush" } }"#,
        "trunks.lua",
        3,
    )
    .unwrap();
    assert!(!format!("{read:?}").contains("hush"));

    // What the file says, and the defaults.
    let trunk = &read.list[0];
    assert_eq!(trunk.domain, "198.51.100.7");
    assert_eq!(trunk.auth_user, "1");
    assert_eq!(trunk.contact_user, "1");
    assert_eq!(trunk.expires, 3600);
    assert_eq!(trunk.policy, sip_digest::Policy::default());
    assert_eq!(trunk.answer, None);
    let read = trunks::read(
        r#"return { { name = "t", registrar = "sip:198.51.100.7", user = "1",
             auth_user = "auth1", algorithms = { "SHA-256-sess", "MD5" }, qop = { "auth-int" },
             realm = "r", userhash = true, answer = { "REGISTER", "BYE" } } }"#,
        "trunks.lua",
        3,
    )
    .unwrap();
    let trunk = &read.list[0];
    assert_eq!(trunk.auth_user, "auth1");
    assert_eq!(
        trunk.policy,
        sip_digest::Policy {
            algorithms: vec![
                sip_digest::Algorithm::named("SHA-256-sess").unwrap(),
                sip_digest::Algorithm::MD5
            ],
            qop: vec![sip_digest::Qop::AuthInt],
            realm: Some("r".into()),
            userhash: true,
        }
    );
    assert_eq!(
        trunk.answer,
        Some(vec!["REGISTER".to_string(), "BYE".to_string()])
    );
}
