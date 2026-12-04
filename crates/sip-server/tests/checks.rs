//! Over real sockets: what a certificate must show, each way (RFC 5922
//! names among them), and names looked up by the node's DNS worker from
//! a DNS server on the loopback, up to a call to the address it gives.

use media_relay::Relay;
use rcgen::SanType;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use signal::{Actions, Cause, Check, Kind, Module, Options, Signal, Target, Verdict};
use sip_dns::wire::{self, Data, Message, Record};
use sip_dns::{Can, Limits, Name, Srv};
use sip_server::names::Names;
use sip_server::{bind_udp, run_with, Accept, Calling, Config, Protocol, Stop, StreamConfig, Tls};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Certificates from one test authority.
struct Pki {
    root: CertificateDer<'static>,
    issuer: rcgen::Certificate,
    issuer_key: rcgen::KeyPair,
}

impl Pki {
    fn new() -> Self {
        let issuer_key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "test root");
        let issuer = params.self_signed(&issuer_key).unwrap();
        Self {
            root: issuer.der().clone(),
            issuer,
            issuer_key,
        }
    }

    /// A certificate and key naming `names`.
    fn leaf(&self, names: Vec<SanType>) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.subject_alt_names = names;
        let certificate = params
            .signed_by(&key, &self.issuer, &self.issuer_key)
            .unwrap();
        (
            vec![certificate.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
    }

    fn tls(&self) -> Tls {
        let (chain, key) = self.leaf(vec![ip("127.0.0.1")]);
        Tls::new(
            chain,
            key,
            vec![self.root.clone()],
            sip_server::streams::RESUME_FOR,
        )
        .unwrap()
    }

    fn roots(&self) -> Arc<rustls::RootCertStore> {
        let mut store = rustls::RootCertStore::empty();
        store.add(self.root.clone()).unwrap();
        Arc::new(store)
    }
}

fn uri(text: &str) -> SanType {
    SanType::URI(text.try_into().unwrap())
}

fn dns(text: &str) -> SanType {
    SanType::DnsName(text.try_into().unwrap())
}

fn ip(text: &str) -> SanType {
    SanType::IpAddress(text.parse().unwrap())
}

/// Sends a new call to its targets, and notes each callee gone.
struct Dialer {
    targets: Vec<Target>,
    gone: Arc<Mutex<Vec<Option<Cause>>>>,
}

impl Module for Dialer {
    fn kinds(&self) -> &[Kind] {
        &[Kind::CallStarted, Kind::CalleeEnded]
    }

    fn signal(&mut self, signal: &Signal<'_>, actions: &mut Actions) -> Verdict {
        match signal.kind {
            Kind::CallStarted => actions.dial_all(signal.call.unwrap(), self.targets.clone()),
            _ => self.gone.lock().unwrap().push(signal.cause),
        }
        Verdict::NotMine
    }
}

/// A node on the loopback that sends every call to `targets`.
struct Node {
    udp: SocketAddr,
    tls: SocketAddr,
    stop: Arc<Stop>,
    thread: Option<std::thread::JoinHandle<()>>,
    gone: Arc<Mutex<Vec<Option<Cause>>>>,
}

impl Node {
    fn start(
        tls: Option<Tls>,
        accept: Accept,
        calling: Calling,
        targets: Vec<Target>,
        first_port: u16,
    ) -> Self {
        let socket = bind_udp("127.0.0.1:0".parse().unwrap(), 1)
            .unwrap()
            .remove(0);
        let udp = socket.local_addr().unwrap();
        let tls_listen = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let streams = StreamConfig {
            tls_listen: tls.is_some().then_some(tls_listen),
            tls,
            accept,
            ..StreamConfig::default()
        };
        let config = Config {
            port: udp.port(),
            advertise_v4: Some("127.0.0.1".parse().unwrap()),
            advertise_v6: None,
            route: "127.0.0.1:9".parse().unwrap(),
            route_protocol: Protocol::Udp,
            tcp_port: udp.port(),
            tls_port: tls_listen.port(),
            timers: Default::default(),
            session_timers: None,
            timer_c: sip_server::TIMER_C,
            core: 0,
            signals: Default::default(),
            admission: Default::default(),
            calling,
        };
        let stop = Arc::new(Stop::new());
        let flag = stop.clone();
        let gone = Arc::new(Mutex::new(Vec::new()));
        let noted = gone.clone();
        let thread = std::thread::spawn(move || {
            let (relay, events) = Relay::start(media_relay::Config {
                addresses: vec!["127.0.0.1".parse().unwrap()],
                ports: (first_port, first_port + 99),
                ..Default::default()
            })
            .unwrap();
            let module: Box<dyn Module> = Box::new(Dialer {
                targets,
                gone: noted,
            });
            run_with(
                config,
                socket,
                streams,
                &relay,
                &events,
                &flag,
                vec![module],
            )
            .unwrap();
        });
        let node = Self {
            udp,
            tls: tls_listen,
            stop,
            thread: Some(thread),
            gone,
        };
        node.wait_until_up();
        node
    }

    /// Until the node answers OPTIONS over UDP, so its listeners are up.
    fn wait_until_up(&self) {
        let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
        probe
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let me = probe.local_addr().unwrap();
        let options = format!(
            "OPTIONS sip:telesto@{to} SIP/2.0\r\nVia: SIP/2.0/UDP {me};branch=z9hG4bKup\r\n\
Max-Forwards: 70\r\nFrom: <sip:probe@{me}>;tag=p\r\nTo: <sip:telesto@{to}>\r\n\
Call-ID: up-{port}@test\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n",
            to = self.udp,
            port = me.port(),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut buffer = [0u8; 2048];
        loop {
            probe.send_to(options.as_bytes(), self.udp).unwrap();
            if probe.recv_from(&mut buffer).is_ok() {
                return;
            }
            assert!(Instant::now() < deadline, "telesto did not start");
        }
    }

    /// A call from a UDP caller, which the node sends on.
    fn call(&self) -> UdpSocket {
        let caller = UdpSocket::bind("127.0.0.1:0").unwrap();
        let me = caller.local_addr().unwrap();
        let sdp = "v=0\r\no=a 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
m=audio 40000 RTP/AVP 111\r\na=rtpmap:111 opus/48000/2\r\na=rtcp-mux\r\n";
        let invite = format!(
            "INVITE sip:4100@{to} SIP/2.0\r\nVia: SIP/2.0/UDP {me};branch=z9hG4bKc{port}\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@{me}>;tag=a1\r\nTo: <sip:4100@{to}>\r\n\
Call-ID: call-{port}@test\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{me}>\r\n\
Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
            sdp.len(),
            to = self.udp,
            port = me.port(),
        );
        caller.send_to(invite.as_bytes(), self.udp).unwrap();
        caller
    }

    /// The callees gone so far, waiting up to `within` for `count`.
    fn gone(&self, count: usize, within: Duration) -> Vec<Option<Cause>> {
        let deadline = Instant::now() + within;
        loop {
            let gone = self.gone.lock().unwrap().clone();
            if gone.len() >= count || Instant::now() >= deadline {
                return gone;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop.now();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A callee over TLS with a certificate naming `names`, from `pki`; it
/// asks for the node's certificate, from `node_pki`.
struct TlsCallee {
    listener: TcpListener,
    config: Arc<rustls::ServerConfig>,
}

impl TlsCallee {
    fn new(pki: &Pki, names: Vec<SanType>, node_pki: &Pki) -> Self {
        let (chain, key) = pki.leaf(names);
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            node_pki.roots(),
            provider.clone(),
        )
        .build()
        .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .unwrap();
        Self {
            listener: TcpListener::bind("127.0.0.1:0").unwrap(),
            config: Arc::new(config),
        }
    }

    fn address(&self) -> SocketAddr {
        self.listener.local_addr().unwrap()
    }

    /// What the node sends first on its connection: the INVITE, or
    /// `None` where it closes the connection unused.
    fn first(&self) -> Option<String> {
        self.listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let stream = loop {
            match self.listener.accept() {
                Ok((stream, _)) => break stream,
                Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
                Err(error) => panic!("telesto never connected: {error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let connection = rustls::ServerConnection::new(self.config.clone()).unwrap();
        let mut tls = rustls::StreamOwned::new(connection, stream);
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match tls.read(&mut chunk) {
                Ok(0) | Err(_) => return None,
                Ok(count) => buffer.extend_from_slice(&chunk[..count]),
            }
            if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                return Some(String::from_utf8_lossy(&buffer).into_owned());
            }
        }
    }
}

/// A callee's certificate (its names, and whether a stranger issued
/// it), its target's check and domain, and whether it is reached.
type Case = (
    Vec<SanType>,
    bool,
    Option<Check>,
    Option<&'static str>,
    bool,
);

fn with_check(uri: &str, check: Option<Check>, tls_domain: Option<&str>) -> Target {
    Target {
        tls_domain: tls_domain.map(str::to_owned),
        ..Target::with(
            uri,
            Options {
                tls: check,
                ..Options::default()
            },
        )
    }
}

/// Each check out, against the certificate a callee shows: the INVITE
/// goes to it where the certificate shows what the check asks, and the
/// connection is closed unused, the callee gone as unreachable, where it
/// does not.
#[test]
fn a_callee_s_certificate_is_checked_as_its_target_says() {
    let pki = Pki::new();
    let stranger = Pki::new();
    // (its certificate, from a stranger, the target's check and name, whether it is reached)
    let cases: Vec<Case> = vec![
        // The default for an address: the address.
        (vec![ip("127.0.0.1")], false, None, None, true),
        (vec![uri("sip:pbx.example.com")], false, None, None, false),
        // A domain the operator gives, among the certificate's SIP domains
        // (RFC 5922 7.1): a `sip:` URI, or a DNS name where there is none.
        (
            vec![uri("sip:pbx.example.com")],
            false,
            None,
            Some("pbx.example.com"),
            true,
        ),
        (
            vec![dns("PBX.example.com")],
            false,
            Some(Check::Domain),
            Some("pbx.example.com"),
            true,
        ),
        // No wildcard, and a DNS name counts for nothing beside a `sip:` URI
        // (7.1, 7.2).
        (
            vec![dns("*.example.com")],
            false,
            None,
            Some("pbx.example.com"),
            false,
        ),
        (
            vec![uri("sip:other.example.com"), dns("pbx.example.com")],
            false,
            None,
            Some("pbx.example.com"),
            false,
        ),
        // The chain alone; and nothing, which takes a stranger's.
        (
            vec![dns("other.example.org")],
            false,
            Some(Check::Chain),
            None,
            true,
        ),
        (vec![ip("127.0.0.1")], true, Some(Check::Chain), None, false),
        (
            vec![ip("127.0.0.1")],
            true,
            Some(Check::Nothing),
            None,
            true,
        ),
    ];
    for (index, (names, strange, check, tls_domain, reached)) in cases.into_iter().enumerate() {
        let issuer = if strange { &stranger } else { &pki };
        let callee = TlsCallee::new(issuer, names.clone(), &pki);
        let target = with_check(
            &format!("sips:desk@{}", callee.address()),
            check,
            tls_domain,
        );
        let node = Node::start(
            Some(pki.tls()),
            Accept::Chain,
            Calling::default(),
            vec![target],
            31_000 + index as u16 * 100,
        );
        let _caller = node.call();
        let first = callee.first();
        let case = format!("{names:?} {check:?} {tls_domain:?}");
        if reached {
            assert!(
                first
                    .as_deref()
                    .is_some_and(|text| text.starts_with("INVITE sips:desk@")),
                "{case}: {first:?}"
            );
        } else {
            assert_eq!(first, None, "{case}");
            assert_eq!(
                node.gone(1, Duration::from_secs(3)),
                [Some(Cause::Overload)],
                "{case}"
            );
        }
    }
}

/// A TLS client connecting with a certificate naming `names`, which sends
/// OPTIONS: whether it is answered.
fn answered_over_tls(pki: &Pki, node: &Node, names: Vec<SanType>) -> bool {
    let (chain, key) = pki.leaf(names);
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(pki.roots())
        .with_client_auth_cert(chain, key)
        .unwrap();
    let stream = TcpStream::connect(node.tls).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let me = stream.local_addr().unwrap();
    let name = ServerName::IpAddress(node.tls.ip().into());
    let connection = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
    let mut tls = rustls::StreamOwned::new(connection, stream);
    let options = format!(
        "OPTIONS sip:telesto@{to} SIP/2.0\r\nVia: SIP/2.0/TLS {me};branch=z9hG4bKo{port}\r\n\
Max-Forwards: 70\r\nFrom: <sip:probe@{me}>;tag=p\r\nTo: <sip:telesto@{to}>\r\n\
Call-ID: o-{port}@test\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n",
        to = node.tls,
        port = me.port(),
    );
    if tls
        .write_all(options.as_bytes())
        .and_then(|()| tls.flush())
        .is_err()
    {
        return false;
    }
    let mut chunk = [0u8; 4096];
    matches!(tls.read(&mut chunk), Ok(count) if chunk[..count].starts_with(b"SIP/2.0 200"))
}

/// Each check in: the chain alone, as before; the address the peer comes
/// from; or one of its SIP domains among those listed (RFC 5922 7.4).
#[test]
fn a_peer_s_certificate_is_checked_as_the_node_says() {
    let pki = Pki::new();
    for (index, (accept, names, answered)) in [
        (Accept::Chain, vec![dns("anyone.example.org")], true),
        (Accept::Address, vec![ip("127.0.0.1")], true),
        (Accept::Address, vec![dns("anyone.example.org")], false),
        (
            Accept::Listed(vec!["edge.example.net".into()]),
            vec![uri("sip:Edge.example.net")],
            true,
        ),
        (
            Accept::Listed(vec!["edge.example.net".into()]),
            vec![uri("sip:other.example.net"), dns("edge.example.net")],
            false,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let node = Node::start(
            Some(pki.tls()),
            accept.clone(),
            Calling::default(),
            Vec::new(),
            32_000 + index as u16 * 100,
        );
        assert_eq!(
            answered_over_tls(&pki, &node, names.clone()),
            answered,
            "{accept:?} {names:?}"
        );
    }
}

/// A DNS server on the loopback, over UDP and TCP on one port, answering
/// from `zone`; what `before` returns goes first, so a test can send
/// answers that must be ignored. A name it has nothing for gets
/// NXDOMAIN with no SOA.
struct FakeDns {
    address: SocketAddr,
    asked: Arc<Mutex<Vec<(String, u16, bool)>>>,
}

type Zone = Vec<(&'static str, u16, Data)>;

impl FakeDns {
    fn start(zone: Zone, truncate: &'static [&'static str], tricks: bool) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let tcp = TcpListener::bind(address).unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let zone = Arc::new(zone);
        let answer = {
            let zone = zone.clone();
            move |query: &Message, over_tcp: bool| -> Message {
                let (name, rtype) = query.question.clone().unwrap();
                let records: Vec<Record> = zone
                    .iter()
                    .filter(|(at, kind, _)| Name::new(at).unwrap() == name && *kind == rtype)
                    .map(|(_, _, data)| Record {
                        name: name.clone(),
                        ttl: 300,
                        data: data.clone(),
                    })
                    .collect();
                let cut = !over_tcp && truncate.contains(&name.as_str());
                Message {
                    id: query.id,
                    response: true,
                    truncated: cut,
                    rcode: if records.is_empty() { 3 } else { 0 },
                    question: Some((name, rtype)),
                    answers: if cut { Vec::new() } else { records },
                    authority: Vec::new(),
                }
            }
        };
        let udp_answer = answer.clone();
        let noted = asked.clone();
        std::thread::spawn(move || {
            let mut buffer = [0u8; 2048];
            while let Ok((length, from)) = socket.recv_from(&mut buffer) {
                let Ok(query) = wire::parse(&buffer[..length]) else {
                    continue;
                };
                let (name, rtype) = query.question.clone().unwrap();
                noted
                    .lock()
                    .unwrap()
                    .push((name.as_str().to_owned(), rtype, false));
                let answer = udp_answer(&query, false);
                if tricks {
                    // Another ID, then another question: neither counts.
                    let mut wrong = answer.clone();
                    wrong.id = query.id.wrapping_add(1);
                    let _ = socket.send_to(&wire::encode(&wrong), from);
                    let mut other = answer.clone();
                    other.question = Some((Name::new("other.example").unwrap(), rtype));
                    let _ = socket.send_to(&wire::encode(&other), from);
                }
                let _ = socket.send_to(&wire::encode(&answer), from);
            }
        });
        let noted = asked.clone();
        std::thread::spawn(move || {
            for stream in tcp.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut length = [0u8; 2];
                if stream.read_exact(&mut length).is_err() {
                    continue;
                }
                let mut query = vec![0u8; usize::from(u16::from_be_bytes(length))];
                if stream.read_exact(&mut query).is_err() {
                    continue;
                }
                let Ok(query) = wire::parse(&query) else {
                    continue;
                };
                let (name, rtype) = query.question.clone().unwrap();
                noted
                    .lock()
                    .unwrap()
                    .push((name.as_str().to_owned(), rtype, true));
                let bytes = wire::encode(&answer(&query, true));
                let mut framed = (bytes.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(&bytes);
                let _ = stream.write_all(&framed);
            }
        });
        Self { address, asked }
    }
}

fn wait_for_news(names: &Names, seen: u64) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while names.news() == seen {
        assert!(Instant::now() < deadline, "no answer from DNS");
        std::thread::sleep(Duration::from_millis(5));
    }
}

const CAN: Can = Can {
    udp: true,
    tcp: true,
    tls: false,
    v4: true,
    v6: false,
};

/// The worker asks the server, takes only the answer to the question it
/// asked, with its ID, and asks again over TCP where the answer is cut
/// short; the cores then find the addresses in the cache.
#[test]
fn the_worker_asks_dns_and_fills_the_cache() {
    let dns = FakeDns::start(
        vec![
            (
                "_sip._udp.pbx.test",
                wire::SRV,
                Data::Srv(Srv {
                    priority: 10,
                    weight: 0,
                    port: 5090,
                    target: Name::new("host.pbx.test").unwrap(),
                }),
            ),
            (
                "host.pbx.test",
                wire::A,
                Data::A("127.0.0.7".parse().unwrap()),
            ),
        ],
        &["host.pbx.test"],
        true,
    );
    let names = Names::start(vec![dns.address], Limits::default(), false).unwrap();
    let target = sip_dns::Target {
        host: Name::new("pbx.test").unwrap(),
        port: None,
        transport: Some(sip_dns::Transport::Udp),
        sips: false,
    };
    let since = Instant::now();
    let mut plan = names.locate(&target, CAN, Instant::now(), since, 1);
    while plan.hops.is_empty() {
        assert!(!plan.settled, "{plan:?}");
        let seen = names.news();
        wait_for_news(&names, seen);
        plan = names.locate(&target, CAN, Instant::now(), since, 1);
    }
    assert_eq!(
        plan.hops,
        [sip_dns::Hop {
            transport: sip_dns::Transport::Udp,
            address: "127.0.0.7:5090".parse().unwrap(),
        }]
    );
    let asked = dns.asked.lock().unwrap().clone();
    assert!(asked.contains(&("_sip._udp.pbx.test".into(), wire::SRV, false)));
    assert!(asked.contains(&("host.pbx.test".into(), wire::A, false)));
    assert!(
        asked.contains(&("host.pbx.test".into(), wire::A, true)),
        "{asked:?}"
    );
    // Kept for its TTL: no more questions.
    let count = asked.len();
    let again = names.locate(&target, CAN, Instant::now(), Instant::now(), 1);
    assert_eq!(again.hops, plan.hops);
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(dns.asked.lock().unwrap().len(), count);
}

/// A server that does not answer gives way to the next; with none that
/// answers, the question has failed after `GIVE_UP_AFTER`.
#[test]
fn a_silent_server_gives_way_and_none_answering_fails() {
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dns = FakeDns::start(
        vec![("pbx.test", wire::A, Data::A("127.0.0.8".parse().unwrap()))],
        &[],
        false,
    );
    let names = Names::start(
        vec![silent.local_addr().unwrap(), dns.address],
        Limits::default(),
        false,
    )
    .unwrap();
    let target = sip_dns::Target {
        host: Name::new("pbx.test").unwrap(),
        port: Some(5060),
        transport: None,
        sips: false,
    };
    let began = Instant::now();
    let seen = names.news();
    names.locate(&target, CAN, began, began, 1);
    wait_for_news(&names, seen);
    let plan = names.locate(&target, CAN, Instant::now(), began, 1);
    assert_eq!(plan.hops.len(), 1, "{plan:?}");
    assert!(began.elapsed() >= sip_server::names::TRY_FOR);

    let names = Names::start(vec![silent.local_addr().unwrap()], Limits::default(), false).unwrap();
    let began = Instant::now();
    names.locate(&target, CAN, began, began, 1);
    let deadline = began + sip_server::names::GIVE_UP_AFTER + Duration::from_secs(2);
    loop {
        let plan = names.locate(&target, CAN, Instant::now(), began, 1);
        if plan.settled {
            assert!(plan.hops.is_empty());
            break;
        }
        assert!(Instant::now() < deadline, "never given up");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(began.elapsed() >= sip_server::names::GIVE_UP_AFTER);
}

/// End to end: a call to a target by name reaches the address DNS gives
/// for it, the name kept in the INVITE.
#[test]
fn a_call_to_a_name_reaches_the_address_dns_gives() {
    let callee = UdpSocket::bind("127.0.0.1:0").unwrap();
    callee
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let port = callee.local_addr().unwrap().port();
    let dns = FakeDns::start(
        vec![(
            "desk.pbx.test",
            wire::A,
            Data::A("127.0.0.1".parse().unwrap()),
        )],
        &[],
        false,
    );
    let names = Names::start(vec![dns.address], Limits::default(), false).unwrap();
    let calling = Calling {
        options: Options {
            names: Some(true),
            ..Options::default()
        },
        names: Some(names),
        ..Calling::default()
    };
    let node = Node::start(
        None,
        Accept::Chain,
        calling,
        vec![Target::from(
            format!("sip:desk@desk.pbx.test:{port}").as_str(),
        )],
        33_000,
    );
    let _caller = node.call();
    let mut buffer = [0u8; 4096];
    let (length, _) = callee.recv_from(&mut buffer).expect("an INVITE");
    let text = String::from_utf8_lossy(&buffer[..length]);
    assert!(
        text.starts_with(&format!("INVITE sip:desk@desk.pbx.test:{port} SIP/2.0\r\n")),
        "{text}"
    );
}

/// A DNS server on the loopback that answers every name: an A record of
/// 127.0.0.1, and for `_sip._udp.NAME` an SRV record leading to
/// `host.NAME` at 5060.
fn any_name_dns() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buffer = [0u8; 2048];
        while let Ok((length, from)) = socket.recv_from(&mut buffer) {
            let Ok(query) = wire::parse(&buffer[..length]) else {
                continue;
            };
            let (name, rtype) = query.question.clone().unwrap();
            let data = match rtype {
                wire::A => Some(Data::A("127.0.0.1".parse().unwrap())),
                wire::SRV => name.as_str().strip_prefix("_sip._udp.").map(|service| {
                    Data::Srv(Srv {
                        priority: 10,
                        weight: 0,
                        port: 5060,
                        target: Name::new(&format!("host.{service}")).unwrap(),
                    })
                }),
                _ => None,
            };
            let answer = Message {
                id: query.id,
                response: true,
                truncated: false,
                rcode: if data.is_some() { 0 } else { 3 },
                question: Some((name.clone(), rtype)),
                answers: data
                    .into_iter()
                    .map(|data| Record {
                        name: name.clone(),
                        ttl: 300,
                        data,
                    })
                    .collect(),
                authority: Vec::new(),
            };
            let _ = socket.send_to(&wire::encode(&answer), from);
        }
    });
    address
}

/// How long a name not in the cache takes, from the first look to its
/// address, with the node's DNS worker asking a server on the loopback:
/// with its port (one A question), and without (SRV, then A). Printed;
/// run with `cargo test --release -p sip-server --test checks --
/// --ignored --nocapture lookup_takes`.
#[test]
#[ignore]
fn how_long_a_lookup_takes() {
    const LOOKUPS: usize = 2_000;
    let dns = any_name_dns();
    let names = Names::start(vec![dns], Limits::default(), false).unwrap();
    for srv in [false, true] {
        let mut times = Vec::with_capacity(LOOKUPS);
        for at in 0..LOOKUPS {
            let target = sip_dns::Target {
                host: Name::new(&format!("n{at}.{}.example.net", u8::from(srv))).unwrap(),
                port: (!srv).then_some(5060),
                transport: Some(sip_dns::Transport::Udp),
                sips: false,
            };
            let started = Instant::now();
            loop {
                let seen = names.news();
                let plan = names.locate(&target, CAN, Instant::now(), started, 1);
                if !plan.hops.is_empty() {
                    break;
                }
                assert!(!plan.settled, "{plan:?}");
                while names.news() == seen {
                    std::hint::spin_loop();
                }
            }
            times.push(started.elapsed().as_micros());
        }
        times.sort_unstable();
        println!(
            "lookup, {}: median {} us, 99th {} us, highest {} us",
            if srv { "SRV and A" } else { "A" },
            times[LOOKUPS / 2],
            times[LOOKUPS * 99 / 100],
            times[LOOKUPS - 1]
        );
    }
}
