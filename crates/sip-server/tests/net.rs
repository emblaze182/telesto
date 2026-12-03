//! TCP and TLS over real connections: calls end to end through
//! telesto's own loop, certificates checked both ways, and the bounds
//! on connections. The core's handling of flows is in `streams.rs`.

use media_relay::Relay;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use sip_server::{bind_udp, run_cores, run_with, Config, Protocol, Stats, Stop, StreamConfig, Tls};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

trait Wire: Read + Write + Send {}
impl<T: Read + Write + Send> Wire for T {}

/// One end of a SIP stream, reading whole messages by Content-Length.
struct Peer {
    wire: Box<dyn Wire>,
    buffer: Vec<u8>,
}

impl Peer {
    fn new(wire: Box<dyn Wire>) -> Self {
        Self {
            wire,
            buffer: Vec::new(),
        }
    }

    fn send(&mut self, text: &str) {
        self.wire.write_all(text.as_bytes()).unwrap();
        self.wire.flush().unwrap();
    }

    /// The next message, or `None` when the stream ends or times out.
    fn next(&mut self) -> Option<String> {
        loop {
            if let Some(end) = find(&self.buffer, b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&self.buffer[..end]).into_owned();
                let length = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        let name = name.trim();
                        (name.eq_ignore_ascii_case("content-length")
                            || name.eq_ignore_ascii_case("l"))
                        .then(|| value.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                let total = end + 4 + length;
                if self.buffer.len() >= total {
                    let text = String::from_utf8_lossy(&self.buffer[..total]).into_owned();
                    self.buffer.drain(..total);
                    return Some(text);
                }
            }
            let mut chunk = [0u8; 4096];
            match self.wire.read(&mut chunk) {
                Ok(0) | Err(_) => return None,
                Ok(count) => self.buffer.extend_from_slice(&chunk[..count]),
            }
        }
    }

    /// The next message starting with `start`, skipping others.
    fn expect(&mut self, start: &str) -> String {
        loop {
            let text = self
                .next()
                .unwrap_or_else(|| panic!("the stream ended waiting for {start}"));
            if text.starts_with(start) {
                return text;
            }
        }
    }

    /// Whether the far end closes the stream within a few seconds.
    fn closed(&mut self) -> bool {
        let mut chunk = [0u8; 4096];
        loop {
            match self.wire.read(&mut chunk) {
                Ok(0) => return true,
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return false
                }
                Err(_) => return true,
            }
        }
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn header<'a>(text: &'a str, name: &str) -> &'a str {
    text.lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
        })
        .unwrap_or_else(|| panic!("no {name} in\n{text}"))
}

fn message(start: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut text = format!("{start}\r\n");
    for (name, value) in headers {
        text.push_str(&format!("{name}: {value}\r\n"));
    }
    if !body.is_empty() {
        text.push_str("Content-Type: application/sdp\r\n");
    }
    text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    text
}

fn response(request: &str, code: &str, to_tag: &str, contact: &str, body: &str) -> String {
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in request.lines() {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            if ["Via", "From", "Call-ID", "CSeq"].contains(&name) {
                headers.push((name.to_owned(), value.trim().to_owned()));
            } else if name == "To" {
                let value = value.trim();
                let value = if value.contains("tag=") {
                    value.to_owned()
                } else {
                    format!("{value};tag={to_tag}")
                };
                headers.push(("To".into(), value));
            }
        }
    }
    headers.push(("Contact".into(), format!("<{contact}>")));
    let headers: Vec<(&str, &str)> = headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    message(&format!("SIP/2.0 {code}"), &headers, body)
}

fn sdp(port: u16) -> String {
    format!(
        "v=0\r\no=phone 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
m=audio {port} RTP/AVP 111\r\na=rtpmap:111 opus/48000/2\r\na=rtcp-mux\r\n"
    )
}

/// A free TCP port on the loopback, for a listener that binds it next.
/// Whether a SIP server answers OPTIONS on TCP at `address`, soon.
fn answers_options(address: SocketAddr) -> bool {
    let Ok(stream) = TcpStream::connect(address) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let me = stream.local_addr().unwrap();
    let mut peer = Peer::new(Box::new(stream));
    peer.send(&message(
        "OPTIONS sip:telesto@127.0.0.1 SIP/2.0",
        &[
            ("Via", &format!("SIP/2.0/TCP {me};branch=z9hG4bKprobe")),
            ("Max-Forwards", "70"),
            ("From", "<sip:probe@127.0.0.1>;tag=probe"),
            ("To", "<sip:telesto@127.0.0.1>"),
            ("Call-ID", &format!("probe-{}@test", me.port())),
            ("CSeq", "1 OPTIONS"),
        ],
        "",
    ));
    peer.next()
        .is_some_and(|text| text.starts_with("SIP/2.0 200"))
}

fn free_port() -> u16 {
    // Never the same port twice in this process: two tests beside each
    // other could else pick one port, and the one whose server lost it
    // would take the other's server, which answers, for its own.
    static GIVEN: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
    loop {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut given = GIVEN.lock().unwrap();
        if !given.contains(&port) {
            given.push(port);
            return port;
        }
    }
}

/// Certificates from one test authority, and one from another.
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

    /// A certificate and key for `names`, IP addresses or DNS names.
    fn leaf(&self, names: &[&str]) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        self.leaf_until(names, None)
    }

    /// The same, valid only until `end` if given.
    fn leaf_until(
        &self,
        names: &[&str],
        end: Option<std::time::SystemTime>,
    ) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        let mut params = rcgen::CertificateParams::new(names).unwrap();
        if let Some(end) = end {
            params.not_after = end.into();
        }
        let certificate = params
            .signed_by(&key, &self.issuer, &self.issuer_key)
            .unwrap();
        (
            vec![certificate.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
    }

    fn tls(&self, names: &[&str]) -> Tls {
        self.tls_for(names, sip_server::streams::RESUME_FOR)
    }

    fn tls_for(&self, names: &[&str], resume_for: Duration) -> Tls {
        let (chain, key) = self.leaf(names);
        Tls::new(chain, key, vec![self.root.clone()], resume_for).unwrap()
    }
}

struct Server {
    udp: SocketAddr,
    tcp: SocketAddr,
    tls: SocketAddr,
    stop: Arc<Stop>,
    thread: std::thread::JoinHandle<std::io::Result<Stats>>,
}

impl Server {
    fn start(
        route: SocketAddr,
        route_protocol: Protocol,
        tls: Option<Tls>,
        first_port: u16,
        tune: impl FnOnce(&mut StreamConfig),
    ) -> Self {
        Self::start_cores(1, route, route_protocol, tls, first_port, tune)
    }

    /// The same, on `cores` signaling cores.
    fn start_cores(
        cores: usize,
        route: SocketAddr,
        route_protocol: Protocol,
        tls: Option<Tls>,
        first_port: u16,
        tune: impl FnOnce(&mut StreamConfig),
    ) -> Self {
        Self::start_on(
            cores,
            route,
            route_protocol,
            tls,
            first_port,
            tune,
            free_port,
        )
    }

    /// The same, with the TCP and TLS ports from `pick`.
    fn start_on(
        cores: usize,
        route: SocketAddr,
        route_protocol: Protocol,
        tls: Option<Tls>,
        first_port: u16,
        tune: impl FnOnce(&mut StreamConfig),
        mut pick: impl FnMut() -> u16,
    ) -> Self {
        let mut base = StreamConfig {
            tls,
            ..StreamConfig::default()
        };
        tune(&mut base);
        // A port picked free may be taken by a test beside this one before
        // the server binds it: then the server ends at once, and starts
        // again on other ports.
        for _ in 0..5 {
            let sockets = bind_udp("127.0.0.1:0".parse().unwrap(), cores).unwrap();
            let udp = sockets[0].local_addr().unwrap();
            let tcp: SocketAddr = format!("127.0.0.1:{}", pick()).parse().unwrap();
            let tls_address: SocketAddr = format!("127.0.0.1:{}", pick()).parse().unwrap();
            let streams = StreamConfig {
                tcp: Some(tcp),
                tls_listen: base.tls.is_some().then_some(tls_address),
                ..base.clone()
            };
            let config = Config {
                port: udp.port(),
                advertise_v4: Some("127.0.0.1".parse().unwrap()),
                advertise_v6: None,
                route,
                route_protocol,
                tcp_port: tcp.port(),
                tls_port: tls_address.port(),
                timers: Default::default(),
                session_timers: Some(Default::default()),
                timer_c: sip_server::TIMER_C,
                core: 0,
                signals: Default::default(),
                admission: Default::default(),
                calling: Default::default(),
            };
            let stop = Arc::new(Stop::new());
            let flag = stop.clone();
            let thread = std::thread::spawn(move || {
                let (relay, events) = Relay::start(media_relay::Config {
                    addresses: vec!["127.0.0.1".parse().unwrap()],
                    ports: (first_port, first_port + 99),
                    ..Default::default()
                })
                .unwrap();
                if cores == 1 {
                    let socket = sockets.into_iter().next().unwrap();
                    run_with(config, socket, streams, &relay, &events, &flag, Vec::new())
                } else {
                    run_cores(config, sockets, streams, &relay, &events, &flag, &|_| {
                        Vec::new()
                    })
                }
            });
            // Until the server answers on its TCP port: whatever else
            // holds the port does not.
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if thread.is_finished() {
                    match thread.join().unwrap() {
                        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => break,
                        other => panic!("telesto ended as it started: {other:?}"),
                    }
                }
                if answers_options(tcp) {
                    return Self {
                        udp,
                        tcp,
                        tls: tls_address,
                        stop,
                        thread,
                    };
                }
                assert!(Instant::now() < deadline, "telesto did not start");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        panic!("no free ports for telesto in five tries");
    }

    fn stop(self) -> Stats {
        self.stop.now();
        self.thread.join().unwrap().unwrap()
    }

    /// Whether the server stops by itself within `within`, as after a
    /// drain.
    fn ended_within(&self, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        while !self.thread.is_finished() {
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        true
    }

    /// The counts of a server that stopped.
    fn ended(self) -> Stats {
        self.thread.join().unwrap().unwrap()
    }
}

fn timed(stream: &TcpStream, seconds: u64) {
    stream
        .set_read_timeout(Some(Duration::from_secs(seconds)))
        .unwrap();
}

/// The first connection to `listener` within a few seconds.
fn accept(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                timed(&stream, 5);
                return stream;
            }
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            Err(error) => panic!("telesto never connected: {error}"),
        }
    }
}

fn tcp_to(address: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(address).unwrap();
    timed(&stream, 5);
    stream
}

fn tls_client(
    pki: &Pki,
    names: &[&str],
    roots: &CertificateDer<'static>,
    to: SocketAddr,
) -> Box<dyn Wire> {
    Box::new(tls_over(&client_config(pki, names, roots, None), to))
}

/// A client's TLS settings, which keep its tickets for resumption; its
/// certificate valid until `end` if given.
fn client_config(
    pki: &Pki,
    names: &[&str],
    roots: &CertificateDer<'static>,
    end: Option<std::time::SystemTime>,
) -> Arc<rustls::ClientConfig> {
    let mut store = rustls::RootCertStore::empty();
    store.add(roots.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(store);
    let config = if names.is_empty() {
        builder.with_no_client_auth()
    } else {
        let (chain, key) = pki.leaf_until(names, end);
        builder.with_client_auth_cert(chain, key).unwrap()
    };
    Arc::new(config)
}

type TlsStream = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

fn tls_over(config: &Arc<rustls::ClientConfig>, to: SocketAddr) -> TlsStream {
    let name = ServerName::IpAddress(to.ip().into());
    let connection = rustls::ClientConnection::new(config.clone(), name).unwrap();
    rustls::StreamOwned::new(connection, tcp_to(to))
}

fn tls_server(pki: &Pki, names: &[&str], stream: TcpStream) -> Box<dyn Wire> {
    let config = server_config(pki, names, None);
    let connection = rustls::ServerConnection::new(config).unwrap();
    Box::new(rustls::StreamOwned::new(connection, stream))
}

/// A callee's TLS settings, which resume sessions; its certificate valid
/// until `end` if given.
fn server_config(
    pki: &Pki,
    names: &[&str],
    end: Option<std::time::SystemTime>,
) -> Arc<rustls::ServerConfig> {
    let (chain, key) = pki.leaf_until(names, end);
    let mut store = rustls::RootCertStore::empty();
    store.add(pki.root.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(store),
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
    let mut config = config;
    config.ticketer = rustls::crypto::ring::Ticketer::new().unwrap();
    Arc::new(config)
}

fn invite(transport: &str, me: SocketAddr, to: SocketAddr) -> String {
    message(
        &format!(
            "INVITE sip:4100@{to};transport={} SIP/2.0",
            transport.to_lowercase()
        ),
        &[
            (
                "Via",
                &format!("SIP/2.0/{transport} {me};branch=z9hG4bKcaller1"),
            ),
            ("Max-Forwards", "70"),
            ("From", &format!("<sip:alice@{me}>;tag=alice1")),
            ("To", &format!("<sip:4100@{to}>")),
            ("Call-ID", "call-1@test"),
            ("CSeq", "1 INVITE"),
            (
                "Contact",
                &format!("<sip:alice@{me};transport={}>", transport.to_lowercase()),
            ),
        ],
        &sdp(40_000),
    )
}

fn in_dialog(
    method: &str,
    transport: &str,
    me: SocketAddr,
    to: SocketAddr,
    to_header: &str,
    cseq: u32,
    branch: &str,
) -> String {
    message(
        &format!("{method} sip:telesto@{to} SIP/2.0"),
        &[
            (
                "Via",
                &format!("SIP/2.0/{transport} {me};branch=z9hG4bK{branch}"),
            ),
            ("Max-Forwards", "70"),
            ("From", &format!("<sip:alice@{me}>;tag=alice1")),
            ("To", to_header),
            ("Call-ID", "call-1@test"),
            ("CSeq", &format!("{cseq} {method}")),
        ],
        "",
    )
}

/// A whole call, the caller connecting to telesto and telesto to the
/// callee, over `transport`; then the caller hangs up.
fn call(
    transport: &str,
    mut caller: Peer,
    caller_address: SocketAddr,
    server: SocketAddr,
    callee: impl FnOnce() -> Peer,
) {
    caller.send(&invite(transport, caller_address, server));
    caller.expect("SIP/2.0 100");

    let mut callee = callee();
    let incoming = callee.expect("INVITE ");
    assert!(
        header(&incoming, "Via").starts_with(&format!("SIP/2.0/{transport} 127.0.0.1:")),
        "{incoming}"
    );
    assert!(
        incoming
            .lines()
            .next()
            .unwrap()
            .contains(&format!(";transport={}", transport.to_lowercase())),
        "{incoming}"
    );
    let contact = format!(
        "sip:bob@127.0.0.1:5999;transport={}",
        transport.to_lowercase()
    );
    callee.send(&response(&incoming, "180 Ringing", "bob1", &contact, ""));
    caller.expect("SIP/2.0 180");
    callee.send(&response(
        &incoming,
        "200 OK",
        "bob1",
        &contact,
        &sdp(40_002),
    ));
    let ok = caller.expect("SIP/2.0 200");
    assert!(
        header(&ok, "Contact").contains(&format!(";transport={}", transport.to_lowercase())),
        "{ok}"
    );
    callee.expect("ACK ");
    let to = header(&ok, "To").to_owned();
    caller.send(&in_dialog(
        "ACK",
        transport,
        caller_address,
        server,
        &to,
        1,
        "ack1",
    ));

    // The caller hangs up; the BYE goes on to the callee on the same
    // connection, and each gets its 200.
    caller.send(&in_dialog(
        "BYE",
        transport,
        caller_address,
        server,
        &to,
        2,
        "bye1",
    ));
    let bye = callee.expect("BYE ");
    callee.send(&response(&bye, "200 OK", "bob1", &contact, ""));
    let done = caller.expect("SIP/2.0 200");
    assert!(header(&done, "CSeq").ends_with("BYE"), "{done}");
}

#[test]
fn a_call_over_tcp_both_ways() {
    let callee = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = Server::start(
        callee.local_addr().unwrap(),
        Protocol::Tcp,
        None,
        33_000,
        |_| {},
    );
    let stream = tcp_to(server.tcp);
    let me = stream.local_addr().unwrap();
    call("TCP", Peer::new(Box::new(stream)), me, server.tcp, || {
        Peer::new(Box::new(accept(&callee)))
    });
    let stats = server.stop();
    assert_eq!(stats.calls_ended, 1, "{stats:?}");
    assert_eq!(stats.streams.accepted, 2, "the caller, and the start probe");
    assert_eq!(stats.streams.opened, 1, "to the callee");
    assert_eq!(stats.streams.framing, 0);
}

#[test]
fn a_call_over_tls_both_ways_with_certificates_checked() {
    let pki = Pki::new();
    let callee = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = Server::start(
        callee.local_addr().unwrap(),
        Protocol::Tls,
        Some(pki.tls(&["127.0.0.1"])),
        33_200,
        |_| {},
    );
    let caller = tls_client(&pki, &["caller.test"], &pki.root, server.tls);
    // The address the caller's Via names; any will do over TLS, as
    // answers go back on the connection.
    let me: SocketAddr = "127.0.0.1:5998".parse().unwrap();
    call("TLS", Peer::new(caller), me, server.tls, || {
        Peer::new(tls_server(&pki, &["127.0.0.1"], accept(&callee)))
    });
    let stats = server.stop();
    assert_eq!(stats.calls_ended, 1, "{stats:?}");
    assert_eq!(stats.streams.opened, 1);
    assert_eq!(stats.streams.failed, 0, "{:?}", stats.streams);
}

/// TLS is mutual: a peer with no certificate, or one from another
/// authority, gets no call through.
#[test]
fn a_tls_peer_without_a_trusted_certificate_is_refused() {
    let pki = Pki::new();
    let stranger = Pki::new();
    let server = Server::start(
        "127.0.0.1:9".parse().unwrap(),
        Protocol::Tls,
        Some(pki.tls(&["127.0.0.1"])),
        33_400,
        |_| {},
    );
    let me: SocketAddr = "127.0.0.1:5998".parse().unwrap();
    for (who, names) in [(&stranger, &["caller.test"][..]), (&pki, &[][..])] {
        let mut caller = Peer::new(tls_client(who, names, &pki.root, server.tls));
        let _ = caller
            .wire
            .write_all(invite("TLS", me, server.tls).as_bytes());
        let _ = caller.wire.flush();
        assert_eq!(caller.next(), None, "a call got in");
    }
    // And telesto checks the far side's too: a callee whose
    // certificate is from another authority never gets the INVITE.
    let callee = TcpListener::bind("127.0.0.1:0").unwrap();
    let route = callee.local_addr().unwrap();
    let other = Server::start(
        route,
        Protocol::Tls,
        Some(pki.tls(&["127.0.0.1"])),
        33_600,
        |_| {},
    );
    let mut caller = Peer::new(tls_client(&pki, &["caller.test"], &pki.root, other.tls));
    caller.send(&invite("TLS", me, other.tls));
    caller.expect("SIP/2.0 100");
    let mut fake = Peer::new(tls_server(&stranger, &["127.0.0.1"], accept(&callee)));
    assert_eq!(fake.next(), None, "telesto trusted a stranger");
    let stats = server.stop();
    assert_eq!(stats.calls_started, 0);
    assert!(stats.streams.failed >= 2, "{:?}", stats.streams);
    let stats = other.stop();
    assert!(stats.streams.failed >= 1, "{:?}", stats.streams);
}

/// RFC 5626 keepalives are answered; a stream whose framing breaks is
/// closed, after the answer to what broke it.
#[test]
fn keepalives_are_answered_and_broken_framing_closes_the_stream() {
    let server = Server::start(
        "127.0.0.1:9".parse().unwrap(),
        Protocol::Tcp,
        None,
        33_800,
        |_| {},
    );
    let mut stream = tcp_to(server.tcp);
    stream.write_all(b"\r\n\r\n").unwrap();
    let mut pong = [0u8; 2];
    stream.read_exact(&mut pong).unwrap();
    assert_eq!(&pong, b"\r\n");
    stream
        .write_all(
            b"OPTIONS sip:x SIP/2.0\r\nVia: SIP/2.0/TCP 127.0.0.1:1;branch=z9hG4bKk\r\n\
From: <sip:a@x>;tag=f\r\nTo: <sip:x>\r\nCall-ID: k@x\r\nCSeq: broken\r\n\r\n",
        )
        .unwrap();
    let mut peer = Peer::new(Box::new(stream));
    // A bad header, and no length to skip it by: its 400 still goes out
    // before the stream closes.
    let refused = peer.next().expect("no 400 before the close");
    assert!(refused.starts_with("SIP/2.0 400"), "{refused}");
    assert!(peer.closed(), "still open after a message with no length");
    let stats = server.stop();
    assert_eq!(stats.streams.framing, 1, "{:?}", stats.streams);
}

/// At most `max_connections`: one over is closed at once.
#[test]
fn connections_over_the_limit_are_closed() {
    let server = Server::start(
        "127.0.0.1:9".parse().unwrap(),
        Protocol::Tcp,
        None,
        34_000,
        |streams| streams.max_connections = 2,
    );
    // The start probe has come and gone.
    std::thread::sleep(Duration::from_millis(100));
    let first = tcp_to(server.tcp);
    let second = tcp_to(server.tcp);
    std::thread::sleep(Duration::from_millis(100));
    let third = tcp_to(server.tcp);
    let mut peer = Peer::new(Box::new(third));
    assert!(peer.closed(), "a third connection was kept");
    for stream in [first, second] {
        timed(&stream, 1);
        let mut peer = Peer::new(Box::new(stream));
        assert!(!peer.closed(), "one within the limit was closed");
    }
    let stats = server.stop();
    assert!(stats.streams.refused >= 1, "{:?}", stats.streams);
}

/// A connection that never finishes its TLS handshake, one taken over TCP
/// that sends no message, and one that falls idle, are closed.
#[test]
fn idle_and_unfinished_connections_are_closed() {
    let pki = Pki::new();
    let server = Server::start(
        "127.0.0.1:9".parse().unwrap(),
        Protocol::Tcp,
        Some(pki.tls(&["127.0.0.1"])),
        34_200,
        |streams| {
            streams.open_within = Duration::from_secs(1);
            streams.idle = Duration::from_secs(4);
        },
    );
    let started = Instant::now();
    let silent_tls = tcp_to(server.tls);
    let silent_tcp = tcp_to(server.tcp);
    let idle = tcp_to(server.tcp);
    // `idle`, and the sweep each second, take up to 5 s.
    timed(&idle, 8);
    let mut idle = Peer::new(Box::new(idle));
    idle.send("\r\n\r\n");
    let mut peer = Peer::new(Box::new(silent_tls));
    assert!(peer.closed(), "a TLS connection with no handshake stayed");
    let mut peer = Peer::new(Box::new(silent_tcp));
    assert!(peer.closed(), "a TCP connection that said nothing stayed");
    // By `open_within` and the sweep each second, well before `idle`.
    assert!(started.elapsed() < Duration::from_secs(3));
    // The keepalive counts as a message: this one stays until it idles.
    let mut pong = [0u8; 2];
    idle.wire.read_exact(&mut pong).unwrap();
    assert!(idle.closed(), "an idle connection stayed");
    assert!(started.elapsed() >= Duration::from_secs(4));
    let stats = server.stop();
    assert!(stats.streams.failed >= 2, "{:?}", stats.streams);
    assert_eq!(stats.streams.idle, 1, "{:?}", stats.streams);
}

/// The UDP side still works with streams beside it.
#[test]
fn udp_still_answers_beside_the_streams() {
    let server = Server::start(
        "127.0.0.1:9".parse().unwrap(),
        Protocol::Tcp,
        None,
        34_400,
        |_| {},
    );
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let me = socket.local_addr().unwrap();
    let options = message(
        "OPTIONS sip:telesto@127.0.0.1 SIP/2.0",
        &[
            ("Via", &format!("SIP/2.0/UDP {me};branch=z9hG4bKu1")),
            ("Max-Forwards", "70"),
            ("From", "<sip:a@127.0.0.1>;tag=u"),
            ("To", "<sip:telesto@127.0.0.1>"),
            ("Call-ID", "u1@test"),
            ("CSeq", "1 OPTIONS"),
        ],
        "",
    );
    socket.send_to(options.as_bytes(), server.udp).unwrap();
    let mut buffer = [0u8; 4096];
    let (length, _) = socket.recv_from(&mut buffer).unwrap();
    assert!(buffer[..length].starts_with(b"SIP/2.0 200"));
    server.stop();
}

/// CPU per TLS handshake, both ends in this thread with no sockets: full and
/// resumed. `cargo test --release -p sip-server
/// --test net tls_handshake_cost -- --ignored --nocapture`.
#[test]
#[ignore]
fn tls_handshake_cost() {
    let pki = Pki::new();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut store = rustls::RootCertStore::empty();
    store.add(pki.root.clone()).unwrap();
    let store = Arc::new(store);
    let server = |resume: bool| {
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            store.clone(),
            provider.clone(),
        )
        .build()
        .unwrap();
        let (chain, key) = pki.leaf(&["127.0.0.1"]);
        let mut config = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .unwrap();
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        if resume {
            config.ticketer = rustls::crypto::ring::Ticketer::new().unwrap();
        } else {
            config.send_tls13_tickets = 0;
        }
        Arc::new(config)
    };
    let client = |version: &'static rustls::SupportedProtocolVersion, resume: bool| {
        let (chain, key) = pki.leaf(&["caller.test"]);
        let mut config = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(store.clone())
            .with_client_auth_cert(chain, key)
            .unwrap();
        if !resume {
            config.resumption = rustls::client::Resumption::disabled();
        }
        Arc::new(config)
    };
    let name = ServerName::IpAddress(std::net::IpAddr::from([127, 0, 0, 1]).into());
    // One handshake, and the tickets that follow it.
    let handshake = |client: &Arc<rustls::ClientConfig>, server: &Arc<rustls::ServerConfig>| {
        let mut c = rustls::ClientConnection::new(client.clone(), name.clone()).unwrap();
        let mut s = rustls::ServerConnection::new(server.clone()).unwrap();
        let mut moved = true;
        while moved {
            moved = false;
            let mut bytes = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut bytes).unwrap();
            }
            if !bytes.is_empty() {
                moved = true;
                let mut slice = &bytes[..];
                while !slice.is_empty() {
                    s.read_tls(&mut slice).unwrap();
                    s.process_new_packets().unwrap();
                }
            }
            let mut bytes = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut bytes).unwrap();
            }
            if !bytes.is_empty() {
                moved = true;
                let mut slice = &bytes[..];
                while !slice.is_empty() {
                    c.read_tls(&mut slice).unwrap();
                    c.process_new_packets().unwrap();
                }
            }
        }
        assert!(!c.is_handshaking() && !s.is_handshaking());
        c.handshake_kind()
    };
    let rounds = 2_000;
    for (label, version, resume) in [
        ("TLS 1.3 full", &rustls::version::TLS13, false),
        ("TLS 1.3 resumed", &rustls::version::TLS13, true),
    ] {
        let (client, server) = (client(version, resume), server(resume));
        handshake(&client, &server);
        let started = Instant::now();
        let mut kind = None;
        for _ in 0..rounds {
            kind = handshake(&client, &server);
        }
        let micros = started.elapsed().as_secs_f64() * 1e6 / f64::from(rounds);
        println!("HANDSHAKE {label}: {micros:.0} us, both ends, last {kind:?}");
    }
}

/// An OPTIONS over a TLS stream, and its answer: the stream works, and the
/// session's tickets have come.
fn options_over(stream: &mut TlsStream, me: SocketAddr) -> Option<String> {
    let options = message(
        "OPTIONS sip:telesto@127.0.0.1 SIP/2.0",
        &[
            (
                "Via",
                &format!("SIP/2.0/TLS {me};branch=z9hG4bKr{}", me.port()),
            ),
            ("Max-Forwards", "70"),
            ("From", "<sip:a@127.0.0.1>;tag=r"),
            ("To", "<sip:telesto@127.0.0.1>"),
            ("Call-ID", &format!("r{}@test", me.port())),
            ("CSeq", "1 OPTIONS"),
        ],
        "",
    );
    stream.write_all(options.as_bytes()).ok()?;
    stream.flush().ok()?;
    // One answer with no body, read to its blank line.
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    while find(&buffer, b"\r\n\r\n").is_none() {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(count) => buffer.extend_from_slice(&chunk[..count]),
        }
    }
    Some(String::from_utf8_lossy(&buffer).into_owned())
}

/// A peer that connects again resumes its TLS session (one round trip and
/// about 2.4 times less CPU than a full handshake), within `resume_for`.
#[test]
fn a_peer_that_connects_again_resumes_its_tls_session() {
    let pki = Pki::new();
    let server = Server::start(
        "127.0.0.1:9".parse().unwrap(),
        Protocol::Tls,
        Some(pki.tls(&["127.0.0.1"])),
        34_600,
        |_| {},
    );
    let config = client_config(&pki, &["caller.test"], &pki.root, None);
    let me: SocketAddr = "127.0.0.1:5998".parse().unwrap();
    for (round, kind) in [
        (0, rustls::HandshakeKind::Full),
        (1, rustls::HandshakeKind::Resumed),
    ] {
        let mut stream = tls_over(&config, server.tls);
        let answer = options_over(&mut stream, me).expect("no answer");
        assert!(answer.starts_with("SIP/2.0 200"), "{answer}");
        assert_eq!(stream.conn.handshake_kind(), Some(kind), "round {round}");
    }
    let stats = server.stop();
    assert_eq!(stats.streams.resumed, 1, "{:?}", stats.streams);
}

/// A resumed session never outlives its peer's certificate: a caller
/// whose certificate ended since its session began is refused, though its
/// ticket is still within `resume_for`.
#[test]
fn a_resumed_session_ends_with_the_peer_s_certificate() {
    let pki = Pki::new();
    let server = Server::start(
        "127.0.0.1:9".parse().unwrap(),
        Protocol::Tls,
        Some(pki.tls(&["127.0.0.1"])),
        34_800,
        |_| {},
    );
    let end = std::time::SystemTime::now() + Duration::from_secs(2);
    let config = client_config(&pki, &["caller.test"], &pki.root, Some(end));
    let me: SocketAddr = "127.0.0.1:5998".parse().unwrap();
    let mut stream = tls_over(&config, server.tls);
    assert!(options_over(&mut stream, me).is_some_and(|a| a.starts_with("SIP/2.0 200")));
    drop(stream);
    std::thread::sleep(Duration::from_secs(4));
    let mut stream = tls_over(&config, server.tls);
    assert_eq!(
        options_over(&mut stream, me),
        None,
        "an ended certificate got in"
    );
    assert_eq!(
        stream.conn.handshake_kind(),
        Some(rustls::HandshakeKind::Resumed),
        "not a resumption: the test tests nothing"
    );
    let stats = server.stop();
    assert_eq!(stats.streams.resumed, 0, "{:?}", stats.streams);
    assert!(stats.streams.failed >= 1, "{:?}", stats.streams);
}

/// The same toward a callee: telesto resumes its session to the route,
/// and refuses it once the callee's certificate has ended.
#[test]
fn telesto_resumes_to_the_route_until_its_certificate_ends() {
    let pki = Pki::new();
    let callee = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = Server::start(
        callee.local_addr().unwrap(),
        Protocol::Tls,
        Some(pki.tls(&["127.0.0.1"])),
        35_000,
        |_| {},
    );
    let end = std::time::SystemTime::now() + Duration::from_secs(3);
    let callee_config = server_config(&pki, &["127.0.0.1"], Some(end));
    let caller = client_config(&pki, &["caller.test"], &pki.root, None);
    let me: SocketAddr = "127.0.0.1:5998".parse().unwrap();
    let tls = server.tls;
    // Each call opens a new connection to the callee, which it closes;
    // telesto is given time to see it closed.
    let call = |id: &str| -> Option<String> {
        std::thread::sleep(Duration::from_millis(300));
        let mut caller_stream = Peer::new(Box::new(tls_over(&caller, tls)));
        // A call of its own: its Call-ID, and its branch.
        let invite = invite("TLS", me, tls)
            .replace("call-1@test", id)
            .replace("z9hG4bKcaller1", &format!("z9hG4bK{}", &id[..2]));
        caller_stream.send(&invite);
        caller_stream.expect("SIP/2.0 100");
        let stream = accept(&callee);
        let connection = rustls::ServerConnection::new(callee_config.clone()).unwrap();
        let mut callee_stream = Peer::new(Box::new(rustls::StreamOwned::new(connection, stream)));
        callee_stream.next()
    };
    assert!(call("c1@test").is_some_and(|text| text.starts_with("INVITE ")));
    assert!(call("c2@test").is_some_and(|text| text.starts_with("INVITE ")));
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(call("c3@test"), None, "an ended certificate was taken");
    let stats = server.stop();
    assert_eq!(
        stats.streams.resumed, 3,
        "the second call's to the callee, and the second and third callers': {:?}",
        stats.streams
    );
    assert!(stats.streams.failed >= 1, "{:?}", stats.streams);
}

/// No session is resumed after `resume_for`: the next connection makes a
/// full handshake.
#[test]
fn no_session_is_resumed_after_its_time() {
    let pki = Pki::new();
    let server = Server::start(
        "127.0.0.1:9".parse().unwrap(),
        Protocol::Tls,
        Some(pki.tls_for(&["127.0.0.1"], Duration::from_secs(2))),
        35_200,
        |_| {},
    );
    let config = client_config(&pki, &["caller.test"], &pki.root, None);
    let me: SocketAddr = "127.0.0.1:5998".parse().unwrap();
    let mut stream = tls_over(&config, server.tls);
    assert!(options_over(&mut stream, me).is_some());
    drop(stream);
    std::thread::sleep(Duration::from_secs(3));
    let mut stream = tls_over(&config, server.tls);
    assert!(options_over(&mut stream, me).is_some());
    assert_eq!(
        stream.conn.handshake_kind(),
        Some(rustls::HandshakeKind::Full)
    );
    let stats = server.stop();
    assert_eq!(stats.streams.resumed, 0, "{:?}", stats.streams);
}

/// Over real connections: a caller that sends its INVITE and closes
/// its connection gets its answers on a connection telesto opens to the
/// address in its Via, and the callee's hang-up reaches it there too, the
/// address in its Contact.
#[test]
fn a_caller_that_closed_its_connection_is_reached_where_it_listens() {
    let callee = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = Server::start(
        callee.local_addr().unwrap(),
        Protocol::Tcp,
        None,
        35_400,
        |_| {},
    );
    let listens = TcpListener::bind("127.0.0.1:0").unwrap();
    let home = listens.local_addr().unwrap();
    let mut caller = Peer::new(Box::new(tcp_to(server.tcp)));
    // Via and Contact name where it listens, not the port it sends from.
    caller.send(&invite("TCP", home, server.tcp));
    caller.expect("SIP/2.0 100");
    drop(caller);

    let mut callee = Peer::new(Box::new(accept(&callee)));
    let incoming = callee.expect("INVITE ");
    let contact = "sip:bob@127.0.0.1:5999;transport=tcp";
    callee.send(&response(
        &incoming,
        "200 OK",
        "bob1",
        contact,
        &sdp(40_002),
    ));
    callee.expect("ACK ");

    let mut back = Peer::new(Box::new(accept(&listens)));
    let ok = back.expect("SIP/2.0 200");
    let to = header(&ok, "To").to_owned();
    back.send(&in_dialog("ACK", "TCP", home, server.tcp, &to, 1, "ack1"));

    // The callee hangs up; telesto's BYE reaches the caller on the
    // connection it opened, and the caller answers there.
    let bye = message(
        &format!("BYE sip:telesto@{} SIP/2.0", server.tcp),
        &[
            ("Via", "SIP/2.0/TCP 127.0.0.1:5999;branch=z9hG4bKcbye"),
            ("Max-Forwards", "70"),
            ("From", header(&incoming, "To")),
            ("To", header(&incoming, "From")),
            ("Call-ID", header(&incoming, "Call-ID")),
            ("CSeq", "2 BYE"),
        ],
        "",
    );
    let bye = bye.replace(
        &format!("From: {}", header(&incoming, "To")),
        &format!("From: {};tag=bob1", header(&incoming, "To")),
    );
    callee.send(&bye);
    callee.expect("SIP/2.0 200");
    let ours = back.expect("BYE ");
    back.send(&response(&ours, "200 OK", "x", "sip:alice@127.0.0.1", ""));
    let stats = server.stop();
    assert_eq!(stats.calls_ended, 1, "{stats:?}");
    assert_eq!(
        stats.streams.opened, 2,
        "to the callee and back to the caller"
    );
}

/// Over real connections: a route over TCP where nothing listens,
/// and one over TLS whose certificate we do not trust. The caller hears
/// 503 at once, not after Timer B's 32 s.
#[test]
fn an_unreachable_route_fails_the_call_at_once() {
    let pki = Pki::new();
    let stranger = Pki::new();
    // Nothing listens on a port just freed.
    let nobody: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let untrusted = TcpListener::bind("127.0.0.1:0").unwrap();
    let untrusted_address = untrusted.local_addr().unwrap();
    // The untrusted callee answers TLS with a certificate from elsewhere.
    let stranger_config = server_config(&stranger, &["127.0.0.1"], None);
    std::thread::spawn(move || {
        if let Ok((stream, _)) = untrusted.accept() {
            let connection = rustls::ServerConnection::new(stranger_config).unwrap();
            let mut wire = rustls::StreamOwned::new(connection, stream);
            let mut chunk = [0u8; 1024];
            let _ = wire.read(&mut chunk);
        }
    });
    for (route, protocol, port) in [
        (nobody, Protocol::Tcp, 35_600),
        (untrusted_address, Protocol::Tls, 35_800),
    ] {
        let tls = (protocol == Protocol::Tls).then(|| pki.tls(&["127.0.0.1"]));
        let server = Server::start(route, protocol, tls, port, |_| {});
        let me: SocketAddr = "127.0.0.1:5998".parse().unwrap();
        let mut caller = Peer::new(Box::new(tcp_to(server.tcp)));
        let started = Instant::now();
        caller.send(&invite("TCP", me, server.tcp));
        let failed = caller.expect("SIP/2.0 5");
        assert!(failed.starts_with("SIP/2.0 503"), "{protocol:?}: {failed}");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{protocol:?}: {:?}",
            started.elapsed()
        );
        let stats = server.stop();
        assert!(stats.transport_failures >= 1, "{protocol:?}: {stats:?}");
    }
}

/// A connected UDP socket as a `Wire`: one datagram per read and write.
struct Datagrams(UdpSocket);

impl Read for Datagrams {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.0.recv(buffer)
    }
}

impl Write for Datagrams {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.send(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A UDP peer that talks to `to` only, and its address.
fn udp_peer(to: SocketAddr) -> (Peer, SocketAddr) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket.connect(to).unwrap();
    let me = socket.local_addr().unwrap();
    (Peer::new(Box::new(Datagrams(socket))), me)
}

/// A whole call with Call-ID `id`: the caller on `transport`, the callee
/// on UDP at `callee_address`, which it says in its Contact; the caller
/// hangs up.
fn call_through(
    id: &str,
    transport: &str,
    caller: &mut Peer,
    me: SocketAddr,
    server: SocketAddr,
    callee: &mut Peer,
    callee_address: SocketAddr,
) {
    let up = call_up(id, transport, caller, me, server, callee, callee_address);
    caller.send(&up.fresh(in_dialog("BYE", transport, me, server, &up.to, 2, "bye1")));
    let bye = callee.expect("BYE ");
    callee.send(&response(&bye, "200 OK", "bob1", &up.contact, ""));
    let done = caller.expect("SIP/2.0 200");
    assert!(header(&done, "CSeq").ends_with("BYE"), "{done}");
}

/// A call that is up: what its caller's in-dialog requests need.
struct Up {
    id: String,
    branch: String,
    /// The To of our 200, with our tag.
    to: String,
    /// The callee's Contact.
    contact: String,
}

impl Up {
    /// A message of the template call made this call's.
    fn fresh(&self, text: String) -> String {
        let branch = &self.branch;
        text.replace("call-1@test", &self.id)
            .replace("z9hG4bKcaller1", &format!("z9hG4bKcaller{branch}"))
            .replace("z9hG4bKack1", &format!("z9hG4bKack{branch}"))
            .replace("z9hG4bKbye1", &format!("z9hG4bKbye{branch}"))
    }
}

/// `call_through` up to the caller's ACK: the call is up.
fn call_up(
    id: &str,
    transport: &str,
    caller: &mut Peer,
    me: SocketAddr,
    server: SocketAddr,
    callee: &mut Peer,
    callee_address: SocketAddr,
) -> Up {
    let mut up = Up {
        id: id.to_owned(),
        branch: id.replace('@', "."),
        to: String::new(),
        contact: format!("sip:bob@{callee_address}"),
    };
    caller.send(&up.fresh(invite(transport, me, server)));
    caller.expect("SIP/2.0 100");
    let incoming = callee.expect("INVITE ");
    assert!(!header(&incoming, "Call-ID").is_empty());
    callee.send(&response(&incoming, "180 Ringing", "bob1", &up.contact, ""));
    caller.expect("SIP/2.0 180");
    callee.send(&response(
        &incoming,
        "200 OK",
        "bob1",
        &up.contact,
        &sdp(40_002),
    ));
    let ok = caller.expect("SIP/2.0 200");
    assert_eq!(header(&ok, "Call-ID"), id);
    callee.expect("ACK ");
    up.to = header(&ok, "To").to_owned();
    caller.send(&up.fresh(in_dialog("ACK", transport, me, server, &up.to, 1, "ack1")));
    up
}

/// Four cores on one UDP port: calls from callers on many ports
/// reach whichever core the kernel picks, and each call is handled by the
/// core that owns its Call-ID.
#[test]
fn four_cores_carry_calls_over_udp() {
    let callee_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let callee_address = callee_socket.local_addr().unwrap();
    let server = Server::start_cores(4, callee_address, Protocol::Udp, None, 35_000, |_| {});
    callee_socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    callee_socket.connect(server.udp).unwrap();
    let mut callee = Peer::new(Box::new(Datagrams(callee_socket)));
    for n in 0..16 {
        let (mut caller, me) = udp_peer(server.udp);
        let id = format!("udp-{n}@test");
        call_through(
            &id,
            "UDP",
            &mut caller,
            me,
            server.udp,
            &mut callee,
            callee_address,
        );
    }
    let stats = server.stop();
    assert_eq!(stats.calls_ended, 16, "{stats:?}");
    assert!(stats.forwarded > 0, "{stats:?}");
    assert_eq!(stats.forward_drops, 0, "{stats:?}");
}

/// Four cores on one TCP port: each caller's connection is taken by one
/// core, its calls are owned by others, and their answers go back on the
/// connection through the core that holds it.
#[test]
fn four_cores_carry_calls_from_tcp_connections() {
    let callee_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let callee_address = callee_socket.local_addr().unwrap();
    let server = Server::start_cores(4, callee_address, Protocol::Udp, None, 35_200, |_| {});
    callee_socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    callee_socket.connect(server.udp).unwrap();
    let mut callee = Peer::new(Box::new(Datagrams(callee_socket)));
    for n in 0..8 {
        let stream = tcp_to(server.tcp);
        let me = stream.local_addr().unwrap();
        let mut caller = Peer::new(Box::new(stream));
        for m in 0..3 {
            let id = format!("tcp-{n}-{m}@test");
            call_through(
                &id,
                "TCP",
                &mut caller,
                me,
                server.tcp,
                &mut callee,
                callee_address,
            );
        }
    }
    let stats = server.stop();
    assert_eq!(stats.calls_ended, 24, "{stats:?}");
    assert!(stats.forwarded > 0, "{stats:?}");
    assert_eq!(stats.forward_drops, 0, "{stats:?}");
    assert_eq!(stats.streams.framing, 0, "{:?}", stats.streams);
}

/// A module that panics on its core's first turn.
struct Panics;

impl signal::Module for Panics {
    fn kinds(&self) -> &[signal::Kind] {
        &[]
    }
    fn signal(&mut self, _: &signal::Signal<'_>, _: &mut signal::Actions) -> signal::Verdict {
        signal::Verdict::NotMine
    }
    fn poll(&mut self, _: Instant, _: &mut signal::Actions) {
        panic!("a module failed");
    }
}

/// A core that panics stops the node, whichever core it is: no core runs
/// on without it, and `run_cores` does not wait for them forever.
#[test]
fn a_core_that_panics_stops_them_all() {
    for failing in [0usize, 2] {
        let sockets = bind_udp("127.0.0.1:0".parse().unwrap(), 3).unwrap();
        let udp = sockets[0].local_addr().unwrap();
        let config = Config {
            port: udp.port(),
            advertise_v4: Some("127.0.0.1".parse().unwrap()),
            advertise_v6: None,
            route: "127.0.0.1:9".parse().unwrap(),
            route_protocol: Protocol::Udp,
            tcp_port: udp.port(),
            tls_port: 5061,
            timers: Default::default(),
            session_timers: None,
            timer_c: sip_server::TIMER_C,
            core: 0,
            signals: Default::default(),
            admission: Default::default(),
            calling: Default::default(),
        };
        let stop = Arc::new(Stop::new());
        let flag = stop.clone();
        let thread = std::thread::spawn(move || {
            let (relay, events) = Relay::start(media_relay::Config {
                addresses: vec!["127.0.0.1".parse().unwrap()],
                ports: (35_400, 35_409),
                ..Default::default()
            })
            .unwrap();
            let modules = move |core: usize| -> Vec<Box<dyn signal::Module>> {
                if core == failing {
                    vec![Box::new(Panics)]
                } else {
                    Vec::new()
                }
            };
            run_cores(
                config,
                sockets,
                StreamConfig::default(),
                &relay,
                &events,
                &flag,
                &modules,
            )
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while !thread.is_finished() {
            if Instant::now() > deadline {
                stop.now();
                panic!("core {failing} panicked and the node ran on");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let outcome = thread.join();
        assert!(
            !matches!(outcome, Ok(Ok(_))),
            "core {failing} panicked and the node said all was well"
        );
    }
}

/// The test server starts even when a port it picked is taken before it
/// binds it, as another test running beside it may do.
#[test]
fn the_test_server_starts_when_its_port_is_taken_meanwhile() {
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let taken_port = taken.local_addr().unwrap().port();
    let mut first = true;
    let server = Server::start_on(
        1,
        "127.0.0.1:9".parse().unwrap(),
        Protocol::Udp,
        None,
        35_900,
        |_| {},
        move || {
            if std::mem::take(&mut first) {
                taken_port
            } else {
                free_port()
            }
        },
    );
    assert_ne!(server.tcp.port(), taken_port);
    server.stop();
    drop(taken);
}

/// The core wakes the relay's worker once per batch of messages, not once
/// per command: a call sends it about ten commands.
#[test]
fn the_relay_is_woken_per_batch_not_per_command() {
    let callee_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let callee_address = callee_socket.local_addr().unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server = socket.local_addr().unwrap();
    let config = Config {
        port: server.port(),
        advertise_v4: Some("127.0.0.1".parse().unwrap()),
        advertise_v6: None,
        route: callee_address,
        route_protocol: Protocol::Udp,
        tcp_port: server.port(),
        tls_port: 5061,
        timers: Default::default(),
        session_timers: None,
        timer_c: sip_server::TIMER_C,
        core: 0,
        signals: Default::default(),
        admission: Default::default(),
        calling: Default::default(),
    };
    let (relay, events) = Relay::start(media_relay::Config {
        addresses: vec!["127.0.0.1".parse().unwrap()],
        ports: (31_500, 31_519),
        ..Default::default()
    })
    .unwrap();
    let stop = Stop::new();
    let before = relay.stats(0).unwrap().woken;
    let stats = std::thread::scope(|scope| {
        // The relay's events stay on this thread, with the core; the peers
        // run beside it.
        scope.spawn(|| {
            callee_socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            callee_socket.connect(server).unwrap();
            let mut callee = Peer::new(Box::new(Datagrams(callee_socket)));
            let (mut caller, me) = udp_peer(server);
            call_through(
                "woken@test",
                "UDP",
                &mut caller,
                me,
                server,
                &mut callee,
                callee_address,
            );
            stop.now();
        });
        run_with(
            config,
            socket,
            StreamConfig::default(),
            &relay,
            &events,
            &stop,
            Vec::new(),
        )
        .unwrap()
    });
    assert_eq!(stats.calls_ended, 1, "{stats:?}");
    let woken = relay.stats(0).unwrap().woken - before;
    assert!(
        (1..=6).contains(&woken),
        "the relay was woken {woken} times for one call"
    );
}

// ---- A stopping node drains ----

/// A drained node, on two cores: new calls and OPTIONS get 503 while the
/// call it has goes on, and the node stops by itself once that call is
/// over, long before the deadline.
#[test]
fn a_draining_node_stops_once_its_calls_are_over() {
    let callee_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let callee_address = callee_socket.local_addr().unwrap();
    let server = Server::start_cores(2, callee_address, Protocol::Udp, None, 36_100, |_| {});
    callee_socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    callee_socket.connect(server.udp).unwrap();
    let mut callee = Peer::new(Box::new(Datagrams(callee_socket)));
    let (mut caller, me) = udp_peer(server.udp);
    let up = call_up(
        "drain@test",
        "UDP",
        &mut caller,
        me,
        server.udp,
        &mut callee,
        callee_address,
    );
    server.stop.drain(Duration::from_secs(30));
    // Each core sees the drain at its next turn, within 20 ms.
    std::thread::sleep(Duration::from_millis(100));

    // Another caller is turned away, on whichever core it reaches.
    for n in 0..4 {
        let (mut late, late_address) = udp_peer(server.udp);
        let refused = Up {
            id: format!("late-{n}@test"),
            branch: format!("late{n}"),
            to: String::new(),
            contact: String::new(),
        };
        late.send(&refused.fresh(invite("UDP", late_address, server.udp)));
        let busy = late.expect("SIP/2.0 ");
        assert!(busy.starts_with("SIP/2.0 503"), "{busy}");
        assert!(!header(&busy, "Retry-After").is_empty());
        // Acknowledged, as a proxy does: until then our 503 is resent.
        late.send(&refused.fresh(in_dialog(
            "ACK",
            "UDP",
            late_address,
            server.udp,
            header(&busy, "To"),
            1,
            "caller1",
        )));
    }
    assert!(
        !answers_options(server.tcp),
        "OPTIONS gets 503 while draining"
    );
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        !server.ended_within(Duration::ZERO),
        "the node waits for its call"
    );

    caller.send(&up.fresh(in_dialog("BYE", "UDP", me, server.udp, &up.to, 2, "bye1")));
    let bye = callee.expect("BYE ");
    callee.send(&response(&bye, "200 OK", "bob1", &up.contact, ""));
    caller.expect("SIP/2.0 200");
    assert!(
        server.ended_within(Duration::from_secs(2)),
        "the node did not stop once drained"
    );
    let stats = server.ended();
    assert_eq!((stats.calls_ended, stats.calls_cut), (1, 0), "{stats:?}");
}

/// A drain has a deadline: then the node ends every call left with BYE
/// both ways, and stops once they are answered.
#[test]
fn a_drain_past_its_deadline_ends_the_calls_left() {
    let callee_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let callee_address = callee_socket.local_addr().unwrap();
    let server = Server::start_cores(2, callee_address, Protocol::Udp, None, 36_200, |_| {});
    callee_socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    callee_socket.connect(server.udp).unwrap();
    let mut callee = Peer::new(Box::new(Datagrams(callee_socket)));
    let (mut caller, me) = udp_peer(server.udp);
    let up = call_up(
        "deadline@test",
        "UDP",
        &mut caller,
        me,
        server.udp,
        &mut callee,
        callee_address,
    );
    let started = Instant::now();
    server.stop.drain(Duration::from_millis(300));
    let to_callee = callee.expect("BYE ");
    let to_caller = caller.expect("BYE ");
    assert!(started.elapsed() >= Duration::from_millis(300));
    callee.send(&response(&to_callee, "200 OK", "bob1", &up.contact, ""));
    caller.send(&response(
        &to_caller,
        "200 OK",
        "alice1",
        "sip:alice@127.0.0.1",
        "",
    ));
    assert!(
        server.ended_within(Duration::from_secs(1)),
        "the node did not stop once its calls were ended"
    );
    let stats = server.ended();
    assert_eq!((stats.calls_ended, stats.calls_cut), (1, 1), "{stats:?}");
}

/// A peer that never answers our BYE holds the node up no longer than a
/// short while past the deadline (`sip_server::LINGER`).
#[test]
fn a_silent_peer_holds_up_a_drain_only_briefly() {
    let callee_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let callee_address = callee_socket.local_addr().unwrap();
    let server = Server::start_cores(1, callee_address, Protocol::Udp, None, 36_300, |_| {});
    callee_socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    callee_socket.connect(server.udp).unwrap();
    let mut callee = Peer::new(Box::new(Datagrams(callee_socket)));
    let (mut caller, me) = udp_peer(server.udp);
    call_up(
        "silent@test",
        "UDP",
        &mut caller,
        me,
        server.udp,
        &mut callee,
        callee_address,
    );
    let started = Instant::now();
    server.stop.drain(Duration::ZERO);
    assert!(
        !server.ended_within(sip_server::LINGER / 2),
        "stopped before its BYEs were answered"
    );
    assert!(
        server.ended_within(sip_server::LINGER + Duration::from_secs(1)),
        "a silent peer held up the drain"
    );
    let stats = server.ended();
    assert!(started.elapsed() >= sip_server::LINGER);
    assert_eq!(stats.calls_cut, 1, "{stats:?}");
}

/// Stopping at once while draining stops at once.
#[test]
fn stopping_at_once_cuts_a_drain_short() {
    let callee_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let callee_address = callee_socket.local_addr().unwrap();
    let server = Server::start_cores(2, callee_address, Protocol::Udp, None, 36_400, |_| {});
    callee_socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    callee_socket.connect(server.udp).unwrap();
    let mut callee = Peer::new(Box::new(Datagrams(callee_socket)));
    let (mut caller, me) = udp_peer(server.udp);
    call_up(
        "cut@test",
        "UDP",
        &mut caller,
        me,
        server.udp,
        &mut callee,
        callee_address,
    );
    server.stop.drain(Duration::from_secs(60));
    std::thread::sleep(Duration::from_millis(50));
    server.stop.now();
    assert!(
        server.ended_within(Duration::from_millis(500)),
        "the node drained on after being told to stop"
    );
    let stats = server.ended();
    assert_eq!(stats.calls_cut, 0, "{stats:?}");
}

/// A drain on four cores with callers on TCP: each call's owner answers
/// its caller through the core that holds the connection, every BYE gets
/// its 200, and the node stops once the last call is over. The last thing
/// a core does before it is drained is to take an answer, which sends
/// nothing on through another core, so the stop loses nothing.
#[test]
fn a_drain_over_tcp_on_several_cores_answers_every_bye() {
    for round in 0..3u16 {
        let callee_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let callee_address = callee_socket.local_addr().unwrap();
        let server = Server::start_cores(
            4,
            callee_address,
            Protocol::Udp,
            None,
            36_500 + round * 100,
            |_| {},
        );
        callee_socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        callee_socket.connect(server.udp).unwrap();
        let mut callee = Peer::new(Box::new(Datagrams(callee_socket)));
        let mut calls = Vec::new();
        for n in 0..8 {
            let stream = tcp_to(server.tcp);
            let me = stream.local_addr().unwrap();
            let mut caller = Peer::new(Box::new(stream));
            let id = format!("handed-{round}-{n}@test");
            let up = call_up(
                &id,
                "TCP",
                &mut caller,
                me,
                server.tcp,
                &mut callee,
                callee_address,
            );
            calls.push((caller, me, up));
        }
        server.stop.drain(Duration::from_secs(30));
        for (caller, me, up) in &mut calls {
            caller.send(&up.fresh(in_dialog("BYE", "TCP", *me, server.tcp, &up.to, 2, "bye1")));
            let bye = callee.expect("BYE ");
            callee.send(&response(&bye, "200 OK", "bob1", &up.contact, ""));
            let done = caller.expect("SIP/2.0 200");
            assert!(header(&done, "CSeq").ends_with("BYE"), "{done}");
        }
        assert!(
            server.ended_within(Duration::from_secs(2)),
            "the node did not stop once drained"
        );
        assert_eq!(server.ended().calls_ended, 8);
    }
}

/// SR-1: a core that datagrams reach faster than it reads them still
/// takes what the other core hands it. One socket floods the node with
/// OPTIONS, which all reach one core. Meanwhile other sockets send a few
/// OPTIONS each; one of these sockets reaches the idle core, which hands
/// about half of them to the flooded core, their owner by Call-ID. Every
/// one is answered while the flood still runs.
#[test]
fn a_flooded_core_still_takes_what_the_other_core_hands_it() {
    let server = Server::start_cores(
        2,
        "127.0.0.1:9".parse().unwrap(),
        Protocol::Udp,
        None,
        37_600,
        |_| {},
    );
    let options = |me: SocketAddr, id: &str| {
        format!(
            "OPTIONS sip:telesto@{} SIP/2.0\r\nVia: SIP/2.0/UDP {me};branch=z9hG4bK{id}\r\n\
Max-Forwards: 70\r\nFrom: <sip:probe@{me}>;tag=p\r\nTo: <sip:telesto@{}>\r\n\
Call-ID: {id}@flood\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n",
            server.udp, server.udp
        )
    };
    let flooding = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let flood_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    flood_socket.connect(server.udp).unwrap();
    let flood_from = flood_socket.local_addr().unwrap();
    let threads: Vec<_> = (0..3)
        .map(|thread| {
            let socket = flood_socket.try_clone().unwrap();
            let flooding = flooding.clone();
            let text = options(flood_from, &format!("f{thread}-NUMBER"));
            std::thread::spawn(move || {
                let mut n = 0usize;
                while flooding.load(std::sync::atomic::Ordering::Relaxed) {
                    // Each a new transaction: a repeat would be absorbed.
                    let text = text.replace("NUMBER", &n.to_string());
                    let _ = socket.send(text.as_bytes());
                    n += 1;
                }
            })
        })
        .collect();
    std::thread::sleep(Duration::from_millis(300));

    const EACH: usize = 16;
    let within = Duration::from_millis(600);
    let probes: Vec<UdpSocket> = (0..12)
        .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let sent_at = Instant::now();
    for (s, socket) in probes.iter().enumerate() {
        let me = socket.local_addr().unwrap();
        for n in 0..EACH {
            let text = options(me, &format!("probe{s}n{n}"));
            socket.send_to(text.as_bytes(), server.udp).unwrap();
        }
    }
    // The answers each socket got in time, while the flood runs.
    let mut answered = vec![0usize; probes.len()];
    let mut buffer = [0u8; 4096];
    for (s, socket) in probes.iter().enumerate() {
        while answered[s] < EACH {
            let left = within.saturating_sub(sent_at.elapsed());
            if left.is_zero() {
                break;
            }
            socket.set_read_timeout(Some(left)).unwrap();
            match socket.recv_from(&mut buffer) {
                // 200, or 503 from the flooded core, which is busy: an
                // answer either way.
                Ok((count, _)) if buffer[..count].starts_with(b"SIP/2.0 ") => answered[s] += 1,
                Ok(_) => {}
                Err(_) => break,
            }
        }
    }
    flooding.store(false, std::sync::atomic::Ordering::Relaxed);
    for thread in threads {
        thread.join().unwrap();
    }
    server.stop();
    // A socket with no answer in time reached the flooded core itself,
    // behind the flood in its socket's queue: that proves nothing. One with
    // any answer reached the idle core, and then all of its probes must
    // have been answered, also those handed to the flooded core.
    for (s, count) in answered.iter().enumerate() {
        assert!(
            *count == 0 || *count == EACH,
            "socket {s}: {count} of {EACH} answered while the other core was flooded: {answered:?}"
        );
    }
}

/// SR-9: connections we open are counted apart from those taken, so a
/// peer that holds every place does not stop our calls to a TCP route.
#[test]
fn peers_that_hold_every_place_do_not_stop_our_own_connections() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let route = listener.local_addr().unwrap();
    let server = Server::start(route, Protocol::Tcp, None, 37_800, |streams| {
        streams.max_connections = 1
    });
    // The start probe has come and gone.
    std::thread::sleep(Duration::from_millis(100));
    // The one place taken, by the caller itself.
    let stream = tcp_to(server.tcp);
    let me = stream.local_addr().unwrap();
    let mut caller = Peer::new(Box::new(stream));
    caller.send(&invite("TCP", me, server.tcp));
    let mut callee = Peer::new(Box::new(accept(&listener)));
    let ours = callee.expect("INVITE ");
    assert!(header(&ours, "Via").contains("TCP"), "{ours}");
    let stats = server.stop();
    assert_eq!(stats.streams.dropped, 0, "{:?}", stats.streams);
}

/// The node's counts can be read while it runs (`Stop::stats`), at most
/// about a second old: a datagram that is no SIP shows as a bad message.
#[test]
fn a_running_node_s_counts_can_be_read() {
    let server = Server::start(
        "127.0.0.1:9".parse().unwrap(),
        Protocol::Udp,
        None,
        38_100,
        |_| {},
    );
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .send_to(b"no SIP at all\r\n\r\n", server.udp)
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while server.stop.stats().bad_messages == 0 {
        assert!(Instant::now() < deadline, "{:?}", server.stop.stats());
        std::thread::sleep(Duration::from_millis(20));
    }
    server.stop();
}
