//! Real calls over real sockets: two scripted phones, telesto and its relay
//! in between. The caller is on IPv4 and the callee on IPv6.

use media_relay::Relay;
use sip_server::{run_with, Admission, Config, Hold, Stats, Stop, StreamConfig};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A scripted SIP phone: one socket for SIP, one for RTP.
struct Phone {
    sip: UdpSocket,
    rtp: UdpSocket,
}

impl Phone {
    fn new(host: &str) -> Self {
        let sip = UdpSocket::bind(format!("{host}:0")).unwrap();
        let rtp = UdpSocket::bind(format!("{host}:0")).unwrap();
        for socket in [&sip, &rtp] {
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
        }
        Self { sip, rtp }
    }

    fn sip_address(&self) -> SocketAddr {
        self.sip.local_addr().unwrap()
    }

    fn rtp_address(&self) -> SocketAddr {
        self.rtp.local_addr().unwrap()
    }

    fn send(&self, text: &str, to: SocketAddr) {
        self.sip.send_to(text.as_bytes(), to).unwrap();
    }

    /// The next SIP message, skipping any whose first line does not start
    /// with `start`, such as retransmissions.
    fn expect(&self, start: &str) -> (String, SocketAddr) {
        loop {
            let mut buffer = [0u8; 4096];
            let (length, from) = self
                .sip
                .recv_from(&mut buffer)
                .unwrap_or_else(|error| panic!("waiting for {start}: {error}"));
            let text = String::from_utf8_lossy(&buffer[..length]).into_owned();
            if text.starts_with(start) {
                return (text, from);
            }
        }
    }

    /// Sends RTP until the other phone hears it, as latching needs each side
    /// to speak first.
    fn rtp_to(&self, to: SocketAddr, other: &Phone) -> Vec<u8> {
        other
            .rtp
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        for sequence in 0..100u16 {
            let mut packet = vec![0x80, 111];
            packet.extend_from_slice(&sequence.to_be_bytes());
            packet.extend_from_slice(&(u32::from(sequence) * 960).to_be_bytes());
            packet.extend_from_slice(&0x1234_5678u32.to_be_bytes());
            packet.extend_from_slice(&[0x42; 80]);
            self.rtp.send_to(&packet, to).unwrap();
            let mut buffer = [0u8; 2048];
            // Skip the empty priming packets and the relay's RTCP reports,
            // which share the port (rtcp-mux).
            while let Ok((length, _)) = other.rtp.recv_from(&mut buffer) {
                if length > 12 && buffer[1] & 0x7f == 111 {
                    return buffer[..length].to_vec();
                }
            }
        }
        panic!("no RTP reached the other phone");
    }
}

/// The value of the first header named `name`.
fn header<'a>(text: &'a str, name: &str) -> &'a str {
    text.lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
        })
        .unwrap_or_else(|| panic!("no {name} in\n{text}"))
}

fn body(text: &str) -> &str {
    text.split_once("\r\n\r\n").map_or("", |(_, body)| body)
}

/// The media address in an SDP body.
fn media_address(sdp: &str) -> SocketAddr {
    let ip = sdp
        .lines()
        .find_map(|line| {
            line.strip_prefix("c=IN IP4 ")
                .or(line.strip_prefix("c=IN IP6 "))
        })
        .unwrap();
    let port = sdp
        .lines()
        .find_map(|line| line.strip_prefix("m=audio "))
        .and_then(|rest| rest.split(' ').next())
        .unwrap();
    SocketAddr::new(ip.parse().unwrap(), port.parse().unwrap())
}

fn sdp(phone: &Phone) -> String {
    let address = phone.rtp_address();
    let family = if address.is_ipv4() { "IP4" } else { "IP6" };
    let ip = address.ip();
    format!(
        "v=0\r\no=phone 1 1 IN {family} {ip}\r\ns=-\r\nc=IN {family} {ip}\r\nt=0 0\r\n\
m=audio {} RTP/AVP 111 101\r\na=rtpmap:111 opus/48000/2\r\n\
a=rtpmap:101 telephone-event/48000\r\na=rtcp-mux\r\n",
        address.port()
    )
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

/// A response to `request`, copying Via, From, To, Call-ID and CSeq.
fn response(
    request: &str,
    code: &str,
    to_tag: Option<&str>,
    contact: Option<&str>,
    body: &str,
) -> String {
    let mut headers = Vec::new();
    for line in request.lines() {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            if ["Via", "From", "Call-ID", "CSeq"].contains(&name) {
                headers.push((name.to_owned(), value.trim().to_owned()));
            } else if name == "To" {
                let value = match to_tag {
                    Some(tag) if !value.contains("tag=") => format!("{};tag={tag}", value.trim()),
                    _ => value.trim().to_owned(),
                };
                headers.push(("To".into(), value));
            }
        }
    }
    if let Some(contact) = contact {
        headers.push(("Contact".into(), format!("<sip:b@{contact}>")));
    }
    let headers: Vec<(&str, &str)> = headers
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_str()))
        .collect();
    message(&format!("SIP/2.0 {code}"), &headers, body)
}

struct Server {
    address: SocketAddr,
    stop: Arc<Stop>,
    thread: std::thread::JoinHandle<Stats>,
}

impl Server {
    fn start(route: SocketAddr, first_port: u16) -> Self {
        Self::start_with(route, first_port, Admission::default())
    }

    fn start_with(route: SocketAddr, first_port: u16, admission: Admission) -> Self {
        Self::start_with_modules(route, first_port, admission, Vec::new)
    }

    /// With modules that consume signals, made on the server's thread.
    fn start_with_modules(
        route: SocketAddr,
        first_port: u16,
        admission: Admission,
        modules: impl FnOnce() -> Vec<Box<dyn signal::Module>> + Send + 'static,
    ) -> Self {
        let socket = UdpSocket::bind("[::]:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        let config = Config {
            port,
            advertise_v4: Some("127.0.0.1".parse().unwrap()),
            advertise_v6: Some("::1".parse().unwrap()),
            route,
            route_protocol: sip_server::Protocol::Udp,
            tcp_port: port,
            tls_port: 5061,
            timers: Default::default(),
            session_timers: Some(Default::default()),
            timer_c: sip_server::TIMER_C,
            core: 0,
            signals: Default::default(),
            admission,
            calling: Default::default(),
        };
        let stop = Arc::new(Stop::new());
        let flag = stop.clone();
        let thread = std::thread::spawn(move || {
            let (relay, events) = Relay::start(media_relay::Config {
                addresses: vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()],
                ports: (first_port, first_port + 99),
                ..Default::default()
            })
            .unwrap();
            run_with(
                config,
                socket,
                StreamConfig::default(),
                &relay,
                &events,
                &flag,
                modules(),
            )
            .unwrap()
        });
        Self {
            address: format!("127.0.0.1:{port}").parse().unwrap(),
            stop,
            thread,
        }
    }

    fn stop(self) -> Stats {
        self.stop.now();
        self.thread.join().unwrap()
    }
}

/// The caller's INVITE to telesto.
fn invite(caller: &Phone, server: SocketAddr) -> String {
    let me = caller.sip_address();
    message(
        &format!("INVITE sip:4100@{server} SIP/2.0"),
        &[
            (
                "Via",
                &format!("SIP/2.0/UDP {me};branch=z9hG4bKcaller1;rport"),
            ),
            ("Max-Forwards", "70"),
            ("From", &format!("<sip:alice@{me}>;tag=alice1")),
            ("To", &format!("<sip:4100@{server}>")),
            ("Call-ID", "call-1@test"),
            ("CSeq", "1 INVITE"),
            ("Contact", &format!("<sip:alice@{me}>")),
        ],
        &sdp(caller),
    )
}

#[test]
fn an_ipv4_phone_calls_an_ipv6_phone_and_they_talk() {
    let caller = Phone::new("127.0.0.1");
    let callee = Phone::new("[::1]");
    let server = Server::start(callee.sip_address(), 31_000);

    caller.send(&invite(&caller, server.address), server.address);
    caller.expect("SIP/2.0 100");

    // The callee gets our INVITE: the dialed user kept, IPv6 everywhere.
    let (incoming, from) = callee.expect("INVITE ");
    assert!(incoming.starts_with("INVITE sip:4100@[::1]:"), "{incoming}");
    assert!(
        header(&incoming, "Via").starts_with("SIP/2.0/UDP [::1]:"),
        "{incoming}"
    );
    let offer = body(&incoming);
    assert!(offer.contains("c=IN IP6 ::1\r\n"), "{offer}");
    assert!(offer.contains("m=audio 310"), "{offer}");
    let relay_for_callee = media_address(offer);

    callee.send(
        &response(&incoming, "180 Ringing", Some("bob1"), None, ""),
        from,
    );
    caller.expect("SIP/2.0 180");
    let callee_address = callee.sip_address().to_string();
    callee.send(
        &response(
            &incoming,
            "200 OK",
            Some("bob1"),
            Some(&callee_address),
            &sdp(&callee),
        ),
        from,
    );
    let (ok, _) = caller.expect("SIP/2.0 200");
    assert!(header(&ok, "To").contains("tag="), "{ok}");
    let answer = body(&ok);
    assert!(answer.contains("c=IN IP4 127.0.0.1\r\n"), "{answer}");
    let relay_for_caller = media_address(answer);

    // telesto acknowledges the callee's 2xx.
    let (ack, _) = callee.expect("ACK ");
    assert!(header(&ack, "To").contains("tag=bob1"));

    // The caller acknowledges ours.
    let me = caller.sip_address();
    caller.send(
        &message(
            &format!("ACK sip:telesto@{} SIP/2.0", server.address),
            &[
                (
                    "Via",
                    &format!("SIP/2.0/UDP {me};branch=z9hG4bKcaller2;rport"),
                ),
                ("Max-Forwards", "70"),
                ("From", &format!("<sip:alice@{me}>;tag=alice1")),
                ("To", header(&ok, "To")),
                ("Call-ID", "call-1@test"),
                ("CSeq", "1 ACK"),
            ],
            "",
        ),
        server.address,
    );

    // Voice both ways, IPv4 to IPv6 and back, payload untouched. Each
    // phone speaks once first, as the relay sends nothing toward a phone
    // before its first packet (latching).
    caller
        .rtp
        .send_to(&[0x80, 111, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], relay_for_caller)
        .unwrap();
    callee
        .rtp
        .send_to(&[0x80, 111, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2], relay_for_callee)
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let heard = callee.rtp_to(relay_for_callee, &caller);
    assert_eq!(&heard[12..], &[0x42; 80]);
    let heard = caller.rtp_to(relay_for_caller, &callee);
    assert_eq!(&heard[12..], &[0x42; 80]);

    // The caller hangs up; the callee gets BYE and answers it.
    caller.send(
        &message(
            &format!("BYE sip:telesto@{} SIP/2.0", server.address),
            &[
                (
                    "Via",
                    &format!("SIP/2.0/UDP {me};branch=z9hG4bKcaller3;rport"),
                ),
                ("Max-Forwards", "70"),
                ("From", &format!("<sip:alice@{me}>;tag=alice1")),
                ("To", header(&ok, "To")),
                ("Call-ID", "call-1@test"),
                ("CSeq", "2 BYE"),
            ],
            "",
        ),
        server.address,
    );
    caller.expect("SIP/2.0 200");
    let (bye, from) = callee.expect("BYE ");
    callee.send(&response(&bye, "200 OK", None, None, ""), from);

    std::thread::sleep(Duration::from_millis(100));
    let stats = server.stop();
    assert_eq!(stats.calls_started, 1);
    assert_eq!(stats.calls_answered, 1);
    assert_eq!(stats.calls_ended, 1);
}

#[test]
fn a_busy_callee_reaches_the_caller_as_busy() {
    let caller = Phone::new("127.0.0.1");
    let callee = Phone::new("[::1]");
    let server = Server::start(callee.sip_address(), 31_200);

    caller.send(&invite(&caller, server.address), server.address);
    let (incoming, from) = callee.expect("INVITE ");
    callee.send(
        &response(&incoming, "486 Busy Here", Some("bob2"), None, ""),
        from,
    );
    // telesto acknowledges the 486 itself (RFC 3261 17.1.1.3).
    let (ack, _) = callee.expect("ACK ");
    assert!(header(&ack, "To").contains("tag=bob2"));
    let (busy, _) = caller.expect("SIP/2.0 486");
    assert!(header(&busy, "To").contains("tag="));

    std::thread::sleep(Duration::from_millis(100));
    let stats = server.stop();
    assert_eq!((stats.calls_started, stats.calls_ended), (1, 1));
}

#[test]
fn a_caller_cancel_reaches_the_callee() {
    let caller = Phone::new("127.0.0.1");
    let callee = Phone::new("[::1]");
    let server = Server::start(callee.sip_address(), 31_400);

    let invite = invite(&caller, server.address);
    caller.send(&invite, server.address);
    let (incoming, from) = callee.expect("INVITE ");
    callee.send(
        &response(&incoming, "180 Ringing", Some("bob3"), None, ""),
        from,
    );
    caller.expect("SIP/2.0 180");

    let me = caller.sip_address();
    caller.send(
        &message(
            &format!("CANCEL sip:4100@{} SIP/2.0", server.address),
            &[
                (
                    "Via",
                    &format!("SIP/2.0/UDP {me};branch=z9hG4bKcaller1;rport"),
                ),
                ("Max-Forwards", "70"),
                ("From", &format!("<sip:alice@{me}>;tag=alice1")),
                ("To", &format!("<sip:4100@{}>", server.address)),
                ("Call-ID", "call-1@test"),
                ("CSeq", "1 CANCEL"),
            ],
            "",
        ),
        server.address,
    );
    caller.expect("SIP/2.0 200");
    caller.expect("SIP/2.0 487");

    // The callee gets CANCEL for the INVITE it is ringing on.
    let (cancel, from) = callee.expect("CANCEL ");
    assert_eq!(header(&cancel, "Call-ID"), header(&incoming, "Call-ID"));
    callee.send(&response(&cancel, "200 OK", None, None, ""), from);
    callee.send(
        &response(&incoming, "487 Request Terminated", Some("bob3"), None, ""),
        from,
    );
    callee.expect("ACK ");

    std::thread::sleep(Duration::from_millis(100));
    let stats = server.stop();
    assert_eq!(
        (stats.calls_started, stats.calls_answered, stats.calls_ended),
        (1, 0, 1)
    );
}

/// Threads that send the same OPTIONS to the server as fast as they can, so
/// its receive batches stay full. Stopped when dropped.
struct Flood {
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Flood {
    fn start(server: SocketAddr, senders: usize) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let threads = (0..senders)
            .map(|n| {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
                    let me = socket.local_addr().unwrap();
                    let options = message(
                        &format!("OPTIONS sip:telesto@{server} SIP/2.0"),
                        &[
                            ("Via", &format!("SIP/2.0/UDP {me};branch=z9hG4bKflood{n}")),
                            ("Max-Forwards", "70"),
                            ("From", &format!("<sip:flood@{me}>;tag=flood{n}")),
                            ("To", &format!("<sip:telesto@{server}>")),
                            ("Call-ID", &format!("flood-{n}@test")),
                            ("CSeq", "1 OPTIONS"),
                        ],
                        "",
                    );
                    let mut sender = udp_batch::Sender::default();
                    while !stop.load(Ordering::Relaxed) {
                        for _ in 0..udp_batch::BATCH {
                            sender.queue(options.as_bytes(), server);
                        }
                        sender.flush(&socket);
                    }
                })
            })
            .collect();
        Self { stop, threads }
    }
}

impl Drop for Flood {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// While datagrams arrive faster than the core handles them, every receive
/// batch is full. Timers and the stop flag must still get their turn.
#[test]
fn timers_and_stop_still_run_while_receive_batches_stay_full() {
    let caller = Phone::new("127.0.0.1");
    let callee = Phone::new("[::1]");
    let server = Server::start(callee.sip_address(), 31_600);

    // A callee that never answers: our INVITE is resent by Timer A.
    caller.send(&invite(&caller, server.address), server.address);
    let (first, _) = callee.expect("INVITE ");

    let flood = Flood::start(server.address, 4);
    // The resends after 0.5 s and 1.5 s come while the flood runs.
    for _ in 0..2 {
        let (again, _) = callee.expect("INVITE ");
        assert_eq!(again, first);
    }

    // The flood still runs: the loop must see the stop flag.
    server.stop.now();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while !server.thread.is_finished() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        server.thread.is_finished(),
        "run did not stop while its receive batches were full"
    );
    drop(flood);
    let stats = server.thread.join().unwrap();
    assert_eq!(stats.calls_started, 1);
}

/// Floods a core until the kernel drops datagrams and the core answers a
/// proxy's OPTIONS with 503, then ends the flood and places a call at once.
/// Returns the first answer to that call's INVITE, and the phones and the
/// server for what follows.
fn call_right_after_a_flood(hold: Hold, first_port: u16) -> (String, Phone, Phone, Server) {
    let caller = Phone::new("127.0.0.1");
    let callee = Phone::new("[::1]");
    let server = Server::start_with(
        callee.sip_address(),
        first_port,
        Admission {
            drops_hold: hold,
            ..Admission::default()
        },
    );
    caller
        .sip
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();

    let flood = Flood::start(server.address, 4);
    // The buffer takes a moment to fill. Any datagram may be dropped, so
    // each probe is a new one, until one is answered 503.
    let me = caller.sip_address();
    let mut busy = false;
    for n in 0..400 {
        let options = message(
            &format!("OPTIONS sip:telesto@{} SIP/2.0", server.address),
            &[
                ("Via", &format!("SIP/2.0/UDP {me};branch=z9hG4bKprobe{n}")),
                ("Max-Forwards", "70"),
                ("From", &format!("<sip:proxy@{me}>;tag=probe{n}")),
                ("To", &format!("<sip:telesto@{}>", server.address)),
                ("Call-ID", &format!("probe-{n}@test")),
                ("CSeq", "1 OPTIONS"),
            ],
            "",
        );
        caller.send(&options, server.address);
        let mut buffer = [0u8; 4096];
        if let Ok((length, _)) = caller.sip.recv_from(&mut buffer) {
            if buffer[..length].starts_with(b"SIP/2.0 503") {
                let text = String::from_utf8_lossy(&buffer[..length]).into_owned();
                assert_eq!(header(&text, "Retry-After"), "1");
                busy = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    assert!(
        busy,
        "the core never answered OPTIONS with 503 in the flood"
    );

    drop(flood);
    let invite = invite(&caller, server.address);
    // The buffer is still full for a moment, so the INVITE is resent until
    // an answer comes, as a phone would resend it.
    let mut answer = None;
    'sending: for _ in 0..4 {
        caller.send(&invite, server.address);
        let mut buffer = [0u8; 4096];
        while let Ok((length, _)) = caller.sip.recv_from(&mut buffer) {
            let text = String::from_utf8_lossy(&buffer[..length]).into_owned();
            // Late answers to the probes are not what we wait for.
            if header(&text, "CSeq") == "1 INVITE" {
                answer = Some(text);
                break 'sending;
            }
        }
    }
    caller
        .sip
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    (
        answer.expect("an answer to the INVITE after the flood"),
        caller,
        callee,
        server,
    )
}

/// A flood the core cannot keep up with fills its receive buffer, and the
/// kernel drops datagrams. `run` reports the drops while it runs, and the
/// core answers OPTIONS with 503. By default it is busy until it
/// has read its socket empty, so a call placed as the flood ends is taken.
#[test]
fn a_core_that_drops_datagrams_takes_calls_again_once_it_has_caught_up() {
    let (mut answer, caller, callee, server) = call_right_after_a_flood(Hold::CaughtUp, 31_800);
    // A call that arrives while the core still reads what the flood left
    // is refused; moments later, with no timer to wait for, one is taken.
    let mut refused = 0;
    while answer.starts_with("SIP/2.0 503") && refused < 10 {
        refused += 1;
        std::thread::sleep(Duration::from_millis(50));
        let again = invite(&caller, server.address)
            .replace("z9hG4bKcaller1", &format!("z9hG4bKretry{refused}"))
            .replace("call-1@test", &format!("retry-{refused}@test"));
        caller.send(&again, server.address);
        answer = loop {
            let (text, _) = caller.expect("SIP/2.0 ");
            if header(&text, "Call-ID") == format!("retry-{refused}@test") {
                break text;
            }
        };
    }
    assert!(answer.starts_with("SIP/2.0 100"), "{answer}");
    callee.expect("INVITE ");
    let stats = server.stop();
    assert!(stats.receive_drops > 0, "{stats:?}");
    assert!(stats.busy_periods >= 1, "{stats:?}");
    assert_eq!(stats.calls_started, 1);
}

/// With a fixed hold, the core stays busy for that long after the last
/// drop: a call placed as the flood ends gets 503 and Retry-After, and one
/// placed after the hold is taken.
#[test]
fn a_core_with_a_fixed_hold_answers_503_for_that_long_after_the_last_drop() {
    let (answer, caller, callee, server) =
        call_right_after_a_flood(Hold::For(Duration::from_secs(1)), 32_000);
    assert!(answer.starts_with("SIP/2.0 503"), "{answer}");
    assert_eq!(header(&answer, "Retry-After"), "1");

    std::thread::sleep(Duration::from_millis(1500));
    let again = invite(&caller, server.address)
        .replace("z9hG4bKcaller1", "z9hG4bKcaller2")
        .replace("call-1@test", "call-2@test");
    caller.send(&again, server.address);
    caller.expect("SIP/2.0 100");
    callee.expect("INVITE ");

    let stats = server.stop();
    assert!(stats.receive_drops > 0, "{stats:?}");
    assert!(stats.calls_refused >= 1, "{stats:?}");
    assert_eq!(stats.calls_started, 1);
}

// ---- Transcoding ----

/// A phone's SDP with one G.711 law: `0` for µ-law, `8` for A-law.
fn g711_sdp(phone: &Phone, payload_type: u8) -> String {
    let address = phone.rtp_address();
    format!(
        "v=0\r\no=phone 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
m=audio {} RTP/AVP {payload_type}\r\na=rtcp-mux\r\n",
        address.port(),
        ip = address.ip()
    )
}

/// Sends 20 ms packets of `payload` as `payload_type` from `phone` to the
/// relay until `other` hears audio, and returns what it heard: the payload
/// type and the payload.
fn g711_to(
    phone: &Phone,
    payload_type: u8,
    payload: &[u8],
    to: SocketAddr,
    other: &Phone,
) -> (u8, Vec<u8>) {
    other
        .rtp
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    for sequence in 0..100u16 {
        let mut packet = vec![0x80, payload_type];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&(u32::from(sequence) * 160).to_be_bytes());
        packet.extend_from_slice(&0x1234_5678u32.to_be_bytes());
        packet.extend_from_slice(payload);
        phone.rtp.send_to(&packet, to).unwrap();
        let mut buffer = [0u8; 2048];
        while let Ok((length, _)) = other.rtp.recv_from(&mut buffer) {
            // Not the relay's RTCP reports, which share the port.
            if length == 12 + payload.len() && !(72..=76).contains(&(buffer[1] & 0x7f)) {
                return (buffer[1] & 0x7f, buffer[12..length].to_vec());
            }
        }
    }
    panic!("no audio reached the other phone");
}

/// A µ-law phone calls an A-law phone, and they hear each other: the
/// callee is offered A-law beside the caller's µ-law, each side is
/// answered in its own law, and the relay transcodes both ways by way of
/// linear audio. Before, the callee was offered µ-law only and the call
/// ended with 488.
#[test]
fn a_mu_law_phone_calls_an_a_law_phone_and_they_hear_each_other() {
    use audio::g711::{alaw_to_linear, linear_to_alaw, linear_to_mulaw, mulaw_to_linear};
    let caller = Phone::new("127.0.0.1");
    let callee = Phone::new("127.0.0.1");
    let server = Server::start(callee.sip_address(), 31_800);
    let me = caller.sip_address();
    let headers = |cseq: &str, to: &str, branch: &str| {
        vec![
            (
                "Via".to_string(),
                format!("SIP/2.0/UDP {me};branch=z9hG4bK{branch};rport"),
            ),
            ("Max-Forwards".to_string(), "70".to_string()),
            ("From".to_string(), format!("<sip:alice@{me}>;tag=alice1")),
            ("To".to_string(), to.to_string()),
            ("Call-ID".to_string(), "law-1@test".to_string()),
            ("CSeq".to_string(), cseq.to_string()),
            ("Contact".to_string(), format!("<sip:alice@{me}>")),
        ]
    };
    let send = |start: &str, list: Vec<(String, String)>, body: &str| {
        let list: Vec<(&str, &str)> = list
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        caller.send(&message(start, &list, body), server.address);
    };
    let to = format!("<sip:4100@{}>", server.address);
    send(
        &format!("INVITE sip:4100@{} SIP/2.0", server.address),
        headers("1 INVITE", &to, "law1"),
        &g711_sdp(&caller, 0),
    );

    // The callee is offered both laws, the caller's first.
    let (incoming, from) = callee.expect("INVITE ");
    let offer = body(&incoming);
    assert!(offer.contains(" RTP/AVP 0 8 9 111 101 110\r\n"), "{offer}");
    let relay_for_callee = media_address(offer);
    let callee_address = callee.sip_address().to_string();
    callee.send(
        &response(
            &incoming,
            "200 OK",
            Some("bob1"),
            Some(&callee_address),
            &g711_sdp(&callee, 8),
        ),
        from,
    );
    // The caller is answered in its own law.
    let (ok, _) = caller.expect("SIP/2.0 200");
    let answer = body(&ok);
    assert!(answer.contains(" RTP/AVP 0\r\n"), "{answer}");
    let relay_for_caller = media_address(answer);
    callee.expect("ACK ");
    send(
        &format!("ACK sip:telesto@{} SIP/2.0", server.address),
        headers("1 ACK", header(&ok, "To"), "law2"),
        "",
    );

    // Each speaks once first, so the relay knows where to send.
    caller
        .rtp
        .send_to(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], relay_for_caller)
        .unwrap();
    callee
        .rtp
        .send_to(&[0x80, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2], relay_for_callee)
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));

    // A tone in µ-law from the caller arrives at the callee in A-law.
    let tone: Vec<i16> = (0..160)
        .map(|n| (9_000.0 * (2.0 * std::f64::consts::PI * 500.0 * n as f64 / 8_000.0).sin()) as i16)
        .collect();
    let mulaw: Vec<u8> = tone.iter().map(|&sample| linear_to_mulaw(sample)).collect();
    let (payload_type, heard) = g711_to(&caller, 0, &mulaw, relay_for_caller, &callee);
    assert_eq!(payload_type, 8);
    let wanted: Vec<u8> = mulaw
        .iter()
        .map(|&byte| linear_to_alaw(mulaw_to_linear(byte)))
        .collect();
    assert_eq!(heard, wanted);

    // And the callee's A-law arrives at the caller in µ-law.
    let alaw: Vec<u8> = tone.iter().map(|&sample| linear_to_alaw(sample)).collect();
    let (payload_type, heard) = g711_to(&callee, 8, &alaw, relay_for_callee, &caller);
    assert_eq!(payload_type, 0);
    let wanted: Vec<u8> = alaw
        .iter()
        .map(|&byte| linear_to_mulaw(alaw_to_linear(byte)))
        .collect();
    assert_eq!(heard, wanted);

    send(
        &format!("BYE sip:telesto@{} SIP/2.0", server.address),
        headers("2 BYE", header(&ok, "To"), "law3"),
        "",
    );
    caller.expect("SIP/2.0 200");
    let (bye, from) = callee.expect("BYE ");
    callee.send(&response(&bye, "200 OK", None, None, ""), from);
    std::thread::sleep(Duration::from_millis(100));
    let stats = server.stop();
    assert_eq!((stats.calls_answered, stats.calls_ended), (1, 1));
}

/// A phone that has G.722 only calls a µ-law phone, and they hear each
/// other: each is answered in its own codec, and the relay
/// transcodes both ways, converting between 16 and 8 kHz. Before, G.722
/// was a codec we did not know, and the call ended with 488.
#[test]
fn a_g722_phone_calls_a_mu_law_phone_and_they_hear_each_other() {
    use audio::g711::{linear_to_mulaw, mulaw_to_linear};
    use audio::{g722, Decode, Encode};
    let caller = Phone::new("127.0.0.1");
    let callee = Phone::new("127.0.0.1");
    let server = Server::start(callee.sip_address(), 31_940);
    let me = caller.sip_address();
    let headers = |cseq: &str, to: &str, branch: &str| {
        vec![
            (
                "Via".to_string(),
                format!("SIP/2.0/UDP {me};branch=z9hG4bK{branch};rport"),
            ),
            ("Max-Forwards".to_string(), "70".to_string()),
            ("From".to_string(), format!("<sip:alice@{me}>;tag=alice1")),
            ("To".to_string(), to.to_string()),
            ("Call-ID".to_string(), "g722-1@test".to_string()),
            ("CSeq".to_string(), cseq.to_string()),
            ("Contact".to_string(), format!("<sip:alice@{me}>")),
        ]
    };
    let send = |start: &str, list: Vec<(String, String)>, body: &str| {
        let list: Vec<(&str, &str)> = list
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        caller.send(&message(start, &list, body), server.address);
    };
    let to = format!("<sip:4100@{}>", server.address);
    send(
        &format!("INVITE sip:4100@{} SIP/2.0", server.address),
        headers("1 INVITE", &to, "law1"),
        // The caller has G.722 only, by its static number 9.
        &g711_sdp(&caller, 9),
    );

    // The callee is offered both laws, the caller's first.
    let (incoming, from) = callee.expect("INVITE ");
    let offer = body(&incoming);
    assert!(offer.contains(" RTP/AVP 9 0 8 111 101 110\r\n"), "{offer}");
    let relay_for_callee = media_address(offer);
    let callee_address = callee.sip_address().to_string();
    callee.send(
        &response(
            &incoming,
            "200 OK",
            Some("bob1"),
            Some(&callee_address),
            &g711_sdp(&callee, 0),
        ),
        from,
    );
    // The caller is answered in its own law.
    let (ok, _) = caller.expect("SIP/2.0 200");
    let answer = body(&ok);
    assert!(answer.contains(" RTP/AVP 9\r\n"), "{answer}");
    let relay_for_caller = media_address(answer);
    callee.expect("ACK ");
    send(
        &format!("ACK sip:telesto@{} SIP/2.0", server.address),
        headers("1 ACK", header(&ok, "To"), "law2"),
        "",
    );

    let tone = |rate: usize, from: usize, samples: usize| -> Vec<i16> {
        (from..from + samples)
            .map(|n| {
                (9_000.0 * (2.0 * std::f64::consts::PI * 500.0 * n as f64 / rate as f64).sin())
                    as i16
            })
            .collect()
    };
    let power = |pcm: &[i16]| {
        pcm.iter()
            .map(|&s| f64::from(s) * f64::from(s))
            .sum::<f64>()
            / pcm.len() as f64
    };
    let wanted = power(&tone(8_000, 0, 160));
    for phone in [&caller, &callee] {
        phone
            .rtp
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
    }
    // Both clocks say 8,000: 160 units for 20 ms on either side.
    let rtp = |payload_type: u8, sequence: u16, ssrc: u32, payload: &[u8]| {
        let mut packet = vec![0x80, payload_type];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&(u32::from(sequence) * 160).to_be_bytes());
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet.extend_from_slice(payload);
        packet
    };
    let hear = |phone: &Phone| -> (u8, Vec<u8>) {
        let mut buffer = [0u8; 2048];
        loop {
            let (length, _) = phone.rtp.recv_from(&mut buffer).expect("audio");
            if length > 12 && !(72..=76).contains(&(buffer[1] & 0x7f)) {
                return (buffer[1] & 0x7f, buffer[12..length].to_vec());
            }
        }
    };
    // Each speaks once first, so the relay knows where to send.
    let mut encoder = g722::Encoder::new();
    let mut coded = [0u8; 160];
    encoder.encode_frames(&[0; 320], &mut coded).unwrap();
    caller
        .rtp
        .send_to(&rtp(9, 0, 1, &coded), relay_for_caller)
        .unwrap();
    callee
        .rtp
        .send_to(&rtp(0, 0, 2, &[0xff; 160]), relay_for_callee)
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));
    while callee.rtp.recv_from(&mut [0u8; 2048]).is_ok() {}
    while caller.rtp.recv_from(&mut [0u8; 2048]).is_ok() {}

    // The caller's tone in G.722 arrives at the callee in µ-law, a
    // packet of 160 bytes for a packet of 160, at about its power.
    let mut last = 0.0;
    for sequence in 1..=30u16 {
        encoder
            .encode_frames(&tone(16_000, 320 * usize::from(sequence), 320), &mut coded)
            .unwrap();
        caller
            .rtp
            .send_to(&rtp(9, sequence, 1, &coded), relay_for_caller)
            .unwrap();
        let (payload_type, payload) = hear(&callee);
        assert_eq!((payload_type, payload.len()), (0, 160));
        let pcm: Vec<i16> = payload.iter().map(|&byte| mulaw_to_linear(byte)).collect();
        last = power(&pcm);
    }
    assert!((0.7..1.4).contains(&(last / wanted)), "{last} for {wanted}");

    // And the callee's µ-law arrives at the caller in G.722.
    let mut decoder = g722::Decoder::new();
    for sequence in 1..=30u16 {
        let mulaw: Vec<u8> = tone(8_000, 160 * usize::from(sequence), 160)
            .iter()
            .map(|&sample| linear_to_mulaw(sample))
            .collect();
        callee
            .rtp
            .send_to(&rtp(0, sequence, 2, &mulaw), relay_for_callee)
            .unwrap();
        let (payload_type, payload) = hear(&caller);
        assert_eq!((payload_type, payload.len()), (9, 160));
        let mut pcm = [0i16; 320];
        assert_eq!(decoder.decode(&payload, &mut pcm), Ok(320));
        last = power(&pcm);
    }
    assert!((0.7..1.4).contains(&(last / wanted)), "{last} for {wanted}");

    send(
        &format!("BYE sip:telesto@{} SIP/2.0", server.address),
        headers("2 BYE", header(&ok, "To"), "law3"),
        "",
    );
    caller.expect("SIP/2.0 200");
    let (bye, from) = callee.expect("BYE ");
    callee.send(&response(&bye, "200 OK", None, None, ""), from);
    std::thread::sleep(Duration::from_millis(100));
    let stats = server.stop();
    assert_eq!((stats.calls_answered, stats.calls_ended), (1, 1));
}

/// Key presses across a bridge of two phones that carry them differently,
/// with sockets: the caller has telephone events and the
/// callee has none. The caller's events reach the callee as a SIP INFO,
/// and the callee's INFO reaches the caller as telephone events.
#[test]
fn a_key_press_reaches_the_other_phone_by_the_carrier_it_has() {
    let caller = Phone::new("127.0.0.1");
    let callee = Phone::new("127.0.0.1");
    let server = Server::start(callee.sip_address(), 31_900);
    let me = caller.sip_address();
    let headers = |cseq: &str, to: &str, branch: &str| {
        vec![
            (
                "Via".to_string(),
                format!("SIP/2.0/UDP {me};branch=z9hG4bK{branch};rport"),
            ),
            ("Max-Forwards".to_string(), "70".to_string()),
            ("From".to_string(), format!("<sip:alice@{me}>;tag=alice1")),
            ("To".to_string(), to.to_string()),
            ("Call-ID".to_string(), "keys-1@test".to_string()),
            ("CSeq".to_string(), cseq.to_string()),
            ("Contact".to_string(), format!("<sip:alice@{me}>")),
        ]
    };
    let send = |start: &str, list: Vec<(String, String)>, body: &str| {
        let list: Vec<(&str, &str)> = list
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        caller.send(&message(start, &list, body), server.address);
    };
    let to = format!("<sip:4100@{}>", server.address);
    send(
        &format!("INVITE sip:4100@{} SIP/2.0", server.address),
        headers("1 INVITE", &to, "law1"),
        // The caller has telephone events, as payload type 101.
        &g711_sdp(&caller, 0)
            .replace("RTP/AVP 0", "RTP/AVP 0 101")
            .replace(
                "a=rtcp-mux",
                "a=rtpmap:101 telephone-event/8000\r\na=rtcp-mux",
            ),
    );

    // The callee is offered both laws, the caller's first.
    let (incoming, from) = callee.expect("INVITE ");
    let offer = body(&incoming);
    assert!(offer.contains(" RTP/AVP 0 101 8 9 111 110\r\n"), "{offer}");
    let relay_for_callee = media_address(offer);
    let callee_address = callee.sip_address().to_string();
    callee.send(
        &response(
            &incoming,
            "200 OK",
            Some("bob1"),
            Some(&callee_address),
            // The callee has none.
            &g711_sdp(&callee, 0),
        ),
        from,
    );
    // The caller is answered in its own law.
    let (ok, _) = caller.expect("SIP/2.0 200");
    let answer = body(&ok);
    assert!(answer.contains(" RTP/AVP 0 101\r\n"), "{answer}");
    let relay_for_caller = media_address(answer);
    callee.expect("ACK ");
    send(
        &format!("ACK sip:telesto@{} SIP/2.0", server.address),
        headers("1 ACK", header(&ok, "To"), "law2"),
        "",
    );

    // Each speaks once first, so the relay knows where to send.
    let rtp = |payload_type: u8, sequence: u16, timestamp: u32, ssrc: u32, payload: &[u8]| {
        let mut packet = vec![0x80, payload_type];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&timestamp.to_be_bytes());
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet.extend_from_slice(payload);
        packet
    };
    caller
        .rtp
        .send_to(&rtp(0, 0, 0, 1, &[0xff; 160]), relay_for_caller)
        .unwrap();
    callee
        .rtp
        .send_to(&rtp(0, 0, 0, 2, &[0xff; 160]), relay_for_callee)
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));

    // The caller presses 7 for 100 ms, as telephone events: three packets
    // while held, and the end three times. The callee, which has no
    // telephone events, is sent a SIP INFO, and none of the events.
    for (sequence, (end, units)) in [
        (false, 160u16),
        (false, 480),
        (false, 640),
        (true, 800),
        (true, 800),
        (true, 800),
    ]
    .into_iter()
    .enumerate()
    {
        let [high, low] = units.to_be_bytes();
        let payload = [7, if end { 0x8a } else { 0x0a }, high, low];
        caller
            .rtp
            .send_to(
                &rtp(101, 1 + sequence as u16, 160, 1, &payload),
                relay_for_caller,
            )
            .unwrap();
    }
    let (info, from) = callee.expect("INFO ");
    assert_eq!(header(&info, "Content-Type"), "application/dtmf-relay");
    assert_eq!(body(&info), "Signal=7\r\nDuration=100\r\n");
    callee.send(&response(&info, "200 OK", None, None, ""), from);
    callee
        .rtp
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let mut buffer = [0u8; 2048];
    while let Ok((length, _)) = callee.rtp.recv_from(&mut buffer) {
        let payload_type = buffer[1] & 0x7f;
        assert!(
            length < 12 || payload_type != 101,
            "an event reached a phone that has none"
        );
    }

    // The callee presses 9, as a SIP INFO. The caller, which has
    // telephone events, is sent the key as those in our stream to it,
    // and the callee is answered.
    callee.send(
        &message(
            &format!("INFO sip:telesto@{} SIP/2.0", server.address),
            &[
                (
                    "Via",
                    &format!("SIP/2.0/UDP {callee_address};branch=z9hG4bKkey9;rport"),
                ),
                ("Max-Forwards", "70"),
                ("From", &format!("{};tag=bob1", header(&incoming, "To"))),
                ("To", header(&incoming, "From")),
                ("Call-ID", header(&incoming, "Call-ID")),
                ("CSeq", "1 INFO"),
                ("Content-Type", "application/dtmf-relay"),
            ],
            "Signal=9\r\nDuration=160\r\n",
        ),
        server.address,
    );
    callee.expect("SIP/2.0 200");
    caller
        .rtp
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let mut events = Vec::new();
    while events.len() < 3 {
        let (length, _) = caller
            .rtp
            .recv_from(&mut buffer)
            .expect("the key as events");
        if length == 16 && buffer[1] & 0x7f == 101 {
            events.push(buffer[..16].to_vec());
        }
    }
    for (round, packet) in events.iter().enumerate() {
        // Key 9, ended, 160 ms on the caller's clock of 8 kHz.
        assert_eq!(packet[12], 9);
        assert_eq!(packet[13] & 0x80, 0x80);
        assert_eq!(u16::from_be_bytes([packet[14], packet[15]]), 1_280);
        assert_eq!(packet[1] & 0x80 != 0, round == 0, "marked on the first");
    }

    send(
        &format!("BYE sip:telesto@{} SIP/2.0", server.address),
        headers("2 BYE", header(&ok, "To"), "law3"),
        "",
    );
    caller.expect("SIP/2.0 200");
    let (bye, from) = callee.expect("BYE ");
    callee.send(&response(&bye, "200 OK", None, None, ""), from);
    std::thread::sleep(Duration::from_millis(100));
    let stats = server.stop();
    assert_eq!((stats.calls_answered, stats.calls_ended), (1, 1));
    assert_eq!((stats.keys, stats.keys_converted), (2, 2));
}

/// A µ-law phone calls a phone that has Opus only, and they hear each
/// other: the callee is offered Opus beside G.711, each side is answered
/// in its own codec, and the relay transcodes both ways, with each side's
/// clock. Before, the call ended with 488.
#[test]
fn a_mu_law_phone_calls_an_opus_phone_and_they_hear_each_other() {
    use audio::g711::{linear_to_mulaw, mulaw_to_linear};
    use audio::Decode;
    let caller = Phone::new("127.0.0.1");
    let callee = Phone::new("127.0.0.1");
    let server = Server::start(callee.sip_address(), 31_860);
    let me = caller.sip_address();
    let headers = |cseq: &str, to: &str, branch: &str| {
        vec![
            (
                "Via".to_string(),
                format!("SIP/2.0/UDP {me};branch=z9hG4bK{branch};rport"),
            ),
            ("Max-Forwards".to_string(), "70".to_string()),
            ("From".to_string(), format!("<sip:alice@{me}>;tag=alice1")),
            ("To".to_string(), to.to_string()),
            ("Call-ID".to_string(), "opus-1@test".to_string()),
            ("CSeq".to_string(), cseq.to_string()),
            ("Contact".to_string(), format!("<sip:alice@{me}>")),
        ]
    };
    let send = |start: &str, list: Vec<(String, String)>, body: &str| {
        let list: Vec<(&str, &str)> = list
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        caller.send(&message(start, &list, body), server.address);
    };
    let to = format!("<sip:4100@{}>", server.address);
    send(
        &format!("INVITE sip:4100@{} SIP/2.0", server.address),
        headers("1 INVITE", &to, "law1"),
        &g711_sdp(&caller, 0),
    );

    // The callee is offered Opus too, after G.711, at the rate we play.
    let (incoming, from) = callee.expect("INVITE ");
    let offer = body(&incoming);
    assert!(offer.contains(" RTP/AVP 0 8 9 111 101 110\r\n"), "{offer}");
    assert!(offer.contains("a=fmtp:111 maxplaybackrate=8000"), "{offer}");
    let relay_for_callee = media_address(offer);
    let callee_address = callee.sip_address().to_string();
    callee.send(
        &response(
            &incoming,
            "200 OK",
            Some("bob1"),
            Some(&callee_address),
            &g711_sdp(&callee, 111)
                .replace("a=rtcp-mux", "a=rtpmap:111 opus/48000/2\r\na=rtcp-mux"),
        ),
        from,
    );
    // The caller is answered in its own law.
    let (ok, _) = caller.expect("SIP/2.0 200");
    let answer = body(&ok);
    assert!(answer.contains(" RTP/AVP 0\r\n"), "{answer}");
    let relay_for_caller = media_address(answer);
    callee.expect("ACK ");
    send(
        &format!("ACK sip:telesto@{} SIP/2.0", server.address),
        headers("1 ACK", header(&ok, "To"), "law2"),
        "",
    );

    // Each speaks once first, so the relay knows where to send.
    caller
        .rtp
        .send_to(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], relay_for_caller)
        .unwrap();
    callee
        .rtp
        // An Opus packet of 20 ms in which nothing was sent.
        .send_to(
            &[0x80, 111, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0x08],
            relay_for_callee,
        )
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));

    let tone = |from: usize| -> Vec<i16> {
        (from..from + 160)
            .map(|n| {
                (9_000.0 * (2.0 * std::f64::consts::PI * 500.0 * n as f64 / 8_000.0).sin()) as i16
            })
            .collect()
    };
    let power = |pcm: &[i16]| {
        pcm.iter()
            .map(|&s| f64::from(s) * f64::from(s))
            .sum::<f64>()
            / pcm.len() as f64
    };
    let wanted = power(&tone(0));
    for phone in [&caller, &callee] {
        phone
            .rtp
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
    }
    // Each phone goes on in the stream it began with: its SSRC is the
    // number its first packet had.
    let rtp = |payload_type: u8, sequence: u16, clock: u32, payload: &[u8]| {
        let mut packet = vec![0x80, payload_type];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&(u32::from(sequence) * clock).to_be_bytes());
        packet.extend_from_slice(&u32::from(if payload_type == 0 { 1u8 } else { 2 }).to_be_bytes());
        packet.extend_from_slice(payload);
        packet
    };
    // The next audio packet a phone hears: its payload type and payload.
    let hear = |phone: &Phone| -> (u8, Vec<u8>) {
        let mut buffer = [0u8; 2048];
        loop {
            let (length, _) = phone.rtp.recv_from(&mut buffer).expect("audio");
            // Not the relay's RTCP reports, which share the port.
            if length > 12 && !(72..=76).contains(&(buffer[1] & 0x7f)) {
                return (buffer[1] & 0x7f, buffer[12..length].to_vec());
            }
        }
    };

    // A tone in µ-law from the caller arrives at the callee as Opus, a
    // packet for a packet, at about its power once the codec has settled.
    let mut decoder = opus::Decoder::new(audio::Rate::Hz8000);
    let mut last = 0.0;
    for sequence in 1..=30u16 {
        let mulaw: Vec<u8> = tone(160 * usize::from(sequence))
            .iter()
            .map(|&sample| linear_to_mulaw(sample))
            .collect();
        caller
            .rtp
            .send_to(&rtp(0, sequence, 160, &mulaw), relay_for_caller)
            .unwrap();
        let (payload_type, payload) = hear(&callee);
        assert_eq!(payload_type, 111);
        let mut pcm = [0i16; 160];
        assert_eq!(decoder.decode(&payload, &mut pcm), Ok(160));
        last = power(&pcm);
    }
    assert!((0.6..1.5).contains(&(last / wanted)), "{last} for {wanted}");

    // And the callee's Opus arrives at the caller in µ-law.
    let mut encoder = opus::Encoder::new(opus::silk::Rate::Hz8000, 16_000);
    for sequence in 1..=30u16 {
        let mut payload = [0u8; 1_276];
        let length = encoder.encode(&tone(160 * usize::from(sequence)), &mut payload);
        callee
            .rtp
            .send_to(
                &rtp(111, sequence, 960, &payload[..length]),
                relay_for_callee,
            )
            .unwrap();
        let (payload_type, payload) = hear(&caller);
        assert_eq!(payload_type, 0);
        assert_eq!(payload.len(), 160);
        let pcm: Vec<i16> = payload.iter().map(|&byte| mulaw_to_linear(byte)).collect();
        last = power(&pcm);
    }
    assert!((0.6..1.5).contains(&(last / wanted)), "{last} for {wanted}");

    send(
        &format!("BYE sip:telesto@{} SIP/2.0", server.address),
        headers("2 BYE", header(&ok, "To"), "law3"),
        "",
    );
    caller.expect("SIP/2.0 200");
    let (bye, from) = callee.expect("BYE ");
    callee.send(&response(&bye, "200 OK", None, None, ""), from);
    std::thread::sleep(Duration::from_millis(100));
    let stats = server.stop();
    assert_eq!((stats.calls_answered, stats.calls_ended), (1, 1));
}

/// A module that asks the tones module, by its name, to listen on the
/// caller's leg of every answered call, and passes on what it is told
/// was heard.
struct Asks {
    hertz: Vec<f32>,
    heard: std::sync::mpsc::Sender<(usize, Vec<Option<u8>>)>,
}

impl signal::Module for Asks {
    fn kinds(&self) -> &[signal::Kind] {
        &[signal::Kind::CallAnswered]
    }

    fn signal(
        &mut self,
        signal: &signal::Signal<'_>,
        actions: &mut signal::Actions,
    ) -> signal::Verdict {
        match signal.kind {
            signal::Kind::CallAnswered => {
                let word = tones::listen_word(&self.hertz, 100);
                actions.word(tones::NAME, signal.call, Some(0), word.as_bytes());
            }
            signal::Kind::Word => {
                if let (Some(leg), Some(tones)) = (signal.leg, tones::heard_of(signal.body)) {
                    let _ = self.heard.send((leg, tones));
                }
            }
            _ => {}
        }
        signal::Verdict::NotMine
    }
}

/// A module uses the tones module's detection, with
/// sockets: two µ-law phones are bridged, a module asks the tones module
/// by a word to listen on the caller's leg, the caller sends five tones of
/// 100 ms, and the module that asked is told which, by a word back,
/// while the callee gets the audio as it was sent.
#[test]
fn a_module_asks_the_tones_module_and_is_told_what_was_heard() {
    use audio::g711::linear_to_mulaw;
    const SET: [f32; 11] = [
        1981.0, 1124.0, 1197.0, 1275.0, 1358.0, 1446.0, 1540.0, 1640.0, 1747.0, 1860.0, 2110.0,
    ];
    let caller = Phone::new("127.0.0.1");
    let callee = Phone::new("127.0.0.1");
    let (heard_by, heard) = std::sync::mpsc::channel();
    let server = Server::start_with_modules(
        callee.sip_address(),
        32_100,
        Admission::default(),
        move || {
            vec![
                Box::new(tones::Tones::new()),
                Box::new(Asks {
                    hertz: SET.to_vec(),
                    heard: heard_by,
                }),
            ]
        },
    );
    let me = caller.sip_address();
    let headers = |cseq: &str, to: &str, branch: &str| {
        vec![
            (
                "Via".to_string(),
                format!("SIP/2.0/UDP {me};branch=z9hG4bK{branch};rport"),
            ),
            ("Max-Forwards".to_string(), "70".to_string()),
            ("From".to_string(), format!("<sip:alice@{me}>;tag=alice1")),
            ("To".to_string(), to.to_string()),
            ("Call-ID".to_string(), "tones-1@test".to_string()),
            ("CSeq".to_string(), cseq.to_string()),
            ("Contact".to_string(), format!("<sip:alice@{me}>")),
        ]
    };
    let send = |start: &str, list: Vec<(String, String)>, body: &str| {
        let list: Vec<(&str, &str)> = list
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        caller.send(&message(start, &list, body), server.address);
    };
    let to = format!("<sip:4100@{}>", server.address);
    send(
        &format!("INVITE sip:4100@{} SIP/2.0", server.address),
        headers("1 INVITE", &to, "tone1"),
        &g711_sdp(&caller, 0),
    );
    let (incoming, from) = callee.expect("INVITE ");
    let relay_for_callee = media_address(body(&incoming));
    let callee_address = callee.sip_address().to_string();
    callee.send(
        &response(
            &incoming,
            "200 OK",
            Some("bob1"),
            Some(&callee_address),
            &g711_sdp(&callee, 0),
        ),
        from,
    );
    let (ok, _) = caller.expect("SIP/2.0 200");
    let relay_for_caller = media_address(body(&ok));
    callee.expect("ACK ");
    send(
        &format!("ACK sip:telesto@{} SIP/2.0", server.address),
        headers("1 ACK", header(&ok, "To"), "tone2"),
        "",
    );

    // The callee speaks once, so the relay knows where to send.
    callee
        .rtp
        .send_to(
            &[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0xff],
            relay_for_callee,
        )
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));

    // 300 ms of a quiet line, the tones 4 7 1 10 9 at 100 ms each, and
    // 300 ms quiet again, in packets of 20 ms.
    let tones = [4usize, 7, 1, 10, 9];
    let mut pcm = vec![0i16; 2_400];
    let mut phase = 0f64;
    for tone in tones {
        for _ in 0..800 {
            phase += 2.0 * std::f64::consts::PI * f64::from(SET[tone]) / 8_000.0;
            pcm.push((8_000.0 * phase.sin()) as i16);
        }
    }
    pcm.resize(pcm.len() + 2_400, 0);
    let mut last = Vec::new();
    for (number, frame) in pcm.chunks_exact(160).enumerate() {
        let mut packet = vec![0x80, 0];
        packet.extend_from_slice(&(number as u16).to_be_bytes());
        packet.extend_from_slice(&(160 * number as u32).to_be_bytes());
        packet.extend_from_slice(&1u32.to_be_bytes());
        packet.extend(frame.iter().map(|&sample| linear_to_mulaw(sample)));
        caller.rtp.send_to(&packet, relay_for_caller).unwrap();
        last = packet;
        std::thread::sleep(Duration::from_millis(1));
    }
    let (leg, sequence) = heard
        .recv_timeout(Duration::from_secs(2))
        .expect("the sequence");
    assert_eq!(leg, 0);
    let wanted: Vec<Option<u8>> = tones.iter().map(|&tone| Some(tone as u8)).collect();
    assert_eq!(sequence, wanted);
    assert!(heard.recv_timeout(Duration::from_millis(100)).is_err());

    // The callee got the audio as the caller sent it: the last packet's
    // payload, to the byte.
    callee
        .rtp
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let mut buffer = [0u8; 2048];
    let mut got = Vec::new();
    while let Ok((length, _)) = callee.rtp.recv_from(&mut buffer) {
        got = buffer[..length].to_vec();
    }
    assert_eq!(got.len(), 172);
    assert_eq!(got[1] & 0x7f, 0);
    assert_eq!(got[12..], last[12..]);

    send(
        &format!("BYE sip:telesto@{} SIP/2.0", server.address),
        headers("2 BYE", header(&ok, "To"), "tone3"),
        "",
    );
    caller.expect("SIP/2.0 200");
    let (bye, from) = callee.expect("BYE ");
    callee.send(&response(&bye, "200 OK", None, None, ""), from);
    std::thread::sleep(Duration::from_millis(100));
    let stats = server.stop();
    assert_eq!((stats.calls_answered, stats.calls_ended), (1, 1));
    assert_eq!(stats.heard, 1);
}

/// A module that gives every answered call's caller leg a stage that
/// hears and sends tone sequences, and tells it to send one at once.
struct Sends {
    hertz: Vec<f32>,
    tones: Vec<u8>,
}

impl signal::Module for Sends {
    fn kinds(&self) -> &[signal::Kind] {
        &[signal::Kind::CallAnswered]
    }

    fn signal(
        &mut self,
        signal: &signal::Signal<'_>,
        actions: &mut signal::Actions,
    ) -> signal::Verdict {
        if let (signal::Kind::CallAnswered, Some(call)) = (signal.kind, signal.call) {
            // The tones go out alone: the other phone's audio is left
            // out while they are sent.
            let line = tones::Line::new(&self.hertz, 100).alone();
            actions.listen(call, 0, Box::new(line));
            actions.tell(call, 0, &self.tones);
        }
        signal::Verdict::NotMine
    }
}

/// A module sends audio of its own toward a leg of a call, with
/// sockets: two µ-law phones are bridged, a module's stage on the
/// caller's leg is told to send five tones, and the caller's phone gets
/// them from the relay in our stream to it, a packet every 20 ms, and
/// can tell which they are; what the callee sends meanwhile is held, and
/// passes again after.
#[test]
fn a_module_sends_tones_toward_a_leg_of_a_call() {
    use audio::g711::mulaw_to_linear;
    const SET: [f32; 11] = [
        1981.0, 1124.0, 1197.0, 1275.0, 1358.0, 1446.0, 1540.0, 1640.0, 1747.0, 1860.0, 2110.0,
    ];
    let tones = [6u8, 2, 10, 2, 5];
    let caller = Phone::new("127.0.0.1");
    let callee = Phone::new("127.0.0.1");
    let server = Server::start_with_modules(
        callee.sip_address(),
        32_200,
        Admission::default(),
        move || {
            vec![Box::new(Sends {
                hertz: SET.to_vec(),
                tones: tones.to_vec(),
            })]
        },
    );
    let me = caller.sip_address();
    let headers = |cseq: &str, to: &str, branch: &str| {
        vec![
            (
                "Via".to_string(),
                format!("SIP/2.0/UDP {me};branch=z9hG4bK{branch};rport"),
            ),
            ("Max-Forwards".to_string(), "70".to_string()),
            ("From".to_string(), format!("<sip:alice@{me}>;tag=alice1")),
            ("To".to_string(), to.to_string()),
            ("Call-ID".to_string(), "sends-1@test".to_string()),
            ("CSeq".to_string(), cseq.to_string()),
            ("Contact".to_string(), format!("<sip:alice@{me}>")),
        ]
    };
    let send = |start: &str, list: Vec<(String, String)>, body: &str| {
        let list: Vec<(&str, &str)> = list
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        caller.send(&message(start, &list, body), server.address);
    };
    let to = format!("<sip:4100@{}>", server.address);
    send(
        &format!("INVITE sip:4100@{} SIP/2.0", server.address),
        headers("1 INVITE", &to, "send1"),
        &g711_sdp(&caller, 0),
    );
    let (incoming, from) = callee.expect("INVITE ");
    let relay_for_callee = media_address(body(&incoming));
    let callee_address = callee.sip_address().to_string();
    callee.send(
        &response(
            &incoming,
            "200 OK",
            Some("bob1"),
            Some(&callee_address),
            &g711_sdp(&callee, 0),
        ),
        from,
    );
    let (ok, _) = caller.expect("SIP/2.0 200");
    let relay_for_caller = media_address(body(&ok));
    callee.expect("ACK ");
    send(
        &format!("ACK sip:telesto@{} SIP/2.0", server.address),
        headers("1 ACK", header(&ok, "To"), "send2"),
        "",
    );

    // The callee speaks all the while, a packet every 20 ms.
    let talking = Arc::new(AtomicBool::new(true));
    let talker = {
        let socket = callee.rtp.try_clone().unwrap();
        let talking = talking.clone();
        std::thread::spawn(move || {
            let mut sequence = 0u16;
            while talking.load(Ordering::Relaxed) {
                let mut packet = vec![0x80, 0];
                packet.extend_from_slice(&sequence.to_be_bytes());
                packet.extend_from_slice(&(160 * u32::from(sequence)).to_be_bytes());
                packet.extend_from_slice(&2u32.to_be_bytes());
                packet.extend_from_slice(&[0xd5; 160]);
                let _ = socket.send_to(&packet, relay_for_callee);
                sequence += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
        })
    };
    // The caller speaks once, so the relay knows where to send; from
    // then on the stage has its leg.
    caller
        .rtp
        .send_to(
            &[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff],
            relay_for_caller,
        )
        .unwrap();

    // What the caller's phone gets for a second and a half: the stage's
    // tones first, marked, then the callee's audio again.
    caller
        .rtp
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let began = std::time::Instant::now();
    let mut buffer = [0u8; 2048];
    let mut got: Vec<(std::time::Duration, Vec<u8>)> = Vec::new();
    while began.elapsed() < Duration::from_millis(1_500) {
        if let Ok((length, _)) = caller.rtp.recv_from(&mut buffer) {
            if length == 172 && buffer[1] & 0x7f == 0 {
                got.push((began.elapsed(), buffer[..length].to_vec()));
            }
        }
    }
    talking.store(false, Ordering::Relaxed);
    talker.join().unwrap();

    // The tones are 25 packets that are not the callee's payload.
    let ours: Vec<&(std::time::Duration, Vec<u8>)> = got
        .iter()
        .filter(|(_, packet)| packet[12..] != [0xd5; 160])
        .collect();
    assert_eq!(ours.len(), 25, "{} packets in all", got.len());
    let number = |packet: &[u8]| u16::from_be_bytes([packet[2], packet[3]]);
    let time = |packet: &[u8]| u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    for (place, (_, packet)) in ours.iter().enumerate() {
        assert_eq!(
            number(packet),
            number(&ours[0].1).wrapping_add(place as u16)
        );
        assert_eq!(
            time(packet),
            time(&ours[0].1).wrapping_add(160 * place as u32)
        );
        assert_eq!(packet[1] & 0x80 != 0, place == 0, "marked on the first");
    }
    // A packet every 20 ms: 24 steps in about 480 ms.
    let took = ours[24].0 - ours[0].0;
    assert!(
        (Duration::from_millis(400)..Duration::from_millis(600)).contains(&took),
        "{took:?}"
    );
    // A detector hears the sequence that was told.
    let mut detector = tones::Detector::new(&SET, 100);
    let mut heard = Vec::new();
    let quiet = [0i16; 160];
    let frames = ours.iter().map(|(_, packet)| {
        let pcm: Vec<i16> = packet[12..]
            .iter()
            .map(|&byte| mulaw_to_linear(byte))
            .collect();
        pcm
    });
    for pcm in frames.chain((0..15).map(|_| quiet.to_vec())) {
        heard.extend(detector.listen(&pcm, false));
    }
    let wanted: Vec<Option<u8>> = tones.iter().map(|&tone| Some(tone)).collect();
    assert_eq!(heard.len(), 1);
    assert_eq!(heard[0].tones(), wanted);

    // While the stage sent, none of the callee's got through; after it,
    // the callee's audio follows on in the same stream.
    let first = got
        .iter()
        .position(|(_, p)| p[12..] != [0xd5; 160])
        .unwrap();
    let last = got
        .iter()
        .rposition(|(_, p)| p[12..] != [0xd5; 160])
        .unwrap();
    assert_eq!(
        last - first,
        24,
        "the callee's audio came between the tones"
    );
    assert!(
        got.len() > last + 10,
        "the callee's audio did not come back"
    );
    let after = &got[last + 1].1;
    assert_eq!(number(after), number(&got[last].1).wrapping_add(1));
    assert_eq!(after[8..12], got[last].1[8..12], "one stream");

    send(
        &format!("BYE sip:telesto@{} SIP/2.0", server.address),
        headers("2 BYE", header(&ok, "To"), "send3"),
        "",
    );
    caller.expect("SIP/2.0 200");
    let (bye, from) = callee.expect("BYE ");
    callee.send(&response(&bye, "200 OK", None, None, ""), from);
    std::thread::sleep(Duration::from_millis(100));
    let stats = server.stop();
    assert_eq!((stats.calls_answered, stats.calls_ended), (1, 1));
}

/// A protocol on a call's media written in a script, with
/// sockets and the modules the program starts for `--script`: the script
/// has the caller's leg of an answered call listened to for tones, and
/// when it is told the sequence 4 7 1 it answers toward the caller with
/// 9 9 2. The caller's phone sends the first and gets the second.
#[test]
fn a_script_hears_a_sequence_on_a_leg_and_answers_it_with_another() {
    use audio::g711::{linear_to_mulaw, mulaw_to_linear};
    const SET: [f32; 11] = [
        1981.0, 1124.0, 1197.0, 1275.0, 1358.0, 1446.0, 1540.0, 1640.0, 1747.0, 1860.0, 2110.0,
    ];
    const SCRIPT: &str = r#"
        local set = "1981 1124 1197 1275 1358 1446 1540 1640 1747 1860 2110"
        function on_call_answered(call, leg)
          word("tones", call, 0, "listen 100 " .. set)
        end
        function on_word(from, call, leg, text)
          if from == "tones" and text == "heard 4 7 1" then
            word("tones", call, leg, "send alone 9 9 2")
          end
        end
    "#;
    let caller = Phone::new("127.0.0.1");
    let callee = Phone::new("127.0.0.1");
    let server = Server::start_with_modules(
        callee.sip_address(),
        32_300,
        Admission::default(),
        move || {
            vec![
                Box::new(tones::Tones::new()),
                Box::new(script::Script::load(SCRIPT, "test.lua").unwrap()),
            ]
        },
    );
    let me = caller.sip_address();
    let headers = |cseq: &str, to: &str, branch: &str| {
        vec![
            (
                "Via".to_string(),
                format!("SIP/2.0/UDP {me};branch=z9hG4bK{branch};rport"),
            ),
            ("Max-Forwards".to_string(), "70".to_string()),
            ("From".to_string(), format!("<sip:alice@{me}>;tag=alice1")),
            ("To".to_string(), to.to_string()),
            ("Call-ID".to_string(), "script-1@test".to_string()),
            ("CSeq".to_string(), cseq.to_string()),
            ("Contact".to_string(), format!("<sip:alice@{me}>")),
        ]
    };
    let send = |start: &str, list: Vec<(String, String)>, body: &str| {
        let list: Vec<(&str, &str)> = list
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        caller.send(&message(start, &list, body), server.address);
    };
    let to = format!("<sip:4100@{}>", server.address);
    send(
        &format!("INVITE sip:4100@{} SIP/2.0", server.address),
        headers("1 INVITE", &to, "scr1"),
        &g711_sdp(&caller, 0),
    );
    let (incoming, from) = callee.expect("INVITE ");
    let callee_address = callee.sip_address().to_string();
    callee.send(
        &response(
            &incoming,
            "200 OK",
            Some("bob1"),
            Some(&callee_address),
            &g711_sdp(&callee, 0),
        ),
        from,
    );
    let (ok, _) = caller.expect("SIP/2.0 200");
    let relay_for_caller = media_address(body(&ok));
    callee.expect("ACK ");
    send(
        &format!("ACK sip:telesto@{} SIP/2.0", server.address),
        headers("1 ACK", header(&ok, "To"), "scr2"),
        "",
    );
    std::thread::sleep(Duration::from_millis(50));

    // The caller sends 4 7 1 with a quiet line before and after.
    let mut pcm = vec![0i16; 2_400];
    let mut phase = 0f64;
    for tone in [4usize, 7, 1] {
        for _ in 0..800 {
            phase += 2.0 * std::f64::consts::PI * f64::from(SET[tone]) / 8_000.0;
            pcm.push((8_000.0 * phase.sin()) as i16);
        }
    }
    pcm.resize(pcm.len() + 2_400, 0);
    for (number, frame) in pcm.chunks_exact(160).enumerate() {
        let mut packet = vec![0x80, 0];
        packet.extend_from_slice(&(number as u16).to_be_bytes());
        packet.extend_from_slice(&(160 * number as u32).to_be_bytes());
        packet.extend_from_slice(&1u32.to_be_bytes());
        packet.extend(frame.iter().map(|&sample| linear_to_mulaw(sample)));
        caller.rtp.send_to(&packet, relay_for_caller).unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }

    // The answer comes from the relay: three tones, 15 packets.
    caller
        .rtp
        .set_read_timeout(Some(Duration::from_millis(1_000)))
        .unwrap();
    let mut detector = tones::Detector::new(&SET, 100);
    let mut heard = Vec::new();
    let mut buffer = [0u8; 2048];
    let mut packets = 0;
    while packets < 15 {
        let (length, _) = caller.rtp.recv_from(&mut buffer).expect("the answer");
        if length == 172 {
            packets += 1;
            let pcm: Vec<i16> = buffer[12..172]
                .iter()
                .map(|&b| mulaw_to_linear(b))
                .collect();
            heard.extend(detector.listen(&pcm, false));
        }
    }
    for _ in 0..15 {
        heard.extend(detector.listen(&[0i16; 160], false));
    }
    assert_eq!(heard.len(), 1);
    assert_eq!(heard[0].tones(), [Some(9), Some(9), Some(2)]);

    send(
        &format!("BYE sip:telesto@{} SIP/2.0", server.address),
        headers("2 BYE", header(&ok, "To"), "scr3"),
        "",
    );
    caller.expect("SIP/2.0 200");
    let (bye, from) = callee.expect("BYE ");
    callee.send(&response(&bye, "200 OK", None, None, ""), from);
    std::thread::sleep(Duration::from_millis(100));
    let stats = server.stop();
    assert_eq!((stats.calls_answered, stats.calls_ended), (1, 1));
    // Listen, heard and send: three words between the script and tones.
    assert_eq!((stats.words, stats.words_lost), (3, 0));
}

/// telesto as the far end of a call, with sockets: a script
/// answers a call to 4200 itself, so nobody else is called; it has the
/// caller listened to for tones and answers the sequence 4 7 1 with
/// 9 9 2; and when the caller presses `#` it hangs up.
#[test]
fn a_script_answers_a_call_itself_hears_its_caller_and_hangs_up() {
    use audio::g711::{alaw_to_linear, linear_to_alaw};
    let rtp = |payload_type: u8, sequence: u16, timestamp: u32, ssrc: u32, payload: &[u8]| {
        let mut packet = vec![0x80, payload_type];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&timestamp.to_be_bytes());
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet.extend_from_slice(payload);
        packet
    };
    const SET: [f32; 11] = [
        1981.0, 1124.0, 1197.0, 1275.0, 1358.0, 1446.0, 1540.0, 1640.0, 1747.0, 1860.0, 2110.0,
    ];
    const SCRIPT: &str = r##"
        local set = "1981 1124 1197 1275 1358 1446 1540 1640 1747 1860 2110"
        function on_call_started(call, from, to)
          if to:find("sip:4200@", 1, true) then answer(call) end
        end
        function on_call_answered(call, leg)
          if leg == nil then word("tones", call, 0, "listen 100 " .. set) end
        end
        function on_word(from, call, leg, text)
          if from == "tones" and text == "heard 4 7 1" then
            word("tones", call, leg, "send 9 9 2")
          end
        end
        function on_key(call, leg, key, held_ms)
          if key == "#" then hangup(call) end
        end
    "##;
    let caller = Phone::new("127.0.0.1");
    // Where calls are passed on to: nothing must arrive there.
    let callee = Phone::new("127.0.0.1");
    let server = Server::start_with_modules(
        callee.sip_address(),
        32_400,
        Admission::default(),
        move || {
            vec![
                Box::new(tones::Tones::new()),
                Box::new(script::Script::load(SCRIPT, "test.lua").unwrap()),
            ]
        },
    );
    let me = caller.sip_address();
    let headers = |cseq: &str, to: &str, branch: &str| {
        vec![
            (
                "Via".to_string(),
                format!("SIP/2.0/UDP {me};branch=z9hG4bK{branch};rport"),
            ),
            ("Max-Forwards".to_string(), "70".to_string()),
            ("From".to_string(), format!("<sip:alice@{me}>;tag=alice1")),
            ("To".to_string(), to.to_string()),
            ("Call-ID".to_string(), "here-1@test".to_string()),
            ("CSeq".to_string(), cseq.to_string()),
            ("Contact".to_string(), format!("<sip:alice@{me}>")),
        ]
    };
    let send = |start: &str, list: Vec<(String, String)>, body: &str| {
        let list: Vec<(&str, &str)> = list
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        caller.send(&message(start, &list, body), server.address);
    };
    let to = format!("<sip:4200@{}>", server.address);
    send(
        &format!("INVITE sip:4200@{} SIP/2.0", server.address),
        headers("1 INVITE", &to, "here1"),
        // A-law first, µ-law, and telephone events.
        &g711_sdp(&caller, 8)
            .replace("RTP/AVP 8", "RTP/AVP 8 0 101")
            .replace(
                "a=rtcp-mux",
                "a=rtpmap:101 telephone-event/8000\r\na=rtcp-mux",
            ),
    );
    // Answered at once, by the node: the first codec and the events.
    let (ok, _) = caller.expect("SIP/2.0 200");
    let answer = body(&ok);
    assert!(answer.contains(" RTP/AVP 8 101\r\n"), "{answer}");
    let relay_for_caller = media_address(answer);
    send(
        &format!("ACK sip:telesto@{} SIP/2.0", server.address),
        headers("1 ACK", header(&ok, "To"), "here2"),
        "",
    );
    std::thread::sleep(Duration::from_millis(50));

    // The caller sends 4 7 1 with a quiet line before and after.
    let mut pcm = vec![0i16; 2_400];
    let mut phase = 0f64;
    for tone in [4usize, 7, 1] {
        for _ in 0..800 {
            phase += 2.0 * std::f64::consts::PI * f64::from(SET[tone]) / 8_000.0;
            pcm.push((8_000.0 * phase.sin()) as i16);
        }
    }
    pcm.resize(pcm.len() + 2_400, 0);
    let mut sent = 0u16;
    for frame in pcm.chunks_exact(160) {
        let payload: Vec<u8> = frame.iter().map(|&s| linear_to_alaw(s)).collect();
        let packet = rtp(8, sent, 160 * u32::from(sent), 1, &payload);
        caller.rtp.send_to(&packet, relay_for_caller).unwrap();
        sent += 1;
        std::thread::sleep(Duration::from_millis(1));
    }

    // The answer comes from the relay, in the caller's codec: three
    // tones, 15 packets.
    caller
        .rtp
        .set_read_timeout(Some(Duration::from_millis(1_000)))
        .unwrap();
    let mut detector = tones::Detector::new(&SET, 100);
    let mut heard = Vec::new();
    let mut buffer = [0u8; 2048];
    let mut packets = 0;
    while packets < 15 {
        let (length, _) = caller.rtp.recv_from(&mut buffer).expect("the answer");
        if length == 172 {
            assert_eq!(buffer[1] & 0x7f, 8);
            packets += 1;
            let pcm: Vec<i16> = buffer[12..172].iter().map(|&b| alaw_to_linear(b)).collect();
            heard.extend(detector.listen(&pcm, false));
        }
    }
    for _ in 0..15 {
        heard.extend(detector.listen(&[0i16; 160], false));
    }
    assert_eq!(heard.len(), 1);
    assert_eq!(heard[0].tones(), [Some(9), Some(9), Some(2)]);

    // The caller presses # (event 11) for 100 ms: the script hangs up.
    for (end, units) in [(false, 160u16), (false, 480), (true, 800), (true, 800)] {
        let [high, low] = units.to_be_bytes();
        let payload = [11, if end { 0x8a } else { 0x0a }, high, low];
        let packet = rtp(101, sent, 160 * 200, 1, &payload);
        caller.rtp.send_to(&packet, relay_for_caller).unwrap();
        sent += 1;
    }
    let (bye, from) = caller.expect("BYE ");
    caller.send(&response(&bye, "200 OK", None, None, ""), from);

    // Nobody else was called.
    callee
        .sip
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let mut nothing = [0u8; 64];
    assert!(callee.sip.recv_from(&mut nothing).is_err());
    let stats = server.stop();
    assert_eq!((stats.calls_answered, stats.calls_ended), (1, 1));
    assert_eq!((stats.words, stats.words_lost), (3, 0));
}

/// A script for a call, which runs from top to bottom and waits,
/// with sockets: the node is the far end. The script answers,
/// waits for the caller's number as a tone sequence, acknowledges it,
/// waits for the status 4 7 1, answers that, and hangs up.
#[test]
fn a_script_runs_a_protocol_on_a_call_from_top_to_bottom() {
    use audio::g711::{linear_to_mulaw, mulaw_to_linear};
    const SET: [f32; 11] = [
        1981.0, 1124.0, 1197.0, 1275.0, 1358.0, 1446.0, 1540.0, 1640.0, 1747.0, 1860.0, 2110.0,
    ];
    const SCRIPT: &str = r#"
        function on_call(call)
          if call.to.user ~= "4200" then return end

          local caller = call:answer()
          local tones = caller:tool("tones", {
            set = {1981, 1124, 1197, 1275, 1358, 1446, 1540, 1640, 1747, 1860, 2110},
            tone_ms = 100,
          })

          local id = tones:hear(5000)
          if not id then return call:hangup() end
          tones:send("9 9 2")

          local status = tones:hear(3000)
          if status == "4 7 1" then
            tones:send("0 0 0")
          end
          call:hangup()
        end
    "#;
    let caller = Phone::new("127.0.0.1");
    let callee = Phone::new("127.0.0.1");
    let server = Server::start_with_modules(
        callee.sip_address(),
        32_500,
        Admission::default(),
        move || {
            vec![
                Box::new(tones::Tones::new()),
                Box::new(script::Script::load(SCRIPT, "test.lua").unwrap()),
            ]
        },
    );
    let me = caller.sip_address();
    let to = format!("<sip:4200@{}>", server.address);
    caller.send(
        &message(
            &format!("INVITE sip:4200@{} SIP/2.0", server.address),
            &[
                ("Via", &format!("SIP/2.0/UDP {me};branch=z9hG4bKtop1;rport")),
                ("Max-Forwards", "70"),
                ("From", &format!("<sip:17@{me}>;tag=alice1")),
                ("To", &to),
                ("Call-ID", "top-1@test"),
                ("CSeq", "1 INVITE"),
                ("Contact", &format!("<sip:17@{me}>")),
            ],
            &g711_sdp(&caller, 0),
        ),
        server.address,
    );
    let (ok, _) = caller.expect("SIP/2.0 200");
    let relay = media_address(body(&ok));
    caller.send(
        &message(
            &format!("ACK sip:telesto@{} SIP/2.0", server.address),
            &[
                ("Via", &format!("SIP/2.0/UDP {me};branch=z9hG4bKtop2;rport")),
                ("Max-Forwards", "70"),
                ("From", &format!("<sip:17@{me}>;tag=alice1")),
                ("To", header(&ok, "To")),
                ("Call-ID", "top-1@test"),
                ("CSeq", "1 ACK"),
            ],
            "",
        ),
        server.address,
    );
    std::thread::sleep(Duration::from_millis(50));
    caller
        .rtp
        .set_read_timeout(Some(Duration::from_millis(1_500)))
        .unwrap();

    // The caller's phone: sends a sequence with a quiet line around it,
    // and reads the three tones that come back, 15 packets.
    let mut sent = 0u16;
    let mut say = |sequence: [usize; 3]| {
        let mut pcm = vec![0i16; 2_400];
        let mut phase = 0f64;
        for tone in sequence {
            for _ in 0..800 {
                phase += 2.0 * std::f64::consts::PI * f64::from(SET[tone]) / 8_000.0;
                pcm.push((8_000.0 * phase.sin()) as i16);
            }
        }
        pcm.resize(pcm.len() + 2_400, 0);
        for frame in pcm.chunks_exact(160) {
            let mut packet = vec![0x80, 0];
            packet.extend_from_slice(&sent.to_be_bytes());
            packet.extend_from_slice(&(160 * u32::from(sent)).to_be_bytes());
            packet.extend_from_slice(&1u32.to_be_bytes());
            packet.extend(frame.iter().map(|&sample| linear_to_mulaw(sample)));
            caller.rtp.send_to(&packet, relay).unwrap();
            sent += 1;
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    let hear = || {
        let mut detector = tones::Detector::new(&SET, 100);
        let mut heard = Vec::new();
        let mut buffer = [0u8; 2048];
        let mut packets = 0;
        while packets < 15 {
            let (length, _) = caller.rtp.recv_from(&mut buffer).expect("an answer");
            if length == 172 {
                packets += 1;
                let pcm: Vec<i16> = buffer[12..172]
                    .iter()
                    .map(|&b| mulaw_to_linear(b))
                    .collect();
                heard.extend(detector.listen(&pcm, false));
            }
        }
        for _ in 0..15 {
            heard.extend(detector.listen(&[0i16; 160], false));
        }
        assert_eq!(heard.len(), 1);
        heard[0].tones().to_vec()
    };
    say([3, 5, 8]);
    assert_eq!(hear(), [Some(9), Some(9), Some(2)]);
    say([4, 7, 1]);
    assert_eq!(hear(), [Some(0), Some(0), Some(0)]);

    // The script is at its end: the node hangs up.
    let (bye, from) = caller.expect("BYE ");
    caller.send(&response(&bye, "200 OK", None, None, ""), from);
    std::thread::sleep(Duration::from_millis(50));
    let stats = server.stop();
    assert_eq!((stats.calls_answered, stats.calls_ended), (1, 1));
    // Listen, two sequences heard, two sent.
    assert_eq!((stats.words, stats.words_lost), (5, 0));
}

/// The second example, with sockets: a script answers a call,
/// collects a number from the caller's key presses, notes it in the
/// call's record and passes the call on to a desk, whose phone and the
/// caller's then hear each other. When the desk hangs up, the script is
/// at its end and the caller is hung up. A wrong number is hung up.
#[test]
fn a_script_takes_a_number_and_passes_the_call_on_to_a_desk() {
    let caller = Phone::new("127.0.0.1");
    let desk = Phone::new("127.0.0.1");
    // Where calls go that no script takes: nothing must arrive there.
    let route = Phone::new("127.0.0.1");
    let script = r##"
        function on_call(call)
          local caller = call:answer()
          local pin = ""
          while call:alive() do
            local what, value = call:wait(10000)
            if what == "key" then
              if value == "#" then break end
              pin = pin .. value
            elseif what == "timeout" then
              return call:hangup("no_answer")
            end
          end
          if pin == "1234" then
            call:set("verified", "yes")
            local talked, why = call:bridge("sip:desk@DESK")
            call:set("desk", tostring(talked) .. " " .. why)
          else
            call:hangup("rejected")
          end
        end
    "##
    .replace("DESK", &desk.sip_address().to_string());
    let dir = std::env::temp_dir().join(format!("call-desk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let records = cdr::Records::start(cdr::Config {
        dir: dir.clone(),
        node: "n1".into(),
        ..cdr::Config::default()
    })
    .unwrap();
    let recorder = records.module(0);
    let server = Server::start_with_modules(
        route.sip_address(),
        32_600,
        Admission::default(),
        move || {
            vec![
                Box::new(recorder),
                Box::new(script::Script::load(&script, "test.lua").unwrap()),
            ]
        },
    );
    let me = caller.sip_address();
    let rtp = |payload_type: u8, sequence: u16, timestamp: u32, payload: &[u8]| {
        let mut packet = vec![0x80, payload_type];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&timestamp.to_be_bytes());
        packet.extend_from_slice(&7u32.to_be_bytes());
        packet.extend_from_slice(payload);
        packet
    };
    // One call: the keys pressed, then what the caller's side sees.
    let call = |number: u32, keys: &[u8]| -> (String, SocketAddr) {
        let call_id = format!("desk-{number}@test");
        let branch = format!("z9hG4bKdesk{number}");
        let from = format!("<sip:17@{me}>;tag=alice{number}");
        let to = format!("<sip:4200@{}>", server.address);
        caller.send(
            &message(
                &format!("INVITE sip:4200@{} SIP/2.0", server.address),
                &[
                    ("Via", &format!("SIP/2.0/UDP {me};branch={branch}a;rport")),
                    ("Max-Forwards", "70"),
                    ("From", &from),
                    ("To", &to),
                    ("Call-ID", &call_id),
                    ("CSeq", "1 INVITE"),
                    ("Contact", &format!("<sip:17@{me}>")),
                ],
                &g711_sdp(&caller, 0)
                    .replace("RTP/AVP 0", "RTP/AVP 0 101")
                    .replace(
                        "a=rtcp-mux",
                        "a=rtpmap:101 telephone-event/8000\r\na=rtcp-mux",
                    ),
            ),
            server.address,
        );
        let (ok, _) = caller.expect("SIP/2.0 200");
        let relay = media_address(body(&ok));
        caller.send(
            &message(
                &format!("ACK sip:telesto@{} SIP/2.0", server.address),
                &[
                    ("Via", &format!("SIP/2.0/UDP {me};branch={branch}b;rport")),
                    ("Max-Forwards", "70"),
                    ("From", &from),
                    ("To", header(&ok, "To")),
                    ("Call-ID", &call_id),
                    ("CSeq", "1 ACK"),
                ],
                "",
            ),
            server.address,
        );
        std::thread::sleep(Duration::from_millis(50));
        // Each key for 100 ms, as telephone events.
        let mut sequence = 0u16;
        for (place, key) in keys.iter().enumerate() {
            let event = match key {
                b'#' => 11,
                digit => digit - b'0',
            };
            for (end, units) in [(false, 160u16), (false, 480), (true, 800), (true, 800)] {
                let [high, low] = units.to_be_bytes();
                let payload = [event, if end { 0x8a } else { 0x0a }, high, low];
                let packet = rtp(101, sequence, 8_000 * (place as u32 + 1), &payload);
                caller.rtp.send_to(&packet, relay).unwrap();
                sequence += 1;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        (ok, relay)
    };

    // A wrong number: hung up.
    call(1, b"99#");
    let (bye, from) = caller.expect("BYE ");
    caller.send(&response(&bye, "200 OK", None, None, ""), from);

    // The right one: the desk's phone rings, with the caller's From.
    let (_, relay_for_caller) = call(2, b"1234#");
    let (incoming, from) = desk.expect("INVITE sip:desk@");
    assert!(header(&incoming, "From").contains("sip:17@"), "{incoming}");
    let relay_for_desk = media_address(body(&incoming));
    let desk_address = desk.sip_address().to_string();
    desk.send(
        &response(
            &incoming,
            "200 OK",
            Some("desk1"),
            Some(&desk_address),
            &g711_sdp(&desk, 0),
        ),
        from,
    );
    let (ack, _) = desk.expect("ACK ");
    // The desk's phone speaks first, so the relay knows where it is
    // (latching). Then the two hear each other.
    desk.rtp
        .send_to(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2], relay_for_desk)
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let (_, heard) = g711_to(&caller, 0, &[0x55; 160], relay_for_caller, &desk);
    assert_eq!(heard, [0x55; 160]);
    let (_, heard) = g711_to(&desk, 0, &[0x2a; 160], relay_for_desk, &caller);
    assert_eq!(heard, [0x2a; 160]);

    // The desk hangs up: the script goes on, to its end.
    let server_address = server.address;
    desk.send(
        &message(
            &format!("BYE sip:telesto@{server_address} SIP/2.0"),
            &[
                (
                    "Via",
                    &format!("SIP/2.0/UDP {desk_address};branch=z9hG4bKdeskbye;rport"),
                ),
                ("Max-Forwards", "70"),
                (
                    "From",
                    &format!(
                        "{};tag=desk1",
                        header(&ack, "To").split(';').next().unwrap()
                    ),
                ),
                ("To", header(&ack, "From")),
                ("Call-ID", header(&ack, "Call-ID")),
                ("CSeq", "1 BYE"),
            ],
            "",
        ),
        server_address,
    );
    desk.expect("SIP/2.0 200");
    let (bye, from) = caller.expect("BYE ");
    caller.send(&response(&bye, "200 OK", None, None, ""), from);
    std::thread::sleep(Duration::from_millis(100));

    route
        .sip
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    assert!(route.sip.recv_from(&mut [0u8; 64]).is_err());
    let stats = server.stop();
    assert_eq!((stats.calls_answered, stats.calls_ended), (2, 2));
    records.finish().unwrap();
    let mut lines = String::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        lines.push_str(&std::fs::read_to_string(entry.unwrap().path()).unwrap());
    }
    let lines: Vec<&str> = lines.lines().collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].contains(r#""cause":"rejected""#), "{}", lines[0]);
    assert!(
        lines[1].ends_with(r#""vars":{"verified":"yes","desk":"true normal"}}"#),
        "{}",
        lines[1]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The third example, with sockets: a script sends a new call to
/// a target of its choice and puts a tones tool on each side. When the
/// caller's side says 1 1 2, the callee's side is sent 5 5 5, mixed
/// into what it hears; the callee's phone hears the caller's sequence
/// pass and then the script's.
#[test]
fn a_script_sends_a_call_on_and_has_a_tool_on_each_side() {
    use audio::g711::{linear_to_mulaw, mulaw_to_linear};
    const SET: [f32; 6] = [1124.0, 1197.0, 1275.0, 1358.0, 1446.0, 1540.0];
    let caller = Phone::new("127.0.0.1");
    let callee = Phone::new("127.0.0.1");
    // The node's own route: nothing must arrive there.
    let route = Phone::new("127.0.0.1");
    let script = r#"
        local SET = {1124, 1197, 1275, 1358, 1446, 1540}

        function on_call(call)
          local callee = call:dial("sip:unit@CALLEE")
          if not callee then return end

          local from_unit = call.caller:tool("tones", { set = SET, tone_ms = 100 })
          local to_unit = callee:tool("tones", { set = SET, tone_ms = 100 })

          while call:alive() do
            local what, value, leg = call:wait()
            if what == "heard" and leg == call.caller and value == "1 1 2" then
              to_unit:send("5 5 5", { mix = true })
            end
          end
        end
    "#
    .replace("CALLEE", &callee.sip_address().to_string());
    let server = Server::start_with_modules(
        route.sip_address(),
        32_700,
        Admission::default(),
        move || {
            vec![
                Box::new(tones::Tones::new()),
                Box::new(script::Script::load(&script, "test.lua").unwrap()),
            ]
        },
    );
    let me = caller.sip_address();
    let headers = |cseq: &str, to: &str, branch: &str| {
        vec![
            (
                "Via".to_string(),
                format!("SIP/2.0/UDP {me};branch=z9hG4bK{branch};rport"),
            ),
            ("Max-Forwards".to_string(), "70".to_string()),
            ("From".to_string(), format!("<sip:alice@{me}>;tag=alice1")),
            ("To".to_string(), to.to_string()),
            ("Call-ID".to_string(), "both-1@test".to_string()),
            ("CSeq".to_string(), cseq.to_string()),
            ("Contact".to_string(), format!("<sip:alice@{me}>")),
        ]
    };
    let send = |start: &str, list: Vec<(String, String)>, body: &str| {
        let list: Vec<(&str, &str)> = list
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        caller.send(&message(start, &list, body), server.address);
    };
    let to = format!("<sip:4100@{}>", server.address);
    send(
        &format!("INVITE sip:4100@{} SIP/2.0", server.address),
        headers("1 INVITE", &to, "both1"),
        &g711_sdp(&caller, 0),
    );
    // The call goes where the script said, to the user it named.
    let (incoming, from) = callee.expect("INVITE sip:unit@");
    let relay_for_callee = media_address(body(&incoming));
    let callee_address = callee.sip_address().to_string();
    callee.send(
        &response(
            &incoming,
            "200 OK",
            Some("bob1"),
            Some(&callee_address),
            &g711_sdp(&callee, 0),
        ),
        from,
    );
    let (ok, _) = caller.expect("SIP/2.0 200");
    let relay_for_caller = media_address(body(&ok));
    callee.expect("ACK ");
    send(
        &format!("ACK sip:telesto@{} SIP/2.0", server.address),
        headers("1 ACK", header(&ok, "To"), "both2"),
        "",
    );
    // The callee's phone speaks first, so the relay knows where it is.
    callee
        .rtp
        .send_to(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2], relay_for_callee)
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));

    // The caller's side says 1 1 2, with a quiet line before and after.
    let mut pcm = vec![0i16; 2_400];
    let mut phase = 0f64;
    for tone in [1usize, 1, 2] {
        for _ in 0..800 {
            phase += 2.0 * std::f64::consts::PI * f64::from(SET[tone]) / 8_000.0;
            pcm.push((8_000.0 * phase.sin()) as i16);
        }
    }
    pcm.resize(pcm.len() + 2_400, 0);
    for (number, frame) in pcm.chunks_exact(160).enumerate() {
        let mut packet = vec![0x80, 0];
        packet.extend_from_slice(&(number as u16).to_be_bytes());
        packet.extend_from_slice(&(160 * number as u32).to_be_bytes());
        packet.extend_from_slice(&1u32.to_be_bytes());
        packet.extend(frame.iter().map(|&sample| linear_to_mulaw(sample)));
        caller.rtp.send_to(&packet, relay_for_caller).unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }

    // The callee's phone hears the caller's sequence pass, and then the
    // script's, until nothing more comes.
    callee
        .rtp
        .set_read_timeout(Some(Duration::from_millis(700)))
        .unwrap();
    let mut detector = tones::Detector::new(&SET, 100);
    let mut heard = Vec::new();
    let mut buffer = [0u8; 2048];
    while let Ok((length, _)) = callee.rtp.recv_from(&mut buffer) {
        if length == 172 {
            let pcm: Vec<i16> = buffer[12..172]
                .iter()
                .map(|&b| mulaw_to_linear(b))
                .collect();
            heard.extend(detector.listen(&pcm, false));
        }
    }
    for _ in 0..15 {
        heard.extend(detector.listen(&[0i16; 160], false));
    }
    let heard: Vec<Vec<Option<u8>>> = heard.iter().map(|s| s.tones().to_vec()).collect();
    assert_eq!(
        heard,
        [
            vec![Some(1), Some(1), Some(2)],
            vec![Some(5), Some(5), Some(5)]
        ]
    );

    send(
        &format!("BYE sip:telesto@{} SIP/2.0", server.address),
        headers("2 BYE", header(&ok, "To"), "both3"),
        "",
    );
    caller.expect("SIP/2.0 200");
    let (bye, from) = callee.expect("BYE ");
    callee.send(&response(&bye, "200 OK", None, None, ""), from);
    std::thread::sleep(Duration::from_millis(100));
    route
        .sip
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    assert!(route.sip.recv_from(&mut [0u8; 64]).is_err());
    let stats = server.stop();
    assert_eq!((stats.calls_answered, stats.calls_ended), (1, 1));
}

/// A callee's progress on a call the node answered: the script
/// is told that the desk rings, the desk's audio before its answer is
/// carried to the caller, and no tone is made up. The script gives the
/// desk up after its own time, and `bridge` does with a time of its own.
#[test]
fn a_script_hears_how_its_callee_gets_on_and_gives_it_up() {
    let caller = Phone::new("127.0.0.1");
    let desk = Phone::new("127.0.0.1");
    let route = Phone::new("127.0.0.1");
    let script = r##"
        function on_call(call)
          call:answer()
          call:start("sip:desk@DESK")
          local seen = ""
          while true do
            local what, value = call:wait(1500)
            if what == "timeout" then
              call:giveup("no_answer")
            elseif what == "gone" then
              seen = seen .. "gone " .. value
              break
            else
              seen = seen .. what .. " "
            end
          end
          call:set("seen", seen)
          local talked, why = call:bridge("sip:desk@DESK", 1200)
          call:set("second", tostring(talked) .. " " .. why)
        end
    "##
    .replace("DESK", &desk.sip_address().to_string());
    let dir = std::env::temp_dir().join(format!("call-progress-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let records = cdr::Records::start(cdr::Config {
        dir: dir.clone(),
        node: "n1".into(),
        ..cdr::Config::default()
    })
    .unwrap();
    let recorder = records.module(0);
    let server = Server::start_with_modules(
        route.sip_address(),
        32_700,
        Admission::default(),
        move || {
            vec![
                Box::new(recorder),
                Box::new(script::Script::load(&script, "test.lua").unwrap()),
            ]
        },
    );
    let me = caller.sip_address();
    let from = format!("<sip:17@{me}>;tag=alice1");
    caller.send(
        &message(
            &format!("INVITE sip:4200@{} SIP/2.0", server.address),
            &[
                (
                    "Via",
                    &format!("SIP/2.0/UDP {me};branch=z9hG4bKprogA;rport"),
                ),
                ("Max-Forwards", "70"),
                ("From", &from),
                ("To", &format!("<sip:4200@{}>", server.address)),
                ("Call-ID", "progress-1@test"),
                ("CSeq", "1 INVITE"),
                ("Contact", &format!("<sip:17@{me}>")),
            ],
            &g711_sdp(&caller, 0),
        ),
        server.address,
    );
    let (ok, _) = caller.expect("SIP/2.0 200");
    let relay_for_caller = media_address(body(&ok));
    caller.send(
        &message(
            &format!("ACK sip:telesto@{} SIP/2.0", server.address),
            &[
                (
                    "Via",
                    &format!("SIP/2.0/UDP {me};branch=z9hG4bKprogB;rport"),
                ),
                ("Max-Forwards", "70"),
                ("From", &from),
                ("To", header(&ok, "To")),
                ("Call-ID", "progress-1@test"),
                ("CSeq", "1 ACK"),
            ],
            "",
        ),
        server.address,
    );
    // The caller speaks first, so the relay knows where it is.
    caller
        .rtp
        .send_to(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], relay_for_caller)
        .unwrap();

    // The desk rings: signalling alone. The caller is sent nothing, no
    // message and no tone.
    let (incoming, desk_from) = desk.expect("INVITE sip:desk@");
    let relay_for_desk = media_address(body(&incoming));
    let desk_address = desk.sip_address().to_string();
    desk.send(
        &response(
            &incoming,
            "180 Ringing",
            Some("desk1"),
            Some(&desk_address),
            "",
        ),
        desk_from,
    );
    std::thread::sleep(Duration::from_millis(150));
    caller
        .rtp
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    assert!(
        caller.rtp.recv_from(&mut [0u8; 64]).is_err(),
        "nothing is played to the caller while the desk rings"
    );
    caller
        .rtp
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    // The desk sends audio before its answer: carried to the caller.
    desk.send(
        &response(
            &incoming,
            "183 Session Progress",
            Some("desk1"),
            Some(&desk_address),
            &g711_sdp(&desk, 0),
        ),
        desk_from,
    );
    std::thread::sleep(Duration::from_millis(100));
    let (_, heard) = g711_to(&desk, 0, &[0x2a; 160], relay_for_desk, &caller);
    assert_eq!(heard, [0x2a; 160]);

    // It never answers. After the script's 1.5 s it is given up.
    let gave_up = |incoming: &str| {
        let (cancel, from) = desk.expect("CANCEL ");
        desk.send(&response(&cancel, "200 OK", Some("desk1"), None, ""), from);
        desk.send(
            &response(incoming, "487 Request Terminated", Some("desk1"), None, ""),
            from,
        );
        desk.expect("ACK ");
    };
    gave_up(&incoming);

    // Called again by `bridge` at once, with 1.2 s to answer in. (The
    // desk reads the INVITE when it is sent again, having passed the
    // first by while it waited for its ACK.)
    let asked = std::time::Instant::now();
    let (again, _) = desk.expect("INVITE sip:desk@");
    // It rings: a call can only be cancelled once its callee has said
    // something (RFC 3261 9.1).
    desk.send(
        &response(&again, "180 Ringing", Some("desk1"), None, ""),
        desk_from,
    );
    gave_up(&again);
    let waited = asked.elapsed();
    assert!(
        waited >= Duration::from_millis(1_100) && waited < Duration::from_millis(2_500),
        "{waited:?}"
    );

    // The script is at its end: the caller is hung up.
    let (bye, from) = caller.expect("BYE ");
    caller.send(&response(&bye, "200 OK", None, None, ""), from);
    std::thread::sleep(Duration::from_millis(100));
    let stats = server.stop();
    assert_eq!((stats.calls_answered, stats.calls_ended), (1, 1));
    records.finish().unwrap();
    let mut lines = String::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        lines.push_str(&std::fs::read_to_string(entry.unwrap().path()).unwrap());
    }
    assert!(
        lines.trim_end().ends_with(
            r#""vars":{"seen":"ringing media gone no_answer","second":"false timeout"}}"#
        ),
        "{lines}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A new call is held while its script decides where it goes: the
/// script waits, and then sends the call to a phone of its choice. The
/// caller hears nothing but that its call is being dealt with, and the
/// node's own route gets nothing.
#[test]
fn a_script_holds_a_new_call_while_it_decides_where_it_goes() {
    let caller = Phone::new("127.0.0.1");
    let callee = Phone::new("127.0.0.1");
    let route = Phone::new("127.0.0.1");
    let script = r#"
        function on_call(call)
          call:sleep(400)
          call:dial("sip:unit@CALLEE", 5000)
        end
    "#
    .replace("CALLEE", &callee.sip_address().to_string());
    let server = Server::start_with_modules(
        route.sip_address(),
        32_800,
        Admission::default(),
        move || vec![Box::new(script::Script::load(&script, "test.lua").unwrap())],
    );
    let me = caller.sip_address();
    let from = format!("<sip:alice@{me}>;tag=alice1");
    let asked = std::time::Instant::now();
    caller.send(
        &message(
            &format!("INVITE sip:4100@{} SIP/2.0", server.address),
            &[
                (
                    "Via",
                    &format!("SIP/2.0/UDP {me};branch=z9hG4bKheld1;rport"),
                ),
                ("Max-Forwards", "70"),
                ("From", &from),
                ("To", &format!("<sip:4100@{}>", server.address)),
                ("Call-ID", "held-1@test"),
                ("CSeq", "1 INVITE"),
                ("Contact", &format!("<sip:alice@{me}>")),
            ],
            &g711_sdp(&caller, 0),
        ),
        server.address,
    );
    caller.expect("SIP/2.0 100");
    let (incoming, callee_from) = callee.expect("INVITE sip:unit@");
    let waited = asked.elapsed();
    assert!(
        waited >= Duration::from_millis(380) && waited < Duration::from_millis(1_500),
        "{waited:?}"
    );
    let callee_address = callee.sip_address().to_string();
    callee.send(
        &response(
            &incoming,
            "200 OK",
            Some("bob1"),
            Some(&callee_address),
            &g711_sdp(&callee, 0),
        ),
        callee_from,
    );
    // The first thing the caller hears after the 100 is the answer.
    let mut buffer = [0u8; 4096];
    let (length, _) = caller.sip.recv_from(&mut buffer).unwrap();
    let ok = String::from_utf8_lossy(&buffer[..length]).into_owned();
    assert!(ok.starts_with("SIP/2.0 200"), "{ok}");
    callee.expect("ACK ");
    caller.send(
        &message(
            &format!("ACK sip:telesto@{} SIP/2.0", server.address),
            &[
                (
                    "Via",
                    &format!("SIP/2.0/UDP {me};branch=z9hG4bKheld2;rport"),
                ),
                ("Max-Forwards", "70"),
                ("From", &from),
                ("To", header(&ok, "To")),
                ("Call-ID", "held-1@test"),
                ("CSeq", "1 ACK"),
            ],
            "",
        ),
        server.address,
    );
    caller.send(
        &message(
            &format!("BYE sip:telesto@{} SIP/2.0", server.address),
            &[
                (
                    "Via",
                    &format!("SIP/2.0/UDP {me};branch=z9hG4bKheld3;rport"),
                ),
                ("Max-Forwards", "70"),
                ("From", &from),
                ("To", header(&ok, "To")),
                ("Call-ID", "held-1@test"),
                ("CSeq", "2 BYE"),
            ],
            "",
        ),
        server.address,
    );
    caller.expect("SIP/2.0 200");
    let (bye, bye_from) = callee.expect("BYE ");
    callee.send(&response(&bye, "200 OK", None, None, ""), bye_from);
    std::thread::sleep(Duration::from_millis(100));
    route
        .sip
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    assert!(route.sip.recv_from(&mut [0u8; 64]).is_err());
    let stats = server.stop();
    assert_eq!((stats.calls_answered, stats.calls_ended), (1, 1));
}

/// A tone at the script's command, with sockets: the script answers a
/// call, plays a tone toward the caller on a cadence, and is quiet again.
/// The caller hears the tone and the pauses between, then nothing.
#[test]
fn a_script_plays_a_tone_toward_its_caller_and_is_quiet_again() {
    use audio::g711::{alaw_to_linear, linear_to_alaw};
    const SCRIPT: &str = r#"
        function on_call(call)
          local caller = call:answer()
          caller:play("%(200,200,425)", -1)
          call:sleep(1200)
          caller:quiet()
          call:sleep(600)
          call:hangup()
        end
    "#;
    let power_at = |pcm: &[i16], hertz: f64| {
        let coefficient = 2.0 * (2.0 * std::f64::consts::PI * hertz / 8_000.0).cos();
        let (mut one, mut two) = (0.0, 0.0);
        for &sample in pcm {
            let next = f64::from(sample) + coefficient * one - two;
            two = one;
            one = next;
        }
        (one * one + two * two - coefficient * one * two) / (pcm.len() as f64).powi(2)
    };
    let caller = Phone::new("127.0.0.1");
    let route = Phone::new("127.0.0.1");
    let server = Server::start_with_modules(
        route.sip_address(),
        32_900,
        Admission::default(),
        move || {
            vec![
                Box::new(tones::Play::new()),
                Box::new(script::Script::load(SCRIPT, "test.lua").unwrap()),
            ]
        },
    );
    let me = caller.sip_address();
    let from = format!("<sip:alice@{me}>;tag=alice1");
    let request = |start: &str, cseq: &str, to: &str, branch: &str, body: &str| {
        message(
            start,
            &[
                (
                    "Via",
                    &format!("SIP/2.0/UDP {me};branch=z9hG4bK{branch};rport"),
                ),
                ("Max-Forwards", "70"),
                ("From", &from),
                ("To", to),
                ("Call-ID", "tone-1@test"),
                ("CSeq", cseq),
                ("Contact", &format!("<sip:alice@{me}>")),
            ],
            body,
        )
    };
    caller.send(
        &request(
            &format!("INVITE sip:4200@{} SIP/2.0", server.address),
            "1 INVITE",
            &format!("<sip:4200@{}>", server.address),
            "tone1",
            &g711_sdp(&caller, 8),
        ),
        server.address,
    );
    let (ok, _) = caller.expect("SIP/2.0 200");
    let relay_for_caller = media_address(body(&ok));
    caller.send(
        &request(
            &format!("ACK sip:telesto@{} SIP/2.0", server.address),
            "1 ACK",
            header(&ok, "To"),
            "tone2",
            "",
        ),
        server.address,
    );
    // A little of the caller's silence, so its address is known.
    for sequence in 0..3u16 {
        let mut packet = vec![0x80, 8];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&(160 * u32::from(sequence)).to_be_bytes());
        packet.extend_from_slice(&1u32.to_be_bytes());
        packet.extend(std::iter::repeat_n(linear_to_alaw(0), 160));
        caller.rtp.send_to(&packet, relay_for_caller).unwrap();
    }

    // Each 20 ms the caller gets is the tone or quiet, until the script
    // is quiet: then nothing comes.
    caller
        .rtp
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let mut heard = Vec::new();
    let mut buffer = [0u8; 2048];
    while let Ok((length, _)) = caller.rtp.recv_from(&mut buffer) {
        if length != 172 {
            continue;
        }
        assert_eq!(buffer[1] & 0x7f, 8);
        let pcm: Vec<i16> = buffer[12..172].iter().map(|&b| alaw_to_linear(b)).collect();
        let quiet = pcm.iter().all(|sample| sample.unsigned_abs() < 16);
        let tone = power_at(&pcm, 425.0) > 300_000.0
            && power_at(&pcm, 425.0) > 100.0 * power_at(&pcm, 1_000.0);
        assert!(quiet != tone, "neither quiet nor the tone: {pcm:?}");
        heard.push(tone);
    }
    // Runs of tone and of quiet, 200 ms each: ten packets, give or take
    // one where the relay's time and the tone's meet.
    let mut runs: Vec<(bool, usize)> = Vec::new();
    for tone in heard {
        match runs.last_mut() {
            Some((was, count)) if *was == tone => *count += 1,
            _ => runs.push((tone, 1)),
        }
    }
    assert!(runs.len() >= 4, "{runs:?}");
    assert!(runs[0].0, "it begins with the tone: {runs:?}");
    for &(_, count) in &runs[1..runs.len() - 1] {
        assert!((9..=11).contains(&count), "{runs:?}");
    }
    let (bye, bye_from) = caller.expect("BYE ");
    caller.send(&response(&bye, "200 OK", None, None, ""), bye_from);
    let stats = server.stop();
    assert_eq!((stats.calls_answered, stats.calls_ended), (1, 1));
}

/// A caller with a call to the node: it sends INVITE, ACK and BYE in
/// one call and its dialog, and answers what it is asked.
struct Calling<'a> {
    phone: &'a Phone,
    server: SocketAddr,
    call_id: &'static str,
    from: String,
}

impl<'a> Calling<'a> {
    /// Calls `user` at the node with G.711 A-law.
    fn start(phone: &'a Phone, server: SocketAddr, call_id: &'static str, user: &str) -> Self {
        let calling = Self {
            phone,
            server,
            call_id,
            from: format!("<sip:alice@{}>;tag=alice1", phone.sip_address()),
        };
        let to = format!("<sip:{user}@{server}>");
        calling.send(
            &format!("INVITE sip:{user}@{server} SIP/2.0"),
            "1 INVITE",
            &to,
            "invite",
            &g711_sdp(phone, 8),
        );
        phone.expect("SIP/2.0 100");
        calling
    }

    fn send(&self, start: &str, cseq: &str, to: &str, branch: &str, body: &str) {
        let me = self.phone.sip_address();
        self.phone.send(
            &message(
                start,
                &[
                    (
                        "Via",
                        &format!("SIP/2.0/UDP {me};branch=z9hG4bK{branch};rport"),
                    ),
                    ("Max-Forwards", "70"),
                    ("From", &self.from),
                    ("To", to),
                    ("Call-ID", self.call_id),
                    ("CSeq", cseq),
                    ("Contact", &format!("<sip:alice@{me}>")),
                ],
                body,
            ),
            self.server,
        );
    }

    /// The next final response, after any provisional ones.
    fn final_response(&self) -> String {
        loop {
            let (text, _) = self.phone.expect("SIP/2.0 ");
            if !text.starts_with("SIP/2.0 1") {
                return text;
            }
        }
    }

    /// Acknowledges the answer `ok` and hangs up; `callee` gets the BYE.
    fn talk_and_hang_up(&self, ok: &str, callee: &Phone) {
        let server = self.server;
        let to = header(ok, "To").to_owned();
        self.send(
            &format!("ACK sip:telesto@{server} SIP/2.0"),
            "1 ACK",
            &to,
            "ack",
            "",
        );
        self.send(
            &format!("BYE sip:telesto@{server} SIP/2.0"),
            "2 BYE",
            &to,
            "bye",
            "",
        );
        self.phone.expect("SIP/2.0 200");
        let (bye, from) = callee.expect("BYE ");
        callee.send(&response(&bye, "200 OK", None, None, ""), from);
    }
}

/// A callee's ring and answer: `180 Ringing`, then on `answer` a 200 with
/// G.711 A-law, which the node acknowledges.
fn rings(callee: &Phone, user: &str, tag: &str) -> (String, SocketAddr) {
    let (invite, from) = callee.expect(&format!("INVITE sip:{user}@"));
    callee.send(&response(&invite, "180 Ringing", Some(tag), None, ""), from);
    (invite, from)
}

fn answers(callee: &Phone, invite: &str, from: SocketAddr, tag: &str) {
    let address = callee.sip_address().to_string();
    let ok = response(
        invite,
        "200 OK",
        Some(tag),
        Some(&address),
        &g711_sdp(callee, 8),
    );
    callee.send(&ok, from);
    callee.expect("ACK ");
}

/// A callee that is cancelled: it answers the CANCEL and its INVITE with
/// 487, and gets the ACK.
fn is_cancelled(callee: &Phone, invite: &str, from: SocketAddr, tag: &str) {
    let (cancel, cancel_from) = callee.expect("CANCEL ");
    callee.send(&response(&cancel, "200 OK", None, None, ""), cancel_from);
    callee.send(
        &response(invite, "487 Request Terminated", Some(tag), None, ""),
        from,
    );
    callee.expect("ACK ");
}

/// The manual's "try one target, then another": a callee that does not
/// answer in time is given up, and the script dials the next target in
/// the same call, which the caller sees only as its answer.
#[test]
fn a_script_tries_one_target_then_another_in_the_same_call() {
    let caller = Phone::new("127.0.0.1");
    let desk = Phone::new("127.0.0.1");
    let backup = Phone::new("127.0.0.1");
    let route = Phone::new("127.0.0.1");
    let script = r#"
        function on_call(call)
          if call:dial("sip:desk@DESK", 800) then return end
          if call:dial("sip:backup@BACKUP", 5000) then return end
          call:hangup("no_answer")
        end
    "#
    .replace("DESK", &desk.sip_address().to_string())
    .replace("BACKUP", &backup.sip_address().to_string());
    let server = Server::start_with_modules(
        route.sip_address(),
        38_200,
        Admission::default(),
        move || vec![Box::new(script::Script::load(&script, "test.lua").unwrap())],
    );
    let calling = Calling::start(&caller, server.address, "then-1@test", "4100");
    let (invite, from) = rings(&desk, "desk", "desk1");
    caller.expect("SIP/2.0 180");
    is_cancelled(&desk, &invite, from, "desk1");
    let (invite, from) = backup.expect("INVITE sip:backup@");
    answers(&backup, &invite, from, "backup1");
    let ok = calling.final_response();
    assert!(ok.starts_with("SIP/2.0 200"), "{ok}");
    calling.talk_and_hang_up(&ok, &backup);
    let stats = server.stop();
    assert_eq!((stats.calls_answered, stats.calls_ended), (1, 1));
}

/// Several targets at once: all are called, one that refuses does not
/// end the call while others ring, the first to answer is joined and
/// the others are cancelled.
#[test]
fn a_script_calls_several_targets_at_once_and_the_first_to_answer_wins() {
    let caller = Phone::new("127.0.0.1");
    let desks = [
        Phone::new("127.0.0.1"),
        Phone::new("127.0.0.1"),
        Phone::new("127.0.0.1"),
    ];
    let route = Phone::new("127.0.0.1");
    let mut script = r#"
        function on_call(call)
          local leg, why = call:dial({ "sip:one@ONE", "sip:two@TWO", "sip:three@THREE" }, 5000)
          if not leg then call:hangup("rejected") end
        end
    "#
    .to_owned();
    for (name, desk) in ["ONE", "TWO", "THREE"].iter().zip(&desks) {
        script = script.replace(name, &desk.sip_address().to_string());
    }
    let server = Server::start_with_modules(
        route.sip_address(),
        38_300,
        Admission::default(),
        move || vec![Box::new(script::Script::load(&script, "test.lua").unwrap())],
    );
    let calling = Calling::start(&caller, server.address, "all-1@test", "4100");
    // All three are called; the first is busy at once.
    let (one, one_from) = desks[0].expect("INVITE sip:one@");
    let (two, two_from) = rings(&desks[1], "two", "two1");
    let (three, three_from) = rings(&desks[2], "three", "three1");
    desks[0].send(
        &response(&one, "486 Busy Here", Some("one1"), None, ""),
        one_from,
    );
    desks[0].expect("ACK ");
    caller.expect("SIP/2.0 180");
    // The third answers: the second is cancelled, the caller answered.
    answers(&desks[2], &three, three_from, "three1");
    is_cancelled(&desks[1], &two, two_from, "two1");
    let ok = calling.final_response();
    assert!(ok.starts_with("SIP/2.0 200"), "{ok}");
    calling.talk_and_hang_up(&ok, &desks[2]);
    let stats = server.stop();
    assert_eq!((stats.calls_answered, stats.calls_ended), (1, 1));
}

/// When every target of a list fails, `dial` gives the cause, and the
/// script goes on with the same call.
#[test]
fn when_every_target_fails_the_script_hears_why_and_goes_on() {
    let caller = Phone::new("127.0.0.1");
    let desks = [Phone::new("127.0.0.1"), Phone::new("127.0.0.1")];
    let third = Phone::new("127.0.0.1");
    let route = Phone::new("127.0.0.1");
    let script = r#"
        function on_call(call)
          local leg, why = call:dial({ "sip:one@ONE", "sip:two@TWO" }, 5000)
          if leg then return end
          if why == "busy" then call:dial("sip:three@THREE", 5000) end
        end
    "#
    .replace("ONE", &desks[0].sip_address().to_string())
    .replace("TWO", &desks[1].sip_address().to_string())
    .replace("THREE", &third.sip_address().to_string());
    let server = Server::start_with_modules(
        route.sip_address(),
        38_400,
        Admission::default(),
        move || vec![Box::new(script::Script::load(&script, "test.lua").unwrap())],
    );
    let calling = Calling::start(&caller, server.address, "none-1@test", "4100");
    for (desk, user) in desks.iter().zip(["one", "two"]) {
        let (invite, from) = desk.expect(&format!("INVITE sip:{user}@"));
        desk.send(
            &response(&invite, "486 Busy Here", Some(user), None, ""),
            from,
        );
        desk.expect("ACK ");
    }
    let (invite, from) = third.expect("INVITE sip:three@");
    answers(&third, &invite, from, "third1");
    let ok = calling.final_response();
    assert!(ok.starts_with("SIP/2.0 200"), "{ok}");
    calling.talk_and_hang_up(&ok, &third);
    let stats = server.stop();
    assert_eq!((stats.calls_answered, stats.calls_ended), (1, 1));
}

/// One SIP message from a TCP stream: its head, and as much body as its
/// Content-Length says.
fn read_message(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut byte = [0u8; 1];
    while !bytes.ends_with(b"\r\n\r\n") {
        stream
            .read_exact(&mut byte)
            .expect("a message on the stream");
        bytes.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&bytes).into_owned();
    let length: usize = header(&head, "Content-Length").parse().unwrap();
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).unwrap();
    head + &String::from_utf8_lossy(&body)
}

/// A script's target with `;transport=tcp` is called over TCP: the node
/// opens the connection, its INVITE says TCP, and the answer comes back
/// on the connection.
#[test]
fn a_target_over_tcp_is_called_over_tcp() {
    let caller = Phone::new("127.0.0.1");
    let route = Phone::new("127.0.0.1");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let desk = listener.local_addr().unwrap();
    let script = r#"
        function on_call(call)
          local leg, why = call:dial("sip:desk@DESK;transport=tcp", 5000)
          if not leg then call:hangup(why) end
        end
    "#
    .replace("DESK", &desk.to_string());
    let server = Server::start_with_modules(
        route.sip_address(),
        38_500,
        Admission::default(),
        move || vec![Box::new(script::Script::load(&script, "test.lua").unwrap())],
    );
    let calling = Calling::start(&caller, server.address, "tcp-1@test", "4100");
    // Within 5 s, not for ever where nothing connects.
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Err(error) => panic!("nothing connected to the target: {error}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let invite = read_message(&mut stream);
    assert!(
        invite.starts_with(&format!("INVITE sip:desk@{desk};transport=tcp SIP/2.0")),
        "{invite}"
    );
    assert!(
        header(&invite, "Via").starts_with("SIP/2.0/TCP "),
        "{invite}"
    );
    assert!(
        header(&invite, "Contact").contains(";transport=tcp"),
        "{invite}"
    );
    let busy = response(&invite, "486 Busy Here", Some("desk1"), None, "");
    stream.write_all(busy.as_bytes()).unwrap();
    let ack = read_message(&mut stream);
    assert!(ack.starts_with("ACK "), "{ack}");
    let answer = calling.final_response();
    assert!(answer.starts_with("SIP/2.0 486"), "{answer}");
    server.stop();
}

/// A target's response and ring times on the wire: one that says nothing
/// is given up as unreachable, one that rings too long is cancelled and
/// given up as not answering, each in its own time, long before Timer B
/// or Timer C.
#[test]
fn a_targets_response_and_ring_times_hold_on_the_wire() {
    let caller = Phone::new("127.0.0.1");
    let silent = Phone::new("127.0.0.1");
    let desk = Phone::new("127.0.0.1");
    let route = Phone::new("127.0.0.1");
    let script = r#"
        function on_call(call)
          local leg, why = call:dial("sip:silent@SILENT", { response = 300 })
          if leg or why ~= "unreachable" then return call:hangup("rejected") end
          leg, why = call:dial({ { "sip:desk@DESK", ring = 400 } })
          if not leg then call:hangup(why) end
        end
    "#
    .replace("SILENT", &silent.sip_address().to_string())
    .replace("DESK", &desk.sip_address().to_string());
    let server = Server::start_with_modules(
        route.sip_address(),
        38_600,
        Admission::default(),
        move || vec![Box::new(script::Script::load(&script, "test.lua").unwrap())],
    );
    let started = Instant::now();
    let calling = Calling::start(&caller, server.address, "times-1@test", "4100");
    silent.expect("INVITE sip:silent@");
    let (invite, from) = rings(&desk, "desk", "desk1");
    is_cancelled(&desk, &invite, from, "desk1");
    let answer = calling.final_response();
    assert!(answer.starts_with("SIP/2.0 480"), "{answer}");
    let took = started.elapsed();
    assert!(took < Duration::from_secs(3), "{took:?}");
    server.stop();
}
