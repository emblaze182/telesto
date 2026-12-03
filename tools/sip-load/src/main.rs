//! Load test for the signaling core over real UDP on loopback.
//!
//! The cores run in `sip_server::run_cores`, the loop the `telesto`
//! program runs, one per thread, with a media relay on one core by default. A caller and a
//! callee in this process place calls through it: the caller sends INVITEs
//! at a fixed rate, acknowledges each 200 and sends BYE after the hold time;
//! the callee answers each INVITE with 180 and 200 and each BYE with 200. No
//! media flows; the calls are shorter than the media timeout.
//!
//! The cost per call is the core threads' own CPU time, read from the
//! kernel, divided by the calls that completed. The caller and callee run on
//! their own threads, whose CPU is reported too. A call answered with a
//! final error is counted as failed, once, and as refused if the error is
//! the core's 503. A run that did not complete
//! what it offered, or whose caller or callee was over 80% busy, is marked
//! `valid=false`: the core, or the tool itself, could not keep up.
//!
//! Usage: sip-load [--rate CALLS_PER_SECOND] [--seconds N] [--hold-ms N]
//!                 [--cores N] [--callers K] [--media-cores M]
//!                 [--busy-hold auto|MS] [--events none|all|follow]
//!                 [--drain-ms N] [--events none|all|follow|cdr]
//!
//! `--drain-ms` is how long the caller waits, after the last call's hold,
//! for calls still in progress (3,000 by default). `bye_open` in the result
//! counts answered calls whose BYE had no 200 when it stopped, `bye_unsent`
//! those whose BYE was not due yet; `caller_drops` and `callee_drops` are
//! datagrams the kernel dropped on the tool's own sockets, which the tool
//! does not resend; a round with any is not valid. Both sockets get
//! the core's receive buffer (`sip_server::RECEIVE_BUFFER`).
//!
//! `--events` gives the core a module that is told of calls, to measure
//! what that costs: `all` names the three call events; `follow` names only
//! the start of a call and follows every call from there; `cdr` is the call
//! record module, writing to a fresh `sip-load-cdr` folder in the
//! system's temporary folder. `events=` in the result is how many signals
//! the counting modules got; `cdr=` is records written, files and drops.
//!
//! `--busy-hold` is the core's `Admission::drops_hold`: how long it answers
//! new calls with 503 after the kernel dropped datagrams on its socket.
//!
//! `--cores N` runs N signaling cores, `--callers K` places the
//! calls from K caller threads, each on its own socket or connection, with
//! as many callee threads on UDP, and `--media-cores M` gives the relay M
//! cores. The core CPU is all cores' threads together; `core_pct_each`
//! shows each core. On streams each core opens its own connection to the
//! callee, and each connection gets a callee thread.
//!
//! `--transport tcp` or `tls` carries the calls on streams instead:
//! the caller on one connection to the core's listener, the core on one
//! connection to the callee, as an interconnect does. TLS is mutual, with
//! certificates made for the run. The drop counts are then 0: a stream
//! loses nothing.

use media_relay::{Config as RelayConfig, Relay};
use signal::{Actions, Kind, Module, Signal, Verdict};
use sip_server::{run_cores, Admission, Config, Hold, Protocol, Stop, StreamConfig, Tls};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const SDP: &str = "v=0\r\no=p 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
m=audio 40000 RTP/AVP 111 0 101\r\na=rtpmap:111 opus/48000/2\r\n\
a=rtpmap:101 telephone-event/48000\r\na=rtcp-mux\r\n";

fn header<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let head = text.split("\r\n\r\n").next()?;
    head.split("\r\n").skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

/// A response to `request`, with every Via and our tag on To.
fn respond(request: &str, status: &str, tag: &str, contact: &str, body: &str) -> String {
    let mut text = format!("SIP/2.0 {status}\r\n");
    let head = request.split("\r\n\r\n").next().unwrap_or("");
    for line in head.split("\r\n").skip(1) {
        if line.len() > 4 && line[..4].eq_ignore_ascii_case("via:") {
            text.push_str(line);
            text.push_str("\r\n");
        }
    }
    for name in ["From", "Call-ID", "CSeq"] {
        text.push_str(&format!(
            "{name}: {}\r\n",
            header(request, name).unwrap_or("")
        ));
    }
    let to = header(request, "To").unwrap_or("");
    if to.contains("tag=") {
        text.push_str(&format!("To: {to}\r\n"));
    } else {
        text.push_str(&format!("To: {to};tag={tag}\r\n"));
    }
    text.push_str(&format!("Contact: <{contact}>\r\n"));
    if !body.is_empty() {
        text.push_str("Content-Type: application/sdp\r\n");
    }
    text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    text
}

trait Wire: Read + Write + Send {}
impl<T: Read + Write + Send> Wire for T {}

/// How the caller and the callee reach the core: a UDP socket, which
/// answers where the last datagram came from, or one stream, read by
/// Content-Length.
enum Link {
    Udp {
        socket: UdpSocket,
        to: Option<SocketAddr>,
    },
    Stream {
        wire: Box<dyn Wire>,
        /// The same socket, for its read timeout.
        socket: TcpStream,
        buffer: Vec<u8>,
    },
}

impl Link {
    fn stream(wire: Box<dyn Wire>, socket: TcpStream) -> Self {
        Self::Stream {
            wire,
            socket,
            buffer: Vec::new(),
        }
    }

    fn send(&mut self, bytes: &[u8]) {
        match self {
            Self::Udp { socket, to } => {
                if let Some(to) = to {
                    let _ = socket.send_to(bytes, *to);
                }
            }
            Self::Stream { wire, .. } => {
                let _ = wire.write_all(bytes);
                let _ = wire.flush();
            }
        }
    }

    /// The next message within `wait`.
    fn receive(&mut self, wait: Duration) -> Option<String> {
        match self {
            Self::Udp { socket, to } => {
                socket.set_read_timeout(Some(wait)).unwrap();
                let mut buffer = [0u8; 65_536];
                let (length, from) = socket.recv_from(&mut buffer).ok()?;
                if to.is_none() {
                    *to = Some(from);
                }
                Some(String::from_utf8_lossy(&buffer[..length]).into_owned())
            }
            Self::Stream {
                wire,
                socket,
                buffer,
            } => {
                let mut timed = false;
                loop {
                    if let Some(text) = take_message(buffer) {
                        return Some(text);
                    }
                    if timed {
                        return None;
                    }
                    socket.set_read_timeout(Some(wait)).unwrap();
                    let mut chunk = [0u8; 65_536];
                    match wire.read(&mut chunk) {
                        Ok(0) => return None,
                        Ok(count) => buffer.extend_from_slice(&chunk[..count]),
                        Err(_) => timed = true,
                    }
                }
            }
        }
    }
}

/// One whole message from the start of `buffer`, by Content-Length.
fn take_message(buffer: &mut Vec<u8>) -> Option<String> {
    let end = buffer.windows(4).position(|window| window == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&buffer[..end]).ok()?;
    let length = head
        .split("\r\n")
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    let total = end + 4 + length;
    if buffer.len() < total {
        return None;
    }
    let text = String::from_utf8_lossy(&buffer[..total]).into_owned();
    buffer.drain(..total);
    Some(text)
}

/// Test certificates for a run over TLS, from one test authority.
struct Pki {
    root: rustls::pki_types::CertificateDer<'static>,
    issuer: rcgen::Certificate,
    issuer_key: rcgen::KeyPair,
}

type Identity = (
    Vec<rustls::pki_types::CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
);

impl Pki {
    fn new() -> Self {
        let issuer_key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let issuer = params.self_signed(&issuer_key).unwrap();
        Self {
            root: issuer.der().clone(),
            issuer,
            issuer_key,
        }
    }

    /// A certificate for 127.0.0.1, and its key.
    fn leaf(&self) -> Identity {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
        let certificate = params
            .signed_by(&key, &self.issuer, &self.issuer_key)
            .unwrap();
        (
            vec![certificate.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
    }

    fn roots(&self) -> Arc<rustls::RootCertStore> {
        let mut store = rustls::RootCertStore::empty();
        store.add(self.root.clone()).unwrap();
        Arc::new(store)
    }

    fn client(&self, socket: TcpStream) -> Box<dyn Wire> {
        let (chain, key) = self.leaf();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(self.roots())
        .with_client_auth_cert(chain, key)
        .unwrap();
        let name =
            rustls::pki_types::ServerName::IpAddress(std::net::IpAddr::from([127, 0, 0, 1]).into());
        let connection = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
        Box::new(rustls::StreamOwned::new(connection, socket))
    }

    fn server(&self) -> Arc<rustls::ServerConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            self.roots(),
            provider.clone(),
        )
        .build()
        .unwrap();
        let (chain, key) = self.leaf();
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .unwrap();
        Arc::new(config)
    }
}

#[derive(Default)]
struct Counts {
    started: AtomicU64,
    answered: AtomicU64,
    completed: AtomicU64,
    failed: AtomicU64,
    /// Of the failed: answered 503, the core's congestion signal.
    refused: AtomicU64,
    /// Calls answered whose BYE never got its 200 when the caller stopped,
    /// and of those, the ones whose BYE was not yet due, so never sent.
    bye_open: AtomicU64,
    bye_unsent: AtomicU64,
    /// Datagrams the kernel dropped on the caller's socket, read before it
    /// closes.
    caller_drops: AtomicU64,
}

/// Datagrams the kernel dropped on the UDP socket bound to this port, as
/// the kernel's table of UDP sockets shows them (its last column). A drop
/// on the tool's own sockets is a call the tool lost, not the core: the
/// tool never resends an INVITE or a BYE.
fn socket_drops(port: u16) -> u64 {
    let port = format!(":{port:04X}");
    ["/proc/net/udp", "/proc/net/udp6"]
        .iter()
        .filter_map(|table| std::fs::read_to_string(table).ok())
        .flat_map(|text| {
            text.lines()
                .skip(1)
                .filter_map(|line| {
                    let fields: Vec<&str> = line.split_whitespace().collect();
                    let local = fields.get(1)?;
                    local
                        .ends_with(&port)
                        .then(|| fields.last()?.parse::<u64>().ok())
                        .flatten()
                })
                .collect::<Vec<_>>()
        })
        .sum()
}

/// The callee: answers INVITE with 180 and 200, BYE with 200, until `stop`.
fn callee(mut link: Link, contact: String, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::Relaxed) {
        let Some(text) = link.receive(Duration::from_millis(50)) else {
            continue;
        };
        if text.starts_with("INVITE ") {
            let tag = format!("b{}", text.len());
            let ringing = respond(&text, "180 Ringing", &tag, &contact, "");
            let ok = respond(&text, "200 OK", &tag, &contact, SDP);
            link.send(ringing.as_bytes());
            link.send(ok.as_bytes());
        } else if text.starts_with("BYE ") {
            let ok = respond(&text, "200 OK", "b", &contact, "");
            link.send(ok.as_bytes());
        }
    }
}

/// The caller: one INVITE every `1 / rate` seconds for `seconds`, then waits
/// for the calls in progress to end.
#[allow(clippy::too_many_arguments)]
fn caller(
    id: usize,
    mut link: Link,
    me: SocketAddr,
    via: &str,
    core: SocketAddr,
    total: u64,
    seconds: f64,
    hold: Duration,
    drain: Duration,
    counts: Arc<Counts>,
) {
    let rate = total as f64 / seconds;
    // This caller's calls that ended, either way.
    let mut done = 0u64;
    // Call-ID to (To with tag, target), and BYEs due.
    let mut calls: HashMap<String, (String, String)> = HashMap::new();
    let mut byes: std::collections::VecDeque<(Instant, String)> = Default::default();
    // Calls that got a final error.
    let mut failed: std::collections::HashSet<String> = Default::default();
    let start = Instant::now();
    let mut sent = 0u64;
    let mut branch = 0u64;
    let drain_until = start + Duration::from_secs_f64(seconds) + hold + drain;
    loop {
        let now = Instant::now();
        while sent < total && now >= start + Duration::from_secs_f64(sent as f64 / rate) {
            sent += 1;
            branch += 1;
            let invite = format!(
                "INVITE sip:4100@{core} SIP/2.0\r\nVia: SIP/2.0/{via} {me};branch=z9hG4bKi{id}-{branch}\r\n\
Max-Forwards: 70\r\nFrom: <sip:load@{me}>;tag=a{id}-{sent}\r\nTo: <sip:4100@{core}>\r\n\
Call-ID: c{id}-{sent}@load\r\nCSeq: 1 INVITE\r\nContact: <sip:load@{me}>\r\n\
Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{SDP}",
                SDP.len()
            );
            link.send(invite.as_bytes());
            counts.started.fetch_add(1, Ordering::Relaxed);
        }
        while byes.front().is_some_and(|(due, _)| *due <= now) {
            let (_, call_id) = byes.pop_front().unwrap();
            if let Some((to, target)) = calls.get(&call_id) {
                branch += 1;
                let number = &call_id[1..call_id.find('@').unwrap_or(1)];
                let bye = format!(
                    "BYE {target} SIP/2.0\r\nVia: SIP/2.0/{via} {me};branch=z9hG4bKb{id}-{branch}\r\n\
Max-Forwards: 70\r\nFrom: <sip:load@{me}>;tag=a{number}\r\nTo: {to}\r\nCall-ID: {call_id}\r\n\
CSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n"
                );
                link.send(bye.as_bytes());
            }
        }
        if (sent == total && done >= total) || now >= drain_until {
            counts
                .bye_open
                .fetch_add(calls.len() as u64, Ordering::Relaxed);
            // The socket closes when this returns, and leaves the table.
            if let Link::Udp { .. } = link {
                counts
                    .caller_drops
                    .fetch_add(socket_drops(me.port()), Ordering::Relaxed);
            }
            counts
                .bye_unsent
                .fetch_add(byes.len() as u64, Ordering::Relaxed);
            return;
        }
        // Wait for a datagram until the next INVITE or BYE is due.
        let next_invite =
            (sent < total).then(|| start + Duration::from_secs_f64(sent as f64 / rate));
        let next_bye = byes.front().map(|(due, _)| *due);
        let next = [next_invite, next_bye]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(now + Duration::from_millis(10));
        let wait = next
            .saturating_duration_since(now)
            .clamp(Duration::from_micros(50), Duration::from_millis(10));
        let Some(text) = link.receive(wait) else {
            continue;
        };
        let Some(status) = text.strip_prefix("SIP/2.0 ") else {
            // A request from the core, such as a session refresh: none come
            // in a run this short.
            continue;
        };
        let code: u16 = status
            .get(..3)
            .and_then(|code| code.parse().ok())
            .unwrap_or(0);
        let cseq = header(&text, "CSeq").unwrap_or("");
        let call_id = header(&text, "Call-ID").unwrap_or("").to_string();
        if cseq.ends_with("INVITE") && (200..300).contains(&code) {
            let to = header(&text, "To").unwrap_or("").to_string();
            let target = header(&text, "Contact")
                .and_then(|value| value.split('<').nth(1))
                .and_then(|value| value.split('>').next())
                .unwrap_or("sip:telesto@127.0.0.1")
                .to_string();
            branch += 1;
            let number = &call_id[1..call_id.find('@').unwrap_or(1)];
            let ack = format!(
                "ACK {target} SIP/2.0\r\nVia: SIP/2.0/{via} {me};branch=z9hG4bKk{id}-{branch}\r\n\
Max-Forwards: 70\r\nFrom: <sip:load@{me}>;tag=a{number}\r\nTo: {to}\r\nCall-ID: {call_id}\r\n\
CSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n"
            );
            link.send(ack.as_bytes());
            if !calls.contains_key(&call_id) {
                counts.answered.fetch_add(1, Ordering::Relaxed);
                calls.insert(call_id.clone(), (to, target));
                byes.push_back((Instant::now() + hold, call_id));
            }
        } else if cseq.ends_with("INVITE") && code >= 300 {
            // Every final error gets its ACK, on the INVITE's branch, so the
            // core stops resending it; a call fails once, however often its
            // answer is resent.
            let ack = format!(
                "ACK sip:4100@{core} SIP/2.0\r\nVia: {}\r\nMax-Forwards: 70\r\nFrom: {}\r\nTo: {}\r\n\
Call-ID: {call_id}\r\nCSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n",
                header(&text, "Via").unwrap_or(""),
                header(&text, "From").unwrap_or(""),
                header(&text, "To").unwrap_or(""),
            );
            link.send(ack.as_bytes());
            if failed.insert(call_id) {
                done += 1;
                counts.failed.fetch_add(1, Ordering::Relaxed);
                if code == 503 {
                    counts.refused.fetch_add(1, Ordering::Relaxed);
                }
            }
        } else if cseq.ends_with("BYE") && code >= 200 && calls.remove(&call_id).is_some() {
            done += 1;
            counts.completed.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Thread IDs of the tool's own threads of one kind.
type Tids = Arc<std::sync::Mutex<Vec<i32>>>;

/// Runs `work` on a new thread whose ID goes into `tids`.
fn tracked(tids: &Tids, work: impl FnOnce() + Send + 'static) -> std::thread::JoinHandle<()> {
    let tids = tids.clone();
    std::thread::spawn(move || {
        tids.lock().unwrap().push(unsafe { libc::gettid() });
        work()
    })
}

/// CPU seconds of each thread in `tids`, in their order.
fn cpu_of(tids: &Tids) -> Vec<f64> {
    tids.lock()
        .unwrap()
        .iter()
        .map(|&tid| thread_cpu(tid))
        .collect()
}

/// The threads of this process named `prefix` and a number.
fn named_threads(prefix: &str) -> Vec<i32> {
    std::fs::read_dir("/proc/self/task")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let tid: i32 = entry.file_name().to_str()?.parse().ok()?;
            let name = std::fs::read_to_string(entry.path().join("comm")).ok()?;
            // `sip-1` and on: this tool's own threads are `sip-load`.
            let number = name.trim_end().strip_prefix(prefix)?;
            (!number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())).then_some(tid)
        })
        .collect()
}

/// User plus system CPU time of one thread of this process, in seconds.
fn thread_cpu(tid: i32) -> f64 {
    let stat = std::fs::read_to_string(format!("/proc/self/task/{tid}/stat")).unwrap_or_default();
    // Fields after the command name, which is in parentheses.
    let fields: Vec<&str> = stat
        .rsplit_once(')')
        .map_or("", |(_, rest)| rest)
        .split_whitespace()
        .collect();
    let ticks = |index: usize| {
        fields
            .get(index)
            .and_then(|f| f.parse::<f64>().ok())
            .unwrap_or(0.0)
    };
    // utime and stime are fields 14 and 15, so 11 and 12 after the name.
    let hertz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
    (ticks(11) + ticks(12)) / hertz
}

/// A module that counts the signals it gets, and follows every call if
/// told to.
struct Counter {
    kinds: &'static [Kind],
    follow: bool,
    got: Arc<AtomicU64>,
}

impl Module for Counter {
    fn kinds(&self) -> &[Kind] {
        self.kinds
    }

    fn signal(&mut self, signal: &Signal<'_>, actions: &mut Actions) -> Verdict {
        self.got.fetch_add(1, Ordering::Relaxed);
        if self.follow && signal.kind == Kind::CallStarted {
            if let Some(call) = signal.call {
                actions.follow(call);
            }
        }
        Verdict::NotMine
    }
}

fn main() {
    let mut rate = 1_000.0;
    let mut events_mode = String::from("none");
    let mut seconds = 5.0;
    let mut hold_ms = 500u64;
    let mut drain_ms = 3_000u64;
    let mut busy_hold = Admission::default().drops_hold;
    let mut transport = String::from("udp");
    let mut cores = 1usize;
    let mut callers = 1usize;
    let mut media_cores = 1usize;
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next().expect("a value");
        match flag.as_str() {
            "--rate" => rate = value.parse().unwrap(),
            "--seconds" => seconds = value.parse().unwrap(),
            "--hold-ms" => hold_ms = value.parse().unwrap(),
            "--drain-ms" => drain_ms = value.parse().unwrap(),
            "--busy-hold" => {
                busy_hold = match value.as_str() {
                    "auto" => Hold::CaughtUp,
                    millis => Hold::For(Duration::from_millis(millis.parse().unwrap())),
                }
            }
            "--events" => events_mode = value,
            "--transport" => transport = value,
            "--cores" => cores = value.parse().unwrap(),
            "--callers" => callers = value.parse::<usize>().unwrap().max(1),
            "--media-cores" => media_cores = value.parse::<usize>().unwrap().max(1),
            other => panic!("unknown flag {other}"),
        }
    }

    let (relay, events) = Relay::start(RelayConfig {
        ports: (30_000, 59_999),
        cores: media_cores,
        ..RelayConfig::default()
    })
    .unwrap();
    let core_sockets = sip_server::bind_udp("127.0.0.1:0".parse().unwrap(), cores).unwrap();
    let core_address = core_sockets[0].local_addr().unwrap();
    let callee_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let callee_port = callee_socket.local_addr().unwrap().port();
    // The tool reads one datagram at a time, so the kernel's default buffer
    // of about 200 KB overflows whenever its threads wait for a CPU, and
    // the tool does not resend. The same buffer as the core's.
    let _ = sip_server::size_receive_buffer(&callee_socket);
    let protocol = match transport.as_str() {
        "udp" => Protocol::Udp,
        "tcp" => Protocol::Tcp,
        "tls" => Protocol::Tls,
        other => panic!("unknown --transport {other}"),
    };
    // On streams: the core's listener, the callee's, and certificates.
    let free = || {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    };
    let core_stream = free();
    let callee_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let pki = (protocol == Protocol::Tls).then(Pki::new);
    let mut streams = StreamConfig::default();
    match protocol {
        Protocol::Udp => {}
        Protocol::Tcp => streams.tcp = Some(core_stream),
        Protocol::Tls => {
            let pki = pki.as_ref().unwrap();
            let (chain, key) = pki.leaf();
            streams.tls = Some(
                Tls::new(
                    chain,
                    key,
                    vec![pki.root.clone()],
                    sip_server::streams::RESUME_FOR,
                )
                .unwrap(),
            );
            streams.tls_listen = Some(core_stream);
        }
    }
    let route = match protocol {
        Protocol::Udp => callee_socket.local_addr().unwrap(),
        _ => callee_listener.local_addr().unwrap(),
    };
    let config = Config {
        port: core_address.port(),
        advertise_v4: Some(core_address.ip()),
        advertise_v6: None,
        route,
        route_protocol: protocol,
        tcp_port: core_stream.port(),
        tls_port: core_stream.port(),
        timers: Default::default(),
        session_timers: Some(Default::default()),
        timer_c: sip_server::TIMER_C,
        core: 0,
        signals: Default::default(),
        admission: Admission {
            drops_hold: busy_hold,
            ..Admission::default()
        },
        calling: Default::default(),
    };

    let got = Arc::new(AtomicU64::new(0));
    let records = (events_mode == "cdr").then(|| {
        let dir = std::env::temp_dir().join("sip-load-cdr");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        cdr::Records::start(cdr::Config {
            dir,
            node: "load".into(),
            ..cdr::Config::default()
        })
        .map(Arc::new)
        .unwrap()
    });
    let (kinds, follow): (Option<&'static [Kind]>, bool) = match events_mode.as_str() {
        "none" | "cdr" => (None, false),
        "all" => (
            Some(&[Kind::CallStarted, Kind::CallAnswered, Kind::CallEnded]),
            false,
        ),
        "follow" => (Some(&[Kind::CallStarted]), true),
        other => panic!("unknown --events {other}"),
    };
    let stop = Arc::new(AtomicBool::new(false));
    let server_stop = Arc::new(Stop::new());
    let tid = Arc::new(AtomicI32::new(0));
    let core_thread = {
        let (stop, tid, got) = (server_stop.clone(), tid.clone(), got.clone());
        let records = records.clone();
        // Named as the other cores' threads are, so a profile finds it.
        std::thread::Builder::new()
            .name("sip-0".into())
            .spawn(move || {
                tid.store(unsafe { libc::gettid() }, Ordering::Relaxed);
                // A module belongs to its core's thread, so each core makes its
                // own there.
                let modules = |core: usize| {
                    let mut modules: Vec<Box<dyn Module>> = kinds
                        .map(|kinds| {
                            Box::new(Counter {
                                kinds,
                                follow,
                                got: got.clone(),
                            }) as Box<dyn Module>
                        })
                        .into_iter()
                        .collect();
                    if let Some(records) = &records {
                        modules.push(Box::new(records.module(core)));
                    }
                    modules
                };
                run_cores(
                    config,
                    core_sockets,
                    streams,
                    &relay,
                    &events,
                    &stop,
                    &modules,
                )
                .unwrap()
            })
            .unwrap()
    };
    // The tool's own threads, for their CPU: callees, and callers.
    let callee_tids: Tids = Arc::default();
    let caller_tids: Tids = Arc::default();
    let parameter = match protocol {
        Protocol::Tls => ";transport=tls",
        Protocol::Tcp => ";transport=tcp",
        Protocol::Udp => "",
    };
    let callee_address = match protocol {
        Protocol::Udp => callee_socket.local_addr().unwrap(),
        _ => callee_listener.local_addr().unwrap(),
    };
    let contact = format!("sip:callee@{callee_address}{parameter}");
    let callee_threads: Vec<std::thread::JoinHandle<()>> = match protocol {
        // As many callees as callers, reading the one socket in turn.
        Protocol::Udp => (0..callers)
            .map(|_| {
                let link = Link::Udp {
                    socket: callee_socket.try_clone().unwrap(),
                    to: None,
                };
                let (stop, contact) = (stop.clone(), contact.clone());
                tracked(&callee_tids, move || callee(link, contact, stop))
            })
            .collect(),
        // Each core connects with its first INVITE: one callee for each
        // connection.
        _ => {
            let (stop, tids, contact) = (stop.clone(), callee_tids.clone(), contact.clone());
            let server = pki.as_ref().map(Pki::server);
            vec![std::thread::spawn(move || {
                callee_listener.set_nonblocking(true).unwrap();
                let mut threads = Vec::new();
                while !stop.load(Ordering::Relaxed) {
                    let Ok((socket, _)) = callee_listener.accept() else {
                        std::thread::sleep(Duration::from_millis(1));
                        continue;
                    };
                    socket.set_nonblocking(false).unwrap();
                    let _ = socket.set_nodelay(true);
                    let wire: Box<dyn Wire> = match &server {
                        Some(config) => Box::new(rustls::StreamOwned::new(
                            rustls::ServerConnection::new(config.clone()).unwrap(),
                            socket.try_clone().unwrap(),
                        )),
                        None => Box::new(socket.try_clone().unwrap()),
                    };
                    let link = Link::stream(wire, socket);
                    let (stop, contact) = (stop.clone(), contact.clone());
                    threads.push(tracked(&tids, move || callee(link, contact, stop)));
                }
                for thread in threads {
                    thread.join().unwrap();
                }
            })]
        }
    };
    while tid.load(Ordering::Relaxed) == 0 {
        std::thread::sleep(Duration::from_millis(1));
    }
    // Every core runs on a thread named for it.
    let core_tids = loop {
        let tids = named_threads("sip-");
        if tids.len() >= cores {
            break tids;
        }
        std::thread::sleep(Duration::from_millis(1));
    };

    let core_target = match protocol {
        Protocol::Udp => core_address,
        _ => core_stream,
    };
    let counts = Arc::new(Counts::default());
    let cpu_each_before: Vec<f64> = core_tids.iter().map(|&tid| thread_cpu(tid)).collect();
    let callee_before = cpu_of(&callee_tids);
    let started = Instant::now();
    let offered = (rate * seconds) as u64;
    let caller_threads: Vec<_> = (0..callers)
        .map(|id| {
            let total =
                offered * (id as u64 + 1) / callers as u64 - offered * id as u64 / callers as u64;
            let (link, me) = match protocol {
                Protocol::Udp => {
                    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
                    let _ = sip_server::size_receive_buffer(&socket);
                    let me = socket.local_addr().unwrap();
                    (
                        Link::Udp {
                            socket,
                            to: Some(core_address),
                        },
                        me,
                    )
                }
                _ => {
                    // Until the core's listener is up.
                    let socket = loop {
                        match TcpStream::connect(core_stream) {
                            Ok(socket) => break socket,
                            Err(_) => std::thread::sleep(Duration::from_millis(5)),
                        }
                    };
                    let _ = socket.set_nodelay(true);
                    let me = socket.local_addr().unwrap();
                    let wire: Box<dyn Wire> = match &pki {
                        Some(pki) => pki.client(socket.try_clone().unwrap()),
                        None => Box::new(socket.try_clone().unwrap()),
                    };
                    (Link::stream(wire, socket), me)
                }
            };
            let counts = counts.clone();
            let via = protocol.via();
            tracked(&caller_tids, move || {
                caller(
                    id,
                    link,
                    me,
                    via,
                    core_target,
                    total,
                    seconds,
                    Duration::from_millis(hold_ms),
                    Duration::from_millis(drain_ms),
                    counts,
                )
            })
        })
        .collect();
    // The callers' CPU is read until they end, while their threads are
    // still there to read; the last reading counts.
    let mut caller_cpu = Vec::new();
    while !caller_threads.iter().all(|thread| thread.is_finished()) {
        let now = cpu_of(&caller_tids);
        caller_cpu.resize(now.len(), 0.0);
        for (most, now) in caller_cpu.iter_mut().zip(now) {
            *most = now.max(*most);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    for thread in caller_threads {
        thread.join().unwrap();
    }
    let wall = started.elapsed().as_secs_f64();
    // Read while the sockets are still open.
    let caller_drops = counts.caller_drops.load(Ordering::Relaxed);
    let callee_drops = socket_drops(callee_port);
    // The process's resident memory while the core still runs, in MB: the
    // core's state is most of it.
    let rss_mb = std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|value| value.split_whitespace().next()?.parse::<f64>().ok())
        .map_or(0.0, |kb| kb / 1024.0);

    let each: Vec<f64> = core_tids
        .iter()
        .zip(&cpu_each_before)
        .map(|(&tid, before)| thread_cpu(tid) - before)
        .collect();
    let cpu = each.iter().sum::<f64>();
    let each_pct: Vec<String> = each
        .iter()
        .map(|cpu| format!("{:.0}", 100.0 * cpu / wall))
        .collect();
    let caller_pct = caller_cpu
        .iter()
        .fold(0.0f64, |most, &cpu| most.max(100.0 * cpu / wall));
    let callee_pct = cpu_of(&callee_tids)
        .iter()
        .zip(callee_before.iter().copied().chain(std::iter::repeat(0.0)))
        .fold(0.0f64, |most, (&now, before)| {
            most.max(100.0 * (now - before) / wall)
        });
    stop.store(true, Ordering::Relaxed);
    server_stop.now();
    let stats = core_thread.join().unwrap();
    for thread in callee_threads {
        thread.join().unwrap();
    }
    let written = records.map(|records| {
        Arc::try_unwrap(records)
            .ok()
            .expect("the cores have stopped")
            .finish()
            .unwrap()
    });

    let completed = counts.completed.load(Ordering::Relaxed);
    // A round in which the tool itself lost datagrams measured the tool.
    let valid = completed == offered
        && caller_pct < 80.0
        && callee_pct < 80.0
        && caller_drops == 0
        && callee_drops == 0;
    println!(
        "RESULT transport={transport} cores={cores} media_cores={media_cores} callers={callers} rate={rate} seconds={seconds} busy_hold={} offered={offered} answered={} completed={completed} \
failed={} refused={} unanswered={} bye_open={} bye_unsent={} caller_drops={caller_drops} callee_drops={callee_drops} events={} core_cpu_s={cpu:.3} core_cpu_pct={:.1} core_pct_each={} core_us_per_call={:.1} calls_ended={} caller_pct={caller_pct:.0} callee_pct={callee_pct:.0} rss_mb={rss_mb:.0} valid={valid} \
cdr={} stats={stats:?}",
        match busy_hold {
            Hold::CaughtUp => "auto".to_string(),
            Hold::For(hold) => hold.as_millis().to_string(),
        },
        counts.answered.load(Ordering::Relaxed),
        counts.failed.load(Ordering::Relaxed),
        counts.refused.load(Ordering::Relaxed),
        offered.saturating_sub(
            counts.answered.load(Ordering::Relaxed) + counts.failed.load(Ordering::Relaxed),
        ),
        counts.bye_open.load(Ordering::Relaxed),
        counts.bye_unsent.load(Ordering::Relaxed),
        got.load(Ordering::Relaxed),
        100.0 * cpu / wall,
        each_pct.join("/"),
        1e6 * cpu / completed.max(1) as f64,
        stats.calls_ended,
        written.map_or("none".to_string(), |w| format!(
            "{}/{}/{}",
            w.records, w.files, w.dropped
        )),
    );
}
