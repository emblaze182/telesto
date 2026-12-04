//! The telesto program on SIGTERM: it drains, ends what is left
//! at the deadline, finishes its call records and exits.

use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

fn header<'a>(text: &'a str, name: &str) -> &'a str {
    text.lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
        })
        .unwrap_or_else(|| panic!("no {name} in\n{text}"))
}

/// A UDP phone that talks to telesto only.
struct Phone {
    socket: UdpSocket,
    me: SocketAddr,
}

impl Phone {
    fn new() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let me = socket.local_addr().unwrap();
        Self { socket, me }
    }

    fn send(&self, text: &str, to: SocketAddr) {
        self.socket.send_to(text.as_bytes(), to).unwrap();
    }

    /// The next message starting with `start`, skipping others; `None`
    /// after the read timeout.
    fn expect(&self, start: &str) -> Option<String> {
        let mut buffer = [0u8; 65_536];
        loop {
            let (count, _) = self.socket.recv_from(&mut buffer).ok()?;
            let text = String::from_utf8_lossy(&buffer[..count]).into_owned();
            if text.starts_with(start) {
                return Some(text);
            }
        }
    }

    /// Our answer to `request`, with `tag` on the To if it has none.
    fn answer(&self, request: &str, status: &str, tag: &str, body: &str, to: SocketAddr) {
        let mut text = format!("SIP/2.0 {status}\r\n");
        for name in ["Via", "From", "Call-ID", "CSeq"] {
            text.push_str(&format!("{name}: {}\r\n", header(request, name)));
        }
        let to_header = header(request, "To");
        if to_header.contains("tag=") {
            text.push_str(&format!("To: {to_header}\r\n"));
        } else {
            text.push_str(&format!("To: {to_header};tag={tag}\r\n"));
        }
        text.push_str(&format!("Contact: <sip:phone@{}>\r\n", self.me));
        if !body.is_empty() {
            text.push_str("Content-Type: application/sdp\r\n");
        }
        text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
        self.send(&text, to);
    }
}

fn sdp(port: u16) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
    )
}

fn request(method: &str, from: &Phone, call: &str, cseq: u32, to: &str, body: &str) -> String {
    let mut text = format!(
        "{method} sip:4100@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/UDP {};branch=z9hG4bK{method}{call}{cseq}\r\n\
Max-Forwards: 70\r\nFrom: <sip:alice@{}>;tag=alice\r\nTo: {to}\r\nCall-ID: {call}\r\n\
CSeq: {cseq} {method}\r\nContact: <sip:alice@{}>\r\n",
        from.me, from.me, from.me
    );
    if !body.is_empty() {
        text.push_str("Content-Type: application/sdp\r\n");
    }
    text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    text
}

/// telesto on a port of its own, its route `callee`, call records in
/// `cdr`, its media on the 20 ports from `ports`.
struct Node {
    child: Child,
    sip: SocketAddr,
    /// What it says on stderr, a line at a time, after its SIP line.
    said: Receiver<String>,
}

impl Node {
    /// It binds port 0 and says on stderr which port it got, so that no
    /// test beside it can take that port first.
    fn start(callee: SocketAddr, cdr: &std::path::Path, ports: u16, extra: &[&str]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_telesto"))
            .args(["--listen", "127.0.0.1:0"])
            .args(["--advertise", "127.0.0.1", "--route", &callee.to_string()])
            .args(["--ports", &format!("{ports}-{}", ports + 19)])
            .args(["--cdr", cdr.to_str().unwrap()])
            .args(extra)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = child.stderr.take().unwrap();
        let (lines, said) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                let _ = lines.send(line);
            }
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        let sip: SocketAddr = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match said.recv_timeout(left) {
                Ok(line) => {
                    if let Some(rest) = line.strip_prefix("telesto: SIP on ") {
                        break rest.split(',').next().unwrap().parse().unwrap();
                    }
                }
                Err(_) => panic!("telesto did not say where it takes SIP"),
            }
        };
        assert_ne!(sip.port(), 0, "the port it got");
        let node = Self { child, sip, said };
        // Until it answers OPTIONS.
        let probe = Phone::new();
        probe
            .socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        loop {
            probe.send(
                &request(
                    "OPTIONS",
                    &probe,
                    "probe@test",
                    1,
                    "<sip:telesto@127.0.0.1>",
                    "",
                ),
                sip,
            );
            if probe.expect("SIP/2.0 200").is_some() {
                return node;
            }
            assert!(Instant::now() < deadline, "telesto did not start");
        }
    }

    /// How it exited, and all it said after its SIP line.
    fn exit_and_said(&mut self) -> (std::process::ExitStatus, String) {
        let status = self.child.wait().unwrap();
        (status, self.said.iter().collect::<Vec<_>>().join("\n"))
    }

    fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .args([&format!("-{name}"), &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
    }

    /// The exit status once it exits within `within`, or `None`.
    fn exited_within(&mut self, within: Duration) -> Option<std::process::ExitStatus> {
        let deadline = Instant::now() + within;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn records_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("stop-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Every finished record file's lines; panics on one left unfinished.
fn records(dir: &std::path::Path) -> Vec<String> {
    let mut lines = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        assert!(!name.ends_with(".part"), "{name} was left unfinished");
        if name.ends_with(".jsonl") {
            let text = std::fs::read_to_string(&path).unwrap();
            lines.extend(text.lines().map(str::to_owned));
        }
    }
    lines
}

/// With no calls, SIGTERM stops telesto at once, cleanly.
#[test]
fn sigterm_stops_an_idle_node_at_once() {
    let dir = records_dir("idle");
    let callee = Phone::new();
    let mut node = Node::start(callee.me, &dir, 37_000, &[]);
    node.signal("TERM");
    let status = node
        .exited_within(Duration::from_secs(2))
        .expect("an idle node stops at once");
    assert!(status.success(), "{status}");
    assert!(records(&dir).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

/// SIGTERM with a call up: new calls get 503, and at `--drain-within`
/// the call is ended with BYE both ways; telesto exits and its call
/// record says why the call ended.
#[test]
fn sigterm_drains_ends_the_calls_left_and_finishes_the_records() {
    let dir = records_dir("drain");
    let callee = Phone::new();
    let caller = Phone::new();
    let mut node = Node::start(callee.me, &dir, 37_100, &["--drain-within", "1"]);
    let call = "up@test";
    let to = "<sip:4100@127.0.0.1>";
    caller.send(
        &request("INVITE", &caller, call, 1, to, &sdp(40_000)),
        node.sip,
    );
    let incoming = callee.expect("INVITE ").expect("our INVITE to the callee");
    callee.answer(&incoming, "200 OK", "bob", &sdp(40_002), node.sip);
    let ok = caller.expect("SIP/2.0 200").expect("our 200 to the caller");
    caller.send(
        &request("ACK", &caller, call, 1, header(&ok, "To"), ""),
        node.sip,
    );
    callee.expect("ACK ").expect("the callee's ACK");

    node.signal("TERM");
    std::thread::sleep(Duration::from_millis(100));
    let late = Phone::new();
    late.send(
        &request("INVITE", &late, "late@test", 1, to, &sdp(40_004)),
        node.sip,
    );
    let refused = late.expect("SIP/2.0 ").expect("an answer to a new call");
    assert!(refused.starts_with("SIP/2.0 503"), "{refused}");

    let bye = callee.expect("BYE ").expect("a BYE to the callee");
    callee.answer(&bye, "200 OK", "bob", "", node.sip);
    let bye = caller.expect("BYE ").expect("a BYE to the caller");
    caller.answer(&bye, "200 OK", "alice", "", node.sip);
    let status = node
        .exited_within(Duration::from_secs(3))
        .expect("telesto exits once its calls are ended");
    assert!(status.success(), "{status}");

    let lines = records(&dir);
    let ended: Vec<_> = lines.iter().filter(|line| line.contains(call)).collect();
    assert_eq!(ended.len(), 1, "{lines:?}");
    assert!(ended[0].contains("\"shutdown\""), "{}", ended[0]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A second SIGTERM while draining stops telesto at once.
#[test]
fn a_second_sigterm_stops_at_once() {
    let dir = records_dir("twice");
    let callee = Phone::new();
    let caller = Phone::new();
    let mut node = Node::start(callee.me, &dir, 37_200, &["--drain-within", "60"]);
    let to = "<sip:4100@127.0.0.1>";
    caller.send(
        &request("INVITE", &caller, "twice@test", 1, to, &sdp(40_000)),
        node.sip,
    );
    let incoming = callee.expect("INVITE ").expect("our INVITE to the callee");
    callee.answer(&incoming, "180 Ringing", "bob", "", node.sip);
    caller.expect("SIP/2.0 180").expect("ringing");

    node.signal("TERM");
    assert!(
        node.exited_within(Duration::from_millis(500)).is_none(),
        "a ringing call is waited for"
    );
    node.signal("TERM");
    let status = node
        .exited_within(Duration::from_secs(2))
        .expect("a second SIGTERM stops at once");
    assert!(status.success(), "{status}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// How many DNS answers the cache keeps is the program's to set: the start
/// line says it, with the servers; too few for one lookup's questions is
/// refused.
#[test]
fn the_dns_cache_is_the_programs_to_size() {
    let dir = records_dir("dns-cache");
    let callee = Phone::new();
    let mut node = Node::start(
        callee.me,
        &dir,
        37_900,
        &[
            "--dns-cache",
            "200",
            "--dns-server",
            "127.0.0.1:5353",
            "--dns-server",
            "127.0.0.2",
            "--dns-server",
            "[::1]:5354",
        ],
    );
    let seen = &node.said;
    let line = loop {
        match seen.recv_timeout(Duration::from_secs(5)) {
            Ok(line) if line.starts_with("telesto: DNS ") => break line,
            Ok(_) => {}
            Err(_) => panic!("no DNS line at the start"),
        }
    };
    assert!(
        line.contains("127.0.0.1:5353 127.0.0.2:53 [::1]:5354"),
        "{line}"
    );
    assert!(line.contains("at most 200 answers"), "{line}");
    node.signal("TERM");
    assert!(node.exited_within(Duration::from_secs(5)).is_some());

    for value in ["0", "15", "lots"] {
        let output = Command::new(env!("CARGO_BIN_EXE_telesto"))
            .args(["--listen", "127.0.0.1:0", "--advertise", "127.0.0.1"])
            .args(["--route", &callee.me.to_string(), "--dns-cache", value])
            .output()
            .unwrap();
        assert!(!output.status.success(), "--dns-cache {value}");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(
            said.contains("--dns-cache wants a number of answers, 16 at least"),
            "--dns-cache {value}: {said}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// At most three DNS servers, as `/etc/resolv.conf` may list: a fourth
/// `--dns-server` stops the start.
#[test]
fn a_fourth_dns_server_is_refused() {
    let callee = Phone::new();
    let mut child = Command::new(env!("CARGO_BIN_EXE_telesto"))
        .args(["--listen", "127.0.0.1:0", "--advertise", "127.0.0.1"])
        .args(["--route", &callee.me.to_string(), "--ports", "37920-37939"])
        .args(["--dns-server", "127.0.0.1", "--dns-server", "127.0.0.2"])
        .args(["--dns-server", "127.0.0.3", "--dns-server", "127.0.0.4"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("telesto started with four DNS servers");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(!status.success(), "{status}");
    let mut said = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut said).unwrap();
    assert!(
        said.contains("--dns-server may be given 3 times at most"),
        "{said}"
    );
}

/// SIGINT stops at once, even with a call up: no drain.
#[test]
fn sigint_stops_at_once_with_a_call_up() {
    let dir = records_dir("sigint");
    let callee = Phone::new();
    let caller = Phone::new();
    let mut node = Node::start(callee.me, &dir, 37_700, &["--drain-within", "60"]);
    let to = "<sip:4100@127.0.0.1>";
    caller.send(
        &request("INVITE", &caller, "sigint@test", 1, to, &sdp(40_000)),
        node.sip,
    );
    let incoming = callee.expect("INVITE ").expect("our INVITE to the callee");
    // Our address in it has the port the node got, not the 0 it was given.
    let ours = format!("127.0.0.1:{}", node.sip.port());
    assert!(header(&incoming, "Via").contains(&ours), "{incoming}");
    assert_eq!(
        header(&incoming, "Contact"),
        format!("<sip:telesto@{ours}>")
    );
    callee.answer(&incoming, "180 Ringing", "bob", "", node.sip);
    caller.expect("SIP/2.0 180").expect("ringing");

    node.signal("INT");
    let status = node
        .exited_within(Duration::from_secs(2))
        .expect("SIGINT stops at once");
    assert!(status.success(), "{status}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// While it runs, telesto says on stderr how its calls stand, every
/// `--report` seconds, and not only when it exits.
#[test]
fn a_running_node_reports_its_calls() {
    let dir = records_dir("report");
    let callee = Phone::new();
    let mut node = Node::start(callee.me, &dir, 37_300, &["--report", "1"]);
    let seen = &node.said;
    let deadline = Instant::now() + Duration::from_secs(5);
    let report = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match seen.recv_timeout(left) {
            Ok(line) if line.starts_with("telesto: calls: ") => break line,
            Ok(_) => {}
            Err(_) => panic!("no report in 5 s"),
        }
    };
    assert!(report.contains("0 in progress"), "{report}");
    node.signal("TERM");
    assert!(node.exited_within(Duration::from_secs(2)).is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

/// `--script`: the program starts with a script it can load and says so,
/// and does not start with one it cannot, saying why.
#[test]
fn a_script_is_loaded_at_the_start_and_a_bad_one_stops_it() {
    let dir = records_dir("script");
    let good = dir.join("good.lua");
    std::fs::write(
        &good,
        "function on_call_answered(call, leg) log('answered') end\n",
    )
    .unwrap();
    let callee = Phone::new();
    let mut node = Node::start(
        callee.me,
        &dir,
        37_400,
        &["--script", good.to_str().unwrap()],
    );
    node.signal("TERM");
    let (status, said) = node.exit_and_said();
    assert!(status.success());
    assert!(said.contains("telesto: script "), "{said}");
    assert!(said.contains("good.lua"), "{said}");

    let bad = dir.join("bad.lua");
    std::fs::write(&bad, "function on_call_answered(\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_telesto"))
        .args(["--listen", "127.0.0.1:0", "--advertise", "127.0.0.1"])
        .args(["--route", &callee.me.to_string()])
        .args(["--script", bad.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("bad.lua"), "{said}");
    // And one that is not there.
    let output = Command::new(env!("CARGO_BIN_EXE_telesto"))
        .args(["--listen", "127.0.0.1:0", "--advertise", "127.0.0.1"])
        .args(["--route", &callee.me.to_string()])
        .args(["--script", dir.join("none.lua").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("none.lua"));
}

/// A script's version as telesto names it: the SHA-256 of the file, as
/// `sha256sum` gives it.
fn version_of(text: &str) -> String {
    ring::digest::digest(&ring::digest::SHA256, text.as_bytes())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A script changed on disk is read again: new calls take the new
/// version, a call in progress keeps the one it started with, and a
/// version that does not load is not taken.
#[test]
fn a_changed_script_is_taken_for_new_calls_and_calls_in_progress_keep_theirs() {
    let dir = records_dir("reload");
    let file = dir.join("calls.lua");
    // Each version written whole and renamed over the file.
    let write = |text: &str| {
        let next = dir.join("calls.lua.next");
        std::fs::write(&next, text).unwrap();
        std::fs::rename(&next, &file).unwrap();
    };
    let first = "function on_call(call)\n  call:sleep(5000)\n  call:hangup('busy')\nend\n";
    write(first);
    let callee = Phone::new();
    let mut node = Node::start(
        callee.me,
        &dir,
        37_500,
        &["--script", file.to_str().unwrap(), "--script-reload", "1"],
    );
    let seen = &node.said;
    let said = |what: &str| loop {
        match seen.recv_timeout(Duration::from_secs(5)) {
            Ok(line) if line.contains(what) => break line,
            Ok(_) => {}
            Err(_) => panic!("telesto did not say {what} in 5 s"),
        }
    };
    let line = said(&version_of(first));
    assert!(line.starts_with("telesto: script "), "{line}");
    // The ACK to a refusal is in the INVITE's transaction, with its
    // branch; the node waits for it before it stops.
    let refused = |phone: &Phone, call: &str, status: &str| {
        let answer = phone
            .expect(status)
            .unwrap_or_else(|| panic!("no {status} for {call}"));
        let ack = request("ACK", phone, call, 1, header(&answer, "To"), "")
            .replace("branch=z9hG4bKACK", "branch=z9hG4bKINVITE");
        phone.send(&ack, node.sip);
    };

    // A call that starts with the first version, and waits in it.
    let waits = Phone::new();
    waits.send(
        &request(
            "INVITE",
            &waits,
            "waits@test",
            1,
            "<sip:4100@127.0.0.1>",
            &sdp(40_000),
        ),
        node.sip,
    );
    assert!(waits.expect("SIP/2.0 100").is_some());

    let second = "function on_call(call) call:hangup('rejected') end\n";
    write(second);
    let line = said(&version_of(second));
    assert!(line.contains("new calls"), "{line}");
    let next = Phone::new();
    next.send(
        &request(
            "INVITE",
            &next,
            "next@test",
            1,
            "<sip:4100@127.0.0.1>",
            &sdp(40_010),
        ),
        node.sip,
    );
    refused(&next, "next@test", "SIP/2.0 403");
    // The waiting call goes on in the first version.
    refused(&waits, "waits@test", "SIP/2.0 486");

    write("function on_call(call\n");
    let line = said("not taken");
    assert!(line.contains(&version_of(second)), "{line}");
    let last = Phone::new();
    last.send(
        &request(
            "INVITE",
            &last,
            "last@test",
            1,
            "<sip:4100@127.0.0.1>",
            &sdp(40_020),
        ),
        node.sip,
    );
    refused(&last, "last@test", "SIP/2.0 403");

    node.signal("TERM");
    assert!(node.exited_within(Duration::from_secs(5)).is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

/// `--check FILE` tries a script as a node would, at its start or when
/// the file changes, and says whether it loads, without starting
/// anything: no route, no address, no port.
#[test]
fn the_check_says_whether_a_script_loads_without_starting_a_node() {
    let dir = records_dir("check");
    let check = |name: &str, text: &str| {
        let file = dir.join(name);
        std::fs::write(&file, text).unwrap();
        let started = Instant::now();
        let output = Command::new(env!("CARGO_BIN_EXE_telesto"))
            .args(["--check", file.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        let said = String::from_utf8_lossy(&output.stderr).into_owned();
        (output.status.success(), said)
    };
    let good = "function on_call(call) call:dial() end\n";
    let (loads, said) = check("good.lua", good);
    assert!(loads, "{said}");
    assert!(said.contains("good.lua"), "{said}");
    assert!(said.contains(&version_of(good)), "{said}");

    let (loads, said) = check("broken.lua", "function on_call(call\n");
    assert!(!loads);
    assert!(said.contains("broken.lua"), "{said}");
    let (loads, said) = check("fails.lua", "error('not today')\n");
    assert!(!loads);
    assert!(said.contains("not today"), "{said}");
    let (loads, said) = check("endless.lua", "while true do end\n");
    assert!(!loads);
    assert!(said.contains("too many steps"), "{said}");

    let output = Command::new(env!("CARGO_BIN_EXE_telesto"))
        .args(["--check", dir.join("none.lua").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("none.lua"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// What a call to a target may take is the program's to set:
/// `--ring-within` gives up a callee that rings too long, and the caller
/// hears 480 long before Timer C; a script's list longer than
/// `--most-targets` is an error of the script; a time or a limit that
/// cannot be stops the start.
#[test]
fn the_times_and_targets_of_a_call_are_the_programs_to_set() {
    let dir = records_dir("calling");
    let file = dir.join("calls.lua");
    std::fs::write(
        &file,
        "function on_call(call)\n  if call.to.user == '4200' then\n    \
         call:dial({ 'sip:a@127.0.0.1', 'sip:b@127.0.0.1', 'sip:c@127.0.0.1' })\n  end\nend\n",
    )
    .unwrap();
    let callee = Phone::new();
    let caller = Phone::new();
    let mut node = Node::start(
        callee.me,
        &dir,
        38_700,
        &[
            "--ring-within",
            "300",
            "--most-targets",
            "2",
            "--script",
            file.to_str().unwrap(),
        ],
    );
    let seen = &node.said;
    let ack = |answer: &str, call: &str| {
        let ack = request("ACK", &caller, call, 1, header(answer, "To"), "")
            .replace("branch=z9hG4bKACK", "branch=z9hG4bKINVITE");
        caller.send(&ack, node.sip);
    };

    // The node's route rings past --ring-within.
    caller.send(
        &request(
            "INVITE",
            &caller,
            "ring@test",
            1,
            "<sip:4100@127.0.0.1>",
            &sdp(40_000),
        ),
        node.sip,
    );
    let incoming = callee.expect("INVITE ").expect("our INVITE to the callee");
    callee.answer(&incoming, "180 Ringing", "bob", "", node.sip);
    let rang = Instant::now();
    let cancel = callee
        .expect("CANCEL ")
        .expect("cancelled by --ring-within");
    let took = rang.elapsed();
    assert!(took < Duration::from_secs(2), "{took:?}");
    callee.answer(&cancel, "200 OK", "bob", "", node.sip);
    callee.answer(&incoming, "487 Request Terminated", "bob", "", node.sip);
    let answer = caller.expect("SIP/2.0 480").expect("480 to the caller");
    ack(&answer, "ring@test");

    // Three targets where the node takes two: an error of the script,
    // at its line, and the call goes by the node's route.
    caller.send(
        &request(
            "INVITE",
            &caller,
            "many@test",
            1,
            "<sip:4200@127.0.0.1>",
            &sdp(40_002),
        ),
        node.sip,
    );
    let line = loop {
        match seen.recv_timeout(Duration::from_secs(5)) {
            Ok(line) if line.contains("targets at once") => break line,
            Ok(_) => {}
            Err(_) => panic!("telesto did not say the list was too long"),
        }
    };
    assert!(line.contains("calls.lua\"]:3:"), "{line}");
    assert!(
        line.contains("3 targets at once, more than the 2"),
        "{line}"
    );
    let incoming = callee.expect("INVITE ").expect("by the node's route");
    callee.answer(&incoming, "486 Busy Here", "bob2", "", node.sip);
    let answer = caller.expect("SIP/2.0 486").expect("486 to the caller");
    ack(&answer, "many@test");
    node.signal("TERM");
    assert!(node
        .exited_within(Duration::from_secs(5))
        .is_some_and(|status| status.success()));

    for (flag, value) in [
        ("--most-targets", "0"),
        ("--ring-within", "0"),
        ("--response-within", "soon"),
        ("--connect-within", "0"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_telesto"))
            .args(["--listen", "127.0.0.1:0", "--advertise", "127.0.0.1"])
            .args(["--route", &callee.me.to_string(), flag, value])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{flag} {value}");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.contains(flag), "{flag} {value}: {said}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// What a registrar answers: `status` to `request`, with `extra` header
/// lines.
fn registrar_answer(registrar: &Phone, request: &str, status: &str, extra: &str, to: SocketAddr) {
    let mut text = format!("SIP/2.0 {status}\r\n");
    for name in ["Via", "From", "Call-ID", "CSeq"] {
        text.push_str(&format!("{name}: {}\r\n", header(request, name)));
    }
    text.push_str(&format!(
        "To: {};tag=reg\r\n{extra}Content-Length: 0\r\n\r\n",
        header(request, "To")
    ));
    registrar.send(&text, to);
}

/// The trunks file is read at the start, each trunk registered with its
/// challenge answered, a changed file followed, and on SIGTERM every
/// registration taken back before telesto exits. A file with a mistake
/// stops the start, and its password is never said.
#[test]
fn trunks_register_follow_their_file_and_are_taken_back_on_sigterm() {
    let dir = records_dir("trunks");
    let registrar = Phone::new();
    let file = dir.join("trunks.lua");
    let trunk = |name: &str, user: &str| {
        format!(
            "{{ name = \"{name}\", registrar = \"sip:{}\", user = \"{user}\", password = \"hush\", expires = 300 }}",
            registrar.me
        )
    };
    std::fs::write(&file, format!("return {{ {} }}", trunk("carrier", "100"))).unwrap();
    let callee = Phone::new();
    let mut node = Node::start(
        callee.me,
        &dir,
        38_800,
        &["--trunks", file.to_str().unwrap(), "--trunks-reload", "1"],
    );
    let first = registrar.expect("REGISTER ").expect("a REGISTER");
    assert_eq!(header(&first, "Expires"), "300");
    registrar_answer(
        &registrar,
        &first,
        "401 Unauthorized",
        "WWW-Authenticate: Digest realm=\"test\", nonce=\"1\", qop=\"auth\"\r\n",
        node.sip,
    );
    let second = registrar
        .expect("REGISTER ")
        .expect("the answered REGISTER");
    assert!(header(&second, "Authorization").contains("username=\"100\""));
    registrar_answer(&registrar, &second, "200 OK", "Expires: 300\r\n", node.sip);

    // A second trunk in the file.
    std::fs::write(
        &file,
        format!(
            "return {{ {}, {} }}",
            trunk("carrier", "100"),
            trunk("other", "200")
        ),
    )
    .unwrap();
    let third = registrar
        .expect("REGISTER ")
        .expect("the new trunk's REGISTER");
    assert!(header(&third, "To").contains("sip:200@"), "{third}");
    registrar_answer(&registrar, &third, "200 OK", "Expires: 300\r\n", node.sip);

    node.signal("TERM");
    let mut taken_back = Vec::new();
    for _ in 0..2 {
        let back = registrar
            .expect("REGISTER ")
            .expect("a REGISTER taking it back");
        assert_eq!(header(&back, "Expires"), "0");
        taken_back.push(header(&back, "To").to_string());
        registrar_answer(&registrar, &back, "200 OK", "", node.sip);
    }
    taken_back.sort();
    assert!(taken_back[0].contains("sip:100@") && taken_back[1].contains("sip:200@"));
    let status = node
        .exited_within(Duration::from_secs(5))
        .expect("telesto exits once its trunks are taken back");
    assert!(status.success(), "{status}");
    let (_, said) = node.exit_and_said();
    assert!(said.contains("trunks.lua, version "), "{said}");
    assert!(said.contains("1 trunk (carrier)"), "{said}");
    assert!(said.contains("2 trunks (carrier, other)"), "{said}");
    assert!(said.contains("trunk carrier: registered at "), "{said}");
    assert!(said.contains("trunk other: taken back"), "{said}");
    assert!(!said.contains("hush"), "{said}");

    // A mistake stops the start, without the password.
    std::fs::write(
        &file,
        format!(
            "return {{ {}, {} }}",
            trunk("carrier", "100"),
            trunk("carrier", "200")
        ),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_telesto"))
        .args(["--listen", "127.0.0.1:0", "--advertise", "127.0.0.1"])
        .args(["--route", &callee.me.to_string()])
        .args(["--trunks", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(
        said.contains("trunks.lua: trunk 2 (carrier): the name is another trunk's too"),
        "{said}"
    );
    assert!(!said.contains("hush"), "{said}");
    // More than --most-trunks.
    std::fs::write(
        &file,
        format!(
            "return {{ {}, {} }}",
            trunk("carrier", "100"),
            trunk("other", "200")
        ),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_telesto"))
        .args(["--listen", "127.0.0.1:0", "--advertise", "127.0.0.1"])
        .args(["--route", &callee.me.to_string()])
        .args(["--trunks", file.to_str().unwrap(), "--most-trunks", "1"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("2 trunks, more than the 1"));
    let _ = std::fs::remove_dir_all(&dir);
}
