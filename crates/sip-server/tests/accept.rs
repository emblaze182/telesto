//! SR-13: a connection that waited while `accept` failed is taken without
//! another one arriving. The test lowers the process's limit of open
//! files, so it is alone in its file, which is a process of its own.

use media_relay::Relay;
use sip_server::{run_with, Config, Protocol, Stop, StreamConfig};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn options(me: SocketAddr, id: &str) -> String {
    format!(
        "OPTIONS sip:telesto@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/TCP {me};branch=z9hG4bK{id}\r\n\
Max-Forwards: 70\r\nFrom: <sip:probe@127.0.0.1>;tag=probe\r\nTo: <sip:telesto@127.0.0.1>\r\n\
Call-ID: {id}@test\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
    )
}

/// Whether a 200 comes on `stream` within `within`.
fn answered(stream: &mut TcpStream, within: Duration) -> bool {
    stream.set_read_timeout(Some(within)).unwrap();
    let mut buffer = [0u8; 2048];
    matches!(stream.read(&mut buffer), Ok(count) if buffer[..count].starts_with(b"SIP/2.0 200"))
}

/// The limit of open files, soft and hard.
fn limit() -> libc::rlimit {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid place for the call to fill.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
        0
    );
    limit
}

fn set_limit(limit: &libc::rlimit) {
    // SAFETY: `limit` is a valid rlimit the call only reads.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, limit) }, 0);
}

#[test]
fn a_connection_that_waited_while_accept_failed_is_taken_at_the_next_sweep() {
    let port = {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let tcp: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let config = Config {
        port: socket.local_addr().unwrap().port(),
        advertise_v4: Some("127.0.0.1".parse().unwrap()),
        advertise_v6: None,
        route: "127.0.0.1:9".parse().unwrap(),
        route_protocol: Protocol::Udp,
        tcp_port: port,
        tls_port: 5061,
        timers: Default::default(),
        session_timers: None,
        timer_c: sip_server::TIMER_C,
        core: 0,
        signals: Default::default(),
        admission: Default::default(),
        calling: Default::default(),
    };
    let streams = StreamConfig {
        tcp: Some(tcp),
        ..StreamConfig::default()
    };
    let stop = Arc::new(Stop::new());
    let flag = stop.clone();
    let server = std::thread::spawn(move || {
        let (relay, events) = Relay::start(media_relay::Config {
            addresses: vec!["127.0.0.1".parse().unwrap()],
            ports: (38_000, 38_019),
            ..Default::default()
        })
        .unwrap();
        run_with(config, socket, streams, &relay, &events, &flag, Vec::new())
    });
    // Until it answers.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(mut stream) = TcpStream::connect(tcp) {
            let me = stream.local_addr().unwrap();
            stream.write_all(options(me, "start").as_bytes()).unwrap();
            if answered(&mut stream, Duration::from_millis(500)) {
                break;
            }
        }
        assert!(Instant::now() < deadline, "telesto did not start");
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(200));

    // A socket made while descriptors can still be had, then none can: the
    // lowest free one is the limit.
    let waiting = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    let lowest_free = {
        use std::os::fd::AsRawFd;
        std::fs::File::open("/dev/null").unwrap().as_raw_fd()
    };
    let before = limit();
    set_limit(&libc::rlimit {
        rlim_cur: lowest_free as libc::rlim_t,
        rlim_max: before.rlim_max,
    });
    waiting.connect(&tcp.into()).unwrap();
    let mut waiting: TcpStream = waiting.into();
    let me = waiting.local_addr().unwrap();
    waiting.write_all(options(me, "waited").as_bytes()).unwrap();
    // telesto is told of it, and cannot take it.
    assert!(
        !answered(&mut waiting, Duration::from_millis(400)),
        "taken with no descriptor to be had"
    );
    set_limit(&before);
    // No other connection arrives; it is taken all the same.
    let taken = answered(&mut waiting, Duration::from_secs(3));
    stop.now();
    server.join().unwrap().unwrap();
    assert!(taken, "the connection was left waiting");
}
