//! The relay end to end: worker threads, real sockets on loopback, commands and
//! events. Each test uses its own port range, so tests can run in parallel.
//! The ranges sit below 32768, where Linux never picks ports for sockets bound
//! to port 0, such as the test devices.

use media_relay::{parse, Config, Event, Family, Relay, RelayError};
use std::net::{SocketAddr, UdpSocket};
use std::sync::mpsc::Receiver;
use std::time::Duration;

fn config(first_port: u16, cores: usize) -> Config {
    Config {
        ports: (first_port, first_port + 19),
        cores,
        rebind_after: Duration::from_millis(300),
        media_timeout: Duration::from_millis(500),
        ..Config::default()
    }
}

fn packet(sequence: u16, ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, 0];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&(u32::from(sequence) * 160).to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(&[0x55; 160]);
    packet
}

/// A device: a socket on loopback with a short receive timeout.
fn device() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    socket
}

fn receive(socket: &UdpSocket) -> Option<(Vec<u8>, SocketAddr)> {
    let mut buffer = [0u8; 2048];
    let (length, from) = socket.recv_from(&mut buffer).ok()?;
    Some((buffer[..length].to_vec(), from))
}

/// Waits for the next event that matches.
fn wait_for(events: &Receiver<Event>, matches: impl Fn(&Event) -> bool) -> Option<Event> {
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        if let Ok(event) = events.recv_timeout(Duration::from_millis(100)) {
            if matches(&event) {
                return Some(event);
            }
        }
    }
    None
}

#[test]
fn bridged_legs_relay_both_ways_after_latching() {
    let (relay, events) = Relay::start(config(21_000, 2)).unwrap();
    let core = relay.pick_core();
    let a = relay.add_leg(core, Family::V4).unwrap();
    let b = relay.add_leg(core, Family::V4).unwrap();
    relay.bridge(a.id, b.id).unwrap();
    let (device_a, device_b) = (device(), device());

    // B speaks first, so the relay learns where B is. Nothing reaches A yet,
    // as A has not sent.
    device_b.send_to(&packet(1, 0xb), b.address).unwrap();
    assert!(wait_for(
        &events,
        |e| matches!(e, Event::Latched { leg, .. } if *leg == b.id)
    )
    .is_some());
    assert!(receive(&device_a).is_none());

    // A speaks: its packet reaches B from B's own relay port (symmetric RTP).
    device_a.send_to(&packet(7, 0xa), a.address).unwrap();
    let (data, from) = receive(&device_b).expect("relayed to B");
    assert_eq!(from, b.address);
    let header = parse(&data).unwrap();
    assert_ne!(header.ssrc, 0xa, "our SSRC replaces the device's");
    assert_eq!(&data[12..], &packet(7, 0xa)[12..], "payload untouched");

    // And B to A, from A's relay port.
    device_b.send_to(&packet(2, 0xb), b.address).unwrap();
    let (_, from) = receive(&device_a).expect("relayed to A");
    assert_eq!(from, a.address);

    let stats = relay.stats(core).unwrap();
    assert_eq!(stats.legs, 2);
}

#[test]
fn spoofed_source_is_dropped_and_silence_raises_a_timeout() {
    let (relay, events) = Relay::start(config(21_100, 1)).unwrap();
    let a = relay.add_leg(0, Family::V4).unwrap();
    let b = relay.add_leg(0, Family::V4).unwrap();
    relay.bridge(a.id, b.id).unwrap();
    let (device_a, device_b, attacker) = (device(), device(), device());

    // B must be latched before A's packet can reach it. The worker may read
    // A's port first if both arrive together, and would rightly drop A's.
    device_b.send_to(&packet(1, 0xb), b.address).unwrap();
    assert!(wait_for(
        &events,
        |e| matches!(e, Event::Latched { leg, .. } if *leg == b.id)
    )
    .is_some());
    device_a.send_to(&packet(1, 0xa), a.address).unwrap();
    assert!(receive(&device_b).is_some());

    // Another source on A's port, while A is live, is not relayed.
    attacker.send_to(&packet(99, 0x666), a.address).unwrap();
    device_a.send_to(&packet(2, 0xa), a.address).unwrap();
    let (data, _) = receive(&device_b).unwrap();
    // B got A's packet 2, not the attacker's 99: A's numbers stay consecutive.
    let first_after = parse(&data).unwrap().sequence;
    assert!(receive(&device_b).is_none());
    device_a.send_to(&packet(3, 0xa), a.address).unwrap();
    let (data, _) = receive(&device_b).unwrap();
    assert_eq!(parse(&data).unwrap().sequence, first_after.wrapping_add(1));

    // Both sides fall silent: each gets one media timeout.
    let timed_out = |leg: u64| move |event: &Event| *event == Event::MediaTimeout { leg };
    assert!(wait_for(&events, timed_out(a.id)).is_some());
}

#[test]
fn legs_of_one_call_must_share_a_core() {
    let (relay, _events) = Relay::start(config(21_200, 2)).unwrap();
    let a = relay.add_leg(0, Family::V4).unwrap();
    let b = relay.add_leg(1, Family::V4).unwrap();
    assert!(matches!(
        relay.bridge(a.id, b.id),
        Err(RelayError::DifferentCores)
    ));
    assert!(matches!(
        relay.add_leg(5, Family::V4),
        Err(RelayError::UnknownCore)
    ));
}

#[test]
fn placement_spreads_calls_and_ports_are_reused() {
    let (relay, _events) = Relay::start(config(21_300, 2)).unwrap();
    let first = relay.pick_core();
    relay.add_leg(first, Family::V4).unwrap();
    relay.add_leg(first, Family::V4).unwrap();
    // Wait for the worker to count its legs.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while relay.stats(first).unwrap().legs < 2 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_ne!(relay.pick_core(), first, "the emptier core is picked");

    // The range holds 20 ports. Take them all, then free one and take it again.
    let mut legs = vec![];
    while let Ok(leg) = relay.add_leg(0, Family::V4) {
        legs.push(leg);
    }
    assert_eq!(legs.len(), 18);
    assert!(matches!(
        relay.add_leg(0, Family::V4),
        Err(RelayError::NoPorts)
    ));
    let freed = legs.pop().unwrap();
    relay.remove_leg(freed.id).unwrap();
    // The worker closes the socket shortly after; then the port binds again.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let again = loop {
        match relay.add_leg(0, Family::V4) {
            Ok(leg) => break leg,
            Err(_) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5))
            }
            Err(error) => panic!("port not reused: {error}"),
        }
    };
    assert_eq!(again.address, freed.address);
}

#[test]
fn srtp_calls_relay_through_the_workers() {
    use media_relay::{MasterKey, Suite};
    type Backend = srtp::DefaultBackend;
    let suite = Suite::AesCm128HmacSha1_80;
    let key = |seed: u8| MasterKey::from_bytes(&[seed; 30]);

    let (relay, events) = Relay::start(config(25_000, 1)).unwrap();
    let a = relay.add_leg(0, Family::V4).unwrap();
    let b = relay.add_leg(0, Family::V4).unwrap();
    relay.bridge(a.id, b.id).unwrap();
    relay.set_srtp(a.id, Some((suite, key(1), key(2)))).unwrap();
    relay.set_srtp(b.id, Some((suite, key(3), key(4)))).unwrap();
    let (device_a, device_b) = (device(), device());
    let mut a_sends = srtp::Sender::<Backend>::new(suite, &key(1));
    let mut b_sends = srtp::Sender::<Backend>::new(suite, &key(3));
    let mut b_hears = srtp::Receiver::<Backend>::new(suite, &key(4));
    let protect = |sender: &mut srtp::Sender<Backend>, plain: Vec<u8>| {
        let length = plain.len();
        let mut buffer = plain;
        buffer.resize(length + srtp::MAX_OVERHEAD, 0);
        let length = sender.protect_rtp(&mut buffer, length).unwrap();
        buffer.truncate(length);
        buffer
    };

    // A plain packet to an SRTP leg is refused and does not latch.
    device_b.send_to(&packet(1, 0xb), b.address).unwrap();
    device_b
        .send_to(&protect(&mut b_sends, packet(2, 0xb)), b.address)
        .unwrap();
    assert!(wait_for(
        &events,
        |e| matches!(e, Event::Latched { leg, .. } if *leg == b.id)
    )
    .is_some());
    device_a
        .send_to(&protect(&mut a_sends, packet(7, 0xa)), a.address)
        .unwrap();
    let (mut data, from) = receive(&device_b).expect("relayed to B");
    assert_eq!(from, b.address);
    let length = b_hears.unprotect_rtp(&mut data).expect("B can decrypt");
    assert_eq!(length, 172);
    assert!(data[12..length].iter().all(|&byte| byte == 0x55));
    // Counts are published every 100 ms. Two drops: B's plain packet, and B's
    // first SRTP packet, which latched B while A was not latched yet.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut stats = relay.stats(0).unwrap();
    while stats.forwarded == 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
        stats = relay.stats(0).unwrap();
    }
    assert_eq!((stats.forwarded, stats.dropped), (1, 2));
}

/// A device on IPv6 loopback.
fn device_v6() -> UdpSocket {
    let socket = UdpSocket::bind("[::1]:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    socket
}

#[test]
fn an_ipv4_device_and_an_ipv6_device_talk_through_the_relay() {
    let (relay, events) = Relay::start(Config {
        addresses: vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()],
        ..config(21_400, 1)
    })
    .unwrap();
    assert!(relay.has_family(Family::V4) && relay.has_family(Family::V6));
    let a = relay.add_leg(0, Family::V4).unwrap();
    let b = relay.add_leg(0, Family::V6).unwrap();
    assert!(a.address.is_ipv4());
    assert!(
        b.address.is_ipv6(),
        "each leg gets its remote side's family"
    );
    relay.bridge(a.id, b.id).unwrap();
    let (device_a, device_b) = (device(), device_v6());

    device_b.send_to(&packet(1, 0xb), b.address).unwrap();
    assert!(wait_for(
        &events,
        |e| matches!(e, Event::Latched { leg, source } if *leg == b.id && source.is_ipv6())
    )
    .is_some());
    device_a.send_to(&packet(7, 0xa), a.address).unwrap();
    let (data, from) = receive(&device_b).expect("IPv4 to IPv6");
    assert_eq!(from, b.address);
    assert_eq!(&data[12..], &packet(7, 0xa)[12..]);
    device_b.send_to(&packet(2, 0xb), b.address).unwrap();
    let (_, from) = receive(&device_a).expect("IPv6 to IPv4");
    assert_eq!(from, a.address);
}

#[test]
fn a_family_with_no_address_is_refused() {
    let (relay, _events) = Relay::start(config(21_500, 1)).unwrap();
    assert!(!relay.has_family(Family::V6));
    assert!(matches!(
        relay.add_leg(0, Family::V6),
        Err(RelayError::NoAddress)
    ));
    assert_eq!(
        Family::of("::ffff:192.0.2.1".parse().unwrap()),
        Family::V4,
        "an IPv4-mapped address is IPv4"
    );
}

#[test]
fn removals_are_never_lost_on_a_full_queue() {
    let (relay, _events) = Relay::start(Config {
        command_queue: 1,
        ..config(21_600, 1)
    })
    .unwrap();
    let mut legs = Vec::new();
    while legs.len() < 15 {
        match relay.add_leg(0, Family::V4) {
            Ok(leg) => legs.push(leg),
            Err(RelayError::Overloaded) => std::thread::yield_now(),
            Err(error) => panic!("{error}"),
        }
    }
    // With a queue of one, most of these do not fit and wait beside it.
    for leg in &legs {
        relay.remove_leg(leg.id).unwrap();
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while relay.stats(0).unwrap().legs > 0 {
        assert!(std::time::Instant::now() < deadline, "legs left behind");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_datagram_too_large_for_the_buffer_is_dropped_not_cut_short() {
    let (relay, events) = Relay::start(config(21_700, 1)).unwrap();
    let core = relay.pick_core();
    let a = relay.add_leg(core, Family::V4).unwrap();
    let b = relay.add_leg(core, Family::V4).unwrap();
    relay.bridge(a.id, b.id).unwrap();
    let (device_a, device_b) = (device(), device());
    device_b.send_to(&packet(1, 0xb), b.address).unwrap();
    assert!(wait_for(
        &events,
        |e| matches!(e, Event::Latched { leg, .. } if *leg == b.id)
    )
    .is_some());

    // 3,000 bytes: more than the relay's 2,048-byte buffer takes.
    let mut large = packet(2, 0xa);
    large.resize(3_000, 0x55);
    device_a.send_to(&large, a.address).unwrap();
    assert!(receive(&device_b).is_none(), "nothing cut short reaches B");
    // A packet that fits still goes through.
    device_a.send_to(&packet(3, 0xa), a.address).unwrap();
    assert!(receive(&device_b).is_some());
    // Dropped: B's first packet, before A was latched, and the large one.
    // The worker publishes its counts once a sweep, so wait for them.
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let mut counts = (0, 0);
    while std::time::Instant::now() < deadline && counts != (1, 2) {
        let stats = relay.stats(core).unwrap();
        counts = (stats.forwarded, stats.dropped);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(counts, (1, 2));
}

/// Commands through a quiet handle wake their worker once per flush, not
/// once each, and work the same.
#[test]
fn a_quiet_handle_wakes_each_worker_once_per_flush() {
    let (relay, events) = Relay::start(config(26_000, 1)).unwrap();
    let before = relay.stats(0).unwrap().woken;
    let mut quiet = relay.quiet();
    let a = quiet.add_leg(0, Family::V4).unwrap();
    let b = quiet.add_leg(0, Family::V4).unwrap();
    quiet.set_clock_rate(a.id, 8_000).unwrap();
    quiet.set_clock_rate(b.id, 8_000).unwrap();
    quiet.set_rtcp(a.id, true).unwrap();
    quiet.set_rtcp(b.id, true).unwrap();
    quiet.map_payload_types(a.id, &[(0, 0)]).unwrap();
    quiet.bridge(a.id, b.id).unwrap();
    assert_eq!(
        relay.stats(0).unwrap().woken,
        before,
        "woken before the flush"
    );
    quiet.flush();
    assert_eq!(relay.stats(0).unwrap().woken, before + 1);
    quiet.flush();
    assert_eq!(
        relay.stats(0).unwrap().woken,
        before + 1,
        "nothing new to wake for"
    );

    let (device_a, device_b) = (device(), device());
    device_b.send_to(&packet(1, 0xb), b.address).unwrap();
    assert!(wait_for(
        &events,
        |e| matches!(e, Event::Latched { leg, .. } if *leg == b.id)
    )
    .is_some());
    device_a.send_to(&packet(7, 0xa), a.address).unwrap();
    let (_, from) = receive(&device_b).expect("relayed to B");
    assert_eq!(from, b.address);

    // A handle dropped with commands queued wakes their worker.
    quiet.remove_leg(a.id).unwrap();
    drop(quiet);
    assert_eq!(relay.stats(0).unwrap().woken, before + 2);
    // The plain handle wakes at once, each time.
    relay.remove_leg(b.id).unwrap();
    assert_eq!(relay.stats(0).unwrap().woken, before + 3);
}

/// A quiet handle never lets many commands wait unwoken: past
/// `media_relay::WAKE_EVERY` waiting commands it wakes the worker itself, so
/// a long turn cannot fill the queue.
#[test]
fn a_quiet_handle_wakes_by_itself_when_many_commands_wait() {
    let (relay, _events) = Relay::start(config(26_100, 1)).unwrap();
    let a = relay.add_leg(0, Family::V4).unwrap();
    let before = relay.stats(0).unwrap().woken;
    let mut quiet = relay.quiet();
    for _ in 0..media_relay::WAKE_EVERY * 3 {
        quiet.set_clock_rate(a.id, 8_000).unwrap();
    }
    assert_eq!(relay.stats(0).unwrap().woken, before + 3);
    quiet.flush();
    assert_eq!(
        relay.stats(0).unwrap().woken,
        before + 3,
        "nothing left to wake for"
    );
}
