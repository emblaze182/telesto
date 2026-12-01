//! The relay's packet logic with simulated time: RTP checks, latching, header
//! rewriting and media timeouts.

use media_relay::{
    parse, rtcp, Decision, DropReason, Event, Invalid, LegSrtp, MasterKey, Suite, Table, Timing,
};
use std::net::SocketAddr;

const TIMING: Timing = Timing {
    rebind_after_ms: 2_000,
    media_timeout_ms: 60_000,
};

fn address(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn packet(payload_type: u8, sequence: u16, timestamp: u32, ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, payload_type];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&timestamp.to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(&[0xaa; 160]);
    packet
}

/// Two bridged legs, A and B, whose outgoing streams start at known values.
struct Pair {
    table: Table,
    a: usize,
    b: usize,
    events: Vec<Event>,
}

/// Length of the plain test packets: a 12-byte header and 160 bytes.
const PLAIN: usize = 172;

const A_DEVICE: &str = "192.0.2.10:4000";
const B_DEVICE: &str = "198.51.100.20:5000";

impl Pair {
    fn new() -> Self {
        let mut table = Table::new(TIMING);
        let a = table.add(1, 0xaaaa_0000, 1000, 50_000, [1; 12], 0);
        let b = table.add(2, 0xbbbb_0000, 2000, 90_000, [2; 12], 0);
        table.bridge(a, b);
        Self {
            table,
            a,
            b,
            events: vec![],
        }
    }

    fn send(&mut self, slot: usize, from: &str, packet: &mut [u8], now: u64) -> Decision {
        let length = packet.len();
        self.table.process(
            slot,
            address(from),
            packet,
            length,
            now,
            now * 1_000_000,
            &mut self.events,
        )
    }

    /// Latches both sides with one packet each.
    fn latched() -> Self {
        let mut pair = Self::new();
        pair.send(pair.a, A_DEVICE, &mut packet(0, 1, 160, 0x1111), 0);
        pair.send(pair.b, B_DEVICE, &mut packet(0, 1, 160, 0x2222), 0);
        pair.events.clear();
        pair
    }
}

#[test]
fn rtp_checks() {
    assert!(parse(&packet(0, 1, 2, 3)).is_ok());
    assert_eq!(parse(&[0x80; 11]), Err(Invalid::TooShort));
    assert_eq!(
        parse(
            &packet(0, 1, 2, 3)[..12]
                .iter()
                .map(|b| b ^ 0x40)
                .collect::<Vec<_>>()[..]
        )
        .err(),
        Some(Invalid::Version)
    );

    // Two CSRCs need 8 more header bytes than a bare header has.
    let mut csrc = vec![0x82, 0];
    csrc.extend_from_slice(&[0; 14]);
    assert_eq!(parse(&csrc), Err(Invalid::TooShort));

    // A header extension whose length runs past the packet.
    let mut extension = packet(0, 1, 2, 3)[..12].to_vec();
    extension[0] |= 0x10;
    extension.extend_from_slice(&[0xbe, 0xde, 0x00, 0x10]);
    assert_eq!(parse(&extension), Err(Invalid::TooShort));

    // Padding longer than the payload.
    let mut padded = packet(0, 1, 2, 3)[..14].to_vec();
    padded[0] |= 0x20;
    padded[13] = 9;
    assert_eq!(parse(&padded), Err(Invalid::Padding));

    // RTCP on the RTP port (RFC 5761): sender report, type 200.
    let mut rtcp = packet(0, 1, 2, 3);
    rtcp[1] = 200;
    assert_eq!(parse(&rtcp), Err(Invalid::Rtcp));
}

#[test]
fn nothing_is_sent_until_the_peer_sends() {
    let mut pair = Pair::new();
    let decision = pair.send(pair.a, A_DEVICE, &mut packet(0, 1, 160, 0x1111), 0);
    assert_eq!(decision, Decision::Drop(DropReason::PeerNotLatched));
    assert_eq!(
        pair.events,
        vec![Event::Latched {
            leg: 1,
            source: address(A_DEVICE)
        }]
    );

    // Once B has sent, A's packets go to B's real source, whatever its SDP said.
    pair.send(pair.b, B_DEVICE, &mut packet(0, 1, 160, 0x2222), 20);
    let decision = pair.send(pair.a, A_DEVICE, &mut packet(0, 2, 320, 0x1111), 40);
    assert_eq!(
        decision,
        Decision::Forward {
            slot: pair.b,
            to: address(B_DEVICE),
            length: PLAIN,
        }
    );
}

#[test]
fn headers_are_rewritten_with_our_ssrc_and_continuous_numbers() {
    let mut pair = Pair::latched();
    let mut sent = vec![];
    for (number, now) in [(10u16, 20), (11, 40), (13, 80)] {
        let mut data = packet(0, number, u32::from(number) * 160, 0x1111);
        pair.send(pair.a, A_DEVICE, &mut data, now);
        sent.push(parse(&data).unwrap());
    }
    // B's stream carries B's outgoing SSRC. Numbering starts at B's first
    // number, 2000, and keeps A's gap: A skipped 12, so B sees 2002 missing and
    // can count the loss. A's latch packet was not relayed, as B was not
    // latched yet.
    assert!(sent.iter().all(|header| header.ssrc == 0xbbbb_0000));
    let numbers: Vec<u16> = sent.iter().map(|header| header.sequence).collect();
    assert_eq!(numbers, vec![2000, 2001, 2003]);
    assert_eq!(sent[1].timestamp - sent[0].timestamp, 160);
}

#[test]
fn a_new_source_is_refused_until_the_stream_is_silent() {
    let mut pair = Pair::latched();
    let attacker = "203.0.113.66:6666";
    let decision = pair.send(pair.a, attacker, &mut packet(0, 5, 800, 0x9999), 1_000);
    assert_eq!(decision, Decision::Drop(DropReason::WrongSource));
    // The same source with another SSRC is refused too, while the stream is live.
    pair.send(pair.a, A_DEVICE, &mut packet(0, 5, 800, 0x1111), 1_500);
    let decision = pair.send(pair.a, A_DEVICE, &mut packet(0, 6, 960, 0x7777), 2_000);
    assert_eq!(decision, Decision::Drop(DropReason::WrongSource));
    assert!(pair.events.is_empty());
}

#[test]
fn nat_rebinding_after_silence_is_accepted_and_continues_the_stream() {
    let mut pair = Pair::latched();
    let mut first = packet(0, 10, 1600, 0x1111);
    pair.send(pair.a, A_DEVICE, &mut first, 100);
    let first = parse(&first).unwrap();

    // The device's NAT gives it a new port, after 2 s of silence.
    let rebound = "192.0.2.10:4999";
    let mut moved = packet(0, 500, 77_000, 0x3333);
    let decision = pair.send(pair.a, rebound, &mut moved, 2_200);
    assert_eq!(
        decision,
        Decision::Forward {
            slot: pair.b,
            to: address(B_DEVICE),
            length: PLAIN,
        }
    );
    assert_eq!(
        pair.events,
        vec![Event::Latched {
            leg: 1,
            source: address(rebound)
        }]
    );
    // B sees one stream: the next number, a 20 ms step, and the marker bit to
    // resynchronize.
    let moved = parse(&moved).unwrap();
    assert_eq!(moved.ssrc, first.ssrc);
    assert_eq!(moved.sequence, first.sequence.wrapping_add(1));
    assert_eq!(moved.timestamp, first.timestamp.wrapping_add(960));
    assert!(moved.marker);
    // B's packets now go to the new address.
    let decision = pair.send(pair.b, B_DEVICE, &mut packet(0, 2, 320, 0x2222), 2_220);
    assert_eq!(
        decision,
        Decision::Forward {
            slot: pair.a,
            to: address(rebound),
            length: PLAIN,
        }
    );
}

#[test]
fn payload_types_are_mapped_for_the_peer() {
    let mut pair = Pair::latched();
    pair.table.map_payload_types(pair.a, &[(111, 96)]);
    let mut opus = packet(111, 10, 1600, 0x1111);
    pair.send(pair.a, A_DEVICE, &mut opus, 100);
    assert_eq!(parse(&opus).unwrap().payload_type, 96);
    // Other types pass unchanged.
    let mut dtmf = packet(101, 11, 1760, 0x1111);
    pair.send(pair.a, A_DEVICE, &mut dtmf, 120);
    assert_eq!(parse(&dtmf).unwrap().payload_type, 101);
}

#[test]
fn media_timeout_is_raised_again_after_each_further_timeout_of_silence() {
    let mut pair = Pair::latched();
    let mut events = vec![];
    pair.table.sweep(59_999, &mut events);
    assert!(events.is_empty());
    pair.table.sweep(60_000, &mut events);
    assert_eq!(
        events,
        vec![
            Event::MediaTimeout { leg: 1 },
            Event::MediaTimeout { leg: 2 }
        ]
    );
    events.clear();
    pair.table.sweep(90_000, &mut events);
    assert!(events.is_empty());

    // Media from A resets its timeout. B stays silent, and is reported
    // again a timeout after its last report, in case that one was lost.
    pair.send(pair.a, A_DEVICE, &mut packet(0, 3, 480, 0x1111), 95_000);
    pair.table.sweep(119_999, &mut events);
    assert!(events.is_empty());
    pair.table.sweep(120_000, &mut events);
    assert_eq!(events, vec![Event::MediaTimeout { leg: 2 }]);
    events.clear();
    pair.table.sweep(155_000, &mut events);
    assert_eq!(events, vec![Event::MediaTimeout { leg: 1 }]);
    events.clear();
    pair.table.sweep(180_000, &mut events);
    assert_eq!(events, vec![Event::MediaTimeout { leg: 2 }]);
}

/// A leg whose source was forgotten takes the next packet from wherever
/// it comes, with no wait for the old source to fall silent.
#[test]
fn a_forgotten_source_lets_another_latch_at_once() {
    let mut pair = Pair::latched();
    let other = "198.51.100.21:6000";
    // Without it, a new source is refused while the old one was just heard.
    let refused = pair.send(pair.b, other, &mut packet(0, 1, 160, 0x3333), 110);
    assert_eq!(refused, Decision::Drop(DropReason::WrongSource));
    pair.table.forget_source(pair.b);
    let taken = pair.send(pair.b, other, &mut packet(0, 2, 320, 0x3333), 120);
    assert!(matches!(taken, Decision::Forward { .. }), "{taken:?}");
    assert!(pair.events.contains(&Event::Latched {
        leg: 2,
        source: address(other)
    }));
}

#[test]
fn removing_a_leg_leaves_its_peer_alone() {
    let mut pair = Pair::latched();
    pair.table.remove(pair.b);
    assert_eq!(pair.table.len(), 1);
    let decision = pair.send(pair.a, A_DEVICE, &mut packet(0, 3, 480, 0x1111), 100);
    assert_eq!(decision, Decision::Drop(DropReason::NoPeer));
    // A new leg reuses the slot and can be bridged to A.
    let c = pair.table.add(3, 0xcccc_0000, 0, 0, [3; 12], 200);
    assert_eq!(c, pair.b);
    pair.table.bridge(pair.a, c);
    pair.send(c, "203.0.113.5:7000", &mut packet(0, 1, 160, 0x4444), 220);
    let decision = pair.send(pair.a, A_DEVICE, &mut packet(0, 4, 640, 0x1111), 240);
    assert_eq!(
        decision,
        Decision::Forward {
            slot: c,
            to: address("203.0.113.5:7000"),
            length: PLAIN,
        }
    );
}

fn key(seed: u8) -> MasterKey {
    MasterKey::from_bytes(&[seed; 30])
}

const SUITE: Suite = Suite::AesCm128HmacSha1_80;

/// A protected packet as a device sends it, with room for the relay to add a
/// tag of its own.
fn protected(sender: &mut srtp::Sender<srtp::DefaultBackend>, plain: Vec<u8>) -> Vec<u8> {
    let length = plain.len();
    let mut buffer = plain;
    buffer.resize(length + srtp::MAX_OVERHEAD, 0);
    let length = sender.protect_rtp(&mut buffer, length).unwrap();
    buffer.truncate(length);
    buffer
}

impl Pair {
    /// Sends `packet` with room after it, as the worker's buffer has.
    fn send_with_room(
        &mut self,
        slot: usize,
        from: &str,
        packet: &[u8],
        now: u64,
    ) -> (Decision, Vec<u8>) {
        let mut buffer = packet.to_vec();
        buffer.resize(packet.len() + srtp::MAX_OVERHEAD, 0);
        let decision = self.table.process(
            slot,
            address(from),
            &mut buffer,
            packet.len(),
            now,
            now * 1_000_000,
            &mut self.events,
        );
        (decision, buffer)
    }
}

#[test]
fn srtp_legs_are_decrypted_and_encrypted_with_each_legs_own_keys() {
    let mut pair = Pair::new();
    // Keys 1 and 3 are what the devices send with; 2 and 4 what the relay sends.
    pair.table.set_srtp(
        pair.a,
        Some(Box::new(LegSrtp::new(SUITE, &key(1), &key(2)))),
    );
    pair.table.set_srtp(
        pair.b,
        Some(Box::new(LegSrtp::new(SUITE, &key(3), &key(4)))),
    );
    let mut device_a = srtp::Sender::<srtp::DefaultBackend>::new(SUITE, &key(1));
    let mut device_b = srtp::Sender::<srtp::DefaultBackend>::new(SUITE, &key(3));
    let mut b_hears = srtp::Receiver::<srtp::DefaultBackend>::new(SUITE, &key(4));

    let from_b = protected(&mut device_b, packet(0, 1, 160, 0x2222));
    pair.send_with_room(pair.b, B_DEVICE, &from_b, 0);
    let from_a = protected(&mut device_a, packet(0, 1, 160, 0x1111));
    let (decision, mut out) = pair.send_with_room(pair.a, A_DEVICE, &from_a, 20);
    assert_eq!(
        decision,
        Decision::Forward {
            slot: pair.b,
            to: address(B_DEVICE),
            length: PLAIN + 10,
        }
    );
    // B decrypts with the key the relay gave it, and sees B's outgoing stream.
    let length = b_hears.unprotect_rtp(&mut out[..PLAIN + 10]).unwrap();
    assert_eq!(length, PLAIN);
    assert_eq!(parse(&out[..length]).unwrap().ssrc, 0xbbbb_0000);
    assert!(out[12..length].iter().all(|&byte| byte == 0xaa));
}

#[test]
fn an_unauthenticated_packet_cannot_latch() {
    let mut pair = Pair::new();
    pair.table.set_srtp(
        pair.a,
        Some(Box::new(LegSrtp::new(SUITE, &key(1), &key(2)))),
    );
    // Plain RTP, and SRTP under the wrong key, are both refused before latching.
    let (decision, _) =
        pair.send_with_room(pair.a, "203.0.113.66:6666", &packet(0, 1, 160, 0x9999), 0);
    assert_eq!(
        decision,
        Decision::Drop(DropReason::Srtp(srtp::Error::Authentication))
    );
    let mut wrong = srtp::Sender::<srtp::DefaultBackend>::new(SUITE, &key(9));
    let forged = protected(&mut wrong, packet(0, 2, 320, 0x9999));
    let (decision, _) = pair.send_with_room(pair.a, "203.0.113.66:6666", &forged, 10);
    assert_eq!(
        decision,
        Decision::Drop(DropReason::Srtp(srtp::Error::Authentication))
    );
    assert!(pair.events.is_empty());
    assert_eq!(pair.table.counters.srtp_failed, 2);

    // A replayed genuine packet is refused too.
    let mut device_a = srtp::Sender::<srtp::DefaultBackend>::new(SUITE, &key(1));
    let genuine = protected(&mut device_a, packet(0, 3, 480, 0x1111));
    pair.send_with_room(pair.a, A_DEVICE, &genuine, 20);
    assert_eq!(pair.events.len(), 1, "the genuine packet latched");
    let (decision, _) = pair.send_with_room(pair.a, A_DEVICE, &genuine, 40);
    assert_eq!(
        decision,
        Decision::Drop(DropReason::Srtp(srtp::Error::Replay))
    );

    // RTCP is told apart in clear, and on an SRTP leg must authenticate as
    // SRTCP.
    let mut rtcp = packet(0, 1, 2, 3);
    rtcp[1] = 200;
    let (decision, _) = pair.send_with_room(pair.a, A_DEVICE, &rtcp, 60);
    assert_eq!(
        decision,
        Decision::Drop(DropReason::Srtp(srtp::Error::Authentication))
    );
}

/// A leg's keys set again as they are, as when a second answer follows
/// early media, go on with the state they have: what was received before
/// is still known, so it cannot be replayed, and our counters toward the
/// leg do not start afresh under the same key. A key that changed starts
/// new state, for its direction alone.
#[test]
fn the_same_srtp_keys_set_again_keep_their_state() {
    let mut pair = Pair::new();
    pair.table.set_srtp(
        pair.a,
        Some(Box::new(LegSrtp::new(SUITE, &key(1), &key(2)))),
    );
    let mut device_a = srtp::Sender::<srtp::DefaultBackend>::new(SUITE, &key(1));
    let genuine = protected(&mut device_a, packet(0, 3, 480, 0x1111));
    let (decision, _) = pair.send_with_room(pair.a, A_DEVICE, &genuine, 0);
    assert!(!matches!(decision, Decision::Drop(DropReason::Srtp(_))));

    // The same keys again: the packet seen before is still a replay.
    pair.table.set_srtp(
        pair.a,
        Some(Box::new(LegSrtp::new(SUITE, &key(1), &key(2)))),
    );
    let (decision, _) = pair.send_with_room(pair.a, A_DEVICE, &genuine, 20);
    assert_eq!(
        decision,
        Decision::Drop(DropReason::Srtp(srtp::Error::Replay))
    );

    // Our key toward the leg changed, the leg's did not: what it sent
    // before is still a replay.
    pair.table.set_srtp(
        pair.a,
        Some(Box::new(LegSrtp::new(SUITE, &key(1), &key(7)))),
    );
    let (decision, _) = pair.send_with_room(pair.a, A_DEVICE, &genuine, 40);
    assert_eq!(
        decision,
        Decision::Drop(DropReason::Srtp(srtp::Error::Replay))
    );

    // The leg's key changed: new state, and its old key is refused.
    pair.table.set_srtp(
        pair.a,
        Some(Box::new(LegSrtp::new(SUITE, &key(5), &key(7)))),
    );
    let (decision, _) = pair.send_with_room(pair.a, A_DEVICE, &genuine, 60);
    assert_eq!(
        decision,
        Decision::Drop(DropReason::Srtp(srtp::Error::Authentication))
    );
    let mut rekeyed = srtp::Sender::<srtp::DefaultBackend>::new(SUITE, &key(5));
    let fresh = protected(&mut rekeyed, packet(0, 3, 480, 0x1111));
    let (decision, _) = pair.send_with_room(pair.a, A_DEVICE, &fresh, 80);
    assert!(!matches!(decision, Decision::Drop(DropReason::Srtp(_))));
}

#[test]
fn an_srtp_leg_bridges_to_a_plain_rtp_leg() {
    let mut pair = Pair::new();
    pair.table.set_srtp(
        pair.a,
        Some(Box::new(LegSrtp::new(SUITE, &key(1), &key(2)))),
    );
    let mut device_a = srtp::Sender::<srtp::DefaultBackend>::new(SUITE, &key(1));
    let mut a_hears = srtp::Receiver::<srtp::DefaultBackend>::new(SUITE, &key(2));

    pair.send_with_room(
        pair.a,
        A_DEVICE,
        &protected(&mut device_a, packet(0, 1, 160, 0x1111)),
        0,
    );
    pair.send_with_room(pair.b, B_DEVICE, &packet(0, 1, 160, 0x2222), 0);

    // A to B: decrypted, and sent plain.
    let from_a = protected(&mut device_a, packet(0, 2, 320, 0x1111));
    let (decision, out) = pair.send_with_room(pair.a, A_DEVICE, &from_a, 20);
    assert_eq!(
        decision,
        Decision::Forward {
            slot: pair.b,
            to: address(B_DEVICE),
            length: PLAIN
        }
    );
    assert!(out[12..PLAIN].iter().all(|&byte| byte == 0xaa));

    // B to A: encrypted with the relay's key for A.
    let (decision, mut out) = pair.send_with_room(pair.b, B_DEVICE, &packet(0, 2, 320, 0x2222), 40);
    assert_eq!(
        decision,
        Decision::Forward {
            slot: pair.a,
            to: address(A_DEVICE),
            length: PLAIN + 10
        }
    );
    assert_eq!(a_hears.unprotect_rtp(&mut out[..PLAIN + 10]), Ok(PLAIN));

    // Turning SRTP off makes A a plain leg again.
    pair.table.set_srtp(pair.a, None);
    let (decision, _) = pair.send_with_room(pair.a, A_DEVICE, &packet(0, 3, 480, 0x1111), 60);
    assert_eq!(
        decision,
        Decision::Forward {
            slot: pair.b,
            to: address(B_DEVICE),
            length: PLAIN
        }
    );
}

/// A device's own compound report: an SR, then a block about the stream the
/// relay sends it, then SDES.
fn device_report(ssrc: u32, about: u32, fraction_lost: u8, jitter: u32, ntp: u64) -> Vec<u8> {
    let report = rtcp::Report {
        ssrc,
        cname: b"device",
        sender: Some((ntp, 0, rtcp::Sending::default())),
        block: Some(rtcp::Block {
            ssrc: about,
            fraction_lost,
            cumulative_lost: 0,
            extended_max: 0,
            jitter,
            lsr: 0,
            dlsr: 0,
        }),
    };
    let mut out = [0u8; rtcp::MAX_REPORT];
    let length = rtcp::write_report(&report, &mut out);
    out[..length].to_vec()
}

/// Runs the report timer until the report toward `slot` is due, and returns
/// it.
fn next_report(pair: &mut Pair, slot: usize, from_ms: u64) -> Vec<u8> {
    let mut due = Vec::new();
    for now in (from_ms..from_ms + 20_000).step_by(100) {
        pair.table.reports_due(now, &mut due);
        if due.contains(&slot) {
            let mut buffer = [0u8; rtcp::MAX_REPORT + srtp::MAX_OVERHEAD];
            let (_, length) = pair
                .table
                .write_report(slot, now * 1_000_000, &mut buffer)
                .expect("a latched leg");
            return buffer[..length].to_vec();
        }
        due.clear();
    }
    panic!("no report within 20 s");
}

#[test]
fn rtcp_is_heard_only_from_the_latched_source() {
    let mut pair = Pair::latched();
    let report = device_report(0x1111, 0xaaaa_0000, 0, 0, 1);
    // Before latching or from elsewhere: refused.
    let (decision, _) = pair.send_with_room(pair.a, "203.0.113.66:6666", &report, 10);
    assert_eq!(decision, Decision::Drop(DropReason::Rtcp));
    // A malformed compound from the right source: refused too.
    let (decision, _) = pair.send_with_room(pair.a, A_DEVICE, &report[52..], 10);
    assert_eq!(decision, Decision::Drop(DropReason::Rtcp));
    assert_eq!(pair.table.counters.rtcp_refused, 2);
    // From the latched source: read and ended, never forwarded.
    let (decision, _) = pair.send_with_room(pair.a, A_DEVICE, &report, 10);
    assert_eq!(decision, Decision::Ended);
    assert_eq!(pair.table.counters.rtcp, 1);
}

#[test]
fn reports_toward_a_device_carry_the_whole_paths_loss() {
    let mut pair = Pair::latched();
    // A sends sequences 2 to 21, after the 1 that latched, with 5 lost: A to
    // us loses 5 of 21, 60/256.
    for sequence in (2..22u16).filter(|s| s % 4 != 0) {
        pair.send(
            pair.a,
            A_DEVICE,
            &mut packet(0, sequence, u32::from(sequence) * 960, 0x1111),
            100,
        );
    }
    // B reports that 25% of what we send it is lost, with jitter 48.
    let from_b = device_report(0x2222, 0xbbbb_0000, 64, 48, 0x1122_3344_5566_7788);
    let (decision, _) = pair.send_with_room(pair.b, B_DEVICE, &from_b, 200);
    assert_eq!(decision, Decision::Ended);

    let a = pair.a;
    let report = next_report(&mut pair, a, 200);
    // We forwarded B's packet toward A, so it is an SR from our SSRC toward A.
    assert_eq!(report[1], 200);
    assert_eq!(&report[4..8], &0xaaaa_0000u32.to_be_bytes());
    assert_eq!(
        &report[20..24],
        &1u32.to_be_bytes(),
        "one packet sent toward A"
    );
    // The block about A's stream: 60/256 then 64/256 on B's side,
    // 60 + 64 - 60 * 64 / 256 = 109.
    assert_eq!(&report[28..32], &0x1111u32.to_be_bytes());
    assert_eq!(report[32], 109);
    assert_eq!(&report[33..36], &[0, 0, 5], "A's own leg lost 5");
    assert_eq!(&report[36..40], &21u32.to_be_bytes());
    // Jitter adds B's 48 to A's own.
    let jitter = u32::from_be_bytes(report[40..44].try_into().unwrap());
    assert!(jitter >= 48, "{jitter}");
    // A never sent an SR, so LSR and DLSR are zero.
    assert_eq!(&report[44..52], &[0; 8]);
    // Then SDES with our CNAME toward A: 24 hex digits.
    assert_eq!(&report[52..54], &[0x81, 202]);
    assert_eq!(&report[60..62], &[1, 24]);
    assert_eq!(&report[62..86], b"010101010101010101010101");

    // B's SR sets LSR and DLSR in the report toward B.
    let b = pair.b;
    let toward_b = next_report(&mut pair, b, 200);
    assert_eq!(&toward_b[44..48], &0x3344_5566u32.to_be_bytes());
    assert_ne!(&toward_b[48..52], &[0; 4]);
}

#[test]
fn srtp_legs_exchange_srtcp() {
    let mut pair = Pair::new();
    pair.table.set_srtp(
        pair.a,
        Some(Box::new(LegSrtp::new(SUITE, &key(1), &key(2)))),
    );
    let mut device_a = srtp::Sender::<srtp::DefaultBackend>::new(SUITE, &key(1));
    let mut a_hears = srtp::Receiver::<srtp::DefaultBackend>::new(SUITE, &key(2));
    let genuine = protected(&mut device_a, packet(0, 1, 160, 0x1111));
    pair.send_with_room(pair.a, A_DEVICE, &genuine, 0);

    // The device's SRTCP is accepted; the same report in clear is not.
    let plain = device_report(0x1111, 0xaaaa_0000, 0, 0, 1);
    let mut buffer = plain.clone();
    buffer.resize(plain.len() + srtp::MAX_OVERHEAD, 0);
    let length = device_a.protect_rtcp(&mut buffer, plain.len()).unwrap();
    let (decision, _) = pair.send_with_room(pair.a, A_DEVICE, &buffer[..length], 10);
    assert_eq!(decision, Decision::Ended);
    let (decision, _) = pair.send_with_room(pair.a, A_DEVICE, &plain, 10);
    assert_eq!(
        decision,
        Decision::Drop(DropReason::Srtp(srtp::Error::Authentication))
    );

    // Our report toward A is SRTCP that A's keys open.
    let a = pair.a;
    let mut report = next_report(&mut pair, a, 10);
    let length = a_hears.unprotect_rtcp(&mut report).unwrap();
    assert_eq!(report[1], 201, "nothing sent toward A yet, so an RR");
    assert_eq!(length, 8 + 24 + 36);
}

#[test]
fn reports_wait_for_a_latched_source_and_come_every_2_5_to_7_5_s() {
    let mut pair = Pair::new();
    let mut due = Vec::new();
    for now in (0..10_000).step_by(100) {
        pair.table.reports_due(now, &mut due);
    }
    assert!(due.is_empty(), "no address to send to yet");

    let mut pair = Pair::latched();
    let mut times = Vec::new();
    for now in (0..60_000).step_by(100) {
        let mut due = Vec::new();
        pair.table.reports_due(now, &mut due);
        if due.contains(&pair.a) {
            times.push(now);
        }
    }
    assert!(
        times[0] <= 3_800,
        "first report after 1.25 to 3.75 s: {}",
        times[0]
    );
    for gap in times.windows(2).map(|w| w[1] - w[0]) {
        assert!((2_500..=7_600).contains(&gap), "gap {gap}");
    }
    assert!(
        (8..=24).contains(&times.len()),
        "{} reports in 60 s",
        times.len()
    );
}

#[test]
fn no_reports_toward_a_leg_with_rtcp_off() {
    let mut pair = Pair::latched();
    pair.table.set_rtcp(pair.a, false);
    let mut due = Vec::new();
    for now in (0..20_000).step_by(100) {
        pair.table.reports_due(now, &mut due);
    }
    assert!(!due.contains(&pair.a), "RTCP off: no report toward a");
    assert!(due.contains(&pair.b), "b still gets its reports");
    let mut buffer = [0u8; rtcp::MAX_REPORT + srtp::MAX_OVERHEAD];
    assert!(pair.table.write_report(pair.a, 0, &mut buffer).is_none());
}

#[test]
fn a_new_ssrc_continues_by_one_frame_of_the_legs_clock() {
    // G.711 at 8 kHz: a 20 ms frame is 160, not Opus's 960.
    let mut pair = Pair::latched();
    pair.table.set_clock_rate(pair.a, 8_000);
    let mut first = packet(0, 2, 320, 0x1111);
    pair.send(pair.a, A_DEVICE, &mut first, 20);
    let first = parse(&first).unwrap();
    // The device's stream changes SSRC, as after a transfer at the far end.
    let mut switched = packet(0, 900, 123_456, 0x4444);
    pair.send(pair.a, A_DEVICE, &mut switched, 2_500);
    let switched = parse(&switched).unwrap();
    assert_eq!(switched.sequence, first.sequence.wrapping_add(1));
    assert_eq!(switched.timestamp, first.timestamp.wrapping_add(160));
    assert!(switched.marker);
}
