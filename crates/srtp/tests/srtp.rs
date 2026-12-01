//! SRTP against reference vectors from RFC 3711 and libsrtp. Each test is
//! generic over [`Backend`], so another library can be checked the same way.

use srtp::{Backend, Error, MasterKey, Receiver, Sender, Suite, RTCP_OVERHEAD};

fn hex(text: &str) -> Vec<u8> {
    let text: String = text.split_whitespace().collect();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The key of libsrtp's `srtp_validate` test: RFC 3711 B.3's master key and
/// salt.
fn libsrtp_key() -> MasterKey {
    let bytes: [u8; 30] = hex("e1f97a0d3e018be0d64fa32c06de4139 0ec675ad498afeebb6960b3aabe6")
        .try_into()
        .unwrap();
    MasterKey::from_bytes(&bytes)
}

fn other_key() -> MasterKey {
    let mut bytes = [0u8; 30];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(37).wrapping_add(11);
    }
    MasterKey::from_bytes(&bytes)
}

/// An RTP packet with room for the tag.
fn rtp(sequence: u16, ssrc: u32, payload: usize) -> (Vec<u8>, usize) {
    let mut packet = vec![0x80, 0x00];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&(u32::from(sequence) * 160).to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend((0..payload).map(|i| i as u8));
    let length = packet.len();
    packet.resize(length + srtp::MAX_OVERHEAD, 0);
    (packet, length)
}

/// RFC 3711 B.2: the AES-CM keystream, including the end of a 16-bit counter.
fn aes_cm_keystream<B: Backend>() {
    let aes = B::aes(&hex("2B7E151628AED2A6ABF7158809CF4F3C").try_into().unwrap());
    let iv: [u8; 16] = hex("F0F1F2F3F4F5F6F7F8F9FAFBFCFD0000").try_into().unwrap();
    let mut stream = vec![0u8; 0xff02 * 16];
    B::ctr_xor(&aes, &iv, &mut stream);
    let block = |n: usize| stream[n * 16..n * 16 + 16].to_vec();
    assert_eq!(block(0), hex("E03EAD0935C95E80E166B16DD92B4EB4"));
    assert_eq!(block(1), hex("D23513162B02D0F72A43A2FE4A5F97AB"));
    assert_eq!(block(2), hex("41E95B3BB0A2E8DD477901E4FCA894C0"));
    assert_eq!(block(0xfeff), hex("EC8CDF7398607CB0F2D21675EA9EA1E4"));
    assert_eq!(block(0xff00), hex("362B7C3C6773516318A077D7FC5073AE"));
    assert_eq!(block(0xff01), hex("6A2CC3787889374FBEB4C81B17BA6C44"));
}

/// libsrtp `srtp_validate`: one SRTP and one SRTCP packet with
/// `AES_CM_128_HMAC_SHA1_80`, protected and unprotected.
fn libsrtp_reference<B: Backend>() {
    let rtp_plain = hex("800f1234decafbadcafebabe abababababababababababababababab");
    let rtp_cipher =
        hex("800f1234decafbadcafebabe 4e55dc4ce79978d88ca4d215949d2402 b78d6acc99ea179b8dbb");
    let rtcp_plain = hex("81c8000bcafebabe abababababababababababababababab");
    let rtcp_cipher =
        hex("81c8000bcafebabe 7128035be487b9bdbef89041f977a5a8 80000001 993e08cd54d6c1230798");
    let suite = Suite::AesCm128HmacSha1_80;
    let mut sender = Sender::<B>::new(suite, &libsrtp_key());
    let mut receiver = Receiver::<B>::new(suite, &libsrtp_key());

    let mut buffer = rtp_plain.clone();
    buffer.resize(64, 0);
    let length = sender.protect_rtp(&mut buffer, rtp_plain.len()).unwrap();
    assert_eq!(buffer[..length], rtp_cipher[..]);
    let length = receiver.unprotect_rtp(&mut buffer[..length]).unwrap();
    assert_eq!(buffer[..length], rtp_plain[..]);

    let mut buffer = rtcp_plain.clone();
    buffer.resize(64, 0);
    let length = sender.protect_rtcp(&mut buffer, rtcp_plain.len()).unwrap();
    assert_eq!(buffer[..length], rtcp_cipher[..]);
    let length = receiver.unprotect_rtcp(&mut buffer[..length]).unwrap();
    assert_eq!(buffer[..length], rtcp_plain[..]);
}

/// The 32-bit suite encrypts the same way and keeps the first 4 tag bytes.
fn short_tag<B: Backend>() {
    let (mut long, length) = rtp(7, 42, 160);
    let mut short = long.clone();
    let long_length = Sender::<B>::new(Suite::AesCm128HmacSha1_80, &other_key())
        .protect_rtp(&mut long, length)
        .unwrap();
    let short_length = Sender::<B>::new(Suite::AesCm128HmacSha1_32, &other_key())
        .protect_rtp(&mut short, length)
        .unwrap();
    assert_eq!(long_length, length + 10);
    assert_eq!(short_length, length + 4);
    assert_eq!(short[..short_length], long[..short_length]);

    let mut receiver = Receiver::<B>::new(Suite::AesCm128HmacSha1_32, &other_key());
    assert_eq!(
        receiver.unprotect_rtp(&mut short[..short_length]),
        Ok(length)
    );
}

/// Tampering, a wrong key and a replay are all refused, and leave the receiver
/// able to take the genuine packet.
fn refuses_bad_packets<B: Backend>() {
    let suite = Suite::AesCm128HmacSha1_80;
    let mut sender = Sender::<B>::new(suite, &other_key());
    let mut receiver = Receiver::<B>::new(suite, &other_key());
    let (mut packet, length) = rtp(100, 9, 160);
    let length = sender.protect_rtp(&mut packet, length).unwrap();
    let genuine = packet[..length].to_vec();

    for position in [1, 20, length - 1] {
        let mut changed = genuine.clone();
        changed[position] ^= 0x01;
        assert_eq!(
            receiver.unprotect_rtp(&mut changed),
            Err(Error::Authentication)
        );
        let mut wrong_key = Receiver::<B>::new(suite, &libsrtp_key());
        assert_eq!(
            wrong_key.unprotect_rtp(&mut genuine.clone()),
            Err(Error::Authentication)
        );
    }
    assert_eq!(
        receiver.unprotect_rtp(&mut genuine.clone()),
        Ok(length - 10)
    );
    assert_eq!(
        receiver.unprotect_rtp(&mut genuine.clone()),
        Err(Error::Replay)
    );
    assert_eq!(
        receiver.unprotect_rtp(&mut [0x80, 0, 0]),
        Err(Error::Malformed)
    );

    let (mut rtcp, rtcp_length) = (vec![0x81, 0xc8, 0, 1, 0, 0, 0, 9, 1, 2, 3, 4], 12);
    rtcp.resize(rtcp_length + RTCP_OVERHEAD, 0);
    let rtcp_length = sender.protect_rtcp(&mut rtcp, rtcp_length).unwrap();
    let mut changed = rtcp.clone();
    changed[9] ^= 0x80;
    assert_eq!(
        receiver.unprotect_rtcp(&mut changed),
        Err(Error::Authentication)
    );
    assert_eq!(
        receiver.unprotect_rtcp(&mut rtcp.clone()[..rtcp_length]),
        Ok(12)
    );
    assert_eq!(
        receiver.unprotect_rtcp(&mut rtcp[..rtcp_length]),
        Err(Error::Replay)
    );
}

/// Across a sequence wrap, with reordering on both sides of it, sender and
/// receiver agree on the rollover counter.
fn rollover_and_reordering<B: Backend>() {
    let suite = Suite::AesCm128HmacSha1_80;
    let mut sender = Sender::<B>::new(suite, &other_key());
    let mut receiver = Receiver::<B>::new(suite, &other_key());
    let order: Vec<u16> = vec![65530, 65531, 65533, 65532, 65534, 0, 65535, 1, 3, 2, 4];
    let mut protected = Vec::new();
    for &sequence in &order {
        let (mut packet, length) = rtp(sequence, 5, 40);
        let length = sender.protect_rtp(&mut packet, length).unwrap();
        packet.truncate(length);
        protected.push(packet);
    }
    for (packet, &sequence) in protected.iter_mut().zip(&order) {
        let length = receiver
            .unprotect_rtp(packet)
            .unwrap_or_else(|error| panic!("sequence {sequence}: {error:?}"));
        let (plain, plain_length) = rtp(sequence, 5, 40);
        assert_eq!(packet[..length], plain[..plain_length]);
    }
}

/// CSRCs and a header extension stay in clear; only the payload is encrypted.
fn header_extension_stays_clear<B: Backend>() {
    // One CSRC, then a 1-word extension.
    let mut packet = hex("91000001 00000000 00000005 0000000a bede0001 10ff0000 aabbccdd");
    let length = packet.len();
    packet.resize(length + 10, 0);
    let plain = packet.clone();
    Sender::<B>::new(Suite::AesCm128HmacSha1_80, &other_key())
        .protect_rtp(&mut packet, length)
        .unwrap();
    assert_eq!(packet[..24], plain[..24]);
    assert_ne!(packet[24..28], plain[24..28]);
}

/// A sender serves one SSRC, and needs room for the tag.
fn sender_limits<B: Backend>() {
    let mut sender = Sender::<B>::new(Suite::AesCm128HmacSha1_80, &other_key());
    let (mut packet, length) = rtp(1, 77, 20);
    assert_eq!(
        sender.protect_rtp(&mut packet[..length + 9], length),
        Err(Error::NoRoom)
    );
    sender.protect_rtp(&mut packet, length).unwrap();
    let (mut packet, length) = rtp(2, 78, 20);
    assert_eq!(
        sender.protect_rtp(&mut packet, length),
        Err(Error::OtherSsrc)
    );
}

/// A receiver moves to a new SSRC only once a packet from it authenticates.
fn receiver_changes_ssrc_after_authentication<B: Backend>() {
    let suite = Suite::AesCm128HmacSha1_80;
    let mut receiver = Receiver::<B>::new(suite, &other_key());
    let mut first = Sender::<B>::new(suite, &other_key());
    let mut second = Sender::<B>::new(suite, &other_key());
    let send = |sender: &mut Sender<B>, sequence: u16, ssrc: u32| {
        let (mut packet, length) = rtp(sequence, ssrc, 20);
        let length = sender.protect_rtp(&mut packet, length).unwrap();
        packet.truncate(length);
        packet
    };
    let a1 = send(&mut first, 1000, 1);
    let a2 = send(&mut first, 1001, 1);
    let b1 = send(&mut second, 5, 2);
    let mut forged = send(&mut second, 6, 2);
    forged[15] ^= 1;

    assert!(receiver.unprotect_rtp(&mut a1.clone()).is_ok());
    assert_eq!(
        receiver.unprotect_rtp(&mut forged),
        Err(Error::Authentication)
    );
    // The forgery did not reset the window of SSRC 1.
    assert_eq!(receiver.unprotect_rtp(&mut a1.clone()), Err(Error::Replay));
    assert!(receiver.unprotect_rtp(&mut b1.clone()).is_ok());
    assert!(receiver.unprotect_rtp(&mut a2.clone()).is_ok());
}

/// A peer that switches SSRC under one key keeps its replay protection for
/// each stream: an old packet of either SSRC is refused after the switch,
/// for SRTP and SRTCP alike. With one window, replaying an old packet of the
/// other SSRC reset it, and every recent packet could then be replayed.
fn replay_windows_survive_ssrc_switches<B: Backend>() {
    let suite = Suite::AesCm128HmacSha1_80;
    let mut receiver = Receiver::<B>::new(suite, &other_key());
    let mut senders: Vec<Sender<B>> = (0..6)
        .map(|_| Sender::<B>::new(suite, &other_key()))
        .collect();
    let mut send = |ssrc: u32, sequence: u16| {
        let (mut packet, length) = rtp(sequence, ssrc, 20);
        let length = senders[ssrc as usize]
            .protect_rtp(&mut packet, length)
            .unwrap();
        packet.truncate(length);
        packet
    };
    let a = [send(1, 100), send(1, 101), send(1, 102)];
    let b = [send(2, 7), send(2, 8)];
    // Music on hold: SSRC 1, then 2, then 1 again.
    for packet in a.iter().chain(&b) {
        receiver.unprotect_rtp(&mut packet.clone()).unwrap();
    }
    let back = send(1, 103);
    receiver.unprotect_rtp(&mut back.clone()).unwrap();
    // The attack: an old packet of SSRC 2, then SSRC 1's recent ones.
    assert_eq!(
        receiver.unprotect_rtp(&mut b[0].clone()),
        Err(Error::Replay)
    );
    for packet in a.iter().chain([&back]) {
        assert_eq!(
            receiver.unprotect_rtp(&mut packet.clone()),
            Err(Error::Replay)
        );
    }
    // New packets of either stream still pass.
    receiver.unprotect_rtp(&mut send(2, 9)).unwrap();
    receiver.unprotect_rtp(&mut send(1, 104)).unwrap();

    // More SSRCs than windows: the one used longest ago gives way, the
    // others keep theirs.
    let c = send(3, 1);
    let d = send(4, 1);
    let e = send(5, 1);
    for packet in [&c, &d, &e] {
        receiver.unprotect_rtp(&mut packet.clone()).unwrap();
    }
    for packet in [&c, &d, &e] {
        assert_eq!(
            receiver.unprotect_rtp(&mut packet.clone()),
            Err(Error::Replay)
        );
    }
    assert_eq!(
        receiver.unprotect_rtp(&mut send(1, 104 - 1)),
        Err(Error::Replay)
    );

    // SRTCP keeps a window per SSRC too.
    let mut rtcp_sender_a = Sender::<B>::new(suite, &other_key());
    let mut rtcp_sender_b = Sender::<B>::new(suite, &other_key());
    let rtcp = |sender: &mut Sender<B>, ssrc: u32| {
        let (mut packet, length) = rtp(0, ssrc, 20);
        packet[1] = 200; // a sender report
        packet[4..8].copy_from_slice(&ssrc.to_be_bytes()); // its SSRC
        let length = sender.protect_rtcp(&mut packet, length).unwrap();
        packet.truncate(length);
        packet
    };
    let ra = rtcp(&mut rtcp_sender_a, 1);
    let rb = rtcp(&mut rtcp_sender_b, 2);
    receiver.unprotect_rtcp(&mut ra.clone()).unwrap();
    receiver.unprotect_rtcp(&mut rb.clone()).unwrap();
    assert_eq!(receiver.unprotect_rtcp(&mut ra.clone()), Err(Error::Replay));
    assert_eq!(receiver.unprotect_rtcp(&mut rb.clone()), Err(Error::Replay));
}

/// A key with a lifetime protects and accepts that many packets of each kind,
/// and no more (RFC 4568 6.1).
fn lifetime_is_enforced<B: Backend>() {
    let suite = Suite::AesCm128HmacSha1_80;
    let mut sender = Sender::<B>::new(suite, &other_key());
    let mut receiver = Receiver::<B>::new(suite, &other_key());
    sender.set_lifetime(3);
    receiver.set_lifetime(3);
    let mut protected = Vec::new();
    for n in 0..3u16 {
        let (mut packet, length) = rtp(n, 3, 20);
        let length = sender.protect_rtp(&mut packet, length).unwrap();
        packet.truncate(length);
        protected.push(packet);
    }
    let (mut fourth, length) = rtp(3, 3, 20);
    assert_eq!(
        sender.protect_rtp(&mut fourth, length),
        Err(Error::Exhausted)
    );
    for packet in &protected {
        receiver.unprotect_rtp(&mut packet.clone()).unwrap();
    }
    // A fourth packet under the same key, from another sender, is refused.
    let mut other = Sender::<B>::new(suite, &other_key());
    let (mut packet, length) = rtp(9, 3, 20);
    let length = other.protect_rtp(&mut packet, length).unwrap();
    assert_eq!(
        receiver.unprotect_rtp(&mut packet[..length]),
        Err(Error::Exhausted)
    );

    for _ in 0..3 {
        let (mut packet, length) = rtp(0, 3, 20);
        sender.protect_rtcp(&mut packet, length).unwrap();
    }
    let (mut packet, length) = rtp(0, 3, 20);
    assert_eq!(
        sender.protect_rtcp(&mut packet, length),
        Err(Error::Exhausted)
    );
}

macro_rules! for_backend {
    ($module:ident, $backend:ty) => {
        mod $module {
            type B = $backend;
            #[test]
            fn aes_cm_keystream() {
                super::aes_cm_keystream::<B>();
            }
            #[test]
            fn libsrtp_reference() {
                super::libsrtp_reference::<B>();
            }
            #[test]
            fn short_tag() {
                super::short_tag::<B>();
            }
            #[test]
            fn refuses_bad_packets() {
                super::refuses_bad_packets::<B>();
            }
            #[test]
            fn rollover_and_reordering() {
                super::rollover_and_reordering::<B>();
            }
            #[test]
            fn header_extension_stays_clear() {
                super::header_extension_stays_clear::<B>();
            }
            #[test]
            fn sender_limits() {
                super::sender_limits::<B>();
            }
            #[test]
            fn receiver_changes_ssrc_after_authentication() {
                super::receiver_changes_ssrc_after_authentication::<B>();
            }
            #[test]
            fn replay_windows_survive_ssrc_switches() {
                super::replay_windows_survive_ssrc_switches::<B>();
            }
            #[test]
            fn lifetime_is_enforced() {
                super::lifetime_is_enforced::<B>();
            }
        }
    };
}

for_backend!(rustcrypto, srtp::RustCrypto);
