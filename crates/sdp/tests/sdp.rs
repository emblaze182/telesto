//! SDP as devices and peers send it, and as telesto writes it.

use sdp::{
    accept_crypto, answered_crypto, parse, write, Audio, Codec, Crypto, CryptoError, Description,
    Direction, Error, Limits, Refusal, Stream, WriteFormat,
};
use srtp::{MasterKey, Suite};
use std::net::IpAddr;

fn limits() -> Limits {
    Limits::default()
}

/// An offer in the shape common SIP phones send: Opus, G.711, DTMF events,
/// SDES with an MKI line first, a video stream, LF line ends on some lines.
const PHONE_OFFER: &str = "v=0\r\n\
o=user 1234 5678 IN IP4 192.0.2.10\r\n\
s=call\r\n\
c=IN IP4 192.0.2.10\r\n\
t=0 0\r\n\
a=sendrecv\r\n\
m=audio 40000 RTP/SAVP 111 0 8 101 18\r\n\
a=rtpmap:111 opus/48000/2\r\n\
a=fmtp:111 useinbandfec=1; maxaveragebitrate=24000\r\n\
a=rtpmap:101 telephone-event/48000\r\n\
a=fmtp:101 0-15\r\n\
a=rtpmap:18 G729/8000\r\n\
a=ptime:20\n\
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz|2^20|1:4\r\n\
a=crypto:2 AES_CM_128_HMAC_SHA1_32 inline:NzB4d1BINUAvLEw6UzF3WSJ+PSdFcGdUJShpX1Zj|2^31\r\n\
a=rtcp-mux\r\n\
m=video 40002 RTP/AVP 96\r\n\
c=IN IP4 192.0.2.11\r\n\
a=rtpmap:96 VP8/90000\r\n\
a=recvonly\r\n";

#[test]
fn reads_a_phone_offer() {
    let sdp = parse(PHONE_OFFER.as_bytes(), &limits()).unwrap();
    let origin = sdp.origin();
    assert_eq!((origin.session_id, origin.version), (1234, 5678));
    assert_eq!(sdp.media_count(), 2);

    let audio = sdp.media(0).unwrap();
    assert_eq!(
        (audio.kind(), audio.port(), audio.proto()),
        ("audio", 40000, "RTP/SAVP")
    );
    assert_eq!(
        audio.address(),
        Some("192.0.2.10".parse::<IpAddr>().unwrap())
    );
    assert_eq!(audio.direction(), Direction::SendRecv);
    assert!(audio.rtcp_mux());
    assert_eq!(audio.ptime(), Some(20));
    // G.729 is skipped; PCMU and PCMA come from their static types.
    let formats: Vec<_> = audio
        .audio_formats()
        .map(|f| (f.payload_type, f.codec, f.clock_rate))
        .collect();
    assert_eq!(
        formats,
        [
            (111, Codec::Opus, 48_000),
            (0, Codec::Pcmu, 8_000),
            (8, Codec::Pcma, 8_000),
            (101, Codec::TelephoneEvent, 48_000),
        ]
    );
    assert_eq!(
        audio.audio_formats().next().unwrap().fmtp,
        Some("useinbandfec=1; maxaveragebitrate=24000")
    );

    // The MKI line is skipped; the second, with a lifetime, is accepted.
    let crypto: Vec<_> = audio.crypto().collect();
    assert_eq!(crypto[0], Err(CryptoError::Mki));
    let accepted = accept_crypto(&audio).unwrap().unwrap();
    assert_eq!(
        (accepted.tag, accepted.suite, accepted.lifetime),
        (2, Suite::AesCm128HmacSha1_32, Some(1 << 31))
    );

    let video = sdp.media(1).unwrap();
    assert_eq!(video.kind(), "video");
    assert_eq!(
        video.address(),
        Some("192.0.2.11".parse::<IpAddr>().unwrap())
    );
    assert_eq!(video.direction(), Direction::RecvOnly);
    assert!(!video.rtcp_mux());
    assert_eq!(video.audio_formats().count(), 0);
}

#[test]
fn refuses_what_is_not_sdp() {
    let refused = |text: &str| parse(text.as_bytes(), &limits()).err();
    assert_eq!(refused(""), Some(Error::Malformed));
    assert_eq!(
        refused("v=1\r\no=- 1 1 IN IP4 1.2.3.4\r\ns=-\r\n"),
        Some(Error::Malformed)
    );
    assert_eq!(
        refused("o=- 1 1 IN IP4 1.2.3.4\r\nv=0\r\ns=-\r\n"),
        Some(Error::Malformed)
    );
    assert_eq!(
        refused("v=0\r\no=- x 1 IN IP4 1.2.3.4\r\ns=-\r\n"),
        Some(Error::BadOrigin)
    );
    assert_eq!(
        refused("v=0\r\no=- 1 1 IN IP4 1.2.3.4\r\ns=-\r\nx=what\r\n"),
        Some(Error::Malformed)
    );
    assert_eq!(
        refused("v=0\r\no=- 1 1 IN IP4 1.2.3.4\r\ns=-\r\nm=audio\r\n"),
        Some(Error::BadMedia)
    );
    assert_eq!(
        refused("v=0\r\no=- 1 1 IN IP4 1.2.3.4\r\ns=-\r\nm=audio 99999 RTP/AVP 0\r\n"),
        Some(Error::BadMedia)
    );
    assert_eq!(
        refused("v=0\r\no=- 1 1 IN IP4 1.2.3.4\r\ns=-\r\nnot a line\r\n"),
        Some(Error::Malformed)
    );
    assert!(parse(&[0xff, 0xfe], &limits()).is_err());
}

#[test]
fn enforces_limits_before_reading() {
    let base = "v=0\r\no=- 1 1 IN IP4 1.2.3.4\r\ns=-\r\n";
    let tight = Limits {
        max_size: 200,
        max_line: 60,
        max_lines: 10,
        max_media: 2,
        max_formats: 4,
    };
    let refused = |text: String| parse(text.as_bytes(), &tight).err();
    assert_eq!(
        refused(format!("{base}{}", "a=x\r\n".repeat(50))),
        Some(Error::TooLarge)
    );
    assert_eq!(
        refused(format!("{base}a={}\r\n", "x".repeat(70))),
        Some(Error::TooLarge)
    );
    assert_eq!(
        refused(format!("{base}{}", "a=x\r\n".repeat(8))),
        Some(Error::TooLarge)
    );
    assert_eq!(
        refused(format!("{base}{}", "m=audio 1 RTP/AVP 0\r\n".repeat(3))),
        Some(Error::TooLarge)
    );
    assert_eq!(
        refused(format!("{base}m=audio 1 RTP/AVP 0 1 2 3 4\r\n")),
        Some(Error::TooLarge)
    );
    assert!(parse(
        format!("{base}m=audio 1 RTP/AVP 0 1 2 3\r\n").as_bytes(),
        &tight
    )
    .is_ok());
}

#[test]
fn crypto_lines_follow_rfc_4568() {
    let key = "WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz";
    let line = |rest: &str| Crypto::parse(&format!("1 AES_CM_128_HMAC_SHA1_80 inline:{key}{rest}"));
    assert_eq!(line("").unwrap().lifetime, None);
    assert_eq!(line("|1048576").unwrap().lifetime, Some(1 << 20));
    assert_eq!(line("|2^48").unwrap().lifetime, Some(1 << 48));
    assert_eq!(line("|2^49"), Err(CryptoError::Lifetime));
    assert_eq!(line("|0"), Err(CryptoError::Lifetime));
    assert_eq!(line("|007"), Err(CryptoError::Malformed));
    assert_eq!(line("|1:4"), Err(CryptoError::Mki));
    assert_eq!(line(";inline:abc"), Err(CryptoError::Mki));
    assert_eq!(line(" KDR=1"), Err(CryptoError::SessionParameters));
    assert_eq!(
        Crypto::parse(&format!("1 F8_128_HMAC_SHA1_80 inline:{key}")),
        Err(CryptoError::UnknownSuite)
    );
    // 29 bytes of key and salt instead of 30.
    assert_eq!(
        Crypto::parse("1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubA"),
        Err(CryptoError::Malformed)
    );
    // Suite names are case-insensitive.
    assert!(Crypto::parse(&format!("1 aes_cm_128_hmac_sha1_80 inline:{key}")).is_ok());
}

fn our_key(seed: u8) -> Crypto {
    Crypto {
        tag: 2,
        suite: Suite::AesCm128HmacSha1_32,
        key: MasterKey::from_bytes(&[seed; 30]),
        lifetime: None,
    }
}

fn written(crypto: Option<Crypto>, rtcp_mux: bool) -> String {
    let formats = [
        WriteFormat {
            payload_type: 111,
            codec: Codec::Opus,
            clock_rate: 48_000,
            fmtp: Some("useinbandfec=1"),
        },
        WriteFormat {
            payload_type: 101,
            codec: Codec::TelephoneEvent,
            clock_rate: 48_000,
            fmtp: Some("0-15"),
        },
    ];
    let media = [
        Stream::Audio(Audio {
            port: 20_000,
            formats: &formats,
            direction: Direction::SendRecv,
            rtcp_mux,
            crypto,
            ptime: Some(20),
            maxptime: None,
        }),
        Stream::Refused {
            kind: "video",
            proto: "RTP/AVP",
            format: "96",
        },
    ];
    let mut out = String::new();
    write(
        &Description {
            session_id: 42,
            version: 7,
            address: "198.51.100.5".parse().unwrap(),
            media: &media,
        },
        &mut out,
    );
    out
}

#[test]
fn writes_what_it_reads() {
    let text = written(Some(our_key(9)), true);
    assert!(text.starts_with(
        "v=0\r\no=- 42 7 IN IP4 198.51.100.5\r\ns=-\r\nc=IN IP4 198.51.100.5\r\nt=0 0\r\n"
    ));
    let sdp = parse(text.as_bytes(), &limits()).unwrap();
    let audio = sdp.media(0).unwrap();
    assert_eq!((audio.port(), audio.proto()), (20_000, "RTP/SAVP"));
    assert!(audio.rtcp_mux());
    assert_eq!(audio.ptime(), Some(20));
    let formats: Vec<_> = audio.audio_formats().collect();
    assert_eq!(formats.len(), 2);
    assert_eq!(formats[0].fmtp, Some("useinbandfec=1"));
    assert_eq!(audio.rtpmap("111"), Some("opus/48000/2"));
    assert_eq!(accept_crypto(&audio).unwrap(), Some(our_key(9)));
    let video = sdp.media(1).unwrap();
    assert_eq!((video.kind(), video.port()), ("video", 0));
}

#[test]
fn answers_to_our_offer_are_checked() {
    let offered = our_key(9);
    let answer_with = |crypto: Option<Crypto>| written(crypto, true);
    let check = |text: String| {
        let sdp = parse(text.as_bytes(), &limits()).unwrap();
        answered_crypto(Some(&offered), &sdp.media(0).unwrap())
    };
    assert_eq!(check(answer_with(Some(our_key(4)))), Ok(Some(our_key(4))));
    assert_eq!(check(answer_with(Some(our_key(9)))), Err(Refusal::SameKey));
    let mut other_tag = our_key(4);
    other_tag.tag = 1;
    assert_eq!(
        check(answer_with(Some(other_tag))),
        Err(Refusal::KeyNotOffered)
    );
    assert_eq!(check(answer_with(None)), Err(Refusal::Protocol));

    // Two crypto lines in an answer.
    let doubled = answer_with(Some(our_key(4))).replace("a=crypto:", "a=crypto:2 AES_CM_128_HMAC_SHA1_32 inline:BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE\r\na=crypto:");
    assert_eq!(check(doubled), Err(Refusal::KeyNotOffered));
}

#[test]
fn plain_and_unknown_protocols() {
    let plain = written(None, false);
    let sdp = parse(plain.as_bytes(), &limits()).unwrap();
    let audio = sdp.media(0).unwrap();
    assert_eq!(audio.proto(), "RTP/AVP");
    assert!(!audio.rtcp_mux());
    assert_eq!(accept_crypto(&audio), Ok(None));
    assert_eq!(answered_crypto(None, &audio), Ok(None));
    let webrtc = plain.replace("RTP/AVP", "UDP/TLS/RTP/SAVPF");
    let sdp = parse(webrtc.as_bytes(), &limits()).unwrap();
    assert_eq!(
        accept_crypto(&sdp.media(0).unwrap()),
        Err(Refusal::Protocol)
    );
    // SAVP with no usable line.
    let unusable = PHONE_OFFER.replace("a=crypto:2", "a=crypto:2x");
    let sdp = parse(unusable.as_bytes(), &limits()).unwrap();
    assert_eq!(
        accept_crypto(&sdp.media(0).unwrap()),
        Err(Refusal::NoUsableKey)
    );
}

#[test]
fn session_level_defaults_apply_to_media() {
    let text = "v=0\r\no=- 1 1 IN IP6 2001:db8::1\r\ns=-\r\nc=IN IP6 2001:db8::1\r\nt=0 0\r\na=inactive\r\nm=audio 5000 RTP/AVP 8\r\n";
    let sdp = parse(text.as_bytes(), &limits()).unwrap();
    let audio = sdp.media(0).unwrap();
    assert_eq!(
        audio.address(),
        Some("2001:db8::1".parse::<IpAddr>().unwrap())
    );
    assert_eq!(audio.direction(), Direction::Inactive);
    assert_eq!(audio.direction().answer(), Direction::Inactive);
    assert_eq!(Direction::SendOnly.answer(), Direction::RecvOnly);
    // An address family that does not match its address is not used.
    let wrong = text.replace("c=IN IP6", "c=IN IP4");
    let sdp = parse(wrong.as_bytes(), &limits()).unwrap();
    assert_eq!(sdp.media(0).unwrap().address(), None);
}

#[test]
fn any_bytes_are_read_without_panic() {
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let good = PHONE_OFFER.as_bytes();
    for round in 0..100_000 {
        let mut bytes = good[..(next() as usize) % (good.len() + 1)].to_vec();
        for _ in 0..(next() % 6) {
            if !bytes.is_empty() {
                let at = (next() as usize) % bytes.len();
                bytes[at] = if round % 2 == 0 {
                    next() as u8
                } else {
                    b" =:/|\r\n0a"[(next() % 9) as usize]
                };
            }
        }
        if let Ok(sdp) = parse(&bytes, &limits()) {
            let _ = sdp.origin();
            let _ = sdp.connection();
            for media in sdp.all_media() {
                let _ = (
                    media.kind(),
                    media.port(),
                    media.proto(),
                    media.address(),
                    media.direction(),
                );
                let _ = (media.rtcp_mux(), media.ptime(), media.maxptime());
                let _ = media.audio_formats().count();
                let _ = media.crypto().count();
                let _ = accept_crypto(&media);
            }
        }
    }
}
