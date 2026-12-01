//! SDP cost per call: reading a phone's offer as the session layer will
//! (checks, formats, crypto), and writing an answer.
//!
//! Run with `cargo bench -p sdp`.

use criterion::{black_box, Criterion};
use sdp::{
    accept_crypto, parse, write, Audio, Codec, Crypto, Description, Direction, Limits, Stream,
    WriteFormat,
};
use srtp::{MasterKey, Suite};
use std::time::Duration;

const OFFER: &str = "v=0\r\n\
o=user 1234 5678 IN IP4 192.0.2.10\r\n\
s=call\r\n\
c=IN IP4 192.0.2.10\r\n\
t=0 0\r\n\
m=audio 40000 RTP/SAVP 111 0 8 101\r\n\
a=rtpmap:111 opus/48000/2\r\n\
a=fmtp:111 useinbandfec=1; maxaveragebitrate=24000\r\n\
a=rtpmap:0 PCMU/8000\r\n\
a=rtpmap:8 PCMA/8000\r\n\
a=rtpmap:101 telephone-event/48000\r\n\
a=fmtp:101 0-15\r\n\
a=ptime:20\r\n\
a=sendrecv\r\n\
a=rtcp-mux\r\n\
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz|2^31\r\n";

fn main() {
    let mut criterion = Criterion::default()
        .measurement_time(Duration::from_secs(3))
        .configure_from_args();
    let limits = Limits::default();

    // The parts of read_offer, to show where its time goes.
    criterion.bench_function("parts/check", |bencher| {
        bencher.iter(|| {
            black_box(
                parse(black_box(OFFER.as_bytes()), &limits)
                    .unwrap()
                    .media_count(),
            )
        });
    });
    let sdp = parse(OFFER.as_bytes(), &limits).unwrap();
    let audio = sdp.media(0).unwrap();
    criterion.bench_function("parts/fields", |bencher| {
        bencher.iter(|| {
            black_box((
                audio.address(),
                audio.port(),
                audio.direction(),
                audio.rtcp_mux(),
            ))
        });
    });
    criterion.bench_function("parts/formats", |bencher| {
        bencher.iter(|| black_box(audio.audio_formats().count()));
    });
    criterion.bench_function("parts/crypto", |bencher| {
        bencher.iter(|| black_box(accept_crypto(&audio).unwrap()));
    });

    criterion.bench_function("read_offer", |bencher| {
        bencher.iter(|| {
            let sdp = parse(black_box(OFFER.as_bytes()), &limits).unwrap();
            let audio = sdp.media(0).unwrap();
            let formats = audio.audio_formats().count();
            let key = accept_crypto(&audio).unwrap();
            black_box((
                audio.address(),
                audio.port(),
                audio.direction(),
                audio.rtcp_mux(),
                formats,
                key,
            ))
        });
    });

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
    let crypto = Crypto {
        tag: 1,
        suite: Suite::AesCm128HmacSha1_80,
        key: MasterKey::from_bytes(&[7; 30]),
        lifetime: None,
    };
    criterion.bench_function("write_answer", |bencher| {
        let mut out = String::with_capacity(512);
        bencher.iter(|| {
            out.clear();
            let media = [Stream::Audio(Audio {
                port: 20_000,
                formats: &formats,
                direction: Direction::SendRecv,
                rtcp_mux: true,
                crypto: Some(crypto),
                ptime: Some(20),
                maxptime: None,
            })];
            write(
                &Description {
                    session_id: 42,
                    version: 1,
                    address: "198.51.100.5".parse().unwrap(),
                    media: &media,
                },
                &mut out,
            );
            black_box(out.len())
        });
    });
    criterion.final_summary();
}
