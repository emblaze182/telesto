//! Parser benchmarks. The spec's first target is 10 µs to parse a message.

use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};
use sip_message::{parse_datagram, HeaderId, Limits};

const REALISTIC_INVITE: &[u8] = b"INVITE sip:bob@example.com SIP/2.0\r\n\
Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKproxy1\r\n\
Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bKabc123;rport\r\n\
Max-Forwards: 69\r\n\
Record-Route: <sip:192.0.2.1;lr>\r\n\
From: \"Alice\" <sip:alice@example.com>;tag=from1\r\n\
To: <sip:bob@example.com>\r\n\
Call-ID: call-1@192.0.2.10\r\n\
CSeq: 1 INVITE\r\n\
Contact: <sip:alice@192.0.2.10:5060>\r\n\
Allow: INVITE, ACK, CANCEL, BYE, OPTIONS, UPDATE\r\n\
Supported: timer, replaces\r\n\
User-Agent: telesto-bench/1.0\r\n\
Content-Type: application/sdp\r\n\
Content-Length: 143\r\n\
\r\n\
v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n\
m=audio 40000 RTP/AVP 111 0\r\na=rtpmap:111 opus/48000/2\r\na=rtpmap:0 PCMU/8000\r\n";

const SMALL_RESPONSE: &[u8] = b"SIP/2.0 100 Trying\r\n\
Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bKabc123;rport=5060;received=192.0.2.10\r\n\
From: \"Alice\" <sip:alice@example.com>;tag=from1\r\n\
To: <sip:bob@example.com>\r\n\
Call-ID: call-1@192.0.2.10\r\n\
CSeq: 1 INVITE\r\n\
Content-Length: 0\r\n\
\r\n";

const GARBAGE: &[u8] =
    b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03 not sip at all, just noise from a scanner";

fn benches(criterion: &mut Criterion) {
    let limits = Limits::default();

    let mut group = criterion.benchmark_group("parse");

    group.throughput(Throughput::Bytes(REALISTIC_INVITE.len() as u64));
    group.bench_function("realistic_invite", |bench| {
        bench.iter(|| {
            parse_datagram(black_box(REALISTIC_INVITE), &limits)
                .unwrap()
                .cseq
                .number
        })
    });

    group.throughput(Throughput::Bytes(SMALL_RESPONSE.len() as u64));
    group.bench_function("small_response", |bench| {
        bench.iter(|| {
            parse_datagram(black_box(SMALL_RESPONSE), &limits)
                .unwrap()
                .cseq
                .number
        })
    });

    // Refusing bad traffic must stay far cheaper than accepting good traffic.
    group.throughput(Throughput::Bytes(GARBAGE.len() as u64));
    group.bench_function("reject_garbage", |bench| {
        bench.iter(|| parse_datagram(black_box(GARBAGE), &limits).is_err())
    });

    group.finish();

    let message = parse_datagram(REALISTIC_INVITE, &limits).unwrap();
    criterion.bench_function("lookup/contact_on_demand", |bench| {
        bench.iter(|| black_box(&message).header(HeaderId::Contact).is_some())
    });
}

criterion_group!(parser, benches);
criterion_main!(parser);
