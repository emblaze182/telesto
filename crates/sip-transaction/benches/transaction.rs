//! Transaction benchmarks. The spec's first target is 20 µs for a transaction
//! step.

use criterion::{black_box, criterion_group, criterion_main, BatchSize, Criterion};
use sip_message::{parse_datagram, Limits};
use sip_transaction::{Action, RequestOutcome, Timer, Timers, Transactions, Transport};

const INVITE: &[u8] = b"INVITE sip:b@example.com SIP/2.0\r\n\
Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKbenchmark1234\r\n\
From: <sip:a@example.com>;tag=f\r\nTo: <sip:b@example.com>\r\n\
Call-ID: bench@192.0.2.1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";

const RESPONSE: &[u8] = &[b'r'; 400];

fn benches(criterion: &mut Criterion) {
    let limits = Limits::default();
    let invite = parse_datagram(INVITE, &limits).unwrap();

    // A whole server transaction, as the fast path sees it: new request, 100,
    // 180, 200 and the end of Timer L.
    criterion.bench_function("server_invite_lifecycle", |bench| {
        let mut layer: Transactions<u32> = Transactions::new(Timers::default());
        let mut actions = Vec::with_capacity(16);
        bench.iter(|| {
            actions.clear();
            let RequestOutcome::New(id) =
                layer.receive_request(black_box(&invite), 1, Transport::Unreliable, &mut actions)
            else {
                panic!("expected a new transaction");
            };
            layer.respond(id, 100, RESPONSE, &mut actions);
            layer.respond(id, 180, RESPONSE, &mut actions);
            layer.respond(id, 200, RESPONSE, &mut actions);
            layer.timer(id, Timer::L, &mut actions);
            black_box(actions.len())
        })
    });

    // Absorbing a retransmission, with many other transactions live. This is
    // what a storm of repeats costs.
    criterion.bench_function("absorb_repeat_with_100k_live", |bench| {
        let mut layer: Transactions<u32> = Transactions::new(Timers::default());
        let mut actions: Vec<Action> = Vec::with_capacity(16);
        for number in 0..100_000 {
            let text = format!(
                "INVITE sip:b@example.com SIP/2.0\r\n\
                 Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK{number}\r\n\
                 From: <sip:a@example.com>;tag=f\r\nTo: <sip:b@example.com>\r\n\
                 Call-ID: {number}\r\nCSeq: 1 INVITE\r\n\r\n"
            );
            let parsed = parse_datagram(text.as_bytes(), &limits).unwrap();
            layer.receive_request(&parsed, 1, Transport::Unreliable, &mut actions);
            actions.clear();
        }
        let RequestOutcome::New(id) =
            layer.receive_request(&invite, 1, Transport::Unreliable, &mut actions)
        else {
            panic!("expected a new transaction");
        };
        layer.respond(id, 100, RESPONSE, &mut actions);
        bench.iter(|| {
            actions.clear();
            black_box(layer.receive_request(
                black_box(&invite),
                1,
                Transport::Unreliable,
                &mut actions,
            ))
        })
    });

    // A timer that no longer applies, which replaces cancelling it.
    criterion.bench_function("stale_timer", |bench| {
        bench.iter_batched_ref(
            || {
                let mut layer: Transactions<u32> = Transactions::new(Timers::default());
                let mut actions = Vec::with_capacity(16);
                let RequestOutcome::New(id) =
                    layer.receive_request(&invite, 1, Transport::Reliable, &mut actions)
                else {
                    panic!("expected a new transaction");
                };
                (layer, actions, id)
            },
            |(layer, actions, id)| layer.timer(*id, Timer::H, actions),
            BatchSize::SmallInput,
        )
    });
}

criterion_group!(transactions, benches);
criterion_main!(transactions);
