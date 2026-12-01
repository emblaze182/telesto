//! Dialog benchmarks, and the heap memory one dialog holds. The spec's budget
//! is about 240 µs per message, all layers together.

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use sip_dialog::{Action, DialogId, Dialogs, RequestOutcome, SessionTimers, Timers};
use sip_message::{parse_datagram, Limits};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering};

/// Counts live heap bytes, so memory per dialog can be measured.
struct Counting;

static LIVE: AtomicIsize = AtomicIsize::new(0);

// SAFETY: forwards to the system allocator, and only adds counting.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LIVE.fetch_add(layout.size() as isize, Ordering::Relaxed);
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        System.dealloc(pointer, layout)
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const CONTACT: &[u8] = b"<sip:telesto@10.0.0.1:5060>";
const VIA: &[u8] = b"SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKbenchmark";

/// A typical INVITE from a proxy: two Via, one Record-Route, a Contact.
fn invite_text_for(call_id: &str) -> String {
    format!(
        "INVITE sip:svc@10.0.0.1 SIP/2.0\r\n\
         Via: SIP/2.0/UDP 10.0.0.2:5060;branch=z9hG4bKk{call_id}\r\n\
         Via: SIP/2.0/UDP 192.0.2.1:5060;rport=5060;branch=z9hG4bKd{call_id}\r\n\
         Max-Forwards: 69\r\n\
         From: <sip:device-000123@devices.example.com>;tag=a7f3c901\r\n\
         To: <sip:service-centre@example.com>\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 INVITE\r\n\
         Record-Route: <sip:10.0.0.2;lr;ftag=a7f3c901>\r\n\
         Contact: <sip:device-000123@192.0.2.1:5060;transport=udp>\r\n\
         Content-Length: 0\r\n\r\n"
    )
}

fn in_dialog(method: &str, call_id: &str, cseq: u32) -> String {
    format!(
        "{method} sip:telesto@10.0.0.1:5060 SIP/2.0\r\n\
         Via: SIP/2.0/UDP 10.0.0.2:5060;branch=z9hG4bKk{method}{cseq}\r\n\
         From: <sip:device-000123@devices.example.com>;tag=a7f3c901\r\n\
         To: <sip:service-centre@example.com>;tag=us\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: {cseq} {method}\r\n\
         Content-Length: 0\r\n\r\n"
    )
}

const OK: &[u8] = &[b'r'; 500];

fn create(layer: &mut Dialogs<u32>, text: &str, actions: &mut Vec<Action>) -> DialogId {
    let parsed = parse_datagram(text.as_bytes(), &Limits::default()).unwrap();
    let id = layer.uas_create(&parsed, b"us", CONTACT, 1, false).unwrap();
    layer.responded(id, b"INVITE", 1, 200, OK, actions);
    id
}

fn benches(criterion: &mut Criterion) {
    let limits = Limits::default();
    let invite_text = invite_text_for("bench-call");
    let invite = parse_datagram(invite_text.as_bytes(), &limits).unwrap();
    let ack_text = in_dialog("ACK", "bench-call", 1);
    let ack = parse_datagram(ack_text.as_bytes(), &limits).unwrap();
    let bye_text = in_dialog("BYE", "bench-call", 2);
    let bye = parse_datagram(bye_text.as_bytes(), &limits).unwrap();

    // A whole UAS dialog: create, answer 200, take the ACK, take the BYE.
    criterion.bench_function("uas_dialog_lifecycle", |bench| {
        let mut layer: Dialogs<u32> = Dialogs::new(Timers::default());
        let mut actions = Vec::with_capacity(16);
        bench.iter(|| {
            actions.clear();
            let id = layer
                .uas_create(black_box(&invite), b"us", CONTACT, 1, false)
                .unwrap();
            layer.responded(id, b"INVITE", 1, 200, OK, &mut actions);
            layer.receive_request(black_box(&ack), &mut actions);
            let outcome = layer.receive_request(black_box(&bye), &mut actions);
            assert_eq!(outcome, RequestOutcome::Deliver(id));
            black_box(actions.len())
        })
    });

    // The same with session timers on: negotiation, the 2xx headers and the
    // session timer start.
    let timed_text = invite_text_for("bench-call").replacen(
        "Content-Length:",
        "Supported: timer\r\nSession-Expires: 1800\r\nContent-Length:",
        1,
    );
    let timed = parse_datagram(timed_text.as_bytes(), &limits).unwrap();
    criterion.bench_function("uas_dialog_lifecycle_with_session_timers", |bench| {
        let mut layer: Dialogs<u32> =
            Dialogs::with_session_timers(Timers::default(), SessionTimers::default());
        let mut actions = Vec::with_capacity(16);
        bench.iter(|| {
            actions.clear();
            let id = layer
                .uas_create(black_box(&timed), b"us", CONTACT, 1, false)
                .unwrap();
            let mut writer = sip_message::Writer::response(200, b"OK");
            layer.write_session_answer(id, sip_dialog::Refresh::Invite, &mut writer);
            black_box(writer.finish(b""));
            layer.responded(id, b"INVITE", 1, 200, OK, &mut actions);
            layer.receive_request(black_box(&ack), &mut actions);
            let outcome = layer.receive_request(black_box(&bye), &mut actions);
            assert_eq!(outcome, RequestOutcome::Deliver(id));
            black_box(actions.len())
        })
    });

    // Finding the dialog of a request, with 100,000 other dialogs live.
    let mut layer: Dialogs<u32> = Dialogs::new(Timers::default());
    let mut actions = Vec::with_capacity(16);
    for number in 0..100_000 {
        create(
            &mut layer,
            &invite_text_for(&format!("call-{number}")),
            &mut actions,
        );
        actions.clear();
    }
    let id = create(&mut layer, &invite_text, &mut actions);
    let info_text = in_dialog("INFO", "bench-call", 5);
    let info = parse_datagram(info_text.as_bytes(), &limits).unwrap();
    criterion.bench_function("in_dialog_request_with_100k_live", |bench| {
        bench.iter(|| {
            actions.clear();
            black_box(layer.receive_request(black_box(&info), &mut actions))
        })
    });

    // Building a request in the dialog, as BYE or INFO would be.
    criterion.bench_function("build_request", |bench| {
        bench.iter(|| {
            actions.clear();
            black_box(
                layer
                    .request(id, b"INFO", VIA, &[], b"", &mut actions)
                    .unwrap(),
            )
        })
    });

    // Heap memory per confirmed dialog, including its stored 2xx of 500 bytes.
    let before = LIVE.load(Ordering::Relaxed);
    let mut layer: Dialogs<u32> = Dialogs::new(Timers::default());
    let count = 100_000;
    for number in 0..count {
        create(
            &mut layer,
            &invite_text_for(&format!("mem-{number}")),
            &mut actions,
        );
        actions.clear();
    }
    let with_2xx = (LIVE.load(Ordering::Relaxed) - before) / count;
    for number in 0..count {
        let text = in_dialog("ACK", &format!("mem-{number}"), 1);
        let parsed = parse_datagram(text.as_bytes(), &limits).unwrap();
        layer.receive_request(&parsed, &mut actions);
        actions.clear();
    }
    let after_ack = (LIVE.load(Ordering::Relaxed) - before) / count;
    println!("memory per dialog: {with_2xx} bytes waiting for ACK, {after_ack} bytes after ACK");
    black_box(layer.len());
}

criterion_group!(dialogs, benches);
criterion_main!(dialogs);
