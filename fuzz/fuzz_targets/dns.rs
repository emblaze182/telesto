//! The DNS reader, given any bytes as an answer from a server: it must
//! not panic, and what it reads must read the same once written again.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sip_dns::wire;

fuzz_target!(|data: &[u8]| {
    let Ok(message) = wire::parse(data) else {
        return;
    };
    if let Some((name, rtype)) = message.question.clone() {
        let _ = message.outcome(&name, rtype);
        let _ = message.answers_query(message.id, &name, rtype);
    }
    let again = wire::parse(&wire::encode(&message)).expect("what was read is written readably");
    assert_eq!(again, message, "written again, it reads otherwise");
});
