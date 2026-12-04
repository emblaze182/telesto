//! The DNS message format: questions as telesto asks them, answers as
//! servers send them.

use sip_dns::wire::{self, encode, parse, query, A, AAAA, NAPTR, OPT, PAYLOAD, SRV};
use sip_dns::{Data, Malformed, Message, Name, Naptr, Outcome, Record, Srv};
use std::net::{Ipv4Addr, Ipv6Addr};

fn name(text: &str) -> Name {
    Name::new(text).unwrap()
}

fn record(owner: &str, ttl: u32, data: Data) -> Record {
    Record {
        name: name(owner),
        ttl,
        data,
    }
}

fn answer(rcode: u8, asked: (&str, u16), answers: Vec<Record>, authority: Vec<Record>) -> Message {
    Message {
        id: 0x1234,
        response: true,
        truncated: false,
        rcode,
        question: Some((name(asked.0), asked.1)),
        answers,
        authority,
    }
}

#[test]
fn names_are_kept_lower_case_without_the_last_dot() {
    assert_eq!(name("Carrier.EXAMPLE.com.").as_str(), "carrier.example.com");
    assert_eq!(
        name("_sip._udp.example.com").as_str(),
        "_sip._udp.example.com"
    );
    assert!(Name::new(".").unwrap().is_root());
    assert!(Name::new("").unwrap().is_root());
    // A label of 64, an empty label, a character no host has.
    assert_eq!(Name::new(&format!("{}.com", "a".repeat(64))), None);
    assert_eq!(Name::new("a..com"), None);
    assert_eq!(Name::new("a b.com"), None);
    assert_eq!(Name::new("a\u{e9}.com"), None);
    // 253 characters at most.
    let long = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61),
    ]
    .join(".");
    assert_eq!(long.len(), 253);
    assert!(Name::new(&long).is_some());
    assert_eq!(Name::new(&format!("{long}e")), None);
}

#[test]
fn a_query_asks_for_recursion_with_one_question_and_edns() {
    let bytes = query(0xbeef, &name("Example.com"), SRV);
    // ID, flags with RD only, one question, no answers, one OPT.
    assert_eq!(
        &bytes[..12],
        &[0xbe, 0xef, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]
    );
    let question = [
        &[7][..],
        b"example",
        &[3],
        b"com",
        &[0],
        &SRV.to_be_bytes(),
        &[0, 1],
    ]
    .concat();
    assert_eq!(&bytes[12..12 + question.len()], &question[..]);
    let opt = &bytes[12 + question.len()..];
    let mut expected = vec![0];
    expected.extend_from_slice(&OPT.to_be_bytes());
    expected.extend_from_slice(&PAYLOAD.to_be_bytes());
    expected.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    assert_eq!(opt, &expected[..]);
}

#[test]
fn every_kind_of_record_reads_back_as_it_was_written() {
    let message = answer(
        0,
        ("example.com", NAPTR),
        vec![
            record("example.com", 300, Data::A(Ipv4Addr::new(192, 0, 2, 1))),
            record(
                "example.com",
                300,
                Data::Aaaa("2001:db8::1".parse().unwrap()),
            ),
            record("alias.example.com", 60, Data::Cname(name("example.com"))),
            record(
                "_sip._udp.example.com",
                120,
                Data::Srv(Srv {
                    priority: 10,
                    weight: 60,
                    port: 5060,
                    target: name("sip1.example.com"),
                }),
            ),
            record(
                "example.com",
                3600,
                Data::Naptr(Naptr {
                    order: 50,
                    preference: 51,
                    flags: "s".into(),
                    services: "SIPS+D2T".into(),
                    regexp: "".into(),
                    replacement: name("_sips._tcp.example.com"),
                }),
            ),
        ],
        vec![record("example.com", 900, Data::Soa { minimum: 600 })],
    );
    assert_eq!(parse(&encode(&message)), Ok(message));
}

#[test]
fn a_name_may_point_back_to_one_said_before() {
    // The answer's owner is a pointer to the question's name at 12.
    let mut bytes = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    bytes.extend_from_slice(&[3, b'w', b'w', b'w', 7]);
    bytes.extend_from_slice(b"example");
    bytes.extend_from_slice(&[3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
    bytes.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
    // And an SRV whose target ends in a pointer to "example.com" at 16.
    bytes[7] = 2;
    bytes.extend_from_slice(&[
        0xc0, 12, 0, 33, 0, 1, 0, 0, 0, 60, 0, 12, 0, 1, 0, 2, 0x13, 0xc4,
    ]);
    bytes.extend_from_slice(&[3, b's', b'i', b'p', 0xc0, 16]);
    let message = parse(&bytes).unwrap();
    assert_eq!(message.question, Some((name("www.example.com"), A)));
    assert_eq!(
        message.answers,
        vec![
            record("www.example.com", 60, Data::A(Ipv4Addr::new(192, 0, 2, 7))),
            record(
                "www.example.com",
                60,
                Data::Srv(Srv {
                    priority: 1,
                    weight: 2,
                    port: 5060,
                    target: name("sip.example.com"),
                })
            ),
        ]
    );
}

#[test]
fn broken_messages_are_refused_not_followed() {
    let header = |answers: u8| vec![0x12, 0x34, 0x81, 0x80, 0, 0, 0, answers, 0, 0, 0, 0];
    // A pointer to itself, a pointer forward, one that leads round in a
    // circle through a label.
    for name in [vec![0xc0, 12], vec![0xc0, 40], vec![1, b'a', 0xc0, 12]] {
        let mut bytes = header(1);
        bytes.extend_from_slice(&name);
        bytes.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
        bytes.resize(bytes.len().max(48), 0);
        assert_eq!(parse(&bytes), Err(Malformed), "{name:?}");
    }
    // Cut short anywhere.
    let whole = encode(&answer(
        0,
        ("example.com", A),
        vec![record("example.com", 60, Data::A(Ipv4Addr::LOCALHOST))],
        vec![],
    ));
    for end in 0..whole.len() {
        assert_eq!(parse(&whole[..end]), Err(Malformed), "cut at {end}");
    }
    // A label type DNS no longer uses.
    let mut bytes = header(1);
    bytes.extend_from_slice(&[0x41, 0]);
    bytes.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
    assert_eq!(parse(&bytes), Err(Malformed));
}

#[test]
fn records_of_other_kinds_and_classes_are_passed_over() {
    let mut bytes = vec![0x12, 0x34, 0x81, 0x80, 0, 0, 0, 3, 0, 0, 0, 0];
    // TXT, then an A in class CH, then an A in IN.
    for (rtype, class) in [(16u16, 1u16), (1, 3), (1, 1)] {
        bytes.extend_from_slice(&[1, b'a', 0]);
        bytes.extend_from_slice(&rtype.to_be_bytes());
        bytes.extend_from_slice(&class.to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 60, 0, 4, 10, 0, 0, 1]);
    }
    let message = parse(&bytes).unwrap();
    assert_eq!(
        message.answers,
        vec![record("a", 60, Data::A(Ipv4Addr::new(10, 0, 0, 1)))]
    );
}

/// A NAPTR's flags, services and regexp are ASCII (RFC 3403 4.1): one
/// with other bytes there is passed over, not read as other text.
#[test]
fn a_naptr_with_text_that_is_not_ascii_is_passed_over() {
    let mut bytes = vec![0x12, 0x34, 0x81, 0x80, 0, 0, 0, 2, 0, 0, 0, 0];
    for services in [&b"SIP+D2\xff"[..], b"SIP+D2U"] {
        let mut data = vec![0, 10, 0, 1, 1, b's'];
        data.push(services.len() as u8);
        data.extend_from_slice(services);
        data.extend_from_slice(&[0, 4, b'_', b's', b'i', b'p', 0]);
        bytes.extend_from_slice(&[1, b'a', 0]);
        bytes.extend_from_slice(&NAPTR.to_be_bytes());
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 60]);
        bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&data);
    }
    let message = parse(&bytes).unwrap();
    assert_eq!(
        message.answers,
        vec![record(
            "a",
            60,
            Data::Naptr(Naptr {
                order: 10,
                preference: 1,
                flags: "s".into(),
                services: "SIP+D2U".into(),
                regexp: "".into(),
                replacement: name("_sip"),
            })
        )]
    );
}

#[test]
fn an_answer_is_taken_only_for_the_question_asked() {
    let message = answer(0, ("example.com", SRV), vec![], vec![]);
    assert!(message.answers_query(0x1234, &name("EXAMPLE.com"), SRV));
    assert!(!message.answers_query(0x1235, &name("example.com"), SRV));
    assert!(!message.answers_query(0x1234, &name("example.net"), SRV));
    assert!(!message.answers_query(0x1234, &name("example.com"), A));
    let asked = Message {
        response: false,
        ..message
    };
    assert!(!asked.answers_query(0x1234, &name("example.com"), SRV));
}

#[test]
fn records_are_found_through_aliases_with_the_lowest_ttl() {
    let message = answer(
        0,
        ("sip.example.com", AAAA),
        vec![
            record(
                "sip.example.com",
                600,
                Data::Cname(name("host.example.net")),
            ),
            record(
                "host.example.net",
                90,
                Data::Cname(name("real.example.org")),
            ),
            record("real.example.org", 300, Data::Aaaa(Ipv6Addr::LOCALHOST)),
            record(
                "real.example.org",
                200,
                Data::Aaaa("2001:db8::2".parse().unwrap()),
            ),
            // Not on the way: never taken.
            record(
                "other.example.org",
                5,
                Data::Aaaa("2001:db8::3".parse().unwrap()),
            ),
        ],
        vec![],
    );
    assert_eq!(
        message.outcome(&name("sip.example.com"), AAAA),
        Outcome::Records {
            ttl: 90,
            records: vec![
                Data::Aaaa(Ipv6Addr::LOCALHOST),
                Data::Aaaa("2001:db8::2".parse().unwrap())
            ],
        }
    );
}

#[test]
fn none_is_kept_as_long_as_the_zone_says_and_never_without_it() {
    let soa = |ttl, minimum| vec![record("example.com", ttl, Data::Soa { minimum })];
    // NODATA and NXDOMAIN: the lesser of the SOA's TTL and its MINIMUM
    // (RFC 2308 5).
    for rcode in [0, 3] {
        assert_eq!(
            answer(rcode, ("example.com", SRV), vec![], soa(3600, 300))
                .outcome(&name("example.com"), SRV),
            Outcome::Nothing { ttl: Some(300) }
        );
        assert_eq!(
            answer(rcode, ("example.com", SRV), vec![], soa(60, 300))
                .outcome(&name("example.com"), SRV),
            Outcome::Nothing { ttl: Some(60) }
        );
        assert_eq!(
            answer(rcode, ("example.com", SRV), vec![], vec![]).outcome(&name("example.com"), SRV),
            Outcome::Nothing { ttl: None }
        );
    }
    // An alias whose name has no such record.
    assert_eq!(
        answer(
            0,
            ("example.com", A),
            vec![record("example.com", 60, Data::Cname(name("example.net")))],
            soa(100, 100)
        )
        .outcome(&name("example.com"), A),
        Outcome::Nothing { ttl: Some(100) }
    );
}

#[test]
fn a_server_failure_or_a_cut_answer_tells_nothing() {
    for rcode in [1, 2, 4, 5] {
        assert_eq!(
            answer(rcode, ("example.com", A), vec![], vec![]).outcome(&name("example.com"), A),
            Outcome::Failed
        );
    }
    let cut = Message {
        truncated: true,
        ..answer(0, ("example.com", A), vec![], vec![])
    };
    assert_eq!(cut.outcome(&name("example.com"), A), Outcome::Failed);
    // A truncated answer is read as far as its header.
    let mut bytes = encode(&cut);
    bytes.truncate(12);
    bytes[5] = 0;
    let read = parse(&bytes).unwrap();
    assert!(read.truncated);
    assert_eq!(read.id, 0x1234);
}

#[test]
fn aliases_in_a_circle_end() {
    let message = answer(
        0,
        ("a.example", A),
        vec![
            record("a.example", 60, Data::Cname(name("b.example"))),
            record("b.example", 60, Data::Cname(name("a.example"))),
        ],
        vec![],
    );
    assert_eq!(message.outcome(&name("a.example"), A), Outcome::Failed);
}

#[test]
fn the_type_of_each_record() {
    assert_eq!(Data::A(Ipv4Addr::LOCALHOST).rtype(), wire::A);
    assert_eq!(Data::Aaaa(Ipv6Addr::LOCALHOST).rtype(), wire::AAAA);
    assert_eq!(Data::Cname(Name::root()).rtype(), wire::CNAME);
    assert_eq!(Data::Soa { minimum: 0 }.rtype(), wire::SOA);
}
