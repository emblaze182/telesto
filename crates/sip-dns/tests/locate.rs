//! RFC 3263 as RFC 7984 updates it: from a SIP URI's host to the hops
//! to try, in order, with RFC 2782 for SRV.

use sip_dns::wire::{A, AAAA, NAPTR, SRV};
use sip_dns::{
    locate, Cache, Can, Data, Hop, Key, Limits, Name, Naptr, Outcome, Plan, Srv, Target, Transport,
};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

const ALL: Can = Can {
    udp: true,
    tcp: true,
    tls: true,
    v4: true,
    v6: true,
};

const S: Duration = Duration::from_secs(1);

fn name(text: &str) -> Name {
    Name::new(text).unwrap()
}

fn key(text: &str, rtype: u16) -> Key {
    Key {
        name: name(text),
        rtype,
    }
}

struct Zone {
    cache: Cache,
    t0: Instant,
}

impl Zone {
    fn new() -> Self {
        Self {
            cache: Cache::new(Limits::default()),
            t0: Instant::now(),
        }
    }

    fn put(&mut self, owner: &str, rtype: u16, ttl: u32, records: Vec<Data>) {
        let outcome = if records.is_empty() {
            Outcome::Nothing { ttl: Some(ttl) }
        } else {
            Outcome::Records { ttl, records }
        };
        self.cache.answered(&key(owner, rtype), outcome, self.t0);
    }

    fn none(&mut self, owner: &str, rtype: u16) {
        self.put(owner, rtype, 300, vec![]);
    }

    fn v4(&mut self, owner: &str, addresses: &[&str]) {
        let records = addresses
            .iter()
            .map(|a| Data::A(a.parse().unwrap()))
            .collect();
        self.put(owner, A, 300, records);
    }

    fn v6(&mut self, owner: &str, addresses: &[&str]) {
        let records = addresses
            .iter()
            .map(|a| Data::Aaaa(a.parse().unwrap()))
            .collect();
        self.put(owner, AAAA, 300, records);
    }

    fn srv(&mut self, owner: &str, entries: &[(u16, u16, u16, &str)]) {
        let records = entries
            .iter()
            .map(|&(priority, weight, port, target)| {
                Data::Srv(Srv {
                    priority,
                    weight,
                    port,
                    target: Name::new(target).unwrap(),
                })
            })
            .collect();
        self.put(owner, SRV, 300, records);
    }

    fn naptr(&mut self, owner: &str, entries: &[(u16, u16, &str, &str, &str)]) {
        let records = entries
            .iter()
            .map(|&(order, preference, flags, services, replacement)| {
                Data::Naptr(Naptr {
                    order,
                    preference,
                    flags: flags.into(),
                    services: services.into(),
                    regexp: "".into(),
                    replacement: name(replacement),
                })
            })
            .collect();
        self.put(owner, NAPTR, 300, records);
    }

    fn plan(&self, target: &Target, can: Can) -> Plan {
        let now = self.t0 + S;
        locate(target, can, &self.cache, now, now, 7)
    }
}

fn target(host: &str, port: Option<u16>, transport: Option<Transport>, sips: bool) -> Target {
    Target {
        host: name(host),
        port,
        transport,
        sips,
    }
}

fn hop(transport: Transport, address: &str) -> Hop {
    Hop {
        transport,
        address: address.parse().unwrap(),
    }
}

use Transport::{Tcp, Tls, Udp};

#[test]
fn a_name_with_a_port_takes_both_families_ipv6_first() {
    let mut zone = Zone::new();
    zone.v4("sbc.example", &["192.0.2.1", "192.0.2.2"]);
    zone.v6("sbc.example", &["2001:db8::1"]);
    let plan = zone.plan(&target("sbc.example", Some(5070), None, false), ALL);
    assert!(plan.settled && plan.ask.is_empty());
    assert_eq!(
        plan.hops,
        vec![
            hop(Udp, "[2001:db8::1]:5070"),
            hop(Udp, "192.0.2.1:5070"),
            hop(Udp, "192.0.2.2:5070"),
        ]
    );
    // A family the node cannot use is not asked (RFC 7984 3.1).
    let v4 = Can { v6: false, ..ALL };
    let plan = zone.plan(&target("sbc.example", Some(5070), Some(Tcp), false), v4);
    assert_eq!(
        plan.hops,
        vec![hop(Tcp, "192.0.2.1:5070"), hop(Tcp, "192.0.2.2:5070")]
    );
    // A `sips:` URI with a port: TLS.
    let plan = zone.plan(&target("sbc.example", Some(5071), None, true), v4);
    assert_eq!(plan.hops[0], hop(Tls, "192.0.2.1:5071"));
}

#[test]
fn nothing_cached_asks_the_first_step_and_waits() {
    let zone = Zone::new();
    let plan = zone.plan(&target("sbc.example", Some(5060), None, false), ALL);
    assert!(!plan.settled && plan.hops.is_empty());
    assert_eq!(
        plan.ask,
        vec![key("sbc.example", AAAA), key("sbc.example", A)]
    );
    let plan = zone.plan(&target("example.com", None, None, false), ALL);
    assert_eq!(plan.ask, vec![key("example.com", NAPTR)]);
    let plan = zone.plan(&target("example.com", None, Some(Tcp), false), ALL);
    assert_eq!(plan.ask, vec![key("_sip._tcp.example.com", SRV)]);
}

#[test]
fn a_transport_without_a_port_takes_its_srv_records_in_order() {
    let mut zone = Zone::new();
    zone.srv(
        "_sip._tcp.example.com",
        &[
            (20, 0, 5060, "backup.example.com"),
            (10, 0, 5062, "first.example.com"),
        ],
    );
    zone.v4("first.example.com", &["192.0.2.10"]);
    zone.none("first.example.com", AAAA);
    zone.v4("backup.example.com", &["192.0.2.20"]);
    zone.none("backup.example.com", AAAA);
    let plan = zone.plan(&target("example.com", None, Some(Tcp), false), ALL);
    assert!(plan.settled);
    assert_eq!(
        plan.hops,
        vec![hop(Tcp, "192.0.2.10:5062"), hop(Tcp, "192.0.2.20:5060")]
    );
    // `sips:` and `;transport=tls` ask `_sips._tcp`.
    for (sips, transport) in [(true, Tcp), (true, Tls), (false, Tls)] {
        let mut zone = Zone::new();
        zone.srv("_sips._tcp.example.com", &[(1, 0, 5061, "tls.example.com")]);
        zone.v4("tls.example.com", &["192.0.2.30"]);
        zone.none("tls.example.com", AAAA);
        let t = target("example.com", None, Some(transport), sips);
        assert_eq!(
            zone.plan(&t, ALL).hops,
            vec![hop(Tls, "192.0.2.30:5061")],
            "sips {sips}, {transport:?}"
        );
    }
}

#[test]
fn without_srv_the_name_itself_at_the_default_port() {
    let mut zone = Zone::new();
    zone.none("_sip._udp.example.com", SRV);
    zone.v4("example.com", &["192.0.2.5"]);
    zone.none("example.com", AAAA);
    let plan = zone.plan(&target("example.com", None, Some(Udp), false), ALL);
    assert_eq!(plan.hops, vec![hop(Udp, "192.0.2.5:5060")]);
}

#[test]
fn a_lone_srv_record_for_the_root_says_no_service() {
    let mut zone = Zone::new();
    zone.srv("_sip._udp.example.com", &[(0, 0, 0, ".")]);
    zone.v4("example.com", &["192.0.2.5"]);
    let plan = zone.plan(&target("example.com", None, Some(Udp), false), ALL);
    assert!(plan.settled && plan.hops.is_empty() && plan.ask.is_empty());
}

#[test]
fn weights_order_targets_of_one_priority_at_random_but_alike_for_one_dial() {
    let mut zone = Zone::new();
    zone.srv(
        "_sip._udp.example.com",
        &[
            (10, 0, 5060, "zero.example.com"),
            (10, 1, 5060, "light.example.com"),
            (10, 99, 5060, "heavy.example.com"),
        ],
    );
    for (host, last) in [("zero", 1), ("light", 2), ("heavy", 3)] {
        zone.v4(
            &format!("{host}.example.com"),
            &[&format!("192.0.2.{last}")],
        );
        zone.none(&format!("{host}.example.com"), AAAA);
    }
    let t = target("example.com", None, Some(Udp), false);
    let now = zone.t0 + S;
    let mut heavy_first = 0;
    for seed in 0..200 {
        let plan = locate(&t, ALL, &zone.cache, now, now, seed);
        assert_eq!(plan.hops.len(), 3);
        // The same seed, the same order: a dial's failover keeps it.
        assert_eq!(plan, locate(&t, ALL, &zone.cache, now, now, seed));
        if plan.hops[0].address.ip() == IpAddr::from([192, 0, 2, 3]) {
            heavy_first += 1;
        }
    }
    // 99 in 100 by weight; well over half in 200 draws.
    assert!(heavy_first > 150, "{heavy_first}");
}

#[test]
fn naptr_records_say_the_transports_in_their_order() {
    let mut zone = Zone::new();
    zone.naptr(
        "example.com",
        &[
            (20, 10, "s", "SIP+D2U", "_sip._udp.example.com"),
            (10, 20, "s", "SIP+D2T", "_sip._tcp.example.com"),
            (10, 10, "S", "SIPS+D2T", "_sips._tcp.example.com"),
            // Not for us: SCTP, another protocol, a flag that is not "s".
            (5, 10, "s", "SIP+D2S", "_sip._sctp.example.com"),
            (5, 10, "s", "E2U+sip", "_sip._x.example.com"),
            (5, 10, "a", "SIP+D2U", "a.example.com"),
        ],
    );
    zone.srv("_sips._tcp.example.com", &[(1, 0, 5061, "s.example.com")]);
    zone.srv("_sip._tcp.example.com", &[(1, 0, 5060, "s.example.com")]);
    zone.srv("_sip._udp.example.com", &[(1, 0, 5060, "s.example.com")]);
    zone.v4("s.example.com", &["192.0.2.9"]);
    zone.none("s.example.com", AAAA);
    let plan = zone.plan(&target("example.com", None, None, false), ALL);
    assert!(plan.settled);
    assert_eq!(
        plan.hops,
        vec![
            hop(Tls, "192.0.2.9:5061"),
            hop(Tcp, "192.0.2.9:5060"),
            hop(Udp, "192.0.2.9:5060"),
        ]
    );
    // A node without certificates takes no TLS.
    let plan = zone.plan(
        &target("example.com", None, None, false),
        Can { tls: false, ..ALL },
    );
    assert_eq!(
        plan.hops,
        vec![hop(Tcp, "192.0.2.9:5060"), hop(Udp, "192.0.2.9:5060")]
    );
    // A `sips:` URI only SIPS.
    let plan = zone.plan(&target("example.com", None, None, true), ALL);
    assert_eq!(plan.hops, vec![hop(Tls, "192.0.2.9:5061")]);
}

#[test]
fn a_naptr_replacement_without_srv_falls_back_to_the_name_itself() {
    let mut zone = Zone::new();
    zone.naptr(
        "example.com",
        &[(1, 1, "s", "SIP+D2T", "_sip._tcp.example.com")],
    );
    zone.none("_sip._tcp.example.com", SRV);
    zone.v4("example.com", &["192.0.2.4"]);
    zone.none("example.com", AAAA);
    let plan = zone.plan(&target("example.com", None, None, false), ALL);
    assert_eq!(plan.hops, vec![hop(Tcp, "192.0.2.4:5060")]);
}

#[test]
fn without_naptr_each_transport_srv_is_asked_tls_first() {
    let mut zone = Zone::new();
    zone.none("example.com", NAPTR);
    let plan = zone.plan(&target("example.com", None, None, false), ALL);
    assert!(!plan.settled);
    assert_eq!(
        plan.ask,
        vec![
            key("_sips._tcp.example.com", SRV),
            key("_sip._tcp.example.com", SRV),
            key("_sip._udp.example.com", SRV),
        ]
    );
    zone.none("_sips._tcp.example.com", SRV);
    zone.srv("_sip._tcp.example.com", &[(1, 0, 5080, "t.example.com")]);
    zone.srv("_sip._udp.example.com", &[(1, 0, 5090, "u.example.com")]);
    zone.v4("t.example.com", &["192.0.2.80"]);
    zone.none("t.example.com", AAAA);
    zone.v4("u.example.com", &["192.0.2.90"]);
    zone.none("u.example.com", AAAA);
    let plan = zone.plan(&target("example.com", None, None, false), ALL);
    assert_eq!(
        plan.hops,
        vec![hop(Tcp, "192.0.2.80:5080"), hop(Udp, "192.0.2.90:5090")]
    );
}

#[test]
fn with_no_records_at_all_udp_for_sip_and_tls_for_sips() {
    for (sips, expected) in [
        (false, hop(Udp, "192.0.2.3:5060")),
        (true, hop(Tls, "192.0.2.3:5061")),
    ] {
        let mut zone = Zone::new();
        zone.none("example.com", NAPTR);
        for service in ["_sips._tcp", "_sip._tcp", "_sip._udp"] {
            zone.none(&format!("{service}.example.com"), SRV);
        }
        zone.v4("example.com", &["192.0.2.3"]);
        zone.none("example.com", AAAA);
        let plan = zone.plan(&target("example.com", None, None, sips), ALL);
        assert_eq!(plan.hops, vec![expected], "sips {sips}");
        assert!(plan.settled);
    }
}

#[test]
fn hops_wait_for_an_earlier_one_but_every_expired_entry_is_asked_at_once() {
    let mut zone = Zone::new();
    // TTL 60 for the first target, 600 for the rest: at 120 s the first
    // target's addresses have expired, the second's have not.
    zone.srv(
        "_sip._udp.example.com",
        &[
            (10, 0, 5060, "one.example.com"),
            (20, 0, 5060, "two.example.com"),
        ],
    );
    zone.put(
        "one.example.com",
        A,
        60,
        vec![Data::A("192.0.2.1".parse().unwrap())],
    );
    zone.put("one.example.com", AAAA, 60, vec![]);
    zone.put(
        "two.example.com",
        A,
        600,
        vec![Data::A("192.0.2.2".parse().unwrap())],
    );
    zone.put("two.example.com", AAAA, 600, vec![]);
    let t = target("example.com", None, Some(Udp), false);
    let now = zone.t0 + 120 * S;
    let plan = locate(&t, ALL, &zone.cache, now, now, 1);
    // The first target's are asked again; the second's are fresh, but the
    // first comes first.
    assert!(!plan.settled && plan.hops.is_empty());
    assert_eq!(
        plan.ask,
        vec![key("one.example.com", AAAA), key("one.example.com", A)]
    );
    // Every expired step of the tree is asked at once, from what it said
    // before: the SRV and both targets' addresses.
    let now = zone.t0 + 400 * S;
    let plan = locate(&t, ALL, &zone.cache, now, now, 1);
    assert_eq!(
        plan.ask,
        vec![
            key("_sip._udp.example.com", SRV),
            key("one.example.com", AAAA),
            key("one.example.com", A),
        ]
    );
    let now = zone.t0 + 700 * S;
    let plan = locate(&t, ALL, &zone.cache, now, now, 1);
    assert_eq!(
        plan.ask,
        vec![
            key("_sip._udp.example.com", SRV),
            key("one.example.com", AAAA),
            key("one.example.com", A),
            key("two.example.com", AAAA),
            key("two.example.com", A),
        ]
    );
}

#[test]
fn the_first_hop_goes_at_once_while_the_later_ones_are_refreshed() {
    let mut zone = Zone::new();
    zone.srv(
        "_sip._udp.example.com",
        &[
            (10, 0, 5060, "one.example.com"),
            (20, 0, 5060, "two.example.com"),
        ],
    );
    zone.put(
        "one.example.com",
        A,
        600,
        vec![Data::A("192.0.2.1".parse().unwrap())],
    );
    zone.put("one.example.com", AAAA, 600, vec![]);
    zone.put(
        "two.example.com",
        A,
        60,
        vec![Data::A("192.0.2.2".parse().unwrap())],
    );
    zone.put("two.example.com", AAAA, 60, vec![]);
    let t = target("example.com", None, Some(Udp), false);
    let now = zone.t0 + 120 * S;
    let plan = locate(&t, ALL, &zone.cache, now, now, 1);
    assert_eq!(plan.hops, vec![hop(Udp, "192.0.2.1:5060")]);
    assert!(!plan.settled);
    assert_eq!(
        plan.ask,
        vec![key("two.example.com", AAAA), key("two.example.com", A)]
    );
}

#[test]
fn a_name_that_fails_is_passed_over_for_the_next() {
    let mut zone = Zone::new();
    zone.srv(
        "_sip._udp.example.com",
        &[
            (10, 0, 5060, "gone.example.com"),
            (20, 0, 5060, "two.example.com"),
        ],
    );
    let gone_a = key("gone.example.com", A);
    let gone_aaaa = key("gone.example.com", AAAA);
    zone.cache.asking(&gone_a, zone.t0);
    zone.cache.failed(&gone_a, zone.t0);
    zone.cache.answered(&gone_aaaa, Outcome::Failed, zone.t0);
    zone.v4("two.example.com", &["192.0.2.2"]);
    zone.none("two.example.com", AAAA);
    let plan = zone.plan(&target("example.com", None, Some(Udp), false), ALL);
    assert!(plan.settled);
    assert_eq!(plan.hops, vec![hop(Udp, "192.0.2.2:5060")]);
}

#[test]
fn the_same_address_twice_is_one_hop() {
    let mut zone = Zone::new();
    zone.srv(
        "_sip._udp.example.com",
        &[
            (10, 0, 5060, "a.example.com"),
            (20, 0, 5060, "b.example.com"),
        ],
    );
    for host in ["a", "b"] {
        zone.v4(&format!("{host}.example.com"), &["192.0.2.1"]);
        zone.none(&format!("{host}.example.com"), AAAA);
    }
    let plan = zone.plan(&target("example.com", None, Some(Udp), false), ALL);
    assert_eq!(plan.hops, vec![hop(Udp, "192.0.2.1:5060")]);
}

#[test]
fn sips_never_goes_over_udp() {
    let zone = Zone::new();
    let plan = zone.plan(&target("example.com", None, Some(Udp), true), ALL);
    assert!(plan.settled && plan.hops.is_empty() && plan.ask.is_empty());
    let _ = SocketAddr::from(([0, 0, 0, 0], 0));
}
