//! The cache: every answer for its TTL and no longer, a refresh that
//! fails as RFC 8767 lets it, and nothing tracked between uses.

use sip_dns::wire::{A, SRV};
use sip_dns::{Cache, Data, Found, Key, Limits, Name, Outcome};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

fn key(name: &str) -> Key {
    Key {
        name: Name::new(name).unwrap(),
        rtype: A,
    }
}

fn address(last: u8) -> Outcome {
    Outcome::Records {
        ttl: 60,
        records: vec![Data::A(Ipv4Addr::new(192, 0, 2, last))],
    }
}

fn records(ttl: u32) -> Outcome {
    Outcome::Records {
        ttl,
        records: vec![Data::A(Ipv4Addr::new(192, 0, 2, 1))],
    }
}

const S: Duration = Duration::from_secs(1);

#[test]
fn an_answer_is_used_for_its_ttl_and_then_asked_again() {
    let mut cache = Cache::new(Limits::default());
    let t0 = Instant::now();
    let k = key("a.example");
    let look = cache.look(&k, t0, t0);
    assert!(look.ask && !look.settled && look.found.is_none());
    assert!(cache.asking(&k, t0));
    // Out: waited for, not asked twice.
    let look = cache.look(&k, t0, t0);
    assert!(!look.ask && !look.settled);
    cache.answered(&k, address(1), t0 + S);
    // For a dial that began later, fresh until the TTL is over.
    let later = t0 + 2 * S;
    let look = cache.look(&k, t0 + 60 * S, later);
    assert!(look.settled && !look.ask && !look.stale);
    assert_eq!(
        look.found,
        Some(&Found::Records(vec![Data::A(Ipv4Addr::new(192, 0, 2, 1))]))
    );
    let look = cache.look(&k, t0 + 61 * S, later);
    assert!(look.ask && !look.settled && look.found.is_none());
    // What it said is still known, to walk on from.
    assert!(look.known.is_some());
}

#[test]
fn ttls_are_capped_where_the_rules_let_them_be() {
    let mut cache = Cache::new(Limits::default());
    let t0 = Instant::now();
    let after = t0 + S;
    // Positive: 7 days (RFC 8767 4), a value with the top bit set too.
    for ttl in [30 * 86_400, 0x8000_0010] {
        let k = key(&format!("t{ttl}.example"));
        cache.answered(&k, records(ttl), t0);
        assert!(cache
            .look(&k, t0 + 7 * 86_400 * S - S, after)
            .found
            .is_some());
        assert!(cache.look(&k, t0 + 7 * 86_400 * S, after).found.is_none());
    }
    // Negative: an hour at most (RFC 2308 5).
    let k = key("none.example");
    cache.answered(&k, Outcome::Nothing { ttl: Some(86_400) }, t0);
    assert_eq!(
        cache.look(&k, t0 + 3_599 * S, after).found,
        Some(&Found::Nothing)
    );
    assert!(cache.look(&k, t0 + 3_600 * S, after).ask);
}

#[test]
fn a_ttl_of_zero_serves_only_the_dials_that_waited_for_it() {
    let mut cache = Cache::new(Limits::default());
    let t0 = Instant::now();
    let k = key("zero.example");
    cache.asking(&k, t0);
    cache.answered(&k, records(0), t0 + S);
    // A dial that began before the answer takes it, even later on.
    assert!(cache.look(&k, t0 + 30 * S, t0).found.is_some());
    // One that begins after it asks again.
    let look = cache.look(&k, t0 + 2 * S, t0 + 2 * S);
    assert!(look.ask && look.found.is_none());
    // And a negative answer without an SOA likewise: not kept.
    let k = key("nothing.example");
    cache.answered(&k, Outcome::Nothing { ttl: None }, t0 + S);
    assert_eq!(cache.look(&k, t0 + 5 * S, t0).found, Some(&Found::Nothing));
    assert!(cache.look(&k, t0 + 5 * S, t0 + 2 * S).ask);
}

#[test]
fn a_refresh_that_is_late_or_fails_lets_the_old_answer_serve_a_day() {
    let mut cache = Cache::new(Limits::default());
    let t0 = Instant::now();
    let since = t0 + 70 * S;
    let k = key("stale.example");
    cache.answered(&k, address(1), t0);
    // Expired at 60 s; asked again at 70 s.
    let at = t0 + 70 * S;
    assert!(cache.look(&k, at, since).ask);
    cache.asking(&k, at);
    // Within 1.8 s the refresh is waited for.
    let look = cache.look(&k, at + Duration::from_millis(1_799), since);
    assert!(!look.settled && look.found.is_none() && !look.ask);
    // Then the old answer serves, while the refresh is still out.
    let look = cache.look(&k, at + Duration::from_millis(1_800), since);
    assert!(look.settled && look.stale && look.found.is_some() && !look.ask);
    // The refresh fails: the old answer serves, and it is not asked again
    // for 30 s.
    cache.failed(&k, at + 5 * S);
    let look = cache.look(&k, at + 34 * S, since);
    assert!(look.settled && look.stale && look.found.is_some() && !look.ask);
    let look = cache.look(&k, at + 35 * S, since);
    assert!(look.settled && look.stale && look.found.is_some() && look.ask);
    // A day after it expired, the old answer is gone.
    let day = t0 + 60 * S + 86_400 * S;
    let look = cache.look(&k, day - S, since);
    assert!(look.found.is_some());
    let look = cache.look(&k, day, since);
    assert!(look.found.is_none() && look.ask && !look.settled);
    // A refresh that answers puts it right again.
    cache.asking(&k, day);
    cache.answered(&k, address(2), day + S);
    let look = cache.look(&k, day + 2 * S, since);
    assert!(look.settled && !look.stale);
    assert_eq!(
        look.found,
        Some(&Found::Records(vec![Data::A(Ipv4Addr::new(192, 0, 2, 2))]))
    );
}

#[test]
fn a_name_never_answered_fails_for_30_seconds_then_is_asked_again() {
    let mut cache = Cache::new(Limits::default());
    let t0 = Instant::now();
    let k = key("down.example");
    cache.asking(&k, t0);
    cache.failed(&k, t0 + 5 * S);
    let look = cache.look(&k, t0 + 6 * S, t0);
    assert!(look.settled && look.found.is_none() && !look.ask);
    let look = cache.look(&k, t0 + 35 * S, t0);
    assert!(!look.settled && look.ask);
    // Failed is how a server failure is told too.
    let k = key("servfail.example");
    cache.asking(&k, t0);
    cache.answered(&k, Outcome::Failed, t0 + S);
    assert!(cache.look(&k, t0 + 2 * S, t0).settled);
}

#[test]
fn a_ttl_of_zero_is_never_served_stale() {
    let mut cache = Cache::new(Limits::default());
    let t0 = Instant::now();
    let k = key("once.example");
    cache.answered(&k, records(0), t0);
    cache.asking(&k, t0 + S);
    cache.failed(&k, t0 + 2 * S);
    let look = cache.look(&k, t0 + 3 * S, t0 + S);
    assert!(look.found.is_none() && look.settled);
}

#[test]
fn the_cache_holds_a_bounded_number_of_names() {
    let limits = Limits {
        most_names: 3,
        ..Limits::default()
    };
    let mut cache = Cache::new(limits);
    let t0 = Instant::now();
    for (index, ttl) in [(0, 300), (1, 100), (2, 200)] {
        cache.answered(&key(&format!("n{index}.example")), records(ttl), t0);
    }
    assert_eq!(cache.len(), 3);
    // A fourth takes the place of the one that expires first.
    cache.answered(&key("n3.example"), records(50), t0);
    assert_eq!(cache.len(), 3);
    let after = t0 + S;
    assert!(cache.look(&key("n1.example"), after, after).found.is_none());
    for kept in ["n0.example", "n2.example", "n3.example"] {
        assert!(
            cache.look(&key(kept), after, after).found.is_some(),
            "{kept}"
        );
    }
    // A name being asked is never put out.
    for name in ["n0.example", "n2.example", "n3.example"] {
        assert!(cache.asking(&key(name), after));
    }
    assert!(!cache.asking(&key("n4.example"), after));
}

#[test]
fn old_names_are_swept_once_they_can_serve_no_more() {
    let mut cache = Cache::new(Limits::default());
    let t0 = Instant::now();
    cache.answered(&key("old.example"), records(60), t0);
    cache.answered(&key("new.example"), records(86_400), t0);
    cache.sweep(t0 + 60 * S + 86_400 * S - S);
    assert_eq!(cache.len(), 2);
    cache.sweep(t0 + 60 * S + 86_400 * S);
    assert_eq!(cache.len(), 1);
    assert!(!cache.is_empty());
    // One being asked stays.
    let k = key("asked.example");
    cache.asking(&k, t0);
    cache.sweep(t0 + 1_000_000 * S);
    assert_eq!(cache.len(), 1);
    assert!(cache.look(&k, t0 + 1_000_000 * S, t0).found.is_none());
    let _ = SRV;
}
