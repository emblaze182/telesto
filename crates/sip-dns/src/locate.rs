//! From a SIP URI's host to the hops to try, in order: RFC 3263 as RFC
//! 7984 updates it, with RFC 2782 for SRV. Nothing of our own is added.
//!
//! - **A port**: the name's addresses, over the transport given, else
//!   UDP, or TLS for `sips:` (4.1, 4.2).
//! - **A transport and no port**: its SRV records (`_sip._udp`,
//!   `_sip._tcp`, `_sips._tcp`), else the name at the default port.
//! - **Neither**: NAPTR. Only `SIP+D2U`, `SIP+D2T` and `SIPS+D2T` with
//!   the flag `s` are taken, only `SIPS+` for `sips:`, TLS only where the
//!   node can, ordered by order and preference; each leads to SRV. With
//!   no NAPTR that applies, the SRV records of each transport the node
//!   can use, TLS first as 4.1 prefers SIPS; with none at all, the name
//!   at the default port, UDP for `sip:` and TLS for `sips:`.
//! - **Addresses**: A and AAAA of each name, those of a family the node
//!   cannot use not asked (RFC 7984 3.1); IPv6 first, as RFC 6724's
//!   default policy orders them; never mixed across SRV targets (7984 4).
//! - **SRV order** (RFC 2782): lowest priority first, and within one at
//!   random by weight, those of weight 0 first. The draw comes from the
//!   dial's seed, so each look of one dial finds the same order.
//!
//! **Hops are a prefix.** A hop is listed only when every step before it
//! in the order is known: a target whose addresses are still being asked
//! holds back those after it, as a lower priority must not go first. But
//! every step that has expired is asked at once, from what it said
//! before, so the later ones are fresh when their turn comes.

use crate::cache::{Cache, Found, Key};
use crate::wire::{Data, Name, Naptr, Srv, A, AAAA, NAPTR, SRV};
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

/// Records of one set taken at most, so an answer cannot make a walk
/// long.
const MOST_RECORDS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transport {
    Udp,
    Tcp,
    Tls,
}

impl Transport {
    pub fn default_port(self) -> u16 {
        match self {
            Self::Tls => 5061,
            Self::Udp | Self::Tcp => 5060,
        }
    }

    fn service(self) -> &'static str {
        match self {
            Self::Udp => "_sip._udp",
            Self::Tcp => "_sip._tcp",
            Self::Tls => "_sips._tcp",
        }
    }
}

/// A SIP URI's host, with what the URI says of how to reach it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub host: Name,
    pub port: Option<u16>,
    pub transport: Option<Transport>,
    pub sips: bool,
}

/// What the node can use: its transports, and the families it has an
/// address of its own in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Can {
    pub udp: bool,
    pub tcp: bool,
    pub tls: bool,
    pub v4: bool,
    pub v6: bool,
}

impl Can {
    fn transport(self, transport: Transport) -> bool {
        match transport {
            Transport::Udp => self.udp,
            Transport::Tcp => self.tcp,
            Transport::Tls => self.tls,
        }
    }
}

/// Where to send: over what, to which address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Hop {
    pub transport: Transport,
    pub address: SocketAddr,
}

/// What a look found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// The hops known so far, in order.
    pub hops: Vec<Hop>,
    /// Nothing is being or is to be asked that could add to them.
    pub settled: bool,
    /// What should be asked now, every expired step included.
    pub ask: Vec<Key>,
}

/// How one lookup stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Usable,
    Pending,
    Dead,
}

/// How an SRV set stands.
enum Listed {
    Some,
    None,
    Pending,
}

struct Walk<'a> {
    cache: &'a Cache,
    now: Instant,
    since: Instant,
    seed: u64,
    can: Can,
    plan: Plan,
    /// No step before the current one waits: hops may still be listed.
    open: bool,
}

/// The hops for `target`, as `cache` stands at `now`, for a dial that
/// began at `since` with `seed` for its SRV draws.
pub fn locate(
    target: &Target,
    can: Can,
    cache: &Cache,
    now: Instant,
    since: Instant,
    seed: u64,
) -> Plan {
    let mut walk = Walk {
        cache,
        now,
        since,
        seed,
        can,
        plan: Plan {
            settled: true,
            ..Plan::default()
        },
        open: true,
    };
    // `sips:` is TLS: `;transport=tcp` says the same, UDP cannot be.
    let transport = match (target.transport, target.sips) {
        (Some(Transport::Udp), true) => return walk.plan,
        (Some(_), true) => Some(Transport::Tls),
        (transport, _) => transport,
    };
    match (target.port, transport) {
        (Some(port), transport) => {
            let transport = transport.unwrap_or(if target.sips {
                Transport::Tls
            } else {
                Transport::Udp
            });
            walk.addresses(transport, &target.host, port, true);
        }
        (None, Some(transport)) => {
            if let Some(name) = service(transport, &target.host) {
                if let Listed::None = walk.srv(transport, &name, true) {
                    walk.addresses(transport, &target.host, transport.default_port(), true);
                }
            }
        }
        (None, None) => walk.naptr(target),
    }
    walk.plan
}

fn service(transport: Transport, host: &Name) -> Option<Name> {
    Name::new(&format!("{}.{host}", transport.service()))
}

impl<'a> Walk<'a> {
    /// Looks `name`'s `rtype` up, noting what to ask and whether it is
    /// settled. Gives what to walk on from: what may be used, or while it
    /// is asked again, what it said before.
    fn look(&mut self, name: &Name, rtype: u16) -> (Option<&'a Found>, State) {
        let key = Key {
            name: name.clone(),
            rtype,
        };
        let look = self.cache.look(&key, self.now, self.since);
        if look.ask && !self.plan.ask.contains(&key) {
            self.plan.ask.push(key);
        }
        if look.found.is_some() {
            (look.found, State::Usable)
        } else if look.settled {
            (None, State::Dead)
        } else {
            self.plan.settled = false;
            (look.known, State::Pending)
        }
    }

    /// `name`'s addresses at `port` over `transport`, listed while nothing
    /// before them waits and `live`, every step to them usable.
    fn addresses(&mut self, transport: Transport, name: &Name, port: u16, live: bool) {
        if !self.can.transport(transport) {
            return;
        }
        let mut hops = Vec::new();
        let mut waiting = !live;
        for (rtype, wanted) in [(AAAA, self.can.v6), (A, self.can.v4)] {
            if !wanted {
                continue;
            }
            let (found, state) = self.look(name, rtype);
            if state == State::Pending {
                waiting = true;
            }
            if let (Some(Found::Records(records)), State::Usable) = (found, state) {
                for data in records.iter().take(MOST_RECORDS) {
                    let ip = match data {
                        Data::A(ip) if rtype == A => IpAddr::V4(*ip),
                        Data::Aaaa(ip) if rtype == AAAA => IpAddr::V6(*ip),
                        _ => continue,
                    };
                    hops.push(Hop {
                        transport,
                        address: SocketAddr::new(ip, port),
                    });
                }
            }
        }
        if waiting {
            self.open = false;
        }
        if !self.open {
            return;
        }
        for hop in hops {
            if !self.plan.hops.contains(&hop) {
                self.plan.hops.push(hop);
            }
        }
    }

    /// The SRV set `name` over `transport`, its targets in RFC 2782's
    /// order.
    fn srv(&mut self, transport: Transport, name: &Name, live: bool) -> Listed {
        if !self.can.transport(transport) {
            return Listed::Some;
        }
        let (found, state) = self.look(name, SRV);
        let live = live && state == State::Usable;
        let records: Vec<&Srv> = match found {
            Some(Found::Records(records)) => records
                .iter()
                .filter_map(|data| match data {
                    Data::Srv(srv) => Some(srv),
                    _ => None,
                })
                .take(MOST_RECORDS)
                .collect(),
            _ => Vec::new(),
        };
        if records.is_empty() {
            if state == State::Pending {
                self.open = false;
                return Listed::Pending;
            }
            return Listed::None;
        }
        // A lone target "." : decidedly not available (RFC 2782).
        if !(records.len() == 1 && records[0].target.is_root()) {
            let seed = self.seed ^ fnv(name.as_str());
            for srv in order(records, seed) {
                if !srv.target.is_root() {
                    let target = srv.target.clone();
                    self.addresses(transport, &target, srv.port, live);
                }
            }
        }
        if state == State::Pending {
            self.open = false;
            return Listed::Pending;
        }
        Listed::Some
    }

    fn naptr(&mut self, target: &Target) {
        let host = &target.host;
        let (found, state) = self.look(host, NAPTR);
        let live = state == State::Usable;
        let mut chosen: Vec<(&Naptr, Transport)> = match found {
            Some(Found::Records(records)) => records
                .iter()
                .filter_map(|data| match data {
                    Data::Naptr(naptr) => Some(naptr),
                    _ => None,
                })
                .filter_map(|naptr| {
                    if !naptr.flags.eq_ignore_ascii_case("s") {
                        return None;
                    }
                    let transport = match naptr.services.to_ascii_uppercase().as_str() {
                        "SIP+D2U" if !target.sips => Transport::Udp,
                        "SIP+D2T" if !target.sips => Transport::Tcp,
                        "SIPS+D2T" => Transport::Tls,
                        _ => return None,
                    };
                    self.can.transport(transport).then_some((naptr, transport))
                })
                .take(MOST_RECORDS)
                .collect(),
            None if state == State::Pending => {
                // Not known yet which way it goes.
                self.open = false;
                return;
            }
            _ => Vec::new(),
        };
        chosen.sort_by_key(|(naptr, _)| (naptr.order, naptr.preference));
        if !chosen.is_empty() {
            if state == State::Pending {
                self.open = false;
            }
            for (naptr, transport) in chosen {
                let replacement = naptr.replacement.clone();
                if let Listed::None = self.srv(transport, &replacement, live) {
                    // No SRV: the domain itself (4.2).
                    self.addresses(transport, host, transport.default_port(), live);
                }
            }
            return;
        }
        if state == State::Pending {
            self.open = false;
        }
        // No NAPTR that applies: the SRV of each transport (4.1).
        let transports: &[Transport] = if target.sips {
            &[Transport::Tls]
        } else {
            &[Transport::Tls, Transport::Tcp, Transport::Udp]
        };
        let mut any = false;
        for &transport in transports {
            if !self.can.transport(transport) {
                continue;
            }
            let Some(name) = service(transport, host) else {
                continue;
            };
            match self.srv(transport, &name, live) {
                Listed::None => {}
                Listed::Some | Listed::Pending => any = true,
            }
        }
        if !any {
            let transport = if target.sips {
                Transport::Tls
            } else {
                Transport::Udp
            };
            self.addresses(transport, host, transport.default_port(), live);
        }
    }
}

/// RFC 2782's order: by priority, and within one by weight at random,
/// weight 0 first.
fn order(mut records: Vec<&Srv>, seed: u64) -> Vec<&Srv> {
    let mut state = seed;
    records.sort_by_key(|srv| srv.priority);
    let mut ordered = Vec::with_capacity(records.len());
    while !records.is_empty() {
        let priority = records[0].priority;
        let end = records
            .iter()
            .position(|srv| srv.priority != priority)
            .unwrap_or(records.len());
        let mut group: Vec<&Srv> = records.drain(..end).collect();
        group.sort_by_key(|srv| srv.weight != 0);
        while !group.is_empty() {
            let sum: u64 = group.iter().map(|srv| u64::from(srv.weight)).sum();
            let pick = next(&mut state) % (sum + 1);
            let mut running = 0;
            let mut chosen = group.len() - 1;
            for (index, srv) in group.iter().enumerate() {
                running += u64::from(srv.weight);
                if running >= pick {
                    chosen = index;
                    break;
                }
            }
            ordered.push(group.remove(chosen));
        }
    }
    ordered
}

/// SplitMix64: a draw from a seed, for the order only, not for secrets.
fn next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// FNV-1a, so each SRV set of one dial draws apart.
fn fnv(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}
