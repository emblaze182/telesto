//! The answers, each kept for its TTL and no longer, in memory only.
//!
//! - **Nothing is tracked.** No timer runs for an entry and no name is
//!   asked for again on its own: whoever needs a name looks it up
//!   (`Cache::look`), which says whether to ask for it, and the answer is
//!   put in (`Cache::answered`).
//! - **TTLs** as the rules say: a negative answer for the lesser of its
//!   SOA's TTL and MINIMUM, and without an SOA not kept (RFC 2308 5); a
//!   TTL of 0 serves only the dials that waited for it (RFC 8767 4); caps
//!   at `Limits::most_ttl` and `Limits::most_negative`.
//! - **A refresh that is late or fails** (RFC 8767): the expired answer
//!   serves when its refresh has waited `Limits::wait`, or has failed, for
//!   at most `Limits::stale_for` after it expired; a name whose refresh
//!   failed is asked again no sooner than `Limits::recheck` after.
//! - **Bounded**: at most `Limits::most_names` entries. Once it is full,
//!   an eighth of it makes way at once, those that expire first, never
//!   one being asked: the answers after find room without a look through
//!   the cache, which the cores wait for.

use crate::wire::{Data, Name, Outcome};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// A name and the type of its records.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    pub name: Name,
    pub rtype: u16,
}

/// What an answer said: records, or that there are none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found {
    Records(Vec<Data>),
    Nothing,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The longest a positive answer is kept: 7 days (RFC 8767 4).
    pub most_ttl: Duration,
    /// The longest a negative one is: an hour (RFC 2308 5 finds one to
    /// three hours sensible).
    pub most_negative: Duration,
    /// How long after it expired an answer may still serve, while its
    /// refresh fails: a day (RFC 8767 5, 1 to 3).
    pub stale_for: Duration,
    /// How soon a name whose refresh failed is asked again: 30 s (RFC
    /// 8767 5).
    pub recheck: Duration,
    /// How long a refresh is waited for before the expired answer serves:
    /// 1.8 s (RFC 8767 5).
    pub wait: Duration,
    /// The most entries held, one for each name and record type: 1,000.
    pub most_names: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            most_ttl: Duration::from_secs(7 * 86_400),
            most_negative: Duration::from_secs(3_600),
            stale_for: Duration::from_secs(86_400),
            recheck: Duration::from_secs(30),
            wait: Duration::from_millis(1_800),
            most_names: 1_000,
        }
    }
}

/// What the cache holds for a name now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Look<'a> {
    /// What may be used now: fresh, or stale as RFC 8767 lets it.
    pub found: Option<&'a Found>,
    /// What the last answer said, expired or not: to see what else to
    /// ask while it is asked again.
    pub known: Option<&'a Found>,
    /// It should be asked now.
    pub ask: bool,
    /// Nothing more is coming for it now: `found` is what there is.
    pub settled: bool,
    /// `found` is past its TTL.
    pub stale: bool,
}

struct Entry {
    found: Option<Found>,
    answered_at: Option<Instant>,
    expires: Option<Instant>,
    /// It may serve stale: not an answer with a TTL of 0, nor a negative
    /// one without an SOA.
    kept: bool,
    asking_since: Option<Instant>,
    failed_at: Option<Instant>,
}

impl Entry {
    fn empty() -> Self {
        Self {
            found: None,
            answered_at: None,
            expires: None,
            kept: false,
            asking_since: None,
            failed_at: None,
        }
    }
}

pub struct Cache {
    entries: HashMap<Key, Entry>,
    limits: Limits,
}

impl Cache {
    pub fn new(limits: Limits) -> Self {
        Self {
            entries: HashMap::new(),
            limits,
        }
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// `key` as it stands at `now`, for a dial that began at `since`:
    /// what came for it after that serves it even past its TTL, as RFC
    /// 3263 does a dial's lookups once.
    pub fn look(&self, key: &Key, now: Instant, since: Instant) -> Look<'_> {
        let Some(entry) = self.entries.get(key) else {
            return Look {
                found: None,
                known: None,
                ask: true,
                settled: false,
                stale: false,
            };
        };
        let fresh = entry.found.is_some()
            && (entry.expires.is_some_and(|expires| now < expires)
                || entry.answered_at.is_some_and(|at| at >= since));
        let mut look = Look {
            found: None,
            known: entry.found.as_ref(),
            ask: false,
            settled: false,
            stale: false,
        };
        if fresh {
            look.found = entry.found.as_ref();
            look.settled = true;
            return look;
        }
        let out = entry.asking_since;
        let may_ask = out.is_none()
            && entry
                .failed_at
                .is_none_or(|at| now >= at + self.limits.recheck);
        let within = entry.kept
            && entry.found.is_some()
            && entry
                .expires
                .is_some_and(|expires| now < expires + self.limits.stale_for);
        let refresh_failed =
            entry.failed_at.is_some() || out.is_some_and(|asked| now >= asked + self.limits.wait);
        look.ask = may_ask;
        if within && refresh_failed {
            look.found = entry.found.as_ref();
            look.settled = true;
            look.stale = true;
        } else if out.is_none() && entry.failed_at.is_some() && !may_ask {
            look.settled = true;
        }
        look
    }

    /// A question for `key` goes out now. `false` where there is no room
    /// for it, every entry being asked.
    pub fn asking(&mut self, key: &Key, now: Instant) -> bool {
        if !self.room(key, now) {
            return false;
        }
        self.entries
            .entry(key.clone())
            .or_insert_with(Entry::empty)
            .asking_since = Some(now);
        true
    }

    /// The answer for `key` came.
    pub fn answered(&mut self, key: &Key, outcome: Outcome, now: Instant) {
        let (found, ttl, kept) = match outcome {
            Outcome::Failed => return self.failed(key, now),
            Outcome::Records { ttl, records } => (
                Found::Records(records),
                Duration::from_secs(u64::from(ttl)).min(self.limits.most_ttl),
                ttl > 0,
            ),
            Outcome::Nothing { ttl: Some(ttl) } => (
                Found::Nothing,
                Duration::from_secs(u64::from(ttl)).min(self.limits.most_negative),
                ttl > 0,
            ),
            Outcome::Nothing { ttl: None } => (Found::Nothing, Duration::ZERO, false),
        };
        if !self.room(key, now) {
            return;
        }
        self.entries.insert(
            key.clone(),
            Entry {
                found: Some(found),
                answered_at: Some(now),
                expires: Some(now + ttl),
                kept,
                asking_since: None,
                failed_at: None,
            },
        );
    }

    /// The question for `key` failed: no answer in time, or one that
    /// said nothing.
    pub fn failed(&mut self, key: &Key, now: Instant) {
        if !self.room(key, now) {
            return;
        }
        let entry = self.entries.entry(key.clone()).or_insert_with(Entry::empty);
        entry.asking_since = None;
        entry.failed_at = Some(now);
    }

    /// Lets go of every entry that can serve no more and is not asked.
    pub fn sweep(&mut self, now: Instant) {
        let limits = self.limits;
        self.entries.retain(|_, entry| {
            entry.asking_since.is_some() || now < Self::useful_until(entry, limits)
        });
    }

    fn useful_until(entry: &Entry, limits: Limits) -> Instant {
        let served = entry.expires.map(|expires| {
            if entry.kept {
                expires + limits.stale_for
            } else {
                expires
            }
        });
        let failed = entry.failed_at.map(|at| at + limits.recheck);
        match (served, failed) {
            (Some(served), Some(failed)) => served.max(failed),
            (Some(at), None) | (None, Some(at)) => at,
            (None, None) => entry.answered_at.unwrap_or_else(Instant::now),
        }
    }

    /// Room for `key`: it has an entry, or there is space, or those not
    /// being asked make way, an eighth of the bound at once, those that
    /// expire first.
    fn room(&mut self, key: &Key, now: Instant) -> bool {
        if self.entries.contains_key(key) || self.entries.len() < self.limits.most_names {
            return true;
        }
        self.sweep(now);
        if self.entries.len() < self.limits.most_names {
            return true;
        }
        let mut ends: Vec<Option<Instant>> = self
            .entries
            .values()
            .filter(|entry| entry.asking_since.is_none())
            .map(Self::end)
            .collect();
        if ends.is_empty() {
            return false;
        }
        let going = (self.limits.most_names / 8).clamp(1, ends.len());
        let (earlier, &mut last, _) = ends.select_nth_unstable(going - 1);
        // All that end before `last` go; of those that end at it, as many
        // as make up the eighth.
        let mut at_last = going - earlier.iter().filter(|end| **end < last).count();
        self.entries.retain(|_, entry| {
            if entry.asking_since.is_some() {
                return true;
            }
            let end = Self::end(entry);
            if end < last {
                return false;
            }
            if end == last && at_last > 0 {
                at_last -= 1;
                return false;
            }
            true
        });
        true
    }

    /// Where an entry stands among those that make way: the first to end
    /// goes first.
    fn end(entry: &Entry) -> Option<Instant> {
        entry.expires.or(entry.failed_at)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
