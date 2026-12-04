//! Timers for one signaling core. The state machines never cancel a timer,
//! so this needs no cancel path.
//!
//! Almost every timer has one of a few fixed lengths (T1 and its doublings,
//! T2, T4, 64*T1, Timer C, the session interval), and the core's clock never
//! goes back. So timers of one length come due in the order they were set,
//! and a first-in, first-out queue per length holds them in due order: set
//! and fire cost the same however many timers wait. A binary heap over all
//! of them, as before, cost a walk of about 18 levels of cold memory per
//! timer once a busy core held hundreds of thousands, most of them Timer C
//! and the 32-second timers that outlive their call.
//!
//! A length with no queue free, or a time that went back, falls back to a
//! heap. Timers due at the same instant fire in the order they were set, as
//! before.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, VecDeque};
use std::time::{Duration, Instant};

/// How many timer lengths get their own queue. The core uses about a dozen.
const QUEUES: usize = 32;

struct Entry<T> {
    due: Instant,
    /// Keeps timers due at the same instant in the order they were set.
    sequence: u64,
    payload: T,
}

impl<T> Entry<T> {
    fn key(&self) -> (Instant, u64) {
        (self.due, self.sequence)
    }
}

impl<T> PartialEq for Entry<T> {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl<T> Eq for Entry<T> {}

impl<T> PartialOrd for Entry<T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<T> Ord for Entry<T> {
    /// Reversed, so the heap's top is the earliest timer.
    fn cmp(&self, other: &Self) -> Ordering {
        other.key().cmp(&self.key())
    }
}

/// The timers of one length, in due order.
struct Queue<T> {
    after: Duration,
    entries: VecDeque<Entry<T>>,
}

/// Where the earliest timer is.
#[derive(Clone, Copy)]
enum Place {
    Queue(usize),
    Heap,
}

pub struct Wheel<T> {
    queues: Vec<Queue<T>>,
    heap: BinaryHeap<Entry<T>>,
    sequence: u64,
    len: usize,
}

impl<T> Default for Wheel<T> {
    fn default() -> Self {
        Self {
            queues: Vec::new(),
            heap: BinaryHeap::new(),
            sequence: 0,
            len: 0,
        }
    }
}

impl<T> Wheel<T> {
    pub fn set(&mut self, now: Instant, after: Duration, payload: T) {
        self.sequence += 1;
        self.len += 1;
        let entry = Entry {
            due: now + after,
            sequence: self.sequence,
            payload,
        };
        let index = match self.queues.iter().position(|queue| queue.after == after) {
            Some(index) => Some(index),
            None if self.queues.len() < QUEUES => {
                self.queues.push(Queue {
                    after,
                    entries: VecDeque::new(),
                });
                Some(self.queues.len() - 1)
            }
            // All queues in use: take one that is empty, if any.
            None => self
                .queues
                .iter()
                .position(|queue| queue.entries.is_empty())
                .inspect(|&index| self.queues[index].after = after),
        };
        match index {
            // In due order only if the clock did not go back.
            Some(index)
                if self.queues[index]
                    .entries
                    .back()
                    .is_none_or(|last| last.due <= entry.due) =>
            {
                self.queues[index].entries.push_back(entry);
            }
            _ => self.heap.push(entry),
        }
    }

    /// A timer of a length unlike the others, such as a random wait:
    /// straight to the heap, so that it takes no queue from the lengths
    /// the core uses all the time.
    pub fn set_rare(&mut self, now: Instant, after: Duration, payload: T) {
        self.sequence += 1;
        self.len += 1;
        self.heap.push(Entry {
            due: now + after,
            sequence: self.sequence,
            payload,
        });
    }

    /// The earliest timer: its place and its due time.
    fn earliest(&self) -> Option<(Place, Instant)> {
        let mut best: Option<(Place, (Instant, u64))> =
            self.heap.peek().map(|entry| (Place::Heap, entry.key()));
        for (index, queue) in self.queues.iter().enumerate() {
            if let Some(front) = queue.entries.front() {
                if best.is_none_or(|(_, key)| front.key() < key) {
                    best = Some((Place::Queue(index), front.key()));
                }
            }
        }
        best.map(|(place, (due, _))| (place, due))
    }

    pub fn next_due(&self) -> Option<Instant> {
        self.earliest().map(|(_, due)| due)
    }

    /// The next timer due by `now`, if any.
    pub fn pop_due(&mut self, now: Instant) -> Option<T> {
        let (place, due) = self.earliest()?;
        if due > now {
            return None;
        }
        let entry = match place {
            Place::Queue(index) => self.queues[index].entries.pop_front(),
            Place::Heap => self.heap.pop(),
        }?;
        self.len -= 1;
        Some(entry.payload)
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drain(wheel: &mut Wheel<u32>, now: Instant) -> Vec<u32> {
        std::iter::from_fn(|| wheel.pop_due(now)).collect()
    }

    #[test]
    fn timers_fire_in_due_order_then_in_the_order_set() {
        let start = Instant::now();
        let mut wheel = Wheel::default();
        let ms = Duration::from_millis;
        wheel.set(start, ms(500), 1);
        wheel.set(start, ms(100), 2);
        wheel.set(start + ms(400), ms(100), 3); // due at 500 too, set later
        wheel.set(start, ms(32_000), 4);
        wheel.set(start + ms(1), ms(100), 5);
        assert_eq!(wheel.len(), 5);
        assert_eq!(wheel.next_due(), Some(start + ms(100)));
        assert_eq!(drain(&mut wheel, start + ms(99)), Vec::<u32>::new());
        assert_eq!(drain(&mut wheel, start + ms(500)), [2, 5, 1, 3]);
        assert_eq!(wheel.next_due(), Some(start + ms(32_000)));
        assert_eq!(drain(&mut wheel, start + ms(40_000)), [4]);
        assert!(wheel.is_empty());
        assert_eq!(wheel.next_due(), None);
    }

    #[test]
    fn a_clock_that_goes_back_and_many_lengths_still_fire_in_order() {
        let start = Instant::now() + Duration::from_secs(10);
        let mut wheel = Wheel::default();
        let mut expected = Vec::new();
        // More lengths than queues, and some set with an earlier `now`.
        for n in 0..200u32 {
            let now = if n % 7 == 0 {
                start - Duration::from_millis(u64::from(n))
            } else {
                start
            };
            let after = Duration::from_millis(u64::from(n % 50) * 13 + 1);
            wheel.set(now, after, n);
            expected.push((now + after, n));
        }
        expected.sort();
        let order: Vec<u32> = expected.into_iter().map(|(_, n)| n).collect();
        assert_eq!(drain(&mut wheel, start + Duration::from_secs(10)), order);
        assert!(wheel.is_empty());
    }
}
