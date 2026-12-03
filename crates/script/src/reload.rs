//! A script replaced while the node runs.
//!
//! The node offers a new version of its script to `Latest`, which tries
//! it in a Lua state of its own: one that does not load is refused, with
//! why, and the version before goes on. One that loads is taken for new
//! calls. On each signaling core the module `Scripts` loads it on its next
//! turn, beside the version it has: new calls go to the new version,
//! and every signal of a call goes to the version the call started in.
//! An older version is let go when its last call ends.

use crate::{Log, Script, NAME};
use signal::{Actions, Kind, Module, Signal, Verdict};
use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

/// A version of the script: its text, the name errors call it by, and
/// what it is known by, as the SHA-256 of its file.
pub struct Version {
    name: String,
    text: String,
    id: String,
}

impl Version {
    pub fn new(name: &str, text: &str, id: &str) -> Self {
        Self {
            name: name.to_string(),
            text: text.to_string(),
            id: id.to_string(),
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    /// Loads it on this core, its lines logged to `log`.
    fn load(&self, log: &Log) -> Result<Script, String> {
        let sink = log.clone();
        Script::load_with_log(
            &self.text,
            &self.name,
            Box::new(move |line| (sink.borrow_mut())(line)),
        )
    }

    /// Whether it loads: its top level runs to its end in a state of its
    /// own, within the limits of steps and memory. What it logs is
    /// dropped.
    fn check(&self) -> Result<(), String> {
        Script::load_with_log(&self.text, &self.name, Box::new(|_| {})).map(drop)
    }
}

/// The version of the script new calls get, shared by the signaling
/// cores.
pub struct Latest {
    /// The number of the version, raised by each one taken: a core sees
    /// that there is a new one by reading it on its turn.
    number: AtomicU64,
    version: Mutex<(u64, Arc<Version>)>,
}

impl Latest {
    /// The first version, if it loads.
    pub fn new(first: Version) -> Result<Self, String> {
        first.check()?;
        Ok(Self {
            number: AtomicU64::new(0),
            version: Mutex::new((0, Arc::new(first))),
        })
    }

    /// Offers a new version: it is tried in a state of its own and taken
    /// for new calls if it loads. If not, why, and nothing changes.
    pub fn offer(&self, next: Version) -> Result<(), String> {
        next.check()?;
        let mut version = self.lock();
        let number = version.0 + 1;
        *version = (number, Arc::new(next));
        self.number.store(number, Ordering::Release);
        Ok(())
    }

    /// What the version new calls get is known by.
    pub fn id(&self) -> String {
        self.lock().1.id.clone()
    }

    fn now(&self) -> (u64, Arc<Version>) {
        let version = self.lock();
        (version.0, version.1.clone())
    }

    fn lock(&self) -> MutexGuard<'_, (u64, Arc<Version>)> {
        // What it holds is whole at any time, whatever panicked.
        self.version.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A version loaded on a core, and the calls that started in it and
/// have not ended.
struct Loaded {
    script: Script,
    calls: HashSet<u64>,
}

impl Loaded {
    fn new(script: Script) -> Self {
        Self {
            script,
            calls: HashSet::new(),
        }
    }
}

/// Every kind a script can handle. The core asks a module for its kinds
/// once, when it starts, and a later version may handle more than the
/// first did.
const KINDS: [Kind; 7] = [
    Kind::CallStarted,
    Kind::CallAnswered,
    Kind::CallEnded,
    Kind::Key,
    Kind::CalleeAnswered,
    Kind::CalleeEnded,
    Kind::CalleeProgress,
];

/// The module of a script that may be replaced while the node runs: one
/// on each signaling core, with the newest version and the older ones
/// that still have calls.
pub struct Scripts {
    latest: Arc<Latest>,
    /// The number of the newest version this core has seen.
    seen: u64,
    newest: Loaded,
    older: Vec<Loaded>,
    log: Log,
    /// Errors of versions let go.
    errors: u64,
    /// The most targets of one call at once, for every version.
    most_targets: usize,
}

impl Scripts {
    /// The module of one core, with the version new calls get now. Logs
    /// go to standard error.
    pub fn new(latest: Arc<Latest>) -> Result<Self, String> {
        Self::with_log(
            latest,
            Box::new(|line| eprintln!("telesto: script: {line}")),
        )
    }

    /// The same, with the lines its scripts and their errors log given
    /// to `log`.
    pub fn with_log(latest: Arc<Latest>, log: Box<dyn FnMut(&str)>) -> Result<Self, String> {
        let log: Log = Rc::new(RefCell::new(log));
        let (seen, version) = latest.now();
        let script = version.load(&log)?;
        Ok(Self {
            latest,
            seen,
            newest: Loaded::new(script),
            older: Vec::new(),
            log,
            errors: 0,
            most_targets: crate::MOST_TARGETS,
        })
    }

    /// The most targets a call may have at once, as the node takes them,
    /// in every version (`Script::set_most_targets`).
    pub fn set_most_targets(&mut self, most: usize) {
        self.most_targets = most;
        self.newest.script.set_most_targets(most);
        for loaded in &self.older {
            loaded.script.set_most_targets(most);
        }
    }

    /// Versions loaded on this core: the newest, and the older ones that
    /// still have calls.
    pub fn versions(&self) -> usize {
        1 + self.older.len()
    }

    /// Handlers and calls' scripts that ended with an error so far, in
    /// every version.
    pub fn errors(&self) -> u64 {
        self.errors
            + self.newest.script.errors()
            + self
                .older
                .iter()
                .map(|loaded| loaded.script.errors())
                .sum::<u64>()
    }

    /// Takes the newest version, if there is one this core has not seen
    /// yet. One that does not load here keeps the one this core has, and
    /// is not tried again.
    fn take_newest(&mut self) {
        if self.latest.number.load(Ordering::Acquire) == self.seen {
            return;
        }
        let (number, version) = self.latest.now();
        self.seen = number;
        match version.load(&self.log) {
            Ok(script) => {
                script.set_most_targets(self.most_targets);
                let before = std::mem::replace(&mut self.newest, Loaded::new(script));
                if before.calls.is_empty() {
                    self.errors += before.script.errors();
                } else {
                    self.older.push(before);
                }
            }
            Err(error) => (self.log.borrow_mut())(&format!(
                "error: version {} not taken: {error}",
                version.id
            )),
        }
    }
}

impl Module for Scripts {
    fn kinds(&self) -> &[Kind] {
        &KINDS
    }

    fn name(&self) -> &str {
        NAME
    }

    fn signal(&mut self, signal: &Signal<'_>, actions: &mut Actions) -> Verdict {
        // A call that starts after a version was taken gets it, though
        // the core's turn that would load it has not come yet.
        self.take_newest();
        // A call's own version, or the newest: for a new call, and for
        // what is about no call.
        let older = signal.call.and_then(|call| {
            self.older
                .iter()
                .position(|loaded| loaded.calls.contains(&call))
        });
        let loaded = match older {
            Some(at) => &mut self.older[at],
            None => &mut self.newest,
        };
        if let Some(call) = signal.call {
            match signal.kind {
                Kind::CallStarted => {
                    loaded.calls.insert(call);
                }
                Kind::CallEnded => {
                    loaded.calls.remove(&call);
                }
                _ => {}
            }
        }
        let verdict = loaded.script.signal(signal, actions);
        if let Some(at) = older {
            if self.older[at].calls.is_empty() {
                let gone = self.older.swap_remove(at);
                self.errors += gone.script.errors();
            }
        }
        verdict
    }

    fn poll(&mut self, now: Instant, actions: &mut Actions) {
        // Loaded here, between calls, as a rule.
        self.take_newest();
        self.newest.script.poll(now, actions);
        for loaded in &mut self.older {
            loaded.script.poll(now, actions);
        }
    }
}
