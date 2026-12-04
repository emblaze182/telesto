//! Names for targets: the node's DNS cache, which its cores share, and
//! the worker that asks the DNS servers (RFC 3263 by way of `sip_dns`).
//!
//! - **No core waits on DNS.** A core looks a target up in the cache
//!   (`Names::locate`), which notes what to ask; the worker asks, puts
//!   each answer in the cache and wakes the cores, which look again
//!   (`Core::names_changed`).
//! - **The servers** are those of `/etc/resolv.conf` (`servers_of`), or
//!   the operator's, asked in turn. Each question goes from a socket of
//!   its own, on a port the system draws, with an ID drawn at random; an
//!   answer counts only from the server asked and for the question asked
//!   (RFC 5452). A truncated answer is asked again over TCP. A server
//!   that is silent for `TRY_FOR`, or answers with an error, gives way to
//!   the next; a question with no answer after `GIVE_UP_AFTER` has failed
//!   (`sip_dns::Cache::failed`), which RFC 8767 then rules.
//! - **DNSSEC** is not checked: the servers are trusted.

use sip_dns::{Cache, Can, Key, Limits, Outcome, Plan, Target};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

/// How long a server has to answer before the next is asked.
pub const TRY_FOR: Duration = Duration::from_secs(1);
/// How long a question has, over every server, before it has failed.
pub const GIVE_UP_AFTER: Duration = Duration::from_secs(5);
/// Questions out at once; more wait their turn.
const MOST_ASKING: usize = 256;
/// How often the worker lets go of entries that can serve no more.
const SWEEP_EVERY: Duration = Duration::from_secs(60);
/// What a question over TCP has, to connect and to be answered.
const TCP_WITHIN: Duration = Duration::from_secs(2);
/// The most servers asked: as many as `/etc/resolv.conf` may list, as the
/// system's resolver takes them (MAXNS), and the operator may give.
pub const MOST_SERVERS: usize = 3;
const WAKE: mio::Token = mio::Token(usize::MAX);

/// The node's names: its cache, and the way to its worker. Cheap to clone;
/// every clone is the same.
#[derive(Clone)]
pub struct Names {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for Names {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Names")
    }
}

struct Shared {
    cache: Mutex<Cache>,
    /// The node can go over TLS: it has certificates.
    tls: bool,
    /// Questions for the worker.
    asks: Mutex<Vec<Key>>,
    worker: Option<mio::Waker>,
    /// Counts the answers, so a core sees that there is news.
    news: AtomicU64,
    cores: Mutex<Vec<Arc<mio::Waker>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Names {
    /// The node's names, with a worker on a thread of its own that asks
    /// `servers`; with none, every question fails. `tls`: the node has
    /// certificates, so a name may lead to TLS.
    pub fn start(servers: Vec<SocketAddr>, limits: Limits, tls: bool) -> io::Result<Self> {
        let poll = mio::Poll::new()?;
        let worker = mio::Waker::new(poll.registry(), WAKE)?;
        let shared = Arc::new(Shared {
            cache: Mutex::new(Cache::new(limits)),
            tls,
            asks: Mutex::new(Vec::new()),
            worker: Some(worker),
            news: AtomicU64::new(0),
            cores: Mutex::new(Vec::new()),
        });
        let weak = Arc::downgrade(&shared);
        std::thread::Builder::new()
            .name("names".into())
            .spawn(move || Worker::new(weak, poll, servers).run())?;
        Ok(Self { shared })
    }

    /// Names with no worker: questions wait for `take_asks`, and answers
    /// come by `answered` and `failed`. For tests and tools.
    pub fn detached(limits: Limits, tls: bool) -> Self {
        Self {
            shared: Arc::new(Shared {
                cache: Mutex::new(Cache::new(limits)),
                tls,
                asks: Mutex::new(Vec::new()),
                worker: None,
                news: AtomicU64::new(0),
                cores: Mutex::new(Vec::new()),
            }),
        }
    }

    pub fn tls(&self) -> bool {
        self.shared.tls
    }

    pub fn limits(&self) -> Limits {
        lock(&self.shared.cache).limits()
    }

    /// Names in the cache now.
    pub fn len(&self) -> usize {
        lock(&self.shared.cache).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The answers so far: a core looks again where this has moved on.
    pub fn news(&self) -> u64 {
        self.shared.news.load(Ordering::Acquire)
    }

    /// Wakes `waker` with each answer.
    pub(crate) fn wake_me(&self, waker: Arc<mio::Waker>) {
        lock(&self.shared.cores).push(waker);
    }

    /// The hops for `target` as the cache stands (`sip_dns::locate`);
    /// what it says to ask goes to the worker, once.
    pub fn locate(
        &self,
        target: &Target,
        can: Can,
        now: Instant,
        since: Instant,
        seed: u64,
    ) -> Plan {
        let mut cache = lock(&self.shared.cache);
        let plan = sip_dns::locate(target, can, &cache, now, since, seed);
        if plan.ask.is_empty() {
            return plan;
        }
        let mut asked = false;
        let mut asks = lock(&self.shared.asks);
        for key in &plan.ask {
            if cache.asking(key, now) {
                asks.push(key.clone());
                asked = true;
            }
        }
        drop(asks);
        drop(cache);
        if let (true, Some(worker)) = (asked, &self.shared.worker) {
            let _ = worker.wake();
        }
        plan
    }

    /// The questions waiting for the worker.
    pub fn take_asks(&self) -> Vec<Key> {
        std::mem::take(&mut *lock(&self.shared.asks))
    }

    /// The answer to `key` came.
    pub fn answered(&self, key: &Key, outcome: Outcome, now: Instant) {
        lock(&self.shared.cache).answered(key, outcome, now);
        self.tell();
    }

    /// The question for `key` failed.
    pub fn failed(&self, key: &Key, now: Instant) {
        lock(&self.shared.cache).failed(key, now);
        self.tell();
    }

    fn tell(&self) {
        self.shared.news.fetch_add(1, Ordering::AcqRel);
        for waker in lock(&self.shared.cores).iter() {
            let _ = waker.wake();
        }
    }
}

/// The servers a `resolv.conf` lists, at port 53, as the system's
/// resolver takes them: the first three `nameserver` lines whose address
/// can be read; with none, this host (resolv.conf(5)).
pub fn servers_of(text: &str) -> Vec<SocketAddr> {
    let mut servers: Vec<SocketAddr> = text
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next()? == "nameserver").then_some(())?;
            let address: IpAddr = words.next()?.parse().ok()?;
            Some(SocketAddr::new(address, 53))
        })
        .take(MOST_SERVERS)
        .collect();
    if servers.is_empty() {
        servers.push(SocketAddr::from(([127, 0, 0, 1], 53)));
    }
    servers
}

/// A question out.
struct Asked {
    key: Key,
    id: u16,
    socket: mio::net::UdpSocket,
    /// The server asked, by its place in the list.
    server: usize,
    began: Instant,
    /// When the server asked gives way to the next.
    until: Instant,
    /// Servers that answered with an error.
    refused: usize,
}

struct Worker {
    shared: Weak<Shared>,
    poll: mio::Poll,
    servers: Vec<SocketAddr>,
    asking: Vec<Option<Asked>>,
    waiting: VecDeque<Key>,
    swept: Instant,
}

impl Worker {
    fn new(shared: Weak<Shared>, poll: mio::Poll, servers: Vec<SocketAddr>) -> Self {
        Self {
            shared,
            poll,
            servers,
            asking: Vec::new(),
            waiting: VecDeque::new(),
            swept: Instant::now(),
        }
    }

    fn run(mut self) {
        let mut events = mio::Events::with_capacity(64);
        let mut buffer = vec![0u8; 65_535];
        loop {
            let now = Instant::now();
            let wait = self
                .asking
                .iter()
                .flatten()
                .map(|asked| asked.until.saturating_duration_since(now))
                .min()
                .unwrap_or(SWEEP_EVERY)
                .max(Duration::from_millis(1));
            if let Err(error) = self.poll.poll(&mut events, Some(wait)) {
                if error.kind() != io::ErrorKind::Interrupted {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            // The node is gone when nothing holds its names.
            let Some(shared) = self.shared.upgrade() else {
                return;
            };
            let names = Names { shared };
            let readable: Vec<usize> = events
                .iter()
                .filter(|event| event.token() != WAKE)
                .map(|event| event.token().0)
                .collect();
            for slot in readable {
                self.read(slot, &names, &mut buffer);
            }
            self.waiting.extend(names.take_asks());
            self.expire(&names);
            self.start(&names);
            let now = Instant::now();
            if now.duration_since(self.swept) >= SWEEP_EVERY {
                self.swept = now;
                lock(&names.shared.cache).sweep(now);
            }
        }
    }

    /// Starts the questions waiting, as far as there is room.
    fn start(&mut self, names: &Names) {
        while self.asking.iter().flatten().count() < MOST_ASKING {
            let Some(key) = self.waiting.pop_front() else {
                return;
            };
            if self.servers.is_empty() {
                names.failed(&key, Instant::now());
                continue;
            }
            let slot = match self.asking.iter().position(Option::is_none) {
                Some(slot) => slot,
                None => {
                    self.asking.push(None);
                    self.asking.len() - 1
                }
            };
            let now = Instant::now();
            match self.send(slot, &key, 0) {
                Ok((socket, id)) => {
                    self.asking[slot] = Some(Asked {
                        key,
                        id,
                        socket,
                        server: 0,
                        began: now,
                        until: now + TRY_FOR,
                        refused: 0,
                    });
                }
                Err(_) => names.failed(&key, now),
            }
        }
    }

    /// Asks the server at `server` for `key`, from a new socket.
    fn send(
        &self,
        slot: usize,
        key: &Key,
        server: usize,
    ) -> io::Result<(mio::net::UdpSocket, u16)> {
        let to = self.servers[server % self.servers.len()];
        let any: SocketAddr = match to {
            SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
            SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
        };
        let mut socket = mio::net::UdpSocket::bind(any)?;
        // Connected: the system takes datagrams only from `to`.
        socket.connect(to)?;
        let id = random_id();
        socket.send(&sip_dns::wire::query(id, &key.name, key.rtype))?;
        self.poll
            .registry()
            .register(&mut socket, mio::Token(slot), mio::Interest::READABLE)?;
        Ok((socket, id))
    }

    /// Reads what came for the question in `slot`.
    fn read(&mut self, slot: usize, names: &Names, buffer: &mut [u8]) {
        loop {
            let Some(asked) = self.asking.get(slot).and_then(Option::as_ref) else {
                return;
            };
            let length = match asked.socket.recv(buffer) {
                Ok(length) => length,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
                // An ICMP error for this server: as if it were silent.
                Err(_) => return self.next_server(slot, names, false),
            };
            let Ok(message) = sip_dns::wire::parse(&buffer[..length]) else {
                continue;
            };
            if !message.answers_query(asked.id, &asked.key.name, asked.key.rtype) {
                continue;
            }
            let message = if message.truncated {
                let server = self.servers[asked.server % self.servers.len()];
                let query = sip_dns::wire::query(asked.id, &asked.key.name, asked.key.rtype);
                match over_tcp(server, &query)
                    .and_then(|bytes| sip_dns::wire::parse(&bytes).ok())
                    .filter(|full| full.answers_query(asked.id, &asked.key.name, asked.key.rtype))
                {
                    Some(full) => full,
                    None => return self.next_server(slot, names, true),
                }
            } else {
                message
            };
            let outcome = message.outcome(&asked.key.name, asked.key.rtype);
            if matches!(outcome, Outcome::Failed) {
                return self.next_server(slot, names, true);
            }
            if let Some(mut asked) = self.asking[slot].take() {
                let _ = self.poll.registry().deregister(&mut asked.socket);
                names.answered(&asked.key, outcome, Instant::now());
            }
            return;
        }
    }

    /// Questions whose server was silent too long go to the next.
    fn expire(&mut self, names: &Names) {
        let now = Instant::now();
        for slot in 0..self.asking.len() {
            if self.asking[slot]
                .as_ref()
                .is_some_and(|asked| now >= asked.until)
            {
                self.next_server(slot, names, false);
            }
        }
    }

    /// The question in `slot` goes to the next server, or has failed:
    /// when its time is up, or every server answered with an error.
    fn next_server(&mut self, slot: usize, names: &Names, refused: bool) {
        let Some(mut asked) = self.asking.get_mut(slot).and_then(Option::take) else {
            return;
        };
        let _ = self.poll.registry().deregister(&mut asked.socket);
        let now = Instant::now();
        asked.refused += usize::from(refused);
        if now >= asked.began + GIVE_UP_AFTER || asked.refused >= self.servers.len() {
            return names.failed(&asked.key, now);
        }
        let server = asked.server + 1;
        match self.send(slot, &asked.key, server) {
            Ok((socket, id)) => {
                self.asking[slot] = Some(Asked {
                    socket,
                    id,
                    server,
                    until: (now + TRY_FOR).min(asked.began + GIVE_UP_AFTER),
                    ..asked
                });
            }
            Err(_) => names.failed(&asked.key, now),
        }
    }
}

/// `query` asked over TCP (RFC 7766), and its answer.
fn over_tcp(server: SocketAddr, query: &[u8]) -> Option<Vec<u8>> {
    let mut stream = std::net::TcpStream::connect_timeout(&server, TCP_WITHIN).ok()?;
    stream.set_read_timeout(Some(TCP_WITHIN)).ok()?;
    stream.set_write_timeout(Some(TCP_WITHIN)).ok()?;
    let mut framed = u16::try_from(query.len()).ok()?.to_be_bytes().to_vec();
    framed.extend_from_slice(query);
    stream.write_all(&framed).ok()?;
    let mut length = [0u8; 2];
    stream.read_exact(&mut length).ok()?;
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut answer).ok()?;
    Some(answer)
}

fn random_id() -> u16 {
    let mut bytes = [0u8; 2];
    let _ = getrandom::getrandom(&mut bytes);
    u16::from_be_bytes(bytes)
}
