//! One media core: a thread pinned to its core, owning its legs and sockets,
//! with no locks on the packet path.
//!
//! The wait adapts to load. With nothing to do, the thread blocks until
//! a packet or command arrives. At light load it sleeps to the next tick and
//! then takes everything that arrived, so one wakeup carries many packets.
//! Whether load is light is judged from the packet rate over the last 100 ms:
//! if a tick would catch at least `busy_packets`, the core batches anyway and
//! sleeping would only add delay. Judging from each round instead swings back
//! and forth, as rounds are small without sleeping and large with it.

use crate::table::{Counters, Decision, Event, LegSrtp, Table, Timing};
use std::collections::HashMap;
use std::mem::{size_of, zeroed};
use std::net::UdpSocket;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const EVENTS: usize = 1024;
/// At most this many full event lists per round, so heavy load cannot starve
/// commands, the sweep or the stop signal.
const ROUNDS: usize = 8;
/// The epoll token of the wake-up eventfd. Socket tokens are slot indexes.
const WAKE: u64 = u64::MAX;
/// How often silent legs are checked, and the longest block when idle.
const SWEEP_MS: u64 = 100;

/// How often the taps that send are asked for their audio: one frame.
const SPEECH_EVERY: std::time::Duration = std::time::Duration::from_millis(20);
const BUFFER: usize = 2048;

pub(crate) enum Command {
    Add {
        id: u64,
        socket: UdpSocket,
        ssrc: u32,
        sequence: u16,
        timestamp: u32,
        cname: [u8; 12],
    },
    Remove(u64),
    ClockRate(u64, u32),
    Events(u64, Option<u8>, bool),
    /// A key press to send toward a leg: its payload type for events, the
    /// event's number and the milliseconds held.
    SendKey(u64, u8, u8, u32),
    Rtcp(u64, bool),
    ForgetSource(u64),
    Transcode(u64, Option<Box<crate::Transcoder>>),
    Listen(u64, crate::Change),
    Srtp(u64, Option<Box<LegSrtp>>),
    Bridge(u64, u64),
    MapPayloadTypes(u64, Vec<(u8, u8)>),
}

/// Settings for one worker.
#[derive(Clone, Copy)]
pub(crate) struct Settings {
    pub cpu: Option<usize>,
    pub timing: Timing,
    pub tick: Duration,
    /// Packets a tick would have to catch for the core not to sleep.
    pub busy_packets: usize,
}

/// Counts a worker publishes for the handle and for placement.
#[derive(Default)]
pub(crate) struct Shared {
    pub legs: AtomicUsize,
    pub forwarded: AtomicU64,
    pub dropped: AtomicU64,
    pub events_lost: AtomicU64,
    pub wakeups: AtomicU64,
    /// Legs to remove that did not fit in a full command queue, so a removal
    /// is never lost. `pending` saves a lock when there are none.
    pub removals: Mutex<Vec<u64>>,
    pub pending: AtomicBool,
    /// Commands queued by quiet handles and not yet woken for.
    pub waiting: AtomicUsize,
    /// Times the worker was woken for commands.
    pub woken: AtomicU64,
}

/// Wakes a worker that may be blocked in epoll_wait.
pub(crate) struct Waker {
    fd: OwnedFd,
}

impl Waker {
    fn new() -> std::io::Result<Self> {
        // SAFETY: eventfd returns a new descriptor or -1.
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: fd is a valid descriptor that nothing else owns.
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }

    pub fn wake(&self) {
        let one: u64 = 1;
        // SAFETY: writes 8 bytes from a valid u64. A full counter only means a
        // wake-up is already pending.
        unsafe {
            libc::write(
                self.fd.as_raw_fd(),
                (&one as *const u64).cast(),
                size_of::<u64>(),
            )
        };
    }

    fn drain(&self) {
        let mut value: u64 = 0;
        // SAFETY: reads 8 bytes into a valid u64.
        unsafe {
            libc::read(
                self.fd.as_raw_fd(),
                (&mut value as *mut u64).cast(),
                size_of::<u64>(),
            )
        };
    }
}

pub(crate) struct Worker {
    settings: Settings,
    commands: Receiver<Command>,
    events: SyncSender<Event>,
    shared: Arc<Shared>,
    waker: Arc<Waker>,
    epoll: OwnedFd,
    table: Table,
    /// Each slot's socket, at the same index as its leg.
    sockets: Vec<Option<UdpSocket>>,
    slots: HashMap<u64, usize>,
    pending_events: Vec<Event>,
    started: Instant,
    /// Slots whose RTCP report is due, reused between sweeps.
    due: Vec<usize>,
}

/// Creates a worker's waker, to be shared with the handle before the thread
/// starts.
pub(crate) fn waker() -> std::io::Result<Arc<Waker>> {
    Ok(Arc::new(Waker::new()?))
}

impl Worker {
    pub fn new(
        settings: Settings,
        commands: Receiver<Command>,
        events: SyncSender<Event>,
        shared: Arc<Shared>,
        waker: Arc<Waker>,
    ) -> std::io::Result<Self> {
        // SAFETY: epoll_create1 returns a new descriptor or -1.
        let epoll = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if epoll < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: epoll is a valid descriptor that nothing else owns.
        let epoll = unsafe { OwnedFd::from_raw_fd(epoll) };
        register(epoll.as_raw_fd(), waker.fd.as_raw_fd(), WAKE)?;
        Ok(Self {
            settings,
            commands,
            events,
            shared,
            waker,
            epoll,
            table: Table::new(settings.timing),
            sockets: Vec::new(),
            slots: HashMap::new(),
            pending_events: Vec::new(),
            started: Instant::now(),
            due: Vec::new(),
        })
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    pub fn run(mut self) {
        if let Some(cpu) = self.settings.cpu {
            pin_to_core(cpu);
        }
        if !self.settings.tick.is_zero() {
            // The default timer slack of 50 µs would blur 1 ms ticks.
            // SAFETY: a plain prctl call on this thread.
            unsafe { libc::prctl(libc::PR_SET_TIMERSLACK, 1_000) };
        }
        let mut events = vec![libc::epoll_event { events: 0, u64: 0 }; EVENTS];
        let mut buffer = [0u8; BUFFER];
        let mut next_tick = Instant::now();
        // When the taps that send are next asked for their audio.
        let mut next_speech = Instant::now();
        let mut last_sweep = 0;
        let mut last_round = 0usize;
        // Packets since the last sweep, and whether the rate calls for batching.
        let mut window_packets = 0u64;
        let mut light_load = true;
        let ticks_per_window = if self.settings.tick.is_zero() {
            0
        } else {
            (SWEEP_MS * 1000 / self.settings.tick.as_micros().max(1) as u64).max(1)
        };

        loop {
            if !self.take_commands() {
                return;
            }
            // Block when idle, but no longer than to the next 20 ms of a
            // tap that sends; sleep to the next tick at light load.
            let speaking = !self.table.speakers().is_empty();
            let timeout = if last_round == 0 {
                if speaking {
                    let left = next_speech.saturating_duration_since(Instant::now());
                    (left.as_millis() as i32).min(SWEEP_MS as i32)
                } else {
                    SWEEP_MS as i32
                }
            } else {
                if light_load && ticks_per_window > 0 {
                    next_tick += self.settings.tick;
                    let now = Instant::now();
                    if next_tick > now {
                        std::thread::sleep(next_tick - now);
                    } else {
                        next_tick = now;
                    }
                }
                0
            };
            self.shared.wakeups.fetch_add(1, Ordering::Relaxed);

            last_round = 0;
            let mut wait = timeout;
            // One clock read per round, not per packet.
            let now = self.now_ms();
            for _ in 0..ROUNDS {
                // SAFETY: the events buffer is valid for EVENTS entries.
                let ready = unsafe {
                    libc::epoll_wait(
                        self.epoll.as_raw_fd(),
                        events.as_mut_ptr(),
                        EVENTS as i32,
                        wait,
                    )
                };
                wait = 0;
                let ready = ready.max(0) as usize;
                for event in &events[..ready] {
                    if event.u64 == WAKE {
                        self.waker.drain();
                    } else {
                        last_round += self.receive(event.u64 as usize, &mut buffer, now);
                    }
                }
                if ready < EVENTS {
                    break;
                }
            }
            if last_round == 0 {
                // Idle: restart the tick from now when packets come back.
                next_tick = Instant::now();
            }
            if speaking {
                let at = Instant::now();
                if at >= next_speech {
                    self.speak(&mut buffer);
                    // Every 20 ms from the last time, not from now, so a
                    // late turn does not slow the audio; a turn that is
                    // more than one late starts anew.
                    next_speech += SPEECH_EVERY;
                    if next_speech <= at {
                        next_speech = at + SPEECH_EVERY;
                    }
                }
            } else {
                next_speech = Instant::now();
            }
            window_packets += last_round as u64;

            let now = self.now_ms();
            if now.saturating_sub(last_sweep) >= SWEEP_MS {
                let window = now - last_sweep;
                last_sweep = now;
                // Packets one tick would catch at the rate of this window.
                let per_tick = window_packets * SWEEP_MS / window.max(1) / ticks_per_window.max(1);
                light_load = per_tick < self.settings.busy_packets as u64;
                window_packets = 0;
                self.table.sweep(now, &mut self.pending_events);
                self.send_reports(now, &mut buffer);
                self.publish();
            }
            self.flush_events();
        }
    }

    /// Reads one packet from a slot's socket and relays it. Returns 1 if a
    /// packet was read.
    fn receive(&mut self, slot: usize, buffer: &mut [u8; BUFFER], now: u64) -> usize {
        let Some(socket) = self.sockets.get(slot).and_then(Option::as_ref) else {
            return 0;
        };
        // Leave room for an SRTP tag after the largest packet we take.
        let room = BUFFER - srtp::MAX_OVERHEAD;
        let Some((length, source, arrival, truncated)) =
            receive_stamped(socket, &mut buffer[..room])
        else {
            return 0;
        };
        if truncated {
            self.table.counters.truncated += 1;
            return 1;
        }
        match self.table.process(
            slot,
            source,
            buffer,
            length,
            now,
            arrival,
            &mut self.pending_events,
        ) {
            Decision::Forward {
                slot: out,
                to,
                length,
            } => {
                if let Some(socket) = self.sockets.get(out).and_then(Option::as_ref) {
                    // A full send buffer drops the packet, as a network would.
                    let _ = socket.send_to(&buffer[..length], to);
                }
            }
            Decision::Ended | Decision::Held | Decision::Drop(_) => {}
        }
        1
    }

    /// Sends the next 20 ms of every tap that has audio for its leg, from
    /// the leg's own socket.
    fn speak(&mut self, buffer: &mut [u8; BUFFER]) {
        let (now, wall) = (self.now_ms(), unix_ns());
        for place in 0..self.table.speakers().len() {
            let slot = self.table.speakers()[place];
            if let Some((to, length)) = self.table.speak(slot, buffer, now, wall) {
                if let Some(socket) = self.sockets.get(slot).and_then(Option::as_ref) {
                    let _ = socket.send_to(&buffer[..length], to);
                }
            }
        }
    }

    /// Sends each RTCP report that is due, from the leg's own socket.
    fn send_reports(&mut self, now: u64, buffer: &mut [u8; BUFFER]) {
        self.table.reports_due(now, &mut self.due);
        if self.due.is_empty() {
            return;
        }
        let wall = unix_ns();
        for slot in self.due.drain(..) {
            if let Some((to, length)) = self.table.write_report(slot, wall, buffer) {
                if let Some(socket) = self.sockets.get(slot).and_then(Option::as_ref) {
                    let _ = socket.send_to(&buffer[..length], to);
                }
            }
        }
    }

    /// Applies queued commands. Returns false once the handle has closed the
    /// queue.
    fn take_commands(&mut self) -> bool {
        loop {
            match self.commands.try_recv() {
                Err(TryRecvError::Disconnected) => return false,
                Ok(command) => self.apply(command),
                Err(TryRecvError::Empty) => break,
            }
        }
        // After the queue, so a leg's Add is always applied before its
        // removal.
        if self.shared.pending.swap(false, Ordering::Acquire) {
            let removals = std::mem::take(&mut *self.shared.removals.lock().expect("removals"));
            for id in removals {
                self.apply(Command::Remove(id));
            }
        }
        true
    }

    fn apply(&mut self, command: Command) {
        let now = self.now_ms();
        match command {
            Command::Add {
                id,
                socket,
                ssrc,
                sequence,
                timestamp,
                cname,
            } => {
                if enable_arrival_times(socket.as_raw_fd()).is_err() {
                    return;
                }
                let slot = self.table.add(id, ssrc, sequence, timestamp, cname, now);
                if register(self.epoll.as_raw_fd(), socket.as_raw_fd(), slot as u64).is_err() {
                    self.table.remove(slot);
                    return;
                }
                if self.sockets.len() <= slot {
                    self.sockets.resize_with(slot + 1, || None);
                }
                self.sockets[slot] = Some(socket);
                self.slots.insert(id, slot);
            }
            Command::Remove(id) => {
                if let Some(slot) = self.slots.remove(&id) {
                    self.table.remove(slot);
                    // Closing the socket also removes it from epoll.
                    self.sockets[slot] = None;
                }
            }
            Command::Srtp(id, srtp) => {
                if let Some(&slot) = self.slots.get(&id) {
                    self.table.set_srtp(slot, srtp);
                }
            }
            Command::Events(id, payload_type, pass) => {
                if let Some(&slot) = self.slots.get(&id) {
                    self.table.set_event_payload_type(slot, payload_type, pass);
                }
            }
            Command::SendKey(id, payload_type, event, held_ms) => {
                if let Some(&slot) = self.slots.get(&id) {
                    // The event's last packet, three times (RFC 4733).
                    let mut buffer = [0u8; 64];
                    let now_ns = unix_ns();
                    for round in 0..3 {
                        let written = self.table.write_key(
                            slot,
                            payload_type,
                            event,
                            held_ms,
                            round == 0,
                            &mut buffer,
                            now_ns,
                        );
                        let socket = self.sockets.get(slot).and_then(Option::as_ref);
                        if let (Some((to, length)), Some(socket)) = (written, socket) {
                            let _ = socket.send_to(&buffer[..length], to);
                        }
                    }
                }
            }
            Command::ClockRate(id, hertz) => {
                if let Some(&slot) = self.slots.get(&id) {
                    self.table.set_clock_rate(slot, hertz);
                }
            }
            Command::Rtcp(id, enabled) => {
                if let Some(&slot) = self.slots.get(&id) {
                    self.table.set_rtcp(slot, enabled);
                }
            }
            Command::ForgetSource(id) => {
                if let Some(&slot) = self.slots.get(&id) {
                    self.table.forget_source(slot);
                }
            }
            Command::Transcode(id, stage) => {
                if let Some(&slot) = self.slots.get(&id) {
                    self.table.set_transcode(slot, stage);
                }
            }
            Command::Listen(id, tap) => {
                if let Some(&slot) = self.slots.get(&id) {
                    self.table.set_listen(slot, tap);
                }
            }
            Command::Bridge(a, b) => {
                if let (Some(&a), Some(&b)) = (self.slots.get(&a), self.slots.get(&b)) {
                    self.table.bridge(a, b);
                }
            }
            Command::MapPayloadTypes(id, pairs) => {
                if let Some(&slot) = self.slots.get(&id) {
                    self.table.map_payload_types(slot, &pairs);
                }
            }
        }
        self.shared.legs.store(self.table.len(), Ordering::Relaxed);
    }

    /// Hands events to the call core. A full queue never blocks media: the
    /// event is counted as lost instead.
    fn flush_events(&mut self) {
        for event in self.pending_events.drain(..) {
            if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) =
                self.events.try_send(event)
            {
                self.shared.events_lost.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn publish(&self) {
        let Counters {
            forwarded,
            invalid,
            rtcp: _,
            wrong_source,
            no_peer,
            not_latched,
            srtp_failed,
            rtcp_refused,
            truncated,
            reports_sent: _,
            transcoded: _,
            transcode_dropped,
            keys: _,
            keys_dropped: _,
            keys_sent: _,
            heard: _,
            spoken: _,
            held_for_speech: _,
        } = self.table.counters;
        self.shared.forwarded.store(forwarded, Ordering::Relaxed);
        self.shared.dropped.store(
            invalid
                + wrong_source
                + no_peer
                + not_latched
                + srtp_failed
                + rtcp_refused
                + truncated
                + transcode_dropped,
            Ordering::Relaxed,
        );
    }
}

fn register(epoll: RawFd, fd: RawFd, token: u64) -> std::io::Result<()> {
    let mut event = libc::epoll_event {
        events: libc::EPOLLIN as u32,
        u64: token,
    };
    // SAFETY: valid descriptors and a pointer to an event that outlives the call.
    let result = unsafe { libc::epoll_ctl(epoll, libc::EPOLL_CTL_ADD, fd, &mut event) };
    if result < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn pin_to_core(cpu: usize) {
    // SAFETY: the set is a plain value, valid for the call.
    unsafe {
        let mut set: libc::cpu_set_t = zeroed();
        libc::CPU_SET(cpu, &mut set);
        libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &set);
    }
}

/// Turns on kernel arrival times for a socket, for RTCP jitter.
fn enable_arrival_times(fd: RawFd) -> std::io::Result<()> {
    let on: libc::c_int = 1;
    // SAFETY: a valid descriptor, and an option value that outlives the call.
    let result = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TIMESTAMPNS,
            (&on as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// The wall clock, in nanoseconds since the Unix epoch.
fn unix_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos() as u64)
}

/// Reads one packet with its kernel arrival time, in nanoseconds since the
/// epoch; the wall clock if the kernel gave none; and whether the kernel cut
/// it short because it did not fit `buffer` (`MSG_TRUNC`). `None` if nothing
/// was waiting.
fn receive_stamped(
    socket: &UdpSocket,
    buffer: &mut [u8],
) -> Option<(usize, std::net::SocketAddr, u64, bool)> {
    // Room for one SCM_TIMESTAMPNS message, aligned as cmsghdr needs.
    let mut control = [0u64; 8];
    // SAFETY: sockaddr_storage and msghdr are plain data.
    let mut address: libc::sockaddr_storage = unsafe { zeroed() };
    let mut io = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    let mut message: libc::msghdr = unsafe { zeroed() };
    message.msg_name = (&mut address as *mut libc::sockaddr_storage).cast();
    message.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    message.msg_iov = &mut io;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = size_of::<[u64; 8]>() as _;
    // SAFETY: every pointer in `message` points at a buffer above that lives
    // for the call, with its true length.
    let length = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut message, libc::MSG_DONTWAIT) };
    if length < 0 {
        return None;
    }
    let source = socket_address(&address)?;
    let mut arrival = None;
    // SAFETY: the kernel filled `control` and set msg_controllen; the CMSG
    // macros stay within it.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            if (*header).cmsg_level == libc::SOL_SOCKET
                && (*header).cmsg_type == libc::SCM_TIMESTAMPNS
            {
                let time =
                    std::ptr::read_unaligned(libc::CMSG_DATA(header).cast::<libc::timespec>());
                arrival = Some(time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64);
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
    }
    let truncated = message.msg_flags & libc::MSG_TRUNC != 0;
    Some((
        length as usize,
        source,
        arrival.unwrap_or_else(unix_ns),
        truncated,
    ))
}

/// The address the kernel wrote into a `sockaddr_storage`.
fn socket_address(address: &libc::sockaddr_storage) -> Option<std::net::SocketAddr> {
    match i32::from(address.ss_family) {
        libc::AF_INET => {
            // SAFETY: the family says this is a sockaddr_in.
            let v4 =
                unsafe { &*(address as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            Some(std::net::SocketAddr::from((
                u32::from_be(v4.sin_addr.s_addr).to_be_bytes(),
                u16::from_be(v4.sin_port),
            )))
        }
        libc::AF_INET6 => {
            // SAFETY: the family says this is a sockaddr_in6.
            let v6 = unsafe {
                &*(address as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
            };
            Some(std::net::SocketAddr::from((
                v6.sin6_addr.s6_addr,
                u16::from_be(v6.sin6_port),
            )))
        }
        _ => None,
    }
}
