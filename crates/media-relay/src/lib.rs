//! RTP relay for telesto.
//!
//! - **One worker per media core.** Each owns its legs and sockets, with no
//!   locks on the packet path. A call's legs all live on one core, so relaying
//!   never crosses cores.
//! - **A port per leg,** across a list of media addresses, so ports do not cap
//!   capacity.
//! - **Symmetric RTP with latching**: nothing goes toward a leg
//!   until its first valid packet; then it is locked to that source and SSRC,
//!   and a change is accepted only after silence.
//! - **Header rewrite**: sequence, timestamp, SSRC and payload
//!   type, continuous across a change of the relayed stream.
//! - **epoll** with a load-adaptive wait. `io_uring` is to be an
//!   option.
//!
//! - **SRTP per leg**, with the leg's own keys each way. With
//!   SRTP on, a packet must authenticate before it can latch.
//!
//! - **RTCP ended per leg** (`rtcp`): reception statistics from
//!   kernel arrival times, reports read from each remote side, and our own
//!   reports sent toward it, with the whole path's loss for relayed media.
//!   RTCP multiplexed on the RTP port only (RFC 5761).
//!
//! **Not here yet:** the Opus structure check.
//!
//! The call core drives it through `Relay`, from any thread: commands go to
//! each worker over a bounded queue, and events come back over another.

#![deny(unsafe_op_in_unsafe_fn)]

mod listen;
mod opus_audio;
pub mod rtcp;
mod rtp;
mod table;
mod transcode;
mod worker;

pub use audio::{Report, Stage};
pub use listen::{Change, Listen, Tap, MOST_STAGES};
pub use opus_audio::{OpusDecoder, OpusEncoder};
pub use rtp::{is_rtcp, parse, payload_length, rewrite, Header, Invalid};
pub use srtp::{MasterKey, Suite};
pub use table::{Counters, Decision, DropReason, Event, LegSrtp, Table, Timing};
pub use transcode::{Codec, Transcode, Transcoder, Wishes};

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use worker::{Command, Settings, Shared, Waker, Worker};

/// Relay settings.
#[derive(Clone, Debug)]
pub struct Config {
    /// Media addresses. Ports are allocated across all of them.
    pub addresses: Vec<IpAddr>,
    /// The port range on each address, inclusive.
    pub ports: (u16, u16),
    /// Number of media cores, one worker each.
    pub cores: usize,
    /// CPUs to pin the workers to, in order. Empty for no pinning.
    pub pin: Vec<usize>,
    /// The batching tick at light load. Zero turns batching off.
    pub tick: Duration,
    /// If the packet rate means a tick would catch at least this many
    /// packets, the core batches anyway, so it does not sleep.
    pub busy_packets: usize,
    /// A new source or SSRC is accepted only after this much silence.
    pub rebind_after: Duration,
    /// No packet for this long raises `Event::MediaTimeout`.
    pub media_timeout: Duration,
    /// Commands queued per core before `Overloaded`.
    pub command_queue: usize,
    /// Events queued for the call core before they are lost and counted.
    pub event_queue: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            addresses: vec![IpAddr::from([127, 0, 0, 1])],
            ports: (20_000, 59_999),
            cores: 1,
            pin: Vec::new(),
            // 500 µs adds about 0.7 ms typical delay in the Docker VM, where
            // 1 ms ticks stretch to about 2 ms (2026-11-08 relay load results).
            tick: Duration::from_micros(500),
            // From the 2026-11-08 load results: sleeping halves the cost at
            // 25 packets per tick, and saves only 10% at 75 while adding delay.
            busy_packets: 32,
            rebind_after: Duration::from_secs(2),
            media_timeout: Duration::from_secs(60),
            command_queue: 4096,
            event_queue: 65_536,
        }
    }
}

#[derive(Debug)]
pub enum RelayError {
    /// The core's command queue is full. Treat as overload.
    Overloaded,
    /// The two legs are on different cores. A call's legs share one core.
    DifferentCores,
    UnknownLeg,
    UnknownCore,
    /// Every port on every media address of the family is in use.
    NoPorts,
    /// No media address of the asked family is configured.
    NoAddress,
    Io(std::io::Error),
}

impl std::fmt::Display for RelayError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for RelayError {}

/// A leg the relay created: its ID, and the local address to put in the SDP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Leg {
    pub id: u64,
    pub core: usize,
    pub address: SocketAddr,
}

/// Counts for one media core.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CoreStats {
    pub legs: usize,
    pub forwarded: u64,
    pub dropped: u64,
    pub events_lost: u64,
    pub wakeups: u64,
    /// Times the worker was woken for commands.
    pub woken: u64,
}

struct Core {
    commands: SyncSender<Command>,
    waker: Arc<Waker>,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Core {
    fn wake(&self) {
        self.shared.woken.fetch_add(1, Ordering::Relaxed);
        self.waker.wake();
    }
}

/// Commands a quiet handle lets wait for a worker before it wakes it
/// without a flush: a sixty-fourth of the default queue.
pub const WAKE_EVERY: usize = 64;

/// When a command wakes its worker.
#[derive(Clone, Copy)]
enum Wake {
    Now,
    OnFlush,
}

/// The relay's commands, waking each worker once per `flush` instead of
/// once per command (`Relay::quiet`), and at the latest once `WAKE_EVERY`
/// commands wait for it.
pub struct Quiet<'a> {
    relay: &'a Relay,
}

impl Quiet<'_> {
    pub fn relay(&self) -> &Relay {
        self.relay
    }

    /// Wakes each worker that got commands since the last flush.
    pub fn flush(&mut self) {
        for core in &self.relay.cores {
            if core.shared.waiting.swap(0, Ordering::AcqRel) > 0 {
                core.wake();
            }
        }
    }

    pub fn add_leg(&mut self, core: usize, family: Family) -> Result<Leg, RelayError> {
        self.relay.add_leg_on(core, family, Wake::OnFlush)
    }

    pub fn bridge(&mut self, a: u64, b: u64) -> Result<(), RelayError> {
        self.relay.bridge_on(a, b, Wake::OnFlush)
    }

    pub fn map_payload_types(&mut self, leg: u64, pairs: &[(u8, u8)]) -> Result<(), RelayError> {
        self.relay.map_payload_types_on(leg, pairs, Wake::OnFlush)
    }

    pub fn set_srtp(
        &mut self,
        leg: u64,
        keys: Option<(Suite, MasterKey, MasterKey)>,
    ) -> Result<(), RelayError> {
        self.relay.set_srtp_on(leg, keys, Wake::OnFlush)
    }

    pub fn set_clock_rate(&mut self, leg: u64, hertz: u32) -> Result<(), RelayError> {
        self.relay.set_clock_rate_on(leg, hertz, Wake::OnFlush)
    }

    pub fn set_rtcp(&mut self, leg: u64, enabled: bool) -> Result<(), RelayError> {
        self.relay.set_rtcp_on(leg, enabled, Wake::OnFlush)
    }

    pub fn set_event_payload_type(
        &mut self,
        leg: u64,
        payload_type: Option<u8>,
        pass: bool,
    ) -> Result<(), RelayError> {
        self.relay
            .set_event_payload_type_on(leg, payload_type, pass, Wake::OnFlush)
    }

    pub fn send_key(
        &mut self,
        leg: u64,
        payload_type: u8,
        event: u8,
        held_ms: u32,
    ) -> Result<(), RelayError> {
        self.relay
            .send_key_on(leg, payload_type, event, held_ms, Wake::OnFlush)
    }

    pub fn forget_source(&mut self, leg: u64) -> Result<(), RelayError> {
        self.relay.forget_source_on(leg, Wake::OnFlush)
    }

    pub fn set_transcode(&mut self, leg: u64, stage: Option<Transcode>) -> Result<(), RelayError> {
        self.relay.set_transcode_on(leg, stage, Wake::OnFlush)
    }

    pub fn set_listen(&mut self, leg: u64, tap: Tap) -> Result<(), RelayError> {
        self.relay.set_listen_on(leg, tap, Wake::OnFlush)
    }

    pub fn remove_leg(&mut self, leg: u64) -> Result<(), RelayError> {
        self.relay.remove_leg_on(leg, Wake::OnFlush)
    }
}

impl Drop for Quiet<'_> {
    fn drop(&mut self) {
        self.flush();
    }
}

/// An address family. A leg's local address must be of the family its
/// remote side uses, so each family has its own free ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub fn of(address: IpAddr) -> Self {
        match address {
            // An IPv4-mapped IPv6 address is reached over IPv4.
            IpAddr::V6(v6) if v6.to_ipv4_mapped().is_none() => Family::V6,
            _ => Family::V4,
        }
    }

    fn index(self) -> usize {
        match self {
            Family::V4 => 0,
            Family::V6 => 1,
        }
    }
}

/// Free ports per family, oldest freed first, so a port is not reused while
/// its old socket may still be closing.
struct Ports {
    free: [VecDeque<SocketAddr>; 2],
    in_use: HashMap<u64, SocketAddr>,
}

/// The relay: its workers, and the port allocator.
pub struct Relay {
    cores: Vec<Core>,
    ports: Mutex<Ports>,
    /// Which families have media addresses.
    families: [bool; 2],
    next_id: AtomicU64,
    /// Seeds the random start of each outgoing stream.
    seed: AtomicU64,
}

impl Relay {
    /// Itself: so `Relay` and `Quiet` name it alike.
    pub fn relay(&self) -> &Relay {
        self
    }

    /// Starts one worker per core. Events for the call core arrive on the
    /// returned receiver.
    pub fn start(config: Config) -> Result<(Self, Receiver<Event>), RelayError> {
        let (events, receiver) = mpsc::sync_channel(config.event_queue.max(1));
        let timing = Timing {
            rebind_after_ms: config.rebind_after.as_millis() as u64,
            media_timeout_ms: config.media_timeout.as_millis() as u64,
        };
        let mut cores = Vec::with_capacity(config.cores);
        for number in 0..config.cores.max(1) {
            let (commands, queue) = mpsc::sync_channel(config.command_queue.max(1));
            let waker = worker::waker().map_err(RelayError::Io)?;
            let shared = Arc::new(Shared::default());
            let settings = Settings {
                cpu: config.pin.get(number).copied(),
                timing,
                tick: config.tick,
                busy_packets: config.busy_packets.max(1),
            };
            let worker = Worker::new(
                settings,
                queue,
                events.clone(),
                shared.clone(),
                waker.clone(),
            )
            .map_err(RelayError::Io)?;
            let thread = std::thread::Builder::new()
                .name(format!("media-{number}"))
                .spawn(move || worker.run())
                .map_err(RelayError::Io)?;
            cores.push(Core {
                commands,
                waker,
                shared,
                thread: Some(thread),
            });
        }

        let (first, last) = config.ports;
        let mut free = [VecDeque::new(), VecDeque::new()];
        for port in first..=last {
            for address in &config.addresses {
                free[Family::of(*address).index()].push_back(SocketAddr::new(*address, port));
            }
        }
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1, |time| time.as_nanos() as u64)
            | 1;
        Ok((
            Self {
                cores,
                families: [Family::V4, Family::V6]
                    .map(|family| config.addresses.iter().any(|a| Family::of(*a) == family)),
                ports: Mutex::new(Ports {
                    free,
                    in_use: HashMap::new(),
                }),
                next_id: AtomicU64::new(1),
                seed: AtomicU64::new(seed),
            },
            receiver,
        ))
    }

    pub fn cores(&self) -> usize {
        self.cores.len()
    }

    /// The core with the fewest legs, for a new call.
    pub fn pick_core(&self) -> usize {
        (0..self.cores.len())
            .min_by_key(|&core| self.cores[core].shared.legs.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Whether media addresses of `family` are configured.
    pub fn has_family(&self, family: Family) -> bool {
        self.families[family.index()]
    }

    /// Creates a leg on `core`, bound to a free port on an address of
    /// `family`, the family of the leg's remote side. The port is ready at
    /// once, and packets that arrive before the worker takes the leg wait in
    /// its socket.
    pub fn add_leg(&self, core: usize, family: Family) -> Result<Leg, RelayError> {
        self.add_leg_on(core, family, Wake::Now)
    }

    fn add_leg_on(&self, core: usize, family: Family, wake: Wake) -> Result<Leg, RelayError> {
        let target = self.cores.get(core).ok_or(RelayError::UnknownCore)?;
        let id = (self.next_id.fetch_add(1, Ordering::Relaxed) << 8) | core as u64;
        let socket = self.bind(id, family)?;
        let address = socket.local_addr().map_err(RelayError::Io)?;
        let random = self.random();
        let mut cname = [0u8; 12];
        cname[..8].copy_from_slice(&self.random().to_be_bytes());
        cname[8..].copy_from_slice(&self.random().to_be_bytes()[..4]);
        let command = Command::Add {
            id,
            socket,
            ssrc: random as u32,
            sequence: (random >> 32) as u16,
            timestamp: (random >> 16) as u32,
            cname,
        };
        if let Err(error) = self.send(target, command, wake) {
            self.release(id);
            return Err(error);
        }
        Ok(Leg { id, core, address })
    }

    /// Joins two legs on the same core, so each relays to the other.
    pub fn bridge(&self, a: u64, b: u64) -> Result<(), RelayError> {
        self.bridge_on(a, b, Wake::Now)
    }

    fn bridge_on(&self, a: u64, b: u64, wake: Wake) -> Result<(), RelayError> {
        let (core_a, core_b) = (core_of(a), core_of(b));
        if core_a != core_b {
            return Err(RelayError::DifferentCores);
        }
        let core = self.cores.get(core_a).ok_or(RelayError::UnknownLeg)?;
        self.send(core, Command::Bridge(a, b), wake)
    }

    /// Maps payload types in packets from `leg` to those its peer expects,
    /// as the two SDP answers set them.
    pub fn map_payload_types(&self, leg: u64, pairs: &[(u8, u8)]) -> Result<(), RelayError> {
        self.map_payload_types_on(leg, pairs, Wake::Now)
    }

    fn map_payload_types_on(
        &self,
        leg: u64,
        pairs: &[(u8, u8)],
        wake: Wake,
    ) -> Result<(), RelayError> {
        let core = self.cores.get(core_of(leg)).ok_or(RelayError::UnknownLeg)?;
        self.send(core, Command::MapPayloadTypes(leg, pairs.to_vec()), wake)
    }

    /// Turns SRTP on for a leg, with the key the remote side offered for what
    /// it sends (`inbound`) and ours for what we send (`outbound`). `None`
    /// turns it off. Key derivation runs here, on the caller's thread.
    pub fn set_srtp(
        &self,
        leg: u64,
        keys: Option<(Suite, MasterKey, MasterKey)>,
    ) -> Result<(), RelayError> {
        self.set_srtp_on(leg, keys, Wake::Now)
    }

    fn set_srtp_on(
        &self,
        leg: u64,
        keys: Option<(Suite, MasterKey, MasterKey)>,
        wake: Wake,
    ) -> Result<(), RelayError> {
        let core = self.cores.get(core_of(leg)).ok_or(RelayError::UnknownLeg)?;
        let srtp = keys
            .map(|(suite, inbound, outbound)| Box::new(LegSrtp::new(suite, &inbound, &outbound)));
        self.send(core, Command::Srtp(leg, srtp), wake)
    }

    /// Sets the RTP clock rate of a leg's payload: 48,000 for Opus, the
    /// default, and 8,000 for G.711. RTCP jitter and sender reports use it.
    pub fn set_clock_rate(&self, leg: u64, hertz: u32) -> Result<(), RelayError> {
        self.set_clock_rate_on(leg, hertz, Wake::Now)
    }

    fn set_clock_rate_on(&self, leg: u64, hertz: u32, wake: Wake) -> Result<(), RelayError> {
        let core = self.cores.get(core_of(leg)).ok_or(RelayError::UnknownLeg)?;
        self.send(core, Command::ClockRate(leg, hertz), wake)
    }

    /// Sets or forgets the payload type of telephone events from a leg's
    /// remote side (RFC 4733). With one set, the leg's key presses are
    /// reported as `Event::Key`. `pass` says whether its events go on to
    /// the peer as they are; without, they end at the relay.
    pub fn set_event_payload_type(
        &self,
        leg: u64,
        payload_type: Option<u8>,
        pass: bool,
    ) -> Result<(), RelayError> {
        self.set_event_payload_type_on(leg, payload_type, pass, Wake::Now)
    }

    fn set_event_payload_type_on(
        &self,
        leg: u64,
        payload_type: Option<u8>,
        pass: bool,
        wake: Wake,
    ) -> Result<(), RelayError> {
        let core = self.cores.get(core_of(leg)).ok_or(RelayError::UnknownLeg)?;
        self.send(core, Command::Events(leg, payload_type, pass), wake)
    }

    /// Sends a key press toward a leg's remote side as telephone events
    /// (RFC 4733) in our stream to it: `payload_type` is the leg's number
    /// for events, `event` the key's number, 0 to 15. For a key that was
    /// pressed and released already, as one that came in a SIP INFO.
    pub fn send_key(
        &self,
        leg: u64,
        payload_type: u8,
        event: u8,
        held_ms: u32,
    ) -> Result<(), RelayError> {
        self.send_key_on(leg, payload_type, event, held_ms, Wake::Now)
    }

    fn send_key_on(
        &self,
        leg: u64,
        payload_type: u8,
        event: u8,
        held_ms: u32,
        wake: Wake,
    ) -> Result<(), RelayError> {
        let core = self.cores.get(core_of(leg)).ok_or(RelayError::UnknownLeg)?;
        self.send(
            core,
            Command::SendKey(leg, payload_type, event, held_ms),
            wake,
        )
    }

    /// Turns our RTCP toward a leg on or off. Off when the leg's SDP lacked
    /// `a=rtcp-mux`, as RTCP may then not go to the RTP port.
    pub fn set_rtcp(&self, leg: u64, enabled: bool) -> Result<(), RelayError> {
        self.set_rtcp_on(leg, enabled, Wake::Now)
    }

    fn set_rtcp_on(&self, leg: u64, enabled: bool, wake: Wake) -> Result<(), RelayError> {
        let core = self.cores.get(core_of(leg)).ok_or(RelayError::UnknownLeg)?;
        self.send(core, Command::Rtcp(leg, enabled), wake)
    }

    /// Forgets the source a leg is latched to, so the next valid packet
    /// latches anew without the wait for silence: for a leg whose remote
    /// side is now another phone (`Table::forget_source`).
    pub fn forget_source(&self, leg: u64) -> Result<(), RelayError> {
        self.forget_source_on(leg, Wake::Now)
    }

    fn forget_source_on(&self, leg: u64, wake: Wake) -> Result<(), RelayError> {
        let core = self.cores.get(core_of(leg)).ok_or(RelayError::UnknownLeg)?;
        self.send(core, Command::ForgetSource(leg), wake)
    }

    /// Sets or removes a leg's transcode stage: what arrives on the leg in
    /// one codec leaves toward its peer in another, by way of linear audio
    /// (`Transcode`). The codecs' state is made here, off the media core.
    pub fn set_transcode(&self, leg: u64, stage: Option<Transcode>) -> Result<(), RelayError> {
        self.set_transcode_on(leg, stage, Wake::Now)
    }

    fn set_transcode_on(
        &self,
        leg: u64,
        stage: Option<Transcode>,
        wake: Wake,
    ) -> Result<(), RelayError> {
        let core = self.cores.get(core_of(leg)).ok_or(RelayError::UnknownLeg)?;
        let stage = stage.map(|spec| Box::new(Transcoder::new(spec)));
        self.send(core, Command::Transcode(leg, stage), wake)
    }

    /// Changes a leg's listening tap (`Tap`): what arrives on the leg is
    /// decoded once for the stages that hear it, and what a stage
    /// reports is passed up with its number (`Event::Heard`). The packets
    /// pass as before (`listen`). A decoder is made here, off the media
    /// core.
    pub fn set_listen(&self, leg: u64, tap: Tap) -> Result<(), RelayError> {
        self.set_listen_on(leg, tap, Wake::Now)
    }

    fn set_listen_on(&self, leg: u64, tap: Tap, wake: Wake) -> Result<(), RelayError> {
        let core = self.cores.get(core_of(leg)).ok_or(RelayError::UnknownLeg)?;
        self.send(core, Command::Listen(leg, tap.prepare()), wake)
    }

    /// Removes a leg and frees its port. This never fails for overload: a
    /// removal that does not fit in the core's queue waits beside it, so no
    /// leg or port is left behind.
    pub fn remove_leg(&self, leg: u64) -> Result<(), RelayError> {
        self.remove_leg_on(leg, Wake::Now)
    }

    fn remove_leg_on(&self, leg: u64, wake: Wake) -> Result<(), RelayError> {
        let core = self.cores.get(core_of(leg)).ok_or(RelayError::UnknownLeg)?;
        match self.send(core, Command::Remove(leg), wake) {
            Err(RelayError::Overloaded) => {
                core.shared.removals.lock().expect("removals").push(leg);
                core.shared.pending.store(true, Ordering::Release);
                core.wake();
            }
            other => other?,
        }
        // A port whose socket is still closing is skipped by `bind`.
        self.release(leg);
        Ok(())
    }

    pub fn stats(&self, core: usize) -> Option<CoreStats> {
        let shared = &self.cores.get(core)?.shared;
        Some(CoreStats {
            legs: shared.legs.load(Ordering::Relaxed),
            forwarded: shared.forwarded.load(Ordering::Relaxed),
            dropped: shared.dropped.load(Ordering::Relaxed),
            events_lost: shared.events_lost.load(Ordering::Relaxed),
            wakeups: shared.wakeups.load(Ordering::Relaxed),
            woken: shared.woken.load(Ordering::Relaxed),
        })
    }

    /// A handle whose commands do not wake their worker at once: `flush`
    /// wakes each worker that got commands, once. For a caller that sends
    /// many commands in a turn, such as a signaling core handling a batch
    /// of messages: a wake is a system call, and an interrupt for a worker
    /// that sleeps. Dropping the handle flushes it.
    pub fn quiet(&self) -> Quiet<'_> {
        Quiet { relay: self }
    }

    fn send(&self, core: &Core, command: Command, wake: Wake) -> Result<(), RelayError> {
        match core.commands.try_send(command) {
            Ok(()) => {
                match wake {
                    Wake::Now => core.wake(),
                    // Past `WAKE_EVERY` waiting, at once: a long turn must
                    // not fill the queue.
                    Wake::OnFlush => {
                        // Swapped, not stored: a count another core adds
                        // meanwhile is woken for here, or counted afresh.
                        if core.shared.waiting.fetch_add(1, Ordering::AcqRel) + 1 >= WAKE_EVERY
                            && core.shared.waiting.swap(0, Ordering::AcqRel) > 0
                        {
                            core.wake();
                        }
                    }
                }
                Ok(())
            }
            Err(TrySendError::Full(_)) => Err(RelayError::Overloaded),
            Err(TrySendError::Disconnected(_)) => Err(RelayError::UnknownCore),
        }
    }

    /// Binds a socket on the oldest free port of `family`. A port that
    /// another program holds is skipped and kept out of use.
    fn bind(&self, id: u64, family: Family) -> Result<UdpSocket, RelayError> {
        let mut ports = self.ports.lock().expect("port lock");
        let ports = &mut *ports;
        if !self.families[family.index()] {
            return Err(RelayError::NoAddress);
        }
        let free = &mut ports.free[family.index()];
        for _ in 0..free.len() {
            let Some(address) = free.pop_front() else {
                break;
            };
            if let Ok(socket) = UdpSocket::bind(address) {
                socket.set_nonblocking(true).map_err(RelayError::Io)?;
                ports.in_use.insert(id, address);
                return Ok(socket);
            }
            // In use elsewhere: try it again last.
            free.push_back(address);
        }
        Err(RelayError::NoPorts)
    }

    fn release(&self, id: u64) {
        let mut ports = self.ports.lock().expect("port lock");
        if let Some(address) = ports.in_use.remove(&id) {
            ports.free[Family::of(address.ip()).index()].push_back(address);
        }
    }

    /// A 64-bit value from xorshift. RFC 3550 wants the start of each stream
    /// to be unpredictable to an outsider, not cryptographically random.
    fn random(&self) -> u64 {
        let mut value = self.seed.load(Ordering::Relaxed);
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.seed.store(value, Ordering::Relaxed);
        value
    }
}

impl Drop for Relay {
    /// Closing a worker's command queue ends it, even when the queue is full.
    fn drop(&mut self) {
        for core in &mut self.cores {
            let (closed, _) = mpsc::sync_channel(1);
            drop(std::mem::replace(&mut core.commands, closed));
            core.waker.wake();
        }
        for core in &mut self.cores {
            if let Some(thread) = core.thread.take() {
                let _ = thread.join();
            }
        }
    }
}

/// The core is in the low 8 bits of a leg ID.
fn core_of(leg: u64) -> usize {
    (leg & 0xff) as usize
}
