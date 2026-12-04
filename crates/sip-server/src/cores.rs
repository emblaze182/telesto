//! Several signaling cores on one node.
//!
//! - **One port.** Every core has its own UDP socket and TCP and TLS
//!   listeners, all on the same address and ports (`SO_REUSEPORT`). The
//!   kernel picks the core a datagram or a new connection reaches, by a hash
//!   of the peer's address and port, so what one peer sends stays in order
//!   on one core.
//! - **One owner per call.** The core a message reaches parses it and finds
//!   its owner (`Steering`): the core named in a response's Via branch or
//!   a request's To tag, or for a new request a keyed hash of its Call-ID.
//!   A message for another core is handed to it whole, with the flow it
//!   came on, and parsed there again. Calls, transactions, dialogs and
//!   timers are touched only by their own core: no locks.
//! - **Queues.** Each core has two bounded queues in (`Mail`): one for
//!   datagrams, which their senders resend, and one for what nobody sends
//!   again, so a flood of datagrams cannot crowd that out (SR-8): messages
//!   that came on a stream, bytes for a connection, a transport failure, a
//!   media timeout. A core looks into both on every turn of its loop
//!   (SR-1), is woken only when it sleeps in its poll, and then once per
//!   batch handed to it, not once per message: a wake is a system call for
//!   the sender and an interrupt for the core. A full queue loses the
//!   message and counts it (`Stats::forward_drops`).
//! - **Streams.** A connection belongs to the core that took or opened it,
//!   whose number is in the connection's ID. What another core sends on it
//!   goes through that core's queue. Each core opens its own connection to
//!   a peer it needs. A failure on a connection is told to every core, as
//!   its transactions may be on any.
//! - **Media.** The relay is shared. Its events reach core 0, which tells
//!   the others; only the core with that leg acts.

use crate::{
    run_core, Config, Core, Flow, Forward, Net, Protocol, Stats, Steering, Stop, StreamConfig,
};
use session::Media;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{fence, AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::Arc;
use std::time::Instant;

/// The poll token of a core's waker.
pub(crate) const WAKER: mio::Token = mio::Token(usize::MAX);

/// What a core's queue holds.
#[derive(Debug)]
pub(crate) enum Mail {
    /// A message this core owns.
    Message(Forward),
    /// Bytes for a connection this core holds.
    Send(Vec<u8>, Flow),
    /// A peer could not be reached over a stream.
    Failed(Protocol, SocketAddr),
    /// A media leg fell silent.
    MediaTimeout(u64),
    /// A key was pressed on a media leg: the leg, the DTMF event's number
    /// and the milliseconds it was held.
    Key(u64, u8, u32),
    /// A stage that hears a media leg reports something: the leg, the
    /// stage's number and the report.
    Heard(u64, u32, media_relay::Report),
}

/// Messages a core's queue holds at most: some 16 MB of datagrams, a
/// burst of about a second at the rates measured.
const QUEUE: usize = 16_384;

/// Messages taken from the queue before the core turns to its socket and
/// timers again.
const MAIL_PER_TURN: usize = 1_024;

/// One core's ends of the queues.
pub(crate) struct Mesh {
    me: u8,
    pub(crate) steering: Steering,
    senders: Vec<SyncSender<Mail>>,
    /// The queues for what is not sent again, and this core's end of its
    /// own.
    kept_senders: Vec<SyncSender<Mail>>,
    kept: Receiver<Mail>,
    wakers: Vec<Arc<mio::Waker>>,
    /// Which cores sleep in their poll, or are about to.
    asleep: Vec<Arc<AtomicBool>>,
    inbox: Receiver<Mail>,
    /// A message taken from the queue while making ready to sleep.
    early: Option<Mail>,
    /// The cores handed something since they were last woken.
    to_wake: Vec<bool>,
    /// Messages lost to a full queue.
    pub(crate) drops: u64,
}

impl Mesh {
    /// Hands on what `core` gave other cores since the last call, and
    /// wakes them.
    pub(crate) fn post(&mut self, core: &mut Core<Net>) {
        let forwarded: Vec<_> = core.forwarded().collect();
        for (owner, forward) in forwarded {
            self.send(owner, Mail::Message(forward));
        }
        let mut outbox = std::mem::take(&mut core.transport().outbox);
        for (holder, bytes, flow) in outbox.drain(..) {
            self.send(holder, Mail::Send(bytes, flow));
        }
        core.transport().outbox = outbox;
        self.wake();
    }

    /// Tells every other core.
    pub(crate) fn tell_all(&mut self, mail: Mail) {
        for other in 0..self.senders.len() as u8 {
            if other == self.me {
                continue;
            }
            let copy = match &mail {
                Mail::Failed(protocol, peer) => Mail::Failed(*protocol, *peer),
                Mail::MediaTimeout(leg) => Mail::MediaTimeout(*leg),
                Mail::Key(leg, event, held_ms) => Mail::Key(*leg, *event, *held_ms),
                Mail::Heard(leg, stage, report) => Mail::Heard(*leg, *stage, *report),
                // Only these are told to all.
                Mail::Message(_) | Mail::Send(..) => continue,
            };
            self.send(other, copy);
        }
        self.wake();
    }

    fn send(&mut self, to: u8, mail: Mail) {
        // A datagram is sent again by its peer; nothing else is.
        let resent =
            matches!(&mail, Mail::Message(forward) if forward.flow.protocol == Protocol::Udp);
        let senders = if resent {
            &self.senders
        } else {
            &self.kept_senders
        };
        let Some(sender) = senders.get(usize::from(to)) else {
            return;
        };
        match sender.try_send(mail) {
            Ok(()) => self.to_wake[usize::from(to)] = true,
            Err(TrySendError::Full(_)) => self.drops += 1,
            // That core has stopped.
            Err(TrySendError::Disconnected(_)) => {}
        }
    }

    fn wake(&mut self) {
        // Pairs with the fence in `sleep`: either that core sees our mail
        // after it says it sleeps, or we see that it sleeps.
        fence(Ordering::SeqCst);
        for (core, wake) in self.to_wake.iter_mut().enumerate() {
            if std::mem::take(wake) && self.asleep[core].load(Ordering::Relaxed) {
                let _ = self.wakers[core].wake();
            }
        }
    }

    /// Says this core is about to sleep in its poll, so others wake it.
    /// False if mail came meanwhile: the core must not sleep.
    pub(crate) fn sleep(&mut self) -> bool {
        self.asleep[usize::from(self.me)].store(true, Ordering::Relaxed);
        fence(Ordering::SeqCst);
        if self.early.is_none() {
            self.early = self.next();
        }
        if self.early.is_some() {
            self.awake();
            return false;
        }
        true
    }

    /// Says this core is out of its poll.
    pub(crate) fn awake(&mut self) {
        self.asleep[usize::from(self.me)].store(false, Ordering::Relaxed);
    }

    /// The next thing another core sent this one: first what nobody sends
    /// again.
    fn next(&mut self) -> Option<Mail> {
        self.early
            .take()
            .or_else(|| self.kept.try_recv().ok())
            .or_else(|| self.inbox.try_recv().ok())
    }

    /// Handles what other cores sent this one, up to a turn's share.
    /// Whether more may be waiting.
    pub(crate) fn take<M: Media>(&mut self, core: &mut Core<Net>, media: &mut M) -> bool {
        for _ in 0..MAIL_PER_TURN {
            let Some(mail) = self.next() else {
                return false;
            };
            let now = Instant::now();
            match mail {
                Mail::Message(forward) => core.receive_forwarded(&forward, now, media),
                Mail::Send(bytes, flow) => core.transport().streams.send(&bytes, flow),
                Mail::Failed(protocol, peer) => core.transport_failed(protocol, peer, now, media),
                Mail::MediaTimeout(leg) => core.media_timeout(leg, media),
                Mail::Key(leg, event, held_ms) => core.key_from_media(leg, event, held_ms, media),
                Mail::Heard(leg, stage, report) => {
                    core.heard_from_media(leg, stage, report.bytes(), media)
                }
            }
        }
        true
    }
}

/// `cores` UDP sockets on `address`, one per core, sharing its port
/// (`SO_REUSEPORT`); with a port of 0, the port the first one got. One
/// core gets a plain socket.
pub fn bind_udp(address: SocketAddr, cores: usize) -> std::io::Result<Vec<UdpSocket>> {
    if cores <= 1 {
        return Ok(vec![UdpSocket::bind(address)?]);
    }
    if cores > usize::from(u8::MAX) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "at most 255 signaling cores",
        ));
    }
    let mut address = address;
    let mut sockets = Vec::with_capacity(cores);
    for _ in 0..cores {
        use socket2::{Domain, Socket, Type};
        let socket = Socket::new(Domain::for_address(address), Type::DGRAM, None)?;
        socket.set_reuse_port(true)?;
        if address.is_ipv6() {
            socket.set_only_v6(false)?;
        }
        socket.bind(&address.into())?;
        let socket: UdpSocket = socket.into();
        address = socket.local_addr()?;
        sockets.push(socket);
    }
    Ok(sockets)
}

/// Runs one signaling core per socket in `sockets` (from `bind_udp`) until
/// `stop` says, core 0 on this thread and the others on their own, and
/// returns their counts added up. `modules` makes each core's modules, on
/// its own thread. `config.core` is ignored: the cores are numbered from 0.
/// The node's limits are shared out: `Admission::max_setup` and
/// `StreamConfig::max_connections` are each core's share. An error or a
/// panic on one core stops them all; a panic is passed on, or returned
/// as an error if another core than 0 had it.
pub fn run_cores(
    config: Config,
    sockets: Vec<UdpSocket>,
    streams: StreamConfig,
    relay: &media_relay::Relay,
    events: &Receiver<media_relay::Event>,
    stop: &Stop,
    modules: &(dyn Fn(usize) -> Vec<Box<dyn signal::Module>> + Sync),
) -> std::io::Result<Stats> {
    let count = sockets.len();
    if count == 0 || count > usize::from(u8::MAX) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "from 1 to 255 signaling cores",
        ));
    }
    if count == 1 {
        let socket = sockets.into_iter().next().expect("one socket");
        let config = Config { core: 0, ..config };
        return crate::run_with(config, socket, streams, relay, events, stop, modules(0));
    }
    let mut config = config;
    config.admission.max_setup = config
        .admission
        .max_setup
        .map(|calls| calls.div_ceil(count));
    let mut streams = streams;
    streams.max_connections = streams.max_connections.div_ceil(count).max(1);
    let steering = Steering::new(count as u8);
    let mut polls = Vec::with_capacity(count);
    let mut wakers = Vec::with_capacity(count);
    for _ in 0..count {
        let poll = mio::Poll::new()?;
        wakers.push(Arc::new(mio::Waker::new(poll.registry(), WAKER)?));
        polls.push(poll);
    }
    let meshes = meshes(&steering, &wakers);
    let mut parts: Vec<_> = sockets.into_iter().zip(polls).zip(meshes).collect();
    std::thread::scope(|scope| {
        let ((first_socket, first_poll), first_mesh) = parts.remove(0);
        let mut threads = Vec::with_capacity(count - 1);
        for (index, ((socket, poll), mesh)) in parts.into_iter().enumerate() {
            let number = index + 1;
            let config = Config {
                core: number as u8,
                ..config.clone()
            };
            let streams = streams.clone();
            let spawned = std::thread::Builder::new()
                .name(format!("sip-{number}"))
                .spawn_scoped(scope, move || {
                    let _guard = StopOnPanic(stop);
                    let result = run_core(
                        config,
                        socket,
                        streams,
                        relay,
                        None,
                        stop,
                        modules(number),
                        poll,
                        Some(mesh),
                    );
                    if result.is_err() {
                        stop.now();
                    }
                    result
                });
            match spawned {
                Ok(thread) => threads.push(thread),
                Err(error) => {
                    stop.now();
                    return Err(error);
                }
            }
        }
        let config = Config { core: 0, ..config };
        let guard = StopOnPanic(stop);
        let first = run_core(
            config,
            first_socket,
            streams,
            relay,
            Some(events),
            stop,
            modules(0),
            first_poll,
            Some(first_mesh),
        );
        drop(guard);
        if first.is_err() {
            stop.now();
        }
        let mut total = first?;
        for thread in threads {
            let stats = thread
                .join()
                .map_err(|_| std::io::Error::other("a signaling core panicked"))??;
            add(&mut total, &stats);
        }
        Ok(total)
    })
}

impl Mesh {
    /// What wakes this core.
    pub(crate) fn waker(&self) -> Arc<mio::Waker> {
        self.wakers[usize::from(self.me)].clone()
    }
}

/// Each core's ends of the queues between `wakers.len()` cores.
fn meshes(steering: &Steering, wakers: &[Arc<mio::Waker>]) -> Vec<Mesh> {
    let count = wakers.len();
    let (senders, inboxes): (Vec<_>, Vec<_>) = (0..count).map(|_| sync_channel(QUEUE)).unzip();
    let (kept_senders, kept): (Vec<_>, Vec<_>) = (0..count).map(|_| sync_channel(QUEUE)).unzip();
    let asleep: Vec<_> = (0..count)
        .map(|_| Arc::new(AtomicBool::new(false)))
        .collect();
    inboxes
        .into_iter()
        .zip(kept)
        .enumerate()
        .map(|(me, (inbox, kept))| Mesh {
            me: me as u8,
            steering: steering.clone(),
            senders: senders.clone(),
            kept_senders: kept_senders.clone(),
            kept,
            wakers: wakers.to_vec(),
            asleep: asleep.clone(),
            inbox,
            early: None,
            to_wake: vec![false; count],
            drops: 0,
        })
        .collect()
}

/// Sets `stop` if its thread unwinds: a core that panics stops them all,
/// rather than leave the others running without its calls, or waiting.
struct StopOnPanic<'a>(&'a Stop);

impl Drop for StopOnPanic<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.now();
        }
    }
}

/// Adds `more` to `total`, field by field. Every field is named, so a new
/// one cannot be left out.
pub(crate) fn add(total: &mut Stats, more: &Stats) {
    let Stats {
        streams,
        calls_started,
        calls_answered,
        calls_ended,
        bad_messages,
        receive_drops,
        calls_refused,
        busy_periods,
        media_refused,
        keys,
        keys_converted,
        heard,
        signals,
        signals_passed_on,
        signals_taken,
        signals_unclaimed,
        signals_unanswered,
        signals_sent,
        words,
        words_lost,
        messages_refused,
        socket_errors,
        transport_failures,
        error_replies,
        error_replies_limited,
        forwarded,
        forward_drops,
        calls_cut,
    } = *more;
    let crate::StreamStats {
        accepted,
        opened,
        refused,
        failed,
        closed,
        framing,
        overflowed,
        idle,
        resumed,
        dropped,
        open,
    } = streams;
    let sum = &mut total.streams;
    sum.accepted += accepted;
    sum.opened += opened;
    sum.refused += refused;
    sum.failed += failed;
    sum.closed += closed;
    sum.framing += framing;
    sum.overflowed += overflowed;
    sum.idle += idle;
    sum.resumed += resumed;
    sum.dropped += dropped;
    sum.open += open;
    total.calls_started += calls_started;
    total.calls_answered += calls_answered;
    total.calls_ended += calls_ended;
    total.bad_messages += bad_messages;
    total.receive_drops += receive_drops;
    total.calls_refused += calls_refused;
    total.busy_periods += busy_periods;
    total.media_refused += media_refused;
    total.keys += keys;
    total.keys_converted += keys_converted;
    total.heard += heard;
    total.signals += signals;
    total.signals_passed_on += signals_passed_on;
    total.signals_taken += signals_taken;
    total.signals_unclaimed += signals_unclaimed;
    total.signals_unanswered += signals_unanswered;
    total.signals_sent += signals_sent;
    total.words += words;
    total.words_lost += words_lost;
    total.messages_refused += messages_refused;
    total.socket_errors += socket_errors;
    total.transport_failures += transport_failures;
    total.error_replies += error_replies;
    total.error_replies_limited += error_replies_limited;
    total.forwarded += forwarded;
    total.forward_drops += forward_drops;
    total.calls_cut += calls_cut;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Vec<Mesh>, Vec<mio::Poll>) {
        let polls: Vec<mio::Poll> = (0..2).map(|_| mio::Poll::new().unwrap()).collect();
        let wakers: Vec<_> = polls
            .iter()
            .map(|poll| Arc::new(mio::Waker::new(poll.registry(), WAKER).unwrap()))
            .collect();
        (meshes(&Steering::seeded(2, 1), &wakers), polls)
    }

    fn datagram() -> Mail {
        Mail::Message(Forward {
            bytes: b"x".to_vec(),
            flow: Flow::udp("127.0.0.1:5060".parse().unwrap()),
        })
    }

    /// SR-8: a queue full of datagrams, which are sent again, still takes
    /// what is not: a media timeout, a transport failure, bytes for a
    /// connection, a message that came on a stream. And those are taken
    /// first.
    #[test]
    fn a_queue_full_of_datagrams_still_takes_what_is_not_sent_again() {
        let (mut meshes, _polls) = pair();
        let mut second = meshes.pop().unwrap();
        let mut first = meshes.pop().unwrap();
        for _ in 0..QUEUE + 10 {
            first.send(1, datagram());
        }
        assert_eq!(first.drops, 10);
        let peer: SocketAddr = "127.0.0.1:5070".parse().unwrap();
        let stream = Flow {
            protocol: Protocol::Tcp,
            peer,
            connection: 17,
        };
        first.tell_all(Mail::MediaTimeout(7));
        first.tell_all(Mail::Failed(Protocol::Tcp, peer));
        first.send(1, Mail::Send(b"y".to_vec(), stream));
        first.send(
            1,
            Mail::Message(Forward {
                bytes: b"z".to_vec(),
                flow: stream,
            }),
        );
        assert_eq!(first.drops, 10, "nothing more was lost");
        assert!(matches!(second.next(), Some(Mail::MediaTimeout(7))));
        assert!(matches!(
            second.next(),
            Some(Mail::Failed(Protocol::Tcp, _))
        ));
        assert!(matches!(second.next(), Some(Mail::Send(..))));
        assert!(matches!(second.next(), Some(Mail::Message(forward)) if forward.flow == stream));
        assert!(
            matches!(second.next(), Some(Mail::Message(forward)) if forward.flow.protocol == Protocol::Udp)
        );
    }
}
