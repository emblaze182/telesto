//! Measures the media relay path by I/O method, on one or more relay cores. It
//! measures the cost per packet with and without crypto, one port per leg
//! against one shared port, and batched waits.
//!
//! Generators on other cores send batches with `sendmmsg`. They either send as
//! fast as they can, which saturates the relay cores, or at a set total rate,
//! which shows the cost at realistic batch sizes. Each relay core receives each
//! packet, rewrites its RTP header as a real relay would, optionally does the
//! crypto work of SRTP, and sends it to a sink.
//!
//! The cost per packet is the relay threads' own CPU time, read from the kernel,
//! divided by the packets they forwarded. So it holds whether or not they are
//! saturated. Generator and sink CPU is reported too, so a run where the test
//! itself was the limit can be seen.
//!
//! Each packet carries its send time in its last 8 bytes, and the sink records
//! how long it took to arrive. Batched waits add delay, and this shows how much.
//!
//! Modes:
//!   epoll: one port per leg, with epoll and one recv and send call per packet
//!   mmsg:  one shared port per relay core, with recvmmsg and sendmmsg batches
//!   uring: one port per leg, with io_uring
//!
//! With `--wait-us N`, the epoll and uring loops sleep until the next tick of N
//! microseconds and then handle everything that has arrived, instead of waking
//! for every packet. With `--active N`, only N sockets per relay core get
//! traffic and the rest sit idle, to show what idle sockets cost.
//!
//! Over loopback, the sender's system call also does the receiver's kernel work.
//! So this understates the relay's receive cost and overstates its send cost,
//! compared to a real network card. Treat the numbers as relative.
//!
//! Usage: relay-bench --mode epoll|mmsg|uring [--relays N] [--sockets N per relay]
//!        [--active N per relay] [--rate packets/s, 0 for flat out]
//!        [--wait-us N] [--generators N] [--sinks N] [--seconds N] [--crypto]
//!        [--smooth]

use io_uring::{opcode, types, IoUring};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use std::collections::HashMap;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PACKET_SIZE: usize = 172; // 12 bytes of RTP header and 160 bytes of audio.
const STAMP: usize = PACKET_SIZE - 8; // The send time sits in the last 8 bytes.
const BUFFER_SIZE: usize = 256; // Room for crypto tags.
const BATCH: usize = 64;
const EVENTS: usize = 1024; // epoll events taken per call.
const ROUNDS: usize = 8; // At most this many full event lists per tick.
const FIRST_PORT: u16 = 20_000;
const PORTS_PER_ADDRESS: usize = 45_000;
const ADDRESSES: usize = 8; // 127.0.0.1 to 127.0.0.8, so up to 360,000 sockets.
const SINK_PORT: u16 = 19_000;
const SHARED_PORT_BUFFER: libc::c_int = 8 << 20;
const LATENCY_BUCKET_NS: u64 = 10_000; // 10 µs per histogram bucket.
const LATENCY_BUCKETS: usize = 5_000; // Up to 50 ms; later arrivals go in the last.

type Failure = Box<dyn std::error::Error>;

/// Sets a socket's receive buffer, above the system limit if need be. This
/// needs NET_ADMIN, which the container has.
fn set_receive_buffer(socket: &UdpSocket, bytes: libc::c_int) -> std::io::Result<()> {
    // SAFETY: a valid socket and a pointer to an int that outlives the call.
    check(unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUFFORCE,
            (&bytes as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    })?;
    Ok(())
}

fn pin_to_core(core: usize) {
    // SAFETY: the set is a plain value, and is valid for the call.
    unsafe {
        let mut set: libc::cpu_set_t = zeroed();
        libc::CPU_SET(core, &mut set);
        libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &set);
    }
}

fn check(result: libc::c_int) -> std::io::Result<libc::c_int> {
    if result < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn raw_address(address: SocketAddrV4) -> libc::sockaddr_in {
    // SAFETY: an all-zero sockaddr_in is valid.
    let mut raw: libc::sockaddr_in = unsafe { zeroed() };
    raw.sin_family = libc::AF_INET as libc::sa_family_t;
    raw.sin_port = address.port().to_be();
    raw.sin_addr.s_addr = u32::from(*address.ip()).to_be();
    raw
}

/// The relay address of socket number `index`, counted over all relay cores.
fn relay_address(index: usize) -> SocketAddrV4 {
    let host = 1 + (index / PORTS_PER_ADDRESS) as u8;
    let port = FIRST_PORT + (index % PORTS_PER_ADDRESS) as u16;
    SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, host), port)
}

/// Nanoseconds on the monotonic clock, which every thread shares.
fn now_ns() -> u64 {
    // SAFETY: an all-zero timespec is valid, and the call only writes it.
    let mut time: libc::timespec = unsafe { zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) };
    time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64
}

/// Ticks taken by every pacer, so the real tick rate can be reported.
static TICKS: AtomicU64 = AtomicU64::new(0);

/// Sleeps until the next tick, or does nothing when the period is zero.
struct Pacer {
    period: Duration,
    next: Instant,
}

impl Pacer {
    fn new(wait_us: u64) -> Self {
        let period = Duration::from_micros(wait_us);
        if !period.is_zero() {
            // The default timer slack of 50 µs would blur short ticks.
            // SAFETY: a plain prctl call on this thread.
            unsafe { libc::prctl(libc::PR_SET_TIMERSLACK, 1_000) };
        }
        Self {
            period,
            next: Instant::now(),
        }
    }

    fn on(&self) -> bool {
        !self.period.is_zero()
    }

    fn wait(&mut self) {
        TICKS.fetch_add(1, Ordering::Relaxed);
        self.next += self.period;
        let now = Instant::now();
        if self.next > now {
            std::thread::sleep(self.next - now);
        } else {
            // Behind schedule: start again from now rather than rush to catch up.
            self.next = now;
        }
    }
}

/// The work a relay does on each packet, apart from I/O.
struct Rewriter {
    sequence: u16,
    timestamp: u32,
    key: Option<LessSafeKey>,
    packets: u64,
}

impl Rewriter {
    fn new(crypto: bool) -> Self {
        let key = crypto.then(|| {
            LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &[7u8; 16]).expect("valid key length"))
        });
        Self {
            sequence: 0,
            timestamp: 0,
            key,
            packets: 0,
        }
    }

    /// Rewrites the RTP header. With crypto on, does two AES-GCM operations, as
    /// SRTP would do one to open and one to seal. Real SRTP may use another cipher.
    /// The crypto leaves the last 8 bytes alone, as they carry the test's send time.
    #[inline]
    fn process(&mut self, packet: &mut [u8]) {
        self.sequence = self.sequence.wrapping_add(1);
        self.timestamp = self.timestamp.wrapping_add(960);
        packet[2..4].copy_from_slice(&self.sequence.to_be_bytes());
        packet[4..8].copy_from_slice(&self.timestamp.to_be_bytes());
        packet[8..12].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        if let Some(key) = &self.key {
            for _ in 0..2 {
                let mut nonce = [0u8; 12];
                nonce[4..8].copy_from_slice(&self.timestamp.to_be_bytes());
                let (header, audio) = packet[..STAMP].split_at_mut(12);
                let tag = key
                    .seal_in_place_separate_tag(
                        Nonce::assume_unique_for_key(nonce),
                        Aad::from(&*header),
                        audio,
                    )
                    .expect("sealing a small packet works");
                std::hint::black_box(&tag);
            }
        }
        self.packets += 1;
    }
}

/// One port per leg, using epoll_wait and then a recv and send call per packet.
fn run_epoll(
    sockets: &[UdpSocket],
    sink: SocketAddrV4,
    mut rewriter: Rewriter,
    mut pacer: Pacer,
    stop: &AtomicBool,
    count: &AtomicU64,
) -> Result<(), Failure> {
    // SAFETY: plain system calls, with pointers to values that outlive each call.
    unsafe {
        let epoll = check(libc::epoll_create1(0))?;
        for (index, socket) in sockets.iter().enumerate() {
            let mut event = libc::epoll_event {
                events: libc::EPOLLIN as u32,
                u64: index as u64,
            };
            check(libc::epoll_ctl(
                epoll,
                libc::EPOLL_CTL_ADD,
                socket.as_raw_fd(),
                &mut event,
            ))?;
        }
        let destination = raw_address(sink);
        let mut events = vec![libc::epoll_event { events: 0, u64: 0 }; EVENTS];
        let mut buffer = [0u8; BUFFER_SIZE];
        while !stop.load(Ordering::Relaxed) {
            // Without pacing, block until a packet arrives. With pacing, sleep
            // to the next tick, then take everything ready without blocking.
            let timeout = if pacer.on() {
                pacer.wait();
                0
            } else {
                10
            };
            let mut rounds = 0;
            loop {
                let ready = libc::epoll_wait(epoll, events.as_mut_ptr(), EVENTS as i32, timeout);
                for event in events.iter().take(ready.max(0) as usize) {
                    let fd = sockets[event.u64 as usize].as_raw_fd();
                    let received = libc::recv(
                        fd,
                        buffer.as_mut_ptr().cast(),
                        BUFFER_SIZE,
                        libc::MSG_DONTWAIT,
                    );
                    if received < PACKET_SIZE as isize {
                        continue;
                    }
                    rewriter.process(&mut buffer[..PACKET_SIZE]);
                    libc::sendto(
                        fd,
                        buffer.as_ptr().cast(),
                        PACKET_SIZE,
                        libc::MSG_DONTWAIT,
                        (&destination as *const libc::sockaddr_in).cast(),
                        size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    );
                }
                // A full list may mean more are ready; otherwise this tick is done.
                // Under overload the list is always full, so a tick takes at
                // most ROUNDS lists. That bounds the work per tick, and lets the
                // stop signal through.
                rounds += 1;
                if !pacer.on() || (ready as usize) < EVENTS || rounds >= ROUNDS {
                    break;
                }
            }
            count.store(rewriter.packets, Ordering::Relaxed);
        }
    }
    Ok(())
}

/// One shared port, with batches and a table to find the stream of each packet.
fn run_mmsg(
    socket: &UdpSocket,
    sink: SocketAddrV4,
    mut rewriter: Rewriter,
    stop: &AtomicBool,
    count: &AtomicU64,
) -> Result<(), Failure> {
    let mut destination = raw_address(sink);
    let mut buffers = vec![[0u8; BUFFER_SIZE]; BATCH];
    // SAFETY: an all-zero sockaddr_in, iovec and mmsghdr are valid.
    let mut sources: Vec<libc::sockaddr_in> = vec![unsafe { zeroed() }; BATCH];
    let mut iovecs: Vec<libc::iovec> = vec![unsafe { zeroed() }; BATCH];
    let mut receive: Vec<libc::mmsghdr> = vec![unsafe { zeroed() }; BATCH];
    let mut send: Vec<libc::mmsghdr> = vec![unsafe { zeroed() }; BATCH];
    for index in 0..BATCH {
        iovecs[index].iov_base = buffers[index].as_mut_ptr().cast();
        iovecs[index].iov_len = BUFFER_SIZE;
        receive[index].msg_hdr.msg_iov = &mut iovecs[index];
        receive[index].msg_hdr.msg_iovlen = 1;
        receive[index].msg_hdr.msg_name = (&mut sources[index] as *mut libc::sockaddr_in).cast();
        receive[index].msg_hdr.msg_namelen = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        send[index].msg_hdr.msg_iov = &mut iovecs[index];
        send[index].msg_hdr.msg_iovlen = 1;
        send[index].msg_hdr.msg_name = (&mut destination as *mut libc::sockaddr_in).cast();
        send[index].msg_hdr.msg_namelen = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    }

    // Stands in for the table that finds a stream from its source address.
    let mut streams: HashMap<(u32, u16), u64> = HashMap::new();
    let fd = socket.as_raw_fd();
    while !stop.load(Ordering::Relaxed) {
        for iovec in iovecs.iter_mut() {
            iovec.iov_len = BUFFER_SIZE;
        }
        for header in receive.iter_mut() {
            header.msg_hdr.msg_namelen = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        }
        // SAFETY: the headers point at buffers that outlive the call.
        let received = unsafe {
            libc::recvmmsg(
                fd,
                receive.as_mut_ptr(),
                BATCH as u32,
                libc::MSG_DONTWAIT,
                std::ptr::null_mut(),
            )
        };
        if received <= 0 {
            wait_readable(fd);
            continue;
        }
        for index in 0..received as usize {
            let source = (sources[index].sin_addr.s_addr, sources[index].sin_port);
            *streams.entry(source).or_insert(0) += 1;
            rewriter.process(&mut buffers[index][..PACKET_SIZE]);
            iovecs[index].iov_len = PACKET_SIZE;
        }
        // SAFETY: the headers point at buffers that outlive the call.
        unsafe {
            libc::sendmmsg(fd, send.as_mut_ptr(), received as u32, libc::MSG_DONTWAIT);
        }
        count.store(rewriter.packets, Ordering::Relaxed);
    }
    Ok(())
}

/// One port per leg, using io_uring, so one system call carries many operations.
fn run_uring(
    sockets: &[UdpSocket],
    sink: SocketAddrV4,
    mut rewriter: Rewriter,
    mut pacer: Pacer,
    stop: &AtomicBool,
    count: &AtomicU64,
) -> Result<(), Failure> {
    const SEND_FLAG: u64 = 1 << 63;

    let entries = (sockets.len() * 2).clamp(1024, 32_768) as u32;
    // The kernel allows at most 65,536 completion entries.
    let completions = (entries * 4).min(65_536);
    // Deferred task work: the kernel finishes completions only when this thread
    // asks for them, instead of interrupting it as each packet arrives. Without
    // it, a thread sleeping between ticks is still woken for every packet.
    let mut ring: IoUring = IoUring::builder()
        .setup_cqsize(completions)
        .setup_single_issuer()
        .setup_defer_taskrun()
        .build(entries)?;
    let destination = raw_address(sink);
    let mut buffers = vec![[0u8; BUFFER_SIZE]; sockets.len()];

    let push = |ring: &mut IoUring, entry: &io_uring::squeue::Entry| -> Result<(), Failure> {
        // SAFETY: buffers, sockets and the destination all outlive the ring,
        // which this function owns and drops last.
        while unsafe { ring.submission().push(entry) }.is_err() {
            ring.submit()?;
        }
        Ok(())
    };
    let receive_entry = |index: usize, buffers: &mut Vec<[u8; BUFFER_SIZE]>| {
        opcode::Recv::new(
            types::Fd(sockets[index].as_raw_fd()),
            buffers[index].as_mut_ptr(),
            BUFFER_SIZE as u32,
        )
        .build()
        .user_data(index as u64)
    };

    for index in 0..sockets.len() {
        let entry = receive_entry(index, &mut buffers);
        push(&mut ring, &entry)?;
    }

    let mut done = Vec::with_capacity(entries as usize);
    while !stop.load(Ordering::Relaxed) {
        // Without pacing, wait up to 10 ms for a completion. With pacing, hand
        // the kernel last tick's sends and receives, sleep to the next tick,
        // then collect every completion without waiting.
        let wait_ns = if pacer.on() {
            ring.submit()?;
            pacer.wait();
            0
        } else {
            10_000_000
        };
        let timeout = types::Timespec::new().nsec(wait_ns);
        let arguments = types::SubmitArgs::new().timespec(&timeout);
        ring.submitter()
            .submit_with_args(1, &arguments)
            .or_else(|error| match error.raw_os_error() {
                Some(libc::ETIME | libc::EBUSY | libc::EINTR) => Ok(0),
                _ => Err(error),
            })?;
        done.clear();
        done.extend(
            ring.completion()
                .map(|entry| (entry.user_data(), entry.result())),
        );
        for &(user_data, result) in &done {
            if user_data & SEND_FLAG != 0 {
                // The send finished, so the buffer is free for the next receive.
                let index = (user_data & !SEND_FLAG) as usize;
                let entry = receive_entry(index, &mut buffers);
                push(&mut ring, &entry)?;
            } else {
                let index = user_data as usize;
                if result < PACKET_SIZE as i32 {
                    let entry = receive_entry(index, &mut buffers);
                    push(&mut ring, &entry)?;
                    continue;
                }
                rewriter.process(&mut buffers[index][..PACKET_SIZE]);
                let entry = opcode::Send::new(
                    types::Fd(sockets[index].as_raw_fd()),
                    buffers[index].as_ptr(),
                    PACKET_SIZE as u32,
                )
                .dest_addr((&destination as *const libc::sockaddr_in).cast())
                .dest_addr_len(size_of::<libc::sockaddr_in>() as libc::socklen_t)
                .build()
                .user_data(index as u64 | SEND_FLAG);
                push(&mut ring, &entry)?;
            }
        }
        count.store(rewriter.packets, Ordering::Relaxed);
    }
    Ok(())
}

/// Blocks for up to 10 ms until the socket has data, so an idle thread uses no CPU.
fn wait_readable(fd: libc::c_int) {
    let mut poll = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd, for the length of the call.
    unsafe { libc::poll(&mut poll, 1, 10) };
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Relay,
    Sink,
    Generator,
}

/// The kernel thread ID of each test thread, so their CPU time can be read.
type Registry = Arc<Mutex<Vec<(Role, libc::pid_t)>>>;

fn register(registry: &Registry, role: Role) {
    // SAFETY: gettid has no arguments and cannot fail.
    let tid = unsafe { libc::syscall(libc::SYS_gettid) } as libc::pid_t;
    registry.lock().expect("registry lock").push((role, tid));
}

/// Nanoseconds a thread has spent on a CPU, from the kernel's scheduler.
fn cpu_ns(tid: libc::pid_t) -> u64 {
    std::fs::read_to_string(format!("/proc/self/task/{tid}/schedstat"))
        .ok()
        .and_then(|text| text.split_whitespace().next()?.parse().ok())
        .unwrap_or(0)
}

fn cpu_by_role(registry: &Registry) -> [u64; 3] {
    let mut totals = [0u64; 3];
    for &(role, tid) in registry.lock().expect("registry lock").iter() {
        totals[role as usize] += cpu_ns(tid);
    }
    totals
}

/// Sends to its list of relay sockets in batches, round robin, so each leg gets
/// the same rate. `rate` is this generator's packets per second, or 0 for flat
/// out. Each batch carries its send time. With `smooth`, it spins instead of
/// sleeping, so packets leave one or two at a time as they fall due, as traffic
/// from many devices arrives. Without it, packets leave in bursts every 100 µs or
/// more, which batches the relay's work for it.
fn generate(
    targets: Vec<SocketAddrV4>,
    rate: f64,
    smooth: bool,
    stop: &AtomicBool,
    offered: &AtomicU64,
) -> std::io::Result<()> {
    if targets.is_empty() {
        return Ok(());
    }
    let targets: Vec<libc::sockaddr_in> = targets.into_iter().map(raw_address).collect();
    // Many source sockets, so that the shared-port mode sees many streams. They
    // use their own address, as relay sockets may fill every port on the others.
    let mut sources = Vec::with_capacity(32);
    for _ in 0..32 {
        let source = UdpSocket::bind("127.0.0.200:0")?;
        source.set_nonblocking(true)?;
        sources.push(source);
    }
    let mut packet = [0x80u8; PACKET_SIZE];
    let mut iovec = libc::iovec {
        iov_base: packet.as_mut_ptr().cast(),
        iov_len: PACKET_SIZE,
    };
    let stamp = iovec.iov_base.cast::<u8>();
    // SAFETY: an all-zero sockaddr_in and mmsghdr are valid.
    let mut batch: Vec<libc::sockaddr_in> = vec![unsafe { zeroed() }; BATCH];
    let mut headers: Vec<libc::mmsghdr> = vec![unsafe { zeroed() }; BATCH];
    for (header, target) in headers.iter_mut().zip(batch.iter_mut()) {
        header.msg_hdr.msg_iov = &mut iovec;
        header.msg_hdr.msg_iovlen = 1;
        header.msg_hdr.msg_name = (target as *mut libc::sockaddr_in).cast();
        header.msg_hdr.msg_namelen = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    }

    let started = Instant::now();
    let mut next = 0;
    let mut round = 0;
    let mut sent = 0u64;
    while !stop.load(Ordering::Relaxed) {
        let count = if rate > 0.0 {
            let due = (started.elapsed().as_secs_f64() * rate) as u64;
            let behind = due.saturating_sub(sent);
            if behind == 0 {
                if smooth {
                    std::hint::spin_loop();
                } else {
                    std::thread::sleep(Duration::from_micros(100));
                }
                continue;
            }
            behind.min(BATCH as u64) as usize
        } else {
            BATCH
        };
        // The headers point into `batch`, which is not moved, so writing
        // through the vector keeps those pointers valid.
        for slot in batch.iter_mut().take(count) {
            *slot = targets[next];
            next = (next + 1) % targets.len();
        }
        round += 1;
        let fd = sources[round % sources.len()].as_raw_fd();
        // SAFETY: `stamp` points at the last 8 bytes' start within `packet`,
        // which outlives the loop. The headers point at the packet and batch.
        let result = unsafe {
            let time = now_ns().to_ne_bytes();
            std::ptr::copy_nonoverlapping(time.as_ptr(), stamp.add(STAMP), 8);
            libc::sendmmsg(fd, headers.as_mut_ptr(), count as u32, libc::MSG_DONTWAIT)
        };
        if result > 0 {
            sent += result as u64;
            offered.fetch_add(result as u64, Ordering::Relaxed);
        }
    }
    Ok(())
}

/// Receives and discards, in batches. While `measuring` is set, records how long
/// each packet took from its generator, in 10 µs buckets.
fn sink(socket: &UdpSocket, stop: &AtomicBool, measuring: &AtomicBool) -> Vec<u64> {
    let mut latency = vec![0u64; LATENCY_BUCKETS];
    let mut buffers = vec![[0u8; BUFFER_SIZE]; BATCH];
    // SAFETY: an all-zero iovec and mmsghdr are valid.
    let mut iovecs: Vec<libc::iovec> = vec![unsafe { zeroed() }; BATCH];
    let mut headers: Vec<libc::mmsghdr> = vec![unsafe { zeroed() }; BATCH];
    for index in 0..BATCH {
        iovecs[index].iov_base = buffers[index].as_mut_ptr().cast();
        iovecs[index].iov_len = BUFFER_SIZE;
        headers[index].msg_hdr.msg_iov = &mut iovecs[index];
        headers[index].msg_hdr.msg_iovlen = 1;
    }
    let fd = socket.as_raw_fd();
    while !stop.load(Ordering::Relaxed) {
        // SAFETY: the headers point at buffers that outlive the call.
        let received = unsafe {
            libc::recvmmsg(
                fd,
                headers.as_mut_ptr(),
                BATCH as u32,
                libc::MSG_DONTWAIT,
                std::ptr::null_mut(),
            )
        };
        if received <= 0 {
            wait_readable(fd);
            continue;
        }
        if measuring.load(Ordering::Relaxed) {
            let now = now_ns();
            for (header, buffer) in headers.iter().zip(&buffers).take(received as usize) {
                if (header.msg_len as usize) < PACKET_SIZE {
                    continue;
                }
                let sent = u64::from_ne_bytes(buffer[STAMP..PACKET_SIZE].try_into().unwrap());
                let bucket = (now.saturating_sub(sent) / LATENCY_BUCKET_NS) as usize;
                latency[bucket.min(LATENCY_BUCKETS - 1)] += 1;
            }
        }
    }
    latency
}

/// The delay in microseconds below which `fraction` of the packets arrived.
fn percentile(histogram: &[u64], fraction: f64) -> f64 {
    let total: u64 = histogram.iter().sum();
    let target = (total as f64 * fraction).ceil() as u64;
    let mut seen = 0;
    for (bucket, &count) in histogram.iter().enumerate() {
        seen += count;
        if seen >= target.max(1) {
            return ((bucket as u64 + 1) * LATENCY_BUCKET_NS) as f64 / 1000.0;
        }
    }
    0.0
}

/// Memory the kernel considers available, in megabytes.
fn available_mb() -> f64 {
    std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|text| {
            let line = text
                .lines()
                .find(|line| line.starts_with("MemAvailable:"))?;
            line.split_whitespace().nth(1)?.parse::<f64>().ok()
        })
        .map_or(0.0, |kilobytes| kilobytes / 1024.0)
}

struct Options {
    mode: String,
    relays: usize,
    sockets: usize,
    active: usize,
    rate: f64,
    wait_us: u64,
    generators: usize,
    sinks: usize,
    seconds: u64,
    crypto: bool,
    smooth: bool,
}

fn options() -> Result<Options, Failure> {
    let mut options = Options {
        mode: String::from("epoll"),
        relays: 1,
        sockets: 1_000,
        active: 0,
        rate: 0.0,
        wait_us: 0,
        generators: 4,
        sinks: 1,
        seconds: 5,
        crypto: false,
        smooth: false,
    };
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let mut index = 0;
    while index < arguments.len() {
        let value = || -> Result<&String, Failure> {
            arguments
                .get(index + 1)
                .ok_or_else(|| format!("{} needs a value", arguments[index]).into())
        };
        match arguments[index].as_str() {
            "--mode" => options.mode = value()?.clone(),
            "--relays" => options.relays = value()?.parse()?,
            "--sockets" => options.sockets = value()?.parse()?,
            "--active" => options.active = value()?.parse()?,
            "--rate" => options.rate = value()?.parse()?,
            "--wait-us" => options.wait_us = value()?.parse()?,
            "--generators" => options.generators = value()?.parse()?,
            "--sinks" => options.sinks = value()?.parse()?,
            "--seconds" => options.seconds = value()?.parse()?,
            "--smooth" => {
                options.smooth = true;
                index += 1;
                continue;
            }
            "--crypto" => {
                options.crypto = true;
                index += 1;
                continue;
            }
            other => return Err(format!("unknown option {other}").into()),
        }
        index += 2;
    }
    if options.mode == "mmsg" {
        options.sockets = 1;
    }
    if options.active == 0 || options.active > options.sockets {
        options.active = options.sockets;
    }
    let cores = std::thread::available_parallelism()?.get();
    let needed = options.relays + options.sinks + options.generators;
    if options.relays == 0 || options.sinks == 0 || options.generators == 0 || needed > cores {
        return Err(
            format!("need at least one of each thread, and {needed} cores; have {cores}").into(),
        );
    }
    if options.relays * options.sockets > PORTS_PER_ADDRESS * ADDRESSES {
        return Err("too many sockets for the addresses and ports".into());
    }
    Ok(options)
}

fn main() -> Result<(), Failure> {
    let options = options()?;
    let Options {
        relays,
        sockets: per_relay,
        active,
        wait_us,
        generators,
        sinks: sink_count,
        crypto,
        smooth,
        ..
    } = options;
    // Core layout: relays first, then sinks, then generators.
    let first_sink_core = relays;
    let first_generator_core = relays + sink_count;

    let registry: Registry = Arc::new(Mutex::new(Vec::new()));
    let stop_relay = Arc::new(AtomicBool::new(false));
    let stop_load = Arc::new(AtomicBool::new(false));
    let measuring = Arc::new(AtomicBool::new(false));
    let offered = Arc::new(AtomicU64::new(0));

    let mut sink_addresses = Vec::with_capacity(sink_count);
    let mut sink_threads = Vec::with_capacity(sink_count);
    for number in 0..sink_count {
        // A fixed port below the relay range. A port chosen by the kernel can
        // land inside the relay range, which then fails to bind.
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, SINK_PORT + number as u16);
        let socket = UdpSocket::bind(address)?;
        socket.set_nonblocking(true)?;
        sink_addresses.push(address);
        let stop = stop_load.clone();
        let measuring = measuring.clone();
        let registry = registry.clone();
        sink_threads.push(std::thread::spawn(move || {
            pin_to_core(first_sink_core + number);
            register(&registry, Role::Sink);
            sink(&socket, &stop, &measuring)
        }));
    }

    let memory_before = available_mb();
    let setup_started = Instant::now();
    let mut active_targets = Vec::with_capacity(relays * active);
    let mut relay_threads = Vec::with_capacity(relays);
    let mut forwarded = Vec::with_capacity(relays);
    for relay in 0..relays {
        let mut sockets = Vec::with_capacity(per_relay);
        for offset in 0..per_relay {
            let address = relay_address(relay * per_relay + offset);
            let socket = UdpSocket::bind(address)?;
            socket.set_nonblocking(true)?;
            if options.mode == "mmsg" {
                // One shared port carries every leg of its core, so it needs a
                // large buffer to absorb bursts, as a real relay would set.
                set_receive_buffer(&socket, SHARED_PORT_BUFFER)?;
            }
            if offset < active {
                active_targets.push(address);
            }
            sockets.push(socket);
        }
        let count = Arc::new(AtomicU64::new(0));
        forwarded.push(count.clone());
        let stop = stop_relay.clone();
        let registry = registry.clone();
        let mode = options.mode.clone();
        let sink_address = sink_addresses[relay % sink_count];
        relay_threads.push(std::thread::spawn(move || -> Result<(), String> {
            pin_to_core(relay);
            register(&registry, Role::Relay);
            let rewriter = Rewriter::new(crypto);
            let pacer = Pacer::new(wait_us);
            let result = match mode.as_str() {
                "epoll" => run_epoll(&sockets, sink_address, rewriter, pacer, &stop, &count),
                "mmsg" => run_mmsg(&sockets[0], sink_address, rewriter, &stop, &count),
                "uring" => run_uring(&sockets, sink_address, rewriter, pacer, &stop, &count),
                other => Err(format!("unknown mode {other}").into()),
            };
            result.map_err(|error| error.to_string())
        }));
    }
    let setup_seconds = setup_started.elapsed().as_secs_f64();

    let mut generator_threads = Vec::with_capacity(generators);
    for generator in 0..generators {
        let stop = stop_load.clone();
        let offered = offered.clone();
        let registry = registry.clone();
        // Every generator sends to every active socket, each starting at a
        // different place. So each socket gets the same rate, even when there
        // are fewer sockets than generators, as with one shared port per core.
        let start = generator * active_targets.len() / generators;
        let targets: Vec<SocketAddrV4> = active_targets[start..]
            .iter()
            .chain(&active_targets[..start])
            .copied()
            .collect();
        let rate = options.rate / generators as f64;
        generator_threads.push(std::thread::spawn(move || -> std::io::Result<()> {
            pin_to_core(first_generator_core + generator);
            register(&registry, Role::Generator);
            generate(targets, rate, smooth, &stop, &offered)
        }));
    }

    let total_forwarded = || {
        forwarded
            .iter()
            .map(|count| count.load(Ordering::Relaxed))
            .sum::<u64>()
    };

    // Let the system settle before measuring. Large socket counts take longer
    // to register with epoll or io_uring.
    let settle = Duration::from_secs(1 + (relays * per_relay / 100_000) as u64);
    std::thread::sleep(settle);
    let memory_used = memory_before - available_mb();
    let start_forwarded = total_forwarded();
    let start_offered = offered.load(Ordering::Relaxed);
    let start_cpu = cpu_by_role(&registry);
    let start_ticks = TICKS.load(Ordering::Relaxed);
    measuring.store(true, Ordering::Relaxed);
    let started = Instant::now();
    std::thread::sleep(Duration::from_secs(options.seconds));
    let elapsed = started.elapsed().as_secs_f64();
    measuring.store(false, Ordering::Relaxed);
    let end_cpu = cpu_by_role(&registry);
    let ticks = TICKS.load(Ordering::Relaxed) - start_ticks;
    let packets = total_forwarded() - start_forwarded;
    let sent = offered.load(Ordering::Relaxed) - start_offered;

    stop_relay.store(true, Ordering::Relaxed);
    let mut relay_results = Vec::with_capacity(relays);
    for thread in relay_threads {
        relay_results.push(thread.join().map_err(|_| "relay thread panicked")?);
    }
    stop_load.store(true, Ordering::Relaxed);
    for result in relay_results {
        result?;
    }
    for thread in generator_threads {
        thread.join().map_err(|_| "generator thread panicked")??;
    }
    let mut latency = vec![0u64; LATENCY_BUCKETS];
    for thread in sink_threads {
        let histogram = thread.join().map_err(|_| "sink thread panicked")?;
        for (total, count) in latency.iter_mut().zip(histogram) {
            *total += count;
        }
    }

    let busy = |role: Role, threads: usize| {
        let used = end_cpu[role as usize] - start_cpu[role as usize];
        100.0 * used as f64 / (elapsed * 1e9 * threads as f64)
    };
    let relay_cpu = (end_cpu[Role::Relay as usize] - start_cpu[Role::Relay as usize]) as f64;
    let rate = packets as f64 / elapsed;
    let offered_rate = sent as f64 / elapsed;
    println!(
        "RESULT mode={} relays={relays} sockets={per_relay} active={active} wait_us={wait_us} \
         generators={generators} sinks={sink_count} crypto={crypto} smooth={smooth} rate={:.0} \
         forwarded_per_s={rate:.0} offered_per_s={offered_rate:.0} loss_pct={:.2} \
         cpu_us_per_packet={:.3} relay_busy_pct={:.1} generator_busy_pct={:.1} \
         sink_busy_pct={:.1} delay_p50_us={:.0} delay_p99_us={:.0} delay_p999_us={:.0} \
         ticks_per_s={:.0} setup_s={setup_seconds:.2} memory_mb={memory_used:.0}",
        options.mode,
        options.rate,
        (100.0 * (1.0 - rate / offered_rate.max(1.0))).max(0.0),
        relay_cpu / 1000.0 / (packets.max(1) as f64),
        busy(Role::Relay, relays),
        busy(Role::Generator, generators),
        busy(Role::Sink, sink_count),
        percentile(&latency, 0.50),
        percentile(&latency, 0.99),
        percentile(&latency, 0.999),
        ticks as f64 / elapsed / relays as f64,
    );
    Ok(())
}
