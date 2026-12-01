//! Measures an IPv6 address per media leg against a port per leg.
//!
//! All four modes relay the same traffic on one relay core, over IPv6:
//!
//!   port:     a port per leg on one address, epoll, a recv and send per packet
//!             (the relay's design today)
//!   addr:     an address per leg from a local /64, all on one port, otherwise
//!             as `port`. No limit of about 64,000 legs per address.
//!   shared:   one socket for every leg, on the wildcard address. The packet's
//!             destination address, read with IPV6_RECVPKTINFO, names the leg,
//!             so streams are told apart before their first packet, as with a
//!             port per leg. Batches of recvmmsg and sendmmsg, each packet sent
//!             from its leg's own address with IPV6_PKTINFO.
//!   nopktinfo: as `shared`, but streams told apart by source address only, as
//!             a shared port. Shows what reading and setting the
//!             address costs.
//!
//! The local /64 is routed to loopback ("AnyIP"), so every address in it is
//! ours without being configured one by one. The tool sets the route up; it
//! needs NET_ADMIN, which the container has.
//!
//! Generators send at a set total rate, smoothly, as many devices do. With
//! `--wait-us`, the relay sleeps to the next tick and then handles all that
//! arrived, in every mode. The cost per packet is the relay thread's
//! CPU time over the packets it forwarded. Over loopback, absolute numbers
//! understate receive cost and overstate send cost; compare modes.
//!
//! Roles:
//!   local (default): relay, generators and sink on one machine, over
//!             loopback, with the documentation prefix 2001:db8:77::/64.
//!   relay:    waits on TCP port 18000 for cases from a load machine, and
//!             relays to that machine. `--prefix` is the server's routed
//!             prefix, such as a /80 on the network interface; it is
//!             routed to loopback as local, so every address in it is ours.
//!   load:     runs one case against `--relay`: generates, receives and
//!             prints the RESULT line. The relay reports its own CPU time.
//!
//! Usage: addr-bench [--role local|relay|load] [--mode port|addr|shared|nopktinfo]
//!        [--legs N] [--rate packets/s] [--wait-us N] [--generators N]
//!        [--seconds N] [--prefix IPV6] [--prefix-length N] [--relay IPV6]
//!        [--relay-core N]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv6Addr, SocketAddrV6, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

const PACKET_SIZE: usize = 172;
const BUFFER_SIZE: usize = 256;
const BATCH: usize = 64;
const EVENTS: usize = 1024;
const RELAY_PORT: u16 = 20_000;
const FIRST_PORT: u16 = 21_000;
const SINK_PORT: u16 = 19_000;
const CONTROL_PORT: u16 = 18_000;
/// The local test's /64 (RFC 3849 documentation space).
const DEFAULT_PREFIX: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0x0077, 0, 0, 0, 0, 0);
static PREFIX: OnceLock<[u8; 16]> = OnceLock::new();
const IPV6_FREEBIND: libc::c_int = 78;

type Failure = Box<dyn std::error::Error>;

fn check(result: libc::c_int) -> std::io::Result<libc::c_int> {
    if result < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

/// The address of leg `index` in the test prefix. The low 32 bits are the
/// leg's number, so the relay finds the leg with no table lookup.
fn leg_address(index: usize) -> Ipv6Addr {
    let mut octets = prefix();
    octets[12..].copy_from_slice(&(index as u32 + 1).to_be_bytes());
    Ipv6Addr::from(octets)
}

fn prefix() -> [u8; 16] {
    *PREFIX.get_or_init(|| DEFAULT_PREFIX.octets())
}

/// The leg number of an address in the test prefix.
fn leg_of(address: &[u8; 16]) -> Option<usize> {
    if address[..12] != prefix()[..12] {
        return None;
    }
    let low = u32::from_be_bytes(address[12..].try_into().ok()?);
    (low as usize).checked_sub(1)
}

fn raw(address: SocketAddrV6) -> libc::sockaddr_in6 {
    // SAFETY: an all-zero sockaddr_in6 is valid.
    let mut raw: libc::sockaddr_in6 = unsafe { zeroed() };
    raw.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    raw.sin6_port = address.port().to_be();
    raw.sin6_addr.s6_addr = address.ip().octets();
    raw
}

/// A UDP socket bound to `address`, which need not be configured: the local
/// route makes it ours, and IPV6_FREEBIND lets the bind through.
fn bind(address: SocketAddrV6, free: bool) -> std::io::Result<UdpSocket> {
    // SAFETY: plain system calls with values that outlive them; the new
    // descriptor is owned by the UdpSocket.
    unsafe {
        let fd = check(libc::socket(
            libc::AF_INET6,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        ))?;
        let socket = UdpSocket::from_raw_fd(fd);
        let one: libc::c_int = 1;
        if free {
            check(libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                IPV6_FREEBIND,
                (&one as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            ))?;
        }
        let raw = raw(address);
        check(libc::bind(
            fd,
            (&raw as *const libc::sockaddr_in6).cast(),
            size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        ))?;
        Ok(socket)
    }
}

fn set_option(
    socket: &UdpSocket,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> std::io::Result<()> {
    // SAFETY: a valid socket and a pointer to an int that outlives the call.
    check(unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&value as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    })?;
    Ok(())
}

fn pin_to_core(core: usize) {
    // SAFETY: an all-zero cpu_set_t is valid, and CPU_SET writes within it.
    unsafe {
        let mut set: libc::cpu_set_t = zeroed();
        libc::CPU_SET(core, &mut set);
        libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &set);
    }
}

fn thread_cpu_ns() -> u64 {
    // SAFETY: an all-zero timespec is valid, and the call only writes it.
    let mut time: libc::timespec = unsafe { zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) };
    time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64
}

/// Sleeps to the next tick, or not at all with a zero period.
struct Pacer {
    period: Duration,
    next: Instant,
}

impl Pacer {
    fn new(wait_us: u64) -> Self {
        // SAFETY: a plain prctl call; the default 50 µs slack blurs short ticks.
        unsafe { libc::prctl(libc::PR_SET_TIMERSLACK, 1_000) };
        Self {
            period: Duration::from_micros(wait_us),
            next: Instant::now(),
        }
    }

    fn wait(&mut self) {
        if self.period.is_zero() {
            return;
        }
        self.next += self.period;
        let now = Instant::now();
        if self.next > now {
            std::thread::sleep(self.next - now);
        } else {
            self.next = now;
        }
    }
}

/// Per-leg state the relay touches for each packet, as the real one does.
struct Legs {
    packets: Vec<u64>,
    sequence: Vec<u16>,
}

impl Legs {
    fn new(count: usize) -> Self {
        Self {
            packets: vec![0; count],
            sequence: vec![0; count],
        }
    }

    #[inline]
    fn rewrite(&mut self, leg: usize, packet: &mut [u8]) {
        self.packets[leg] += 1;
        self.sequence[leg] = self.sequence[leg].wrapping_add(1);
        packet[2..4].copy_from_slice(&self.sequence[leg].to_be_bytes());
        packet[8..12].copy_from_slice(&(leg as u32).to_be_bytes());
    }
}

/// What the relay thread reports: packets and its own CPU time, read at the
/// start and end of the measured window.
#[derive(Default)]
struct Window {
    measuring: AtomicBool,
    stop: AtomicBool,
    packets: AtomicU64,
    start_packets: AtomicU64,
    start_cpu: AtomicU64,
    end_packets: AtomicU64,
    end_cpu: AtomicU64,
}

impl Window {
    /// Called by the relay after each round of work.
    fn mark(&self, forwarded: u64, was_measuring: &mut bool) {
        let now = self.measuring.load(Ordering::Relaxed);
        if now && !*was_measuring {
            self.start_packets.store(forwarded, Ordering::Relaxed);
            self.start_cpu.store(thread_cpu_ns(), Ordering::Relaxed);
        } else if !now && *was_measuring {
            self.end_packets.store(forwarded, Ordering::Relaxed);
            self.end_cpu.store(thread_cpu_ns(), Ordering::Relaxed);
        }
        *was_measuring = now;
        self.packets.store(forwarded, Ordering::Relaxed);
    }
}

/// A socket per leg (`port` and `addr`), with epoll and a recv and send each.
fn run_sockets(
    sockets: &[UdpSocket],
    sink: SocketAddrV6,
    mut pacer: Pacer,
    window: &Window,
) -> Result<(), Failure> {
    let mut legs = Legs::new(sockets.len());
    let destination = raw(sink);
    let mut forwarded = 0u64;
    let mut was_measuring = false;
    // SAFETY: plain system calls with values that outlive each call.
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
        let mut events = vec![libc::epoll_event { events: 0, u64: 0 }; EVENTS];
        let mut buffer = [0u8; BUFFER_SIZE];
        while !window.stop.load(Ordering::Relaxed) {
            pacer.wait();
            let timeout = if pacer.period.is_zero() { 10 } else { 0 };
            loop {
                let ready = libc::epoll_wait(epoll, events.as_mut_ptr(), EVENTS as i32, timeout);
                for event in events.iter().take(ready.max(0) as usize) {
                    let leg = event.u64 as usize;
                    let fd = sockets[leg].as_raw_fd();
                    // Drain the socket: several packets may wait after a tick.
                    loop {
                        let received = libc::recv(
                            fd,
                            buffer.as_mut_ptr().cast(),
                            BUFFER_SIZE,
                            libc::MSG_DONTWAIT,
                        );
                        if received < PACKET_SIZE as isize {
                            break;
                        }
                        legs.rewrite(leg, &mut buffer[..PACKET_SIZE]);
                        libc::sendto(
                            fd,
                            buffer.as_ptr().cast(),
                            PACKET_SIZE,
                            libc::MSG_DONTWAIT,
                            (&destination as *const libc::sockaddr_in6).cast(),
                            size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                        );
                        forwarded += 1;
                    }
                }
                // Under overload every wait returns a full batch, so the
                // window and the stop flag are checked after each one.
                window.mark(forwarded, &mut was_measuring);
                if (ready as usize) < EVENTS || window.stop.load(Ordering::Relaxed) {
                    break;
                }
            }
            window.mark(forwarded, &mut was_measuring);
        }
    }
    Ok(())
}

/// One socket for every leg (`shared` and `nopktinfo`), in batches.
fn run_shared(
    socket: &UdpSocket,
    legs_count: usize,
    sink: SocketAddrV6,
    pktinfo: bool,
    mut pacer: Pacer,
    window: &Window,
) -> Result<(), Failure> {
    let mut legs = Legs::new(legs_count);
    let mut by_source: HashMap<([u8; 16], u16), usize> = HashMap::new();
    let mut destination = raw(sink);
    // Room for one IPV6_PKTINFO control message per packet, each way.
    const CONTROL: usize = 64;
    let mut buffers = vec![[0u8; BUFFER_SIZE]; BATCH];
    let mut controls = vec![[0u8; CONTROL]; BATCH];
    let mut out_controls = vec![[0u8; CONTROL]; BATCH];
    // SAFETY: all-zero sockaddr_in6, iovec and mmsghdr are valid.
    let mut sources: Vec<libc::sockaddr_in6> = vec![unsafe { zeroed() }; BATCH];
    let mut iovecs: Vec<libc::iovec> = vec![unsafe { zeroed() }; BATCH];
    let mut receive: Vec<libc::mmsghdr> = vec![unsafe { zeroed() }; BATCH];
    let mut send: Vec<libc::mmsghdr> = vec![unsafe { zeroed() }; BATCH];
    for index in 0..BATCH {
        iovecs[index].iov_base = buffers[index].as_mut_ptr().cast();
        let header = &mut receive[index].msg_hdr;
        header.msg_iov = &mut iovecs[index];
        header.msg_iovlen = 1;
        header.msg_name = (&mut sources[index] as *mut libc::sockaddr_in6).cast();
        let header = &mut send[index].msg_hdr;
        header.msg_iov = &mut iovecs[index];
        header.msg_iovlen = 1;
        header.msg_name = (&mut destination as *mut libc::sockaddr_in6).cast();
        header.msg_namelen = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    }
    let fd = socket.as_raw_fd();
    let mut forwarded = 0u64;
    let mut was_measuring = false;
    while !window.stop.load(Ordering::Relaxed) {
        pacer.wait();
        loop {
            for index in 0..BATCH {
                iovecs[index].iov_len = BUFFER_SIZE;
                let header = &mut receive[index].msg_hdr;
                header.msg_namelen = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
                if pktinfo {
                    header.msg_control = controls[index].as_mut_ptr().cast();
                    header.msg_controllen = CONTROL as _;
                }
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
                if pacer.period.is_zero() {
                    // SAFETY: one valid pollfd, for the length of the call.
                    let mut poll = libc::pollfd {
                        fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    unsafe { libc::poll(&mut poll, 1, 10) };
                }
                break;
            }
            let mut out = 0;
            for index in 0..received as usize {
                if (receive[index].msg_len as usize) < PACKET_SIZE {
                    continue;
                }
                let leg = if pktinfo {
                    // SAFETY: the kernel filled the control buffer of this
                    // header; the macros walk it within msg_controllen.
                    let destination = unsafe { pktinfo_of(&receive[index].msg_hdr) };
                    match destination.and_then(|address| leg_of(&address)) {
                        Some(leg) if leg < legs_count => leg,
                        _ => continue,
                    }
                } else {
                    let source = (sources[index].sin6_addr.s6_addr, sources[index].sin6_port);
                    let next = by_source.len() % legs_count;
                    *by_source.entry(source).or_insert(next)
                };
                // Send in place: the buffer at `index` goes out as entry `out`.
                legs.rewrite(leg, &mut buffers[index][..PACKET_SIZE]);
                iovecs[index].iov_len = PACKET_SIZE;
                let header = &mut send[out].msg_hdr;
                header.msg_iov = &mut iovecs[index];
                if pktinfo {
                    // SAFETY: the control buffer outlives the send call, and
                    // the macros write within its CONTROL bytes.
                    unsafe {
                        set_source(header, &mut out_controls[out], leg_address(leg).octets())
                    };
                }
                out += 1;
            }
            if out > 0 {
                // SAFETY: the headers point at buffers that outlive the call.
                unsafe { libc::sendmmsg(fd, send.as_mut_ptr(), out as u32, libc::MSG_DONTWAIT) };
                forwarded += out as u64;
            }
            window.mark(forwarded, &mut was_measuring);
            if (received as usize) < BATCH || window.stop.load(Ordering::Relaxed) {
                break;
            }
        }
        window.mark(forwarded, &mut was_measuring);
    }
    Ok(())
}

/// The destination address of a received packet, from IPV6_PKTINFO.
///
/// # Safety
/// `header` must come from a receive with a filled control buffer.
unsafe fn pktinfo_of(header: &libc::msghdr) -> Option<[u8; 16]> {
    let mut message = libc::CMSG_FIRSTHDR(header);
    while !message.is_null() {
        if (*message).cmsg_level == libc::IPPROTO_IPV6 && (*message).cmsg_type == libc::IPV6_PKTINFO
        {
            let info = libc::CMSG_DATA(message)
                .cast::<libc::in6_pktinfo>()
                .read_unaligned();
            return Some(info.ipi6_addr.s6_addr);
        }
        message = libc::CMSG_NXTHDR(header, message);
    }
    None
}

/// Makes `header` send from `source`, with an IPV6_PKTINFO control message.
///
/// # Safety
/// `control` must outlive the send that uses `header`.
unsafe fn set_source(header: &mut libc::msghdr, control: &mut [u8; 64], source: [u8; 16]) {
    let space = libc::CMSG_SPACE(size_of::<libc::in6_pktinfo>() as u32) as usize;
    header.msg_control = control.as_mut_ptr().cast();
    header.msg_controllen = space as _;
    let message = libc::CMSG_FIRSTHDR(header);
    (*message).cmsg_level = libc::IPPROTO_IPV6;
    (*message).cmsg_type = libc::IPV6_PKTINFO;
    (*message).cmsg_len = libc::CMSG_LEN(size_of::<libc::in6_pktinfo>() as u32) as _;
    let mut info: libc::in6_pktinfo = zeroed();
    info.ipi6_addr.s6_addr = source;
    libc::CMSG_DATA(message)
        .cast::<libc::in6_pktinfo>()
        .write_unaligned(info);
}

/// Sends to its targets round robin at `rate` packets per second, spinning
/// so packets leave as they fall due.
fn generate(
    targets: Vec<SocketAddrV6>,
    source: Ipv6Addr,
    rate: f64,
    stop: &AtomicBool,
) -> std::io::Result<()> {
    let targets: Vec<libc::sockaddr_in6> = targets.into_iter().map(raw).collect();
    // Several source ports, so a network card spreads them across queues.
    let mut sources = Vec::new();
    for _ in 0..16 {
        sources.push(bind(SocketAddrV6::new(source, 0, 0, 0), false)?);
    }
    let mut packet = [0x80u8; PACKET_SIZE];
    let mut iovec = libc::iovec {
        iov_base: packet.as_mut_ptr().cast(),
        iov_len: PACKET_SIZE,
    };
    // SAFETY: all-zero sockaddr_in6 and mmsghdr are valid.
    let mut batch: Vec<libc::sockaddr_in6> = vec![unsafe { zeroed() }; BATCH];
    let mut headers: Vec<libc::mmsghdr> = vec![unsafe { zeroed() }; BATCH];
    for (header, target) in headers.iter_mut().zip(batch.iter_mut()) {
        header.msg_hdr.msg_iov = &mut iovec;
        header.msg_hdr.msg_iovlen = 1;
        header.msg_hdr.msg_name = (target as *mut libc::sockaddr_in6).cast();
        header.msg_hdr.msg_namelen = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    }
    let started = Instant::now();
    let (mut next, mut sent, mut round) = (0, 0u64, 0);
    while !stop.load(Ordering::Relaxed) {
        let due = (started.elapsed().as_secs_f64() * rate) as u64;
        let count = due.saturating_sub(sent).min(BATCH as u64) as usize;
        if count == 0 {
            std::hint::spin_loop();
            continue;
        }
        for slot in batch.iter_mut().take(count) {
            *slot = targets[next];
            next = (next + 1) % targets.len();
        }
        round += 1;
        let fd = sources[round % sources.len()].as_raw_fd();
        // SAFETY: the headers point at the packet and batch, which outlive this.
        let result =
            unsafe { libc::sendmmsg(fd, headers.as_mut_ptr(), count as u32, libc::MSG_DONTWAIT) };
        sent += result.max(0) as u64;
    }
    Ok(())
}

/// Receives and discards in batches. Counts packets, and those whose source
/// is the address of the leg the relay stamped in them, to check that each
/// packet leaves from its own leg's address.
fn sink(socket: &UdpSocket, stop: &AtomicBool) -> (u64, u64) {
    let (mut total, mut own) = (0u64, 0u64);
    let mut buffers = vec![[0u8; BUFFER_SIZE]; BATCH];
    // SAFETY: all-zero sockaddr_in6, iovec and mmsghdr are valid.
    let mut sources: Vec<libc::sockaddr_in6> = vec![unsafe { zeroed() }; BATCH];
    let mut iovecs: Vec<libc::iovec> = vec![unsafe { zeroed() }; BATCH];
    let mut headers: Vec<libc::mmsghdr> = vec![unsafe { zeroed() }; BATCH];
    for index in 0..BATCH {
        iovecs[index].iov_base = buffers[index].as_mut_ptr().cast();
        iovecs[index].iov_len = BUFFER_SIZE;
        headers[index].msg_hdr.msg_iov = &mut iovecs[index];
        headers[index].msg_hdr.msg_iovlen = 1;
        headers[index].msg_hdr.msg_name = (&mut sources[index] as *mut libc::sockaddr_in6).cast();
    }
    let fd = socket.as_raw_fd();
    while !stop.load(Ordering::Relaxed) {
        for header in headers.iter_mut() {
            header.msg_hdr.msg_namelen = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        }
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
        for index in 0..received.max(0) as usize {
            total += 1;
            let leg = u32::from_be_bytes(buffers[index][8..12].try_into().unwrap()) as usize;
            if sources[index].sin6_addr.s6_addr == leg_address(leg).octets() {
                own += 1;
            }
        }
        if received <= 0 {
            let mut poll = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd, for the length of the call.
            unsafe { libc::poll(&mut poll, 1, 10) };
        }
    }
    (total, own)
}

/// One test case, as the load machine sends it to the relay.
struct Case {
    mode: String,
    legs: usize,
    wait_us: u64,
}

/// The relay's sockets for a case. Ports are bound on `host`.
fn relay_sockets(case: &Case, host: Ipv6Addr) -> Result<Vec<UdpSocket>, Failure> {
    let mut sockets = Vec::new();
    match case.mode.as_str() {
        "port" => {
            for leg in 0..case.legs {
                let port = FIRST_PORT + leg as u16;
                sockets.push(bind(SocketAddrV6::new(host, port, 0, 0), false)?);
            }
        }
        "addr" => {
            for leg in 0..case.legs {
                let address = SocketAddrV6::new(leg_address(leg), RELAY_PORT, 0, 0);
                sockets.push(bind(address, true)?);
            }
        }
        "shared" | "nopktinfo" => {
            let socket = bind(
                SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, RELAY_PORT, 0, 0),
                false,
            )?;
            set_option(&socket, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, 8 << 20)?;
            if case.mode == "shared" {
                set_option(&socket, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1)?;
                // Sending from any address of the prefix needs FREEBIND too.
                set_option(&socket, libc::IPPROTO_IPV6, IPV6_FREEBIND, 1)?;
            }
            sockets.push(socket);
        }
        other => return Err(format!("unknown mode {other}").into()),
    }
    Ok(sockets)
}

/// Where the generators send for a case, with the relay at `relay`.
fn targets(case: &Case, relay: Ipv6Addr) -> Vec<SocketAddrV6> {
    (0..case.legs)
        .map(|leg| match case.mode.as_str() {
            "port" => SocketAddrV6::new(relay, FIRST_PORT + leg as u16, 0, 0),
            _ => SocketAddrV6::new(leg_address(leg), RELAY_PORT, 0, 0),
        })
        .collect()
}

type RelayThread = std::thread::JoinHandle<Result<(), String>>;

fn start_relay(
    case: &Case,
    sockets: Vec<UdpSocket>,
    sink: SocketAddrV6,
    core: usize,
    window: &Arc<Window>,
) -> RelayThread {
    let window = window.clone();
    let (mode, legs, wait_us) = (case.mode.clone(), case.legs, case.wait_us);
    std::thread::spawn(move || -> Result<(), String> {
        pin_to_core(core);
        let pacer = Pacer::new(wait_us);
        let result = match mode.as_str() {
            "port" | "addr" => run_sockets(&sockets, sink, pacer, &window),
            "shared" => run_shared(&sockets[0], legs, sink, true, pacer, &window),
            _ => run_shared(&sockets[0], legs, sink, false, pacer, &window),
        };
        result.map_err(|error| error.to_string())
    })
}

/// Ends the relay thread and returns the packets and CPU nanoseconds of the
/// measured window.
fn finish_relay(thread: RelayThread, window: &Window) -> Result<(u64, u64), Failure> {
    std::thread::sleep(Duration::from_millis(50));
    window.stop.store(true, Ordering::Relaxed);
    thread.join().map_err(|_| "relay panicked")??;
    let packets =
        window.end_packets.load(Ordering::Relaxed) - window.start_packets.load(Ordering::Relaxed);
    let cpu = window.end_cpu.load(Ordering::Relaxed) - window.start_cpu.load(Ordering::Relaxed);
    Ok((packets, cpu))
}

/// The generators and the sink, on the machine that sends the traffic.
struct Load {
    stop: Arc<AtomicBool>,
    generators: Vec<std::thread::JoinHandle<std::io::Result<()>>>,
    sink: std::thread::JoinHandle<(u64, u64)>,
}

impl Load {
    fn start(
        targets: Vec<SocketAddrV6>,
        source: Ipv6Addr,
        rate: f64,
        generators: usize,
        sink_socket: UdpSocket,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let sink = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                pin_to_core(1);
                sink(&sink_socket, &stop)
            })
        };
        let mut threads = Vec::new();
        for generator in 0..generators {
            let stop = stop.clone();
            let start = generator * targets.len() / generators;
            let mine: Vec<SocketAddrV6> = targets[start..]
                .iter()
                .chain(&targets[..start])
                .copied()
                .collect();
            let share = rate / generators as f64;
            threads.push(std::thread::spawn(move || -> std::io::Result<()> {
                pin_to_core(2 + generator);
                generate(mine, source, share, &stop)
            }));
        }
        Self {
            stop,
            generators: threads,
            sink,
        }
    }

    /// Stops sending and receiving; returns the packets received and those
    /// from their own leg's address.
    fn finish(self) -> Result<(u64, u64), Failure> {
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.generators {
            thread.join().map_err(|_| "generator panicked")??;
        }
        Ok(self.sink.join().map_err(|_| "sink panicked")?)
    }
}

fn sink_socket(host: Ipv6Addr) -> Result<UdpSocket, Failure> {
    let socket = bind(SocketAddrV6::new(host, SINK_PORT, 0, 0), false)?;
    // Best effort: a bigger buffer needs CAP_NET_ADMIN.
    let _ = set_option(&socket, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, 8 << 20);
    Ok(socket)
}

#[allow(clippy::too_many_arguments)]
fn report(case: &Case, rate: f64, packets: u64, cpu: u64, elapsed: f64, received: u64, own: u64) {
    println!(
        "RESULT mode={} legs={} rate={rate:.0} wait_us={} forwarded_per_s={:.0} \
         loss_pct={:.2} cpu_us_per_packet={:.3} relay_busy_pct={:.1} from_leg_address_pct={:.1}",
        case.mode,
        case.legs,
        case.wait_us,
        packets as f64 / elapsed,
        (100.0 * (1.0 - packets as f64 / elapsed / rate)).max(0.0),
        cpu as f64 / 1000.0 / packets.max(1) as f64,
        100.0 * cpu as f64 / (elapsed * 1e9),
        100.0 * own as f64 / received.max(1) as f64,
    );
}

/// Routes `prefix/length` to loopback as local, so every address in it is
/// ours. An existing route is fine.
fn route_prefix(length: u8) {
    let route = format!("{}/{length}", Ipv6Addr::from(prefix()));
    let _ = std::process::Command::new("ip")
        .args(["-6", "route", "add", "local", &route, "dev", "lo"])
        .stderr(std::process::Stdio::null())
        .status();
}

fn main() -> Result<(), Failure> {
    let (mut role, mut mode) = (String::from("local"), String::from("port"));
    let (mut legs, mut rate, mut wait_us, mut generators, mut seconds) =
        (1_000usize, 0f64, 500u64, 2usize, 5u64);
    let (mut relay, mut prefix_length, mut relay_core) = (Ipv6Addr::LOCALHOST, 64u8, 0usize);
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    for pair in arguments.chunks(2) {
        let value = pair.get(1).ok_or("every option needs a value")?;
        match pair[0].as_str() {
            "--role" => role = value.clone(),
            "--mode" => mode = value.clone(),
            "--legs" => legs = value.parse()?,
            "--rate" => rate = value.parse()?,
            "--wait-us" => wait_us = value.parse()?,
            "--generators" => generators = value.parse()?,
            "--seconds" => seconds = value.parse()?,
            "--prefix" => {
                let address: Ipv6Addr = value.parse()?;
                PREFIX
                    .set(address.octets())
                    .map_err(|_| "prefix set twice")?;
            }
            "--prefix-length" => prefix_length = value.parse()?,
            "--relay" => relay = value.parse()?,
            "--relay-core" => relay_core = value.parse()?,
            other => return Err(format!("unknown option {other}").into()),
        }
    }
    if rate == 0.0 {
        // Every leg at 50 packets per second, as a 20 ms voice stream.
        rate = legs as f64 * 50.0;
    }
    let case = Case {
        mode,
        legs,
        wait_us,
    };
    match role.as_str() {
        "local" => run_local(&case, rate, generators, seconds, prefix_length),
        "relay" => serve_relay(prefix_length, relay_core),
        "load" => run_load(&case, relay, rate, generators, seconds),
        other => Err(format!("unknown role {other}").into()),
    }
}

/// Everything on one machine, over loopback.
fn run_local(
    case: &Case,
    rate: f64,
    generators: usize,
    seconds: u64,
    prefix_length: u8,
) -> Result<(), Failure> {
    route_prefix(prefix_length);
    let sink_address = SocketAddrV6::new(Ipv6Addr::LOCALHOST, SINK_PORT, 0, 0);
    let sink = sink_socket(Ipv6Addr::LOCALHOST)?;
    let sockets = relay_sockets(case, Ipv6Addr::LOCALHOST)?;
    let window = Arc::new(Window::default());
    let thread = start_relay(case, sockets, sink_address, 0, &window);
    let load = Load::start(
        targets(case, Ipv6Addr::LOCALHOST),
        Ipv6Addr::LOCALHOST,
        rate,
        generators,
        sink,
    );
    std::thread::sleep(Duration::from_secs(2));
    window.measuring.store(true, Ordering::Relaxed);
    let started = Instant::now();
    std::thread::sleep(Duration::from_secs(seconds));
    window.measuring.store(false, Ordering::Relaxed);
    let elapsed = started.elapsed().as_secs_f64();
    let (packets, cpu) = finish_relay(thread, &window)?;
    let (received, own) = load.finish()?;
    report(case, rate, packets, cpu, elapsed, received, own);
    Ok(())
}

/// The relay machine: one case per control connection, relayed to the
/// machine that sent it.
fn serve_relay(prefix_length: u8, core: usize) -> Result<(), Failure> {
    route_prefix(prefix_length);
    let listener = TcpListener::bind(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, CONTROL_PORT, 0, 0))?;
    eprintln!(
        "relay: prefix {}/{prefix_length}, control port {CONTROL_PORT}, core {core}",
        Ipv6Addr::from(prefix())
    );
    for stream in listener.incoming() {
        if let Err(error) = relay_case(stream?, core) {
            eprintln!("relay: case failed: {error}");
        }
    }
    Ok(())
}

/// Control lines: the load machine sends `CASE mode legs wait_us`, the relay
/// answers `READY` or `ERROR why`; then `START` and `END` bound the measured
/// window, and the relay answers `DONE packets cpu_ns elapsed_s`.
fn relay_case(stream: TcpStream, core: usize) -> Result<(), Failure> {
    let peer = match stream.peer_addr()?.ip() {
        IpAddr::V6(address) => address,
        IpAddr::V4(address) => address.to_ipv6_mapped(),
    };
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut writer = stream;
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let words: Vec<&str> = line.split_whitespace().collect();
    let case = match words.as_slice() {
        ["CASE", mode, legs, wait_us] => Case {
            mode: mode.to_string(),
            legs: legs.parse()?,
            wait_us: wait_us.parse()?,
        },
        _ => return Err(format!("bad case line {line:?}").into()),
    };
    let sockets = match relay_sockets(&case, Ipv6Addr::UNSPECIFIED) {
        Ok(sockets) => sockets,
        Err(error) => {
            writeln!(writer, "ERROR {error}")?;
            return Ok(());
        }
    };
    let window = Arc::new(Window::default());
    let sink = SocketAddrV6::new(peer, SINK_PORT, 0, 0);
    let thread = start_relay(&case, sockets, sink, core, &window);
    writeln!(writer, "READY")?;
    line.clear();
    reader.read_line(&mut line)?;
    window.measuring.store(true, Ordering::Relaxed);
    let started = Instant::now();
    line.clear();
    reader.read_line(&mut line)?;
    window.measuring.store(false, Ordering::Relaxed);
    let elapsed = started.elapsed().as_secs_f64();
    let (packets, cpu) = finish_relay(thread, &window)?;
    writeln!(writer, "DONE {packets} {cpu} {elapsed}")?;
    Ok(())
}

/// The load machine: one case against a relay machine.
fn run_load(
    case: &Case,
    relay: Ipv6Addr,
    rate: f64,
    generators: usize,
    seconds: u64,
) -> Result<(), Failure> {
    let sink = sink_socket(Ipv6Addr::UNSPECIFIED)?;
    let stream = TcpStream::connect(SocketAddrV6::new(relay, CONTROL_PORT, 0, 0))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut writer = stream;
    writeln!(writer, "CASE {} {} {}", case.mode, case.legs, case.wait_us)?;
    let mut line = String::new();
    reader.read_line(&mut line)?;
    if line.trim() != "READY" {
        return Err(format!("relay: {}", line.trim()).into());
    }
    let load = Load::start(
        targets(case, relay),
        Ipv6Addr::UNSPECIFIED,
        rate,
        generators,
        sink,
    );
    std::thread::sleep(Duration::from_secs(2));
    writeln!(writer, "START")?;
    std::thread::sleep(Duration::from_secs(seconds));
    writeln!(writer, "END")?;
    line.clear();
    reader.read_line(&mut line)?;
    let (received, own) = load.finish()?;
    let words: Vec<&str> = line.split_whitespace().collect();
    let ["DONE", packets, cpu, elapsed] = words.as_slice() else {
        return Err(format!("relay: {}", line.trim()).into());
    };
    report(
        case,
        rate,
        packets.parse()?,
        cpu.parse()?,
        elapsed.parse()?,
        received,
        own,
    );
    Ok(())
}
