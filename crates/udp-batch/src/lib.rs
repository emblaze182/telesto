//! Batched UDP for a signaling core, on
//! Linux, as the media relay is.
//!
//! A core that read each datagram with its own `recvfrom`, after setting a
//! read timeout with `setsockopt`, and sent each with its own `sendto`, spent
//! most of a call's cost in system calls. Here three calls do the work of many:
//!
//! - [`wait`]: one `poll`, until a datagram is waiting or the next timer.
//! - [`Receiver::receive`]: one `recvmmsg` reads up to [`BATCH`] datagrams,
//!   each with its source and whether the kernel cut it short (`MSG_TRUNC`),
//!   and the kernel's count of datagrams it dropped for a full receive
//!   buffer (`SO_RXQ_OVFL`, after [`count_drops`]).
//! - [`Sender::flush`]: what the core sent while it handled a batch goes out
//!   with one `sendmmsg` per [`BATCH`] datagrams.
//!
//! The socket stays blocking: receiving never waits (`MSG_DONTWAIT`), and a
//! full send buffer makes sending wait, as `sendto` did. The `unsafe` code
//! lives here, so `sip-server` stays free of it.

#![deny(unsafe_op_in_unsafe_fn)]

use std::io;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::Duration;

/// Datagrams per `recvmmsg` and per `sendmmsg`.
pub const BATCH: usize = 32;

/// Whether an error from [`wait`] or [`Receiver::receive`] leaves the
/// socket unusable: it is no socket, or the call was wrong. Anything else,
/// such as the kernel short of memory or buffers, or an error reported for
/// an earlier datagram, passes, and reading may go on.
pub fn is_fatal(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EBADF | libc::ENOTSOCK | libc::EFAULT | libc::EINVAL)
    )
}

/// Waits until `socket` has a datagram to read, or `timeout` has passed,
/// rounded up to the millisecond. Returns whether one is waiting.
pub fn wait(socket: &UdpSocket, timeout: Duration) -> io::Result<bool> {
    let mut entry = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let millis = timeout.as_micros().div_ceil(1_000).min(i32::MAX as u128) as i32;
    // SAFETY: one valid pollfd, for the length of the call.
    let ready = unsafe { libc::poll(&mut entry, 1, millis) };
    if ready < 0 {
        let error = io::Error::last_os_error();
        return match error.kind() {
            io::ErrorKind::Interrupted => Ok(false),
            _ => Err(error),
        };
    }
    Ok(ready > 0)
}

/// Turns on the kernel's count of datagrams it dropped on `socket` because
/// its receive buffer was full; [`Receiver::drops`] reads it.
pub fn count_drops(socket: &UdpSocket) -> io::Result<()> {
    let on: libc::c_int = 1;
    // SAFETY: a valid descriptor, and an option value that outlives the call.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RXQ_OVFL,
            (&on as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Asks for a receive buffer of `bytes` on `socket`, above the system's
/// limit if the process may (`SO_RCVBUFFORCE`, with `CAP_NET_ADMIN`), and
/// within it otherwise. Returns the size the kernel set, which counts its
/// own bookkeeping too.
pub fn set_receive_buffer(socket: &UdpSocket, bytes: usize) -> io::Result<usize> {
    let wanted = libc::c_int::try_from(bytes).unwrap_or(libc::c_int::MAX);
    let set = |option| {
        // SAFETY: a valid descriptor, and an option value that outlives the
        // call.
        unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&wanted as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        }
    };
    if set(libc::SO_RCVBUFFORCE) < 0 && set(libc::SO_RCVBUF) < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut size: libc::c_int = 0;
    let mut length = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: a valid descriptor, and room for the value with its length.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&mut size as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(usize::try_from(size).unwrap_or(0))
}

/// One datagram of a batch.
#[derive(Clone, Copy, Debug)]
pub struct Datagram<'a> {
    pub bytes: &'a [u8],
    pub from: SocketAddr,
    /// It was longer than the buffer, so `bytes` holds only its start.
    pub truncated: bool,
}

/// Buffers for one batch of datagrams, reused for every batch.
pub struct Receiver {
    buffers: Vec<u8>,
    size: usize,
    lengths: [usize; BATCH],
    sources: [Option<SocketAddr>; BATCH],
    truncated: [bool; BATCH],
    count: usize,
    drops: u32,
}

/// Room for the SO_RXQ_OVFL control message, aligned as cmsghdr needs.
type Control = [u64; 8];

impl Receiver {
    /// Buffers of `size` bytes each. A datagram longer than that is cut
    /// short and marked `truncated`.
    pub fn new(size: usize) -> Self {
        Self {
            buffers: vec![0; size * BATCH],
            size,
            lengths: [0; BATCH],
            sources: [None; BATCH],
            truncated: [false; BATCH],
            count: 0,
            drops: 0,
        }
    }

    /// Reads up to [`BATCH`] waiting datagrams without waiting for more.
    /// Returns how many; 0 if none was waiting.
    pub fn receive(&mut self, socket: &UdpSocket) -> io::Result<usize> {
        self.count = 0;
        // SAFETY: these are plain data, and zero is a valid value of each.
        let mut names: [libc::sockaddr_storage; BATCH] = unsafe { zeroed() };
        let mut vectors: [libc::iovec; BATCH] = unsafe { zeroed() };
        let mut controls: [Control; BATCH] = [[0; 8]; BATCH];
        let mut headers: [libc::mmsghdr; BATCH] = unsafe { zeroed() };
        for (index, chunk) in self.buffers.chunks_exact_mut(self.size).enumerate() {
            vectors[index] = libc::iovec {
                iov_base: chunk.as_mut_ptr().cast(),
                iov_len: chunk.len(),
            };
            let header = &mut headers[index].msg_hdr;
            header.msg_name = (&mut names[index] as *mut libc::sockaddr_storage).cast();
            header.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            header.msg_iov = &mut vectors[index];
            header.msg_iovlen = 1;
            header.msg_control = controls[index].as_mut_ptr().cast();
            header.msg_controllen = size_of::<Control>() as _;
        }
        // SAFETY: every pointer in `headers` points at a buffer above, which
        // lives for the call, with its true length.
        let received = unsafe {
            libc::recvmmsg(
                socket.as_raw_fd(),
                headers.as_mut_ptr(),
                BATCH as libc::c_uint,
                libc::MSG_DONTWAIT,
                std::ptr::null_mut(),
            )
        };
        if received < 0 {
            let error = io::Error::last_os_error();
            return match error.kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(0),
                // An ICMP error for an earlier send; the next call reads on.
                io::ErrorKind::ConnectionRefused => Ok(0),
                _ => Err(error),
            };
        }
        let received = received as usize;
        for (index, header) in headers.iter().enumerate().take(received) {
            self.lengths[index] = (header.msg_len as usize).min(self.size);
            self.truncated[index] = header.msg_hdr.msg_flags & libc::MSG_TRUNC != 0;
            self.sources[index] = socket_address(&names[index]);
            if let Some(drops) = dropped(&header.msg_hdr) {
                self.drops = drops;
            }
        }
        self.count = received;
        Ok(received)
    }

    /// Datagram `index` of the last batch. `None` past its end, or if its
    /// source was no IP address.
    pub fn datagram(&self, index: usize) -> Option<Datagram<'_>> {
        if index >= self.count {
            return None;
        }
        let start = index * self.size;
        Some(Datagram {
            bytes: &self.buffers[start..start + self.lengths[index]],
            from: self.sources[index]?,
            truncated: self.truncated[index],
        })
    }

    /// Datagrams the kernel dropped on the socket for a full receive buffer,
    /// since [`count_drops`], as of the last batch that reported it. The
    /// kernel's counter wraps at 2^32.
    pub fn drops(&self) -> u32 {
        self.drops
    }
}

/// The SO_RXQ_OVFL count in a received message's control data, if any.
fn dropped(header: &libc::msghdr) -> Option<u32> {
    let mut found = None;
    // SAFETY: the kernel filled the control buffer and set msg_controllen;
    // the CMSG macros stay within it.
    unsafe {
        let mut control = libc::CMSG_FIRSTHDR(header);
        while !control.is_null() {
            if (*control).cmsg_level == libc::SOL_SOCKET
                && (*control).cmsg_type == libc::SO_RXQ_OVFL
            {
                found = Some(std::ptr::read_unaligned(
                    libc::CMSG_DATA(control).cast::<u32>(),
                ));
            }
            control = libc::CMSG_NXTHDR(header, control);
        }
    }
    found
}

/// Datagrams waiting to be sent, kept in one buffer.
#[derive(Default)]
pub struct Sender {
    bytes: Vec<u8>,
    queued: Vec<(usize, usize, SocketAddr)>,
    /// Datagrams the kernel refused, such as for an unreachable network.
    pub errors: u64,
}

impl Sender {
    pub fn queue(&mut self, bytes: &[u8], to: SocketAddr) {
        self.queued.push((self.bytes.len(), bytes.len(), to));
        self.bytes.extend_from_slice(bytes);
    }

    pub fn is_empty(&self) -> bool {
        self.queued.is_empty()
    }

    /// Sends every queued datagram, [`BATCH`] per `sendmmsg`. One the kernel
    /// refuses is counted in `errors` and skipped, so the rest still go.
    pub fn flush(&mut self, socket: &UdpSocket) {
        let mut next = 0;
        while next < self.queued.len() {
            let chunk = &self.queued[next..self.queued.len().min(next + BATCH)];
            // SAFETY: plain data, and zero is a valid value of each.
            let mut names: [libc::sockaddr_storage; BATCH] = unsafe { zeroed() };
            let mut vectors: [libc::iovec; BATCH] = unsafe { zeroed() };
            let mut headers: [libc::mmsghdr; BATCH] = unsafe { zeroed() };
            for (index, &(start, length, to)) in chunk.iter().enumerate() {
                let name_length = write_address(to, &mut names[index]);
                vectors[index] = libc::iovec {
                    // sendmmsg only reads from it.
                    iov_base: self.bytes[start..].as_ptr() as *mut libc::c_void,
                    iov_len: length,
                };
                let header = &mut headers[index].msg_hdr;
                header.msg_name = (&mut names[index] as *mut libc::sockaddr_storage).cast();
                header.msg_namelen = name_length;
                header.msg_iov = &mut vectors[index];
                header.msg_iovlen = 1;
            }
            // SAFETY: every pointer in `headers` points at memory above or in
            // `self.bytes`, which lives for the call, with its true length.
            let sent = unsafe {
                libc::sendmmsg(
                    socket.as_raw_fd(),
                    headers.as_mut_ptr(),
                    chunk.len() as libc::c_uint,
                    0,
                )
            };
            if sent <= 0 {
                if sent < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                // The first datagram was refused: count it, and go on.
                self.errors += 1;
                next += 1;
            } else {
                next += sent as usize;
            }
        }
        self.queued.clear();
        self.bytes.clear();
    }
}

/// Writes `address` into `storage` and returns its length.
fn write_address(address: SocketAddr, storage: &mut libc::sockaddr_storage) -> libc::socklen_t {
    match address {
        SocketAddr::V4(v4) => {
            let raw = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: sockaddr_storage is larger than, and aligned for,
            // sockaddr_in.
            unsafe {
                std::ptr::write((storage as *mut libc::sockaddr_storage).cast(), raw);
            }
            size_of::<libc::sockaddr_in>() as libc::socklen_t
        }
        SocketAddr::V6(v6) => {
            let raw = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            // SAFETY: sockaddr_storage is larger than, and aligned for,
            // sockaddr_in6.
            unsafe {
                std::ptr::write((storage as *mut libc::sockaddr_storage).cast(), raw);
            }
            size_of::<libc::sockaddr_in6>() as libc::socklen_t
        }
    }
}

/// The address the kernel wrote into a `sockaddr_storage`.
fn socket_address(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match i32::from(storage.ss_family) {
        libc::AF_INET => {
            // SAFETY: the family says this is a sockaddr_in.
            let v4 =
                unsafe { &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(v4.sin_addr.s_addr.to_ne_bytes()),
                u16::from_be(v4.sin_port),
            )))
        }
        libc::AF_INET6 => {
            // SAFETY: the family says this is a sockaddr_in6.
            let v6 = unsafe {
                &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
            };
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(v6.sin6_addr.s6_addr),
                u16::from_be(v6.sin6_port),
                v6.sin6_flowinfo,
                v6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(address: &str) -> (UdpSocket, UdpSocket) {
        (
            UdpSocket::bind(address).unwrap(),
            UdpSocket::bind(address).unwrap(),
        )
    }

    fn receive_all(
        receiver: &mut Receiver,
        socket: &UdpSocket,
        want: usize,
    ) -> Vec<(Vec<u8>, SocketAddr, bool)> {
        let mut got = Vec::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while got.len() < want && std::time::Instant::now() < deadline {
            if !wait(socket, Duration::from_millis(100)).unwrap() {
                continue;
            }
            let count = receiver.receive(socket).unwrap();
            for index in 0..count {
                let datagram = receiver.datagram(index).unwrap();
                got.push((datagram.bytes.to_vec(), datagram.from, datagram.truncated));
            }
        }
        got
    }

    #[test]
    fn a_batch_goes_out_and_comes_in_whole_and_in_order() {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let (from, to) = pair(address);
            let mut sender = Sender::default();
            // More than one batch, of many sizes.
            let sent: Vec<Vec<u8>> = (0..70u32)
                .map(|n| vec![n as u8; 1 + (n as usize * 37) % 1400])
                .collect();
            for bytes in &sent {
                sender.queue(bytes, to.local_addr().unwrap());
            }
            sender.flush(&from);
            assert!(sender.is_empty());
            assert_eq!(sender.errors, 0);
            let mut receiver = Receiver::new(2048);
            let got = receive_all(&mut receiver, &to, sent.len());
            assert_eq!(got.len(), sent.len(), "{address}");
            for ((bytes, source, truncated), expected) in got.iter().zip(&sent) {
                assert_eq!(bytes, expected);
                assert_eq!(*source, from.local_addr().unwrap());
                assert!(!truncated);
            }
        }
    }

    #[test]
    fn a_receive_buffer_can_be_asked_for() {
        let (_, socket) = pair("127.0.0.1:0");
        let size = set_receive_buffer(&socket, 1 << 20).unwrap();
        // The kernel doubles what it is given, for its bookkeeping, up to
        // the system limit when not forced.
        assert!(size > 100_000, "{size}");
    }

    /// Only an error that leaves the socket unusable
    /// may end a core. The kernel short of memory or buffers, or an error
    /// reported for an earlier datagram, passes.
    #[test]
    fn only_errors_that_leave_the_socket_unusable_are_fatal() {
        for code in [libc::EBADF, libc::ENOTSOCK, libc::EFAULT, libc::EINVAL] {
            assert!(is_fatal(&io::Error::from_raw_os_error(code)), "{code}");
        }
        for code in [
            libc::ENOMEM,
            libc::ENOBUFS,
            libc::EHOSTUNREACH,
            libc::ENETUNREACH,
            libc::ENETDOWN,
            libc::ECONNREFUSED,
            libc::EAGAIN,
            libc::EINTR,
        ] {
            assert!(!is_fatal(&io::Error::from_raw_os_error(code)), "{code}");
        }
        // Not from the system: nothing says the socket is gone.
        assert!(!is_fatal(&io::Error::other("unknown")));
    }

    #[test]
    fn nothing_waiting_returns_at_once() {
        let (_, to) = pair("127.0.0.1:0");
        let mut receiver = Receiver::new(64);
        assert!(!wait(&to, Duration::from_millis(5)).unwrap());
        assert_eq!(receiver.receive(&to).unwrap(), 0);
        assert!(receiver.datagram(0).is_none());
    }

    #[test]
    fn a_datagram_too_long_is_marked_truncated() {
        let (from, to) = pair("127.0.0.1:0");
        from.send_to(&[7; 300], to.local_addr().unwrap()).unwrap();
        let mut receiver = Receiver::new(100);
        let got = receive_all(&mut receiver, &to, 1);
        assert_eq!(got[0].0.len(), 100);
        assert!(got[0].2);
    }

    #[test]
    fn the_kernel_counts_what_it_dropped() {
        let (from, to) = pair("127.0.0.1:0");
        count_drops(&to).unwrap();
        // The smallest receive buffer the kernel allows, then a flood.
        let size: libc::c_int = 1;
        // SAFETY: a valid descriptor and option value.
        unsafe {
            libc::setsockopt(
                to.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&size as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        for _ in 0..200 {
            from.send_to(&[1; 1000], to.local_addr().unwrap()).unwrap();
        }
        let mut receiver = Receiver::new(2048);
        let mut read = 0;
        while wait(&to, Duration::from_millis(50)).unwrap() {
            read += receiver.receive(&to).unwrap();
        }
        assert!(read > 0 && read < 200, "read {read} of 200");
        // The kernel stamps its count on each datagram as it queues it, so
        // the next one after the drops carries them.
        from.send_to(b"after", to.local_addr().unwrap()).unwrap();
        let got = receive_all(&mut receiver, &to, 1);
        assert_eq!(got[0].0, b"after");
        assert_eq!(receiver.drops() as usize, 200 - read);
    }

    #[test]
    fn a_refused_datagram_does_not_stop_the_rest() {
        let (from, to) = pair("127.0.0.1:0");
        let mut sender = Sender::default();
        sender.queue(b"one", to.local_addr().unwrap());
        // IPv6 from an IPv4 socket: refused by the kernel.
        sender.queue(b"lost", "[::1]:9".parse().unwrap());
        sender.queue(b"two", to.local_addr().unwrap());
        sender.flush(&from);
        assert_eq!(sender.errors, 1);
        let mut receiver = Receiver::new(64);
        let got = receive_all(&mut receiver, &to, 2);
        let bytes: Vec<&[u8]> = got.iter().map(|(bytes, _, _)| bytes.as_slice()).collect();
        assert_eq!(bytes, [b"one".as_slice(), b"two".as_slice()]);
    }
}
