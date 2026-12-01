//! Proves that io_uring works in this container, by doing real work through it:
//! a no-op, then a UDP packet sent and received over loopback. Exits non-zero
//! with the reason if anything fails, so scripts and CI/CD can rely on it.

use io_uring::{opcode, types, IoUring};
use std::net::UdpSocket;
use std::os::fd::AsRawFd;

const NOP_ID: u64 = 1;
const SEND_ID: u64 = 2;
const RECV_ID: u64 = 3;

fn main() {
    if let Err(message) = run() {
        eprintln!("io_uring check FAILED: {message}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let mut ring = IoUring::new(8).map_err(|e| {
        format!("cannot create a ring: {e}. If this says 'Operation not permitted', the seccomp profile is not applied")
    })?;
    println!("ring created");

    check_nop(&mut ring)?;
    println!("no-op completed");

    check_udp(&mut ring)?;
    println!("UDP send and receive completed through io_uring");

    println!("io_uring check PASSED");
    Ok(())
}

fn check_nop(ring: &mut IoUring) -> Result<(), String> {
    let entry = opcode::Nop::new().build().user_data(NOP_ID);
    // SAFETY: a no-op references no memory.
    unsafe { ring.submission().push(&entry) }.map_err(|e| e.to_string())?;
    ring.submit_and_wait(1).map_err(|e| e.to_string())?;

    let done = ring
        .completion()
        .next()
        .ok_or("no completion for the no-op")?;
    if done.user_data() != NOP_ID || done.result() < 0 {
        return Err(format!("no-op failed with result {}", done.result()));
    }
    Ok(())
}

fn check_udp(ring: &mut IoUring) -> Result<(), String> {
    let receiver = UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let sender = UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    sender
        .connect(receiver.local_addr().map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;

    let payload = b"telesto io_uring check";
    let mut buffer = [0u8; 64];

    let recv = opcode::Recv::new(
        types::Fd(receiver.as_raw_fd()),
        buffer.as_mut_ptr(),
        buffer.len() as u32,
    )
    .build()
    .user_data(RECV_ID);
    let send = opcode::Send::new(
        types::Fd(sender.as_raw_fd()),
        payload.as_ptr(),
        payload.len() as u32,
    )
    .build()
    .user_data(SEND_ID);

    // SAFETY: both buffers and sockets live until the two completions are
    // collected below, before this function returns.
    unsafe {
        let mut queue = ring.submission();
        queue.push(&recv).map_err(|e| e.to_string())?;
        queue.push(&send).map_err(|e| e.to_string())?;
    }
    ring.submit_and_wait(2).map_err(|e| e.to_string())?;

    let mut received = None;
    for done in ring.completion() {
        if done.result() < 0 {
            return Err(format!(
                "operation {} failed with result {}",
                done.user_data(),
                done.result()
            ));
        }
        if done.user_data() == RECV_ID {
            received = Some(done.result() as usize);
        }
    }

    let length = received.ok_or("no completion for the receive")?;
    if &buffer[..length] != payload {
        return Err("received data does not match what was sent".into());
    }
    Ok(())
}
