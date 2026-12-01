//! Load test for the `media-relay` crate, the real relay rather than the
//! prototype loops in `relay-bench`.
//!
//! It creates bridged calls on each media core. Every leg has its own device
//! socket, which sends 50 packets per second to its leg, spread evenly, and
//! reads what the relay sends back. So both directions run, as in real calls,
//! and each leg latches to its device. Sender threads only send; receiver
//! threads, on other cores, only read.
//!
//! The cost per packet is the media threads' own CPU time, read from the
//! kernel, divided by the packets they forwarded. Each packet carries its send
//! time in the payload, which the relay never touches, so the receiving device
//! records the delay through the relay.
//!
//! The devices can limit the test themselves. So the tool measures its own
//! work too, and marks a run `valid=false` if it could not offer the planned
//! rate, or its senders or receivers spent over 80% of their time working.
//! Such a run says nothing about the relay.
//!
//! With `--srtp 1`, every leg uses SRTP (`AES_CM_128_HMAC_SHA1_80`): devices
//! encrypt what they send and decrypt what they receive, on the generator
//! cores, so the relay decrypts and encrypts every packet it forwards.
//!
//! With `--transcode 1`, every call has a G.711 phone on one leg and an
//! Opus phone on the other, and the relay transcodes each way. Both send a voice-like sound without pauses, 5 s of it again and
//! again: the G.711 side as A-law, the Opus side as packets our encoder
//! made of it at 16 kbit/s. A voice that never pauses is the dearest case:
//! in a real call each side speaks less than half of the time. The delay
//! through the relay is not measured then, as a transcoded payload cannot
//! carry its send time.
//!
//! With `--pauses 1` the voice speaks 40 % of the time, in turns of
//! about a second, as a side of a real call does; every phone is at
//! another place in the 5 s, so they do not pause together. A phone goes
//! on sending in its pauses: silence. With `--dtx 1` the Opus side has
//! asked for pauses to be left unsent (`usedtx`), so the relay sends it
//! nothing for most of a pause.
//!
//! Usage: relay-load [--cores N] [--legs N per core] [--generators N senders,
//!        and as many receivers]
//!        [--tick-us N, 0 for no batching] [--seconds N] [--srtp 0|1]
//!        [--transcode 0|1] [--pauses 0|1] [--dtx 0|1]

use media_relay::{Codec, Config, Family, MasterKey, Relay, Suite, Transcode, Wishes};
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const PACKET_SIZE: usize = 172;
/// Each device sends an RTCP report every this many packets, 5 s at 50 per
/// second, as RFC 3550 6.2 has it, staggered across devices.
const PACKETS_PER_REPORT: u16 = 250;
/// RTCP reports the devices received from the relay.
static REPORTS_RECEIVED: AtomicU64 = AtomicU64::new(0);
const SUITE: Suite = Suite::AesCm128HmacSha1_80;
type Backend = srtp::DefaultBackend;

/// Devices send with this key, and the relay sends to them with the other.
/// One pair for all legs is enough for a load test.
fn device_key() -> MasterKey {
    MasterKey::from_bytes(&[1; 30])
}

fn relay_key() -> MasterKey {
    MasterKey::from_bytes(&[2; 30])
}
const PACKETS_PER_SECOND: f64 = 50.0;
/// Delay histogram: 10 µs buckets up to 50 ms.
const BUCKET_NS: u64 = 10_000;
const BUCKETS: usize = 5_000;

/// Nanoseconds on the monotonic clock, which every thread shares.
fn now_ns() -> u64 {
    // SAFETY: an all-zero timespec is valid, and the call only writes it.
    let mut time: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) };
    time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64
}

/// The delay in microseconds below which `fraction` of packets arrived.
fn percentile(histogram: &[u64], fraction: f64) -> f64 {
    let total: u64 = histogram.iter().sum();
    let target = ((total as f64 * fraction).ceil() as u64).max(1);
    let mut seen = 0;
    for (bucket, &count) in histogram.iter().enumerate() {
        seen += count;
        if seen >= target {
            return ((bucket as u64 + 1) * BUCKET_NS) as f64 / 1000.0;
        }
    }
    0.0
}

type Failure = Box<dyn std::error::Error>;

struct Options {
    cores: usize,
    legs: usize,
    generators: usize,
    tick_us: u64,
    seconds: u64,
    srtp: bool,
    transcode: bool,
    pauses: bool,
    dtx: bool,
}

/// What the phones of a transcoded call send: 5 s of a voice-like sound
/// in 20 ms packets, as A-law and as Opus.
struct Voice {
    alaw: Vec<Vec<u8>>,
    opus: Vec<Vec<u8>>,
}

impl Voice {
    /// With `pauses` it speaks from 0 to 1.1 s and from 2.6 to 3.5 s of
    /// its 5 s, 40 % of the time, and is silent between.
    fn new(pauses: bool) -> Self {
        let mut encoder = opus::Encoder::new(opus::silk::Rate::Hz8000, 16_000);
        let (mut alaw, mut packets) = (Vec::new(), Vec::new());
        for frame in 0..250usize {
            // The harmonics of a pitch that wanders.
            let pcm: Vec<i16> = (160 * frame..160 * (frame + 1))
                .map(|n| {
                    let time = n as f64 / 8_000.0;
                    let pitch = 120.0 + 30.0 * (2.0 * std::f64::consts::PI * 0.8 * time).sin();
                    let turn = 2.0 * std::f64::consts::PI * pitch * time;
                    let sum: f64 = (1..=12)
                        .map(|k| (f64::from(k) * turn).sin() / f64::from(k))
                        .sum();
                    let speaking =
                        !pauses || (0.0..1.1).contains(&time) || (2.6..3.5).contains(&time);
                    if speaking {
                        (5_000.0 * sum) as i16
                    } else {
                        0
                    }
                })
                .collect();
            alaw.push(
                pcm.iter()
                    .map(|&sample| audio::g711::linear_to_alaw(sample))
                    .collect(),
            );
            let mut packet = [0u8; 1_276];
            let length = encoder.encode(&pcm, &mut packet);
            packets.push(packet[..length].to_vec());
        }
        Self {
            alaw,
            opus: packets,
        }
    }
}

fn options() -> Result<Options, Failure> {
    let mut options = Options {
        cores: 4,
        legs: 1000,
        generators: 5,
        tick_us: 1000,
        seconds: 5,
        srtp: false,
        transcode: false,
        pauses: false,
        dtx: false,
    };
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    for pair in arguments.chunks(2) {
        let value = pair.get(1).ok_or("every option needs a value")?;
        match pair[0].as_str() {
            "--cores" => options.cores = value.parse()?,
            "--legs" => options.legs = value.parse()?,
            "--generators" => options.generators = value.parse()?,
            "--tick-us" => options.tick_us = value.parse()?,
            "--seconds" => options.seconds = value.parse()?,
            "--srtp" => options.srtp = value.parse::<u8>()? != 0,
            "--transcode" => options.transcode = value.parse::<u8>()? != 0,
            "--pauses" => options.pauses = value.parse::<u8>()? != 0,
            "--dtx" => options.dtx = value.parse::<u8>()? != 0,
            other => return Err(format!("unknown option {other}").into()),
        }
    }
    options.legs -= options.legs % 2;
    Ok(options)
}

fn pin_to_core(core: usize) {
    // SAFETY: the set is a plain value, valid for the call.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(core, &mut set);
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
    }
}

/// Nanoseconds the threads whose names start with `prefix` have spent on a
/// CPU, summed.
fn cpu_ns(prefix: &str) -> u64 {
    let Ok(tasks) = std::fs::read_dir("/proc/self/task") else {
        return 0;
    };
    tasks
        .flatten()
        .filter(|task| {
            std::fs::read_to_string(task.path().join("comm"))
                .is_ok_and(|name| name.starts_with(prefix))
        })
        .filter_map(|task| {
            let text = std::fs::read_to_string(task.path().join("schedstat")).ok()?;
            text.split_whitespace().next()?.parse::<u64>().ok()
        })
        .sum()
}

/// Sends to its devices' legs round robin, each at 50 packets per second, one
/// packet at a time as it falls due. It spins between packets, to keep traffic
/// smooth, so only time spent sending counts as work.
fn send_loop(
    devices: Vec<(Arc<UdpSocket>, SocketAddr, bool)>,
    voice: Option<&Voice>,
    use_srtp: bool,
    stop: &AtomicBool,
    sent: &AtomicU64,
    work_ns: &AtomicU64,
) {
    let mut packet = [0u8; 400 + srtp::MAX_OVERHEAD];
    let mut protect: Vec<srtp::Sender<Backend>> = if use_srtp {
        (0..devices.len())
            .map(|_| srtp::Sender::new(SUITE, &device_key()))
            .collect()
    } else {
        Vec::new()
    };
    let rate = devices.len() as f64 * PACKETS_PER_SECOND;
    let started = Instant::now();
    let mut next = 0;
    let mut count = 0u64;
    let mut sequence = vec![0u16; devices.len()];
    while !stop.load(Ordering::Relaxed) {
        let due = (started.elapsed().as_secs_f64() * rate) as u64;
        if count >= due {
            std::hint::spin_loop();
            continue;
        }
        let begun = now_ns();
        while count < due {
            let (socket, target, opus_side) = &devices[next];
            sequence[next] = sequence[next].wrapping_add(1);
            packet[2..4].copy_from_slice(&sequence[next].to_be_bytes());
            // Each device has its own SSRC.
            packet[8..12].copy_from_slice(&(next as u32 + 1).to_be_bytes());
            packet[0] = 0x80;
            let plain = match voice {
                // A transcoded call: the voice, in the device's codec and
                // on its clock.
                Some(voice) => {
                    // Each device at its own place in the voice.
                    let at = (usize::from(sequence[next]) + 37 * next) % voice.alaw.len();
                    let (payload_type, clock, payload) = if *opus_side {
                        (111, 960, &voice.opus[at])
                    } else {
                        (8, 160, &voice.alaw[at])
                    };
                    packet[1] = payload_type;
                    packet[4..8]
                        .copy_from_slice(&(u32::from(sequence[next]) * clock).to_be_bytes());
                    packet[12..12 + payload.len()].copy_from_slice(payload);
                    12 + payload.len()
                }
                None => {
                    packet[1] = 0;
                    packet[4..8].copy_from_slice(&(u32::from(sequence[next]) * 960).to_be_bytes());
                    packet[12..20].copy_from_slice(&now_ns().to_ne_bytes());
                    PACKET_SIZE
                }
            };
            let length = match protect.get_mut(next) {
                Some(sender) => sender
                    .protect_rtp(&mut packet, plain)
                    .expect("room for the tag"),
                None => plain,
            };
            if socket.send_to(&packet[..length], target).is_ok() {
                sent.fetch_add(1, Ordering::Relaxed);
            }
            if sequence[next] % PACKETS_PER_REPORT == (next as u16) % PACKETS_PER_REPORT {
                let mut report = [0u8; media_relay::rtcp::MAX_REPORT + srtp::MAX_OVERHEAD];
                let sending = media_relay::rtcp::Sending {
                    packets: u32::from(sequence[next]),
                    octets: u32::from(sequence[next]) * 160,
                    ..Default::default()
                };
                let length = media_relay::rtcp::write_report(
                    &media_relay::rtcp::Report {
                        ssrc: next as u32 + 1,
                        cname: b"device",
                        sender: Some((media_relay::rtcp::ntp(now_ns()), 0, sending)),
                        block: None,
                    },
                    &mut report,
                );
                let length = match protect.get_mut(next) {
                    Some(sender) => sender.protect_rtcp(&mut report, length).expect("room"),
                    None => length,
                };
                let _ = socket.send_to(&report[..length], target);
            }
            count += 1;
            next = (next + 1) % devices.len();
        }
        work_ns.fetch_add(now_ns() - begun, Ordering::Relaxed);
    }
}

/// Reads what the relay sends to its devices, and records each packet's delay.
///
/// It polls and never sleeps. Over loopback the sender delivers into the
/// receiving socket, so waking a sleeping receiver would be charged to the
/// relay's send, which a network card does not do. Only time spent reading
/// counts as work.
fn receive_loop(
    devices: Vec<Arc<UdpSocket>>,
    use_srtp: bool,
    timed: bool,
    stop: &AtomicBool,
    measuring: &AtomicBool,
    received: &AtomicU64,
    work_ns: &AtomicU64,
) -> Vec<u64> {
    let mut delays = vec![0u64; BUCKETS];
    let mut unprotect: Vec<srtp::Receiver<Backend>> = if use_srtp {
        (0..devices.len())
            .map(|_| srtp::Receiver::new(SUITE, &relay_key()))
            .collect()
    } else {
        Vec::new()
    };
    // SAFETY: epoll_create1 returns a new descriptor or -1, closed below.
    let epoll = unsafe { libc::epoll_create1(0) };
    for (index, socket) in devices.iter().enumerate() {
        let mut event = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: index as u64,
        };
        // SAFETY: valid descriptors and an event that outlives the call.
        unsafe { libc::epoll_ctl(epoll, libc::EPOLL_CTL_ADD, socket.as_raw_fd(), &mut event) };
    }
    let mut events = vec![libc::epoll_event { events: 0, u64: 0 }; 1024];
    let mut buffer = [0u8; 2048];
    while !stop.load(Ordering::Relaxed) {
        // SAFETY: the events buffer is valid for its length.
        let ready = unsafe { libc::epoll_wait(epoll, events.as_mut_ptr(), events.len() as i32, 0) };
        if ready <= 0 {
            std::hint::spin_loop();
            continue;
        }
        let now = now_ns();
        for event in &events[..ready.max(0) as usize] {
            let index = event.u64 as usize;
            while let Ok(length) = devices[index].recv(&mut buffer) {
                if media_relay::is_rtcp(&buffer[..length]) {
                    REPORTS_RECEIVED.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let length = match unprotect.get_mut(index) {
                    Some(receiver) => match receiver.unprotect_rtp(&mut buffer[..length]) {
                        Ok(plain) => plain,
                        Err(_) => continue,
                    },
                    None => length,
                };
                received.fetch_add(1, Ordering::Relaxed);
                if timed && length >= 20 && measuring.load(Ordering::Relaxed) {
                    let stamp = u64::from_ne_bytes(buffer[12..20].try_into().unwrap());
                    let bucket = (now.saturating_sub(stamp) / BUCKET_NS) as usize;
                    delays[bucket.min(BUCKETS - 1)] += 1;
                }
            }
        }
        work_ns.fetch_add(now_ns() - now, Ordering::Relaxed);
    }
    // SAFETY: closes the descriptor created above.
    unsafe { libc::close(epoll) };
    delays
}

fn main() -> Result<(), Failure> {
    let options = options()?;
    let config = Config {
        cores: options.cores,
        pin: (0..options.cores).collect(),
        tick: Duration::from_micros(options.tick_us),
        // Below 32768, so the device sockets' automatic ports never collide.
        ports: (1_100, 32_000),
        // Four addresses, as one holds only 30,900 ports in that range.
        addresses: (1..=4).map(|host| [127, 0, 0, host].into()).collect(),
        ..Config::default()
    };
    let (relay, _events) = Relay::start(config)?;

    let setup = Instant::now();
    let mut devices = Vec::with_capacity(options.cores * options.legs);
    for core in 0..options.cores {
        for _ in 0..options.legs / 2 {
            let a = relay.add_leg(core, Family::V4)?;
            let b = relay.add_leg(core, Family::V4)?;
            relay.bridge(a.id, b.id)?;
            if options.transcode {
                // A sends A-law as 8 on a clock of 8 kHz; B sends Opus as
                // 111 on its clock of 48 kHz.
                let sides = [
                    (a.id, Codec::Pcma, 8, 8_000, Codec::Opus, 111),
                    (b.id, Codec::Opus, 111, 48_000, Codec::Pcma, 8),
                ];
                for (leg, from, from_payload_type, clock, to, to_payload_type) in sides {
                    relay.set_clock_rate(leg, clock)?;
                    relay.map_payload_types(leg, &[(from_payload_type, to_payload_type)])?;
                    relay.set_transcode(
                        leg,
                        Some(Transcode {
                            from,
                            from_payload_type,
                            to,
                            to_payload_type,
                            event_payload_type: None,
                            to_wishes: Wishes {
                                pauses_unsent: options.dtx,
                                ..Wishes::default()
                            },
                        }),
                    )?;
                }
            }
            for (side, leg) in [a, b].into_iter().enumerate() {
                if options.srtp {
                    relay.set_srtp(leg.id, Some((SUITE, device_key(), relay_key())))?;
                }
                // Devices use their own addresses, away from the relay's ports.
                // Linux has about 28,000 automatic ports per address.
                let host = 200 + (devices.len() / 20_000) as u8;
                let socket = UdpSocket::bind((std::net::Ipv4Addr::new(127, 0, 0, host), 0))?;
                socket.set_nonblocking(true)?;
                devices.push((socket, leg.address, side == 1));
            }
        }
    }
    let setup_seconds = setup.elapsed().as_secs_f64();

    let stop = Arc::new(AtomicBool::new(false));
    let measuring = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicU64::new(0));
    let received = Arc::new(AtomicU64::new(0));
    let work_ns = Arc::new(AtomicU64::new(0));
    let receive_work_ns = Arc::new(AtomicU64::new(0));
    let devices: Vec<(Arc<UdpSocket>, SocketAddr, bool)> = devices
        .into_iter()
        .map(|(socket, target, opus_side)| (Arc::new(socket), target, opus_side))
        .collect();
    let voice = options
        .transcode
        .then(|| Arc::new(Voice::new(options.pauses)));
    let mut send_shares: Vec<Vec<(Arc<UdpSocket>, SocketAddr, bool)>> =
        (0..options.generators).map(|_| Vec::new()).collect();
    let mut receive_shares: Vec<Vec<Arc<UdpSocket>>> =
        (0..options.generators).map(|_| Vec::new()).collect();
    for (index, (socket, target, opus_side)) in devices.into_iter().enumerate() {
        receive_shares[index % options.generators].push(socket.clone());
        send_shares[index % options.generators].push((socket, target, opus_side));
    }
    let timed = !options.transcode;
    let use_srtp = options.srtp;
    let mut senders = Vec::new();
    for (number, share) in send_shares.into_iter().enumerate() {
        let (stop, sent, work_ns) = (stop.clone(), sent.clone(), work_ns.clone());
        let voice = voice.clone();
        let core = options.cores + number;
        senders.push(
            std::thread::Builder::new()
                .name(format!("send-{number}"))
                .spawn(move || {
                    pin_to_core(core);
                    send_loop(share, voice.as_deref(), use_srtp, &stop, &sent, &work_ns)
                })?,
        );
    }
    let mut receivers = Vec::new();
    for (number, share) in receive_shares.into_iter().enumerate() {
        let (stop, measuring, received) = (stop.clone(), measuring.clone(), received.clone());
        let receive_work_ns = receive_work_ns.clone();
        let core = options.cores + options.generators + number;
        receivers.push(
            std::thread::Builder::new()
                .name(format!("receive-{number}"))
                .spawn(move || {
                    pin_to_core(core);
                    receive_loop(
                        share,
                        use_srtp,
                        timed,
                        &stop,
                        &measuring,
                        &received,
                        &receive_work_ns,
                    )
                })?,
        );
    }

    // Let every leg latch, then measure.
    std::thread::sleep(Duration::from_secs(2));
    let forwarded = || {
        (0..relay.cores())
            .map(|core| relay.stats(core).map_or(0, |s| s.forwarded))
            .sum::<u64>()
    };
    let wakeups = || {
        (0..relay.cores())
            .map(|core| relay.stats(core).map_or(0, |s| s.wakeups))
            .sum::<u64>()
    };
    // Stats publish every 100 ms, so measure across whole publishes.
    let (start_forwarded, start_wakeups, start_cpu, start_sent, start_received) = (
        forwarded(),
        wakeups(),
        cpu_ns("media-"),
        sent.load(Ordering::Relaxed),
        received.load(Ordering::Relaxed),
    );
    measuring.store(true, Ordering::Relaxed);
    let start_work = work_ns.load(Ordering::Relaxed);
    let start_receive_work = receive_work_ns.load(Ordering::Relaxed);
    let started = Instant::now();
    std::thread::sleep(Duration::from_secs(options.seconds));
    let elapsed = started.elapsed().as_secs_f64();
    measuring.store(false, Ordering::Relaxed);
    let packets = forwarded() - start_forwarded;
    let cpu = cpu_ns("media-") - start_cpu;
    let load_work = work_ns.load(Ordering::Relaxed) - start_work;
    let receive_work = receive_work_ns.load(Ordering::Relaxed) - start_receive_work;
    let woke = wakeups() - start_wakeups;
    let offered = sent.load(Ordering::Relaxed) - start_sent;
    let returned = received.load(Ordering::Relaxed) - start_received;
    stop.store(true, Ordering::Relaxed);
    for thread in senders {
        thread.join().map_err(|_| "sender panicked")?;
    }
    let mut delays = vec![0u64; BUCKETS];
    for thread in receivers {
        let histogram = thread.join().map_err(|_| "receiver panicked")?;
        for (total, count) in delays.iter_mut().zip(histogram) {
            *total += count;
        }
    }

    let planned = (options.cores * options.legs) as f64 * PACKETS_PER_SECOND;
    let generator_busy = 100.0 * load_work as f64 / (elapsed * 1e9 * options.generators as f64);
    let receiver_busy = 100.0 * receive_work as f64 / (elapsed * 1e9 * options.generators as f64);
    let offered_rate = offered as f64 / elapsed;
    let valid = offered_rate >= planned * 0.98 && generator_busy < 80.0 && receiver_busy < 80.0;
    let dropped: u64 = (0..relay.cores())
        .map(|core| relay.stats(core).map_or(0, |s| s.dropped))
        .sum();
    println!(
        "RESULT cores={} legs_per_core={} tick_us={} srtp={} transcode={} pauses={} dtx={} offered_per_s={:.0} forwarded_per_s={:.0} \
         returned_per_s={:.0} cpu_us_per_packet={:.3} media_busy_pct={:.1} wakeups_per_s_per_core={:.0} \
         delay_p50_us={:.0} delay_p99_us={:.0} generator_busy_pct={generator_busy:.1} receiver_busy_pct={receiver_busy:.1} \
         valid={valid} dropped_total={dropped} setup_s={setup_seconds:.2} reports_received={}",
        options.cores,
        options.legs,
        options.tick_us,
        options.srtp,
        options.transcode,
        options.pauses,
        options.dtx,
        offered_rate,
        packets as f64 / elapsed,
        returned as f64 / elapsed,
        cpu as f64 / 1000.0 / packets.max(1) as f64,
        100.0 * cpu as f64 / (elapsed * 1e9 * options.cores as f64),
        woke as f64 / elapsed / options.cores as f64,
        percentile(&delays, 0.50),
        percentile(&delays, 0.99),
        REPORTS_RECEIVED.load(Ordering::Relaxed),
    );
    Ok(())
}
