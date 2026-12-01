//! SRTP cost per packet on the crypto library in use, RustCrypto.
//! Run with
//! `./run srtp-bench` on every machine that matters, Intel and ARM. The report
//! at the start names the CPU and the hardware features it offers, so results
//! from different machines can be told apart.
//!
//! - `protect`: encrypt and tag one RTP packet, as toward a leg.
//! - `unprotect`: check and decrypt one, as from a leg.
//! - `relay_hop`: what the relay adds per SRTP-to-SRTP packet: unprotect,
//!   rewrite the header, protect.
//! - `aes_ctr` and `hmac_sha1`: the two primitives alone, to show where the
//!   time goes.
//!
//! Packet sizes: Opus at 20 ms and about 32 kbit/s (80 bytes of payload), and
//! G.711 at 20 ms (160 bytes). Each packet goes through a new sequence number,
//! as on a real stream.

use criterion::{black_box, BenchmarkId, Criterion, Throughput};
use srtp::{Backend, MasterKey, Receiver, RustCrypto, Sender, Suite};
use std::time::{Duration, Instant};

const PAYLOADS: [(&str, usize); 2] = [("opus_80B", 80), ("g711_160B", 160)];
const SUITE: Suite = Suite::AesCm128HmacSha1_80;
/// Packets prepared per lap of the unprotect benchmarks; a new receiver starts
/// each lap, as its replay window would refuse them the second time.
const LAP: usize = 1024;

fn key(seed: u8) -> MasterKey {
    let mut bytes = [0u8; 30];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(31).wrapping_add(seed);
    }
    MasterKey::from_bytes(&bytes)
}

fn rtp(sequence: u16, payload: usize) -> Vec<u8> {
    let mut packet = vec![0x80, 0x00];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&(u32::from(sequence) * 160).to_be_bytes());
    packet.extend_from_slice(&0x1234_5678u32.to_be_bytes());
    packet.extend((0..payload).map(|i| i as u8));
    packet
}

/// One lap of protected packets with sequence numbers 0 to LAP - 1.
fn protected_lap<B: Backend>(payload: usize) -> Vec<Vec<u8>> {
    let mut sender = Sender::<B>::new(SUITE, &key(1));
    (0..LAP)
        .map(|sequence| {
            let mut packet = rtp(sequence as u16, payload);
            let length = packet.len();
            packet.resize(length + srtp::MAX_OVERHEAD, 0);
            let length = sender.protect_rtp(&mut packet, length).unwrap();
            packet.truncate(length);
            packet
        })
        .collect()
}

fn bench_backend<B: Backend>(criterion: &mut Criterion, name: &str) {
    let mut group = criterion.benchmark_group(name);
    group.measurement_time(Duration::from_secs(3));
    for (label, payload) in PAYLOADS {
        let plain = rtp(0, payload);
        group.throughput(Throughput::Elements(1));

        group.bench_function(BenchmarkId::new("protect", label), |bencher| {
            let mut sender = Sender::<B>::new(SUITE, &key(1));
            let mut buffer = plain.clone();
            buffer.resize(plain.len() + srtp::MAX_OVERHEAD, 0);
            let mut sequence = 0u16;
            bencher.iter(|| {
                sequence = sequence.wrapping_add(1);
                buffer[2..4].copy_from_slice(&sequence.to_be_bytes());
                black_box(sender.protect_rtp(&mut buffer, plain.len()).unwrap())
            });
        });

        let lap = protected_lap::<B>(payload);
        group.bench_function(BenchmarkId::new("unprotect", label), |bencher| {
            bencher.iter_custom(|iterations| {
                let mut buffer = vec![0u8; lap[0].len()];
                let start = Instant::now();
                let mut receiver = Receiver::<B>::new(SUITE, &key(1));
                for n in 0..iterations as usize {
                    if n % LAP == 0 && n > 0 {
                        receiver = Receiver::<B>::new(SUITE, &key(1));
                    }
                    buffer.copy_from_slice(&lap[n % LAP]);
                    black_box(receiver.unprotect_rtp(&mut buffer).unwrap());
                }
                start.elapsed()
            });
        });

        group.bench_function(BenchmarkId::new("relay_hop", label), |bencher| {
            bencher.iter_custom(|iterations| {
                let mut buffer = vec![0u8; lap[0].len() + srtp::MAX_OVERHEAD];
                let mut outgoing = Sender::<B>::new(SUITE, &key(2));
                let mut out_sequence = 0u16;
                let start = Instant::now();
                let mut receiver = Receiver::<B>::new(SUITE, &key(1));
                for n in 0..iterations as usize {
                    if n % LAP == 0 && n > 0 {
                        receiver = Receiver::<B>::new(SUITE, &key(1));
                    }
                    let packet = &lap[n % LAP];
                    buffer[..packet.len()].copy_from_slice(packet);
                    let length = receiver.unprotect_rtp(&mut buffer[..packet.len()]).unwrap();
                    // The relay's header rewrite: sequence and SSRC.
                    out_sequence = out_sequence.wrapping_add(1);
                    buffer[2..4].copy_from_slice(&out_sequence.to_be_bytes());
                    buffer[8..12].copy_from_slice(&0x0bad_cafeu32.to_be_bytes());
                    black_box(outgoing.protect_rtp(&mut buffer, length).unwrap());
                }
                start.elapsed()
            });
        });

        group.bench_function(BenchmarkId::new("aes_ctr", label), |bencher| {
            let aes = B::aes(&[7; 16]);
            let iv = [9u8; 16];
            let mut data = vec![0u8; payload];
            bencher.iter(|| B::ctr_xor(&aes, black_box(&iv), &mut data));
        });

        group.bench_function(BenchmarkId::new("hmac_sha1", label), |bencher| {
            let mut mac = B::mac(&[5; 20]);
            bencher.iter(|| black_box(B::hmac(&mut mac, black_box(&plain), &[0, 0, 0, 1])));
        });
    }
    group.finish();
}

/// Leg counts for `relay_hop_legs`: one leg alone, then as many as one media
/// core carries.
const LEG_COUNTS: [usize; 5] = [1, 1_000, 3_000, 6_000, 12_000];

/// The relay hop across many legs, each with its own boxed SRTP state as in
/// `media-relay`, visited in a fixed shuffled order as packets would arrive.
/// If the cost rises with the leg count, per-leg state is missing the cache.
fn bench_legs<B: Backend>(criterion: &mut Criterion, name: &str) {
    let mut group = criterion.benchmark_group(format!("{name}/relay_hop_legs"));
    group.measurement_time(Duration::from_secs(5));
    group.throughput(Throughput::Elements(1));
    let lap = protected_lap::<B>(80);
    for legs in LEG_COUNTS {
        // An odd multiplier modulo a power of two is a permutation; this
        // visits each leg once per round in an order with no locality.
        let slots = legs.next_power_of_two();
        let order: Vec<usize> = (0..slots)
            .map(|i| (i.wrapping_mul(0x9E37_79B9) + 12_345) % slots)
            .filter(|&leg| leg < legs)
            .collect();
        group.bench_function(BenchmarkId::from_parameter(legs), |bencher| {
            bencher.iter_custom(|iterations| {
                let mut buffer = vec![0u8; lap[0].len() + srtp::MAX_OVERHEAD];
                let mut elapsed = Duration::ZERO;
                let mut done = 0u64;
                while done < iterations {
                    // New state each LAP rounds, as replay windows would refuse
                    // the packets a second time. Not timed.
                    let mut state: Vec<Box<(Receiver<B>, Sender<B>)>> = (0..legs)
                        .map(|_| {
                            Box::new((
                                Receiver::<B>::new(SUITE, &key(1)),
                                Sender::<B>::new(SUITE, &key(2)),
                            ))
                        })
                        .collect();
                    let start = Instant::now();
                    'rounds: for (round, packet) in lap.iter().enumerate() {
                        for &leg in &order {
                            if done == iterations {
                                break 'rounds;
                            }
                            buffer[..packet.len()].copy_from_slice(packet);
                            let length = state[leg]
                                .0
                                .unprotect_rtp(&mut buffer[..packet.len()])
                                .unwrap();
                            // Out to the peer leg, with the header rewrite.
                            buffer[2..4].copy_from_slice(&(round as u16).to_be_bytes());
                            buffer[8..12].copy_from_slice(&0x0bad_cafeu32.to_be_bytes());
                            let peer = if legs == 1 { 0 } else { leg ^ 1 };
                            let peer = if peer < legs { peer } else { leg };
                            black_box(state[peer].1.protect_rtp(&mut buffer, length).unwrap());
                            done += 1;
                        }
                    }
                    elapsed += start.elapsed();
                }
                elapsed
            });
        });
    }
    group.finish();
}

/// Prints the CPU and which of its crypto features the libraries can use.
fn report() {
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let field = |name: &str| {
        cpuinfo
            .lines()
            .find(|line| line.starts_with(name))
            .and_then(|line| line.split(':').nth(1))
            .map(|value| value.trim().to_string())
    };
    let model = field("model name")
        .or_else(|| {
            Some(format!(
                "implementer {} part {}",
                field("CPU implementer")?,
                field("CPU part")?
            ))
        })
        .unwrap_or_else(|| "unknown".into());
    let cores = std::thread::available_parallelism().map_or(0, |n| n.get());
    eprintln!("SRTP benchmark, suite {}", SUITE.name());
    eprintln!("CPU: {model}, {cores} cores, {}", std::env::consts::ARCH);
    eprintln!("Hardware features: {}", features().join(", "));
    eprintln!();
}

#[cfg(target_arch = "x86_64")]
fn features() -> Vec<String> {
    let mut found = Vec::new();
    macro_rules! check {
        ($($name:tt),*) => {$(
            found.push(format!(
                "{} {}",
                $name,
                if std::arch::is_x86_feature_detected!($name) { "yes" } else { "no" }
            ));
        )*};
    }
    // AES-NI, carry-less multiply, SHA-NI, and the wide AVX forms of AES.
    check!(
        "aes",
        "pclmulqdq",
        "sha",
        "avx2",
        "avx512f",
        "vaes",
        "vpclmulqdq"
    );
    found
}

#[cfg(target_arch = "aarch64")]
fn features() -> Vec<String> {
    let mut found = Vec::new();
    macro_rules! check {
        ($($name:tt),*) => {$(
            found.push(format!(
                "{} {}",
                $name,
                if std::arch::is_aarch64_feature_detected!($name) { "yes" } else { "no" }
            ));
        )*};
    }
    // ARMv8 AES, polynomial multiply, and SHA-1 and SHA-256 (Rust's "sha2").
    check!("aes", "pmull", "sha2", "sha3");
    found
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn features() -> Vec<String> {
    vec!["not checked on this architecture".into()]
}

fn main() {
    report();
    let mut criterion = Criterion::default().configure_from_args();
    bench_backend::<RustCrypto>(&mut criterion, "rustcrypto");
    bench_legs::<RustCrypto>(&mut criterion, "rustcrypto");
    criterion.final_summary();
}
