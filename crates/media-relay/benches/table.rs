//! The relay's packet logic without sockets: `Table::process` across many
//! bridged legs, visited in a shuffled order as packets would arrive, with
//! plain RTP and with SRTP on every leg. Separates the table's own cost from
//! the system calls and the VM noise of `./run relay-load`.
//!
//! Run with `cargo bench -p media-relay --bench table`.

use criterion::{black_box, BenchmarkId, Criterion, Throughput};
use media_relay::{
    Codec, Decision, LegSrtp, Listen, MasterKey, Suite, Table, Tap, Timing, Transcode, Transcoder,
    Wishes,
};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const SUITE: Suite = Suite::AesCm128HmacSha1_80;
const TIMING: Timing = Timing {
    rebind_after_ms: 2_000,
    media_timeout_ms: 60_000,
};
/// Packets each leg's device has ready per lap. A new table starts each lap,
/// as SRTP replay windows would refuse the same packets again.
const ROUNDS: usize = 16;

fn key(seed: u8) -> MasterKey {
    MasterKey::from_bytes(&[seed; 30])
}

fn rtp(sequence: u16, ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, 0];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&(u32::from(sequence) * 960).to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(&[0x55; 80]);
    packet
}

/// 20 ms of A-law, as payload type 8 on an 8 kHz clock.
fn g711(sequence: u16, ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, 8];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&(u32::from(sequence) * 160).to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend((0..160u32).map(|n| (n * 37 + u32::from(sequence)) as u8));
    packet
}

/// A voice-like sound at 8 kHz: the harmonics of a pitch that wanders.
fn voice(from: usize, samples: usize) -> Vec<i16> {
    (from..from + samples)
        .map(|n| {
            let time = n as f64 / 8_000.0;
            let pitch = 120.0 + 30.0 * (2.0 * std::f64::consts::PI * 0.8 * time).sin();
            let turn = 2.0 * std::f64::consts::PI * pitch * time;
            let sum: f64 = (1..=12)
                .map(|k| (f64::from(k) * turn).sin() / f64::from(k))
                .sum();
            (5_000.0 * sum) as i16
        })
        .collect()
}

/// 20 ms of the voice as A-law, payload type 8 on an 8 kHz clock.
fn voice_g711(sequence: u16, ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, 8];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&(u32::from(sequence) * 160).to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend(
        voice(160 * usize::from(sequence), 160)
            .iter()
            .map(|&sample| audio::g711::linear_to_alaw(sample)),
    );
    packet
}

/// 20 ms of the voice as Opus, payload type 111 on a 48 kHz clock.
fn voice_opus(encoder: &mut opus::Encoder, sequence: u16, ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, 111];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&(u32::from(sequence) * 960).to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    let mut payload = [0u8; 1_276];
    let length = encoder.encode(&voice(160 * usize::from(sequence), 160), &mut payload);
    packet.extend_from_slice(&payload[..length]);
    packet
}

/// What every leg of a table does with its packets.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Plain,
    Srtp,
    /// A-law in, µ-law out, by way of linear audio (`transcode`).
    Transcode,
    /// A voice as A-law in, Opus at 16 kbit/s out.
    ToOpus,
    /// A voice as Opus at 16 kbit/s in, A-law out.
    FromOpus,
    /// A voice as A-law or as Opus, relayed as it is; and the same with
    /// a listening tap on every leg whose stage is a detector for a set
    /// of eleven tones (`listen`).
    Voice(Codec),
    Heard(Codec),
}

/// The tones the taps listen for.
const TONES: [f32; 11] = [
    1981.0, 1124.0, 1197.0, 1275.0, 1358.0, 1446.0, 1540.0, 1640.0, 1747.0, 1860.0, 2110.0,
];

fn add(table: &mut Table, id: u64) -> usize {
    table.add(id, id as u32, 0, 0, [id as u8; 12], 0)
}

fn process(
    table: &mut Table,
    slot: usize,
    from: SocketAddr,
    buffer: &mut [u8],
    length: usize,
) -> Decision {
    table.process(slot, from, buffer, length, 0, 0, &mut Vec::new())
}

/// A table of `legs` bridged legs, and each leg's device packets, round by
/// round: round 0 latches every leg.
fn setup(legs: usize, mode: Mode) -> (Table, Vec<SocketAddr>, Vec<Vec<Vec<u8>>>) {
    let srtp = mode == Mode::Srtp;
    let mut table = Table::new(TIMING);
    let mut sources = Vec::with_capacity(legs);
    let mut packets = Vec::with_capacity(legs);
    for pair in 0..legs / 2 {
        let a = add(&mut table, 2 * pair as u64);
        let b = add(&mut table, 2 * pair as u64 + 1);
        table.bridge(a, b);
        for slot in [a, b] {
            if srtp {
                table.set_srtp(slot, Some(Box::new(LegSrtp::new(SUITE, &key(1), &key(2)))));
            }
            if mode == Mode::Transcode {
                table.set_clock_rate(slot, 8_000);
                table.map_payload_types(slot, &[(8, 0)]);
                table.set_transcode(
                    slot,
                    Some(Box::new(Transcoder::new(Transcode {
                        from: Codec::Pcma,
                        from_payload_type: 8,
                        to: Codec::Pcmu,
                        to_payload_type: 0,
                        event_payload_type: None,
                        to_wishes: Wishes::default(),
                    }))),
                );
            }
            if mode == Mode::ToOpus || mode == Mode::FromOpus {
                let (from, to, clock) = if mode == Mode::ToOpus {
                    ((Codec::Pcma, 8), (Codec::Opus, 111), 8_000)
                } else {
                    ((Codec::Opus, 111), (Codec::Pcma, 8), 48_000)
                };
                table.set_clock_rate(slot, clock);
                table.map_payload_types(slot, &[(from.1, to.1)]);
                table.set_transcode(
                    slot,
                    Some(Box::new(Transcoder::new(Transcode {
                        from: from.0,
                        from_payload_type: from.1,
                        to: to.0,
                        to_payload_type: to.1,
                        event_payload_type: None,
                        to_wishes: Wishes::default(),
                    }))),
                );
            }
            if let Mode::Voice(codec) | Mode::Heard(codec) = mode {
                let payload_type = if codec == Codec::Opus { 111 } else { 8 };
                table.set_clock_rate(slot, if codec == Codec::Opus { 48_000 } else { 8_000 });
                if matches!(mode, Mode::Heard(_)) {
                    table.set_listen(
                        slot,
                        Tap::Stage(
                            Listen {
                                codec,
                                payload_type,
                                send_payload_type: payload_type,
                            },
                            0,
                            Box::new(tones::Detector::new(&TONES, 100)),
                        )
                        .prepare(),
                    );
                }
            }
            let mut device = srtp::Sender::<srtp::DefaultBackend>::new(SUITE, &key(1));
            let mut encoder = opus::Encoder::new(opus::silk::Rate::Hz8000, 16_000);
            let rounds: Vec<Vec<u8>> = (0..=ROUNDS)
                .map(|round| {
                    let mut packet = match mode {
                        Mode::Transcode => g711(round as u16, 0x1000 + slot as u32),
                        Mode::ToOpus | Mode::Voice(Codec::Pcma) | Mode::Heard(Codec::Pcma) => {
                            voice_g711(round as u16, 0x1000 + slot as u32)
                        }
                        Mode::FromOpus | Mode::Voice(_) | Mode::Heard(_) => {
                            voice_opus(&mut encoder, round as u16, 0x1000 + slot as u32)
                        }
                        _ => rtp(round as u16, 0x1000 + slot as u32),
                    };
                    if srtp {
                        let length = packet.len();
                        packet.resize(length + srtp::MAX_OVERHEAD, 0);
                        let length = device.protect_rtp(&mut packet, length).unwrap();
                        packet.truncate(length);
                    }
                    packet
                })
                .collect();
            packets.push(rounds);
            sources.push(SocketAddr::from((
                [10, (slot >> 16) as u8, (slot >> 8) as u8, slot as u8],
                4000,
            )));
        }
    }
    let mut buffer = [0u8; 2048];
    for slot in 0..legs {
        let packet = &packets[slot][0];
        buffer[..packet.len()].copy_from_slice(packet);
        process(&mut table, slot, sources[slot], &mut buffer, packet.len());
    }
    (table, sources, packets)
}

// `round` picks each leg's packet for that round, not an element of `packets`.
#[allow(clippy::needless_range_loop)]
fn bench(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("table_process");
    group.measurement_time(Duration::from_secs(5));
    group.throughput(Throughput::Elements(1));
    for mode in [
        Mode::Plain,
        Mode::Srtp,
        Mode::Transcode,
        Mode::ToOpus,
        Mode::FromOpus,
        Mode::Voice(Codec::Pcma),
        Mode::Heard(Codec::Pcma),
        Mode::Voice(Codec::Opus),
        Mode::Heard(Codec::Opus),
    ] {
        for legs in [1_000usize, 3_000, 6_000] {
            let slots = legs.next_power_of_two();
            let order: Vec<usize> = (0..slots)
                .map(|i| (i.wrapping_mul(0x9E37_79B9) + 12_345) % slots)
                .filter(|&slot| slot < legs)
                .collect();
            let name = match mode {
                Mode::Plain => "plain",
                Mode::Srtp => "srtp",
                Mode::Transcode => "transcode_g711",
                Mode::ToOpus => "transcode_g711_to_opus",
                Mode::FromOpus => "transcode_opus_to_g711",
                Mode::Voice(Codec::Opus) => "relay_opus",
                Mode::Heard(Codec::Opus) => "relay_opus_heard",
                Mode::Voice(_) => "relay_g711",
                Mode::Heard(_) => "relay_g711_heard",
            };
            group.bench_function(BenchmarkId::new(name, legs), |bencher| {
                bencher.iter_custom(|iterations| {
                    let mut elapsed = Duration::ZERO;
                    let mut done = 0u64;
                    let mut buffer = [0u8; 2048];
                    while done < iterations {
                        let (mut table, sources, packets) = setup(legs, mode);
                        let start = Instant::now();
                        'laps: for round in 1..=ROUNDS {
                            for &slot in &order {
                                if done == iterations {
                                    break 'laps;
                                }
                                let packet = &packets[slot][round];
                                buffer[..packet.len()].copy_from_slice(packet);
                                let decision = process(
                                    &mut table,
                                    slot,
                                    sources[slot],
                                    &mut buffer,
                                    packet.len(),
                                );
                                black_box(decision);
                                done += 1;
                            }
                        }
                        elapsed += start.elapsed();
                    }
                    elapsed
                });
            });
        }
    }
    group.finish();
}

/// A stage that always has a tone to send.
struct Hums(usize);

impl audio::Stage for Hums {
    fn hear(&mut self, _: &[i16], _: bool) -> Option<audio::Report> {
        None
    }
    fn speaks(&self) -> bool {
        true
    }
    fn speak(&mut self, pcm: &mut [i16]) -> bool {
        // 1 kHz at 8 kHz: eight samples a turn.
        const TURN: [i16; 8] = [0, 5_657, 8_000, 5_657, 0, -5_657, -8_000, -5_657];
        for sample in pcm {
            *sample = TURN[self.0 % 8];
            self.0 += 1;
        }
        true
    }
}

/// What a tap's sending costs (`listen`): one `Table::speak` for
/// a leg whose stage has audio, alone and with the peer's audio mixed
/// in, which adds taking in one packet of the peer's toward the leg.
fn bench_speak(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("table_speak");
    group.measurement_time(Duration::from_secs(5));
    group.throughput(Throughput::Elements(1));
    const LEGS: usize = 1_000;
    for (name, codec, mixed) in [
        ("g711", Codec::Pcma, false),
        ("g711_mixed", Codec::Pcma, true),
        ("opus", Codec::Opus, false),
        ("opus_mixed", Codec::Opus, true),
    ] {
        let (payload_type, clock) = if codec == Codec::Opus {
            (111, 48_000)
        } else {
            (8, 8_000)
        };
        let (mut table, sources, packets) = setup(LEGS, Mode::Voice(codec));
        for slot in 0..LEGS {
            table.set_clock_rate(slot, clock);
            table.set_listen(
                slot,
                Tap::Stage(
                    Listen {
                        codec,
                        payload_type,
                        send_payload_type: payload_type,
                    },
                    0,
                    Box::new(Hums(0)),
                )
                .prepare(),
            );
        }
        let mut buffer = [0u8; 2048];
        let (mut now, mut round) = (0u64, 0usize);
        group.bench_function(BenchmarkId::new(name, LEGS), |bencher| {
            bencher.iter(|| {
                // One 20 ms for one leg; all legs, then the next 20 ms.
                let slot = round % LEGS;
                if slot == 0 {
                    now += 20;
                }
                if mixed {
                    // The peer's packet toward this leg, of any round.
                    let peer = slot ^ 1;
                    let packet = &packets[peer][1 + (round / LEGS) % ROUNDS];
                    buffer[..packet.len()].copy_from_slice(packet);
                    // Its sequence number runs on, so it is never late.
                    let sequence = (100 + round / LEGS) as u16;
                    buffer[2..4].copy_from_slice(&sequence.to_be_bytes());
                    black_box(table.process(
                        peer,
                        sources[peer],
                        &mut buffer,
                        packet.len(),
                        now,
                        0,
                        &mut Vec::new(),
                    ));
                }
                black_box(table.speak(slot, &mut buffer, now, 0));
                round += 1;
            });
        });
    }
    group.finish();
}

fn main() {
    let mut criterion = Criterion::default().configure_from_args();
    bench(&mut criterion);
    bench_speak(&mut criterion);
    criterion.final_summary();
}
