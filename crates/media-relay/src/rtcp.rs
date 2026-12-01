//! RTCP for one leg, ended at the relay and sent anew (RFC 3550 section 6). No I/O and no clock: callers pass times in.
//!
//! - **Reception statistics** for the stream the leg's remote side sends:
//!   sequence tracking (appendix A.1, without probation, as latching and SRTP
//!   already validate the source), loss (A.3) and jitter from kernel arrival
//!   times (A.8, integer form).
//! - **Reports we send** toward the leg: an SR while we send toward it, else
//!   an RR, with at most one report block, and an SDES CNAME, as section 6.1
//!   requires of every compound packet. For relayed media the block's fraction
//!   lost and jitter cover the whole path.
//! - **Reports we receive** from the leg are read for the far side's view of
//!   the stream we send it, and for the LSR and DLSR of round-trip time. They
//!   are never forwarded.
//!
//! Only RTCP multiplexed on the RTP port (RFC 5761) is handled.

/// The deterministic report interval for unicast, RFC 3550 section 6.2. The
/// first report comes after half of it (6.3.1, "initial").
pub const REPORT_INTERVAL_MS: u64 = 5_000;

/// The packet types this module reads or writes.
const SR: u8 = 200;
const RR: u8 = 201;
const SDES: u8 = 202;
const CNAME: u8 = 1;

/// A.1: the largest forward jump still taken as the same stream, and the
/// furthest a packet may lag and still count as late rather than a restart.
const MAX_DROPOUT: u16 = 3000;
const MAX_MISORDER: u16 = 100;

/// Bytes of the reports `write_report` builds: SR (28) or RR (8), one report
/// block (24), and an SDES chunk with a 24-character CNAME (36).
pub const MAX_REPORT: usize = 28 + 24 + 36;

/// Reception statistics for one incoming stream (appendices A.1, A.3, A.8).
#[derive(Clone, Copy, Debug, Default)]
pub struct Reception {
    ssrc: u32,
    started: bool,
    base_seq: u32,
    max_seq: u16,
    /// Sequence number cycles, shifted left by 16 as in A.1.
    cycles: u32,
    /// A.1's `bad_seq`: the sequence that would confirm a restart; 0x10000
    /// for none.
    bad_seq: u32,
    received: u32,
    received_prior: u32,
    expected_prior: u32,
    /// The previous packet's relative transit time, in timestamp units.
    transit: u32,
    /// Interarrival jitter times 16, as in A.8's integer form.
    jitter: u32,
}

impl Reception {
    /// Records one packet. `arrival` is the arrival time in the stream's
    /// timestamp units. A new SSRC starts new statistics. Returns false for
    /// a packet that A.1 takes as a jump it does not yet trust.
    pub fn update(&mut self, ssrc: u32, sequence: u16, timestamp: u32, arrival: u32) -> bool {
        if !self.started || ssrc != self.ssrc {
            *self = Self {
                ssrc,
                started: true,
                ..Self::default()
            };
            self.init_seq(sequence);
            self.received = 1;
            self.transit = arrival.wrapping_sub(timestamp);
            return true;
        }
        let delta = sequence.wrapping_sub(self.max_seq);
        if delta < MAX_DROPOUT {
            if sequence < self.max_seq {
                self.cycles = self.cycles.wrapping_add(1 << 16);
            }
            self.max_seq = sequence;
        } else if delta <= u16::MAX - MAX_MISORDER + 1 {
            // A very large jump: a restart once the next packet follows it.
            if u32::from(sequence) == self.bad_seq {
                self.init_seq(sequence);
            } else {
                self.bad_seq = (u32::from(sequence) + 1) & 0xffff;
                return false;
            }
        }
        // Otherwise a duplicate or a late packet, which still counts as
        // received (section 6.4.1).
        self.received = self.received.wrapping_add(1);

        let transit = arrival.wrapping_sub(timestamp);
        let difference = (transit.wrapping_sub(self.transit) as i32).unsigned_abs();
        self.transit = transit;
        // J += (|D| - J) / 16, with J kept times 16 (A.8).
        self.jitter = self
            .jitter
            .wrapping_add(difference)
            .wrapping_sub((self.jitter + 8) >> 4);
        true
    }

    fn init_seq(&mut self, sequence: u16) {
        self.base_seq = u32::from(sequence);
        self.max_seq = sequence;
        self.bad_seq = 0x1_0000;
        self.cycles = 0;
        self.received = 0;
        self.received_prior = 0;
        self.expected_prior = 0;
    }

    pub fn ssrc(&self) -> Option<u32> {
        self.started.then_some(self.ssrc)
    }

    /// The jitter estimate in timestamp units (A.8).
    pub fn jitter(&self) -> u32 {
        self.jitter >> 4
    }

    pub fn extended_max(&self) -> u32 {
        self.cycles.wrapping_add(u32::from(self.max_seq))
    }

    /// Packets lost since the start, clamped to 24 bits (A.3). Negative with
    /// duplicates.
    pub fn cumulative_lost(&self) -> i32 {
        let expected = self
            .extended_max()
            .wrapping_sub(self.base_seq)
            .wrapping_add(1);
        let lost = i64::from(expected) - i64::from(self.received);
        lost.clamp(-0x80_0000, 0x7f_ffff) as i32
    }

    /// The fraction lost since the previous call, as an 8-bit fixed point
    /// fraction (A.3). Each report calls it once.
    pub fn take_fraction_lost(&mut self) -> u8 {
        let expected = self
            .extended_max()
            .wrapping_sub(self.base_seq)
            .wrapping_add(1);
        let expected_interval = expected.wrapping_sub(self.expected_prior);
        self.expected_prior = expected;
        let received_interval = self.received.wrapping_sub(self.received_prior);
        self.received_prior = self.received;
        let lost_interval = i64::from(expected_interval) - i64::from(received_interval);
        if expected_interval == 0 || lost_interval <= 0 {
            0
        } else {
            ((lost_interval << 8) / i64::from(expected_interval)).min(255) as u8
        }
    }
}

/// What the stream we send toward a leg counts, for the SR (section 6.4.1).
#[derive(Clone, Copy, Debug, Default)]
pub struct Sending {
    pub packets: u32,
    /// Payload octets, without headers or padding.
    pub octets: u32,
    /// The RTP timestamp of the newest packet sent, and its wall-clock time.
    pub last_timestamp: u32,
    pub last_sent_ns: u64,
}

/// What a leg's remote side last reported.
#[derive(Clone, Copy, Debug, Default)]
pub struct Heard {
    /// The middle 32 bits of the NTP time in its last SR, and when that SR
    /// arrived, for LSR and DLSR. Zero for none.
    pub lsr: u32,
    pub sr_arrival_ns: u64,
    /// Its report block about the stream we send it, if any yet.
    pub fraction_lost: u8,
    pub jitter: u32,
    pub reported: bool,
}

/// Why an incoming RTCP packet was not used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Fails the compound packet checks of appendix A.2.
    Malformed,
}

/// Reads a compound RTCP packet from a leg's remote side, after SRTCP if
/// any. Checks it as appendix A.2 asks: version 2, an SR or RR first, padding
/// only on the last packet, and lengths that add up to the whole. `our_ssrc`
/// is the SSRC of the stream we send toward the leg.
pub fn read(
    packet: &[u8],
    our_ssrc: u32,
    arrival_ns: u64,
    heard: &mut Heard,
) -> Result<(), Refused> {
    let mut offset = 0;
    let mut first = true;
    let mut found = Heard { ..*heard };
    while offset < packet.len() {
        let header = packet.get(offset..offset + 4).ok_or(Refused::Malformed)?;
        let version = header[0] >> 6;
        let padding = header[0] & 0x20 != 0;
        let count = usize::from(header[0] & 0x1f);
        let kind = header[1];
        let length = 4 * (usize::from(u16::from_be_bytes([header[2], header[3]])) + 1);
        let body = packet
            .get(offset..offset + length)
            .ok_or(Refused::Malformed)?;
        let last = offset + length == packet.len();
        if version != 2 || (padding && !last) || (first && kind != SR && kind != RR) {
            return Err(Refused::Malformed);
        }
        let blocks = match kind {
            SR if body.len() >= 28 => {
                found.lsr = (read_u32(&body[8..]) << 16) | (read_u32(&body[12..]) >> 16);
                found.sr_arrival_ns = arrival_ns;
                &body[28..]
            }
            RR if body.len() >= 8 => &body[8..],
            SR | RR => return Err(Refused::Malformed),
            _ => &[][..],
        };
        if blocks.len() < 24 * count && (kind == SR || kind == RR) {
            return Err(Refused::Malformed);
        }
        for block in blocks.chunks_exact(24).take(count) {
            if read_u32(block) == our_ssrc {
                found.fraction_lost = block[4];
                found.jitter = read_u32(&block[12..]);
                found.reported = true;
            }
        }
        offset += length;
        first = false;
    }
    if first {
        return Err(Refused::Malformed);
    }
    *heard = found;
    Ok(())
}

/// Loss over two hops in a row, as 8-bit fractions: 1 - (1 - a)(1 - b).
pub fn combine_loss(a: u8, b: u8) -> u8 {
    let (a, b) = (u32::from(a), u32::from(b));
    (a + b - a * b / 256).min(255) as u8
}

/// What goes into one report toward a leg.
pub struct Report<'a> {
    /// The SSRC of the stream we send toward the leg; our SSRC in its RTCP.
    pub ssrc: u32,
    pub cname: &'a [u8],
    /// Sender information, while we send toward the leg: NTP time now and the
    /// RTP timestamp that matches it.
    pub sender: Option<(u64, u32, Sending)>,
    /// The report block about the stream the leg sends us.
    pub block: Option<Block>,
}

/// One report block (section 6.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block {
    pub ssrc: u32,
    pub fraction_lost: u8,
    pub cumulative_lost: i32,
    pub extended_max: u32,
    pub jitter: u32,
    pub lsr: u32,
    pub dlsr: u32,
}

/// Writes a compound packet, SR or RR then SDES CNAME, into `out` and returns
/// its length. `out` needs `MAX_REPORT` bytes; the CNAME must be 1 to 24
/// bytes.
pub fn write_report(report: &Report, out: &mut [u8]) -> usize {
    let count = u8::from(report.block.is_some());
    let mut at = 0;
    let mut put = |out: &mut [u8], bytes: &[u8]| {
        out[at..at + bytes.len()].copy_from_slice(bytes);
        at += bytes.len();
    };
    let words = |bytes: usize| ((bytes / 4 - 1) as u16).to_be_bytes();
    let report_length = if report.sender.is_some() { 28 } else { 8 } + 24 * usize::from(count);
    let kind = if report.sender.is_some() { SR } else { RR };
    put(out, &[0x80 | count, kind]);
    put(out, &words(report_length));
    put(out, &report.ssrc.to_be_bytes());
    if let Some((ntp, rtp_timestamp, sending)) = report.sender {
        put(out, &ntp.to_be_bytes());
        put(out, &rtp_timestamp.to_be_bytes());
        put(out, &sending.packets.to_be_bytes());
        put(out, &sending.octets.to_be_bytes());
    }
    if let Some(block) = report.block {
        put(out, &block.ssrc.to_be_bytes());
        let lost = (block.cumulative_lost as u32) & 0xff_ffff;
        put(
            out,
            &((u32::from(block.fraction_lost) << 24) | lost).to_be_bytes(),
        );
        put(out, &block.extended_max.to_be_bytes());
        put(out, &block.jitter.to_be_bytes());
        put(out, &block.lsr.to_be_bytes());
        put(out, &block.dlsr.to_be_bytes());
    }
    // SDES with one chunk: SSRC, the CNAME item, then a null item that ends
    // the chunk and pads it to a 32-bit boundary (section 6.5).
    let cname = &report.cname[..report.cname.len().min(24)];
    let chunk = 4 + 2 + cname.len();
    let padded = (chunk + 4) & !3;
    put(out, &[0x81, SDES]);
    put(out, &words(4 + padded));
    put(out, &report.ssrc.to_be_bytes());
    put(out, &[CNAME, cname.len() as u8]);
    put(out, cname);
    put(out, &[0u8; 4][..padded - chunk]);
    at
}

/// Wall-clock nanoseconds since the Unix epoch as a 64-bit NTP timestamp.
pub fn ntp(unix_ns: u64) -> u64 {
    const UNIX_TO_NTP_SECONDS: u64 = 2_208_988_800;
    let seconds = unix_ns / 1_000_000_000 + UNIX_TO_NTP_SECONDS;
    let fraction = ((unix_ns % 1_000_000_000) << 32) / 1_000_000_000;
    (seconds << 32) | fraction
}

/// A duration in nanoseconds in units of 1/65536 s, as DLSR has it.
pub fn dlsr(nanoseconds: u64) -> u32 {
    ((u128::from(nanoseconds) << 16) / 1_000_000_000).min(u128::from(u32::MAX)) as u32
}

/// A wall-clock time in a stream's timestamp units, wrapping as RTP does.
pub fn to_units(unix_ns: u64, clock_rate: u32) -> u32 {
    (u128::from(unix_ns) * u128::from(clock_rate) / 1_000_000_000) as u32
}

fn read_u32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 20 ms packets at 48 kHz, arriving exactly on time.
    fn steady(reception: &mut Reception, sequences: impl Iterator<Item = u16>) {
        for sequence in sequences {
            let timestamp = u32::from(sequence) * 960;
            reception.update(7, sequence, timestamp, timestamp.wrapping_add(5_000));
        }
    }

    #[test]
    fn counts_loss_across_a_wrap() {
        let mut reception = Reception::default();
        // 65530 to 65535, then 0 to 9 with 3 and 4 lost.
        steady(&mut reception, 65530..=65535);
        steady(&mut reception, (0..10).filter(|s| *s != 3 && *s != 4));
        assert_eq!(reception.extended_max(), 0x1_0009);
        assert_eq!(reception.cumulative_lost(), 2);
        // 16 expected, 14 received: 2/16 of 256.
        assert_eq!(reception.take_fraction_lost(), 32);
        assert_eq!(reception.take_fraction_lost(), 0);
        assert_eq!(reception.jitter(), 0);
    }

    #[test]
    fn late_and_duplicate_packets_count_as_received() {
        let mut reception = Reception::default();
        steady(&mut reception, [1, 2, 4, 3, 4].into_iter());
        assert_eq!(reception.extended_max(), 4);
        // Four expected, five received: negative loss, as section 6.4.1 says.
        assert_eq!(reception.cumulative_lost(), -1);
        assert_eq!(reception.take_fraction_lost(), 0);
    }

    #[test]
    fn a_restart_is_trusted_only_after_two_packets_in_sequence() {
        let mut reception = Reception::default();
        steady(&mut reception, 100..110);
        assert!(!reception.update(7, 40_000, 0, 0));
        assert_eq!(reception.extended_max(), 109);
        assert!(reception.update(7, 40_001, 960, 960));
        assert_eq!(reception.extended_max(), 40_001);
        assert_eq!(reception.cumulative_lost(), 0);
    }

    #[test]
    fn a_new_ssrc_starts_new_statistics() {
        let mut reception = Reception::default();
        steady(&mut reception, [1, 5].into_iter());
        assert_eq!(reception.cumulative_lost(), 3);
        reception.update(8, 900, 0, 0);
        assert_eq!(reception.ssrc(), Some(8));
        assert_eq!(reception.cumulative_lost(), 0);
    }

    #[test]
    fn jitter_follows_a_8() {
        let mut reception = Reception::default();
        // Every other packet arrives 160 units (3.3 ms at 48 kHz) late, so
        // |D| is 160 for every packet after the first.
        for sequence in 0..400u16 {
            let timestamp = u32::from(sequence) * 960;
            let late = if sequence % 2 == 1 { 160 } else { 0 };
            reception.update(7, sequence, timestamp, timestamp + late);
        }
        // J converges to the mean |D|.
        assert!(
            (155..=160).contains(&reception.jitter()),
            "{}",
            reception.jitter()
        );
    }

    #[test]
    fn combined_loss_is_one_minus_both_kept() {
        assert_eq!(combine_loss(0, 0), 0);
        assert_eq!(combine_loss(0, 64), 64);
        // 25% then 25%: 1 - 0.75 * 0.75 = 43.75%, 112/256.
        assert_eq!(combine_loss(64, 64), 112);
        assert_eq!(combine_loss(255, 255), 255);
    }

    #[test]
    fn ntp_and_dlsr_follow_section_4_and_6_4_1() {
        // The Unix epoch is NTP second 2,208,988,800; half a second is 2^31.
        assert_eq!(ntp(500_000_000), (2_208_988_800u64 << 32) | 0x8000_0000);
        // RFC 3550 figure 2: 5.250 s is 0x0005:4000.
        assert_eq!(dlsr(5_250_000_000), 0x0005_4000);
        assert_eq!(to_units(1_000_000_000, 48_000), 48_000);
    }

    fn sample_report(sender: bool) -> Vec<u8> {
        let report = Report {
            ssrc: 0xaaaa_0000,
            cname: b"0123456789abcdef01234567",
            sender: sender.then_some((
                0x1122_3344_5566_7788,
                0x0102_0304,
                Sending {
                    packets: 10,
                    octets: 800,
                    ..Sending::default()
                },
            )),
            block: Some(Block {
                ssrc: 0x1111,
                fraction_lost: 32,
                cumulative_lost: -1,
                extended_max: 0x1_0009,
                jitter: 77,
                lsr: 0xb705_2000,
                dlsr: 0x0005_4000,
            }),
        };
        let mut out = [0u8; MAX_REPORT];
        let length = write_report(&report, &mut out);
        out[..length].to_vec()
    }

    #[test]
    fn reports_have_the_layout_of_section_6_4() {
        let sr = sample_report(true);
        assert_eq!(sr.len(), 28 + 24 + 36);
        assert_eq!(&sr[..4], &[0x81, 200, 0, 12]);
        assert_eq!(&sr[8..16], &0x1122_3344_5566_7788u64.to_be_bytes());
        assert_eq!(&sr[28..32], &0x1111u32.to_be_bytes());
        // Fraction 32, cumulative -1 in 24 bits.
        assert_eq!(&sr[32..36], &[32, 0xff, 0xff, 0xff]);
        // SDES: one chunk, length 8 words, CNAME of 24 bytes, then 2 bytes of
        // null padding.
        assert_eq!(&sr[52..56], &[0x81, 202, 0, 8]);
        assert_eq!(&sr[60..62], &[1, 24]);
        assert_eq!(&sr[86..88], &[0, 0]);

        let rr = sample_report(false);
        assert_eq!(rr.len(), 8 + 24 + 36);
        assert_eq!(&rr[..4], &[0x81, 201, 0, 7]);
    }

    #[test]
    fn our_reports_read_back() {
        let mut heard = Heard::default();
        read(&sample_report(true), 0x1111, 42, &mut heard).unwrap();
        assert!(heard.reported);
        assert_eq!(heard.fraction_lost, 32);
        assert_eq!(heard.jitter, 77);
        assert_eq!(heard.lsr, 0x3344_5566);
        assert_eq!(heard.sr_arrival_ns, 42);
    }

    #[test]
    fn blocks_about_other_streams_are_ignored() {
        let mut heard = Heard::default();
        read(&sample_report(false), 0x9999, 42, &mut heard).unwrap();
        assert!(!heard.reported);
        assert_eq!(heard.lsr, 0);
    }

    #[test]
    fn malformed_compounds_are_refused_and_change_nothing() {
        let good = sample_report(true);
        let mut heard = Heard::default();
        // SDES first.
        assert_eq!(
            read(&good[52..], 0x1111, 1, &mut heard),
            Err(Refused::Malformed)
        );
        // Cut short.
        assert_eq!(
            read(&good[..60], 0x1111, 1, &mut heard),
            Err(Refused::Malformed)
        );
        // A trailing byte.
        let mut long = good.clone();
        long.push(0);
        assert_eq!(read(&long, 0x1111, 1, &mut heard), Err(Refused::Malformed));
        // Version 1.
        let mut old = good.clone();
        old[0] = 0x41;
        assert_eq!(read(&old, 0x1111, 1, &mut heard), Err(Refused::Malformed));
        // Padding on the first of two packets.
        let mut padded = good.clone();
        padded[0] |= 0x20;
        assert_eq!(
            read(&padded, 0x1111, 1, &mut heard),
            Err(Refused::Malformed)
        );
        // A report count larger than the packet holds.
        let mut counted = good;
        counted[0] = 0x82;
        assert_eq!(
            read(&counted, 0x1111, 1, &mut heard),
            Err(Refused::Malformed)
        );
        assert!(!heard.reported);
        // Empty.
        assert_eq!(read(&[], 0x1111, 1, &mut heard), Err(Refused::Malformed));
    }

    #[test]
    fn any_bytes_are_read_without_panic() {
        // Random packets, and real reports with random bytes overwritten, so
        // most get past the first checks.
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let good = sample_report(true);
        for round in 0..300_000 {
            let mut packet = if round % 2 == 0 {
                let length = (next() % 200) as usize;
                (0..length).map(|_| next() as u8).collect::<Vec<u8>>()
            } else {
                let mut packet = good.clone();
                packet.truncate((next() % (good.len() as u64 + 1)) as usize);
                for _ in 0..(next() % 4) {
                    if !packet.is_empty() {
                        let at = (next() as usize) % packet.len();
                        packet[at] = next() as u8;
                    }
                }
                packet
            };
            if round % 3 == 0 && packet.len() > 1 {
                packet[0] = 0x80 | (packet[0] & 0x3f);
                packet[1] = 200 + (next() % 5) as u8;
            }
            let mut heard = Heard::default();
            let _ = read(&packet, 0x1111, 1, &mut heard);
        }
    }
}
