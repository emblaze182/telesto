//! The detector of tone sequences: what it hears on a clean line,
//! through holes that a network leaves, and where there is nothing to
//! hear.

use tones::{Detector, MOST_IN_SEQUENCE, MOST_TONES};

/// The set used here: ten digits and a tone for a digit said twice, as
/// the rig's test of tones through Opus uses.
const SET: [f32; 11] = [
    1981.0, 1124.0, 1197.0, 1275.0, 1358.0, 1446.0, 1540.0, 1640.0, 1747.0, 1860.0, 2110.0,
];

/// `tones` of the set one after the other, each `tone_ms` long, at 8 kHz,
/// with 300 ms of a quiet line before and after.
fn sequence(tones: &[usize], tone_ms: usize) -> Vec<i16> {
    let mut pcm = vec![0i16; 2_400];
    let mut phase = 0f32;
    for &tone in tones {
        for _ in 0..8 * tone_ms {
            phase += 2.0 * core::f32::consts::PI * SET[tone] / 8_000.0;
            pcm.push((8_000.0 * phase.sin()) as i16);
        }
    }
    pcm.resize(pcm.len() + 2_400, 0);
    // A little noise on the line.
    let mut seed = 3u32;
    for sample in &mut pcm {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *sample += ((seed >> 16) as i16) >> 10;
    }
    pcm
}

/// Runs audio through a detector in packets of 20 ms; `lost` says which
/// packets were made up. Returns every sequence heard.
fn hear(
    detector: &mut Detector,
    pcm: &[i16],
    lost: &dyn Fn(usize) -> bool,
) -> Vec<Vec<Option<u8>>> {
    pcm.chunks(160)
        .enumerate()
        .filter_map(|(number, packet)| detector.listen(packet, lost(number)))
        .map(|sequence| sequence.tones().to_vec())
        .collect()
}

fn some(tones: &[usize]) -> Vec<Option<u8>> {
    tones.iter().map(|&tone| Some(tone as u8)).collect()
}

#[test]
fn a_sequence_on_a_clean_line_is_heard() {
    let tones = [1, 2, 10, 4, 0];
    let mut detector = Detector::new(&SET, 100);
    let heard = hear(&mut detector, &sequence(&tones, 100), &|_| false);
    assert_eq!(heard, [some(&tones)]);
    // The next one, on the same detector.
    let tones = [9, 8, 7, 6, 5, 4, 3];
    let heard = hear(&mut detector, &sequence(&tones, 100), &|_| false);
    assert_eq!(heard, [some(&tones)]);
}

#[test]
fn holes_in_a_sequence_leave_it_the_same_sequence() {
    let tones = [3, 7, 1, 10, 5];
    let clean = sequence(&tones, 100);
    // The sequence fills packets 15 to 39. Each packet of it lost in
    // turn, made up as silence or as the sound before carried on, told
    // to the detector or not.
    for packet in 15..40 {
        for (carried_on, told) in [(false, true), (true, true), (false, false)] {
            let mut pcm = clean.clone();
            let (before, hole) = pcm.split_at_mut(160 * packet);
            if carried_on {
                hole[..160].copy_from_slice(&before[160 * (packet - 1)..]);
            } else {
                hole[..160].fill(0);
            }
            let mut detector = Detector::new(&SET, 100);
            let heard = hear(&mut detector, &pcm, &|number| told && number == packet);
            assert_eq!(
                heard,
                [some(&tones)],
                "packet {packet}, carried on {carried_on}, told {told}"
            );
        }
    }
    // Two packets lost together, 40 ms, anywhere in it.
    for packet in 15..39 {
        let mut pcm = clean.clone();
        pcm[160 * packet..160 * (packet + 2)].fill(0);
        let mut detector = Detector::new(&SET, 100);
        let heard = hear(&mut detector, &pcm, &|number| {
            number == packet || number == packet + 1
        });
        assert_eq!(heard, [some(&tones)], "packets {packet} and the next");
    }
}

#[test]
fn a_tone_lost_whole_is_said_to_be_missing() {
    let tones = [3, 7, 1, 4, 5];
    let mut pcm = sequence(&tones, 100);
    // The third tone is packets 25 to 29.
    pcm[160 * 25..160 * 30].fill(0);
    let mut detector = Detector::new(&SET, 100);
    let heard = hear(&mut detector, &pcm, &|number| (25..30).contains(&number));
    assert_eq!(heard, [vec![Some(3), Some(7), None, Some(4), Some(5)]]);
}

#[test]
fn what_is_no_sequence_is_not_heard() {
    let mut detector = Detector::new(&SET, 100);
    // Silence, noise at full scale, and a tone outside the set.
    let mut seed = 9u32;
    let noise: Vec<i16> = (0..16_000)
        .map(|_| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 16) as i16
        })
        .collect();
    let other: Vec<i16> = (0..16_000)
        .map(|n| {
            (8_000.0 * (2.0 * core::f32::consts::PI * 700.0 * n as f32 / 8_000.0).sin()) as i16
        })
        .collect();
    for pcm in [vec![0i16; 16_000], noise, other] {
        assert!(hear(&mut detector, &pcm, &|_| false).is_empty());
    }
    // A sequence too quiet to be one: 50 dB under the others.
    let quiet: Vec<i16> = sequence(&[1, 2, 3], 100).iter().map(|&s| s / 300).collect();
    assert!(hear(&mut detector, &quiet, &|_| false).is_empty());
}

#[test]
fn tones_of_another_length_are_heard_by_a_detector_told_so() {
    let tones = [2, 4, 6, 8, 0];
    let mut detector = Detector::new(&SET, 70);
    let heard = hear(&mut detector, &sequence(&tones, 70), &|_| false);
    assert_eq!(heard, [some(&tones)]);
}

/// A set may have 18 tones and a sequence 18: every tone of such a set,
/// once each, is heard in its place, and the same with a packet lost.
#[test]
fn a_set_of_eighteen_tones_is_heard_tone_for_tone() {
    assert_eq!((MOST_TONES, MOST_IN_SEQUENCE), (18, 18));
    let set: Vec<f32> = (0..18).map(|tone| 900.0 + 90.0 * tone as f32).collect();
    let order: Vec<usize> = (0..18).map(|place| (place * 7) % 18).collect();
    let mut pcm = vec![0i16; 2_400];
    let mut phase = 0f32;
    for &tone in &order {
        for _ in 0..800 {
            phase += 2.0 * core::f32::consts::PI * set[tone] / 8_000.0;
            pcm.push((8_000.0 * phase.sin()) as i16);
        }
    }
    pcm.resize(pcm.len() + 2_400, 0);
    let mut detector = Detector::new(&set, 100);
    assert_eq!(hear(&mut detector, &pcm, &|_| false), [some(&order)]);
    assert_eq!(
        hear(&mut detector, &pcm, &|packet| packet == 52),
        [some(&order)]
    );
    // The report a stage gives carries all eighteen.
    let mut reports = Vec::new();
    for packet in pcm.chunks(160) {
        reports.extend(audio::Stage::hear(&mut detector, packet, false));
    }
    let [report] = &reports[..] else {
        panic!("{reports:?}")
    };
    assert_eq!(
        tones::Sequence::from_report(report.bytes()).tones(),
        some(&order)
    );
}
