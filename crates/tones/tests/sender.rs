//! The sender of tone sequences, and the stage that hears and sends
//! (`tones::Line`): what one sends, a detector hears.

use audio::Stage;
use tones::{Detector, Line, Sender, Sequence, PAUSE};

const SET: [f32; 11] = [
    1981.0, 1124.0, 1197.0, 1275.0, 1358.0, 1446.0, 1540.0, 1640.0, 1747.0, 1860.0, 2110.0,
];

/// Everything a sender has to send, in frames of 20 ms, with 300 ms of
/// quiet after.
fn all_of(sender: &mut Sender) -> Vec<i16> {
    let mut pcm = Vec::new();
    let mut frame = [0i16; 160];
    while sender.fill(&mut frame) {
        pcm.extend_from_slice(&frame);
    }
    pcm.resize(pcm.len() + 2_400, 0);
    pcm
}

fn heard(detector: &mut Detector, pcm: &[i16]) -> Vec<Vec<Option<u8>>> {
    pcm.chunks(160)
        .filter_map(|frame| detector.listen(frame, false))
        .map(|sequence| sequence.tones().to_vec())
        .collect()
}

fn some(tones: &[u8]) -> Vec<Option<u8>> {
    tones.iter().map(|&tone| Some(tone)).collect()
}

#[test]
fn what_is_sent_is_heard_as_it_was_told() {
    let mut sender = Sender::new(&SET, 100);
    let mut detector = Detector::new(&SET, 100);
    let mut silent = [0i16; 160];
    assert!(!sender.fill(&mut silent), "nothing was told yet");

    sender.queue(&[1, 2, 10, 4, 0]);
    let pcm = all_of(&mut sender);
    // Five tones of 100 ms in whole frames, and the quiet after.
    assert_eq!(pcm.len(), 4_000 + 2_400);
    assert!(pcm.iter().all(|sample| sample.abs() <= 8_000));
    assert_eq!(heard(&mut detector, &pcm), [some(&[1, 2, 10, 4, 0])]);

    // Told in two parts while it sends, it sends one sequence; a pause
    // as long as three tones makes two of it; what is no tone of the set
    // is left out.
    sender.queue(&[3, 3]);
    let mut pcm = vec![0i16; 160];
    assert!(sender.fill(&mut pcm));
    sender.queue(&[7, 200, PAUSE, PAUSE, PAUSE, 9, 8]);
    pcm.extend(all_of(&mut sender));
    assert_eq!(
        heard(&mut detector, &pcm),
        [some(&[3, 3, 7]), some(&[9, 8])]
    );
}

#[test]
fn tones_of_another_length_are_sent_in_that_length() {
    let mut sender = Sender::new(&SET, 70);
    let mut detector = Detector::new(&SET, 70);
    sender.queue(&[5, 6, 7, 8]);
    let pcm = all_of(&mut sender);
    // 280 ms of tones: 14 frames, and the quiet after.
    assert_eq!(pcm.len(), 14 * 160 + 2_400);
    assert_eq!(heard(&mut detector, &pcm), [some(&[5, 6, 7, 8])]);
}

#[test]
fn the_stage_sends_what_it_is_told_and_reports_what_it_hears() {
    let mut near = Line::new(&SET, 100);
    let mut far = Line::new(&SET, 100);
    assert!(near.speaks());
    let mut frame = [0i16; 160];
    assert!(!near.speak(&mut frame));
    near.tell(&[4, 7, 1, 10, 9]);
    let mut reports = Vec::new();
    for _ in 0..40 {
        if !near.speak(&mut frame) {
            frame = [0; 160];
        }
        reports.extend(far.hear(&frame, false));
    }
    let [report] = &reports[..] else {
        panic!("{reports:?}")
    };
    assert_eq!(
        Sequence::from_report(report.bytes()).tones(),
        some(&[4, 7, 1, 10, 9])
    );
}
