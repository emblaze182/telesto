//! What a tone costs on the media core: one 20 ms frame toward a leg,
//! of one frequency, of two, and in a pause of its cadence; and a frame
//! of a tone sequence, as the module `tones` sends, beside it.
//!
//! Run with `cargo bench -p tones`.

use audio::Stage;
use criterion::{black_box, Criterion};
use tones::{Sender, Tone};

fn main() {
    let mut criterion = Criterion::default().configure_from_args();
    let mut group = criterion.benchmark_group("play");
    for (name, hertz, cadence) in [
        ("one_frequency", &[425.0][..], &[][..]),
        ("two_frequencies", &[440.0, 480.0], &[]),
        ("in_a_pause", &[425.0], &[10, 10_000]),
    ] {
        let mut tone = Tone::new(hertz, cadence);
        // Past the 10 ms on, for the pause.
        tone.speak(&mut [0i16; 160]);
        group.bench_function(name, |bencher| {
            bencher.iter(|| {
                let mut pcm = [0i16; 160];
                tone.speak(black_box(&mut pcm));
                black_box(pcm)
            });
        });
    }
    let mut sender = Sender::new(&[1124.0], 200);
    group.bench_function("a_sequence", |bencher| {
        bencher.iter(|| {
            sender.queue(&[0]);
            let mut pcm = [0i16; 160];
            sender.fill(black_box(&mut pcm));
            black_box(pcm)
        });
    });
    group.finish();
    criterion.final_summary();
}
