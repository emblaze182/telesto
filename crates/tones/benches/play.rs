//! What a tone costs on the media core: one 20 ms frame toward a leg,
//! of one frequency, of two, in a pause, and with its level falling; and
//! a frame of a tone sequence, as the module `tones` sends, beside it.
//! Reading a tone string, once when it is asked for, is measured too.
//!
//! Run with `cargo bench -p tones`.

use audio::Stage;
use criterion::{black_box, Criterion};
use tones::{tgml, Sender, Tone};

fn main() {
    let mut criterion = Criterion::default().configure_from_args();
    let mut group = criterion.benchmark_group("play");
    for (name, text) in [
        ("one_frequency", "%(10000,0,425)"),
        ("two_frequencies", "%(10000,0,440,480)"),
        ("in_a_pause", "%(10,10000,425)"),
        ("level_falling", ">=2;+=0.01;%(10000,0,440,480)"),
    ] {
        let mut tone = Tone::new(tgml::read(text).unwrap(), None);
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
    let ring = "v=-7;%(100,0,941.0,1477.0);v=-7;>=2;+=.1;%(1400,0,350,440)";
    group.bench_function("reading_a_tone_string", |bencher| {
        bencher.iter(|| black_box(tgml::read(black_box(ring))))
    });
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
