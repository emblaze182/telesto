//! A stage on a leg's linear audio: a detector, a
//! demodulator, a generator of tones, a modem. The media side decodes
//! what the leg sends and hands the audio to the stage, and sends what
//! the stage has to send toward the leg; what the stage makes of it is
//! its own. Whoever gave the stage reads its reports and tells it what
//! to do.
//!
//! A stage runs where the audio is, on a media core, once for each
//! packet of its stream. So it must be quick, must not block and must not
//! allocate as it hears. One that has more to do than fits there hands
//! the audio on to a thread of its own, by a queue of its own.

/// The rate of the audio a stage is given, in Hz.
pub const HEARD_HERTZ: u32 = 8_000;

/// The most bytes of one report.
pub const MOST_REPORT: usize = 48;

/// What a stage has to say about what it heard: a few bytes, whose
/// meaning is the stage's own. It is carried as it is to whoever gave the
/// stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    bytes: [u8; MOST_REPORT],
    length: u8,
}

impl Report {
    /// A report of `bytes`; what is beyond `MOST_REPORT` is left out.
    pub fn new(bytes: &[u8]) -> Self {
        let length = bytes.len().min(MOST_REPORT);
        let mut report = Self {
            bytes: [0; MOST_REPORT],
            length: length as u8,
        };
        report.bytes[..length].copy_from_slice(&bytes[..length]);
        report
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.length)]
    }
}

/// A stage on one leg's audio: it hears what the leg's remote side
/// sends, and may send audio of its own toward it.
pub trait Stage: Send {
    /// Takes in the stream's next audio: one channel at `HEARD_HERTZ`,
    /// of any length, in the order of its time. `concealed` says the
    /// audio was made up for time of which nothing arrived: a lost
    /// packet, or a pause the sender left unsent. Returns a report if
    /// the stage has one to give now.
    fn hear(&mut self, pcm: &[i16], concealed: bool) -> Option<Report>;

    /// Whether the stage may ever send audio. Asked once, before the
    /// stage is given to the media side, which then makes an encoder for
    /// it; a stage that only listens costs none.
    fn speaks(&self) -> bool {
        false
    }

    /// Fills `pcm` with the next audio toward the leg's remote side: one
    /// channel at `HEARD_HERTZ`, 20 ms. Returns whether it has audio to
    /// send now; where it has none, nothing of its is sent and `pcm` is
    /// not used. It is asked every 20 ms while it is on a leg, so a
    /// stage that begins to send does so within that time.
    fn speak(&mut self, _pcm: &mut [i16]) -> bool {
        false
    }

    /// Whether, while this stage sends on a leg that is in a bridge,
    /// what the other leg sends that way is left out. As given here it
    /// is not: the stage's audio is mixed into what passes. A stage that
    /// needs the line to itself, as a modem does, says so. Asked each
    /// time the stage has given audio.
    fn alone(&self) -> bool {
        false
    }

    /// Takes a word from whoever gave the stage: what to listen for now,
    /// what to send. Its meaning is the stage's own.
    fn tell(&mut self, _word: &[u8]) {}
}
