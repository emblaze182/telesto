//! TGML, the notation of tones: what a tone string says, read into steps
//! a stage plays (`crate::Tone`). Statements are separated by `;` or a
//! line end, with spaces around them as nothing:
//!
//! - `%(on,off,hertz[,hertz...])`: a tone group, `on` milliseconds of
//!   the frequencies mixed, then `off` milliseconds of silence (0 for
//!   none).
//! - `v=DB`: the level of the groups after it, in dB relative to 0 dBm0,
//!   each frequency at it. `DEFAULT_LEVEL` until one is given.
//! - `>=MS` and `<=MS`: while a group plays, its level falls (`>=`) or
//!   rises (`<=`) every `MS` milliseconds by the step `+=DB`. Each group
//!   starts again at its level.
//! - `+=DB`: that step, 0 or more.
//! - `d=MS`: the longest time on of the groups after it.
//! - `l=N`: the next group, `N` times.
//! - `L=N`: all of it, `N` times.
//! - `w=MS`: a silent wait, there.
//! - `c=N` and `r=HZ`: read, and nothing: a stage sends one channel at
//!   the rate of the audio it hears, `HEARD_HERTZ`.
//!
//! A frequency is above 0 and under half that rate. DTMF digits are not
//! read here.

use audio::stage::HEARD_HERTZ;
use core::fmt;

/// The level of a frequency where a tone string gives none, in dB
/// relative to 0 dBm0.
pub const DEFAULT_LEVEL: f32 = -15.0;

/// The peak of a sine at 0 dBm0: 3.14 dB under full scale, as G.711
/// A-law has it (its μ-law differs by 0.03 dB).
pub const DBM0_PEAK: f32 = 22_827.0;

/// The longest tone string read: more than a tone needs, and a bound on
/// what one stage holds.
pub const MOST_BYTES: usize = 4_096;

/// A tone string, read.
#[derive(Clone, Debug, PartialEq)]
pub struct Tones {
    pub steps: Vec<Step>,
    /// How often the whole is played (`L=`).
    pub times: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Step {
    /// A tone group, `times` over (`l=`).
    Tone {
        on_ms: u32,
        off_ms: u32,
        hertz: Vec<f32>,
        level_db: f32,
        change: Option<Change>,
        times: u32,
    },
    /// A silent wait (`w=`).
    Wait { ms: u32 },
}

/// How the level of a group changes while it plays: by `step_db` every
/// `every_ms`, down where it is below 0.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Change {
    pub every_ms: u32,
    pub step_db: f32,
}

/// Why a tone string cannot be played, and where: the byte where the
/// statement that is wrong begins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wrong {
    pub at: usize,
    pub why: &'static str,
}

impl fmt::Display for Wrong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}, at character {}", self.why, self.at + 1)
    }
}

impl std::error::Error for Wrong {}

/// Reads a tone string.
pub fn read(text: &str) -> Result<Tones, Wrong> {
    let wrong = |at, why| Err(Wrong { at, why });
    if text.len() > MOST_BYTES {
        return wrong(MOST_BYTES, "a tone string is at most 4096 characters");
    }
    let mut tones = Tones {
        steps: Vec::new(),
        times: 1,
    };
    let mut level_db = DEFAULT_LEVEL;
    let mut most_on: Option<u32> = None;
    // The period and whether the level rises, and the step.
    let mut every: Option<(u32, bool)> = None;
    let mut step_db = 0.0f32;
    let mut next_times = 1;
    let mut start = 0;
    for statement in text.split([';', '\n']) {
        let at = start + (statement.len() - statement.trim_start().len());
        start += statement.len() + 1;
        let statement = statement.trim();
        if statement.is_empty() {
            continue;
        }
        if let Some(group) = statement.strip_prefix("%(") {
            let Some(fields) = group.strip_suffix(')') else {
                return wrong(at, "a tone group ends with )");
            };
            let mut fields = fields.split(',').map(str::trim);
            let on_ms = fields.next().and_then(|on| on.parse::<u32>().ok());
            let off_ms = fields.next().and_then(|off| off.parse::<u32>().ok());
            let (Some(on_ms), Some(off_ms)) = (on_ms, off_ms) else {
                return wrong(
                    at,
                    "a tone group is %(on,off,hertz...) in whole milliseconds",
                );
            };
            let hertz: Option<Vec<f32>> = fields
                .map(|hertz| {
                    hertz
                        .parse::<f32>()
                        .ok()
                        .filter(|hertz| *hertz > 0.0 && *hertz < HEARD_HERTZ as f32 / 2.0)
                })
                .collect();
            let hertz =
                match hertz {
                    Some(hertz) if !hertz.is_empty() => hertz,
                    _ => return wrong(
                        at,
                        "a tone group has one or more frequencies, each above 0 and under 4000 Hz",
                    ),
                };
            let change = match every {
                Some((every_ms, rises)) if step_db > 0.0 => Some(Change {
                    every_ms,
                    step_db: if rises { step_db } else { -step_db },
                }),
                _ => None,
            };
            tones.steps.push(Step::Tone {
                on_ms: most_on.map_or(on_ms, |most| on_ms.min(most)),
                off_ms,
                hertz,
                level_db,
                change,
                times: next_times,
            });
            next_times = 1;
            continue;
        }
        let Some((name, value)) = statement.split_once('=') else {
            return wrong(
                at,
                "not TGML: a tone group %(...) or a setting such as v=-10",
            );
        };
        let value = value.trim();
        let whole = || value.parse::<u32>().ok();
        let decimal = || value.parse::<f32>().ok().filter(|value| value.is_finite());
        match name.trim() {
            "v" => match decimal() {
                Some(db) => level_db = db,
                None => return wrong(at, "v= is a level in dB, as v=-10"),
            },
            "+" => match decimal().filter(|db| *db >= 0.0) {
                Some(db) => step_db = db,
                None => return wrong(at, "+= is a step in dB, 0 or more"),
            },
            ">" | "<" => match whole().filter(|&ms| ms > 0) {
                Some(ms) => every = Some((ms, name.trim() == "<")),
                None => return wrong(at, ">= and <= are a time in whole milliseconds, above 0"),
            },
            "d" => match whole() {
                Some(ms) => most_on = Some(ms),
                None => return wrong(at, "d= is a time in whole milliseconds"),
            },
            "w" => match whole() {
                Some(ms) => tones.steps.push(Step::Wait { ms }),
                None => return wrong(at, "w= is a time in whole milliseconds"),
            },
            "l" => match whole().filter(|&times| times > 0) {
                Some(times) => next_times = times,
                None => return wrong(at, "l= is how often the next group plays, 1 or more"),
            },
            "L" => match whole().filter(|&times| times > 0) {
                Some(times) => tones.times = times,
                None => return wrong(at, "L= is how often the whole plays, 1 or more"),
            },
            "c" | "r" => {
                if whole().is_none() {
                    return wrong(at, "c= and r= are whole numbers");
                }
            }
            _ => {
                return wrong(
                    at,
                    "not TGML: a tone group %(...) or a setting such as v=-10",
                )
            }
        }
    }
    let samples: u64 = tones
        .steps
        .iter()
        .map(|step| match step {
            Step::Tone { on_ms, off_ms, .. } => u64::from(*on_ms) + u64::from(*off_ms),
            Step::Wait { ms } => u64::from(*ms),
        })
        .sum();
    if !tones
        .steps
        .iter()
        .any(|step| matches!(step, Step::Tone { .. }))
    {
        return wrong(0, "no tone group");
    }
    if samples == 0 {
        return wrong(0, "the tone has no length");
    }
    Ok(tones)
}
