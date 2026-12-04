//! DNS for SIP, with no I/O: telesto's resolver sends the questions and
//! hands the answers in.
#![forbid(unsafe_code)]

pub mod cache;
pub mod locate;
pub mod wire;

pub use cache::{Cache, Found, Key, Limits, Look};
pub use locate::{locate, Can, Hop, Plan, Target, Transport};
pub use wire::{Data, Malformed, Message, Name, Naptr, Outcome, Record, Srv};
