//! Zero-copy SIP message parser.
//!
//! The start line and routing headers are read at once. Every other header is
//! found by scanning when asked for, as most messages never ask. Parsed values
//! borrow from the input buffer, and nothing is allocated on the heap. Limits
//! are checked before work is done.
//!
//! `Writer` builds messages, with full header names.
//!
//! RFC checks that need more than one message, or a policy decision, belong to
//! higher layers. Examples are `Max-Forwards: 0` (483) and `Require` (420).

#![forbid(unsafe_code)]

mod build;
mod error;
mod header;
mod limits;
mod message;
mod parse;
mod text;

pub use build::{error_response, Writer};
pub use error::{ErrorKind, Framing, ParseError, Reply};
pub use header::HeaderId;
pub use limits::Limits;
pub use message::{CSeq, Header, Headers, Message, RPort, StartLine, Via};
pub use parse::{parse_datagram, parse_stream, StreamItem};
pub use text::{list_values, tag_of, uri_of, ListValues};
