//! Session timers, RFC 4028. They end a dialog whose BYE was lost, so a long
//! call cannot leak.
//!
//! The refresher sends a re-INVITE or UPDATE at half the interval. Either side
//! ends the session shortly before it expires, by the smaller of 32 seconds and
//! a third of the interval (RFC 4028 section 10). This layer also arms that end
//! for the refresher, so a refresh that never went out cannot leave the dialog
//! open forever.
//!
//! "uac" and "uas" in the `refresher` parameter name the client and server of
//! each refresh request, not the roles that created the dialog.

use sip_message::{HeaderId, Message, Writer};
use std::time::Duration;

/// RFC 4028 allows no session interval under 90 seconds.
pub const ABSOLUTE_MIN_SE: u32 = 90;

/// Session timer settings for one core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionTimers {
    /// The interval we ask for, in seconds. RFC 4028 recommends 1800.
    pub interval: u32,
    /// The shortest interval we accept, in seconds. At least 90.
    pub min_se: u32,
}

impl Default for SessionTimers {
    fn default() -> Self {
        Self {
            interval: 1800,
            min_se: ABSOLUTE_MIN_SE,
        }
    }
}

/// Which side of a refresh request sends the next refresh.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refresher {
    Uac,
    Uas,
}

/// What we answer a refresh request with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Terms {
    pub interval: u32,
    pub refresher: Refresher,
    /// Whether the 2xx carries `Require: timer`. Only when the UAC supports it.
    pub require: bool,
}

/// A dialog's running session timer. `epoch` changes on every refresh, so
/// timers from an earlier one are ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Running {
    pub interval: u32,
    pub we_refresh: bool,
    pub epoch: u32,
}

pub(crate) fn supports_timer(message: &Message<'_>) -> bool {
    message
        .header_values(HeaderId::Supported)
        .any(|tag| tag.eq_ignore_ascii_case(b"timer"))
}

/// The leading number of a header value such as `1800;refresher=uac`.
fn seconds(value: &[u8]) -> Option<u32> {
    let end = value
        .iter()
        .position(|&byte| byte == b';')
        .unwrap_or(value.len());
    std::str::from_utf8(&value[..end]).ok()?.trim().parse().ok()
}

/// The Session-Expires interval and refresher of a message.
pub(crate) fn session_expires(message: &Message<'_>) -> Option<(u32, Option<Refresher>)> {
    let header = message.header(HeaderId::SessionExpires)?;
    let interval = seconds(header.value)?;
    let refresher = match header.param(b"refresher") {
        Some(value) if value.eq_ignore_ascii_case(b"uac") => Some(Refresher::Uac),
        Some(value) if value.eq_ignore_ascii_case(b"uas") => Some(Refresher::Uas),
        _ => None,
    };
    Some((interval, refresher))
}

/// The Min-SE of a message, such as a 422 response.
pub fn min_se_of(message: &Message<'_>) -> Option<u32> {
    seconds(message.header(HeaderId::MinSe)?.value)
}

/// What a UAS answers a refresh request with (RFC 4028 section 9, Table 2).
/// `Err` carries our Min-SE, for a `422` answer.
pub(crate) fn negotiate_uas(config: &SessionTimers, request: &Message<'_>) -> Result<Terms, u32> {
    let supported = supports_timer(request);
    let their_min = min_se_of(request).unwrap_or(ABSOLUTE_MIN_SE);
    let Some((asked, refresher)) = session_expires(request) else {
        // No interval asked for. We may still ask for one in the 2xx. If the UAC
        // does not support timers, we refresh and send no Require.
        return Ok(Terms {
            interval: config.interval.max(their_min),
            refresher: if supported {
                Refresher::Uac
            } else {
                Refresher::Uas
            },
            require: supported,
        });
    };
    // Only a UAC that supports timers understands 422.
    if supported && asked < config.min_se {
        return Err(config.min_se);
    }
    // We may shorten the interval, but never below their Min-SE, and never
    // lengthen it.
    let interval = if asked > config.interval {
        config.interval.max(their_min).min(asked)
    } else {
        asked
    }
    .max(ABSOLUTE_MIN_SE);
    let refresher = match (supported, refresher) {
        (false, _) => Refresher::Uas,
        (true, Some(chosen)) => chosen,
        // The UAC left it to us. The side that asks refreshes, which puts the
        // work on the peer.
        (true, None) => Refresher::Uac,
    };
    Ok(Terms {
        interval,
        refresher,
        require: supported,
    })
}

pub(crate) fn write_answer(terms: &Terms, writer: &mut Writer) {
    let refresher = match terms.refresher {
        Refresher::Uac => "uac",
        Refresher::Uas => "uas",
    };
    let value = format!("{};refresher={refresher}", terms.interval);
    writer.header("Session-Expires", value.as_bytes());
    if terms.require {
        writer.header("Require", b"timer");
    }
}

/// Supported, Session-Expires and Min-SE for a refresh request we send.
pub(crate) fn write_offer(
    writer: &mut Writer,
    interval: u32,
    min_se: u32,
    refresher: Option<Refresher>,
) {
    writer.header("Supported", b"timer");
    let value = match refresher {
        Some(Refresher::Uac) => format!("{interval};refresher=uac"),
        Some(Refresher::Uas) => format!("{interval};refresher=uas"),
        None => interval.to_string(),
    };
    writer.header("Session-Expires", value.as_bytes());
    writer.header("Min-SE", min_se.to_string().as_bytes());
}

/// When the refresher refreshes: at half the interval.
pub(crate) fn refresh_after(interval: u32) -> Duration {
    Duration::from_millis(u64::from(interval) * 500)
}

/// When the session ends without a refresh: before expiry by the smaller of 32
/// seconds and a third of the interval.
pub(crate) fn expire_after(interval: u32) -> Duration {
    let interval = u64::from(interval) * 1000;
    Duration::from_millis(interval - (interval / 3).min(32_000))
}
