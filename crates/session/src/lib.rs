//! The session layer of telesto: it joins legs to relay media, for the
//! first real call.
//!
//! - `stream`: the neutral stream description and end causes, which SIP and
//!   MoQT legs share (the leg contract).
//! - `sip`: offer and answer for a SIP leg, turning SDP into neutral
//!   descriptions and back. SDP exists only here.
//! - `call`: one call in relay mode, with a list of legs, each with a list of
//!   streams. It does no I/O and returns actions, like the dialog layer.
//! - `Media`: what a call needs from the media side. The relay implements it;
//!   tests use a fake.
//!
//! **IPv6**: each leg's media addresses are of the family its remote
//! side uses, so an IPv4 device and an IPv6 peer meet in the relay. All
//! streams of one leg share one family, as SIP writes one `c=` line.
//!
//! The SIP driver that joins dialogs and transactions to `SipMedia` and
//! `Call` sits above this crate.

#![forbid(unsafe_code)]

pub mod call;
pub mod sip;
pub mod stream;

pub use call::{Action, Call, CallState, Command, Event, LegId, LegState, Role};
pub use sip::{cause_of_status, status_of_cause, Reoffer, SipMedia};
pub use stream::{Cause, Codec, Description, Direction, Format, Kind, Srtp, Stream};

pub use media_relay::Family;
use media_relay::{Relay, RelayError};
use srtp::{MasterKey, Suite};
use std::net::SocketAddr;

/// A relay endpoint: its ID and the local address for the description.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub id: u64,
    pub address: SocketAddr,
}

pub use media_relay::Wishes;

/// What an endpoint's transcode stage does: the codec and number of the
/// audio that arrives, those it leaves with toward the peer, what the
/// peer wishes of our encoder, and the number of telephone events on the
/// way in, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transcoding {
    pub from: Codec,
    pub from_number: u8,
    pub to: Codec,
    pub to_number: u8,
    pub event_number: Option<u8>,
    pub wishes: Wishes,
}

pub use media_relay::{Report, Stage, MOST_STAGES};

/// The audio of an endpoint's tap: the codec, the number the audio
/// arrives with, and the number the endpoint's remote side takes it
/// with, for what a stage sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listening {
    pub codec: Codec,
    pub number: u8,
    pub send_number: u8,
}

/// What to do with an endpoint's listening tap. A tap
/// has up to `MOST_STAGES` stages, each known by a number.
pub enum Tap {
    /// This stage, under this number, hears this audio; one of the same
    /// number is replaced.
    Stage(Listening, u32, Box<dyn Stage>),
    /// The stages in place hear this audio from now on; nothing where
    /// there are none.
    Follow(Listening),
    /// The stage of this number hears no more.
    Remove(u32),
    /// A word for the stage of this number (`Stage::tell`).
    Tell(u32, Box<[u8]>),
}

/// Why the media side refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaError {
    /// No ports, or the core's queue is full.
    Overload,
    /// No media address of the family the remote side uses.
    NoFamily,
    Internal,
}

/// What a call needs from the media side. Every call is quick and never
/// waits: the relay queues commands to its workers.
pub trait Media {
    /// The media core for a new call.
    fn pick_core(&mut self) -> usize;
    /// A new endpoint on `core`, bound to a port on an address of `family`,
    /// the family the remote side uses.
    fn add(&mut self, core: usize, family: Family) -> Result<Endpoint, MediaError>;
    /// Maps numbers in packets from `endpoint` to those its peer expects.
    fn map_payload_types(&mut self, endpoint: u64, pairs: &[(u8, u8)]) -> Result<(), MediaError>;
    /// SRTP with the remote side's key (`inbound`) and ours (`outbound`).
    fn set_srtp(
        &mut self,
        endpoint: u64,
        keys: Option<(Suite, MasterKey, MasterKey)>,
    ) -> Result<(), MediaError>;
    fn set_clock_rate(&mut self, endpoint: u64, hertz: u32) -> Result<(), MediaError>;
    /// Whether we send RTCP toward the endpoint's remote side.
    fn set_rtcp(&mut self, endpoint: u64, enabled: bool) -> Result<(), MediaError>;
    /// The number the endpoint's remote side sends telephone events with,
    /// if it has them: its key presses are then reported by the media
    /// side. A media side that reports none does nothing.
    /// `pass` says whether those events go on to the endpoint's peer as
    /// they are; without, they end at the media side, for a peer that has
    /// none.
    fn set_events(
        &mut self,
        _endpoint: u64,
        _number: Option<u8>,
        _pass: bool,
    ) -> Result<(), MediaError> {
        Ok(())
    }
    /// Sends a key press toward the endpoint's remote side as telephone
    /// events, under its `number` for them: `event` is the key's DTMF
    /// event number. A media side that cannot does nothing.
    fn send_key(
        &mut self,
        _endpoint: u64,
        _number: u8,
        _event: u8,
        _held_ms: u32,
    ) -> Result<(), MediaError> {
        Ok(())
    }
    /// Sets or removes an endpoint's transcode stage: what arrives on it
    /// in one codec leaves toward its peer in another (`Transcoding`). A
    /// media side that cannot transcode refuses.
    fn set_transcode(
        &mut self,
        _endpoint: u64,
        stage: Option<Transcoding>,
    ) -> Result<(), MediaError> {
        match stage {
            Some(_) => Err(MediaError::Internal),
            None => Ok(()),
        }
    }
    /// Changes an endpoint's listening tap: the audio that arrives on it
    /// is decoded for the stages that hear it, whose reports the media
    /// side passes up with the stage's number, and passes as before.
    /// A media side that cannot listen refuses a new stage.
    fn set_listen(&mut self, _endpoint: u64, tap: Tap) -> Result<(), MediaError> {
        match tap {
            Tap::Stage(..) => Err(MediaError::Internal),
            Tap::Follow(_) | Tap::Remove(_) | Tap::Tell(..) => Ok(()),
        }
    }
    /// Joins two endpoints so each relays to the other.
    fn bridge(&mut self, a: u64, b: u64) -> Result<(), MediaError>;
    /// The endpoint's remote side is now another phone: the next valid
    /// packet is taken from wherever it comes, with no wait for the old
    /// source to fall silent. A media side with no latching does nothing.
    fn relatch(&mut self, _endpoint: u64) {}
    /// Removes an endpoint. It cannot fail in a way the call can act on.
    fn remove(&mut self, endpoint: u64);
    /// A new SDES master key from the operating system's random source.
    fn new_key(&mut self) -> Result<MasterKey, MediaError>;
}

/// A fresh SDES master key: 30 bytes from the operating system (RFC 4568
/// 6.1 asks for keys that cannot be guessed).
pub fn random_key() -> Result<MasterKey, MediaError> {
    let mut bytes = [0u8; 30];
    getrandom::getrandom(&mut bytes).map_err(|_| MediaError::Internal)?;
    Ok(MasterKey::from_bytes(&bytes))
}

fn media_error(error: RelayError) -> MediaError {
    match error {
        RelayError::Overloaded | RelayError::NoPorts => MediaError::Overload,
        RelayError::NoAddress => MediaError::NoFamily,
        _ => MediaError::Internal,
    }
}

/// The relay's name for a codec it can transcode.
fn relay_codec(codec: Codec) -> Result<media_relay::Codec, MediaError> {
    match codec {
        Codec::Pcmu => Ok(media_relay::Codec::Pcmu),
        Codec::Pcma => Ok(media_relay::Codec::Pcma),
        Codec::Opus => Ok(media_relay::Codec::Opus),
        Codec::G722 => Ok(media_relay::Codec::G722),
        _ => Err(MediaError::Internal),
    }
}

/// The relay as the media side, for a handle that has its methods: the
/// relay itself, by shared reference, so signaling cores can share one, and
/// `Quiet`, which wakes the relay's workers once per flush.
use media_relay::Quiet;

macro_rules! relay_media {
    ($handle:ty, $inherent:ident) => {
        impl Media for $handle {
            fn pick_core(&mut self) -> usize {
                Relay::pick_core($inherent::relay(self))
            }

            fn add(&mut self, core: usize, family: Family) -> Result<Endpoint, MediaError> {
                let leg = $inherent::add_leg(self, core, family).map_err(media_error)?;
                Ok(Endpoint {
                    id: leg.id,
                    address: leg.address,
                })
            }

            fn map_payload_types(
                &mut self,
                endpoint: u64,
                pairs: &[(u8, u8)],
            ) -> Result<(), MediaError> {
                $inherent::map_payload_types(self, endpoint, pairs).map_err(media_error)
            }

            fn set_srtp(
                &mut self,
                endpoint: u64,
                keys: Option<(Suite, MasterKey, MasterKey)>,
            ) -> Result<(), MediaError> {
                $inherent::set_srtp(self, endpoint, keys).map_err(media_error)
            }

            fn set_clock_rate(&mut self, endpoint: u64, hertz: u32) -> Result<(), MediaError> {
                $inherent::set_clock_rate(self, endpoint, hertz).map_err(media_error)
            }

            fn set_rtcp(&mut self, endpoint: u64, enabled: bool) -> Result<(), MediaError> {
                $inherent::set_rtcp(self, endpoint, enabled).map_err(media_error)
            }

            fn set_events(
                &mut self,
                endpoint: u64,
                number: Option<u8>,
                pass: bool,
            ) -> Result<(), MediaError> {
                $inherent::set_event_payload_type(self, endpoint, number, pass).map_err(media_error)
            }

            fn send_key(
                &mut self,
                endpoint: u64,
                number: u8,
                event: u8,
                held_ms: u32,
            ) -> Result<(), MediaError> {
                $inherent::send_key(self, endpoint, number, event, held_ms).map_err(media_error)
            }

            fn bridge(&mut self, a: u64, b: u64) -> Result<(), MediaError> {
                $inherent::bridge(self, a, b).map_err(media_error)
            }
            fn set_transcode(
                &mut self,
                endpoint: u64,
                stage: Option<Transcoding>,
            ) -> Result<(), MediaError> {
                let stage = match stage {
                    Some(stage) => Some(media_relay::Transcode {
                        from: relay_codec(stage.from)?,
                        from_payload_type: stage.from_number,
                        to: relay_codec(stage.to)?,
                        to_payload_type: stage.to_number,
                        event_payload_type: stage.event_number,
                        to_wishes: stage.wishes,
                    }),
                    None => None,
                };
                $inherent::set_transcode(self, endpoint, stage).map_err(media_error)
            }

            fn set_listen(&mut self, endpoint: u64, tap: Tap) -> Result<(), MediaError> {
                let listen = |audio: Listening| {
                    Ok(media_relay::Listen {
                        codec: relay_codec(audio.codec)?,
                        payload_type: audio.number,
                        send_payload_type: audio.send_number,
                    })
                };
                let tap = match tap {
                    Tap::Stage(audio, number, stage) => {
                        media_relay::Tap::Stage(listen(audio)?, number, stage)
                    }
                    Tap::Follow(audio) => media_relay::Tap::Follow(listen(audio)?),
                    Tap::Remove(number) => media_relay::Tap::Remove(number),
                    Tap::Tell(number, word) => media_relay::Tap::Tell(number, word),
                };
                $inherent::set_listen(self, endpoint, tap).map_err(media_error)
            }

            fn relatch(&mut self, endpoint: u64) {
                // A full queue leaves the relay's own wait for silence.
                let _ = $inherent::forget_source(self, endpoint);
            }
            fn remove(&mut self, endpoint: u64) {
                // An unknown leg is already gone; a full queue leaves the leg
                // until its media timeout, which is the best the call can do.
                let _ = $inherent::remove_leg(self, endpoint);
            }

            fn new_key(&mut self) -> Result<MasterKey, MediaError> {
                random_key()
            }
        }
    };
}

relay_media!(&Relay, Relay);
relay_media!(Quiet<'_>, Quiet);
