//! SRTP and SRTCP (RFC 3711) for telesto, with SDES keys (RFC 4568).
//!
//! - **Suites:** `AES_CM_128_HMAC_SHA1_80` and `AES_CM_128_HMAC_SHA1_32`.
//!   SRTCP uses an 80-bit tag with both (RFC 4568 section 6.2).
//! - **Our code is the packet handling only:** key derivation, the IV, the
//!   rollover counter, replay windows and tag placement. AES and HMAC come
//!   from an audited library behind [`Backend`].
//! - **No allocation and no I/O.** Packets are protected and checked in place.
//! - **One SSRC per direction,** as the relay sends one stream toward each leg.
//!   A [`Sender`] refuses a second SSRC, so an IV can never repeat. A
//!   [`Receiver`] takes a new SSRC once a packet from it authenticates, and
//!   keeps a replay window for each of the last [`STREAMS`] SSRCs, so a peer
//!   that switches back and forth keeps its replay protection.
//! - **Key lifetime** (RFC 4568 6.1): `set_lifetime` limits a key to a number
//!   of SRTP and of SRTCP packets.
//! - **Not supported:** MKI and a key derivation rate other than zero. The SDP
//!   layer must refuse them.

#![forbid(unsafe_code)]

pub mod backend;

pub use backend::{Backend, RustCrypto};

/// The crypto library in use: RustCrypto.
pub type DefaultBackend = RustCrypto;

/// An SDES crypto suite (RFC 4568 section 6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    AesCm128HmacSha1_80,
    AesCm128HmacSha1_32,
}

impl Suite {
    /// The name in an SDP `a=crypto` line.
    pub fn name(self) -> &'static str {
        match self {
            Suite::AesCm128HmacSha1_80 => "AES_CM_128_HMAC_SHA1_80",
            Suite::AesCm128HmacSha1_32 => "AES_CM_128_HMAC_SHA1_32",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "AES_CM_128_HMAC_SHA1_80" => Some(Suite::AesCm128HmacSha1_80),
            "AES_CM_128_HMAC_SHA1_32" => Some(Suite::AesCm128HmacSha1_32),
            _ => None,
        }
    }

    /// Bytes of authentication tag on each SRTP packet.
    pub fn rtp_tag(self) -> usize {
        match self {
            Suite::AesCm128HmacSha1_80 => 10,
            Suite::AesCm128HmacSha1_32 => 4,
        }
    }
}

/// Bytes of authentication tag on each SRTCP packet, for both suites.
pub const RTCP_TAG: usize = 10;
/// Bytes SRTCP adds: the E flag with the SRTCP index, and the tag.
pub const RTCP_OVERHEAD: usize = 4 + RTCP_TAG;
/// The most bytes protection adds to any packet. Buffers need this much room.
pub const MAX_OVERHEAD: usize = RTCP_OVERHEAD;

/// The master key and salt from one SDES `inline:` value, 30 bytes in all.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MasterKey {
    pub key: [u8; 16],
    pub salt: [u8; 14],
}

impl MasterKey {
    /// From the 30 bytes of a decoded `inline:` key: key first, then salt.
    pub fn from_bytes(bytes: &[u8; 30]) -> Self {
        let mut key = [0u8; 16];
        let mut salt = [0u8; 14];
        key.copy_from_slice(&bytes[..16]);
        salt.copy_from_slice(&bytes[16..]);
        Self { key, salt }
    }
}

impl std::fmt::Debug for MasterKey {
    /// Never prints key material.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("MasterKey(..)")
    }
}

/// Why a packet was not protected or not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Shorter than its header and tag, or not version 2.
    Malformed,
    /// The tag does not match. The packet is dropped untouched.
    Authentication,
    /// Already received, or too far behind to tell.
    Replay,
    /// The buffer has no room for the tag and trailer.
    NoRoom,
    /// A sender saw a second SSRC. One sender serves one stream.
    OtherSsrc,
    /// The key's packet limit is reached (2^48 SRTP, 2^31 SRTCP). Rekey.
    Exhausted,
}

/// Session keys for one direction of RTP or RTCP (RFC 3711 section 4.3).
struct SessionKeys<B: Backend> {
    aes: B::Aes,
    mac: B::Mac,
    salt: [u8; 14],
}

/// Key derivation labels (RFC 3711 section 4.3.1).
const RTP_LABELS: u8 = 0;
const RTCP_LABELS: u8 = 3;

impl<B: Backend> SessionKeys<B> {
    /// Derives the session keys. `first_label` is 0 for SRTP and 3 for SRTCP.
    fn derive(master: &MasterKey, first_label: u8) -> Self {
        let (cipher_key, auth_key, salt) = derive_raw::<B>(master, first_label);
        Self {
            aes: B::aes(&cipher_key),
            mac: B::mac(&auth_key),
            salt,
        }
    }

    /// The counter block: salt * 2^16 XOR SSRC * 2^64 XOR index * 2^16
    /// (RFC 3711 section 4.1.1).
    fn iv(&self, ssrc: u32, index: u64) -> [u8; 16] {
        let mut iv = [0u8; 16];
        iv[..14].copy_from_slice(&self.salt);
        for (byte, value) in iv[4..8].iter_mut().zip(ssrc.to_be_bytes()) {
            *byte ^= value;
        }
        for (byte, value) in iv[8..].iter_mut().zip((index << 16).to_be_bytes()) {
            *byte ^= value;
        }
        iv
    }
}

/// The cipher key, auth key and salt for `first_label` and the two labels
/// after it, with a key derivation rate of zero.
fn derive_raw<B: Backend>(master: &MasterKey, first_label: u8) -> ([u8; 16], [u8; 20], [u8; 14]) {
    let prf = B::aes(&master.key);
    let block = |label: u8, out: &mut [u8]| {
        // x = master salt XOR (label || index DIV kdr); x * 2^16 is the first
        // counter block, and the keystream is the output.
        let mut iv = [0u8; 16];
        iv[..14].copy_from_slice(&master.salt);
        iv[7] ^= label;
        out.fill(0);
        B::ctr_xor(&prf, &iv, out);
    };
    let mut cipher_key = [0u8; 16];
    let mut auth_key = [0u8; 20];
    let mut salt = [0u8; 14];
    block(first_label, &mut cipher_key);
    block(first_label + 1, &mut auth_key);
    block(first_label + 2, &mut salt);
    (cipher_key, auth_key, salt)
}

/// Where the RTP payload starts, after CSRCs and any header extension.
fn rtp_header_length(packet: &[u8]) -> Result<usize, Error> {
    if packet.len() < 12 || packet[0] >> 6 != 2 {
        return Err(Error::Malformed);
    }
    let mut length = 12 + 4 * usize::from(packet[0] & 0x0f);
    if packet[0] & 0x10 != 0 {
        let words = packet.get(length + 2..length + 4).ok_or(Error::Malformed)?;
        length += 4 + 4 * usize::from(u16::from_be_bytes([words[0], words[1]]));
    }
    if length > packet.len() {
        return Err(Error::Malformed);
    }
    Ok(length)
}

fn read_u32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Compares tags without stopping at the first difference.
fn tags_equal(a: &[u8], b: &[u8]) -> bool {
    let difference = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(difference) == 0 && a.len() == b.len()
}

/// Splits a 48-bit index into rollover counter and sequence number.
fn split(index: u64) -> (u32, u16) {
    ((index >> 16) as u32, index as u16)
}

/// The rollover counter a sequence number belongs to, from the highest one
/// seen (RFC 3711 appendix A). `None` for a packet from before the stream's
/// first, which no valid sender produces.
fn estimate_roc(roc: u32, highest: u16, sequence: u16) -> Option<u32> {
    if highest < 0x8000 {
        if u32::from(sequence) > u32::from(highest) + 0x8000 {
            roc.checked_sub(1)
        } else {
            Some(roc)
        }
    } else if u32::from(highest) - 0x8000 > u32::from(sequence) {
        roc.checked_add(1)
    } else {
        Some(roc)
    }
}

/// Indexes already received, relative to the highest. RFC 3711 asks for at
/// least 64; 128 costs nothing more here.
#[derive(Clone, Copy, Debug, Default)]
struct ReplayWindow {
    highest: u64,
    /// Bit k set: index `highest - k` was received.
    seen: u128,
}

impl ReplayWindow {
    fn new(first: u64) -> Self {
        Self {
            highest: first,
            seen: 1,
        }
    }

    fn check(&self, index: u64) -> Result<(), Error> {
        if index > self.highest {
            return Ok(());
        }
        let behind = self.highest - index;
        if behind >= 128 || self.seen & (1 << behind) != 0 {
            return Err(Error::Replay);
        }
        Ok(())
    }

    /// Records an index that passed `check` and authenticated.
    fn accept(&mut self, index: u64) {
        if index > self.highest {
            let ahead = index - self.highest;
            self.seen = if ahead >= 128 { 0 } else { self.seen << ahead };
            self.seen |= 1;
            self.highest = index;
        } else {
            self.seen |= 1 << (self.highest - index);
        }
    }
}

/// How many SSRCs a [`Receiver`] keeps a replay window for under one key.
pub const STREAMS: usize = 4;

/// The replay windows of the last SSRCs a peer used under one key, as RFC
/// 3711 keeps a context per SSRC. With one window, an authenticated packet of
/// an earlier SSRC replaced it, and the window of the stream it replaced was
/// lost: when a peer switched SSRC under one key, as a transfer or music on
/// hold at the far end does, someone on the path could replay an old packet
/// of the other SSRC and then the recent packets of the current one.
///
/// The slots are kept with the SSRC used last in front, so the usual packet
/// finds its window in the first slot, as with one window, and the last slot
/// is the one used longest ago, which gives way to a new SSRC.
/// `repr(C)` with the count first: the count and the first slot share one
/// 64-byte cache line, so the usual packet reads no more memory than with
/// one window.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
struct Streams {
    count: usize,
    slots: [(u32, ReplayWindow); STREAMS],
}

impl Streams {
    fn position(&self, ssrc: u32) -> Option<usize> {
        self.slots[..self.count]
            .iter()
            .position(|(own, _)| *own == ssrc)
    }

    fn get(&self, ssrc: u32) -> Option<ReplayWindow> {
        self.position(ssrc).map(|slot| self.slots[slot].1)
    }

    /// Records an authenticated index, starting a window for a new SSRC, and
    /// moves the SSRC to the front.
    fn accept(&mut self, ssrc: u32, index: u64) {
        match self.position(ssrc) {
            Some(slot) => {
                self.slots[slot].1.accept(index);
                self.slots[..=slot].rotate_right(1);
            }
            None => {
                self.count = (self.count + 1).min(STREAMS);
                self.slots[..self.count].rotate_right(1);
                self.slots[0] = (ssrc, ReplayWindow::new(index));
            }
        }
    }
}

/// Protects the packets telesto sends toward one leg.
pub struct Sender<B: Backend> {
    suite: Suite,
    rtp: SessionKeys<B>,
    rtcp: SessionKeys<B>,
    /// SSRC and highest index sent, once a packet went out.
    stream: Option<(u32, u64)>,
    rtcp_index: u32,
    /// Packets the key may protect, each of SRTP and SRTCP (RFC 4568 6.1),
    /// and how many it has.
    lifetime: u64,
    rtp_count: u64,
    rtcp_count: u64,
}

impl<B: Backend> Sender<B> {
    pub fn new(suite: Suite, master: &MasterKey) -> Self {
        Self {
            suite,
            rtp: SessionKeys::derive(master, RTP_LABELS),
            rtcp: SessionKeys::derive(master, RTCP_LABELS),
            stream: None,
            rtcp_index: 0,
            lifetime: u64::MAX,
            rtp_count: 0,
            rtcp_count: 0,
        }
    }

    /// Limits the key to `packets` SRTP and `packets` SRTCP packets, as an
    /// SDES lifetime asks. Past it, protecting returns `Exhausted`.
    pub fn set_lifetime(&mut self, packets: u64) {
        self.lifetime = packets;
    }

    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// Encrypts and tags the RTP packet in `buffer[..length]` in place.
    /// Returns the new length, which is `length` plus the suite's tag.
    pub fn protect_rtp(&mut self, buffer: &mut [u8], length: usize) -> Result<usize, Error> {
        if self.rtp_count >= self.lifetime {
            return Err(Error::Exhausted);
        }
        let tag_length = self.suite.rtp_tag();
        if buffer.len() < length + tag_length {
            return Err(Error::NoRoom);
        }
        let header = rtp_header_length(&buffer[..length])?;
        let ssrc = read_u32(&buffer[8..12]);
        let sequence = u16::from_be_bytes([buffer[2], buffer[3]]);

        // The relay may pass reordering through, so the sender estimates the
        // rollover counter the same way a receiver does.
        let highest = match self.stream {
            None => u64::from(sequence),
            Some((own, highest)) if own == ssrc => highest,
            Some(_) => return Err(Error::OtherSsrc),
        };
        let (roc, highest_sequence) = split(highest);
        let packet_roc = estimate_roc(roc, highest_sequence, sequence).ok_or(Error::Exhausted)?;
        let index = (u64::from(packet_roc) << 16) | u64::from(sequence);
        if index >> 48 != 0 {
            return Err(Error::Exhausted);
        }
        self.stream = Some((ssrc, highest.max(index)));

        let iv = self.rtp.iv(ssrc, index);
        B::ctr_xor(&self.rtp.aes, &iv, &mut buffer[header..length]);
        let tag = B::hmac(
            &mut self.rtp.mac,
            &buffer[..length],
            &packet_roc.to_be_bytes(),
        );
        buffer[length..length + tag_length].copy_from_slice(&tag[..tag_length]);
        self.rtp_count += 1;
        Ok(length + tag_length)
    }

    /// Encrypts and tags the RTCP compound packet in `buffer[..length]` in
    /// place. Returns the new length, `length + RTCP_OVERHEAD`.
    pub fn protect_rtcp(&mut self, buffer: &mut [u8], length: usize) -> Result<usize, Error> {
        if buffer.len() < length + RTCP_OVERHEAD {
            return Err(Error::NoRoom);
        }
        if length < 8 || buffer[0] >> 6 != 2 {
            return Err(Error::Malformed);
        }
        if self.rtcp_index >= 0x7fff_ffff || self.rtcp_count >= self.lifetime {
            return Err(Error::Exhausted);
        }
        self.rtcp_index += 1;
        let index = self.rtcp_index;
        let ssrc = read_u32(&buffer[4..8]);

        let iv = self.rtcp.iv(ssrc, u64::from(index));
        B::ctr_xor(&self.rtcp.aes, &iv, &mut buffer[8..length]);
        // The E flag says the packet is encrypted.
        buffer[length..length + 4].copy_from_slice(&(0x8000_0000 | index).to_be_bytes());
        let tag = B::hmac(&mut self.rtcp.mac, &buffer[..length + 4], &[]);
        buffer[length + 4..length + RTCP_OVERHEAD].copy_from_slice(&tag[..RTCP_TAG]);
        self.rtcp_count += 1;
        Ok(length + RTCP_OVERHEAD)
    }
}

/// Checks and decrypts the packets one leg sends to telesto.
/// In `repr(C)` order, what every SRTP packet reads first and together, and
/// the SRTCP state, read a few times a second, last.
#[repr(C)]
pub struct Receiver<B: Backend> {
    /// Packets the key may be used for, each of SRTP and SRTCP, and how many
    /// it has accepted.
    lifetime: u64,
    rtp_count: u64,
    rtcp_count: u64,
    suite: Suite,
    /// Replay windows of the SRTP streams; each holds its highest index.
    streams: Streams,
    rtp: SessionKeys<B>,
    rtcp: SessionKeys<B>,
    /// Replay windows of the SRTCP streams.
    rtcp_streams: Streams,
}

impl<B: Backend> Receiver<B> {
    pub fn new(suite: Suite, master: &MasterKey) -> Self {
        Self {
            suite,
            rtp: SessionKeys::derive(master, RTP_LABELS),
            rtcp: SessionKeys::derive(master, RTCP_LABELS),
            streams: Streams::default(),
            rtcp_streams: Streams::default(),
            lifetime: u64::MAX,
            rtp_count: 0,
            rtcp_count: 0,
        }
    }

    /// Limits the key to `packets` SRTP and `packets` SRTCP packets, as an
    /// SDES lifetime asks. Past it, every packet is refused as `Exhausted`
    /// (RFC 4568 6.1).
    pub fn set_lifetime(&mut self, packets: u64) {
        self.lifetime = packets;
    }

    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// Checks and decrypts an SRTP packet in place. Returns the length of the
    /// RTP packet, without the tag. On any error the packet and the state are
    /// untouched: decryption and state changes happen only after the tag
    /// matched.
    pub fn unprotect_rtp(&mut self, packet: &mut [u8]) -> Result<usize, Error> {
        if self.rtp_count >= self.lifetime {
            return Err(Error::Exhausted);
        }
        let tag_length = self.suite.rtp_tag();
        let length = packet
            .len()
            .checked_sub(tag_length)
            .ok_or(Error::Malformed)?;
        let header = rtp_header_length(&packet[..length])?;
        let ssrc = read_u32(&packet[8..12]);
        let sequence = u16::from_be_bytes([packet[2], packet[3]]);

        // A new SSRC starts its own index, with a rollover counter of zero
        // (RFC 3711 section 3.3.1). It gets a window only once a packet
        // authenticates, so forged packets cannot push a window out.
        let current = self.streams.get(ssrc);
        let (roc, highest) = current.map_or((0, sequence), |window| split(window.highest));
        let packet_roc = estimate_roc(roc, highest, sequence).ok_or(Error::Replay)?;
        let index = (u64::from(packet_roc) << 16) | u64::from(sequence);
        if let Some(window) = &current {
            window.check(index)?;
        }

        let tag = B::hmac(
            &mut self.rtp.mac,
            &packet[..length],
            &packet_roc.to_be_bytes(),
        );
        if !tags_equal(&tag[..tag_length], &packet[length..]) {
            return Err(Error::Authentication);
        }

        let iv = self.rtp.iv(ssrc, index);
        B::ctr_xor(&self.rtp.aes, &iv, &mut packet[header..length]);

        self.streams.accept(ssrc, index);
        self.rtp_count += 1;
        Ok(length)
    }

    /// Checks and decrypts an SRTCP packet in place. Returns the length of the
    /// RTCP compound packet, without the index and tag.
    pub fn unprotect_rtcp(&mut self, packet: &mut [u8]) -> Result<usize, Error> {
        if self.rtcp_count >= self.lifetime {
            return Err(Error::Exhausted);
        }
        let length = packet
            .len()
            .checked_sub(RTCP_OVERHEAD)
            .ok_or(Error::Malformed)?;
        if length < 8 || packet[0] >> 6 != 2 {
            return Err(Error::Malformed);
        }
        let ssrc = read_u32(&packet[4..8]);
        let flagged = read_u32(&packet[length..length + 4]);
        let encrypted = flagged & 0x8000_0000 != 0;
        let index = u64::from(flagged & 0x7fff_ffff);

        if let Some(window) = self.rtcp_streams.get(ssrc) {
            window.check(index)?;
        }

        let tag = B::hmac(&mut self.rtcp.mac, &packet[..length + 4], &[]);
        if !tags_equal(&tag[..RTCP_TAG], &packet[length + 4..]) {
            return Err(Error::Authentication);
        }

        if encrypted {
            let iv = self.rtcp.iv(ssrc, index);
            B::ctr_xor(&self.rtcp.aes, &iv, &mut packet[8..length]);
        }

        self.rtcp_streams.accept(ssrc, index);
        self.rtcp_count += 1;
        Ok(length)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 3711 appendix B.3.
    fn key_derivation<B: Backend>() {
        let mut bytes = [0u8; 30];
        bytes[..16].copy_from_slice(&hex("E1F97A0D3E018BE0D64FA32C06DE4139"));
        bytes[16..].copy_from_slice(&hex("0EC675AD498AFEEBB6960B3AABE6"));
        let (cipher_key, auth_key, salt) = derive_raw::<B>(&MasterKey::from_bytes(&bytes), 0);
        assert_eq!(cipher_key.to_vec(), hex("C61E7A93744F39EE10734AFE3FF7A087"));
        assert_eq!(salt.to_vec(), hex("30CBBC08863D8C85D49DB34A9AE1"));
        assert_eq!(
            auth_key.to_vec(),
            hex("CEBE321F6FF7716B6FD4AB49AF256A156D38BAA4")
        );
    }

    #[test]
    fn key_derivation_rustcrypto() {
        key_derivation::<RustCrypto>();
    }

    #[test]
    fn roc_estimate_follows_appendix_a() {
        assert_eq!(estimate_roc(0, 100, 101), Some(0));
        assert_eq!(estimate_roc(0, 0xfff0, 0x0005), Some(1));
        assert_eq!(estimate_roc(1, 0x0005, 0xfff0), Some(0));
        assert_eq!(estimate_roc(0, 0x0005, 0xfff0), None);
        assert_eq!(estimate_roc(u32::MAX, 0xfff0, 0x0005), None);
    }

    #[test]
    fn replay_window_accepts_late_once() {
        let mut window = ReplayWindow::new(1000);
        assert_eq!(window.check(1000), Err(Error::Replay));
        assert!(window.check(999).is_ok());
        window.accept(999);
        assert_eq!(window.check(999), Err(Error::Replay));
        window.accept(1200);
        assert_eq!(window.check(1072), Err(Error::Replay), "128 behind");
        assert!(window.check(1073).is_ok());
        assert!(window.check(1201).is_ok());
    }
}
