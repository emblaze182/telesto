//! RTP header checks and rewriting (RFC 3550). Only the fixed header and its
//! length fields are read. The payload is never touched.

/// The parts of an RTP header the relay uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub marker: bool,
    pub payload_type: u8,
    pub sequence: u16,
    pub timestamp: u32,
    pub ssrc: u32,
}

/// Why a packet is not relayed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// Shorter than its own header says, or than 12 bytes.
    TooShort,
    /// Not RTP version 2.
    Version,
    /// Padding longer than the payload.
    Padding,
    /// RTCP multiplexed on the RTP port (RFC 5761). Not relayed yet: RTCP is to
    /// be ended and regenerated per leg.
    Rtcp,
}

/// Whether a packet on the RTP port is RTCP (RFC 5761 section 4). The second
/// byte stays in clear under SRTCP, so this works before any decryption.
pub fn is_rtcp(packet: &[u8]) -> bool {
    packet.len() >= 2 && (200..=204).contains(&packet[1])
}

/// Checks an RTP packet and reads its header.
pub fn parse(packet: &[u8]) -> Result<Header, Invalid> {
    if packet.len() < 12 {
        return Err(Invalid::TooShort);
    }
    let first = packet[0];
    if first >> 6 != 2 {
        return Err(Invalid::Version);
    }
    // RFC 5761 4: RTCP packet types 200 to 204 land on payload types 72 to 76
    // with the marker bit set, so the whole second byte is the RTCP type.
    if is_rtcp(packet) {
        return Err(Invalid::Rtcp);
    }
    let csrc_count = usize::from(first & 0x0f);
    let mut header_length = 12 + 4 * csrc_count;
    if first & 0x10 != 0 {
        // A header extension: 4 bytes, then its length in 32-bit words.
        let words = packet
            .get(header_length + 2..header_length + 4)
            .ok_or(Invalid::TooShort)?;
        header_length += 4 + 4 * usize::from(u16::from_be_bytes([words[0], words[1]]));
    }
    if header_length > packet.len() {
        return Err(Invalid::TooShort);
    }
    if first & 0x20 != 0 {
        let padding = usize::from(packet[packet.len() - 1]);
        if padding == 0 || header_length + padding > packet.len() {
            return Err(Invalid::Padding);
        }
    }
    Ok(Header {
        marker: packet[1] & 0x80 != 0,
        payload_type: packet[1] & 0x7f,
        sequence: u16::from_be_bytes([packet[2], packet[3]]),
        timestamp: u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]),
        ssrc: u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]),
    })
}

/// Payload octets in a packet that `parse` accepted: without the header,
/// CSRCs, header extension or padding.
pub fn payload_length(packet: &[u8]) -> usize {
    let mut header_length = 12 + 4 * usize::from(packet[0] & 0x0f);
    if packet[0] & 0x10 != 0 {
        header_length += 4 + 4 * usize::from(u16::from_be_bytes([
            packet[header_length + 2],
            packet[header_length + 3],
        ]));
    }
    let padding = if packet[0] & 0x20 != 0 {
        usize::from(packet[packet.len() - 1])
    } else {
        0
    };
    packet.len() - header_length - padding
}

/// Where the payload lies in a packet that `parse` accepted: after the
/// header, CSRCs and header extension, before any padding.
pub fn payload_range(packet: &[u8]) -> std::ops::Range<usize> {
    let end = if packet[0] & 0x20 != 0 {
        packet.len() - usize::from(packet[packet.len() - 1])
    } else {
        packet.len()
    };
    end - payload_length(packet)..end
}

/// Writes new header values into a packet that `parse` accepted.
pub fn rewrite(packet: &mut [u8], header: &Header) {
    packet[1] = (u8::from(header.marker) << 7) | (header.payload_type & 0x7f);
    packet[2..4].copy_from_slice(&header.sequence.to_be_bytes());
    packet[4..8].copy_from_slice(&header.timestamp.to_be_bytes());
    packet[8..12].copy_from_slice(&header.ssrc.to_be_bytes());
}
