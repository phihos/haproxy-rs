//! Packet headers (RFC 9000 17): splitting a datagram into its packets with
//! the checks of `quic_rx_pkt_parse()`, packet numbers, header protection.
//! [`Outgoing`] builds the packets we send.

mod build;
#[cfg(test)]
mod tests;

pub use build::{BuildError, Head, Outgoing, Seal, packet_number_length};

use hap_tls::quic::HeaderProtectionKey;

use crate::cid::{self, Cid};
use crate::{INITIAL_DATAGRAM_MIN, Side, Version, varint};

/// The bit of byte 0 which long headers have.
pub const LONG: u8 = 0x80;
/// The bit of byte 0 which every packet but Version Negotiation has.
pub const FIXED: u8 = 0x40;
pub const SPIN: u8 = 0x20;
pub const KEY_PHASE: u8 = 0x04;
/// The length of the AEAD tag.
pub const TAG: usize = 16;
/// The bytes of the header protection sample, four bytes after the start of the
/// packet number.
const SAMPLE: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketType {
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
    /// The short header packets.
    OneRtt,
}

impl PacketType {
    /// The two type bits of a long header (RFC 9369 3.2 moves them for
    /// version 2).
    fn from_bits(bits: u8, version: Version) -> Self {
        let v1 = [Self::Initial, Self::ZeroRtt, Self::Handshake, Self::Retry];
        let v2 = [Self::Retry, Self::Initial, Self::ZeroRtt, Self::Handshake];
        let table = if version == Version::V2 { v2 } else { v1 };
        table
            .get(usize::from(bits & 3))
            .copied()
            .unwrap_or(Self::Initial)
    }

    pub(crate) fn bits(self, version: Version) -> u8 {
        let v1 = match self {
            Self::Initial | Self::OneRtt => 0,
            Self::ZeroRtt => 1,
            Self::Handshake => 2,
            Self::Retry => 3,
        };
        if version == Version::V2 {
            (v1 + 1) & 3
        } else {
            v1
        }
    }
}

/// The Destination Connection ID by which a datagram finds its connection,
/// `None` for one which C does not look at (`quic_get_dgram_dcid()`).
pub fn datagram_dcid(datagram: &[u8]) -> Option<Cid> {
    let first = *datagram.first()?;
    if first & FIXED == 0 {
        return None;
    }
    let (skip, length, shortest) = if first & LONG != 0 {
        (6, usize::from(*datagram.get(5)?), 7)
    } else {
        (1, cid::LENGTH, 1 + cid::LENGTH + TAG)
    };
    if datagram.len() < shortest || length > cid::MAX_LENGTH {
        return None;
    }
    let rest = datagram.get(skip..)?;
    if rest.len() <= length {
        return None;
    }
    Cid::new(rest.get(..length)?)
}

/// What decides about a packet besides its bytes.
#[derive(Clone, Copy, Debug)]
pub struct Receiver {
    /// Our side.
    pub side: Side,
    /// A frontend whose bind line has `allow-0rtt`.
    pub early_data: bool,
}

/// A packet which may be for us, its header still protected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header<'a> {
    pub packet_type: PacketType,
    /// The version of a long header.
    pub version: Option<Version>,
    pub dcid: Cid,
    /// Empty for short headers.
    pub scid: Cid,
    /// The token of an Initial packet; for a Retry packet all that follows the
    /// connection IDs, see [`crate::stateless::retry_token`].
    pub token: &'a [u8],
    /// Where the packet number starts.
    pub pn_offset: usize,
    /// The whole packet.
    pub bytes: &'a [u8],
    /// The spin bit of a short header.
    pub spin: bool,
}

/// A packet which goes no further.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Discard {
    /// Zero bytes after the last packet; not counted.
    Padding,
    /// Counted in `quic_dropped_pkt`.
    Invalid,
    /// Also counted in `quic_too_short_dgram`.
    ShortInitial,
    /// A frontend answers with [`crate::stateless::version_negotiation`];
    /// not counted.
    UnknownVersion { dcid: Cid, scid: Cid },
}

/// The packets of one datagram. What C does with a datagram as a whole (finding
/// the connection by the first packet which passes) is the caller's.
pub struct Packets<'a> {
    pub(crate) datagram: &'a [u8],
    pub(crate) offset: usize,
    pub(crate) dcid: Cid,
    pub(crate) receiver: Receiver,
}

impl<'a> Packets<'a> {
    /// `dcid` is what [`datagram_dcid`] gave: coalesced packets must have it.
    pub fn new(datagram: &'a [u8], dcid: Cid, receiver: Receiver) -> Self {
        Self {
            datagram,
            offset: 0,
            dcid,
            receiver,
        }
    }

    /// The packet at the start of `data` and its length, which covers the rest
    /// of the datagram when the packet does not say.
    pub(crate) fn parse(&self, data: &'a [u8]) -> (usize, Result<Header<'a>, Discard>) {
        let rest = data.len();
        let first = self.offset == 0;
        let server = self.receiver.side == Side::Server;
        let invalid = (rest, Err(Discard::Invalid));
        let Some((&byte, mut data_after)) = data.split_first() else {
            return invalid;
        };
        if byte & FIXED == 0 {
            // Some browsers fill the datagram with zeros after the packets.
            if !first && data.iter().all(|&b| b == 0) {
                return (rest, Err(Discard::Padding));
            }
            return invalid;
        }
        let pos = &mut data_after;
        if byte & LONG == 0 {
            let Some(dcid) = pos.get(..cid::LENGTH).and_then(Cid::new) else {
                return invalid;
            };
            if !first && dcid != self.dcid {
                return invalid;
            }
            let header = Header {
                packet_type: PacketType::OneRtt,
                version: None,
                dcid,
                scid: Cid::default(),
                token: &[],
                pn_offset: 1 + cid::LENGTH,
                bytes: data,
                spin: byte & SPIN != 0,
            };
            return (rest, Ok(header));
        }
        let Some((wire, after)) = pos.split_first_chunk::<4>() else {
            return invalid;
        };
        *pos = after;
        let wire = u32::from_be_bytes(*wire);
        let version = Version::from_wire(wire);
        let packet_type = version.map(|v| PacketType::from_bits(byte >> 4, v));
        let Some((dcid, scid)) = connection_ids(pos, packet_type) else {
            return invalid;
        };
        if !first && dcid != self.dcid {
            return invalid;
        }
        // Only servers send Retry and Version Negotiation packets.
        if server && (packet_type == Some(PacketType::Retry) || wire == 0) {
            return invalid;
        }
        let (Some(version), Some(packet_type)) = (version, packet_type) else {
            return if server {
                (rest, Err(Discard::UnknownVersion { dcid, scid }))
            } else {
                invalid
            };
        };
        let mut token: &[u8] = &[];
        let header = |token, pn_offset, bytes| Header {
            packet_type,
            version: Some(version),
            dcid,
            scid,
            token,
            pn_offset,
            bytes,
            spin: false,
        };
        match packet_type {
            PacketType::Initial => {
                let Some(found) = varint::get_bytes(pos) else {
                    return invalid;
                };
                // A server's Initial packets have no token.
                if !server && !found.is_empty() {
                    return invalid;
                }
                token = found;
            }
            PacketType::Retry => {
                let at = rest - pos.len();
                return (rest, Ok(header(pos, at, data)));
            }
            PacketType::Handshake if dcid.len() != cid::LENGTH => return invalid,
            _ => {}
        }
        let Some(body) = varint::get(pos).and_then(|l| usize::try_from(l).ok()) else {
            return invalid;
        };
        if pos.len() < body {
            return invalid;
        }
        let pn_offset = rest - pos.len();
        let length = pn_offset + body;
        let discard = match packet_type {
            PacketType::Initial if server && self.datagram.len() < INITIAL_DATAGRAM_MIN => {
                Some(Discard::ShortInitial)
            }
            PacketType::ZeroRtt if !(server && self.receiver.early_data) => Some(Discard::Invalid),
            _ => None,
        };
        match (discard, data.get(..length)) {
            (Some(discard), _) => (length, Err(discard)),
            (None, Some(bytes)) => (length, Ok(header(token, pn_offset, bytes))),
            (None, None) => invalid,
        }
    }
}

/// `quic_packet_read_long_header()`: the two IDs after the version.
fn connection_ids(data: &mut &[u8], packet_type: Option<PacketType>) -> Option<(Cid, Cid)> {
    let (&length, rest) = data.split_first()?;
    let length = usize::from(length);
    // The length of the second ID follows.
    if length > cid::MAX_LENGTH || rest.len() <= length {
        return None;
    }
    let (dcid, rest) = rest.split_at_checked(length)?;
    // Only Initial and 0-RTT packets may have an ID which we did not give.
    let ours = matches!(packet_type, Some(PacketType::Handshake | PacketType::Retry));
    if ours && length != 0 && length != cid::LENGTH {
        return None;
    }
    let (&length, rest) = rest.split_first()?;
    let length = usize::from(length);
    if length > cid::MAX_LENGTH {
        return None;
    }
    let (scid, rest) = rest.split_at_checked(length)?;
    *data = rest;
    Some((Cid::new(dcid)?, Cid::new(scid)?))
}

impl<'a> Iterator for Packets<'a> {
    /// Where the packet starts in the datagram, and the packet.
    type Item = (usize, Result<Header<'a>, Discard>);

    fn next(&mut self) -> Option<Self::Item> {
        let data = self.datagram.get(self.offset..).filter(|d| !d.is_empty())?;
        let start = self.offset;
        let (length, packet) = self.parse(data);
        self.offset += length.max(1);
        Some((start, packet))
    }
}

/// The packet number whose last `bits` bits are `truncated`, closest to the one
/// after `largest` (`decode_packet_number()`).
pub fn decode_packet_number(largest: Option<u64>, truncated: u32, bits: u32) -> u64 {
    let expected = largest.map_or(0, |l| l + 1);
    let window = 1u64 << bits.min(32);
    let half = window / 2;
    let candidate = (expected & !(window - 1)) | u64::from(truncated);
    if candidate < varint::MAX - window && candidate + half <= expected {
        candidate + window
    } else if candidate > expected + half && candidate >= window {
        candidate - window
    } else {
        candidate
    }
}

/// What header protection hid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Unprotected {
    pub packet_number: u64,
    /// The header, the packet number included: what the AEAD authenticates.
    pub header_length: usize,
    /// The Key Phase bit of a short header.
    pub key_phase: bool,
}

/// Removes the header protection of `packet`, one whole packet whose number is
/// at `pn_offset` (`qc_do_rm_hp()`); `largest` is the largest packet number
/// received before in its space. `None` for a packet too short to be sampled.
pub fn unprotect(
    packet: &mut [u8],
    pn_offset: usize,
    key: &dyn HeaderProtectionKey,
    largest: Option<u64>,
) -> Option<Unprotected> {
    let sample: [u8; SAMPLE] = *packet.get(pn_offset.checked_add(4)?..)?.first_chunk()?;
    let (first, rest) = packet.split_first_mut()?;
    let number = rest.get_mut(pn_offset.checked_sub(1)?..)?.get_mut(..4)?;
    key.decrypt_in_place(&sample, first, number).ok()?;
    let length = usize::from(*first & 3) + 1;
    let truncated = number
        .iter()
        .take(length)
        .fold(0u32, |n, &b| (n << 8) | u32::from(b));
    Some(Unprotected {
        packet_number: decode_packet_number(largest, truncated, 8 * length as u32),
        header_length: pn_offset + length,
        key_phase: *first & KEY_PHASE != 0,
    })
}
