//! Writing packets as `qc_do_build_pkt()` and `qc_build_pkt()` do: the header,
//! the packet number, the padding, the seal and the header protection.

use hap_tls::quic::{DirectionalKeys, HeaderProtectionKey, OneRtt};

use super::{FIXED, KEY_PHASE, LONG, PacketType, SAMPLE, SPIN, TAG};
use crate::{Cid, INITIAL_DATAGRAM_MIN, Version, varint};

/// The header of a packet to send, without its number.
#[derive(Clone, Copy, Debug)]
pub enum Head<'a> {
    /// Initial, 0-RTT or Handshake; Retry is [`crate::stateless::retry`].
    Long {
        packet_type: PacketType,
        version: Version,
        dcid: &'a Cid,
        scid: &'a Cid,
        /// Only an Initial packet has one.
        token: &'a [u8],
    },
    Short {
        dcid: &'a Cid,
        spin: bool,
        key_phase: bool,
    },
}

/// A packet to send.
#[derive(Clone, Copy, Debug)]
pub struct Outgoing<'a> {
    pub head: Head<'a>,
    pub packet_number: u64,
    /// The largest of our numbers the peer acknowledged in this space.
    pub largest_acked: Option<u64>,
}

/// The keys a packet is protected with: [`DirectionalKeys`] (`keys.local` of
/// Initial, 0-RTT and Handshake) or [`OneRtt`].
pub trait Seal {
    /// Encrypts `payload` in place and gives the tag.
    fn seal(&mut self, packet_number: u64, header: &[u8], payload: &mut [u8]) -> Option<[u8; TAG]>;

    fn header_key(&self) -> &dyn HeaderProtectionKey;
}

impl Seal for &DirectionalKeys {
    fn seal(&mut self, packet_number: u64, header: &[u8], payload: &mut [u8]) -> Option<[u8; TAG]> {
        let tag = self
            .packet
            .encrypt_in_place(packet_number, header, payload)
            .ok()?;
        tag.as_ref().try_into().ok()
    }

    fn header_key(&self) -> &dyn HeaderProtectionKey {
        &*self.header
    }
}

impl Seal for OneRtt {
    fn seal(&mut self, packet_number: u64, header: &[u8], payload: &mut [u8]) -> Option<[u8; TAG]> {
        let tag = OneRtt::seal(self, packet_number, header, payload).ok()?;
        tag.as_ref().try_into().ok()
    }

    fn header_key(&self) -> &dyn HeaderProtectionKey {
        self.header_local()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum BuildError {
    #[error("the packet does not seal")]
    Seal,
}

/// The bytes a packet number is sent with (`quic_packet_number_length()`).
pub fn packet_number_length(packet_number: u64, largest_acked: Option<u64>) -> usize {
    let above = match largest_acked {
        Some(acked) => packet_number.saturating_sub(acked),
        None => packet_number + 1,
    };
    match above.saturating_mul(2).saturating_add(1) {
        0..=0xff => 1,
        0x100..=0xffff => 2,
        0x1_0000..=0xff_ffff => 3,
        _ => 4,
    }
}

impl Outgoing<'_> {
    /// Byte 0 and what follows it up to the length field.
    fn header(&self, number_length: usize, out: &mut Vec<u8>) {
        let low = (number_length - 1) as u8;
        match self.head {
            Head::Long {
                packet_type,
                version,
                dcid,
                scid,
                token,
            } => {
                out.push(FIXED | LONG | (packet_type.bits(version) << 4) | low);
                out.extend_from_slice(&version.wire().to_be_bytes());
                for cid in [dcid, scid] {
                    out.push(cid.len() as u8);
                    out.extend_from_slice(cid);
                }
                if packet_type == PacketType::Initial {
                    varint::put_bytes(out, token);
                }
            }
            Head::Short {
                dcid,
                spin,
                key_phase,
            } => {
                let spin = if spin { SPIN } else { 0 };
                let phase = if key_phase { KEY_PHASE } else { 0 };
                out.push(FIXED | spin | phase | low);
                out.extend_from_slice(dcid);
            }
        }
    }

    /// The bytes [`Self::header`] writes.
    fn header_length(&self) -> usize {
        match self.head {
            Head::Long {
                packet_type,
                dcid,
                scid,
                token,
                ..
            } => {
                let token = if packet_type == PacketType::Initial {
                    varint::size(token.len() as u64) + token.len()
                } else {
                    0
                };
                7 + dcid.len() + scid.len() + token
            }
            Head::Short { dcid, .. } => 1 + dcid.len(),
        }
    }

    /// The bytes of frames which a packet of at most `room` bytes can take.
    pub fn frame_room(&self, room: usize) -> usize {
        let number = packet_number_length(self.packet_number, self.largest_acked);
        let left = room.saturating_sub(self.header_length() + TAG);
        let field = match self.head {
            Head::Long { .. } => varint::size(left as u64),
            Head::Short { .. } => 0,
        };
        left.saturating_sub(field + number)
    }

    /// Appends the packet with `frames` to `datagram`. With `pad_datagram` the
    /// datagram is filled to 1200 bytes, as those with Initial packets must be.
    /// On error `datagram` is as before.
    pub fn write(
        &self,
        datagram: &mut Vec<u8>,
        frames: &[u8],
        pad_datagram: bool,
        keys: &mut impl Seal,
    ) -> Result<usize, BuildError> {
        let start = datagram.len();
        let number_length = packet_number_length(self.packet_number, self.largest_acked);
        self.header(number_length, datagram);
        let header = datagram.len() - start;
        let long = matches!(self.head, Head::Long { .. });
        // The Length field: the packet number, the frames and the tag.
        let mut length = number_length + frames.len() + TAG;
        let field = if long { varint::size(length as u64) } else { 0 };
        let mut padding = 0;
        let total = start + header + field + length;
        if pad_datagram && total < INITIAL_DATAGRAM_MIN {
            padding = INITIAL_DATAGRAM_MIN - total;
            length += padding;
            if long {
                let more = varint::size(length as u64) - field;
                padding = padding.saturating_sub(more);
                length -= more;
            }
        }
        // The header protection samples 16 bytes from 4 after the number.
        if length < 4 + SAMPLE {
            padding += 4 + SAMPLE - length;
            length = 4 + SAMPLE;
        }
        if long {
            varint::put(datagram, length as u64);
        }
        let number = datagram.len() - start;
        let bytes = self.packet_number.to_be_bytes();
        datagram.extend_from_slice(bytes.get(8 - number_length..).unwrap_or_default());
        datagram.extend_from_slice(frames);
        // PADDING frames are zeros.
        datagram.resize(datagram.len() + padding, 0);
        let sealed = self.protect(datagram, start, number, number_length, keys);
        if sealed.is_none() {
            datagram.truncate(start);
            return Err(BuildError::Seal);
        }
        Ok(datagram.len() - start)
    }

    /// Seals the packet which starts at `start` and protects its header.
    fn protect(
        &self,
        datagram: &mut Vec<u8>,
        start: usize,
        number: usize,
        number_length: usize,
        keys: &mut impl Seal,
    ) -> Option<()> {
        let packet = datagram.get_mut(start..)?;
        let (header, payload) = packet.split_at_mut_checked(number + number_length)?;
        let tag = keys.seal(self.packet_number, header, payload)?;
        datagram.extend_from_slice(&tag);
        let packet = datagram.get_mut(start..)?;
        let sample: [u8; SAMPLE] = *packet.get(number + 4..)?.first_chunk()?;
        let (first, rest) = packet.split_first_mut()?;
        let field = rest.get_mut(number - 1..)?.get_mut(..number_length)?;
        keys.header_key()
            .encrypt_in_place(&sample, first, field)
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_header_is_measured_as_it_is_written() {
        let (dcid, scid) = (Cid::default(), Cid::new(&[7; 9]).expect("a CID"));
        let token = [1; 70];
        let long = |packet_type, token| Head::Long {
            packet_type,
            version: Version::V1,
            dcid: &dcid,
            scid: &scid,
            token,
        };
        for head in [
            long(PacketType::Initial, &token[..]),
            long(PacketType::Initial, &[]),
            long(PacketType::Handshake, &[]),
            Head::Short {
                dcid: &scid,
                spin: true,
                key_phase: false,
            },
        ] {
            let outgoing = Outgoing {
                head,
                packet_number: 1,
                largest_acked: None,
            };
            let mut header = Vec::new();
            outgoing.header(1, &mut header);
            assert_eq!(outgoing.header_length(), header.len());
        }
    }
}
