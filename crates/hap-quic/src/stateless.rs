//! The packets a server sends without a connection (`quic_tx.c`): Version
//! Negotiation, Retry and Stateless Reset; and the check of a Retry packet on
//! the client's side (`quic_retry_packet_check()`). Random bytes are the
//! caller's.

use std::net::SocketAddr;

use hap_tls::quic::{retry_tag, retry_tag_is_valid};

use crate::packet::{FIXED, Header, LONG, PacketType};
use crate::{Cid, ClusterSecret, Version, cid, token};

/// The shortest Stateless Reset for a long enough trigger
/// (`QUIC_STATELESS_RESET_PACKET_MINLEN`).
pub const RESET_LENGTH: usize = 21;
/// The longest token a client takes from a Retry packet.
pub const RETRY_TOKEN_MAX: usize = 256;

/// The answer to a packet of an unknown version: `dcid` and `scid` are those of
/// that packet (`send_version_negotiation()`).
pub fn version_negotiation(random: u8, dcid: &Cid, scid: &Cid) -> Vec<u8> {
    let mut out = vec![random | LONG, 0, 0, 0, 0];
    for cid in [scid, dcid] {
        out.push(cid.len() as u8);
        out.extend_from_slice(cid);
    }
    for version in Version::ALL {
        out.extend_from_slice(&version.wire().to_be_bytes());
    }
    out
}

/// What a Retry packet is made of.
pub struct Retry<'a> {
    pub version: Version,
    /// The Destination Connection ID of the client's Initial packet.
    pub dcid: &'a Cid,
    /// The Source Connection ID of the client's Initial packet.
    pub scid: &'a Cid,
    pub client: SocketAddr,
    /// Wall clock seconds.
    pub now: u32,
    /// The connection ID the client is to use.
    pub new_scid: [u8; cid::LENGTH],
    /// Random: the unused bits of byte 0 and the salt of the token.
    pub unused_bits: u8,
    pub salt: [u8; 16],
}

/// A Retry packet (`send_retry()`).
pub fn retry(secret: &ClusterSecret, packet: &Retry<'_>) -> Option<Vec<u8>> {
    let bits = PacketType::Retry.bits(packet.version);
    let mut out = vec![LONG | FIXED | (bits << 4) | (packet.unused_bits & 0x0f)];
    out.extend_from_slice(&packet.version.wire().to_be_bytes());
    let new_scid = Cid::random(packet.new_scid);
    for cid in [packet.scid, &new_scid] {
        out.push(cid.len() as u8);
        out.extend_from_slice(cid);
    }
    out.extend(token::retry_token(
        secret,
        packet.version,
        packet.dcid,
        packet.scid,
        packet.client,
        packet.now,
        packet.salt,
    ));
    let tag = retry_tag(packet.version.tls(), packet.dcid, &out)?;
    out.extend_from_slice(&tag);
    Some(out)
}

/// The token of a Retry packet a client received, if the packet is sound.
/// `original` is the Destination Connection ID of our Initial packet. The
/// caller accepts only one Retry per connection.
pub fn retry_token<'a>(header: &Header<'a>, original: &Cid) -> Option<&'a [u8]> {
    let version = header.version?;
    if header.packet_type != PacketType::Retry
        || header.bytes.len() <= 7 + header.scid.len() + header.dcid.len() + 16
        || !retry_tag_is_valid(version.tls(), original, header.bytes)
    {
        return None;
    }
    let (token, _) = header.token.split_last_chunk::<16>()?;
    (1..=RETRY_TOKEN_MAX)
        .contains(&token.len())
        .then_some(token)
}

/// The Stateless Reset which answers a packet of `received` bytes for the
/// connection ID `dcid`, unknown to us; `None` for a packet too short to be
/// answered. It is shorter than that packet (`send_stateless_reset()`). The
/// caller limits the rate.
pub fn stateless_reset(
    secret: &ClusterSecret,
    received: usize,
    dcid: &Cid,
    random: &[u8; 26],
) -> Option<Vec<u8>> {
    if received <= RESET_LENGTH {
        return None;
    }
    let length = if received <= 43 {
        received - 1
    } else {
        RESET_LENGTH
    };
    let mut out = random.get(..length - 16)?.to_vec();
    if let Some(first) = out.first_mut() {
        *first = (*first & !LONG) | FIXED;
    }
    out.extend_from_slice(&secret.stateless_reset_token(dcid));
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Side;
    use crate::packet::{Packets, Receiver, datagram_dcid};

    #[test]
    fn a_client_takes_the_token_of_a_retry() {
        let secret = ClusterSecret::from_configured(b"s");
        let original = Cid::new(&[1; 8]).unwrap();
        let ours = Cid::new(&[2; 8]).unwrap();
        for version in [Version::V1, Version::V2] {
            let packet = retry(
                &secret,
                &Retry {
                    version,
                    dcid: &original,
                    scid: &ours,
                    client: "127.0.0.1:5".parse().unwrap(),
                    now: 7,
                    new_scid: [3; 8],
                    unused_bits: 0xff,
                    salt: [4; 16],
                },
            )
            .unwrap();
            let receiver = Receiver {
                side: Side::Client,
                early_data: false,
            };
            let dcid = datagram_dcid(&packet).unwrap();
            let (_, header) = Packets::new(&packet, dcid, receiver).next().unwrap();
            let header = header.unwrap();
            assert_eq!(header.scid, Cid::random([3; 8]));
            let token = retry_token(&header, &original).unwrap();
            assert_eq!(token.first(), Some(&token::RETRY));
            assert_eq!(retry_token(&header, &ours), None);
        }
    }

    #[test]
    fn resets_are_shorter_than_what_they_answer() {
        let secret = ClusterSecret::from_random([0; 16]);
        let dcid = Cid::random([9; 8]);
        let random = [0xff; 26];
        assert_eq!(stateless_reset(&secret, 21, &dcid, &random), None);
        for (received, length) in [(22, 21), (43, 42), (44, 21), (1500, 21)] {
            let out = stateless_reset(&secret, received, &dcid, &random).unwrap();
            assert_eq!(out.len(), length, "{received}");
            assert_eq!(out[0], 0x7f);
            assert_eq!(out[length - 16..], secret.stateless_reset_token(&dcid));
        }
    }

    #[test]
    fn negotiation_swaps_the_ids() {
        let a = Cid::new(&[1]).unwrap();
        let b = Cid::new(&[2, 2]).unwrap();
        assert_eq!(
            version_negotiation(3, &a, &b),
            [
                0x83, 0, 0, 0, 0, 2, 2, 2, 1, 1, 0xff, 0, 0, 0x1d, 0, 0, 0, 1, 0x6b, 0x33, 0x43,
                0xcf
            ]
        );
    }
}
