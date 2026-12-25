//! Connection IDs (`quic_cid.c`): their values, the sequence numbers of those
//! one connection has given out, and the frames that retire them.
//!
//! The table from connection ID to connection belongs to the runtime. It holds
//! the IDs of [`LocalCids`], never the one a client chose: for an Initial or
//! 0-RTT packet whose ID is not found, C looks up [`Cid::derive`] of it
//! (`retrieve_qc_conn_from_cid()`).

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::ops::Deref;

use hap_core::hash::xxh64;

use crate::ClusterSecret;
use crate::error::{ConnectionError, PROTOCOL_VIOLATION};

/// The longest connection ID of the known versions.
pub const MAX_LENGTH: usize = 20;
/// The length of the IDs C gives out (`QUIC_HAP_CID_LEN`).
pub const LENGTH: usize = 8;
/// The shortest ID a client's first Initial packet may have.
pub const MIN_ORIGINAL_LENGTH: usize = 8;

/// A connection ID of up to 20 bytes.
#[derive(Clone, Copy, Default, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct Cid {
    length: u8,
    data: [u8; MAX_LENGTH],
}

impl Cid {
    /// `None` when `bytes` is longer than an ID may be.
    pub fn new(bytes: &[u8]) -> Option<Self> {
        let mut data = [0; MAX_LENGTH];
        data.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(Self {
            length: bytes.len() as u8,
            data,
        })
    }

    /// An ID of ours from random bytes (`quic_cid_generate_random()`).
    pub fn random(bytes: [u8; LENGTH]) -> Self {
        let mut data = [0; MAX_LENGTH];
        for (d, b) in data.iter_mut().zip(bytes) {
            *d = b;
        }
        Self {
            length: LENGTH as u8,
            data,
        }
    }

    /// The first ID of a frontend connection, from the one the client chose and
    /// its address (`quic_derive_cid()`). `boot_seed` is random per process.
    /// `None` when `original` is shorter than 8 bytes.
    pub fn derive(original: &Cid, client: SocketAddr, boot_seed: &[u8; 20]) -> Option<Cid> {
        if original.len() < MIN_ORIGINAL_LENGTH {
            return None;
        }
        let mut input = original.to_vec();
        match client.ip() {
            IpAddr::V4(ip) => input.extend_from_slice(&ip.octets()),
            IpAddr::V6(ip) => input.extend_from_slice(&ip.octets()),
        }
        input.extend_from_slice(&client.port().to_be_bytes());
        input.extend_from_slice(boot_seed);
        Some(Cid::random(xxh64(&input, 0).to_be_bytes()))
    }
}

impl Deref for Cid {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.data
            .get(..usize::from(self.length))
            .unwrap_or_default()
    }
}

impl std::fmt::Debug for Cid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cid(")?;
        self.iter().try_for_each(|b| write!(f, "{b:02x}"))?;
        f.write_str(")")
    }
}

/// An ID given out to the peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Issued {
    pub cid: Cid,
    pub reset_token: [u8; 16],
}

/// The IDs of one connection, by sequence number (`qc->cids`).
#[derive(Debug, Default)]
pub struct LocalCids {
    issued: BTreeMap<u64, Issued>,
    next: u64,
    /// The highest sequence number sent in a NEW_CONNECTION_ID frame.
    sent: u64,
}

/// How many IDs C gives a peer after the handshake, besides the first one, for
/// its `active_connection_id_limit` (which is at least 2).
pub fn extra_for_peer(active_connection_id_limit: u64) -> u64 {
    active_connection_id_limit.saturating_sub(1).min(3)
}

impl LocalCids {
    /// Takes the next sequence number for `cid`. The caller has seen that no
    /// other connection has it.
    pub fn register(&mut self, cid: Cid, secret: &ClusterSecret) -> u64 {
        let sequence = self.next;
        self.next += 1;
        self.issued.insert(
            sequence,
            Issued {
                cid,
                reset_token: secret.stateless_reset_token(&cid),
            },
        );
        sequence
    }

    pub fn get(&self, sequence: u64) -> Option<&Issued> {
        self.issued.get(&sequence)
    }

    /// The IDs in use, to take out of the table when the connection ends.
    pub fn iter(&self) -> impl Iterator<Item = (u64, &Issued)> {
        self.issued.iter().map(|(&s, issued)| (s, issued))
    }

    /// To call when the NEW_CONNECTION_ID frame of `sequence` is sent.
    pub fn mark_sent(&mut self, sequence: u64) {
        self.sent = self.sent.max(sequence);
    }

    /// A RETIRE_CONNECTION_ID frame in a packet sent to `destination`. Gives
    /// the ID which is gone now, `None` if it was already; the caller then
    /// gives the peer a new one.
    pub fn retire(
        &mut self,
        sequence: u64,
        destination: &[u8],
    ) -> Result<Option<Cid>, ConnectionError> {
        let violation = ConnectionError::transport(PROTOCOL_VIOLATION);
        if sequence >= self.next || sequence > self.sent {
            return Err(violation);
        }
        let Some(issued) = self.issued.get(&sequence) else {
            return Ok(None);
        };
        // C compares the first 8 bytes: the packet has one of our IDs.
        if destination.get(..LENGTH) == issued.cid.get(..LENGTH) {
            return Err(violation);
        }
        Ok(self.issued.remove(&sequence).map(|i| i.cid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retiring_takes_only_what_was_sent() {
        let secret = ClusterSecret::from_configured(b"s");
        let mut cids = LocalCids::default();
        let first = Cid::random([1; 8]);
        assert_eq!(cids.register(first, &secret), 0);
        assert_eq!(cids.register(Cid::random([2; 8]), &secret), 1);
        assert!(cids.retire(1, &first).is_err());
        cids.mark_sent(1);
        assert!(cids.retire(2, &first).is_err());
        assert!(cids.retire(0, &first).is_err());
        assert_eq!(cids.retire(1, &first), Ok(Some(Cid::random([2; 8]))));
        assert_eq!(cids.retire(1, &first), Ok(None));
    }

    #[test]
    fn derived_from_the_client() {
        let original = Cid::new(&[7; 8]).unwrap();
        let address: SocketAddr = "192.0.2.1:4433".parse().unwrap();
        let a = Cid::derive(&original, address, &[0; 20]).unwrap();
        assert_eq!(a.len(), 8);
        assert_ne!(a, Cid::derive(&original, address, &[1; 20]).unwrap());
        assert!(Cid::derive(&Cid::new(&[7; 7]).unwrap(), address, &[0; 20]).is_none());
        assert!(Cid::new(&[0; 21]).is_none());
    }
}
