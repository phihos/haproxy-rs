//! What a connection does, told to the caller as it happens: its traces are made of this.

use std::rc::Rc;

use super::State;
use crate::Side;
use crate::frame::{Frame, Frames};
use crate::packet::PacketType;
use crate::recovery::Space;
use crate::transport_params::TransportParameters;
use crate::version::Version;

/// Is told one step at a time.
pub type Watch = Rc<dyn Fn(Note<'_>)>;

/// One step of a connection.
pub enum Note<'a> {
    /// A packet has arrived; its number is still protected.
    Arrived {
        packet_type: PacketType,
        version: Option<Version>,
    },
    /// A packet was opened and its frames have been acted on.
    Taken {
        packet_type: PacketType,
        version: Option<Version>,
        number: u64,
    },
    /// A frame of the peer, before it is acted on.
    Received(&'a Frame<'a>),
    State(State),
    /// The frames of a packet which was built.
    Built {
        space: Space,
        number: u64,
        frames: &'a mut dyn Iterator<Item = Frame<'a>>,
    },
    /// A packet leaves.
    Sent {
        space: Space,
        number: u64,
        length: u64,
        ack: bool,
        probes: u32,
        window: u64,
        in_flight: u64,
        sent_bytes: u64,
        received_bytes: u64,
    },
    Lost {
        space: Space,
        number: u64,
    },
    /// Something is refused, or has failed.
    Failed(Failure),
    /// The header protection of a packet has come off.
    HpRemoved {
        packet_type: PacketType,
        number_length: usize,
        number: u64,
        header_length: usize,
        length: usize,
        /// The key phase of a packet with a short header.
        key_phase: Option<bool>,
    },
    /// A datagram of ours is about to leave.
    Datagram,
    /// A packet of this space is about to be built.
    Building {
        space: Space,
        probes: u32,
        window: u64,
        in_flight: u64,
        space_in_flight: u64,
        probing: u32,
    },
    /// The idle timer is set anew: for `after` ms, three probe timeouts of
    /// `probe` ms or more. `ack`: an acknowledgement waits, `armed`: its timer
    /// was started just now.
    Armed {
        probe: u32,
        after: u32,
        ack: bool,
        armed: bool,
    },
    /// The first range of an ACK frame of the peer.
    AckRange {
        largest: u64,
        smallest: u64,
    },
    /// We begin to close.
    /// A packet whose protection did not come off is dropped.
    Undecryptable {
        packet_type: PacketType,
        number: u64,
    },
    /// The peer's transport parameters have been read.
    PeerParameters(&'a TransportParameters),
    /// The TLS handshake has failed.
    TlsFailed(State),
    Closing,
    Draining,
    /// The keys of a packet number space are dropped.
    Discarded(Space),
    /// Nothing came for too long.
    TimedOut,
}

/// Why a packet, a frame or the connection is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    HeaderProtection,
    /// More packets failed authentication than the AEAD allows.
    AeadLimit,
    /// CRYPTO data further ahead than is held.
    CryptoTooLarge,
    /// A frame which its packet may not carry.
    Unauthorized,
    /// The frames of a packet were not all taken: it is not acknowledged.
    NotParsed,
    StopSending,
    Stream,
    MaxStreamData,
    MaxStreams,
    /// The peer's transport parameters cannot be decoded.
    ParametersMalformed,
    /// ... or say what they may not.
    ParametersInvalid,
    NoAlpn,
    RetransmissionLimit,
}

/// The frames of a payload of ours.
pub(super) fn built(
    watch: &Watch,
    payload: &[u8],
    packet_type: PacketType,
    reader: Side,
    space: Space,
    number: u64,
) {
    let mut frames = Frames::new(payload, packet_type, reader, u64::MAX).map_while(Result::ok);
    watch(Note::Built {
        space,
        number,
        frames: &mut frames,
    });
}
