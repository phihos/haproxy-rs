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
