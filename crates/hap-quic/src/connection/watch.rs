//! What a connection does, told to the caller as it happens: its traces are made of this.

use crate::frame::AckFault;
use crate::recovery::{PathNote, TimerView};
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
        /// An ACK is owed in the space.
        ack_due: bool,
    },
    /// The idle timer is about to be set anew: for `after` ms, three probe
    /// timeouts of `probe` ms or more.
    Arming {
        probe: u32,
        after: u32,
    },
    /// ... and has been. `ack`: an acknowledgement waits, `armed`: its timer
    /// was started just now.
    Armed {
        ack: bool,
        armed: bool,
        timers: Timers,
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
    /// The peer's host refuses our datagrams (`ECONNREFUSED`).
    PeerRefused {
        probes: u32,
        window: u64,
        in_flight: u64,
    },
    /// The loss detection timer was set anew. `listed` are the spaces which
    /// are not gone.
    SetTimer {
        view: TimerView,
        listed: [bool; 3],
        now: u32,
    },
    /// A datagram came from another address than the connection's: it is
    /// taken, or `refused` for one of the two reasons.
    Migration(Option<MigrationRefused>),
    /// The loss detection timer has expired (`qc_process_timer()`).
    TimerFired {
        view: TimerView,
        now: u32,
    },
    /// ... and this is what it asks for: the probes of the spaces in
    /// `probe`, for the sake of `space`, which has `probes` of them.
    TimerServed {
        space: Option<Space>,
        probes: u32,
        probe: [bool; 3],
        /// The anti-amplification limit leaves room for an Initial probe.
        initial_allowed: bool,
    },
    /// The probes the timer asked for are about to be built.
    Retransmitting,
    /// ... and those of `space` have left.
    Probed(Space),
    /// The frames of the packet `number` are taken for a probe.
    Duplicating {
        space: Space,
        number: u64,
        probes: u32,
        window: u64,
        in_flight: u64,
        /// The packet held an ACK frame.
        acknowledges: bool,
        /// What the packet counts for in flight.
        length: u64,
        /// The counts of the anti-amplification limit.
        received: u64,
        built: u64,
    },
    /// The path's controller or its round trip time has moved.
    Path(PathNote),
    /// The connection is to be closed with a TLS alert.
    AlertSet,
    /// TLS has an alert for the peer.
    TlsAlert {
        alert: u8,
        state: State,
    },
    Closing,
    Draining,
    /// The keys of a packet number space are dropped.
    Discarded(Space),
    /// Nothing came for too long.
    TimedOut,
}

/// What is left of the timers of a connection which are set, in ms.
#[derive(Debug, Clone, Copy)]
pub struct Timers {
    pub ack: Option<u32>,
    pub idle: Option<u32>,
    pub task: Option<u32>,
}

/// Why a connection stays where it was (`qc_handle_conn_migration()`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationRefused {
    Disabled,
    Handshake,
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
    /// A frame whose type cannot be read.
    MalformedType,
    /// NEW_TOKEN and HANDSHAKE_DONE are for a server to send.
    NewTokenFromClient,
    HandshakeDoneFromClient,
    Ack(AckFault),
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
