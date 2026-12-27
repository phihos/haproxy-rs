//! What `show quic` says of the transport of a connection.

use std::net::SocketAddr;

use super::{Connection, Counters, Host, Phase, State, Streams};
use crate::Cid;
use crate::recovery::Space;
use crate::transport_params::TransportParameters;

/// One packet number space which still has keys.
#[derive(Clone, Copy, Debug)]
pub struct SpaceSnapshot {
    /// The ranges of packet numbers waiting to be acknowledged (`rx.arngs.sz`).
    pub ack_ranges: usize,
    pub in_flight: u64,
}

/// The transport of a connection at one moment.
#[derive(Clone, Debug)]
pub struct Snapshot {
    pub phase: Phase,
    pub state: State,
    pub peer: SocketAddr,
    /// The first ID of ours and the one we send to.
    pub scid: Cid,
    pub dcid: Cid,
    pub local: TransportParameters,
    pub remote: TransportParameters,
    /// Milliseconds until its timer (`idle_timer_task`).
    pub expires_in: Option<u32>,
    pub spaces: [Option<SpaceSnapshot>; 3],
    /// Bytes and ack-eliciting packets in flight.
    pub in_flight: u64,
    pub in_flight_packets: u64,
    pub cwnd: u64,
    pub cwnd_last_max: u64,
    /// The line of the congestion controller, if it has one.
    pub controller: String,
    pub srtt: u32,
    pub rtt_variation: u32,
    pub rtt_min: u32,
    pub pto_count: u32,
    pub lost_packets: u64,
    pub reordered_packets: u64,
    pub counters: Counters,
}

impl<S: Streams, H: Host> Connection<S, H> {
    /// Counts `bytes` which left as segments of one call.
    pub fn count_segmented(&mut self, bytes: u64) {
        self.counters.segmented_bytes += bytes;
    }

    pub fn snapshot(&mut self, now_ms: u32) -> Snapshot {
        let spaces = Space::ALL.map(|space| {
            let pn = &self.spaces[space as usize];
            (!pn.discarded).then(|| SpaceSnapshot {
                ack_ranges: pn.ranges.len(),
                in_flight: self.recovery.bytes_in_flight(space),
            })
        });
        let expires_in = (self.idle.task != super::ETERNITY)
            .then(|| hap_core::freq::tick::remain(now_ms, self.idle.task).max(0) as u32);
        let recovery = &self.recovery;
        let window = recovery.window();
        let rtt = recovery.rtt();
        Snapshot {
            phase: self.phase,
            state: self.state,
            peer: self.peer,
            scid: self.scid,
            dcid: self.dcid,
            local: self.local_params.clone(),
            remote: self.peer_params.clone(),
            expires_in,
            spaces,
            in_flight: window.in_flight,
            in_flight_packets: window.eliciting_in_flight,
            cwnd: window.cwnd,
            cwnd_last_max: window.cwnd_last_max,
            controller: recovery.cli_line(),
            srtt: rtt.smoothed,
            rtt_variation: rtt.variation,
            rtt_min: rtt.min,
            pto_count: recovery.pto_count(),
            lost_packets: recovery.lost_packets(),
            reordered_packets: recovery.reordered_packets(),
            counters: self.counters,
        }
    }
}
