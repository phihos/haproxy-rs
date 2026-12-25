//! Which packets a probe repeats (`quic_retransmit.c`). Copying their frames,
//! without what has been acknowledged since, is the caller's.

use super::{Recovery, SentPacket, Space};

/// What a copy may grow by: a longer packet number
/// (`QUIC_PACKET_PN_MAXLEN`).
const GROWTH: u64 = 4;
const INITIAL_MIN: u64 = crate::INITIAL_DATAGRAM_MIN as u64;

impl<F> Recovery<F> {
    /// The packets whose frames the probes of the Handshake or application
    /// space carry (`qc_prep_fast_retrans()`): the oldest one with frames which
    /// are not yet acknowledged, and for the second datagram of the application
    /// space the next such one, or the same again. `may_send` is the
    /// amplification limit, if there is one.
    pub fn probe_packets(
        &mut self,
        space: Space,
        datagrams: usize,
        may_send: Option<u64>,
        unacked: impl Fn(&F) -> bool,
    ) -> Vec<&SentPacket<F>> {
        let mut picked = Vec::new();
        let mut rest = self.spaces[space as usize]
            .sent
            .values()
            .filter(|p| unacked(&p.frames));
        let mut last = None;
        for _ in 0..datagrams {
            let Some(packet) = rest.next().or(last) else {
                break;
            };
            if may_send.is_some_and(|may| u64::from(packet.len) + GROWTH > may) {
                self.path.amplification_reached = true;
                break;
            }
            picked.push(packet);
            last = Some(packet);
        }
        picked
    }

    /// The Initial packet a server repeats during the handshake, with the
    /// Handshake packet of the same datagram
    /// (`qc_prep_hdshk_fast_retrans()`), and counts their probes.
    pub fn handshake_probe_packets(
        &mut self,
        may_send: Option<u64>,
        unacked: impl Fn(&F) -> bool,
    ) -> Option<(&SentPacket<F>, Option<&SentPacket<F>>)> {
        let [initial, handshake, _] = &mut self.spaces;
        let first = initial
            .sent
            .values()
            .find(|p| !p.coalesced && unacked(&p.frames))?;
        let second = first.followed_by.and_then(|pn| handshake.sent.get(&pn));
        if let Some(may) = may_send {
            let len =
                u64::from(first.len) + GROWTH + second.map_or(0, |p| u64::from(p.len) + GROWTH);
            if len > may {
                self.path.amplification_reached = true;
                // A PING may still go out in a full datagram.
                if may < INITIAL_MIN {
                    return None;
                }
            }
        }
        initial.probes += 1;
        if second.is_some() {
            handshake.probes += 1;
        }
        Some((first, second))
    }
}
