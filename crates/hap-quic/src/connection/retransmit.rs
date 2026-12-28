//! Acknowledgements, losses and probes (`qc_parse_ack_frm()`,
//! `qc_handle_frms_of_lost_pkt()`, `qc_process_timer()`,
//! `quic_retransmit.c`, `qc_dgrams_retransmit()`).

use super::Note;
use std::collections::VecDeque;
use std::ops::RangeInclusive;

use super::space::{Carried, PnSpace, Sent};
use super::tx::Level;
use super::{Connection, Host, Streams};
use crate::error::{ConnectionError, INTERNAL_ERROR};
use crate::recovery::{AckError, Owner, Probing, SentPacket, Space, Time, Timeout};
use crate::{INITIAL_DATAGRAM_MIN, Side};

/// What releases the frames of acknowledged and lost packets.
struct Frames<'a, S: Streams> {
    spaces: &'a mut [PnSpace<S::Record>; 3],
    streams: &'a mut S,
    max_loss: u32,
    watch: Option<super::Watch>,
}

impl<S: Streams> Owner<Carried<S::Record>> for Frames<'_, S> {
    fn acked(&mut self, space: Space, packet: &mut SentPacket<Carried<S::Record>>) -> bool {
        if !packet.ack_eliciting {
            let held = &mut self.spaces[space as usize].ack_only;
            *held = held.saturating_sub(1);
        }
        if let Some(largest) = packet.largest_acked {
            self.spaces[space as usize].ranges.forget_up_to(largest);
        }
        for frame in packet.frames.frames.drain(..) {
            match frame {
                Sent::Control(frame) => frame.acked.set(true),
                Sent::Stream(record) => self.streams.acked(record),
                Sent::Ping => {}
            }
        }
        true
    }

    fn lost(&mut self, space: Space, packet: SentPacket<Carried<S::Record>>) -> bool {
        if let Some(watch) = &self.watch {
            watch(Note::Lost {
                space,
                number: packet.pn,
            });
        }
        if !packet.ack_eliciting {
            let held = &mut self.spaces[space as usize].ack_only;
            *held = held.saturating_sub(1);
        }
        // RFC 9002: copies made for probes are not sent a third time.
        if packet.frames.probe {
            return true;
        }
        let mut keep = true;
        for frame in packet.frames.frames {
            match frame {
                Sent::Control(mut frame) if !frame.acked.get() => {
                    frame.losses += 1;
                    keep &= frame.losses < self.max_loss;
                    self.spaces[space as usize]
                        .queue
                        .push_back(Sent::Control(frame));
                }
                Sent::Control(_) | Sent::Ping => {}
                Sent::Stream(record) => keep &= self.streams.lost(record),
            }
        }
        keep
    }
}

fn unacked<S: Streams>(streams: &S, carried: &Carried<S::Record>) -> bool {
    carried.frames.iter().any(|f| match f {
        Sent::Control(frame) => !frame.acked.get(),
        Sent::Stream(record) => !streams.is_acked(record),
        Sent::Ping => false,
    })
}

fn copy<R: Clone>(carried: &Carried<R>) -> VecDeque<Sent<R>> {
    carried.frames.iter().cloned().collect()
}

impl<S: Streams, H: Host> Connection<S, H> {
    pub(super) fn ack_received(
        &mut self,
        space: Space,
        ranges: impl IntoIterator<Item = RangeInclusive<u64>>,
        delay: u32,
        now: Time,
    ) -> Option<()> {
        let mut owner = Frames {
            spaces: &mut self.spaces,
            streams: &mut self.streams,
            max_loss: self.config.max_frame_loss,
            watch: self.watch.clone(),
        };
        match self.recovery.on_ack(space, ranges, delay, now, &mut owner) {
            Ok(()) => {
                self.tell_timer(now.ms);
                Some(())
            }
            Err(AckError::NotSent) => None,
            Err(AckError::Closing) => {
                self.tell(super::watch::Note::Failed(
                    super::watch::Failure::RetransmissionLimit,
                ));
                self.close(ConnectionError::transport(INTERNAL_ERROR));
                None
            }
        }
    }

    /// What may still be sent to an address which is not validated.
    pub(super) fn may_send(&self) -> Option<u64> {
        self.amplification.may_send()
    }

    pub(super) fn on_loss_timer(&mut self, now: Time) {
        let probing = Probing {
            initial_allowed: self
                .may_send()
                .is_none_or(|may| may >= INITIAL_DATAGRAM_MIN as u64),
            initial_keys: self.initial.is_some(),
            handshake_keys: self.handshake.is_some(),
        };
        let view = self.watch.is_some().then(|| self.recovery.timer_view());
        if let Some(view) = view {
            self.tell(super::watch::Note::TimerFired { view, now: now.ms });
        }
        let mut owner = Frames {
            spaces: &mut self.spaces,
            streams: &mut self.streams,
            max_loss: self.config.max_frame_loss,
            watch: self.watch.clone(),
        };
        let outcome = self.recovery.on_timeout(now, probing, &mut owner);
        if let Some(view) = view {
            let probe = match outcome {
                Ok(Timeout::Probe {
                    initial,
                    handshake,
                    application,
                }) => [initial, handshake, application],
                _ => [false; 3],
            };
            let space = view.loss.or(view.probe);
            self.tell(super::watch::Note::TimerServed {
                space,
                probes: space.map_or(0, |s| self.recovery.probes(s)),
                probe,
                initial_allowed: probing.initial_allowed,
            });
        }
        self.tell_timer(now.ms);
        match outcome {
            Ok(Timeout::Probe {
                initial,
                handshake,
                application,
            }) => {
                self.probe_needed[Space::Initial as usize] |= initial;
                self.probe_needed[Space::Handshake as usize] |= handshake;
                // A connection with new data serves the probes with it.
                self.probe_needed[Space::Application as usize] |=
                    application && !self.streams.wants_to_send();
                self.retransmit |= initial || handshake || application;
            }
            Ok(Timeout::Idle | Timeout::Lost | Timeout::Unblock) => {}
            Err(_) => self.close(ConnectionError::transport(INTERNAL_ERROR)),
        }
    }

    /// The Initial and Handshake frames of the oldest datagram still
    /// unanswered (`qc_prep_hdshk_fast_retrans()`).
    fn handshake_copies(&mut self) -> [VecDeque<Sent<S::Record>>; 2] {
        let may_send = (self.side == Side::Server)
            .then(|| self.may_send())
            .flatten();
        let streams = &self.streams;
        match self
            .recovery
            .handshake_probe_packets(may_send, |c| unacked(streams, c))
        {
            Some((initial, handshake)) => [
                copy(&initial.frames),
                handshake.map(|p| copy(&p.frames)).unwrap_or_default(),
            ],
            None => Default::default(),
        }
    }

    /// RFC 9002 6.2.3: the peer has repeated CRYPTO data we had.
    pub(super) fn speed_up(&mut self) {
        if self.discarded(Space::Initial) || self.handshake.is_none() {
            return;
        }
        let copies = self.handshake_copies();
        for (space, mut frames) in [Space::Initial, Space::Handshake].into_iter().zip(copies) {
            let queue = &mut self.spaces[space as usize].queue;
            frames.append(queue);
            *queue = frames;
        }
        self.speeded_up = true;
    }

    /// Sends the probes the timer asked for (`qc_dgrams_retransmit()`).
    pub(super) fn retransmit_probes(&mut self, now: Time, out: &mut Vec<Vec<u8>>) {
        let [initial, handshake, application] = std::mem::take(&mut self.probe_needed);
        if initial || handshake || application {
            self.tell(super::watch::Note::Retransmitting);
        }
        if initial && !self.discarded(Space::Initial) {
            for _ in 0..2 {
                let [ours, theirs] = self.handshake_copies();
                let done = ours.is_empty();
                let mut levels = Vec::new();
                self.recovery.set_probes(Space::Initial, 1);
                levels.push(Level::probe(Space::Initial, ours));
                if !theirs.is_empty() {
                    self.recovery.set_probes(Space::Handshake, 1);
                    levels.push(Level::probe(Space::Handshake, theirs));
                }
                self.send(levels, now, out);
                if done {
                    break;
                }
            }
            self.tell(super::watch::Note::Probed(Space::Initial));
        } else if handshake && !self.discarded(Space::Handshake) {
            self.recovery.set_probes(Space::Handshake, 0);
            for _ in 0..2 {
                let [frames, _] = self.copies(Space::Handshake, 1);
                self.send_probe(Space::Handshake, frames, now, out);
            }
            self.tell(super::watch::Note::Probed(Space::Handshake));
        } else if application && !self.discarded(Space::Application) {
            self.recovery.set_probes(Space::Application, 0);
            let [first, second] = self.copies(Space::Application, 2);
            self.send_probe(Space::Application, first, now, out);
            self.send_probe(Space::Application, second, now, out);
            self.tell(super::watch::Note::Probed(Space::Application));
        }
    }

    /// The frames for the probes of a space (`qc_prep_fast_retrans()`).
    fn copies(&mut self, space: Space, datagrams: usize) -> [VecDeque<Sent<S::Record>>; 2] {
        let may_send = (self.side == Side::Server)
            .then(|| self.may_send())
            .flatten();
        let streams = &self.streams;
        let path = self.watch.is_some().then(|| {
            let in_flight = |&s| self.recovery.bytes_in_flight(s);
            (
                self.recovery.pto_count(),
                self.recovery.cwnd(),
                Space::ALL.iter().map(in_flight).sum(),
            )
        });
        let packets = self
            .recovery
            .probe_packets(space, datagrams, may_send, |c| unacked(streams, c));
        if let (Some(watch), Some((probes, window, in_flight))) = (&self.watch, path) {
            for packet in &packets {
                watch(super::watch::Note::Duplicating {
                    space,
                    number: packet.pn,
                    probes,
                    window,
                    in_flight,
                    acknowledges: packet.largest_acked.is_some(),
                    length: packet.in_flight_len(),
                    received: self.amplification.received,
                    built: self.amplification.prepared,
                });
            }
        }
        let mut copies = packets.iter().map(|p| copy(&p.frames));
        [
            copies.next().unwrap_or_default(),
            copies.next().unwrap_or_default(),
        ]
    }

    fn send_probe(
        &mut self,
        space: Space,
        frames: VecDeque<Sent<S::Record>>,
        now: Time,
        out: &mut Vec<Vec<u8>>,
    ) {
        if frames.is_empty() {
            return;
        }
        self.recovery.set_probes(space, 1);
        self.send(vec![Level::probe(space, frames)], now, out);
    }
}
