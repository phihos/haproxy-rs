//! Datagrams of the connection (`quic_dgram_parse()`, `qc_rx_pkt_handle()`,
//! `qc_treat_rx_pkts()`): packets, their protection and their frames.

use super::Note;
use super::watch::Failure;
use super::watch::{self, MigrationRefused};
use crate::error::PROTOCOL_VIOLATION;
use std::cell::Cell;
use std::net::SocketAddr;

use super::space::{Control, Sent};
use super::{Connection, Event, Host, PENDING_LIMIT, Phase, State, Streams};
use crate::cid::extra_for_peer;
use crate::error::{AEAD_LIMIT_REACHED, CRYPTO_BUFFER_EXCEEDED, ConnectionError, INTERNAL_ERROR};
use crate::frame::{Frame, FrameError, Frames, HANDSHAKE_DONE, NEW_TOKEN};
use crate::packet::{self, Header, PacketType, Packets, Receiver, datagram_dcid};
use crate::recovery::{Space, Time};
use crate::{Cid, Side, Version, stateless};

/// A packet whose keys are not there yet.
pub(super) struct Pending {
    bytes: Vec<u8>,
    packet_type: PacketType,
    version: Option<Version>,
    dcid: Cid,
    scid: Cid,
    pn_offset: usize,
    spin: bool,
    received: u32,
}

impl Pending {
    fn new(header: &Header<'_>, received: u32) -> Self {
        Self {
            bytes: copy(header.bytes),
            packet_type: header.packet_type,
            version: header.version,
            dcid: header.dcid,
            scid: header.scid,
            pn_offset: header.pn_offset,
            spin: header.spin,
            received,
        }
    }
}

thread_local! {
    // The buffer of the last packet which was opened, for the next one.
    static SPARE: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

fn copy(bytes: &[u8]) -> Vec<u8> {
    let mut spare = SPARE.take();
    spare.clear();
    spare.extend_from_slice(bytes);
    spare
}

impl Drop for Pending {
    fn drop(&mut self) {
        // No larger than a datagram which is read at most.
        if self.bytes.capacity() <= 4096 {
            SPARE.set(std::mem::take(&mut self.bytes));
        }
    }
}

pub(super) fn space_of(packet_type: PacketType) -> Space {
    match packet_type {
        PacketType::Initial => Space::Initial,
        PacketType::Handshake => Space::Handshake,
        _ => Space::Application,
    }
}

impl<S: Streams, H: Host> Connection<S, H> {
    /// A datagram with packets of this connection, whose first one names one of
    /// its IDs.
    pub fn receive(&mut self, datagram: &[u8], from: SocketAddr, now: Time) {
        if self.phase == Phase::Dead {
            return;
        }
        self.streams.set_time(now.ms);
        let Some(dcid) = datagram_dcid(datagram) else {
            self.counters.dropped_packets += 1;
            return;
        };
        let receiver = Receiver {
            side: self.side,
            early_data: self.side == Side::Server,
        };
        let mut first = true;
        for (_, header) in Packets::new(datagram, dcid, receiver) {
            let header = match header {
                Ok(header) => header,
                Err(packet::Discard::Padding) => continue,
                Err(_) => {
                    self.counters.dropped_packets += 1;
                    continue;
                }
            };
            if first {
                if self.phase == Phase::Closing {
                    // RFC 9000 10.2.1: answer some of what still arrives.
                    self.since_close += 1;
                    if self.since_close >= self.close_every {
                        self.immediate_close = true;
                        self.close_every = self.close_every.saturating_add(1);
                        self.since_close = 0;
                    }
                    self.amplification.receive(datagram.len());
                    return;
                }
                if self.side == Side::Server && from != self.peer {
                    // C: qc_handle_conn_migration(). The path is not
                    // validated.
                    let refused = if self.local_params.disable_active_migration {
                        Some(MigrationRefused::Disabled)
                    } else {
                        (self.state < State::Complete).then_some(MigrationRefused::Handshake)
                    };
                    self.tell(watch::Note::Migration(refused));
                    if refused.is_some() {
                        return;
                    }
                    self.peer = from;
                }
                self.counters.received_datagrams += 1;
                self.counters.received_bytes += datagram.len() as u64;
                self.amplification.receive(datagram.len());
                if self.recovery.path.amplification_reached {
                    self.recovery.path.amplification_reached = false;
                    self.recovery.set_timer(now.ms);
                    self.tell_timer(now.ms);
                }
                first = false;
            }
            self.packet(header, now);
        }
    }

    fn packet(&mut self, header: Header<'_>, now: Time) {
        let space = space_of(header.packet_type);
        match header.packet_type {
            PacketType::Retry => {
                self.retry(&header, now);
                return;
            }
            // Rejected 0-RTT: the client sends it again with 1-RTT keys.
            PacketType::ZeroRtt
                if self.early.is_none() && !matches!(self.tls, super::Tls::Hello(_)) =>
            {
                self.counters.dropped_packets += 1;
                return;
            }
            _ => {}
        }
        self.tell(Note::Arrived {
            packet_type: header.packet_type,
            version: header.version,
        });
        if self.discarded(space) || self.immediate_close {
            return;
        }
        let pending = Pending::new(&header, now.ms);
        if self.may_open(header.packet_type) {
            self.open(pending, now);
            self.after_packets(now);
        } else if self.pending_bytes + pending.bytes.len() <= PENDING_LIMIT {
            self.pending_bytes += pending.bytes.len();
            self.pending.push(pending);
        } else {
            self.counters.dropped_buffer += 1;
        }
    }

    /// Whether the packets of a space can be opened (`qc_qel_may_rm_hp()`).
    fn may_open(&self, packet_type: PacketType) -> bool {
        match packet_type {
            PacketType::Initial => self.initial.is_some(),
            PacketType::Handshake => self.handshake.is_some(),
            // 0-RTT data of an address which no token has validated waits for
            // the handshake.
            PacketType::ZeroRtt => {
                self.early.is_some()
                    && !self.early_held
                    && (self.state >= State::Complete || self.amplification.validated)
            }
            // A server takes no 1-RTT packet before the handshake is
            // complete.
            _ => self.one_rtt.is_some() && self.state >= State::Complete,
        }
    }

    /// Forgets the 0-RTT packets which will never be opened.
    pub(super) fn drop_pending_early(&mut self) {
        self.pending
            .retain(|p| p.packet_type != PacketType::ZeroRtt);
        self.pending_bytes = self.pending.iter().map(|p| p.bytes.len()).sum();
    }

    pub(super) fn drop_pending(&mut self, space: Space) {
        self.pending.retain(|p| space_of(p.packet_type) != space);
        self.pending_bytes = self.pending.iter().map(|p| p.bytes.len()).sum();
    }

    /// What the frames of packets make possible: TLS runs, and packets which
    /// waited for its keys are opened.
    pub(super) fn after_packets(&mut self, now: Time) {
        loop {
            self.pump_tls_at(now);
            if self.immediate_close {
                return;
            }
            let Some(at) = self
                .pending
                .iter()
                .position(|p| self.may_open(p.packet_type))
            else {
                return;
            };
            let pending = self.pending.remove(at);
            self.pending_bytes -= pending.bytes.len();
            let space = space_of(pending.packet_type);
            if !self.discarded(space) {
                self.open(pending, now);
            }
        }
    }

    /// Removes the protection of a packet and acts on it.
    fn open(&mut self, mut packet: Pending, now: Time) {
        let space = space_of(packet.packet_type);
        let largest = self.spaces[space as usize].largest;
        let negotiated = packet.packet_type == PacketType::Initial
            && self.negotiated_version.is_some()
            && packet.version == self.negotiated_version;
        let keys = match packet.packet_type {
            PacketType::Initial if negotiated => self.negotiated_initial.as_ref(),
            PacketType::Initial if packet.version != Some(self.original_version) => None,
            PacketType::Initial => self.initial.as_ref(),
            PacketType::Handshake if packet.version != Some(self.version()) => None,
            PacketType::Handshake => self.handshake.as_ref(),
            _ => None,
        };
        // The keys of one direction, unless these are a 1-RTT packet's.
        let keys = match &self.early {
            Some(early) if packet.packet_type == PacketType::ZeroRtt => Some(early),
            _ => keys.map(|k| &k.remote),
        };
        let one_rtt_packet = packet.packet_type == PacketType::OneRtt;
        let header_key = match (keys, &self.one_rtt) {
            (Some(keys), _) => &*keys.header,
            (None, Some(one_rtt)) if one_rtt_packet => one_rtt.header_remote(),
            _ => {
                self.counters.dropped_packets += 1;
                return;
            }
        };
        let Some(open) =
            packet::unprotect(&mut packet.bytes, packet.pn_offset, header_key, largest)
        else {
            self.tell(Note::Failed(Failure::HeaderProtection));
            self.counters.dropped_packets += 1;
            return;
        };
        self.tell(Note::HpRemoved {
            packet_type: packet.packet_type,
            number_length: open.header_length - packet.pn_offset,
            number: open.packet_number,
            header_length: open.header_length,
            length: packet.bytes.len(),
            key_phase: one_rtt_packet.then_some(open.key_phase),
        });
        if one_rtt_packet && largest.is_some_and(|l| open.packet_number > l) {
            // C: qc_handle_spin_bit(): a client answers with the inverse.
            self.spin = packet.spin != (self.side == Side::Client);
        }
        let Some((header, payload)) = packet.bytes.split_at_mut_checked(open.header_length) else {
            return;
        };
        let pn = open.packet_number;
        let (text, limit) = match keys {
            Some(keys) => (
                keys.packet
                    .decrypt_in_place(pn, header, payload)
                    .map_err(|_| true),
                keys.packet.integrity_limit(),
            ),
            None => {
                let Some(one_rtt) = self.one_rtt.as_mut() else {
                    return;
                };
                let limit = one_rtt.integrity_limit();
                let text = one_rtt
                    .open(open.key_phase, pn, largest, header, payload)
                    .map_err(|e| e == hap_tls::quic::OpenError::Unauthenticated);
                (text, limit)
            }
        };
        let text = match text {
            Ok(text) => text.to_vec(),
            Err(counted) => {
                self.tell(super::watch::Note::Undecryptable {
                    packet_type: packet.packet_type,
                    number: pn,
                });
                self.counters.dropped_packets += 1;
                if counted {
                    self.auth_failures += 1;
                    if self.auth_failures > limit {
                        self.tell(Note::Failed(Failure::AeadLimit));
                        self.close(ConnectionError::transport(AEAD_LIMIT_REACHED));
                    }
                }
                return;
            }
        };
        self.take_packet(&packet, pn, &text, now);
    }

    fn take_packet(&mut self, packet: &Pending, pn: u64, payload: &[u8], now: Time) {
        let space = space_of(packet.packet_type);
        let Some(eliciting) = self.frames(packet, payload, now) else {
            self.tell(Note::Failed(Failure::NotParsed));
            self.counters.dropped_parsing += 1;
            return;
        };
        if packet.packet_type == PacketType::Initial
            && self.side == Side::Client
            && !self.scid_received
        {
            // The server's ID is taken only from a packet which holds.
            self.dcid = packet.scid;
            self.scid_received = true;
        }
        if self.side == Side::Server && packet.packet_type == PacketType::Handshake {
            // RFC 9000 8.1: the client has Handshake keys.
            self.validate_address_if(true);
            self.discard(Space::Initial, now);
            if self.state < State::Handshake {
                self.state = State::Handshake;
                self.tell(Note::State(self.state));
            }
        }
        if self.discarded(space) {
            return;
        }
        let complete = self.state >= State::Complete;
        let s = &mut self.spaces[space as usize];
        s.ranges.insert(pn..=pn);
        let mut arm_ack = false;
        if eliciting {
            arm_ack = complete && space == Space::Application;
            s.ack_required = true;
            s.eliciting += 1;
        }
        if s.largest.is_none_or(|l| pn > l) {
            s.largest = Some(pn);
            s.largest_at = packet.received;
            s.new_largest = true;
        }
        self.rearm_idle(now.ms, true, arm_ack);
        self.tell(Note::Taken {
            packet_type: packet.packet_type,
            version: packet.version,
            number: pn,
        });
    }

    /// Acts on the frames of one packet (`qc_parse_pkt_frms()`). `None` if the
    /// packet is in error and is not acknowledged; otherwise whether it is
    /// ack-eliciting.
    fn frames(&mut self, packet: &Pending, payload: &[u8], now: Time) -> Option<bool> {
        let space = space_of(packet.packet_type);
        let next = self.recovery.next_packet_number(space);
        let mut eliciting = false;
        let mut old_crypto = false;
        let mut frames = Frames::new(payload, packet.packet_type, self.side, next);
        while let Some(frame) = frames.next() {
            let frame = match frame {
                Ok(frame) => frame,
                Err(FrameError::Close(error)) => {
                    let (kind, _) = frames.refused();
                    let server = self.side == Side::Server;
                    let one_rtt = packet.packet_type == PacketType::OneRtt;
                    let failure = match kind {
                        None if !payload.is_empty() => Some(Failure::MalformedType),
                        Some(NEW_TOKEN) if server && one_rtt => Some(Failure::NewTokenFromClient),
                        Some(HANDSHAKE_DONE) if server && one_rtt => {
                            Some(Failure::HandshakeDoneFromClient)
                        }
                        _ => (error.code == PROTOCOL_VIOLATION).then_some(Failure::Unauthorized),
                    };
                    if let Some(failure) = failure {
                        self.tell(Note::Failed(failure));
                    }
                    self.close(error);
                    return None;
                }
                Err(FrameError::Drop) => {
                    if let (_, Some(fault)) = frames.refused() {
                        self.tell(Note::Failed(Failure::Ack(fault)));
                    }
                    return None;
                }
            };
            eliciting |= frame.is_ack_eliciting();
            self.tell(Note::Received(&frame));
            self.frame(space, packet, frame, &mut old_crypto, now)?;
        }
        // RFC 9002 6.2.3: a client which repeats its CRYPTO data has not
        // seen ours, once without waiting for the timer.
        if old_crypto && !self.speeded_up {
            self.speed_up();
        }
        Some(eliciting)
    }

    fn frame(
        &mut self,
        space: Space,
        packet: &Pending,
        frame: Frame<'_>,
        old_crypto: &mut bool,
        now: Time,
    ) -> Option<()> {
        match frame {
            Frame::Padding { .. } | Frame::Ping => {}
            Frame::Ack(ack) => {
                let delay = ack.delay_ms(self.peer_params.ack_delay_exponent);
                if self.watch.is_some()
                    && let Some(range) = ack.ranges().next()
                {
                    self.tell(Note::AckRange {
                        largest: *range.end(),
                        smallest: *range.start(),
                    });
                }
                self.ack_received(space, ack.ranges(), delay, now)?;
            }
            Frame::Crypto { offset, data } => {
                let window = self.config.crypto_window;
                match self.spaces[space as usize]
                    .crypto_rx
                    .add(offset, data, window)
                {
                    Ok(super::crypto::Added::Old) => *old_crypto = true,
                    Ok(super::crypto::Added::New) => {}
                    Err(_) => {
                        self.tell(Note::Failed(Failure::CryptoTooLarge));
                        self.close(ConnectionError::transport(CRYPTO_BUFFER_EXCEEDED));
                        return None;
                    }
                }
            }
            // The parser refuses these from clients.
            Frame::NewToken { token } => {
                self.events.push_back(Event::NewToken(token.to_vec()));
            }
            Frame::Stream(_)
            | Frame::ResetStream { .. }
            | Frame::StopSending { .. }
            | Frame::MaxData { .. }
            | Frame::MaxStreamData { .. }
            | Frame::MaxStreams { .. } => match self.streams.receive(&frame) {
                Ok(()) => {}
                Err(super::Refused::NotAcknowledged) => return None,
                Err(super::Refused::Close(error)) => {
                    let failure = match frame {
                        Frame::StopSending { .. } => Some(Failure::StopSending),
                        Frame::Stream(_) => Some(Failure::Stream),
                        Frame::MaxStreamData { .. } => Some(Failure::MaxStreamData),
                        Frame::MaxStreams { .. } => Some(Failure::MaxStreams),
                        _ => None,
                    };
                    if let Some(failure) = failure {
                        self.tell(Note::Failed(failure));
                    }
                    self.close(error);
                    return None;
                }
            },
            Frame::DataBlocked { .. } => self.counters.data_blocked += 1,
            Frame::StreamDataBlocked { .. } => self.counters.stream_data_blocked += 1,
            Frame::StreamsBlocked {
                bidirectional: true,
                ..
            } => self.counters.streams_blocked_bidi += 1,
            Frame::StreamsBlocked { .. } => self.counters.streams_blocked_uni += 1,
            // C ignores both, and paths are not validated.
            Frame::NewConnectionId(_) | Frame::PathChallenge(_) | Frame::PathResponse(_) => {}
            Frame::RetireConnectionId { sequence } => self.retire(sequence, &packet.dcid)?,
            Frame::ConnectionClose { code, .. } => {
                self.drain(ConnectionError::transport(code), now.ms);
            }
            Frame::ConnectionCloseApp { code, .. } => {
                self.drain(ConnectionError::application(code), now.ms);
            }
            Frame::HandshakeDone => {
                self.state = State::Confirmed;
                self.recovery.path.confirmed = true;
                self.recovery.set_timer(now.ms);
                self.tell_timer(now.ms);
            }
            // No packet may carry it.
            Frame::QxTransportParameters(_) => {}
        }
        Some(())
    }

    fn retire(&mut self, sequence: u64, destination: &Cid) -> Option<()> {
        match self.cids.retire(sequence, destination) {
            Ok(None) => Some(()),
            Ok(Some(cid)) => {
                self.host.retire_cid(cid);
                let Some(new) = self.host.issue_cid() else {
                    self.close(ConnectionError::transport(INTERNAL_ERROR));
                    return None;
                };
                let sequence = self.cids.register(new, &self.config.secret);
                self.queue(Space::Application, Control::NewConnectionId(sequence));
                Some(())
            }
            Err(error) => {
                self.close(error);
                None
            }
        }
    }

    /// `quic_build_post_handshake_frames()`: HANDSHAKE_DONE and NEW_TOKEN
    /// from a server, and more IDs.
    pub(super) fn queue_post_handshake(&mut self) {
        if self.side == Side::Server {
            self.queue(Space::Application, Control::HandshakeDone);
            let mut salt = [0; 16];
            self.host.random(&mut salt);
            self.token = crate::token::new_token(
                &self.config.secret,
                self.peer.ip(),
                self.host.wall_seconds(),
                salt,
            );
            self.queue(Space::Application, Control::NewToken);
        }
        for _ in 0..extra_for_peer(self.peer_params.active_connection_id_limit) {
            let Some(cid) = self.host.issue_cid() else {
                break;
            };
            let sequence = self.cids.register(cid, &self.config.secret);
            self.queue(Space::Application, Control::NewConnectionId(sequence));
        }
    }

    /// A Retry packet, which only clients get.
    fn retry(&mut self, header: &Header<'_>, now: Time) {
        if self.phase != Phase::Open
            || !self.retry_token.is_empty()
            || self.discarded(Space::Initial)
        {
            return;
        }
        let Some(token) = stateless::retry_token(header, &self.odcid) else {
            self.counters.dropped_packets += 1;
            return;
        };
        self.retry_token = token.to_vec();
        self.odcid = header.scid;
        self.dcid = header.scid;
        // The Initial packets sent so far are gone, their data is not.
        let lost = self.recovery.discard(Space::Initial, now);
        self.spaces[Space::Initial as usize].ack_only = 0;
        for packet in lost {
            for frame in packet.frames.frames {
                if let Sent::Control(frame) = frame {
                    self.spaces[Space::Initial as usize]
                        .queue
                        .push_back(Sent::Control(frame));
                }
            }
        }
        self.initial = Some(hap_tls::quic::initial_keys(
            self.original_version.tls(),
            &self.odcid,
            self.side,
        ));
        self.negotiated_initial = None;
        self.negotiated_version = None;
        self.retransmit = false;
    }

    /// Runs TLS; the timer is set again when the handshake completes.
    pub(super) fn pump_tls_at(&mut self, now: Time) {
        let before = self.state;
        self.pump_tls();
        if before < State::Complete && self.state >= State::Complete {
            self.recovery.set_timer(now.ms);
            self.tell_timer(now.ms);
        }
    }
}
