//! Building and sending (`qc_send()`, `qc_prep_pkts()`,
//! `qc_may_build_pkt()`, `qc_do_build_pkt()`, `qc_build_frms()`,
//! `qc_send_ppkts()`).

use super::Note;
use std::any::Any;
use std::cell::Cell;
use std::collections::VecDeque;

use super::space::{Carried, Control, Frm, Sent};
use super::{Connection, ETERNITY, Host, Phase, State, Streams};
use crate::ack::ack_delay_field;
use crate::error::{AEAD_LIMIT_REACHED, ConnectionError};
use crate::frame::{Frame, NewConnectionId};
use crate::packet::{Head, Outgoing, PacketType};
use crate::recovery::{SentPacket, Space, Time};
use crate::{INITIAL_DATAGRAM_MIN, Side};

/// The window left below which no new stream data is put in a packet: a
/// header and a little more.
const MUX_MIN_ROOM: u64 = 64;

/// The most records of packets without ack-eliciting frames held in one space.
const ACK_ONLY_RECORDS: u32 = 1024;

/// The frames to send at one encryption level.
pub(super) struct Level<R> {
    space: Space,
    frames: VecDeque<Sent<R>>,
    /// Copies of frames sent before: what does not fit in one packet is left
    /// out.
    probe: bool,
    /// Nothing of the streams goes with it.
    held: bool,
    /// The pacer has no room for new stream data.
    paced: bool,
}

impl<R> Level<R> {
    pub(super) fn probe(space: Space, frames: VecDeque<Sent<R>>) -> Self {
        Self {
            space,
            frames,
            probe: true,
            held: false,
            paced: false,
        }
    }
}

/// A packet in the datagram being built.
pub(super) struct Built<R> {
    space: Space,
    packet: SentPacket<Carried<R>>,
    closes: bool,
    /// Whether recovery remembers the packet.
    record: bool,
}

enum Outcome<R> {
    /// `more`: the level has more to say in another datagram.
    Packet {
        built: Built<R>,
        more: bool,
        /// The packet carries new stream data.
        new: bool,
    },
    Nothing,
    /// The datagram cannot take what must be in it.
    Stop,
}

thread_local! {
    // The frames of the packet being built: one for the thread, which builds
    // one at a time.
    static PAYLOAD: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
    // Buffers of datagrams which have been sent, for those to come.
    static DATAGRAMS: Cell<Vec<Vec<u8>>> = const { Cell::new(Vec::new()) };
    // The lists a burst is built with, for the next of any connection.
    static SCRATCH: Cell<Option<Box<dyn Any>>> = const { Cell::new(None) };
}

/// The most buffers a thread keeps, and the largest one it keeps.
const KEPT: usize = 64;
const KEPT_BYTES: usize = 2048;

/// An empty buffer for a datagram of `capacity` bytes.
fn datagram_buffer(capacity: usize) -> Vec<u8> {
    let mut kept = DATAGRAMS.take();
    let mut buffer = kept.pop().unwrap_or_default();
    DATAGRAMS.set(kept);
    buffer.reserve_exact(capacity);
    buffer
}

/// Keeps `buffer` for a datagram to come.
fn keep(mut buffer: Vec<u8>) {
    let mut kept = DATAGRAMS.take();
    if kept.len() < KEPT && buffer.capacity() <= KEPT_BYTES {
        buffer.clear();
        kept.push(buffer);
    }
    DATAGRAMS.set(kept);
}

/// Takes the buffers of datagrams which have been sent, and leaves
/// `datagrams` empty.
pub fn recycle(datagrams: &mut Vec<Vec<u8>>) {
    datagrams.drain(..).for_each(keep);
}

/// What building a datagram needs and the next one can use again.
pub(super) struct Scratch<R> {
    records: Vec<R>,
    packets: Vec<Built<R>>,
    levels: Vec<Level<R>>,
}

impl<R> Default for Scratch<R> {
    fn default() -> Self {
        Self {
            records: Vec::new(),
            packets: Vec::new(),
            levels: Vec::new(),
        }
    }
}

/// What one packet has room for and what goes in it.
struct Payload<R> {
    room: usize,
    /// Behind `base` bytes of the datagram and the header, for a packet which
    /// is built in place; alone otherwise.
    bytes: Vec<u8>,
    base: usize,
    frames: Vec<Sent<R>>,
    eliciting: bool,
}

impl<R> Payload<R> {
    fn left(&self) -> usize {
        self.room.saturating_sub(self.bytes.len() - self.base)
    }

    /// The frames so far.
    fn written(&self) -> &[u8] {
        self.bytes.get(self.base..).unwrap_or_default()
    }

    /// Adds `frame` whole if it fits.
    fn push(&mut self, frame: &Frame<'_>) -> bool {
        if frame.len() > self.left() {
            return false;
        }
        frame.write(&mut self.bytes);
        self.eliciting |= frame.is_ack_eliciting();
        true
    }
}

fn packet_type(space: Space) -> PacketType {
    match space {
        Space::Initial => PacketType::Initial,
        Space::Handshake => PacketType::Handshake,
        Space::Application => PacketType::OneRtt,
    }
}

impl<S: Streams, H: Host> Connection<S, H> {
    /// The datagrams of the last [`Self::transmit`] which count for the
    /// pacer: those with stream data.
    pub fn stream_datagrams(&self) -> usize {
        self.stream_datagrams
    }

    /// What is to be sent now. `limit` is the pacer's budget: the most
    /// datagrams with new stream data, probes apart. Nothing else waits for
    /// it.
    pub fn transmit(&mut self, now: Time, limit: usize) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        self.transmit_into(now, limit, &mut out);
        out
    }

    /// [`Self::transmit`] behind what `out` holds already.
    pub fn transmit_into(&mut self, now: Time, limit: usize, out: &mut Vec<Vec<u8>>) {
        if self.phase == Phase::Dead {
            return;
        }
        self.check_key_limit();
        self.streams.congestion_window(self.recovery.cwnd());
        if self.phase != Phase::Open {
            if !self.immediate_close {
                return;
            }
            if self.phase == Phase::Closing {
                self.repeat_close(out);
                return;
            }
        }
        // RFC 9001 4.9.2: Handshake keys go when the handshake is confirmed,
        // before anything else is sent.
        let handshake_done = match self.side {
            Side::Server => self.state >= State::Complete,
            Side::Client => self.state >= State::Confirmed,
        };
        if handshake_done && !self.immediate_close {
            self.discard(Space::Initial, now);
            self.discard(Space::Handshake, now);
        }
        if std::mem::take(&mut self.retransmit) && !self.immediate_close {
            self.retransmit_probes(now, out);
        }
        let kept = self.borrow_scratch();
        let levels = self.levels();
        self.send_up_to(levels, now, out, Some(limit));
        self.return_scratch(kept);
    }

    /// Takes over the lists of the thread. A connection which waits holds
    /// none of them.
    fn borrow_scratch(&mut self) -> Box<Scratch<S::Record>> {
        let kept = SCRATCH.take().and_then(|kept| kept.downcast().ok());
        let mut kept: Box<Scratch<S::Record>> = kept.unwrap_or_default();
        std::mem::swap(&mut self.scratch, &mut kept);
        kept
    }

    fn return_scratch(&mut self, mut kept: Box<Scratch<S::Record>>) {
        std::mem::swap(&mut self.scratch, &mut kept);
        SCRATCH.set(Some(kept));
    }

    /// A client whose data goes in 0-RTT packets.
    fn sends_early(&self) -> bool {
        self.side == Side::Client && self.early.is_some() && self.one_rtt.is_none()
    }

    fn check_key_limit(&mut self) {
        if self.phase != Phase::Open || self.immediate_close {
            return;
        }
        let largest = self.recovery.largest_acknowledged(Space::Application);
        let confirmed = self.state >= State::Confirmed;
        if let Some(one_rtt) = &mut self.one_rtt
            && one_rtt.check_limit(confirmed, largest).is_err()
        {
            self.close(ConnectionError::transport(AEAD_LIMIT_REACHED));
        }
    }

    /// The closing state answers with the datagram it sent before.
    fn repeat_close(&mut self, out: &mut Vec<Vec<u8>>) {
        self.immediate_close = false;
        let length = self.close_datagram.len();
        if length == 0 || self.may_send().is_some_and(|may| may < length as u64) {
            return;
        }
        self.amplification.prepare(length);
        self.counters.sent_bytes += length as u64;
        out.push(self.close_datagram.clone());
    }

    /// The levels which have something to send (`qc_need_sending()`).
    fn levels(&mut self) -> Vec<Level<S::Record>> {
        let mut levels = std::mem::take(&mut self.scratch.levels);
        // What the application closes with, a server says in 1-RTT packets
        // alone, whether or not the client has finished the handshake
        // (`qc_send_mux()`).
        let mux_close = self.immediate_close
            && self.error.application
            && self.side == Side::Server
            && self.one_rtt.is_some();
        for space in Space::ALL {
            if mux_close && space != Space::Application {
                continue;
            }
            let has_keys = match space {
                Space::Initial => self.initial.is_some(),
                Space::Handshake => self.handshake.is_some(),
                Space::Application => {
                    self.one_rtt.is_some()
                        && (self.state >= State::Complete
                            || self.immediate_close
                            || self.early_ready())
                        || self.sends_early() && !self.immediate_close
                }
            };
            if !has_keys {
                continue;
            }
            let s = &self.spaces[space as usize];
            let application = space == Space::Application;
            if !(self.immediate_close
                || !s.queue.is_empty()
                || s.ack_required
                || self.recovery.probes(space) > 0
                || (application
                    && (self.ack_timer_fired
                        || self.streams.has_lost()
                        || (self.recovery.room() >= MUX_MIN_ROOM && self.streams.wants_to_send()))))
            {
                continue;
            }
            let frames = std::mem::take(&mut self.spaces[space as usize].queue);
            levels.push(Level {
                space,
                frames,
                probe: false,
                held: false,
                paced: false,
            });
        }
        levels
    }

    pub(super) fn send(
        &mut self,
        levels: Vec<Level<S::Record>>,
        now: Time,
        out: &mut Vec<Vec<u8>>,
    ) {
        let kept = self.borrow_scratch();
        self.send_up_to(levels, now, out, None);
        self.return_scratch(kept);
    }

    fn send_up_to(
        &mut self,
        mut levels: Vec<Level<S::Record>>,
        now: Time,
        out: &mut Vec<Vec<u8>>,
        limit: Option<usize>,
    ) {
        let mut at = 0;
        // The datagrams with new stream data still allowed.
        let mut budget = limit.unwrap_or(0);
        while at < levels.len() {
            let may = self.may_send();
            if may == Some(0) {
                break;
            }
            let end = may.map_or(self.mtu, |may| may.min(self.mtu)) as usize;
            let mut datagram = datagram_buffer(end);
            let mut packets = std::mem::take(&mut self.scratch.packets);
            let mut pad = false;
            let mut stop = false;
            let mut new_data = false;
            while at < levels.len() {
                let last = at + 1 == levels.len();
                let Some(level) = levels.get_mut(at) else {
                    break;
                };
                level.held = limit.is_none();
                level.paced = budget == 0;
                match self.build(level, &mut datagram, end, &mut pad, last, now) {
                    Outcome::Packet { built, more, new } => {
                        new_data |= new;
                        let closes = built.closes;
                        packets.push(built);
                        if closes {
                            stop = true;
                        } else if !more {
                            at += 1;
                        }
                        if closes || more {
                            break;
                        }
                    }
                    Outcome::Nothing => at += 1,
                    Outcome::Stop => {
                        stop = true;
                        break;
                    }
                }
            }
            if !datagram.is_empty() {
                self.sent(&mut packets, &datagram, now);
                out.push(datagram);
            } else {
                keep(datagram);
            }
            packets.clear();
            self.scratch.packets = packets;
            if new_data {
                budget = budget.saturating_sub(1);
            }
            if stop {
                break;
            }
        }
        if let Some(limit) = limit {
            self.stream_datagrams = limit - budget;
        }
        // What was not sent waits.
        for level in levels.drain(..) {
            if level.probe || self.discarded(level.space) {
                continue;
            }
            let queue = &mut self.spaces[level.space as usize].queue;
            let mut frames = level.frames;
            frames.append(queue);
            *queue = frames;
        }
        self.scratch.levels = levels;
    }

    /// One packet of `level` appended to `datagram`, which may not pass `end`.
    fn build(
        &mut self,
        level: &mut Level<S::Record>,
        datagram: &mut Vec<u8>,
        end: usize,
        pad: &mut bool,
        last: bool,
        now: Time,
    ) -> Outcome<S::Record> {
        let space = level.space;
        let cc = self.immediate_close;
        let probe = self.recovery.probes(space) > 0;
        let application = space == Space::Application;
        let s = &self.spaces[space as usize];
        let must_ack = (application && self.ack_timer_fired)
            || (s.ack_required && (!application || s.eliciting >= 2));
        // Lost data is the connection's to send again, like its own frames.
        let lost = application && !level.probe && self.streams.has_lost();
        // New stream data is the MUX's to send in C, which does not come with
        // it while the window is full or the pacer holds it back:
        // acknowledgements then go without it.
        let streams = application
            && !level.probe
            && (!level.held || probe)
            && self.recovery.room() >= MUX_MIN_ROOM
            && if level.paced && !probe {
                self.streams.wants_to_send_ends()
            } else {
                self.streams.wants_to_send()
            };
        let waiting = !level.frames.is_empty() || lost || streams;
        // A datagram with an Initial packet which counts on this one to fill
        // it gets it, whatever the window says.
        let fills = *pad && datagram.len() < INITIAL_DATAGRAM_MIN;
        if !(cc || probe || must_ack || fills || (waiting && self.recovery.room() > 0)) {
            return Outcome::Nothing;
        }
        let initial = space == Space::Initial;
        if initial && (self.side == Side::Client || !level.frames.is_empty() || probe) {
            if end.saturating_sub(datagram.len()) < INITIAL_DATAGRAM_MIN
                && datagram.len() < INITIAL_DATAGRAM_MIN
            {
                return Outcome::Stop;
            }
            if !probe
                && !cc
                && !level.frames.is_empty()
                && self.recovery.room() + (datagram.len() as u64) < INITIAL_DATAGRAM_MIN as u64
            {
                return Outcome::Stop;
            }
            *pad = true;
        }

        let version = self.version();
        let (dcid, scid) = (self.dcid, self.scid);
        let token = match (self.side, space) {
            (Side::Client, Space::Initial) if !self.retry_token.is_empty() => {
                self.retry_token.clone()
            }
            (Side::Client, Space::Initial) => self.token.clone(),
            _ => Vec::new(),
        };
        let zero_rtt = application && self.sends_early();
        let head = if application && !zero_rtt {
            Head::Short {
                dcid: &dcid,
                spin: self.spin,
                key_phase: self.one_rtt.as_ref().is_some_and(|k| k.phase()),
            }
        } else {
            Head::Long {
                packet_type: if zero_rtt {
                    PacketType::ZeroRtt
                } else {
                    packet_type(space)
                },
                version,
                dcid: &dcid,
                scid: &scid,
                token: &token,
            }
        };
        let outgoing = Outgoing {
            head,
            packet_number: self.recovery.next_packet_number(space),
            largest_acked: self.recovery.largest_acknowledged(space),
        };
        let mut available = end.saturating_sub(datagram.len());
        if !probe && !cc && waiting {
            let window = usize::try_from(self.recovery.room()).unwrap_or(usize::MAX);
            available = available.min(window);
        }
        // Not even an empty packet fits.
        if outgoing.frame_room(available) < 4 {
            return Outcome::Nothing;
        }
        let room = outgoing.frame_room(available);
        // A short header says nothing about how long the packet is: its
        // frames go straight into the datagram.
        let in_place = matches!(outgoing.head, Head::Short { .. });
        let start = datagram.len();
        let bytes = if in_place {
            outgoing.start_short(datagram);
            std::mem::take(datagram)
        } else {
            let mut bytes = PAYLOAD.take();
            bytes.clear();
            bytes.reserve(room);
            bytes
        };
        let mut payload = Payload {
            room,
            base: bytes.len(),
            bytes,
            frames: Vec::new(),
            eliciting: false,
        };

        // ACK first; a PTO probe goes without one.
        let mut largest_acked = None;
        let s = &mut self.spaces[space as usize];
        if (must_ack || s.ack_required) && !probe {
            if s.new_largest {
                s.new_largest = false;
                s.ack_delay = ack_delay_field(
                    now.ms.wrapping_sub(s.largest_at),
                    self.peer_params.ack_delay_exponent,
                );
            }
            let length = s.ranges.frame_len(s.ack_delay);
            if length != 0 && length <= payload.left() {
                s.ranges.write_frame(s.ack_delay, &mut payload.bytes);
                largest_acked = s.ranges.largest();
            }
        }

        let mut taken = 0;
        let mut new = false;
        if cc {
            payload.push(&Frame::close(self.error, packet_type(space)));
        } else {
            if probe && level.frames.is_empty() && !waiting && payload.push(&Frame::Ping) {
                payload.frames.push(Sent::Ping);
            }
            let data = !level.paced || probe;
            (taken, new) = self.build_frames(level, lost, streams, data, &mut payload);
        }
        let padding = *pad && (cc || last || !level.frames.is_empty() || level.probe);
        if payload.written().is_empty() && !padding {
            if in_place {
                *datagram = payload.bytes;
                datagram.truncate(start);
            }
            if probe {
                let left = self.recovery.probes(space) - 1;
                self.recovery.set_probes(space, left);
            }
            return Outcome::Nothing;
        }

        if self.watch.is_some() {
            self.tell(Note::Building {
                space,
                probes: self.recovery.pto_count(),
                window: self.recovery.cwnd(),
                in_flight: Space::ALL
                    .iter()
                    .map(|&s| self.recovery.bytes_in_flight(s))
                    .sum(),
                space_in_flight: self.recovery.bytes_in_flight(space),
                probing: self.recovery.probes(space),
                ack_due: self.spaces[space as usize].ack_required,
            });
        }
        let told = self.watch.as_ref().map(|_| payload.written().to_vec());
        if in_place {
            *datagram = std::mem::take(&mut payload.bytes);
        }
        let written = {
            let keys = match space {
                Space::Initial => self.negotiated_initial.as_ref().or(self.initial.as_ref()),
                Space::Handshake => self.handshake.as_ref(),
                Space::Application => None,
            };
            let keys = match &self.early {
                Some(early) if zero_rtt => Some(early),
                _ => keys.map(|keys| &keys.local),
            };
            match (keys, &mut self.one_rtt) {
                (Some(mut keys), _) if in_place => {
                    outgoing.finish_short(datagram, start, padding, &mut keys)
                }
                (Some(mut keys), _) => outgoing.write(datagram, &payload.bytes, padding, &mut keys),
                (None, Some(one_rtt)) if application && in_place => {
                    outgoing.finish_short(datagram, start, padding, one_rtt)
                }
                (None, Some(one_rtt)) if application => {
                    outgoing.write(datagram, &payload.bytes, padding, one_rtt)
                }
                _ => {
                    datagram.truncate(start);
                    return Outcome::Nothing;
                }
            }
        };
        let Ok(length) = written else {
            datagram.truncate(start);
            return Outcome::Nothing;
        };
        let held = &mut self.spaces[space as usize].ack_only;
        let record = payload.eliciting || *held < ACK_ONLY_RECORDS;
        if record && !payload.eliciting {
            *held += 1;
        }
        // What is not remembered cannot take room in the window.
        let in_flight = record && (payload.eliciting || padding);
        self.recovery
            .on_packet_built(space, length as u32, in_flight, payload.eliciting);
        self.amplification.prepare(length);
        if self.may_send() == Some(0) {
            self.recovery.path.amplification_reached = true;
        }
        if largest_acked.is_some() {
            let s = &mut self.spaces[space as usize];
            s.ack_required = false;
            s.eliciting = 0;
            self.ack_timer_fired = false;
            if self.idle.ack != ETERNITY {
                self.idle.ack = ETERNITY;
                self.idle.task = self.idle.expire;
            }
        }
        if let (Some(watch), Some(bytes)) = (&self.watch, told) {
            let reader = match self.side {
                Side::Client => Side::Server,
                Side::Server => Side::Client,
            };
            let kind = if zero_rtt {
                PacketType::ZeroRtt
            } else {
                packet_type(space)
            };
            let number = outgoing.packet_number;
            super::watch::built(watch, &bytes, kind, reader, space, number);
        }
        if !in_place {
            PAYLOAD.set(payload.bytes);
        }
        let carried = Carried {
            frames: payload.frames,
            probe: level.probe,
        };
        let mut packet = SentPacket::new(outgoing.packet_number, length as u32, carried);
        packet.ack_eliciting = payload.eliciting;
        packet.in_flight = in_flight;
        packet.largest_acked = largest_acked;
        packet.coalesced = start != 0;
        let more = !level.probe
            && !cc
            && taken > 0
            && (!level.frames.is_empty()
                || (lost && self.streams.has_lost())
                || (streams
                    && self.recovery.room() >= MUX_MIN_ROOM
                    && if level.paced {
                        self.streams.wants_to_send_ends()
                    } else {
                        self.streams.wants_to_send()
                    }));
        Outcome::Packet {
            built: Built {
                space,
                packet,
                closes: cc,
                record,
            },
            more,
            new,
        }
    }

    /// Moves what fits of the level's frames into `payload`, then the streams'
    /// lost and new data. Returns how many were taken and whether new data is
    /// among them.
    fn build_frames(
        &mut self,
        level: &mut Level<S::Record>,
        lost: bool,
        new_data: bool,
        data: bool,
        payload: &mut Payload<S::Record>,
    ) -> (usize, bool) {
        let before = payload.frames.len();
        let mut records = std::mem::take(&mut self.scratch.records);
        records.clear();
        let mut kept = VecDeque::new();
        for frame in std::mem::take(&mut level.frames) {
            match frame {
                Sent::Control(frame) => {
                    if !frame.acked.get()
                        && let Some(rest) = self.build_control(level.space, frame, payload)
                    {
                        kept.push_back(Sent::Control(rest));
                    }
                }
                Sent::Stream(record) => {
                    let had = payload.frames.len();
                    let room = payload.left();
                    self.streams
                        .resend(&record, room, &mut payload.bytes, &mut records);
                    payload.frames.extend(records.drain(..).map(Sent::Stream));
                    payload.eliciting |= payload.frames.len() > had;
                }
                Sent::Ping => {}
            }
        }
        level.frames = kept;
        if lost {
            let room = payload.left();
            self.streams
                .fill_lost(room, &mut payload.bytes, &mut records);
            payload.eliciting |= !records.is_empty();
            payload.frames.extend(records.drain(..).map(Sent::Stream));
        }
        let mut new = false;
        if new_data {
            let room = payload.left();
            // A client which gives a stream up before its handshake is over
            // says so only with 1-RTT keys, and what comes behind waits too.
            let done = if self.sends_early() {
                self.streams.wants_to_send_ends()
            } else {
                self.streams
                    .fill_ends(room, &mut payload.bytes, &mut records)
            };
            let ends = records.len();
            if !done && data {
                let room = payload.left();
                self.streams.fill(room, &mut payload.bytes, &mut records);
            }
            // Only stream data counts for the pacer.
            new = records.len() > ends;
            payload.eliciting |= !records.is_empty();
            payload.frames.extend(records.drain(..).map(Sent::Stream));
        }
        self.scratch.records = records;
        (payload.frames.len() - before, new)
    }

    /// Returns what of `frame` did not fit.
    fn build_control(
        &mut self,
        space: Space,
        frame: Frm,
        payload: &mut Payload<S::Record>,
    ) -> Option<Frm> {
        let s = &self.spaces[space as usize];
        let built = match frame.what {
            Control::Crypto { offset, length } => {
                let from = usize::try_from(offset).ok()?;
                let data = s.crypto_tx.get(from..from.checked_add(length)?)?;
                let whole = Frame::Crypto { offset, data };
                let Some(take) = whole.part(payload.left(), length) else {
                    return Some(frame);
                };
                if take < length {
                    let (head, _) = whole.split(take)?;
                    payload.push(&head);
                    payload.frames.push(Sent::Control(Frm {
                        what: Control::Crypto {
                            offset,
                            length: take,
                        },
                        losses: frame.losses,
                        acked: Default::default(),
                    }));
                    return Some(Frm {
                        what: Control::Crypto {
                            offset: offset + take as u64,
                            length: length - take,
                        },
                        ..frame
                    });
                }
                payload.push(&whole)
            }
            Control::HandshakeDone => payload.push(&Frame::HandshakeDone),
            Control::NewToken => payload.push(&Frame::NewToken { token: &self.token }),
            Control::NewConnectionId(sequence) => {
                let issued = self.cids.get(sequence)?;
                payload.push(&Frame::NewConnectionId(NewConnectionId {
                    sequence,
                    retire_prior_to: 0,
                    cid: issued.cid,
                    reset_token: issued.reset_token,
                }))
            }
        };
        if !built {
            return Some(frame);
        }
        payload.frames.push(Sent::Control(frame));
        None
    }

    /// The datagram with `packets` leaves.
    fn sent(&mut self, packets: &mut Vec<Built<S::Record>>, datagram: &[u8], now: Time) {
        // An Initial packet knows the Handshake packet behind it.
        let handshake = packets
            .iter()
            .find(|b| b.space == Space::Handshake)
            .map(|b| b.packet.pn);
        self.counters.sent_bytes += datagram.len() as u64;
        let mut closes = false;
        let mut client_handshake = false;
        let mut eliciting = false;
        for built in &mut *packets {
            if built.space == Space::Initial {
                built.packet.followed_by = handshake;
            }
        }
        self.tell(Note::Datagram);
        let mut timed = false;
        for built in packets.drain(..) {
            self.counters.sent_packets += 1;
            closes |= built.closes;
            client_handshake |= self.side == Side::Client && built.space == Space::Handshake;
            eliciting |= built.packet.ack_eliciting;
            for frame in &built.packet.frames.frames {
                if let Sent::Control(Frm {
                    what: Control::NewConnectionId(sequence),
                    ..
                }) = frame
                {
                    self.cids.mark_sent(*sequence);
                }
            }
            if let Some(watch) = &self.watch {
                watch(Note::Sent {
                    space: built.space,
                    number: built.packet.pn,
                    length: datagram.len() as u64,
                    ack: built.packet.largest_acked.is_some(),
                    probes: self.recovery.pto_count(),
                    window: self.recovery.cwnd(),
                    in_flight: Space::ALL
                        .iter()
                        .map(|&s| self.recovery.bytes_in_flight(s))
                        .sum(),
                    sent_bytes: self.counters.sent_bytes,
                    received_bytes: self.counters.received_bytes,
                });
            }
            if built.record {
                timed |= built.packet.in_flight_len() != 0;
                self.recovery.on_packet_sent(built.space, built.packet, now);
            }
        }
        if timed {
            self.tell_timer(now.ms);
        }
        if eliciting && self.idle.restarted_after_read {
            self.rearm_idle(now.ms, false, false);
        }
        if closes {
            self.immediate_close = false;
            if self.phase == Phase::Open {
                self.phase = Phase::Closing;
                self.close_datagram = datagram.to_vec();
                self.rearm_idle(now.ms, false, false);
            }
        }
        if client_handshake {
            self.discard(Space::Initial, now);
        }
    }
}
