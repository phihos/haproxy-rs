//! What the application protocol does with the streams (`qcc_get_stream_txbuf()`,
//! `qcc_send_stream()`, `qcc_reset_stream()`, `qcc_abort_stream_read()`,
//! `qcs_attach_sc()`, `qcm_strm_detach()`, `qcs_destroy()`).

use super::Step;
use super::buffer;
use super::send::Control;
use super::tx::TxBuf;
use super::watch::tell_holding;
use super::{Mux, State};
use crate::error::ConnectionError;
use crate::varint;

/// What happened to a stream, for [`Mux::poll_event`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    /// The peer opened it.
    Opened(u64),
    /// There is data or the end of it to [`read`](Mux::read).
    Readable(u64),
    /// A [`write`](Mux::write) which was not taken whole may be tried again.
    Writable(u64),
    /// The peer's RESET_STREAM: nothing more is to be read.
    Reset { id: u64, code: u64 },
    /// The peer's STOP_SENDING: a RESET_STREAM is on its way, nothing more is
    /// to be written.
    StopSending { id: u64, code: u64 },
}

#[derive(Debug, Default)]
pub(super) struct Pending {
    pub opened: bool,
    pub readable: bool,
    pub writable: bool,
    pub reset: Option<u64>,
    pub stop_sending: Option<u64>,
    /// A write was not taken whole.
    pub waits_to_write: bool,
}

impl Pending {
    fn take(&mut self, id: u64) -> Option<Event> {
        if std::mem::take(&mut self.opened) {
            Some(Event::Opened(id))
        } else if let Some(code) = self.reset.take() {
            Some(Event::Reset { id, code })
        } else if let Some(code) = self.stop_sending.take() {
            Some(Event::StopSending { id, code })
        } else if std::mem::take(&mut self.readable) {
            Some(Event::Readable(id))
        } else if std::mem::take(&mut self.writable) {
            Some(Event::Writable(id))
        } else {
            None
        }
    }
}

/// Why no stream could be opened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenError {
    /// The peer allows no more for now.
    Limit,
    /// The connection is closing.
    Closing,
}

/// What `write_as` is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Raw,
    Head,
    Body,
    /// Of a body whose frames have their length in eight bytes.
    Forwarded,
}

/// The types of the HTTP/3 frames which the buffers know of.
const DATA_FRAME: u8 = 0x00;
const HEADERS_FRAME: u8 = 0x01;
/// The room C keeps for the header of a `DATA` frame.
const DATA_HEADER_ROOM: usize = 1 + 8;

/// The bytes of one write: lent, or a block which may be taken over, from the
/// offset on.
enum Source<'a> {
    Slice(&'a [u8]),
    Block(&'a mut Vec<u8>, usize),
}

impl Source<'_> {
    /// Empty once the block has been taken over.
    fn bytes(&self) -> &[u8] {
        match self {
            Source::Slice(data) => data,
            Source::Block(block, start) => block.get(*start..).unwrap_or_default(),
        }
    }

    /// Appends the `take` bytes from `at` to `buffer`.
    fn append(&mut self, buffer: &mut TxBuf, at: usize, take: usize) {
        match self {
            // What is left of the block goes as a whole.
            Source::Block(block, start) if *start + at + take == block.len() => {
                buffer.data.take(block, *start + at);
            }
            _ => buffer
                .data
                .extend(self.bytes().get(at..at + take).unwrap_or_default()),
        }
    }
}

impl Mux {
    pub(super) fn event(&mut self, id: u64, set: impl FnOnce(&mut Pending)) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        set(&mut stream.events);
        if stream.events_at.is_none() {
            stream.events_at = Some(self.events.push_back(id));
        }
    }

    pub(super) fn writable(&mut self, id: u64) {
        if self
            .streams
            .get(&id)
            .is_some_and(|s| s.events.waits_to_write)
        {
            self.event(id, |e| {
                e.waits_to_write = false;
                e.writable = true;
            });
        }
    }

    pub(super) fn wake_credit_waiters(&mut self) {
        while let Some(id) = self.credit_waiters.first() {
            if let Some(stream) = self.streams.get_mut(&id) {
                self.credit_waiters.remove(&mut stream.credit_wait_at);
            }
            self.writable(id);
        }
    }

    pub fn poll_event(&mut self) -> Option<Event> {
        while let Some(id) = self.events.first() {
            let stream = self.streams.get_mut(&id)?;
            if let Some(event) = stream.events.take(id) {
                return Some(event);
            }
            self.events.remove(&mut stream.events_at);
        }
        None
    }

    /// The data of `id` which can be read without a gap, and whether the
    /// stream ends behind it; `None` if the stream is over. To be read again
    /// after [`consume`](Self::consume) until it gives nothing.
    pub fn read(&self, id: u64) -> Option<(&[u8], bool)> {
        let stream = self.streams.get(&id)?;
        if stream.flags.read_aborted {
            return Some((&[], false));
        }
        if stream.flags.received_reset {
            return Some((&stream.left, false));
        }
        Some((stream.ready(), stream.closed_remote()))
    }

    /// Takes `length` bytes of what [`read`](Self::read) gave, which raises
    /// the peer's limits in time.
    pub fn consume(&mut self, id: u64, length: usize) {
        if let Some(stream) = self.streams.get_mut(&id)
            && stream.flags.received_reset
        {
            // Its flow control has been accounted for with the reset.
            stream.left.drain(..length.min(stream.left.len()));
            return;
        }
        self.consumed(id, length);
    }

    /// What [`read`](Self::read) gave cannot be used without what follows,
    /// and it may end at a border of the receive buffers: moves data across
    /// it. `true` if there is more to read now.
    pub fn need_more(&mut self, id: u64) -> bool {
        let size = crate::transport_params::stream_rx_bufsize(self.settings.bufsize);
        let Some(stream) = self.streams.get_mut(&id) else {
            return false;
        };
        let offset = stream.offset;
        if stream.buffers.len() < 2 {
            return false;
        }
        let ready = stream.ready().len() as u64;
        let mut two = stream.buffers.drain(..2);
        let (Some(mut buffer), Some(mut next)) = (two.next(), two.next()) else {
            return false;
        };
        drop(two);
        let first = buffer.base;
        let moved = first <= offset
            && offset + ready == buffer.end
            && buffer.take_over(&mut next, offset, size);
        buffer::put(&mut stream.buffers, buffer);
        if next.base < next.end {
            buffer::put(&mut stream.buffers, next);
        }
        if moved
            && stream.flags.size_known
            && stream
                .buffers
                .first()
                .is_some_and(|b| b.end == stream.offset_max)
        {
            self.close_remote(id);
        }
        moved
    }

    /// Opens a stream of ours (`qcc_init_stream_local()`).
    pub fn open(&mut self, bidirectional: bool) -> Result<u64, OpenError> {
        if self.error.is_some() {
            return Err(OpenError::Closing);
        }
        let (next, limit) = if bidirectional {
            (self.next_bidi, self.remote.streams_bidi)
        } else {
            (self.next_uni, self.remote.streams_uni)
        };
        if next / 4 >= limit {
            return Err(OpenError::Limit);
        }
        self.insert(next);
        self.tell(Step::OpenLocal, Some(next));
        if bidirectional {
            self.next_bidi += 4;
        } else {
            self.next_uni += 4;
        }
        Ok(next)
    }

    /// How many more bidirectional streams the peer lets us open
    /// (`qcc_fctl_avail_streams()`).
    pub fn openable(&self) -> u64 {
        self.remote.streams_bidi.saturating_sub(self.next_bidi / 4)
    }

    /// The application holds the stream from now: it is not forgotten before
    /// [`detach`](Self::detach). `true` if it is the last one which
    /// `stream.max-total` allows, after which C shuts the connection down.
    pub fn attach(&mut self, id: u64) -> bool {
        let last = self.server()
            && self.settings.max_total_streams != 0
            && id == (self.settings.max_total_streams - 1).saturating_mul(4);
        if let Some(stream) = self.streams.get_mut(&id)
            && stream.state != State::Closed
        {
            stream.attached = true;
        }
        last
    }

    /// The application is done with the stream (`qcm_strm_detach()`). One
    /// which is not closed for sending stays until it is: finish or reset it
    /// first.
    pub fn detach(&mut self, id: u64) {
        let error = self.error.is_some();
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        stream.attached = false;
        stream.events = Pending::default();
        if (!stream.closed_local() || stream.flags.to_stop_sending) && !error {
            stream.flags.detached = true;
            return;
        }
        self.destroy(id);
    }

    /// Forgets the streams which are over (`qcc_purge_streams()`).
    pub fn process(&mut self) {
        while let Some(id) = self.purge.first() {
            if self.streams.contains_key(&id) {
                self.tell(Step::Purging, Some(id));
                self.destroy(id);
            } else {
                self.purge.items.pop_first();
            }
        }
    }

    /// The bytes of streams which have left for the first time since this was
    /// last asked: what C counts as sent (`qcm_ctrl_send()`).
    pub fn take_sent(&mut self) -> u64 {
        let more = self.credit.real.saturating_sub(self.told);
        self.told = self.credit.real;
        more
    }

    /// How many streams have been forgotten. When it grows, the application
    /// drops what it keeps for those which [`Self::has`] no more.
    pub fn freed(&self) -> u64 {
        self.freed
    }

    /// Whether the stream `id` still exists.
    pub fn has(&self, id: u64) -> bool {
        self.streams.contains_key(&id)
    }

    /// `qcs_destroy()`
    fn destroy(&mut self, id: u64) {
        if self.error.is_none() {
            if !self.is_local(id) {
                self.release_remote(id);
            }
            let send_only = id & 2 != 0 && self.is_local(id);
            if let Some(stream) = self.streams.get(&id) {
                let (size_known, reset) = (stream.flags.size_known, stream.flags.received_reset);
                let unread = match self.released.credits_unread(reset, stream.closed_remote()) {
                    true => stream.offset_max.saturating_sub(stream.offset),
                    false => 0,
                };
                if !size_known && !send_only {
                    self.released.keep(id, stream.offset_max, stream.max_data);
                }
                if unread != 0 {
                    self.account_connection(unread);
                }
            }
        }
        self.free(id);
    }

    /// One of the peer's streams is over: more may be allowed
    /// (`qcc_release_remote_stream()`). Only for bidirectional ones.
    fn release_remote(&mut self, id: u64) {
        if id & 2 != 0 {
            return;
        }
        let max = match self.settings.max_total_streams {
            total if total != 0 && self.server() => total,
            _ => 1 << 60,
        };
        if self.local.streams_bidi >= max {
            return;
        }
        self.local.closed_bidi += 1;
        let closed = self.local.closed_bidi;
        if closed <= self.local.streams_bidi_window / 2 && closed + self.local.streams_bidi != max {
            return;
        }
        let open = self.local.streams_bidi_window.saturating_sub(closed);
        // With every stream closed the one not counted goes too.
        let non_extra = u64::from(open == 0);
        let more = if let Some(elasticity) = self.elasticity().cloned() {
            if self.local.streams_bidi_window > 1 {
                elasticity.release(closed - non_extra);
            }
            let desired = u32::try_from(self.local.streams_bidi_init).unwrap_or(u32::MAX);
            let allowed = u64::from(elasticity.max_streams(desired));
            if allowed <= open {
                self.local.streams_bidi_window = open;
                self.local.closed_bidi = 0;
                return;
            }
            let more = (allowed - open).min(max - self.local.streams_bidi);
            elasticity.commit(more - non_extra);
            self.local.streams_bidi_window = open + more;
            more
        } else {
            closed
        };
        self.queue_control(Control::MaxStreams {
            max: self.local.streams_bidi + more,
        });
        self.local.streams_bidi += more;
        self.local.closed_bidi = 0;
    }

    /// Takes data to send and, once all of it is taken, the end of the stream
    /// if `fin`. Returns the bytes taken, of which the first ones may pass the
    /// flow control limits. After a reset all is taken and dropped.
    pub fn write(&mut self, id: u64, data: &[u8], fin: bool) -> usize {
        self.write_as(id, Source::Slice(data), fin, Kind::Raw)
    }

    /// Whether bytes of `id` have been put into packets.
    pub fn has_left(&self, id: u64) -> bool {
        self.streams
            .get(&id)
            .is_some_and(|stream| stream.credit.real != 0)
    }

    /// Whether something of `id` was taken and has not left yet.
    pub fn pending(&self, id: u64) -> bool {
        self.unsent(id) != 0
    }

    /// [`Self::write`] for the frame which holds the head of a message: a new
    /// buffer for it is a small one if it fits (`h3_resp_headers_send()`), so
    /// that many responses fit the congestion window.
    pub fn write_head(&mut self, id: u64, data: &[u8], fin: bool) -> usize {
        self.write_as(id, Source::Slice(data), fin, Kind::Head)
    }

    /// [`Self::write_head`] of a block which may be taken over, which leaves
    /// it empty.
    pub fn write_head_block(&mut self, id: u64, block: &mut Vec<u8>, fin: bool) -> usize {
        self.write_as(id, Source::Block(block, 0), fin, Kind::Head)
    }

    /// [`Self::write`] for the body of an HTTP/3 message: each buffer gets
    /// what fits of it as a `DATA` frame of its own, so `data` is taken without
    /// frame headers (`h3_resp_data_send()`). Returns the bytes of the body
    /// taken.
    pub fn write_body(&mut self, id: u64, data: &[u8], fin: bool) -> usize {
        self.write_as(id, Source::Slice(data), fin, Kind::Body)
    }

    /// [`Mux::write_body`] with the longest form of the frames' lengths, as C
    /// writes what it fast-forwards.
    pub fn write_forwarded(&mut self, id: u64, data: &[u8], fin: bool) -> usize {
        self.write_as(id, Source::Slice(data), fin, Kind::Forwarded)
    }

    /// [`Self::write_body`], or [`Self::write_forwarded`] if `forwarded`, of
    /// what `block` holds from `start` on. The block is taken over where all
    /// of its rest goes into one buffer, and is left empty then.
    pub fn write_block(
        &mut self,
        id: u64,
        block: &mut Vec<u8>,
        start: usize,
        fin: bool,
        forwarded: bool,
    ) -> usize {
        let kind = if forwarded {
            Kind::Forwarded
        } else {
            Kind::Body
        };
        self.write_as(id, Source::Block(block, start), fin, kind)
    }

    fn write_as(&mut self, id: u64, data: Source<'_>, fin: bool, kind: Kind) -> usize {
        if self.error.is_some() {
            return 0;
        }
        let local = self.is_local(id);
        let Some(stream) = self.streams.get_mut(&id) else {
            return 0;
        };
        if id & 2 != 0 && !local {
            return 0;
        }
        // Asked before the block may be taken over.
        let length = data.bytes().len();
        if stream.closed_local() || stream.flags.to_reset {
            return length;
        }
        let mut taken = 0;
        // With the frame headers.
        let mut wire = 0;
        if length != 0 {
            stream.events.waits_to_write = true;
            if stream.room_wait_at.is_some() {
                return 0;
            }
            if self.credit.soft_blocked() {
                if stream.credit_wait_at.is_none() {
                    stream.credit_wait_at = Some(self.credit_waiters.push_back(id));
                }
                return 0;
            }
            if stream.credit.soft_blocked() || stream.flags.blocked_room {
                return 0;
            }
            (taken, wire) = self.buffer_data(id, data, kind);
        }
        let fin = fin && taken == length;
        let Some(stream) = self.streams.get_mut(&id) else {
            return taken;
        };
        if taken == length {
            stream.events.waits_to_write = false;
        }
        if fin {
            stream.flags.fin = true;
        }
        if taken != 0 || fin {
            stream.credit.soft += wire as u64;
            self.credit.soft += wire as u64;
            self.schedule(id, false);
        }
        taken
    }

    /// Copies what there is room for into send buffers. Returns the bytes
    /// taken of `data` and those put into the buffers for them.
    fn buffer_data(&mut self, id: u64, mut data: Source<'_>, kind: Kind) -> (usize, usize) {
        let small = self.settings.small;
        let head = kind == Kind::Head;
        let length = data.bytes().len();
        // The type of the frame which holds a head, and the size of its length.
        let framing = match data.bytes() {
            [HEADERS_FRAME, first, ..] if head => Some(1 << (first >> 6)),
            [HEADERS_FRAME] if head => Some(1),
            _ => None,
        };
        let size = if head && small != 0 && length <= small as usize {
            small
        } else {
            self.settings.bufsize
        };
        let (mut taken, mut wire) = (0, 0);
        while taken < length {
            let Some(stream) = self.streams.get_mut(&id) else {
                break;
            };
            let sent = stream.credit.real;
            let Some(desc) = self.tx.get_mut(&id) else {
                break;
            };
            if !desc.active {
                if !desc.unrestricted {
                    if self.window_full || self.in_flight >= self.window {
                        self.window_full = true;
                        stream.room_wait_at = Some(self.room_waiters.push_back(id));
                        break;
                    }
                    self.in_flight += u64::from(size);
                }
                // C's QMux has one buffer for a stream, which is only ever
                // given up for a full one: the frames of the body of a stream
                // whose head was small stay small.
                let size = match desc.kept {
                    0 => size,
                    kept if head && length > kept as usize => self.settings.bufsize,
                    kept => kept,
                };
                if self.reliable {
                    desc.kept = size;
                }
                // What is waiting in this call comes before.
                desc.alloc(sent + wire as u64, size);
            }
            // Bytes of this call are not sent, so they keep the buffer.
            let unsent = desc.unsent(sent);
            let Some(buffer) = desc.active_buffer_mut() else {
                break;
            };
            let free = (buffer.size as usize).saturating_sub(buffer.data.len());
            let mut room = free.saturating_sub(buffer.gap as usize);
            // A frame of the body needs room for the longest header and one
            // byte; what the gap holds is had by moving the data (C realigns).
            let framed = matches!(kind, Kind::Body | Kind::Forwarded);
            let least = if framed { DATA_HEADER_ROOM + 1 } else { 1 };
            if room < least && buffer.gap != 0 {
                buffer.gap = 0;
                room = free;
            }
            // A head is not split: what is left of this buffer is not used.
            if head && room < length - taken {
                room = 0;
            }
            if room < least {
                if unsent != 0 {
                    stream.flags.blocked_room = true;
                    break;
                }
                self.release_buffer(id);
                continue;
            }
            let fresh = buffer.data.is_empty();
            let take = if framed {
                let take = (room - DATA_HEADER_ROOM).min(length - taken);
                // The length, as a varint of eight bytes for what is forwarded.
                let size = match kind {
                    Kind::Forwarded => 8,
                    _ => varint::size(take as u64),
                };
                let tag = u64::from(size.trailing_zeros()) << (8 * size - 2);
                let prefix = (take as u64 | tag).to_be_bytes();
                wire += 1 + size;
                buffer.data.extend(&[DATA_FRAME]);
                buffer
                    .data
                    .extend(prefix.get(8 - size..).unwrap_or_default());
                take
            } else {
                room.min(length - taken)
            };
            data.append(buffer, taken, take);
            // The head of a `HEADERS` frame which opens a buffer.
            if let Some(framing) = framing
                && fresh
            {
                buffer.gap = 4u32.saturating_sub(framing);
            }
            taken += take;
            wire += take;
        }
        (taken, wire)
    }

    /// Gives up sending with RESET_STREAM (`qcc_reset_stream()`).
    pub fn reset(&mut self, id: u64, code: u64) {
        if id & 2 == 0 || self.is_local(id) {
            self.reset_stream(id, code);
        }
    }

    pub(super) fn reset_stream(&mut self, id: u64, code: u64) {
        let unsent = self.unsent(id);
        let server = self.server();
        let Some(mut stream) = self.streams.get_mut(&id) else {
            return;
        };
        if stream.flags.to_reset || stream.closed_local() {
            return;
        }
        tell_holding!(
            self,
            stream,
            id,
            return,
            self.tell(Step::ResetStream, Some(id))
        );
        stream.flags.to_reset = true;
        stream.reset_code = code;
        if !server {
            tell_holding!(self, stream, id, return, self.opening(id));
            stream.open();
        }
        // What is not sent goes, and no longer counts for the connection.
        if unsent != 0 {
            let blocked = self.credit.soft_blocked();
            if let Some(buffer) = self.tx.get_mut(&id).and_then(|d| d.active_buffer_mut()) {
                buffer
                    .data
                    .truncate(buffer.data.len().saturating_sub(unsent as usize));
            }
            stream.flags.fin = false;
            stream.credit.soft = stream.credit.real;
            self.credit.soft = self.credit.soft.saturating_sub(unsent);
            if blocked && !self.credit.soft_blocked() {
                self.wake_credit_waiters();
            }
        }
        self.schedule(id, true);
    }

    /// Whether a stream waits for the congestion window to leave room for
    /// its buffer (`QC_CF_CONN_FULL`).
    pub fn window_full(&self) -> bool {
        self.window_full
    }

    /// How many request streams the peer may have open, as it was last told
    /// (`ms_bidi_rel`).
    pub fn bidi_window(&self) -> u64 {
        self.local.streams_bidi_window
    }

    /// Stops reading with STOP_SENDING (`qcc_abort_stream_read()`).
    pub fn stop_sending(&mut self, id: u64, code: u64) {
        if id & 2 != 0 && self.is_local(id) {
            return;
        }
        let Some(mut stream) = self.streams.get_mut(&id) else {
            return;
        };
        if stream.flags.read_aborted || stream.closed_remote() {
            return;
        }
        tell_holding!(
            self,
            stream,
            id,
            return,
            self.tell(Step::AbortRead, Some(id))
        );
        stream.flags.to_stop_sending = true;
        stream.flags.read_aborted = true;
        stream.stop_code = code;
        self.schedule(id, true);
    }

    /// A RESET_STREAM or STOP_SENDING of the peer for `id` closes the
    /// connection with the application's error `code` (`h3_close()`).
    pub fn set_critical(&mut self, id: u64, code: u64) {
        if let Some(stream) = self.streams.get_mut(&id) {
            stream.critical = Some(code);
        }
    }

    /// The data of `id` is not held to the congestion window
    /// (`qcs_send_metadata()`), for control streams. Before the first write.
    pub fn set_unrestricted(&mut self, id: u64) {
        if let (Some(stream), Some(desc)) = (self.streams.get_mut(&id), self.tx.get_mut(&id))
            && desc.ack_offset == 0
            && desc.active_buffer().is_none()
        {
            stream.flags.unrestricted = true;
            desc.unrestricted = true;
        }
    }

    /// The streams go over a reliable byte stream (QMux): there is no
    /// congestion window, and a stream keeps the send buffer it has got.
    pub fn set_reliable(&mut self) {
        self.reliable = true;
        self.set_window(u64::MAX);
    }

    /// The congestion window, which bounds the send buffers; to be kept up to
    /// date.
    pub fn set_window(&mut self, window: u64) {
        self.window = window;
        if self.window_full {
            self.room_freed(0);
        }
    }

    /// The application closes the connection: nothing more is taken or sent.
    pub fn close(&mut self, error: ConnectionError) {
        self.error.get_or_insert(error);
    }

    /// The error the streams closed the connection with.
    pub fn error(&self) -> Option<ConnectionError> {
        self.error
    }

    /// The streams which are not over.
    pub fn open_streams(&self) -> usize {
        self.streams.len()
    }

    pub fn state(&self, id: u64) -> Option<State> {
        self.streams.get(&id).map(|s| s.state)
    }

    /// Frames refused for leaving too small a gap (`quic_ncbuf_gap_limit`).
    pub fn gap_limit(&self) -> u64 {
        self.gap_limit
    }
}
