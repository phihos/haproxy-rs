//! Building frames: what goes out next (`qcc_io_send()`,
//! `qcc_build_frms()`), what is sent again after a loss or for a probe, and
//! what an acknowledgement releases.
//!
//! C sends each frame of flow control, each RESET_STREAM and each
//! STOP_SENDING in a packet of its own, before any stream data; a call of
//! `fill` gives at most one of them.

use std::cell::{Cell, OnceCell};
use std::rc::Rc;

use super::Mux;
use super::Step;
use super::watch::tell_holding;
use crate::frame::{Frame, Stream as StreamFrame};

/// How many frames of flow control may wait before a newer one replaces an
/// older one.
pub(super) const MAX_CONTROL: usize = 1024;

/// The frames of flow control and of the ends of streams.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Control {
    MaxData { max: u64 },
    MaxStreamData { id: u64, max: u64 },
    MaxStreams { max: u64 },
    Reset { id: u64, code: u64, final_size: u64 },
    StopSending { id: u64, code: u64 },
}

impl Control {
    fn frame(self) -> Frame<'static> {
        match self {
            Self::MaxData { max } => Frame::MaxData { max },
            Self::MaxStreamData { id, max } => Frame::MaxStreamData { id, max },
            Self::MaxStreams { max } => Frame::MaxStreams {
                bidirectional: true,
                max,
            },
            Self::Reset {
                id,
                code,
                final_size,
            } => Frame::ResetStream {
                id,
                code,
                final_size,
            },
            Self::StopSending { id, code } => Frame::StopSending { id, code },
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum What {
    Control(Control),
    /// A STREAM frame.
    Data {
        id: u64,
        offset: u64,
        length: u64,
        fin: bool,
    },
}

/// A STREAM frame which is to be sent.
#[derive(Clone, Copy, Debug)]
pub(super) struct Planned {
    id: u64,
    offset: u64,
    length: u64,
    fin: bool,
}

/// Whether a frame has been acknowledged, shared with the copies made of it for
/// probes. Most frames get none, so nothing is made for them.
#[derive(Debug, Default)]
struct Acked(OnceCell<Rc<Cell<bool>>>);

impl Acked {
    fn get(&self) -> bool {
        self.0.get().is_some_and(|flag| flag.get())
    }

    /// Tells the copies, if there are any: the frame itself is dropped here.
    fn set(&self) {
        if let Some(flag) = self.0.get() {
            flag.set(true);
        }
    }
}

impl Clone for Acked {
    fn clone(&self) -> Self {
        Self(OnceCell::from(self.0.get_or_init(Rc::default).clone()))
    }
}

/// What a sent packet carried of the streams.
#[derive(Clone, Debug)]
pub struct Record {
    what: What,
    /// How often it was lost.
    losses: u32,
    /// Shared with the copies made for probes.
    acked: Acked,
}

impl Record {
    fn new(what: What) -> Self {
        Self {
            what,
            losses: 0,
            acked: Acked::default(),
        }
    }
}

/// Appends `frame` if all of it fits in `room` more bytes.
fn put(frame: &Frame<'_>, room: usize, out: &mut Vec<u8>) -> bool {
    let start = out.len();
    frame.write(out);
    if out.len() - start <= room {
        return true;
    }
    out.truncate(start);
    false
}

/// Appends as much of a STREAM frame as fits; the bytes of data it took. `data`
/// is what there is room for of the `length` bytes to be sent. With `framed`,
/// the frame goes into a packet and a cut is one of [`Frame::part`]'s.
fn put_stream(
    id: u64,
    offset: u64,
    (data, length): (&[u8], u64),
    fin: bool,
    framed: bool,
    room: usize,
    out: &mut Vec<u8>,
) -> Option<usize> {
    let whole = Frame::Stream(StreamFrame {
        id,
        offset,
        fin,
        with_length: true,
        data,
    });
    let take = if framed {
        whole.part(room, usize::try_from(length).unwrap_or(usize::MAX))?
    } else {
        whole.fit(room)?.1
    };
    if take < data.len() {
        if take == 0 {
            return None;
        }
        put(&whole.split(take)?.0, room, out).then_some(take)
    } else {
        put(&whole, room, out).then_some(take)
    }
}

impl Mux {
    pub(super) fn queue_control(&mut self, frame: Control) {
        if self.control.len() >= MAX_CONTROL {
            // One which this makes needless, or which is about a stream that
            // is gone.
            let needless = self.control.iter().position(|(number, old)| match old {
                Control::MaxStreamData { id, .. } => self
                    .streams
                    .get(id)
                    .is_none_or(|s| s.max_data_frame != Some(*number)),
                _ => std::mem::discriminant(old) == std::mem::discriminant(&frame),
            });
            if let Some(at) = needless {
                self.control.remove(at);
            }
        }
        self.control.push_back((self.control_count, frame));
        self.control_count += 1;
    }

    /// Registers a stream which has something to send, RESET_STREAM and
    /// STOP_SENDING before the others (`_qcc_send_stream()`).
    pub(super) fn schedule(&mut self, id: u64, urgent: bool) {
        self.tell(Step::ResettingFrames, None);
        self.pending.clear();
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        if urgent {
            self.sending.remove(&mut stream.send_at);
            stream.send_at = Some(self.sending.push_front(id));
        } else if stream.send_at.is_none() {
            stream.send_at = Some(self.sending.push_back(id));
        }
    }

    /// Whether there is something which pacing does not hold back.
    pub(super) fn has_ends(&self) -> bool {
        !self.control.is_empty()
            || self.sending.items.values().any(|id| {
                self.streams
                    .get(id)
                    .is_some_and(|s| s.flags.to_reset || s.flags.to_stop_sending)
            })
    }

    pub(super) fn has_new(&self) -> bool {
        if !self.control.is_empty() || !self.pending.is_empty() {
            return true;
        }
        let connection = !self.credit.real_blocked();
        self.sending.items.values().any(|id| {
            let Some(stream) = self.streams.get(id) else {
                return false;
            };
            if stream.flags.to_reset || stream.flags.to_stop_sending {
                return true;
            }
            connection
                && !stream.credit.real_blocked()
                && (self.unsent(*id) != 0 || stream.flags.fin)
        })
    }

    /// The bytes of `id` accepted but not sent.
    pub(super) fn unsent(&self, id: u64) -> u64 {
        let sent = self.streams.get(&id).map_or(0, |s| s.credit.real);
        self.tx.get(&id).map_or(0, |desc| desc.unsent(sent))
    }

    pub(super) fn send_new(&mut self, room: usize, out: &mut Vec<u8>, records: &mut Vec<Record>) {
        if self.send_control(room, out, records) || self.send_ends(room, out, records) {
            return;
        }
        self.send_data(room, out, records, false);
    }

    /// One frame of at most `room` bytes, for a connection without packets
    /// (`qcc_qmux_send_frames()`): false if there is none to send. What it
    /// carried is told as acknowledged by the caller, which has put it on a
    /// reliable transport.
    pub fn fill_record(
        &mut self,
        room: usize,
        out: &mut Vec<u8>,
        records: &mut Vec<Record>,
    ) -> bool {
        let start = out.len();
        if self.error.is_none()
            && !self.send_control(room, out, records)
            && !self.send_ends(room, out, records)
        {
            self.send_data(room, out, records, true);
        }
        out.len() != start
    }

    /// The oldest frame of flow control. `true` if there is one.
    pub(super) fn send_control(
        &mut self,
        room: usize,
        out: &mut Vec<u8>,
        records: &mut Vec<Record>,
    ) -> bool {
        if let Some(&(number, frame)) = self.control.front() {
            if put(&frame.frame(), room, out) {
                self.control.pop_front();
                if let Control::MaxStreamData { id, .. } = frame
                    && let Some(stream) = self.streams.get_mut(&id)
                    && stream.max_data_frame == Some(number)
                {
                    stream.max_data_frame = None;
                }
                records.push(Record::new(What::Control(frame)));
            }
            return true;
        }
        false
    }

    /// RESET_STREAM and STOP_SENDING (`qcc_emit_rs_ss()`), one at most.
    /// `true` if there is nothing else to do in this packet.
    pub(super) fn send_ends(
        &mut self,
        room: usize,
        out: &mut Vec<u8>,
        records: &mut Vec<Record>,
    ) -> bool {
        let mut at = None;
        while let Some((place, id)) = self.sending.after(at) {
            at = Some(place);
            let Some(stream) = self.streams.get_mut(&id) else {
                self.sending.items.remove(&place);
                continue;
            };
            let flags = stream.flags;
            if !(flags.to_stop_sending || flags.to_reset || flags.unrestricted) {
                break;
            }
            if flags.to_stop_sending {
                // Of no use once all has arrived.
                let needed = !stream.closed_remote();
                let frame = Control::StopSending {
                    id,
                    code: stream.stop_code,
                };
                if needed {
                    if !put(&frame.frame(), room, out) {
                        return true;
                    }
                    records.push(Record::new(What::Control(frame)));
                }
                stream.flags.to_stop_sending = false;
                if !flags.to_reset {
                    self.sending.remove(&mut stream.send_at);
                    let fin = stream.flags.fin;
                    let completed = stream.completed();
                    if fin || self.unsent(id) != 0 {
                        self.schedule(id, flags.unrestricted);
                    } else if completed {
                        self.queue_purge(id, Step::PurgeEnds);
                    }
                }
                if needed {
                    return true;
                }
            }
            if flags.to_reset {
                let Some(mut stream) = self.streams.get_mut(&id) else {
                    continue;
                };
                let frame = Control::Reset {
                    id,
                    code: stream.reset_code,
                    final_size: stream.credit.real,
                };
                if !put(&frame.frame(), room, out) {
                    return true;
                }
                records.push(Record::new(What::Control(frame)));
                tell_holding!(self, stream, id, return true, {
                    self.tell(Step::ClosingLocal, Some(id))
                });
                Self::close_local(stream, id);
                stream.flags.to_reset = false;
                self.sending.remove(&mut stream.send_at);
                if stream.completed() {
                    self.queue_purge(id, Step::PurgeEnds);
                }
                return true;
            }
        }
        false
    }

    /// Decides which STREAM frames go out next, one for each stream as far
    /// as the flow control goes (`qcc_build_frms()`). They stay decided until
    /// sent, unless something changes what would be sent.
    fn build(&mut self) {
        // What the connection still allows, and what of it is spoken for.
        let window = self.credit.window();
        let mut total = 0;
        let planned = self.pending.len();
        for &id in self.sending.items.values() {
            let Some(stream) = self.streams.get(&id) else {
                continue;
            };
            if stream.flags.to_reset
                || stream.flags.to_stop_sending
                || self.credit.real_blocked()
                || stream.credit.real_blocked()
                || total >= window
            {
                continue;
            }
            let unsent = self.unsent(id);
            let length = unsent.min(stream.credit.window()).min(window - total);
            let fin = stream.flags.fin && length == unsent;
            if length == 0 && !fin {
                continue;
            }
            total += length;
            self.pending.push_back(Planned {
                id,
                offset: stream.credit.real,
                length,
                fin,
            });
            self.tell(Step::Sending, Some(id));
        }
        // Who was served waits behind those which were not.
        for &Planned { id, length, .. } in self.pending.range(planned..) {
            if length != 0
                && let Some(stream) = self.streams.get_mut(&id)
            {
                self.sending.remove(&mut stream.send_at);
                stream.send_at = Some(self.sending.push_back(id));
            }
        }
    }

    /// Whether a cut keeps both parts at [`crate::frame::MIN_PART`] bytes.
    fn keeps_parts(&self) -> bool {
        #[cfg(test)]
        if self.cuts_anywhere {
            return false;
        }
        true
    }

    /// Emits what fits of the planned STREAM frames.
    pub(super) fn send_data(
        &mut self,
        mut room: usize,
        out: &mut Vec<u8>,
        records: &mut Vec<Record>,
        single: bool,
    ) {
        if self.pending.is_empty() {
            self.build();
        }
        let framed = !single && self.keeps_parts();
        for _ in 0..self.pending.len() {
            let Some(mut frame) = self.pending.pop_front() else {
                break;
            };
            let Planned {
                id,
                offset,
                length,
                fin,
            } = frame;
            let data = match self.tx.get(&id) {
                Some(desc) if length != 0 => desc.data(offset, length, room, &mut self.joined),
                _ => Some(&[][..]),
            };
            let Some(data) = data else {
                continue;
            };
            let start = out.len();
            let Some(take) = put_stream(id, offset, (data, length), fin, framed, room, out) else {
                self.pending.push_back(frame);
                continue;
            };
            let take = take as u64;
            room = room.saturating_sub(out.len() - start);
            records.push(Record::new(What::Data {
                id,
                offset,
                length: take,
                fin: fin && take == length,
            }));
            if take < length {
                frame.offset += take;
                frame.length -= take;
                // Without packets to fill, the rest of a frame follows it.
                if single {
                    self.pending.push_front(frame);
                } else {
                    self.pending.push_back(frame);
                }
            }
            self.sent_data(id, offset, take);
            if single {
                break;
            }
        }
    }

    /// New data of `id` from `offset` is on its way (`qcm_ctrl_send()`).
    fn sent_data(&mut self, id: u64, offset: u64, length: u64) {
        let Some(mut stream) = self.streams.get_mut(&id) else {
            return;
        };
        let end = offset + length;
        if length != 0 && end <= stream.credit.real {
            return;
        }
        tell_holding!(self, stream, id, return, self.opening(id));
        stream.open();
        let more = end - stream.credit.real;
        if more != 0 {
            self.credit.real += more;
            stream.credit.real += more;
            let blocked = stream.flags.blocked_room;
            let stream_full = stream.credit.real_blocked();
            if self.credit.real_blocked() {
                self.tell(Step::ConnectionFull, None);
            }
            if stream_full {
                self.tell(Step::StreamFull, Some(id));
            }
            let full = self
                .tx
                .get(&id)
                .and_then(|d| d.active_buffer())
                .is_some_and(|b| b.data.len() >= b.size as usize);
            if self.unsent(id) == 0 && (full || blocked) {
                self.release_buffer(id);
                if let Some(stream) = self.streams.get_mut(&id) {
                    stream.flags.blocked_room = false;
                }
                self.writable(id);
            }
        }
        let active = self.tx.get(&id).is_some_and(|d| d.active);
        if active && self.unsent(id) != 0 {
            return;
        }
        let Some(mut stream) = self.streams.get_mut(&id) else {
            return;
        };
        self.sending.remove(&mut stream.send_at);
        tell_holding!(
            self,
            stream,
            id,
            return,
            self.tell(Step::SentDone, Some(id))
        );
        // All is sent: the stream closes if nothing can follow.
        if stream.flags.fin
            || stream.flags.detached
            || (!stream.attached && stream.flags.received_reset)
        {
            tell_holding!(self, stream, id, return, {
                self.tell(Step::ClosingLocal, Some(id))
            });
            Self::close_local(stream, id);
            if stream.flags.fin {
                stream.flags.fin = false;
                if let Some(desc) = self.tx.get_mut(&id) {
                    desc.wait_fin = true;
                }
            }
            if stream.completed() {
                self.queue_purge(id, Step::PurgeSent);
            }
        }
    }

    /// Whether all of a STREAM frame is acknowledged, and if not where what is
    /// missing starts (`qc_stream_frm_is_acked()`).
    fn missing(&self, id: u64, offset: u64, length: u64, fin: bool) -> Option<(u64, u64)> {
        let desc = self.tx.get(&id)?;
        let end = offset + length;
        if end < desc.ack_offset || (end == desc.ack_offset && (!fin || !desc.wait_fin)) {
            return None;
        }
        let from = offset.max(desc.ack_offset);
        Some((from, end - from))
    }

    pub(super) fn acked_already(&self, record: &Record) -> bool {
        record.acked.get()
            || match record.what {
                What::Control(_) => false,
                What::Data {
                    id,
                    offset,
                    length,
                    fin,
                } => self.missing(id, offset, length, fin).is_none(),
            }
    }

    pub(super) fn acknowledge(&mut self, record: Record) {
        record.acked.set();
        if let What::Data {
            id,
            offset,
            length,
            fin,
        } = record.what
        {
            self.ack_data(id, offset, length, fin);
        }
    }

    pub(super) fn declare_lost(&mut self, mut record: Record) -> bool {
        if self.acked_already(&record) {
            return true;
        }
        record.losses += 1;
        let keep = record.losses < self.settings.max_frame_loss;
        self.lost.push_back(record);
        keep
    }

    /// Appends what fits of a frame sent before; returns the part which did
    /// not fit.
    fn again(
        &mut self,
        record: Record,
        room: usize,
        out: &mut Vec<u8>,
        records: &mut Vec<Record>,
    ) -> Option<Record> {
        if self.acked_already(&record) {
            return None;
        }
        let framed = self.keeps_parts();
        match record.what {
            What::Control(frame) => {
                if !put(&frame.frame(), room, out) {
                    return Some(record);
                }
                records.push(record);
                None
            }
            What::Data {
                id,
                offset,
                length,
                fin,
            } => {
                let (from, length) = self.missing(id, offset, length, fin)?;
                let data = match self.tx.get(&id) {
                    Some(desc) if length != 0 => desc.data(from, length, room, &mut self.joined)?,
                    _ => &[],
                };
                let Some(take) = put_stream(id, from, (data, length), fin, framed, room, out)
                else {
                    return Some(record);
                };
                let take = take as u64;
                let what = |offset, length, fin| What::Data {
                    id,
                    offset,
                    length,
                    fin,
                };
                if take == length {
                    records.push(Record {
                        what: what(from, take, fin),
                        ..record
                    });
                    return None;
                }
                // Each part is acknowledged by itself. The one which leaves
                // is a new frame with no loss counted yet, what stays keeps
                // the count (`quic_strm_frm_split()`).
                records.push(Record {
                    what: what(from, take, false),
                    losses: 0,
                    acked: Acked::default(),
                });
                Some(Record {
                    what: what(from + take, length - take, fin),
                    losses: record.losses,
                    acked: Acked::default(),
                })
            }
        }
    }

    pub(super) fn send_lost(&mut self, room: usize, out: &mut Vec<u8>, records: &mut Vec<Record>) {
        let start = out.len();
        let mut kept = std::collections::VecDeque::new();
        while let Some(record) = self.lost.pop_front() {
            let left = room.saturating_sub(out.len() - start);
            if left == 0 {
                kept.push_back(record);
                break;
            }
            kept.extend(self.again(record, left, out, records));
        }
        kept.append(&mut self.lost);
        self.lost = kept;
    }

    pub(super) fn send_again(
        &mut self,
        record: &Record,
        room: usize,
        out: &mut Vec<u8>,
        records: &mut Vec<Record>,
    ) {
        // What does not fit in the probe is left out.
        let _ = self.again(record.clone(), room, out, records);
    }
}
