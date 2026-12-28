//! The data sent on a stream until it is acknowledged (`struct
//! qc_stream_desc`), in buffers of `tune.bufsize` bytes, or of
//! `tune.bufsize.small` for a head which fits one.
//!
//! A buffer takes data until it has no room and all of it is sent; then it is
//! released, and another one can be had. The connection's buffers together
//! are held to the congestion window.

use std::collections::{BTreeMap, VecDeque};

use super::Mux;

/// The bytes of a buffer: contiguous, so that a frame can be taken from them
/// wherever it starts, and dropped from the front without moving the rest each
/// time.
#[derive(Debug, Default)]
pub(super) struct Bytes {
    store: Vec<u8>,
    /// What of `store` is dropped.
    head: usize,
}

impl Bytes {
    pub fn len(&self) -> usize {
        self.store.len() - self.head
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get(&self) -> &[u8] {
        self.store.get(self.head..).unwrap_or_default()
    }

    /// Appends `data`. `size` is what the buffer holds at most.
    pub fn extend(&mut self, data: &[u8], size: usize) {
        if self.store.len() + data.len() > size && self.head != 0 {
            self.store.drain(..self.head);
            self.head = 0;
        }
        self.store.extend_from_slice(data);
    }

    pub fn drop_front(&mut self, count: usize) {
        self.head += count.min(self.len());
        if self.head == self.store.len() {
            self.store.clear();
            self.head = 0;
        }
    }

    pub fn truncate(&mut self, length: usize) {
        self.store.truncate(self.head + length.min(self.len()));
    }
}

/// One buffer.
#[derive(Debug, Default)]
pub(super) struct TxBuf {
    /// The stream offset it was made for.
    offset: u64,
    /// The bytes it holds at most.
    pub size: u32,
    /// Bytes at its start which a head left unused: C writes the type and the
    /// length of `HEADERS` right before the block, behind room for the longest
    /// length (`res->head += 4 - frame_length_size`).
    pub gap: u32,
    /// What is not acknowledged in order: from the later of `offset` and the
    /// acknowledged offset of the stream.
    pub data: Bytes,
    /// Ranges acknowledged out of order: start to length and FIN.
    acked: BTreeMap<u64, (u64, bool)>,
    /// What of them is already counted as room.
    room: u64,
}

#[derive(Debug, Default)]
pub(super) struct TxStream {
    buffers: VecDeque<TxBuf>,
    /// The last buffer still takes data.
    pub active: bool,
    pub ack_offset: u64,
    /// The FIN is sent and not acknowledged.
    pub wait_fin: bool,
    /// The stream is over: forget this once all is acknowledged.
    released: bool,
    /// Not held to the congestion window.
    pub unrestricted: bool,
    /// The most buffers it has had.
    most: usize,
    /// When it was made, in milliseconds.
    pub born: u32,
}

impl TxStream {
    pub fn new(born: u32) -> TxStream {
        TxStream {
            born,
            ..TxStream::default()
        }
    }

    pub fn released(&self) -> bool {
        self.released
    }

    pub fn buffers(&self) -> super::dump::Buffers {
        super::dump::Buffers {
            count: self.buffers.len(),
            most: self.most,
            bytes: self.buffers.iter().map(|b| b.data.len() as u64).sum(),
        }
    }

    pub fn active_buffer(&self) -> Option<&TxBuf> {
        self.buffers.back().filter(|_| self.active)
    }

    pub fn active_buffer_mut(&mut self) -> Option<&mut TxBuf> {
        self.buffers.back_mut().filter(|_| self.active)
    }

    /// The stream offset of the first byte of the current buffer.
    fn base(&self) -> u64 {
        self.active_buffer()
            .map_or(0, |b| b.offset.max(self.ack_offset))
    }

    /// The bytes accepted but not sent, `sent` being the offset sent
    /// (`qcs_prep_bytes()`).
    pub fn unsent(&self, sent: u64) -> u64 {
        self.active_buffer().map_or(0, |buffer| {
            (buffer.data.len() as u64).saturating_sub(sent.saturating_sub(self.base()))
        })
    }

    /// The data at `offset`, of `length` bytes, of whichever buffer.
    pub fn data(&self, offset: u64, length: u64) -> Option<&[u8]> {
        let ack_offset = self.ack_offset;
        let buffer = self
            .buffers
            .iter()
            .rev()
            .find(|b| b.offset.max(ack_offset) <= offset)?;
        let from = (offset - buffer.offset.max(ack_offset)) as usize;
        let to = from.checked_add(length as usize)?;
        if to > buffer.data.len() {
            return None;
        }
        buffer.data.get().get(from..to)
    }

    pub fn alloc(&mut self, offset: u64, size: u32) {
        self.buffers.push_back(TxBuf {
            offset,
            size,
            ..TxBuf::default()
        });
        self.most = self.most.max(self.buffers.len());
        self.active = true;
    }

    fn done(&self) -> bool {
        self.released && !self.wait_fin && self.buffers.is_empty()
    }
}

#[cfg(test)]
impl TxStream {
    /// The line of C's dump of a stream descriptor.
    pub fn dump(&self, id: u64, out: &mut String) {
        use std::fmt::Write;

        let _ = write!(
            out,
            "t {id} {} {} {}",
            self.ack_offset,
            u8::from(self.wait_fin),
            u8::from(self.released)
        );
        for (at, buffer) in self.buffers.iter().enumerate() {
            let current = self.active && at + 1 == self.buffers.len();
            let _ = write!(
                out,
                " [{} {} {} {}",
                buffer.offset,
                buffer.data.len(),
                u8::from(current),
                buffer.room
            );
            for (start, (length, fin)) in &buffer.acked {
                let _ = write!(out, " {start}+{length}:{}", u8::from(*fin));
            }
            out.push(']');
        }
        out.push('\n');
    }
}

impl Mux {
    /// Buffers of `length` bytes are free again (`qcc_notify_buf()`).
    pub(super) fn room_freed(&mut self, length: u64) {
        self.in_flight = self.in_flight.saturating_sub(length);
        if self.in_flight >= self.window {
            return;
        }
        self.window_full = false;
        while let Some(id) = self.room_waiters.first() {
            if let Some(stream) = self.streams.get_mut(&id) {
                self.room_waiters.remove(&mut stream.room_wait_at);
            }
            self.writable(id);
        }
    }

    /// The current buffer takes no more data (`qc_stream_buf_release()`).
    pub(super) fn release_buffer(&mut self, id: u64) {
        let Some(desc) = self.tx.get_mut(&id) else {
            return;
        };
        let Some(buffer) = desc.active_buffer() else {
            return;
        };
        let room = u64::from(buffer.size).saturating_sub(buffer.data.len() as u64) + buffer.room;
        desc.active = false;
        if !desc.unrestricted && room != 0 {
            self.room_freed(room);
        }
    }

    /// Removes the buffer at `at` (`qc_stream_buf_free()`).
    fn free_buffer(&mut self, id: u64, at: usize) {
        let Some(desc) = self.tx.get_mut(&id) else {
            return;
        };
        let current = desc.active && at + 1 == desc.buffers.len();
        let Some(buffer) = desc.buffers.remove(at) else {
            return;
        };
        let room = if current {
            desc.active = false;
            u64::from(buffer.size)
        } else {
            buffer.data.len() as u64
        };
        if !desc.unrestricted && room != 0 {
            self.room_freed(room);
        }
    }

    /// Whether stream data waits for its acknowledgement, which a connection
    /// its application has left stays open for
    /// (`qc_check_close_on_released_mux()`).
    pub fn unacked(&self) -> bool {
        self.tx
            .values()
            .any(|stream| stream.buffers.iter().any(|b| !b.data.is_empty()))
    }

    /// The stream is over, `sent` being the offset sent: what is not sent goes,
    /// the rest waits for its acknowledgement (`qc_stream_desc_release()`).
    pub(super) fn release_tx(&mut self, id: u64, sent: u64) {
        let Some(desc) = self.tx.get_mut(&id) else {
            return;
        };
        desc.released = true;
        if desc.active {
            let unsent = desc.unsent(sent) as usize;
            let mut empty = false;
            if let Some(buffer) = desc.active_buffer_mut() {
                buffer.data.truncate(buffer.data.len() - unsent);
                empty = buffer.data.is_empty();
            }
            if empty {
                let at = desc.buffers.len() - 1;
                if let Some(buffer) = desc.buffers.back_mut() {
                    buffer.acked.clear();
                }
                self.free_buffer(id, at);
            } else {
                self.release_buffer(id);
            }
        }
        self.drop_done(id);
    }

    fn drop_done(&mut self, id: u64) {
        if self.tx.get(&id).is_some_and(TxStream::done) {
            self.tx.remove(&id);
        }
    }

    /// The bytes from `offset` are acknowledged (`qc_stream_desc_ack()`).
    pub(super) fn ack_data(&mut self, id: u64, offset: u64, length: u64, fin: bool) {
        let Some(desc) = self.tx.get_mut(&id) else {
            return;
        };
        if length == 0 {
            desc.wait_fin = false;
        } else if offset > desc.ack_offset {
            self.store_ack(id, offset, length, fin);
        } else if offset + length > desc.ack_offset && !desc.buffers.is_empty() {
            self.ack_in_order(id, offset, length, fin);
            self.consume_acks(id);
        }
        self.drop_done(id);
    }

    /// Keeps a range acknowledged out of order (`qc_stream_buf_store_ack()`).
    fn store_ack(&mut self, id: u64, offset: u64, length: u64, mut fin: bool) {
        let Some(desc) = self.tx.get_mut(&id) else {
            return;
        };
        let count = desc.buffers.len();
        let Some(at) = desc.buffers.iter().rposition(|b| b.offset <= offset) else {
            return;
        };
        let released = !(desc.active && at + 1 == count);
        let unrestricted = desc.unrestricted;
        let Some(buffer) = desc.buffers.get_mut(at) else {
            return;
        };
        let mut new = length;
        let mut end = offset + length;
        let before = buffer
            .acked
            .range(..offset)
            .next_back()
            .map(|(&start, &(length, _))| (start, start + length));
        if buffer
            .acked
            .get(&offset)
            .is_some_and(|&(l, _)| offset + l >= end)
            || before.is_some_and(|(_, e)| e >= end)
        {
            return;
        }
        while let Some((&start, &(l, f))) = buffer.acked.range(offset..).next() {
            if end < start {
                break;
            }
            if end < start + l {
                new = new.saturating_sub(end - start);
                end = start + l;
                fin = f;
            } else {
                new = new.saturating_sub(l);
            }
            buffer.acked.remove(&start);
        }
        match before {
            Some((start, e)) if e >= offset => {
                new = new.saturating_sub(e - offset);
                buffer.acked.insert(start, (end - start, fin));
            }
            _ => {
                buffer.acked.insert(offset, (end - offset, fin));
            }
        }
        buffer.room += new;
        if released && !unrestricted && new != 0 {
            self.room_freed(new);
        }
    }

    /// Takes an acknowledged range off the oldest buffer
    /// (`qc_stream_buf_ack()`).
    fn ack_in_order(&mut self, id: u64, offset: u64, length: u64, fin: bool) {
        let Some(desc) = self.tx.get_mut(&id) else {
            return;
        };
        let released = !(desc.active && desc.buffers.len() == 1);
        let unrestricted = desc.unrestricted;
        let ack_offset = desc.ack_offset;
        let Some(buffer) = desc.buffers.front_mut() else {
            return;
        };
        let mut freed = 0;
        if offset + length > ack_offset {
            let diff = offset + length - ack_offset;
            buffer.data.drop_front(diff as usize);
            desc.ack_offset += diff;
            if released {
                if diff >= buffer.room {
                    freed = diff - buffer.room;
                    buffer.room = 0;
                } else {
                    buffer.room -= diff;
                }
            }
        }
        if fin {
            desc.wait_fin = false;
        }
        let empty = buffer.data.is_empty() && buffer.acked.is_empty();
        if !unrestricted && freed != 0 {
            self.room_freed(freed);
        }
        if empty {
            self.free_buffer(id, 0);
        }
    }

    /// Applies the kept ranges which are now in order
    /// (`qc_stream_buf_consume()`).
    fn consume_acks(&mut self, id: u64) {
        loop {
            let Some(desc) = self.tx.get_mut(&id) else {
                return;
            };
            let current = desc.active && desc.buffers.len() == 1;
            let ack_offset = desc.ack_offset;
            let Some(buffer) = desc.buffers.front_mut() else {
                return;
            };
            let Some(entry) = buffer.acked.first_entry() else {
                return;
            };
            if *entry.key() > ack_offset {
                return;
            }
            let (start, (length, fin)) = entry.remove_entry();
            if current {
                buffer.room = buffer.room.saturating_sub(length);
            }
            self.ack_in_order(id, start, length, fin);
        }
    }
}
