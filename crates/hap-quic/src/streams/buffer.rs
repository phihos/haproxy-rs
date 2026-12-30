//! A receive buffer of a stream, which takes data in any order (`struct
//! qc_stream_rxbuf` with its `ncbuf`).
//!
//! C keeps the sizes of data and gaps inside the gaps, so a gap before data
//! cannot be shorter than [`MIN_GAP`]: a frame which would leave one is
//! refused. That also bounds the number of pieces.

use smallvec::SmallVec;

/// `NCB_GAP_MIN_SZ`
const MIN_GAP: u64 = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AddError {
    /// `NCB_RET_GAP_SIZE`
    Gap,
    /// `NCB_RET_DATA_REJ`: other data at an offset which had some.
    Data,
}

type Pieces = SmallVec<[(u64, u64); 1]>;

/// How many pieces start at or before `offset`.
fn upto(pieces: &Pieces, offset: u64) -> usize {
    pieces.partition_point(|&(start, _)| start <= offset)
}

/// The last piece which starts at or before `offset`.
fn holding(pieces: &Pieces, offset: u64) -> Option<(u64, u64)> {
    pieces.get(..upto(pieces, offset))?.last().copied()
}

/// The first piece which starts at or behind `offset`.
fn behind(pieces: &Pieces, offset: u64) -> Option<(u64, u64)> {
    let at = pieces.partition_point(|&(start, _)| start < offset);
    pieces.get(at).copied()
}

/// The receive buffers of a stream, by their `base`: mostly one, which is
/// room for one and not a node of a tree.
pub(super) type RxBufs = Vec<RxBuf>;

/// The place of the last buffer which starts at or before `offset`.
pub(super) fn last_upto(buffers: &[RxBuf], offset: u64) -> Option<usize> {
    buffers.partition_point(|b| b.base <= offset).checked_sub(1)
}

/// Puts `buffer` in its place, instead of one with the same start.
pub(super) fn put(buffers: &mut RxBufs, buffer: RxBuf) {
    let at = buffers.partition_point(|b| b.base < buffer.base);
    match buffers.get_mut(at) {
        Some(same) if same.base == buffer.base => *same = buffer,
        _ => {
            if buffers.capacity() == 0 {
                buffers.reserve_exact(1);
            }
            buffers.insert(at, buffer);
        }
    }
}

/// The stream data from `base` to `end`.
#[derive(Debug)]
pub(super) struct RxBuf {
    pub base: u64,
    pub end: u64,
    /// From `base` to the highest byte received.
    data: Vec<u8>,
    /// The pieces of data, apart from each other: start and end, by their
    /// start. Data mostly comes in order, which is one piece and no memory.
    pieces: Pieces,
}

impl RxBuf {
    pub fn new(base: u64, end: u64) -> Self {
        Self {
            base,
            end,
            data: Vec::new(),
            pieces: SmallVec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.pieces.is_empty()
    }

    /// The bytes ready at `offset` without a gap.
    pub fn ready(&self, offset: u64) -> &[u8] {
        let Some((_, end)) = holding(&self.pieces, offset) else {
            return &[];
        };
        if end <= offset {
            return &[];
        }
        let from = (offset - self.base) as usize;
        let to = (end - self.base) as usize;
        self.data.get(from..to).unwrap_or_default()
    }

    /// Adds `data` at `offset` (`ncb_add()` with `NCB_ADD_COMPARE`); `head`
    /// is the offset read so far, or `base` if that is later. `offset` must
    /// not be before `head`, nor `data` pass `end`.
    pub fn add(&mut self, head: u64, offset: u64, data: &[u8]) -> Result<(), AddError> {
        if data.is_empty() {
            return Ok(());
        }
        let last = offset + data.len() as u64;
        // The gap the insertion starts in.
        let before = holding(&self.pieces, offset);
        let gap = match before {
            Some((_, end)) if end >= offset => None,
            Some((_, end)) => Some(end),
            None => Some(head),
        };
        if gap.is_some_and(|gap| offset > gap && offset - gap < MIN_GAP) {
            return Err(AddError::Gap);
        }
        // What overlaps must say the same.
        let first = before.map_or(offset, |(start, _)| start);
        let at = self.pieces.partition_point(|&(start, _)| start < first);
        for &(start, end) in self.pieces.iter().skip(at).take_while(|p| p.0 < last) {
            let from = start.max(offset);
            let to = end.min(last);
            if from < to {
                let old = &self.data[(from - self.base) as usize..(to - self.base) as usize];
                if old != &data[(from - offset) as usize..(to - offset) as usize] {
                    return Err(AddError::Data);
                }
            }
        }
        // The gap the insertion ends in.
        let covered = holding(&self.pieces, last).is_some_and(|(_, end)| end >= last);
        if !covered
            && let Some((next, _)) = behind(&self.pieces, last)
            && next - last < MIN_GAP
        {
            return Err(AddError::Gap);
        }

        let at = (offset - self.base) as usize;
        let to = (last - self.base) as usize;
        if self.data.len() < to {
            self.data.resize(to, 0);
        }
        self.data[at..to].copy_from_slice(data);

        let mut start = offset;
        let mut end = last;
        if let Some((s, e)) = holding(&self.pieces, offset)
            && e >= offset
        {
            start = s;
            end = end.max(e);
        }
        // Those which the new one takes in, one behind the other.
        let from = self.pieces.partition_point(|&(s, _)| s < start);
        let mut upto = from;
        while let Some(&(s, e)) = self.pieces.get(upto)
            && s <= end
        {
            end = end.max(e);
            upto += 1;
        }
        if upto == from {
            self.pieces.insert(from, (start, end));
        } else {
            self.pieces.drain(from + 1..upto);
            if let Some(piece) = self.pieces.get_mut(from) {
                *piece = (start, end);
            }
        }
        Ok(())
    }

    /// The pieces of data and where they start.
    #[cfg(test)]
    pub fn pieces(&self) -> impl Iterator<Item = (u64, &[u8])> {
        self.pieces.iter().map(|&(start, end)| {
            let data = &self.data[(start - self.base) as usize..(end - self.base) as usize];
            (start, data)
        })
    }

    /// Drops what is before `offset`, which is within the first piece.
    pub fn advance(&mut self, offset: u64) {
        while let Some(first) = self.pieces.first_mut() {
            if first.0 >= offset {
                break;
            }
            if first.1 > offset {
                first.0 = offset;
                break;
            }
            self.pieces.remove(0);
        }
    }

    /// Moves what is ready at the start of `next`, which begins where this one
    /// ends, into this buffer of `size` bytes from `head`
    /// (`qcs_transfer_rx_data()`). `false` if there is nothing.
    pub fn take_over(&mut self, next: &mut RxBuf, head: u64, size: u64) -> bool {
        let ready = next.ready(next.base);
        if next.base != self.end || ready.is_empty() {
            return false;
        }
        let have = self.end - head;
        let take = (ready.len() as u64).min(size.saturating_sub(have));
        let mut data = self.ready(head).to_vec();
        data.extend_from_slice(&ready[..take as usize]);
        self.base = head;
        self.end = head + have + take;
        self.pieces.clear();
        if !data.is_empty() {
            self.pieces.push((head, self.end));
        }
        self.data = data;

        let to = next.base + take;
        next.advance(to);
        next.data.drain(..(take as usize).min(next.data.len()));
        next.base = to;
        true
    }
}
