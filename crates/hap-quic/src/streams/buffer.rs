//! A receive buffer of a stream, which takes data in any order (`struct
//! qc_stream_rxbuf` with its `ncbuf`).
//!
//! C keeps the sizes of data and gaps inside the gaps, so a gap before data
//! cannot be shorter than [`MIN_GAP`]: a frame which would leave one is
//! refused. That also bounds the number of pieces.

use std::collections::BTreeMap;

/// `NCB_GAP_MIN_SZ`
const MIN_GAP: u64 = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AddError {
    /// `NCB_RET_GAP_SIZE`
    Gap,
    /// `NCB_RET_DATA_REJ`: other data at an offset which had some.
    Data,
}

/// The stream data from `base` to `end`.
#[derive(Debug)]
pub(super) struct RxBuf {
    pub base: u64,
    pub end: u64,
    /// From `base` to the highest byte received.
    data: Vec<u8>,
    /// The pieces of data, apart from each other.
    pieces: BTreeMap<u64, u64>,
}

impl RxBuf {
    pub fn new(base: u64, end: u64) -> Self {
        Self {
            base,
            end,
            data: Vec::new(),
            pieces: BTreeMap::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.pieces.is_empty()
    }

    /// The bytes ready at `offset` without a gap.
    pub fn ready(&self, offset: u64) -> &[u8] {
        let Some((_, &end)) = self.pieces.range(..=offset).next_back() else {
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
        let before = self.pieces.range(..=offset).next_back();
        let gap = match before {
            Some((_, &end)) if end >= offset => None,
            Some((_, &end)) => Some(end),
            None => Some(head),
        };
        if gap.is_some_and(|gap| offset > gap && offset - gap < MIN_GAP) {
            return Err(AddError::Gap);
        }
        // What overlaps must say the same.
        let first = before.map_or(offset, |(&start, _)| start);
        for (&start, &end) in self.pieces.range(first..last) {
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
        let covered = self
            .pieces
            .range(..=last)
            .next_back()
            .is_some_and(|(_, &end)| end >= last);
        if !covered
            && let Some((&next, _)) = self.pieces.range(last..).next()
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
        if let Some((&s, &e)) = self.pieces.range(..=offset).next_back()
            && e >= offset
        {
            start = s;
            end = end.max(e);
        }
        while let Some((&s, &e)) = self.pieces.range(start..=end).next() {
            end = end.max(e);
            self.pieces.remove(&s);
        }
        self.pieces.insert(start, end);
        Ok(())
    }

    /// The pieces of data and where they start.
    #[cfg(test)]
    pub fn pieces(&self) -> impl Iterator<Item = (u64, &[u8])> {
        self.pieces.iter().map(|(&start, &end)| {
            let data = &self.data[(start - self.base) as usize..(end - self.base) as usize];
            (start, data)
        })
    }

    /// Drops what is before `offset`, which is within the first piece.
    pub fn advance(&mut self, offset: u64) {
        while let Some((&start, &end)) = self.pieces.iter().next() {
            if start >= offset {
                break;
            }
            self.pieces.remove(&start);
            if end > offset {
                self.pieces.insert(offset, end);
            }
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
            self.pieces.insert(head, self.end);
        }
        self.data = data;

        let to = next.base + take;
        next.advance(to);
        next.data.drain(..(take as usize).min(next.data.len()));
        next.base = to;
        true
    }
}
