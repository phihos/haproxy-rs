//! The bytes of one send buffer: a queue of owned pieces, so that a block of a
//! body is taken over instead of being copied.

use std::collections::VecDeque;

/// A piece this short is grown by what comes behind it, and a block this short
/// is copied: the pieces of a buffer stay few.
const JOIN: usize = 1024;

/// The room a new piece has at least: a response's head, the header of its
/// `DATA` frame and a short body are one piece then.
const ROOM: usize = 256;

#[derive(Debug)]
struct Segment {
    bytes: Vec<u8>,
    /// What of them is gone.
    start: usize,
}

#[derive(Debug, Default)]
pub(super) struct Segments {
    list: VecDeque<Segment>,
    len: usize,
}

impl Segments {
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Appends a copy of `data`.
    pub fn extend(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.len += data.len();
        if let Some(last) = self.list.back_mut() {
            let fits = last.bytes.capacity() - last.bytes.len() >= data.len();
            if fits || last.bytes.len() - last.start + data.len() <= JOIN {
                last.bytes.extend_from_slice(data);
                return;
            }
        }
        let mut bytes = Vec::with_capacity(data.len().max(ROOM));
        bytes.extend_from_slice(data);
        self.list.push_back(Segment { bytes, start: 0 });
    }

    /// Appends what `block` holds from `start` on, and takes the block itself
    /// where that is worth it, which leaves it empty.
    pub fn take(&mut self, block: &mut Vec<u8>, start: usize) {
        let length = block.len().saturating_sub(start);
        // A first piece with the room a new one would be given: the head of a
        // response, which the body then goes behind.
        let first = self.list.is_empty() && start == 0 && length != 0;
        if first && (ROOM..=JOIN).contains(&block.capacity()) {
            self.len += length;
            self.list.push_back(Segment {
                bytes: std::mem::take(block),
                start,
            });
            return;
        }
        if length < JOIN || block.capacity() / 2 > length {
            self.extend(block.get(start..).unwrap_or_default());
            return;
        }
        self.len += length;
        self.list.push_back(Segment {
            bytes: std::mem::take(block),
            start,
        });
    }

    /// Removes the first `count` bytes.
    pub fn drain(&mut self, count: usize) {
        let mut left = count.min(self.len);
        self.len -= left;
        while let Some(first) = self.list.front_mut() {
            let held = first.bytes.len() - first.start;
            if left < held {
                first.start += left;
                break;
            }
            left -= held;
            self.list.pop_front();
        }
    }

    /// Keeps the first `len` bytes.
    pub fn truncate(&mut self, len: usize) {
        let mut gone = self.len.saturating_sub(len);
        self.len -= gone;
        while gone != 0
            && let Some(last) = self.list.back_mut()
        {
            let held = last.bytes.len() - last.start;
            if gone < held {
                last.bytes.truncate(last.bytes.len() - gone);
                break;
            }
            gone -= held;
            self.list.pop_back();
        }
    }

    /// The `length` bytes from `from`, put together in `joined` if they are
    /// not in one piece.
    pub fn get<'a>(
        &'a self,
        from: usize,
        length: usize,
        joined: &'a mut Vec<u8>,
    ) -> Option<&'a [u8]> {
        if from.checked_add(length)? > self.len {
            return None;
        }
        if length == 0 {
            return Some(&[]);
        }
        let mut skip = from;
        let mut pieces = self.list.iter().filter_map(|s| s.bytes.get(s.start..));
        let first = loop {
            let piece = pieces.next()?;
            if skip < piece.len() {
                break piece.get(skip..)?;
            }
            skip -= piece.len();
        };
        if let Some(whole) = first.get(..length) {
            return Some(whole);
        }
        joined.clear();
        joined.extend_from_slice(first);
        for piece in pieces {
            let take = piece.len().min(length - joined.len());
            joined.extend_from_slice(piece.get(..take)?);
            if joined.len() == length {
                break;
            }
        }
        Some(joined)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segments_hold_what_one_vector_holds() {
        let mut segments = Segments::default();
        let mut model = Vec::new();
        let mut joined = Vec::new();
        let mut state = 7u64;
        let mut next = move |below: usize| {
            state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            (state >> 33) as usize % below.max(1)
        };
        for round in 0..20_000 {
            match next(5) {
                0 => {
                    let data = vec![round as u8; next(3000)];
                    segments.extend(&data);
                    model.extend(data);
                }
                1 => {
                    let mut block: Vec<u8> = (0..next(5000)).map(|i| (i + round) as u8).collect();
                    let start = next(block.len() + 1);
                    model.extend_from_slice(&block[start..]);
                    segments.take(&mut block, start);
                }
                2 => {
                    let count = next(model.len() + 10);
                    segments.drain(count);
                    model.drain(..count.min(model.len()));
                }
                3 => {
                    let len = next(model.len() + 10);
                    segments.truncate(len);
                    model.truncate(len);
                }
                _ => {
                    let from = next(model.len() + 1);
                    let length = next(model.len() - from + 2);
                    assert_eq!(
                        segments.get(from, length, &mut joined),
                        model.get(from..from + length)
                    );
                }
            }
            assert_eq!(segments.len(), model.len());
            assert_eq!(segments.is_empty(), model.is_empty());
        }
    }
}
