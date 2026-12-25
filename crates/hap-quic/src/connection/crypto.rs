//! The CRYPTO stream of one packet number space, received with gaps.

use std::collections::BTreeMap;

/// The bytes of a CRYPTO buffer of `tune.bufsize` which hold data: C keeps a
/// bitmap of what has arrived in the same buffer (`ncbmb_make()`).
pub fn window(bufsize: u32) -> usize {
    let size = bufsize as usize;
    size.saturating_sub(size.saturating_add(8) / 9)
}

#[derive(Debug, Default)]
pub struct CryptoRx {
    /// The bytes handed out so far.
    offset: u64,
    /// The position of `offset` in C's ring of `window` bytes: it starts at 0
    /// again when the buffer has been emptied and released.
    head: usize,
    buf: Vec<u8>,
    /// What has arrived, relative to `offset`, start to end, disjoint.
    ranges: BTreeMap<usize, usize>,
}

/// The data does not fit, or C would have to read it around the end of its
/// ring: CRYPTO_BUFFER_EXCEEDED.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Exceeded;

/// What a CRYPTO frame did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Added {
    /// All of it had been received already.
    Old,
    New,
}

impl CryptoRx {
    pub fn add(&mut self, offset: u64, mut data: &[u8], window: usize) -> Result<Added, Exceeded> {
        let mut at = offset;
        if at < self.offset {
            let done = (self.offset - at).min(data.len() as u64);
            if done == data.len() as u64 {
                return Ok(Added::Old);
            }
            data = data.get(done as usize..).unwrap_or_default();
            at = self.offset;
        }
        let relative = usize::try_from(at - self.offset).map_err(|_| Exceeded)?;
        let end = relative.checked_add(data.len()).ok_or(Exceeded)?;
        if end > window {
            return Err(Exceeded);
        }
        if data.is_empty() {
            return Ok(Added::New);
        }
        if self.buf.len() < end {
            self.buf.resize(end, 0);
        }
        if let Some(to) = self.buf.get_mut(relative..end) {
            to.copy_from_slice(data);
        }
        self.insert(relative, end);
        if self.head + self.contiguous() > window {
            return Err(Exceeded);
        }
        Ok(Added::New)
    }

    fn insert(&mut self, mut start: usize, mut end: usize) {
        if let Some((&s, &e)) = self.ranges.range(..=start).next_back()
            && e >= start
        {
            start = s;
            end = end.max(e);
        }
        while let Some((&s, &e)) = self.ranges.range(start..=end).next() {
            end = end.max(e);
            self.ranges.remove(&s);
        }
        self.ranges.insert(start, end);
    }

    fn contiguous(&self) -> usize {
        self.ranges.get(&0).copied().unwrap_or(0)
    }

    /// Takes what is there in order.
    pub fn take(&mut self) -> Vec<u8> {
        let length = self.contiguous();
        if length == 0 {
            return Vec::new();
        }
        self.ranges.remove(&0);
        let data = self.buf.drain(..length).collect();
        self.offset += length as u64;
        self.head += length;
        self.ranges = std::mem::take(&mut self.ranges)
            .into_iter()
            .map(|(s, e)| (s - length, e - length))
            .collect();
        if self.ranges.is_empty() {
            self.head = 0;
            self.buf = Vec::new();
        }
        data
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gaps_close_and_old_data_is_cut() {
        let mut rx = CryptoRx::default();
        assert_eq!(rx.add(4, b"efgh", 100), Ok(Added::New));
        assert_eq!(rx.take(), b"");
        assert_eq!(rx.add(0, b"abcd", 100), Ok(Added::New));
        assert_eq!(rx.take(), b"abcdefgh");
        assert_eq!(rx.add(2, b"cdefgh", 100), Ok(Added::Old));
        assert_eq!(rx.add(6, b"ghij", 100), Ok(Added::New));
        assert_eq!(rx.take(), b"ij");
    }

    #[test]
    fn the_window_is_a_ring_until_it_empties() {
        let mut rx = CryptoRx::default();
        assert_eq!(rx.add(0, &[1; 11], 10), Err(Exceeded));
        assert_eq!(rx.add(0, &[1; 6], 10), Ok(Added::New));
        assert_eq!(rx.add(8, &[1; 2], 10), Ok(Added::New));
        assert_eq!(rx.take().len(), 6);
        // 6 bytes of the ring are behind: in order data may not pass its end.
        assert_eq!(rx.add(6, &[1; 2], 10), Ok(Added::New));
        assert_eq!(rx.add(10, &[1; 1], 10), Err(Exceeded));
        let mut rx = CryptoRx::default();
        assert_eq!(rx.add(0, &[1; 6], 10), Ok(Added::New));
        rx.take();
        assert_eq!(rx.add(6, &[1; 6], 10), Ok(Added::New));
        assert_eq!(rx.take().len(), 6);
    }

    #[test]
    fn many_small_pieces() {
        let mut rx = CryptoRx::default();
        for i in (0..2000).rev().step_by(2) {
            assert_eq!(rx.add(i, &[2], window(16384)), Ok(Added::New));
        }
        for i in (0..2000).step_by(2) {
            assert_eq!(rx.add(i, &[2], window(16384)), Ok(Added::New));
        }
        assert_eq!(rx.take().len(), 2000);
        assert_eq!(window(16384), 14563);
    }
}
