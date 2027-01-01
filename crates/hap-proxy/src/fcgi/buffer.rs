//! Bytes which are taken from the front as they are understood. What is left
//! stays where it is until the room in front of it is needed, so that a read of
//! many records is not moved up after each.

use std::ops::{Deref, DerefMut};

#[derive(Default)]
pub(super) struct Buffer {
    bytes: Vec<u8>,
    /// What has been taken.
    from: usize,
}

impl Deref for Buffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes[self.from..]
    }
}

impl DerefMut for Buffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[self.from..]
    }
}

impl From<Vec<u8>> for Buffer {
    fn from(bytes: Vec<u8>) -> Buffer {
        Buffer { bytes, from: 0 }
    }
}

impl Buffer {
    /// Takes `count` bytes off the front.
    pub(super) fn consume(&mut self, count: usize) {
        self.from += count;
        debug_assert!(self.from <= self.bytes.len());
        if self.from >= self.bytes.len() {
            self.bytes.clear();
            self.from = 0;
        }
    }

    fn compact(&mut self) {
        self.bytes.drain(..self.from);
        self.from = 0;
    }

    /// The vector to read behind what is here, with room for `room` bytes
    /// more where its allocation has it.
    pub(super) fn fill(&mut self, room: usize) -> &mut Vec<u8> {
        if self.from > 0 && self.bytes.len() + room > self.bytes.capacity() {
            self.compact();
        }
        &mut self.bytes
    }

    /// The allocation, for one which has none.
    pub(super) fn lend(&mut self, bytes: Vec<u8>) {
        debug_assert!(self.bytes.capacity() == 0);
        self.bytes = bytes;
    }

    /// Gives the allocation of an empty one away.
    pub(super) fn take_empty(&mut self) -> Vec<u8> {
        if self.bytes.is_empty() {
            std::mem::take(&mut self.bytes)
        } else {
            Vec::new()
        }
    }

    pub(super) fn reserve(&mut self, additional: usize) {
        self.bytes.reserve(additional);
    }

    pub(super) fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    pub(super) fn append(&mut self, part: &[u8]) {
        if self.from > 0 && self.bytes.len() + part.len() > self.bytes.capacity() {
            self.compact();
        }
        self.bytes.extend_from_slice(part);
    }

    /// Moves the first `count` bytes of `input` behind what is here. Where that
    /// is the lesser work the two change places instead: what is here is
    /// written in front of them, over what `input` has been taken, and the rest
    /// of `input` goes into the other allocation.
    pub(super) fn take_from(&mut self, input: &mut Buffer, count: usize) {
        if self.len() <= input.from && self.len() + input.len() - count < count {
            let start = input.from - self.len();
            input.bytes[start..input.from].copy_from_slice(self);
            self.from = start;
            let end = input.from + count;
            self.bytes.clear();
            self.bytes.extend_from_slice(&input.bytes[end..]);
            std::mem::swap(&mut self.bytes, &mut input.bytes);
            input.from = 0;
            self.bytes.truncate(end);
        } else {
            self.append(&input[..count]);
            input.consume(count);
        }
    }
}
