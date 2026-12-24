//! Deflate packs bits from the least significant one of each byte on.

/// Appends bit strings and bytes to the output of one call. Bits that do not
/// fill a byte when the call ends are kept by the stream.
pub(super) struct Writer<'a> {
    out: &'a mut Vec<u8>,
    queue: u64,
    len: u32,
}

impl<'a> Writer<'a> {
    pub(super) fn new(out: &'a mut Vec<u8>, queue: u8, len: u32) -> Self {
        Self {
            out,
            queue: u64::from(queue),
            len,
        }
    }

    /// Queues the `len` low bits of `bits`, at most 32. No higher bit may be
    /// set.
    #[inline]
    pub(super) fn put(&mut self, bits: u32, len: u32) {
        debug_assert!(len <= 32 && u64::from(bits) >> len == 0);
        self.queue |= u64::from(bits) << self.len;
        self.len += len;
        if self.len >= 32 {
            self.out
                .extend_from_slice(&(self.queue as u32).to_le_bytes());
            self.queue >>= 32;
            self.len -= 32;
        }
    }

    /// The number of bits past the last byte boundary.
    #[inline]
    pub(super) fn unaligned(&self) -> u32 {
        self.len & 7
    }

    /// Emits the complete bytes.
    pub(super) fn drain(&mut self) {
        while self.len >= 8 {
            self.out.push(self.queue as u8);
            self.queue >>= 8;
            self.len -= 8;
        }
    }

    /// Pads to the next byte boundary and emits everything.
    // C: flush_bits
    pub(super) fn align(&mut self) {
        self.drain();
        if self.len > 0 {
            self.out.push(self.queue as u8);
            self.queue = 0;
            self.len = 0;
        }
    }

    /// Appends bytes. The output must be aligned.
    #[inline]
    pub(super) fn bytes(&mut self, bytes: &[u8]) {
        debug_assert_eq!(self.len, 0);
        self.out.extend_from_slice(bytes);
    }

    /// The bits to carry to the next call, after `drain()`.
    pub(super) fn rest(&self) -> (u8, u32) {
        (self.queue as u8, self.len)
    }
}
