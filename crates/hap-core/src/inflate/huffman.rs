//! Huffman codes as the decoder reads them: a tree walked bit by bit, and a
//! direct table for the short codes. C: uslz.c: gen_huffman_table,
//! gen_fast_table, gethuff, gethuff_fast, gethuff_fixed

/// The bits of the input which are read and not yet used.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Bits {
    pub acc: u64,
    pub len: u32,
}

/// The input of one call with the bits left over from before.
pub(super) struct Reader<'a> {
    pub input: &'a [u8],
    pub at: usize,
    pub bits: Bits,
}

impl Reader<'_> {
    /// Takes one more byte, if there is one.
    pub fn pull(&mut self) -> bool {
        let Some(&byte) = self.input.get(self.at) else {
            return false;
        };
        self.at += 1;
        self.bits.acc |= u64::from(byte) << self.bits.len;
        self.bits.len += 8;
        true
    }

    /// Uses `count` bits which are there.
    pub fn skip(&mut self, count: u32) {
        self.bits.acc = self.bits.acc.checked_shr(count).unwrap_or(0);
        self.bits.len -= count;
    }

    /// The next `count` bits, at most 32, or nothing until there are more.
    pub fn take(&mut self, count: u32) -> Option<u32> {
        while self.bits.len < count {
            if !self.pull() {
                return None;
            }
        }
        let value = self.bits.acc & ((1u64 << count) - 1);
        self.skip(count);
        Some(value as u32)
    }

    /// Drops the rest of the byte being read.
    pub fn align(&mut self) {
        self.skip(self.bits.len & 7);
    }
}

/// The most symbols an alphabet has.
const SYMBOLS: usize = 288;

/// An entry of the direct table for a code which is longer than it, or none.
const LONG: u16 = 511 << 7;

/// The codes of one alphabet.
#[derive(Debug)]
pub(super) struct Tree {
    /// Pairs of branches: a symbol, or the complement of where the next pair is.
    nodes: [i16; 2 * SYMBOLS],
}

impl Default for Tree {
    fn default() -> Tree {
        Tree {
            nodes: [0; 2 * SYMBOLS],
        }
    }
}

impl Tree {
    /// Builds the tree of the code `lengths`; false if they do not fill the code
    /// space. One code alone is decoded from any bit, and none at all, where
    /// allowed, gives a symbol which no alphabet has.
    #[must_use]
    pub fn build(&mut self, lengths: &[u8], allow_none: bool) -> bool {
        let mut count = [0u32; 16];
        for &length in lengths {
            count[usize::from(length & 15)] += 1;
        }
        count[0] = 0;
        match count.iter().sum::<u32>() {
            0 => {
                if allow_none {
                    self.nodes[..2].fill(0x7fff);
                }
                return allow_none;
            }
            1 => {
                for (symbol, &length) in lengths.iter().enumerate() {
                    if length != 0 {
                        self.nodes[..2].fill(symbol as i16);
                    }
                }
                return true;
            }
            _ => {}
        }
        let mut first = [0u32; 16];
        for length in 1..16 {
            first[length] = (first[length - 1] + count[length - 1]) << 1;
            if first[length] + count[length] > 1 << length {
                return false;
            }
        }
        if first[15] + count[15] != 1 << 15 {
            return false;
        }
        let mut index = 0usize;
        for length in 1..16u32 {
            let limit = 1u32 << length;
            let next_code = first[length as usize] + count[length as usize];
            let mut next_index = index + (limit - first[length as usize]) as usize;
            for (symbol, _) in (lengths.iter().enumerate()).filter(|p| u32::from(*p.1) == length) {
                self.nodes[index] = symbol as i16;
                index += 1;
            }
            for _ in next_code..limit {
                self.nodes[index] = !(next_index as i16);
                index += 1;
                next_index += 2;
            }
        }
        true
    }

    /// Walks the tree from where `node` says the last call stopped.
    pub fn walk(&self, node: &mut usize, reader: &mut Reader) -> Option<u32> {
        loop {
            if reader.bits.len == 0 && !reader.pull() {
                return None;
            }
            let at = *node + (reader.bits.acc & 1) as usize;
            reader.skip(1);
            let value = self.nodes[at];
            if value >= 0 {
                *node = 0;
                return Some(value as u32);
            }
            *node = usize::from((!value) as u16);
        }
    }
}

/// What a look at the direct table finds.
pub(super) enum Found {
    Symbol(u32),
    /// The code is not in the table; no bit of it is used.
    Long,
    More,
}

/// The codes of at most `N.ilog2()` bits, looked up at once: the symbol above
/// bit 7 and the length in the low four bits.
#[derive(Debug)]
pub(super) struct Table<const N: usize> {
    entries: [u16; N],
}

impl<const N: usize> Default for Table<N> {
    fn default() -> Table<N> {
        Table { entries: [LONG; N] }
    }
}

impl<const N: usize> Table<N> {
    const BITS: u32 = N.ilog2();

    pub fn build(&mut self, lengths: &[u8]) {
        self.entries.fill(LONG);
        let mut count = [0u32; 16];
        for &length in lengths {
            count[usize::from(length & 15)] += 1;
        }
        count[0] = 0;
        let mut next = [0u32; 16];
        let mut code = 0;
        for length in 1..16 {
            code = (code + count[length - 1]) << 1;
            next[length] = code;
        }
        for (symbol, &length) in lengths.iter().enumerate() {
            let length = u32::from(length);
            if length == 0 {
                continue;
            }
            let code = next[length as usize];
            next[length as usize] += 1;
            if length > Self::BITS {
                continue;
            }
            // Codes are read from their first bit, which is the lowest here.
            let reversed = (code.reverse_bits() >> (32 - length)) as usize;
            for at in (reversed..N).step_by(1 << length) {
                self.entries[at] = ((symbol as u16) << 7) | length as u16;
            }
        }
    }

    /// The next symbol. With fewer bits than the table is wide, one which is no
    /// longer than what is there is taken.
    pub fn find(&self, reader: &mut Reader) -> Found {
        let entry = loop {
            let have = reader.bits.len.min(Self::BITS);
            let entry = self.entries[(reader.bits.acc & ((1u64 << have) - 1)) as usize];
            let length = u32::from(entry & 15);
            if have == Self::BITS || length != 0 && length <= have {
                break entry;
            }
            if !reader.pull() {
                return Found::More;
            }
        };
        let length = u32::from(entry & 15);
        if length == 0 {
            return Found::Long;
        }
        reader.skip(length);
        Found::Symbol(u32::from(entry >> 7))
    }
}
