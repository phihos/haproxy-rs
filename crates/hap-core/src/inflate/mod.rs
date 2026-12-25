//! Decompression of deflate (RFC 1951), zlib (RFC 1950) and gzip (RFC 1952)
//! streams into a window of 32 KiB, as `decompression` does it.
//! C: uslz.c
//!
//! The input comes in pieces of any size. A call decodes at most one window of
//! output and hands it out in at most two parts, as the reference does, so that
//! what a call gives and where it stops does not depend on the ratio of the
//! data. Nothing is allocated after [`Inflater::new`].

mod huffman;
#[cfg(test)]
mod tests;

use std::ops::Range;

use self::huffman::{Bits, Found, Reader, Table, Tree};
use crate::slz::checksum::{adler32, crc32};

/// The size of the window, which is also the most one call decodes.
pub const WINDOW: usize = 32 * 1024;

/// The envelope the data must have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// gzip, zlib or raw deflate, as the first two bytes say.
    Auto,
    Raw,
    Gzip,
    Zlib,
}

/// Where a call stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// The stream is over, as far as the input goes.
    Done,
    /// There is more output: call again with what was not consumed.
    Full,
    /// The stream wants more input.
    NeedInput,
}

/// What a call did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    /// How much of the input is done with.
    pub consumed: usize,
    pub status: Status,
    /// The decoded bytes, in [`Inflater::output`]; they stay until the next call.
    pub output: Range<usize>,
}

/// The data is not a stream of the wanted format, or is damaged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Method,
    Dictionary,
    Corrupt,
    BlockType,
    Codes,
    Symbol,
    Distance,
    Checksum,
}

/// Where in a block, or between blocks, the decoder is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    /// The header of the envelope.
    Envelope,
    Block,
    StoredLength,
    StoredComplement,
    Stored,
    LiteralCount,
    DistanceCount,
    CodeCount,
    CodeLengths,
    Lengths,
    Repeat16,
    Repeat17,
    Repeat18,
    Symbol,
    LengthExtra,
    Distance,
    DistanceExtra,
    Copy,
    Trailer,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Envelope {
    #[default]
    Raw,
    Gzip,
    Zlib,
}

/// The header of a stream as far as it has come.
#[derive(Debug, Default)]
struct Header {
    bytes: [u8; 10],
    /// How many are kept, or of an optional field, how many have been skipped.
    len: usize,
    gzip_flags: u8,
}

/// The order in which the code lengths of the code length alphabet come.
const CODE_ORDER: [u8; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// The tables of the block being read.
struct Tables {
    literal: Tree,
    distance: Tree,
    codes: Tree,
    fast_literal: Table<1024>,
    fast_distance: Table<128>,
    fixed: Table<512>,
    literal_lengths: [u8; 288],
    distance_lengths: [u8; 32],
    code_lengths: [u8; 19],
}

impl Tables {
    fn new() -> Tables {
        let mut fixed = Table::default();
        let mut lengths = [8u8; 288];
        lengths[144..256].fill(9);
        lengths[256..280].fill(7);
        fixed.build(&lengths);
        Tables {
            literal: Tree::default(),
            distance: Tree::default(),
            codes: Tree::default(),
            fast_literal: Table::default(),
            fast_distance: Table::default(),
            fixed,
            literal_lengths: [0; 288],
            distance_lengths: [0; 32],
            code_lengths: [0; 19],
        }
    }
}

/// One stream being decompressed.
pub struct Inflater {
    format: Format,
    at: At,
    envelope: Envelope,
    header: Header,
    /// The block being read is the last one.
    last: bool,
    /// The last block and the trailer have been read.
    complete: bool,
    /// The checksum of the member so far.
    checksum: u32,
    bits: Bits,
    block_type: u32,
    /// Where a walk of a tree stopped.
    node: usize,
    symbol: u32,
    /// Of a stored block or of a match: what is still to be copied.
    remaining: u32,
    length: u32,
    distance: u32,
    literal_count: usize,
    distance_count: usize,
    code_count: usize,
    counter: usize,
    value: u8,
    tables: Box<Tables>,
    window: Box<[u8]>,
    /// All that has been decoded, what of it has not been handed out, and where
    /// that begins in the window.
    total: u64,
    pending: usize,
    handed: usize,
    /// Up to where the checksum is taken.
    summed: u64,
}

/// How far one block got.
enum Block {
    Done,
    Full,
    NeedInput,
}

impl Inflater {
    pub fn new(format: Format) -> Inflater {
        Inflater {
            format,
            // Raw deflate has no header to look at.
            at: if format == Format::Raw {
                At::Block
            } else {
                At::Envelope
            },
            envelope: Envelope::Raw,
            header: Header::default(),
            last: false,
            complete: false,
            checksum: 0,
            bits: Bits::default(),
            block_type: 0,
            node: 0,
            symbol: 0,
            remaining: 0,
            length: 0,
            distance: 0,
            literal_count: 0,
            distance_count: 0,
            code_count: 0,
            counter: 0,
            value: 0,
            tables: Box::new(Tables::new()),
            window: vec![0; WINDOW].into_boxed_slice(),
            total: 0,
            pending: 0,
            handed: 0,
            summed: 0,
        }
    }

    /// The bytes a call said it decoded.
    pub fn output(&self, range: Range<usize>) -> &[u8] {
        self.window.get(range).unwrap_or_default()
    }

    /// Goes on with the stream. While output is pending from an earlier call,
    /// nothing of `input` is looked at.
    pub fn decode(&mut self, input: &[u8]) -> Result<Decoded, Error> {
        let mut reader = Reader {
            input,
            at: 0,
            bits: self.bits,
        };
        let result = self.run(&mut reader);
        self.bits = reader.bits;
        result
    }

    fn run(&mut self, reader: &mut Reader) -> Result<Decoded, Error> {
        // A member which was complete may turn out to have another behind it.
        if self.complete && self.pending == 0 {
            self.next_member(reader);
        }
        if self.pending > 0 {
            return Ok(self.hand_out(reader.at, Status::Full));
        }
        loop {
            if self.at == At::Envelope && !self.envelope(reader)? {
                // Either the header is not all there: then nothing is handed out,
                // also what an earlier member left pending. Or the bytes which
                // were kept for it want more.
                if self.at == At::Envelope {
                    return Ok(Decoded {
                        consumed: reader.input.len(),
                        status: Status::NeedInput,
                        output: 0..0,
                    });
                }
                return Ok(self.hand_out(reader.at, Status::NeedInput));
            }
            while !self.complete {
                match self.block(reader)? {
                    Block::Done => {}
                    Block::Full if self.end_of_block_follows(reader) => {}
                    Block::Full => return Ok(self.hand_out(reader.at, Status::Full)),
                    Block::NeedInput => return Ok(self.hand_out(reader.at, Status::NeedInput)),
                }
            }
            if !self.next_member(reader) {
                break;
            }
        }
        if self.pending > 0 {
            return Ok(self.hand_out(reader.at, Status::Done));
        }
        Ok(Decoded {
            consumed: reader.input.len(),
            status: Status::Done,
            output: 0..0,
        })
    }

    /// The next contiguous part of what is pending.
    fn hand_out(&mut self, consumed: usize, status: Status) -> Decoded {
        let mut size = self.pending.min(WINDOW - self.handed);
        if size == 0 && self.pending > 0 {
            self.handed = 0;
            size = self.pending;
        }
        let output = self.handed..self.handed + size;
        self.pending -= size;
        self.handed += size;
        let status = match (self.complete, self.pending) {
            (false, _) => status,
            (true, 0) => Status::Done,
            (true, _) => Status::Full,
        };
        Decoded {
            consumed,
            status,
            output,
        }
    }

    /// After a gzip member: starts over if another one begins here. Anything
    /// else is ignored.
    fn next_member(&mut self, reader: &mut Reader) -> bool {
        if self.envelope != Envelope::Gzip {
            return false;
        }
        while reader.bits.len < 16 {
            if !reader.pull() {
                return false;
            }
        }
        if reader.bits.acc & 0xffff != 0x8b1f {
            return false;
        }
        self.header = Header {
            len: 2,
            ..Header::default()
        };
        self.header.bytes[..2].copy_from_slice(&[0x1f, 0x8b]);
        self.envelope = Envelope::Raw;
        self.last = false;
        self.complete = false;
        self.checksum = 0;
        reader.bits = Bits::default();
        self.at = At::Envelope;
        true
    }

    /// Reads the header of the envelope; false until it is all there.
    fn envelope(&mut self, reader: &mut Reader) -> Result<bool, Error> {
        if self.envelope == Envelope::Gzip {
            return self.gzip_fields(reader);
        }
        let rest = &reader.input[reader.at..];
        // Whether the header can be read where it is.
        let direct = rest.len() > 2 && self.header.len == 0;
        let mut first = [0u8; 2];
        if direct {
            first.copy_from_slice(&rest[..2]);
        } else {
            while self.header.len < 2 {
                if !self.keep(reader) {
                    return Ok(false);
                }
            }
            first.copy_from_slice(&self.header.bytes[..2]);
        }
        if first == [0x1f, 0x8b] {
            while self.header.len < 10 {
                if direct && reader.input.len() - reader.at >= 10 {
                    self.header
                        .bytes
                        .copy_from_slice(&reader.input[reader.at..][..10]);
                    reader.at += 10;
                    self.header.len = 10;
                } else if !self.keep(reader) {
                    return Ok(false);
                }
            }
            if self.header.bytes[2] != 8 {
                return Err(Error::Method);
            }
            self.header.gzip_flags = self.header.bytes[3];
            self.header.len = 0;
            self.envelope = Envelope::Gzip;
            return self.gzip_fields(reader);
        }
        let word = u16::from_be_bytes(first);
        if word & 0x8f00 == 0x0800 && word % 31 == 0 {
            if word & 0x20 != 0 {
                return Err(Error::Dictionary);
            }
            if direct {
                reader.at += 2;
            }
            self.envelope = Envelope::Zlib;
            self.checksum = 1;
        } else if !direct {
            // The two bytes are the start of the deflate stream. They go through
            // the decoder before the rest of the input.
            return self.replay(reader);
        }
        let refused = match self.format {
            Format::Gzip => true,
            Format::Zlib => self.envelope != Envelope::Zlib,
            Format::Auto | Format::Raw => false,
        };
        if refused {
            return Err(Error::Corrupt);
        }
        self.at = At::Block;
        Ok(true)
    }

    /// Decodes what the two bytes which were kept to find the format give of a
    /// block. False if the call ends there, the rest of the input untouched.
    fn replay(&mut self, reader: &mut Reader) -> Result<bool, Error> {
        let bytes = [self.header.bytes[0], self.header.bytes[1]];
        let mut kept = Reader {
            input: &bytes,
            at: 0,
            bits: Bits::default(),
        };
        self.at = At::Block;
        let block = self.block(&mut kept)?;
        // Bits which are left are of the stream.
        reader.bits = kept.bits;
        Ok(matches!(block, Block::Done))
    }

    /// Keeps one more byte of the header.
    fn keep(&mut self, reader: &mut Reader) -> bool {
        let Some(&byte) = reader.input.get(reader.at) else {
            return false;
        };
        let Some(slot) = self.header.bytes.get_mut(self.header.len) else {
            return false;
        };
        *slot = byte;
        reader.at += 1;
        self.header.len += 1;
        true
    }

    /// Skips the optional fields of a gzip header; false until they are all
    /// there.
    fn gzip_fields(&mut self, reader: &mut Reader) -> Result<bool, Error> {
        if self.header.gzip_flags & 0x4 != 0 {
            while self.header.len < 2 {
                if !self.keep(reader) {
                    return Ok(false);
                }
            }
            let extra = usize::from(u16::from_le_bytes([
                self.header.bytes[0],
                self.header.bytes[1],
            ]));
            let skipped = (extra + 2 - self.header.len).min(reader.input.len() - reader.at);
            reader.at += skipped;
            self.header.len += skipped;
            if self.header.len < 2 + extra {
                return Ok(false);
            }
            self.header.gzip_flags &= !0x4;
            self.header.len = 0;
        }
        // The name and the comment end with a zero.
        for flag in [0x8, 0x10] {
            if self.header.gzip_flags & flag != 0 {
                let rest = &reader.input[reader.at..];
                let Some(end) = rest.iter().position(|&b| b == 0) else {
                    reader.at = reader.input.len();
                    return Ok(false);
                };
                reader.at += end + 1;
                self.header.gzip_flags &= !flag;
            }
        }
        if self.header.gzip_flags & 0x2 != 0 {
            while self.header.len < 2 {
                if reader.at >= reader.input.len() {
                    return Ok(false);
                }
                reader.at += 1;
                self.header.len += 1;
            }
        }
        if self.format == Format::Zlib {
            return Err(Error::Corrupt);
        }
        self.at = At::Block;
        Ok(true)
    }

    /// Takes the end of a block which is all that stands between a full window
    /// and the end of the stream.
    fn end_of_block_follows(&mut self, reader: &mut Reader) -> bool {
        if self.pending < WINDOW || self.at != At::Symbol {
            return false;
        }
        let mut look = Reader {
            input: reader.input,
            at: reader.at,
            bits: reader.bits,
        };
        let symbol = if self.block_type != 2 {
            match self.tables.fixed.find(&mut look) {
                Found::Symbol(symbol) => Some(symbol),
                _ => None,
            }
        } else {
            let mut node = self.node;
            self.tables.literal.walk(&mut node, &mut look)
        };
        if symbol != Some(256) {
            return false;
        }
        reader.at = look.at;
        reader.bits = look.bits;
        self.node = 0;
        // Goes on as a stored block with nothing left, which ends it.
        self.remaining = 0;
        self.at = At::Stored;
        true
    }

    /// Adds what has been decoded to the checksum.
    fn sum(&mut self) {
        let len = (self.total - self.summed) as usize;
        let from = (self.summed % WINDOW as u64) as usize;
        let first = len.min(WINDOW - from);
        for part in [from..from + first, 0..len - first] {
            let data = &self.window[part];
            self.checksum = match self.envelope {
                Envelope::Gzip => crc32(self.checksum, data),
                Envelope::Zlib => adler32(self.checksum, data),
                Envelope::Raw => self.checksum,
            };
        }
        self.summed = self.total;
    }

    /// Decodes up to the end of one block, adding to what is pending.
    fn block(&mut self, reader: &mut Reader) -> Result<Block, Error> {
        let block = self.decode_block(reader)?;
        self.sum();
        Ok(block)
    }

    fn put(&mut self, byte: u8) {
        self.window[(self.total % WINDOW as u64) as usize] = byte;
        self.total += 1;
        self.pending += 1;
    }

    fn full(&self) -> bool {
        self.pending >= WINDOW
    }

    fn decode_block(&mut self, reader: &mut Reader) -> Result<Block, Error> {
        macro_rules! take {
            ($count:expr) => {
                match reader.take($count) {
                    Some(value) => value,
                    None => return Ok(Block::NeedInput),
                }
            };
        }
        loop {
            match self.at {
                At::Envelope => return Ok(Block::NeedInput),
                At::Block => {
                    let header = take!(3);
                    self.last |= header & 1 != 0;
                    self.block_type = header >> 1;
                    match self.block_type {
                        0 => {
                            reader.align();
                            self.at = At::StoredLength;
                        }
                        1 => {
                            self.node = 0;
                            self.at = At::Symbol;
                        }
                        2 => self.at = At::LiteralCount,
                        _ => return Err(Error::BlockType),
                    }
                }
                At::StoredLength => {
                    self.length = take!(16);
                    self.at = At::StoredComplement;
                }
                At::StoredComplement => {
                    if take!(16) != !self.length & 0xffff {
                        return Err(Error::Corrupt);
                    }
                    self.remaining = self.length;
                    self.at = At::Stored;
                }
                At::Stored => {
                    while self.remaining > 0 {
                        if self.full() {
                            return Ok(Block::Full);
                        }
                        if reader.bits.len >= 8 {
                            let byte = reader.bits.acc as u8;
                            reader.skip(8);
                            self.put(byte);
                            self.remaining -= 1;
                            continue;
                        }
                        let count = (self.remaining as usize)
                            .min(WINDOW - self.pending)
                            .min(reader.input.len() - reader.at);
                        if count == 0 {
                            return Ok(Block::NeedInput);
                        }
                        let data = &reader.input[reader.at..reader.at + count];
                        let to = (self.total % WINDOW as u64) as usize;
                        let first = count.min(WINDOW - to);
                        self.window[to..to + first].copy_from_slice(&data[..first]);
                        self.window[..count - first].copy_from_slice(&data[first..]);
                        reader.at += count;
                        self.total += count as u64;
                        self.pending += count;
                        self.remaining -= count as u32;
                    }
                    return self.end(reader);
                }
                At::LiteralCount => {
                    self.literal_count = take!(5) as usize + 257;
                    self.at = At::DistanceCount;
                }
                At::DistanceCount => {
                    self.distance_count = take!(5) as usize + 1;
                    self.at = At::CodeCount;
                }
                At::CodeCount => {
                    self.code_count = take!(4) as usize + 4;
                    self.counter = 0;
                    self.at = At::CodeLengths;
                }
                At::CodeLengths => {
                    while self.counter < self.code_count {
                        let length = take!(3);
                        self.tables.code_lengths[usize::from(CODE_ORDER[self.counter])] =
                            length as u8;
                        self.counter += 1;
                    }
                    for &at in &CODE_ORDER[self.counter..] {
                        self.tables.code_lengths[usize::from(at)] = 0;
                    }
                    let Tables {
                        codes,
                        code_lengths,
                        ..
                    } = &mut *self.tables;
                    if !codes.build(code_lengths, false) {
                        return Err(Error::Codes);
                    }
                    self.value = 0;
                    self.counter = 0;
                    self.node = 0;
                    self.at = At::Lengths;
                }
                At::Lengths => {
                    if self.counter < self.literal_count + self.distance_count {
                        let Some(symbol) = self.tables.codes.walk(&mut self.node, reader) else {
                            return Ok(Block::NeedInput);
                        };
                        match symbol {
                            0..16 => {
                                self.value = symbol as u8;
                                self.repeat(1);
                            }
                            16 => self.at = At::Repeat16,
                            17 => {
                                self.value = 0;
                                self.at = At::Repeat17;
                            }
                            _ => {
                                self.value = 0;
                                self.at = At::Repeat18;
                            }
                        }
                    } else {
                        self.build()?;
                        self.node = 0;
                        self.at = At::Symbol;
                    }
                }
                At::Repeat16 => {
                    let times = take!(2) + 3;
                    self.repeat(times);
                }
                At::Repeat17 => {
                    let times = take!(3) + 3;
                    self.repeat(times);
                }
                At::Repeat18 => {
                    let times = take!(7) + 11;
                    self.repeat(times);
                }
                At::Symbol => {
                    if self.full() {
                        return Ok(Block::Full);
                    }
                    let symbol = if self.block_type != 2 {
                        match self.tables.fixed.find(reader) {
                            Found::Symbol(symbol) => Some(symbol),
                            _ => None,
                        }
                    } else {
                        let found = if self.node == 0 {
                            self.tables.fast_literal.find(reader)
                        } else {
                            Found::Long
                        };
                        match found {
                            Found::Symbol(symbol) => Some(symbol),
                            Found::Long => self.tables.literal.walk(&mut self.node, reader),
                            Found::More => None,
                        }
                    };
                    let Some(symbol) = symbol else {
                        return Ok(Block::NeedInput);
                    };
                    self.symbol = symbol;
                    match symbol {
                        0..256 => self.put(symbol as u8),
                        256 => return self.end(reader),
                        257..265 => {
                            self.remaining = symbol - 254;
                            self.node = 0;
                            self.at = At::Distance;
                        }
                        265..285 => self.at = At::LengthExtra,
                        285 => {
                            self.remaining = 258;
                            self.node = 0;
                            self.at = At::Distance;
                        }
                        _ => return Err(Error::Symbol),
                    }
                }
                At::LengthExtra => {
                    let extra = (self.symbol - 261) / 4;
                    let more = take!(extra);
                    self.remaining = more + 3 + ((4 + ((self.symbol - 265) & 3)) << extra);
                    self.node = 0;
                    self.at = At::Distance;
                }
                At::Distance => {
                    let symbol = if self.block_type != 2 {
                        if reader.bits.len < 5 && !reader.pull() {
                            return Ok(Block::NeedInput);
                        }
                        let code = reader.bits.acc as u8 & 31;
                        reader.skip(5);
                        Some(u32::from(code.reverse_bits() >> 3))
                    } else {
                        let found = if self.node == 0 {
                            self.tables.fast_distance.find(reader)
                        } else {
                            Found::Long
                        };
                        match found {
                            Found::Symbol(symbol) => Some(symbol),
                            Found::Long => self.tables.distance.walk(&mut self.node, reader),
                            Found::More => None,
                        }
                    };
                    let Some(symbol) = symbol else {
                        return Ok(Block::NeedInput);
                    };
                    self.symbol = symbol;
                    match symbol {
                        0..4 => {
                            self.distance = symbol + 1;
                            self.at = At::Copy;
                        }
                        4..30 => self.at = At::DistanceExtra,
                        _ => return Err(Error::Symbol),
                    }
                }
                At::DistanceExtra => {
                    let extra = (self.symbol - 2) / 2;
                    let more = take!(extra);
                    self.distance = more + 1 + ((2 + (self.symbol & 1)) << extra);
                    self.at = At::Copy;
                }
                At::Copy => {
                    while self.remaining > 0 {
                        if self.full() {
                            return Ok(Block::Full);
                        }
                        if u64::from(self.distance) > self.total {
                            return Err(Error::Distance);
                        }
                        self.copy();
                    }
                    self.node = 0;
                    self.at = At::Symbol;
                }
                At::Trailer => return self.trailer(reader),
            }
        }
    }

    /// Repeats the last code length `times`, as far as there are codes.
    fn repeat(&mut self, times: u32) {
        let all = self.literal_count + self.distance_count;
        for _ in 0..times {
            if self.counter >= all {
                break;
            }
            match self.counter.checked_sub(self.literal_count) {
                None => self.tables.literal_lengths[self.counter] = self.value,
                Some(at) => self.tables.distance_lengths[at] = self.value,
            }
            self.counter += 1;
        }
        self.at = At::Lengths;
    }

    fn build(&mut self) -> Result<(), Error> {
        let tables = &mut *self.tables;
        let literal = &tables.literal_lengths[..self.literal_count];
        let distance = &tables.distance_lengths[..self.distance_count];
        if !tables.literal.build(literal, false) || !tables.distance.build(distance, true) {
            return Err(Error::Codes);
        }
        tables.fast_literal.build(literal);
        tables.fast_distance.build(distance);
        Ok(())
    }

    /// Copies as much of the match as fits and does not wrap.
    fn copy(&mut self) {
        let distance = self.distance as usize;
        let to = (self.total % WINDOW as u64) as usize;
        let from = (to + WINDOW - distance) % WINDOW;
        let count = (self.remaining as usize)
            .min(WINDOW - self.pending)
            .min(WINDOW - to)
            .min(WINDOW - from);
        if distance >= count {
            self.window.copy_within(from..from + count, to);
        } else if from < to {
            // The source repeats itself: what has been written is copied
            // again, twice as much each time.
            let mut done = 0;
            while done < count {
                let part = (distance + done).min(count - done);
                self.window.copy_within(from..from + part, to + done);
                done += part;
            }
        } else {
            // What is being written is part of the source, which wraps.
            for i in 0..count {
                self.window[to + i] = self.window[(from + i) % WINDOW];
            }
        }
        self.total += count as u64;
        self.pending += count;
        self.remaining -= count as u32;
    }

    /// The end of a block, and of the stream if it was the last.
    fn end(&mut self, reader: &mut Reader) -> Result<Block, Error> {
        if !self.last {
            self.at = At::Block;
            return Ok(Block::Done);
        }
        reader.align();
        self.at = At::Trailer;
        self.trailer(reader)
    }

    fn trailer(&mut self, reader: &mut Reader) -> Result<Block, Error> {
        let bytes = match self.envelope {
            Envelope::Raw => 0,
            Envelope::Zlib => 4,
            Envelope::Gzip => 8,
        };
        while reader.bits.len < 8 * bytes {
            if !reader.pull() {
                return Ok(Block::NeedInput);
            }
        }
        if bytes > 0 {
            self.sum();
            let stored = reader.bits.acc as u32;
            let stored = match self.envelope {
                Envelope::Zlib => stored.swap_bytes(),
                _ => stored,
            };
            if stored != self.checksum {
                return Err(Error::Checksum);
            }
            // The length which gzip repeats is not looked at.
            reader.bits = Bits::default();
        }
        self.complete = true;
        self.at = At::Block;
        Ok(Block::Done)
    }
}
