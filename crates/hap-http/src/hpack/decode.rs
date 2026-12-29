//! The decoder of one direction of a connection.
//! C: hpack-dec.c: hpack_decode_frame

use std::borrow::Cow;

use super::huffman;
use super::table::{STATIC_TABLE, Table};
use crate::header_list::{Header, Name, Pseudo};

/// Why a header block is refused, numbered as `HPACK_ERR_*`. Any of them is a
/// connection error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    UnknownOpcode = 2,
    Truncated = 3,
    Huffman = 4,
    TooLarge = 9,
    InvalidArgument = 16,
}

/// The entries of the static table that stand for a pseudo-header.
fn pseudo_of_index(index: u32) -> Option<Pseudo> {
    Some(match index {
        1 => Pseudo::Authority,
        2 | 3 => Pseudo::Method,
        4 | 5 => Pseudo::Path,
        6 | 7 => Pseudo::Scheme,
        8..=14 => Pseudo::Status,
        _ => return None,
    })
}

/// The bytes not read yet.
struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn peek(&self) -> Result<u8, Error> {
        self.0.first().copied().ok_or(Error::Truncated)
    }

    /// An integer with a prefix of `bits` bits. It may wrap, as in C.
    fn integer(&mut self, bits: u32) -> Result<u32, Error> {
        let prefix = (1u32 << bits) - 1;
        let (&first, mut rest) = self.0.split_first().ok_or(Error::Truncated)?;
        let mut value = u32::from(first) & prefix;
        if value == prefix {
            let (mut max, mut shift) = (u32::MAX, 0u32);
            loop {
                let (&byte, tail) = rest.split_first().ok_or(Error::Truncated)?;
                rest = tail;
                let low = u32::from(byte & 127);
                if low != 0 {
                    if low > max {
                        return Err(Error::Truncated);
                    }
                    value = value.wrapping_add(low.wrapping_shl(shift));
                }
                max >>= 7;
                shift = shift.saturating_add(7);
                if byte < 128 {
                    break;
                }
            }
        }
        self.0 = rest;
        Ok(value)
    }

    /// A string as it is coded, and whether it is Huffman coded.
    fn string(&mut self) -> Result<(bool, &'a [u8]), Error> {
        let huffman = self.peek()? & 0x80 != 0;
        let len = self.integer(7)? as usize;
        let (text, rest) = self.0.split_at_checked(len).ok_or(Error::Truncated)?;
        self.0 = rest;
        Ok((huffman, text))
    }
}

/// The room C has for strings it must copy: one buffer, in which every string
/// also takes one byte before it.
struct Scratch {
    used: usize,
    size: usize,
}

impl Scratch {
    fn start(&mut self) -> Result<(), Error> {
        if self.used + 1 >= self.size {
            return Err(Error::TooLarge);
        }
        self.used += 1;
        Ok(())
    }

    fn copy<'a>(&mut self, text: &[u8]) -> Result<Cow<'a, [u8]>, Error> {
        self.start()?;
        if self.used + text.len() > self.size {
            return Err(Error::TooLarge);
        }
        self.used += text.len();
        Ok(Cow::Owned(text.to_vec()))
    }

    fn string<'a>(&mut self, (coded, text): (bool, &'a [u8])) -> Result<Cow<'a, [u8]>, Error> {
        if !coded {
            return Ok(Cow::Borrowed(text));
        }
        self.start()?;
        let out = huffman::decode(text, self.size - self.used).map_err(|_| Error::Huffman)?;
        self.used += out.len();
        Ok(Cow::Owned(out))
    }
}

#[derive(Debug, Clone)]
pub struct Decoder {
    table: Table,
}

impl Decoder {
    /// `table_size` is `tune.h2.header-table-size`.
    pub fn new(table_size: usize) -> Decoder {
        Decoder {
            table: Table::new(table_size),
        }
    }

    pub fn table(&self) -> &Table {
        &self.table
    }

    /// Name and value of a valid index. What comes from the dynamic table is
    /// copied, since the table may change.
    fn entry<'a>(
        &self,
        index: u32,
        scratch: &mut Scratch,
        value: bool,
    ) -> Result<Cow<'a, [u8]>, Error> {
        let i = (index as usize).checked_sub(1).ok_or(Error::TooLarge)?;
        if let Some(&(n, v)) = STATIC_TABLE.get(i) {
            return Ok(Cow::Borrowed(if value { v } else { n }));
        }
        let (n, v) = self
            .table
            .get(i - STATIC_TABLE.len())
            .ok_or(Error::TooLarge)?;
        scratch.copy(if value { v } else { n })
    }

    fn check_index(&self, index: u32) -> Result<(), Error> {
        if index == 0 || index as usize > STATIC_TABLE.len() + self.table.len() {
            return Err(Error::TooLarge);
        }
        Ok(())
    }

    /// Decodes a header block. At most `list_size - 1` fields come out, and the
    /// strings that need room (Huffman coded or from the table) must fit in
    /// `scratch_size` bytes, `tune.bufsize`. The table keeps what was added
    /// before an error, which ends the connection anyway.
    pub fn decode<'a>(
        &mut self,
        block: &'a [u8],
        list_size: usize,
        scratch_size: usize,
    ) -> Result<Vec<Header<'a>>, Error> {
        let mut input = Input(block);
        let mut scratch = Scratch {
            used: 0,
            size: scratch_size,
        };
        // A field takes a byte at least. Room for those of a usual request at
        // once, instead of growing by doubling.
        let mut list = Vec::with_capacity(block.len().min(list_size).min(24));
        while let Some(&first) = input.0.first() {
            let mut index_it = false;
            let (name, value) = match first {
                0x80 => return Err(Error::UnknownOpcode),
                0x81.. => {
                    let index = input.integer(7)?;
                    self.check_index(index)?;
                    let value = self.entry(index, &mut scratch, true)?;
                    let name = match pseudo_of_index(index) {
                        Some(p) => Name::Pseudo(p),
                        None => Name::Literal(self.entry(index, &mut scratch, false)?),
                    };
                    (name, value)
                }
                // a table size update, which only comes first
                0x20..=0x3f => {
                    if !list.is_empty() {
                        return Err(Error::TooLarge);
                    }
                    // the table is not resized
                    if input.integer(5)? as usize > self.table.size() {
                        return Err(Error::InvalidArgument);
                    }
                    continue;
                }
                // literal name
                0x00 | 0x10 | 0x40 => {
                    index_it = first == 0x40;
                    input.0 = &input.0[1..];
                    let name = input.string()?;
                    let name = scratch.string(name)?;
                    let value = input.string()?;
                    (Name::Literal(name), scratch.string(value)?)
                }
                // indexed name
                _ => {
                    index_it = first >= 0x41;
                    let index = input.integer(if index_it { 6 } else { 4 })?;
                    input.peek()?;
                    self.check_index(index)?;
                    let value = input.string()?;
                    let value = scratch.string(value)?;
                    let name = match pseudo_of_index(index).filter(|_| !index_it) {
                        Some(p) => Name::Pseudo(p),
                        None => Name::Literal(self.entry(index, &mut scratch, false)?),
                    };
                    (name, value)
                }
            };
            if matches!(&name, Name::Literal(n) if n.is_empty()) {
                return Err(Error::InvalidArgument);
            }
            if list.len() >= list_size {
                return Err(Error::TooLarge);
            }
            if index_it && let Name::Literal(n) = &name {
                self.table.insert(n, &value);
            }
            list.push(Header { name, value });
        }
        // C needs one more entry to mark the end
        if list.len() >= list_size {
            return Err(Error::TooLarge);
        }
        Ok(list)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(d: &mut Decoder, block: &[u8]) -> Result<Vec<(String, String)>, Error> {
        Ok(d.decode(block, 10, 100)?
            .iter()
            .map(|h| {
                (
                    String::from_utf8_lossy(h.name.bytes()).into_owned(),
                    String::from_utf8_lossy(&h.value).into_owned(),
                )
            })
            .collect())
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter().map(|&(n, v)| (n.into(), v.into())).collect()
    }

    #[test]
    fn indexed_and_literal() {
        let mut d = Decoder::new(4096);
        let got = decode(&mut d, b"\x82\x87\x41\x03a.b\x40\x01x\x01y").expect("block");
        let want = [
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "a.b"),
            ("x", "y"),
        ];
        assert_eq!(got, pairs(&want));
        // the two entries added, newest first
        let got = decode(&mut d, b"\xbe\xbf").expect("block");
        assert_eq!(got, pairs(&[("x", "y"), (":authority", "a.b")]));
    }

    #[test]
    fn errors() {
        let mut d = Decoder::new(4096);
        assert_eq!(decode(&mut d, b"\x80"), Err(Error::UnknownOpcode));
        assert_eq!(decode(&mut d, b"\xbe"), Err(Error::TooLarge));
        assert_eq!(decode(&mut d, b"\xff"), Err(Error::Truncated));
        assert_eq!(decode(&mut d, b"\x01"), Err(Error::Truncated));
        assert_eq!(decode(&mut d, b"\x00\x00\x00"), Err(Error::InvalidArgument));
        assert_eq!(decode(&mut d, b"\x82\x20"), Err(Error::TooLarge));
        assert_eq!(decode(&mut d, b"\x3f\xe1\x1f\x82").map(|l| l.len()), Ok(1));
        assert_eq!(decode(&mut d, b"\x3f\xe2\x1f"), Err(Error::InvalidArgument));
        assert_eq!(decode(&mut d, b"\x00\x81\xff\x00"), Err(Error::Huffman));
        assert_eq!(decode(&mut d, &[0x82; 10]), Err(Error::TooLarge));
        assert_eq!(decode(&mut d, &[0x82; 9]).map(|l| l.len()), Ok(9));
    }
}
