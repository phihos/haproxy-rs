//! A field section becomes a list of fields. C: qpack_decode_fs

use std::borrow::Cow;

use super::table::STATIC_TABLE;
use crate::header_list::{Header, Name};
use crate::hpack::huffman;

/// Why a field section is refused, numbered as `QPACK_RET_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The only one which the peer is told about
    /// (QPACK_DECOMPRESSION_FAILED); the others close the connection with
    /// H3_INTERNAL_ERROR.
    Decompression = 1,
    RequiredInsertCount = 2,
    DeltaBase = 3,
    Truncated = 4,
    Huffman = 5,
    TooLarge = 6,
}

/// An integer with a prefix of `bits` bits, of at most 62 bits; `None` when it
/// ends early or is too large. C: qpack_get_varint
pub(super) fn integer(data: &mut &[u8], bits: u32) -> Option<u64> {
    const LIMIT: u64 = (1 << 62) - 1;
    let prefix = (1u64 << bits) - 1;
    let (&first, mut rest) = data.split_first()?;
    let mut value = u64::from(first) & prefix;
    if value == prefix {
        let mut shift = 0;
        loop {
            let (&byte, tail) = rest.split_first()?;
            rest = tail;
            if shift >= 63 {
                return None;
            }
            let low = u64::from(byte & 127);
            if low > (LIMIT - value) >> shift {
                return None;
            }
            value += low << shift;
            shift += 7;
            if byte < 128 {
                break;
            }
        }
    }
    *data = rest;
    Some(value)
}

/// The room of the buffer into which C decodes Huffman coded strings, one byte
/// of which every string takes before it.
struct Scratch {
    used: usize,
    size: usize,
}

impl Scratch {
    fn huffman(&mut self, text: &[u8]) -> Result<Vec<u8>, Error> {
        if self.used + 1 >= self.size {
            return Err(Error::TooLarge);
        }
        self.used += 1;
        let out = huffman::decode(text, self.size - self.used).map_err(|_| Error::Huffman)?;
        self.used += out.len();
        Ok(out)
    }

    /// Takes `length` bytes, Huffman coded or not.
    fn string<'a>(
        &mut self,
        data: &mut &'a [u8],
        length: u64,
        coded: bool,
    ) -> Result<Cow<'a, [u8]>, Error> {
        let (text, rest) = usize::try_from(length)
            .ok()
            .and_then(|n| data.split_at_checked(n))
            .ok_or(Error::Truncated)?;
        *data = rest;
        if coded {
            self.huffman(text).map(Cow::Owned)
        } else {
            Ok(Cow::Borrowed(text))
        }
    }
}

/// An entry of the static table. There is no other table, so anything else is
/// an invalid reference.
fn entry(is_static: bool, index: Option<u64>) -> Result<(&'static [u8], &'static [u8]), Error> {
    index
        .filter(|_| is_static)
        .and_then(|i| usize::try_from(i).ok())
        .and_then(|i| STATIC_TABLE.get(i).copied())
        .ok_or(Error::Decompression)
}

/// Decodes the field section of one HEADERS frame. At most `list_size - 1`
/// fields are accepted, and `scratch` bytes of Huffman coded strings, one more
/// per string. Pseudo-headers come with their names spelled out.
pub fn decode(data: &[u8], list_size: usize, scratch: usize) -> Result<Vec<Header<'_>>, Error> {
    let mut data = data;
    let required = integer(&mut data, 8).ok_or(Error::RequiredInsertCount)?;
    // the sign bit and the start of the Delta Base
    if data.is_empty() {
        return Err(Error::Truncated);
    }
    integer(&mut data, 7).ok_or(Error::DeltaBase)?;
    // we allow no dynamic table, so nothing can be required of it
    if required != 0 {
        return Err(Error::Decompression);
    }

    let mut scratch = Scratch {
        used: 0,
        size: scratch,
    };
    let mut list: Vec<Header<'_>> = Vec::with_capacity(list_size.min(16));
    while let Some(&first) = data.first() {
        if list.len() >= list_size {
            return Err(Error::TooLarge);
        }
        let (name, value): (Cow<'_, [u8]>, Cow<'_, [u8]>) = if first & 0x80 != 0 {
            // indexed field line
            let (name, value) = entry(
                first & 0x40 != 0,
                Some(integer(&mut data, 6).ok_or(Error::Truncated)?),
            )?;
            (name.into(), value.into())
        } else if first & 0x40 != 0 {
            // literal field line with a name reference
            let index = integer(&mut data, 4);
            if index.is_none() || data.is_empty() {
                return Err(Error::Truncated);
            }
            let (name, _) = entry(first & 0x10 != 0, index)?;
            let coded = data.first().is_some_and(|&c| c & 0x80 != 0);
            let length = integer(&mut data, 7).ok_or(Error::Truncated)?;
            (name.into(), scratch.string(&mut data, length, coded)?)
        } else if first & 0x20 != 0 {
            // literal field line with a literal name
            let length = integer(&mut data, 3).ok_or(Error::Truncated)?;
            // the name, and at least the start of the value
            if data.len() as u64 <= length {
                return Err(Error::Truncated);
            }
            let name = scratch.string(&mut data, length, first & 0x08 != 0)?;
            let coded = data.first().is_some_and(|&c| c & 0x80 != 0);
            let length = integer(&mut data, 7).ok_or(Error::Truncated)?;
            (name, scratch.string(&mut data, length, coded)?)
        } else {
            // the post-base forms refer to the dynamic table
            return Err(Error::Decompression);
        };
        if name.is_empty() {
            return Err(Error::Decompression);
        }
        list.push(Header {
            name: Name::Literal(name),
            value,
        });
    }
    // C ends the list with an empty field, which needs a place too
    if list.len() >= list_size {
        return Err(Error::TooLarge);
    }
    Ok(list)
}
