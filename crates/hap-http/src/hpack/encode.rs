//! The encoder. It never adds to a table: fields refer to the static table or
//! are literals, written "with indexing" by name index, which this side never
//! uses. Strings are never Huffman coded.
//! C: hpack-enc.c, hpack-enc.h

use super::table::STATIC_TABLE;
use crate::method::Method;

/// A header block being written, with room for `capacity` bytes. A field that
/// does not fit is not written and `false` comes back.
#[derive(Debug, Clone)]
pub struct Block {
    bytes: Vec<u8>,
    capacity: usize,
}

/// Bytes the length of a string takes, or `None` if too long to encode.
fn length_bytes(len: usize) -> Option<usize> {
    Some(match len.checked_sub(127) {
        None => 1,
        Some(rest) if rest < 1 << 7 => 2,
        Some(rest) if rest < 1 << 14 => 3,
        Some(rest) if rest < 1 << 21 => 4,
        Some(_) => return None,
    })
}

impl Block {
    /// `prefix` counts against the capacity, such as a frame header.
    pub fn new(prefix: Vec<u8>, capacity: usize) -> Block {
        Block {
            bytes: prefix,
            capacity,
        }
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    fn room(&self, len: usize) -> bool {
        self.bytes.len() + len <= self.capacity
    }

    /// One byte as it is, such as a table size update or an indexed field.
    pub fn byte(&mut self, byte: u8) -> bool {
        let fits = self.room(1);
        if fits {
            self.bytes.push(byte);
        }
        fits
    }

    fn length(&mut self, len: usize) {
        match len.checked_sub(127) {
            None => self.bytes.push(len as u8),
            Some(mut rest) => {
                self.bytes.push(127);
                while rest >= 128 {
                    self.bytes.push(rest as u8 | 128);
                    rest >>= 7;
                }
                self.bytes.push(rest as u8);
            }
        }
    }

    fn string(&mut self, text: &[u8]) {
        self.length(text.len());
        self.bytes.extend_from_slice(text);
    }

    /// A field by name: with the first static entry of that name, else as a
    /// literal name without indexing.
    /// C: hpack_encode_header
    pub fn header(&mut self, name: &[u8], value: &[u8]) -> bool {
        if self.bytes.len() >= self.capacity {
            return false;
        }
        let start = self.bytes.len();
        if let Some(i) = STATIC_TABLE.iter().position(|&(n, _)| n == name) {
            self.bytes.push(0x40 | (i + 1) as u8);
        } else {
            match length_bytes(name.len()) {
                Some(n) if self.room(1 + n + name.len()) => {
                    self.bytes.push(0);
                    self.string(name);
                }
                _ => return false,
            }
        }
        match length_bytes(value.len()) {
            Some(n) if self.room(n + value.len()) => {
                self.string(value);
                true
            }
            _ => {
                self.bytes.truncate(start);
                false
            }
        }
    }

    /// A literal value for the static entry `index`.
    fn indexed_name(&mut self, index: u8, value: &[u8]) -> bool {
        match length_bytes(value.len()) {
            Some(n) if self.room(1 + n + value.len()) => {
                self.bytes.push(0x40 | index);
                self.string(value);
                true
            }
            _ => false,
        }
    }

    /// `:status`, between 100 and 999.
    pub fn status(&mut self, status: u16) -> bool {
        let indexed = match status {
            200 => 0x88,
            204 => 0x89,
            206 => 0x8a,
            304 => 0x8b,
            400 => 0x8c,
            404 => 0x8d,
            500 => 0x8e,
            _ => {
                let digit = |n: u16| b'0' + (n % 10) as u8;
                let text = [digit(status / 100), digit(status / 10), digit(status)];
                return self.indexed_name(8, &text);
            }
        };
        self.byte(indexed)
    }

    /// `:method`; `name` is used for methods without a static entry.
    pub fn method(&mut self, method: Method, name: &[u8]) -> bool {
        match method {
            Method::Get if self.room(1) => self.byte(0x82),
            Method::Post if self.room(1) => self.byte(0x83),
            _ => self.indexed_name(2, name),
        }
    }

    pub fn scheme(&mut self, scheme: &[u8]) -> bool {
        match scheme {
            b"https" if self.room(1) => self.byte(0x87),
            b"http" if self.room(1) => self.byte(0x86),
            _ => self.indexed_name(6, scheme),
        }
    }

    pub fn path(&mut self, path: &[u8]) -> bool {
        match path {
            b"/" if self.room(1) => self.byte(0x84),
            b"/index.html" if self.room(1) => self.byte(0x85),
            _ => self.indexed_name(4, path),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choices() {
        let mut b = Block::new(Vec::new(), 1000);
        assert!(b.status(200) && b.status(201) && b.header(b"server", b"s"));
        assert!(b.header(b"x-a", b"") && b.method(Method::Put, b"PUT") && b.path(b"/a"));
        assert_eq!(
            b.into_bytes(),
            b"\x88\x48\x03201\x76\x01s\x00\x03x-a\x00\x42\x03PUT\x44\x02/a"
        );
    }

    #[test]
    fn long_strings_and_room() {
        let mut b = Block::new(Vec::new(), 1000);
        assert!(b.header(b"age", &[b'a'; 300]));
        assert_eq!(&b.into_bytes()[..4], b"\x55\x7f\xad\x01");
        let mut b = Block::new(Vec::new(), 4);
        assert!(!b.header(b"age", b"123"));
        assert!(b.is_empty());
        assert!(b.header(b"age", b"12"));
        assert!(!b.byte(0));
    }
}
