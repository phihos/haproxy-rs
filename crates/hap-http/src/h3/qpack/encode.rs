//! The fields of one field section, literal or from the static table, never
//! Huffman coded. The room checks are those of C, which are not always exact.
//! C: qpack-enc.c

use crate::method::Method;

/// The size C computes for an integer: its groups of 7 bits, which can be one
/// more than it needs. C: qpack_get_prefix_int_size
fn prefix_int_size(value: usize, bits: u32) -> usize {
    if value < (1 << bits) - 1 {
        return 1;
    }
    1 + (usize::BITS - value.leading_zeros()).div_ceil(7) as usize
}

fn put_int(out: &mut Vec<u8>, value: usize, bits: u32, first: u8) {
    let max = (1usize << bits) - 1;
    if value < max {
        out.push(first | value as u8);
        return;
    }
    out.push(first | max as u8);
    let mut rest = value - max;
    while rest > 0x7f {
        out.push(0x80 | (rest & 0x7f) as u8);
        rest >>= 7;
    }
    out.push(rest as u8);
}

/// A field section under construction, which may grow to `capacity` bytes.
/// Every method returns `false`, and may leave a part behind, when the field
/// does not fit.
#[derive(Debug)]
pub struct Section {
    out: Vec<u8>,
    capacity: usize,
}

impl Section {
    /// An empty section without even the prefix.
    pub fn new(capacity: usize) -> Section {
        // Room for the head of most messages at once, and for a short body
        // behind it where the block is sent as it is.
        Section {
            out: Vec::with_capacity(256),
            capacity,
        }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.out
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.out
    }

    fn room(&self) -> usize {
        self.capacity.saturating_sub(self.out.len())
    }

    /// Required Insert Count and Delta Base, both 0.
    pub fn prefix(&mut self) -> bool {
        let fits = self.room() >= 2;
        if fits {
            self.out.extend_from_slice(&[0, 0]);
        }
        fits
    }

    fn indexed(&mut self, index: usize) {
        put_int(&mut self.out, index, 6, 0xc0);
    }

    /// A literal value with the name of a static entry.
    fn with_name(&mut self, index: usize, value: &[u8]) {
        put_int(&mut self.out, index, 4, 0x50);
        put_int(&mut self.out, value.len(), 7, 0);
        self.out.extend_from_slice(value);
    }

    /// `status` is from 100 to 999.
    pub fn status(&mut self, status: u16) -> bool {
        let index = match status {
            103 => 24,
            200 => 25,
            304 => 26,
            404 => 27,
            503 => 28,
            100 => 63,
            204 => 64,
            206 => 65,
            302 => 66,
            400 => 67,
            403 => 68,
            421 => 69,
            425 => 70,
            500 => 71,
            _ => {
                let digits = [status / 100, status / 10 % 10, status % 10].map(|d| b'0' + d as u8);
                // the whole field or a failure
                if self.room() < 6 {
                    return false;
                }
                self.with_name(24, &digits);
                return true;
            }
        };
        if self.room() < prefix_int_size(index, 6) {
            return false;
        }
        self.indexed(index);
        true
    }

    /// `name` is used for the methods which the static table does not have.
    pub fn method(&mut self, method: Method, name: &[u8]) -> bool {
        let index = match method {
            Method::Connect => 15,
            Method::Delete => 16,
            Method::Get => 17,
            Method::Head => 18,
            Method::Options => 19,
            Method::Post => 20,
            Method::Put => 21,
            _ => {
                if self.room() < 2 + prefix_int_size(name.len(), 7) + name.len() {
                    return false;
                }
                self.with_name(15, name);
                return true;
            }
        };
        if self.room() < 2 {
            return false;
        }
        self.indexed(index);
        true
    }

    pub fn scheme(&mut self, scheme: &[u8]) -> bool {
        let index = match scheme {
            b"https" => 23,
            b"http" => 22,
            _ => {
                if self.room() < 2 + prefix_int_size(scheme.len(), 7) + scheme.len() {
                    return false;
                }
                self.with_name(23, scheme);
                return true;
            }
        };
        if self.room() < 2 {
            return false;
        }
        self.indexed(index);
        true
    }

    pub fn path(&mut self, path: &[u8]) -> bool {
        if path == b"/" {
            let fits = self.room() >= 1;
            if fits {
                self.indexed(1);
            }
            return fits;
        }
        self.named(1, path)
    }

    pub fn authority(&mut self, authority: &[u8]) -> bool {
        self.named(0, authority)
    }

    fn named(&mut self, index: usize, value: &[u8]) -> bool {
        let fits = self.room() >= 1 + prefix_int_size(value.len(), 7) + value.len();
        if fits {
            self.with_name(index, value);
        }
        fits
    }

    /// A literal field line with a literal name.
    pub fn header(&mut self, name: &[u8], value: &[u8]) -> bool {
        let size = prefix_int_size(name.len(), 3)
            + name.len()
            + prefix_int_size(value.len(), 7)
            + value.len();
        if size > self.room() {
            return false;
        }
        put_int(&mut self.out, name.len(), 3, 0x20);
        self.out.extend_from_slice(name);
        put_int(&mut self.out, value.len(), 7, 0);
        self.out.extend_from_slice(value);
        true
    }
}
