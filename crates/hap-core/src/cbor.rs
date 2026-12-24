//! CBOR items as the `+cbor` log format writes them, in binary or in
//! hexadecimal.

use crate::encode::{NoRoom, push_hex};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CborForm {
    Binary,
    Hex,
}

/// Writes items into the `room` bytes that are left in a log line. An item
/// that does not fit is an error and leaves the output unchanged.
pub struct Cbor<'a> {
    out: &'a mut Vec<u8>,
    end: usize,
    form: CborForm,
}

impl<'a> Cbor<'a> {
    pub fn new(out: &'a mut Vec<u8>, room: usize, form: CborForm) -> Self {
        let end = out.len().saturating_add(room);
        Self { out, end, form }
    }

    fn atomically(
        &mut self,
        write: impl FnOnce(&mut Self) -> Result<(), NoRoom>,
    ) -> Result<(), NoRoom> {
        let base = self.out.len();
        let result = write(self);
        if result.is_err() {
            self.out.truncate(base);
        }
        result
    }

    fn hex_byte(&mut self, byte: u8) -> Result<(), NoRoom> {
        if self.end - self.out.len() < 2 {
            return Err(NoRoom);
        }
        push_hex(self.out, byte);
        Ok(())
    }

    /// The initial byte of major type `major` (its top three bits) and the
    /// argument.
    fn argument(&mut self, major: u8, value: u64) -> Result<(), NoRoom> {
        let (info, len) = match value {
            0..24 => (value as u8, 0),
            _ if value <= 0xff => (24, 1),
            _ if value <= 0xffff => (25, 2),
            _ if value <= 0xffff_ffff => (26, 4),
            _ => (27, 8),
        };
        let bytes = value.to_be_bytes();
        let tail = &bytes[8 - len..];
        match self.form {
            CborForm::Hex => {
                self.hex_byte(major | info)?;
                tail.iter().try_for_each(|&b| self.hex_byte(b))
            }
            CborForm::Binary => {
                // C keeps one byte free after the argument.
                if self.end - self.out.len() <= len + 1 {
                    return Err(NoRoom);
                }
                self.out.push(major | info);
                self.out.extend_from_slice(tail);
                Ok(())
            }
        }
    }

    pub fn unsigned(&mut self, value: u64) -> Result<(), NoRoom> {
        self.atomically(|c| c.argument(0x00, value))
    }

    pub fn signed(&mut self, value: i64) -> Result<(), NoRoom> {
        let major = if value < 0 { 0x20 } else { 0x00 };
        let argument = if value < 0 { !value } else { value };
        self.atomically(|c| c.argument(major, argument as u64))
    }

    /// The header of a string of `len` bytes of major type `major`, without
    /// its contents.
    pub fn header(&mut self, major: u8, len: usize) -> Result<(), NoRoom> {
        self.atomically(|c| c.argument(major, len as u64))
    }

    fn string(&mut self, major: u8, data: &[u8]) -> Result<(), NoRoom> {
        self.atomically(|c| {
            c.argument(major, data.len() as u64)?;
            match c.form {
                CborForm::Hex => data.iter().try_for_each(|&b| c.hex_byte(b)),
                CborForm::Binary => {
                    if data.len() >= c.end - c.out.len() {
                        return Err(NoRoom);
                    }
                    c.out.extend_from_slice(data);
                    Ok(())
                }
            }
        })
    }

    pub fn text(&mut self, data: &[u8]) -> Result<(), NoRoom> {
        self.string(0x60, data)
    }

    pub fn bytes(&mut self, data: &[u8]) -> Result<(), NoRoom> {
        self.string(0x40, data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(write: impl FnOnce(&mut Cbor<'_>) -> Result<(), NoRoom>) -> Vec<u8> {
        let mut out = Vec::new();
        write(&mut Cbor::new(&mut out, 100, CborForm::Hex)).unwrap();
        out
    }

    #[test]
    fn items() {
        // Examples of RFC 8949.
        assert_eq!(hex(|c| c.unsigned(23)), b"17");
        assert_eq!(hex(|c| c.unsigned(1000)), b"1903E8");
        assert_eq!(hex(|c| c.signed(-1000)), b"3903E7");
        assert_eq!(hex(|c| c.signed(i64::MIN)), b"3B7FFFFFFFFFFFFFFF");
        assert_eq!(hex(|c| c.text(b"IETF")), b"6449455446");
        assert_eq!(hex(|c| c.bytes(b"\x01\x02")), b"420102");
    }

    #[test]
    fn room() {
        let mut out = Vec::new();
        assert!(
            Cbor::new(&mut out, 1, CborForm::Binary)
                .unsigned(0)
                .is_err()
        );
        assert!(Cbor::new(&mut out, 3, CborForm::Binary).text(b"a").is_ok());
        assert_eq!(out, b"\x61a");
        out.clear();
        assert!(Cbor::new(&mut out, 3, CborForm::Hex).text(b"a").is_err());
        assert_eq!(out, b"");
    }
}
