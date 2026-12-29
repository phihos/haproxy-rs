//! The line being built: how one value is written with the options of its
//! node, within the room that is left.
//! C: log.c: lf_text_len, lf_int, lf_encode_*, _lf_cbor_*, LOGCHAR

use super::compile::Typecast;
use super::options;
use crate::sample::SmpType;
use hap_core::cbor::{Cbor, CborForm};
use hap_core::encode::{self, ByteSet, JSON_MAP, RFC5424_MAP};
use hap_core::number;

/// Something did not fit: the line ends here.
#[derive(Debug)]
pub(super) struct Full;

impl From<encode::NoRoom> for Full {
    fn from(_: encode::NoRoom) -> Full {
        Full
    }
}

pub(super) type Written = Result<(), Full>;

const HEX: &[u8; 16] = b"0123456789ABCDEF";

pub(super) struct Line {
    pub out: Vec<u8>,
    /// The room for the line including the zero C ends it with, so that
    /// `out.len() < size` always holds.
    size: usize,
    /// The options and typecast of the node being written.
    pub options: u32,
    pub typecast: Typecast,
    /// Inside a text that is written in several parts.
    pub in_text: bool,
}

/// The length of the multi-byte UTF-8 sequence `text` starts with and its code
/// point, if it may be copied as it is (`_lf_json_utf8_len`).
fn utf8_sequence(text: &[u8]) -> Option<(usize, u32)> {
    let len = match text.first()? {
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf7 => 4,
        _ => return None,
    };
    let c = std::str::from_utf8(text.get(..len)?).ok()?.chars().next()?;
    (!matches!(c, '\u{fffe}' | '\u{ffff}')).then_some((len, u32::from(c)))
}

/// Appends the few digits of a number, byte by byte: a call to copy them
/// costs more than they do.
fn push_digits(out: &mut Vec<u8>, digits: &[u8]) {
    out.reserve(digits.len());
    for &digit in digits {
        out.push(digit);
    }
}

/// The bytes before the first zero.
pub(super) fn c_str(text: &[u8]) -> &[u8] {
    text.split(|&c| c == 0).next().unwrap_or_default()
}

impl Line {
    pub fn new(size: usize, options: u32, mut out: Vec<u8>) -> Line {
        out.clear();
        // What most lines and values stay under, so that they do not grow a
        // few bytes at a time.
        out.reserve(size.min(256));
        Line {
            out,
            size: size.max(1),
            options,
            typecast: Typecast::Same,
            in_text: false,
        }
    }

    pub fn has(&self, option: u32) -> bool {
        self.options & option != 0
    }

    /// `dst + maxsize - tmplog`
    pub fn room(&self) -> usize {
        self.size - self.out.len()
    }

    /// The position nothing but the final zero may reach.
    fn end(&self) -> usize {
        self.size - 1
    }

    pub fn put(&mut self, bytes: &[u8]) -> Written {
        if bytes.len() >= self.room() {
            return Err(Full);
        }
        self.out.extend_from_slice(bytes);
        Ok(())
    }

    /// An escape sequence, which must leave one more byte free than plain
    /// text.
    fn put_escape(&mut self, bytes: &[u8]) -> Written {
        if self.out.len() + bytes.len() >= self.end() {
            return Err(Full);
        }
        self.out.extend_from_slice(bytes);
        Ok(())
    }

    /// Runs `write` and takes back what it wrote if it fails.
    fn whole(&mut self, write: impl FnOnce(&mut Line) -> Written) -> Written {
        let base = self.out.len();
        let result = write(self);
        if result.is_err() {
            self.out.truncate(base);
        }
        result
    }

    fn cbor(&mut self) -> Cbor<'_> {
        let room = self.room() - 1;
        let form = if self.options & options::BIN != 0 {
            CborForm::Binary
        } else {
            CborForm::Hex
        };
        Cbor::new(&mut self.out, room, form)
    }

    /// A single CBOR initial byte (`_lf_cbor_encode_byte`).
    pub fn cbor_byte(&mut self, byte: u8) -> Written {
        if self.has(options::BIN) {
            self.put(&[byte])
        } else {
            self.put(&[HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 15)]])
        }
    }

    pub fn cbor_text(&mut self, text: &[u8]) -> Written {
        Ok(self.cbor().text(text)?)
    }

    /// `LOGCHAR`
    pub fn char(&mut self, c: u8) -> Written {
        if self.has(options::CBOR) && self.in_text {
            self.cbor_text(&[c])
        } else {
            self.put(&[c])
        }
    }

    /// A character that only belongs to the plain format (`LOGMETACHAR`).
    pub fn meta_char(&mut self, c: u8) -> Written {
        if self.has(options::ENCODE) {
            Ok(())
        } else {
            self.char(c)
        }
    }

    pub fn start_text(&mut self) -> Written {
        self.in_text = true;
        if self.has(options::CBOR) {
            self.cbor_byte(0x7f)
        } else if self.has(options::QUOTE | options::JSON) {
            self.char(b'"')
        } else {
            Ok(())
        }
    }

    #[inline]
    pub fn end_text(&mut self) -> Written {
        if !self.in_text {
            return Ok(());
        }
        self.in_text = false;
        if self.has(options::CBOR) {
            self.cbor_byte(0xff)
        } else if self.has(options::QUOTE | options::JSON) {
            self.char(b'"')
        } else {
            Ok(())
        }
    }

    /// Text of the format itself: as much of it as fits, but not nothing.
    pub fn literal(&mut self, text: &[u8]) -> Written {
        let n = text.len().min(self.room().saturating_sub(1));
        match text[..n] {
            // The separators of a format, mostly: no call to copy one byte.
            [byte] => self.out.push(byte),
            ref text => self.out.extend_from_slice(text),
        }
        if n == 0 { Err(Full) } else { Ok(()) }
    }

    fn json_escape(&mut self, byte: u8) -> Written {
        let short = match byte {
            b'"' | b'\\' => byte,
            8 => b'b',
            12 => b'f',
            b'\n' => b'n',
            b'\r' => b'r',
            b'\t' => b't',
            _ => {
                let [high, low] = [byte >> 4, byte & 15].map(|n| HEX[usize::from(n)]);
                return self.put_escape(&[b'\\', b'u', b'0', b'0', high, low]);
            }
        };
        self.put_escape(&[b'\\', short])
    }

    /// Writes the UTF-8 sequence `text` starts with, escaping C1 controls.
    fn json_utf8(&mut self, text: &[u8], len: usize, code: u32) -> Written {
        match u8::try_from(code) {
            Ok(control) if control < 0xa0 => self.json_escape(control),
            _ if self.out.len() + len > self.end() => Err(Full),
            _ => {
                self.out.extend_from_slice(&text[..len]);
                Ok(())
            }
        }
    }

    /// The contents of a JSON string (`_lf_json_escape_string`).
    fn json_string(&mut self, text: &[u8]) {
        let mut rest = c_str(text);
        while let Some(&c) = rest.first() {
            if self.out.len() >= self.end() {
                break;
            }
            let mut len = 1;
            let written = if !JSON_MAP.contains(c) {
                self.out.push(c);
                Ok(())
            } else if let Some((n, code)) = self
                .has(options::UTF8)
                .then(|| utf8_sequence(rest))
                .flatten()
            {
                len = n;
                self.json_utf8(rest, n, code)
            } else {
                self.json_escape(c)
            };
            if written.is_err() {
                break;
            }
            rest = &rest[len..];
        }
    }

    /// `_lf_text_len`. `None` stands for no text at all, which is not the same
    /// as an empty one for CBOR.
    fn plain_text(&mut self, text: Option<&[u8]>) -> Written {
        let Some(text) = text else {
            return Ok(());
        };
        if self.has(options::CBOR) {
            self.cbor_text(c_str(text))
        } else if self.has(options::JSON) {
            self.json_string(text);
            Ok(())
        } else if self.has(options::ESC) {
            let room = self.room();
            encode::escape_bytes(&mut self.out, text, b'\\', &RFC5424_MAP, room);
            Ok(())
        } else {
            let text = if self.has(options::BIN) {
                text
            } else {
                c_str(text)
            };
            let n = text.len().min(self.room() - 1);
            self.out.extend_from_slice(&text[..n]);
            Ok(())
        }
    }

    fn quoted_text(&mut self, text: Option<&[u8]>) -> Written {
        self.whole(|line| {
            line.put(b"\"")?;
            line.plain_text(text)?;
            line.put(b"\"")
        })
    }

    /// A value, with the quotes and the `-` for nothing its options ask for
    /// (`lf_text_len`).
    fn value(&mut self, text: Option<&[u8]>) -> Written {
        if self.has(options::QUOTE | options::JSON) {
            return self.quoted_text(text);
        }
        let base = self.out.len();
        self.plain_text(text)?;
        if self.out.len() != base || self.has(options::CBOR) || !self.has(options::MANDATORY) {
            return Ok(());
        }
        self.plain_text(Some(b"-"))
    }

    /// A string or binary value; empty is no value.
    pub fn bytes(&mut self, data: &[u8]) -> Written {
        self.value((!data.is_empty()).then_some(data))
    }

    /// Whether C hands a NUL-terminated string on as a text: without `+bin` it
    /// does not look at the length, so an empty string still is one.
    fn c_text<'a>(&self, text: Option<&'a [u8]>) -> Option<&'a [u8]> {
        text.map(c_str)
            .filter(|t| !self.has(options::BIN) || !t.is_empty())
    }

    /// `lf_text`
    pub fn string(&mut self, text: Option<&[u8]>) -> Written {
        self.value(self.c_text(text))
    }

    /// `lf_rawtext`: ignores `+M` and `+Q`, quotes only for JSON.
    pub fn raw_string(&mut self, text: &[u8]) -> Written {
        let text = self.c_text(Some(text));
        if !self.in_text && self.has(options::JSON) {
            self.quoted_text(text)
        } else {
            self.plain_text(text)
        }
    }

    pub fn boolean(&mut self, value: bool) -> Written {
        if self.has(options::JSON) {
            self.put(if value { b"true" } else { b"false" })
        } else if self.has(options::CBOR) {
            self.cbor_byte(if value { 0xf5 } else { 0xf4 })
        } else {
            Err(Full)
        }
    }

    /// An integer under an encoding (`lf_int_encode`).
    pub fn encoded_int(&mut self, value: i64) -> Written {
        if self.typecast == Typecast::To(SmpType::Bool) {
            return self.boolean(value != 0);
        }
        if self.has(options::CBOR) {
            return Ok(self.cbor().signed(value)?);
        }
        if self.typecast == Typecast::To(SmpType::Str) {
            self.decimal(b"", format!("\"{value}\"").as_bytes())
        } else {
            self.decimal(b"", value.to_string().as_bytes())
        }
    }

    /// A number goes in whole or not at all, and leaves one byte of room.
    fn decimal(&mut self, sign: &[u8], digits: &[u8]) -> Written {
        if self.out.len() + sign.len() + digits.len() >= self.size {
            return Err(Full);
        }
        if !sign.is_empty() {
            self.out.extend_from_slice(sign);
        }
        push_digits(&mut self.out, digits);
        Ok(())
    }

    /// `lf_int` with `ltoa_o` and friends as the plain form.
    pub fn int(&mut self, value: i64) -> Written {
        if self.has(options::ENCODE) {
            return self.encoded_int(value);
        }
        // Most numbers of a line are one digit.
        if (0..10).contains(&value) && self.out.len() + 1 < self.size {
            self.out.push(b'0' + value as u8);
            return Ok(());
        }
        let mut room = [0; 20];
        let digits = number::digits(&mut room, value.unsigned_abs(), 1);
        let sign: &[u8] = if value < 0 { b"-" } else { b"" };
        self.decimal(sign, digits)
    }

    /// `lf_int` with the value padded to three digits (`utoa_pad`).
    pub fn int_padded(&mut self, value: u32) -> Written {
        if self.has(options::ENCODE) {
            return self.encoded_int(i64::from(value));
        }
        let mut room = [0; 20];
        let digits = number::digits(&mut room, value.into(), 3);
        self.decimal(b"", digits)
    }

    /// A value C prints into a scratch buffer first and only if it fits.
    pub fn formatted(&mut self, text: &str) -> Written {
        if text.len() >= self.room() {
            return Err(Full);
        }
        self.raw_string(text.as_bytes())
    }

    /// The C string `text` with the bytes of `map` written as `escape` and two
    /// hex digits (`lf_encode_string`).
    pub fn encode_string(&mut self, text: &[u8], escape: u8, map: &ByteSet) -> Written {
        self.encode(c_str(text), 0x60, escape, map)
    }

    /// `lf_encode_chunk`: all of `data`, which CBOR calls a byte string unless
    /// it is part of a text.
    pub fn encode_chunk(&mut self, data: &[u8], escape: u8, map: &ByteSet) -> Written {
        let major = if self.in_text { 0x60 } else { 0x40 };
        self.encode(data, major, escape, map)
    }

    /// `_lf_encode_bytes`. What does not fit is left out, except in CBOR where
    /// an item cannot be cut.
    fn encode(&mut self, data: &[u8], major: u8, escape: u8, map: &ByteSet) -> Written {
        if self.has(options::JSON) {
            self.encode_json(data, escape, map);
            return Ok(());
        }
        if self.has(options::CBOR) {
            return self.whole(|line| line.encode_cbor(data, major, escape, map));
        }
        let rfc5424 = self.has(options::ESC);
        for &c in data {
            if self.out.len() >= self.end() {
                break;
            }
            let written = if map.contains(c) {
                self.escape(c, escape)
            } else if rfc5424 && RFC5424_MAP.contains(c) {
                self.put_escape(&[b'\\', c])
            } else {
                self.out.push(c);
                Ok(())
            };
            if written.is_err() {
                break;
            }
        }
        Ok(())
    }

    fn escape(&mut self, byte: u8, escape: u8) -> Written {
        let [high, low] = [byte >> 4, byte & 15].map(|n| HEX[usize::from(n)]);
        self.put_escape(&[escape, high, low])
    }

    fn encode_json(&mut self, data: &[u8], escape: u8, map: &ByteSet) {
        let utf8 = self.has(options::UTF8);
        let mut at = 0;
        while let Some(&c) = data.get(at) {
            if self.out.len() >= self.end() {
                break;
            }
            let mut len = 1;
            let written = if map.contains(c) {
                self.escape(c, escape)
            } else if !JSON_MAP.contains(c) {
                self.out.push(c);
                Ok(())
            } else if let Some((n, code)) = utf8.then(|| utf8_sequence(&data[at..])).flatten() {
                len = n;
                self.json_utf8(&data[at..], n, code)
            } else {
                self.json_escape(c)
            };
            if written.is_err() {
                break;
            }
            at += len;
        }
    }

    /// An indefinite-length string, or chunks of the text being written, with
    /// as few chunks as the escapes allow.
    fn encode_cbor(&mut self, data: &[u8], major: u8, escape: u8, map: &ByteSet) -> Written {
        let chunk = |line: &mut Line, bytes: &[u8]| -> Written {
            let mut cbor = line.cbor();
            match major {
                0x60 => cbor.text(bytes)?,
                _ => cbor.bytes(bytes)?,
            }
            Ok(())
        };
        if !self.in_text {
            self.cbor_byte(major | 0x1f)?;
        }
        let (mut pending, mut at) = (0, 0);
        while at < data.len() && self.out.len() < self.end() {
            let c = data[at];
            if map.contains(c) {
                chunk(self, &data[pending..at])?;
                pending = at + 1;
                let [high, low] = [c >> 4, c & 15].map(|n| HEX[usize::from(n)]);
                chunk(self, &[escape, high, low])?;
            }
            at += 1;
        }
        // an escape was the last byte that fitted
        if pending < at {
            chunk(self, &data[pending..at])?;
        }
        if !self.in_text {
            self.cbor_byte(0xff)?;
        }
        Ok(())
    }
}
