//! Escaping of bytes for logs, headers, CSV, HTML and URLs.
//!
//! The limits are those of C's output buffers: a `size` is the room for the
//! result including the terminating zero that C writes.

use crate::number::hex_value;

const HEX: &[u8; 16] = b"0123456789ABCDEF";

pub(crate) fn push_hex(out: &mut Vec<u8>, byte: u8) {
    out.push(HEX[usize::from(byte >> 4)]);
    out.push(HEX[usize::from(byte & 15)]);
}

/// The set of bytes an encoder escapes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ByteSet([bool; 256]);

impl ByteSet {
    pub const fn empty() -> Self {
        Self([false; 256])
    }

    pub const fn with(mut self, bytes: &[u8]) -> Self {
        let mut i = 0;
        while i < bytes.len() {
            self.0[bytes[i] as usize] = true;
            i += 1;
        }
        self
    }

    pub const fn with_range(mut self, first: u8, last: u8) -> Self {
        let mut c = first as usize;
        while c <= last as usize {
            self.0[c] = true;
            c += 1;
        }
        self
    }

    pub fn contains(&self, byte: u8) -> bool {
        self.0[usize::from(byte)]
    }
}

const NOT_PRINTABLE: ByteSet = ByteSet::empty().with_range(0, 31).with_range(127, 255);

/// Captured headers in logs, escaped with `#`.
pub const HEADER_MAP: ByteSet = NOT_PRINTABLE.with(b"\"#{|}");
/// Request URIs in logs, escaped with `#`.
pub const URL_MAP: ByteSet = NOT_PRINTABLE.with(b"\"#");
/// Header field values, escaped with `%`.
pub const HTTP_MAP: ByteSet = ByteSet::empty()
    .with_range(0, 8)
    .with_range(10, 31)
    .with_range(127, 127);
/// Structured data values of RFC 5424 logs, escaped with `\`.
pub const RFC5424_MAP: ByteSet = ByteSet::empty().with(b"\"\\]");
/// JSON strings in logs.
pub const JSON_MAP: ByteSet = ByteSet::empty()
    .with(b"\"\\")
    .with_range(0, 31)
    .with_range(127, 255);
/// `url_enc`: all but the unreserved characters of RFC 3986.
pub const QUERY_MAP: ByteSet = ByteSet::empty()
    .with_range(0, b',')
    .with(b"/")
    .with_range(b':', b'@')
    .with_range(b'[', b'^')
    .with(b"`")
    .with_range(b'{', b'}')
    .with_range(127, 255);

/// The output had no room for an escape sequence.
#[derive(Debug, PartialEq, Eq)]
pub struct NoRoom;

/// `encode_chunk()`: appends `data` with the bytes of `map` written as
/// `escape` and two hex digits. Plain bytes that do not fit are silently
/// left out; an escape that does not fit ends the output if `truncate`, and is
/// an error otherwise.
///
/// `encode_string()` is this on the bytes before the first zero.
pub fn encode_bytes(
    out: &mut Vec<u8>,
    data: &[u8],
    escape: u8,
    map: &ByteSet,
    size: usize,
    truncate: bool,
) -> Result<(), NoRoom> {
    let room = size.checked_sub(1).ok_or(NoRoom)?;
    let base = out.len();
    for &c in data {
        let used = out.len() - base;
        if used >= room {
            break;
        }
        if !map.contains(c) {
            out.push(c);
        } else if used + 3 >= room {
            if truncate {
                break;
            }
            out.truncate(base);
            return Err(NoRoom);
        } else {
            out.push(escape);
            push_hex(out, c);
        }
    }
    Ok(())
}

/// `escape_string()`: appends `data` up to its first zero with `escape` in
/// front of the bytes of `map`, as much as fits.
pub fn escape_bytes(out: &mut Vec<u8>, data: &[u8], escape: u8, map: &ByteSet, size: usize) {
    let Some(room) = size.checked_sub(1) else {
        return;
    };
    let base = out.len();
    for &c in data.iter().take_while(|&&c| c != 0) {
        let used = out.len() - base;
        if used >= room {
            break;
        }
        if map.contains(c) {
            if used + 2 >= room {
                break;
            }
            out.push(escape);
        }
        out.push(c);
    }
}

/// `chunk_escape_string()`: appends `data` in double quotes. Fails, leaving
/// `out` as it was, if it would not stay shorter than `size`.
pub fn quote_string(out: &mut Vec<u8>, data: &[u8], size: usize) -> Result<(), NoRoom> {
    let base = out.len();
    let put = |out: &mut Vec<u8>, bytes: &[u8]| {
        if out.len() + bytes.len() >= size {
            return Err(NoRoom);
        }
        out.extend_from_slice(bytes);
        Ok(())
    };
    let mut quote = || {
        put(out, b"\"")?;
        for &c in data {
            match c {
                b'"' => put(out, b"\\\"")?,
                b'\\' => put(out, b"\\\\")?,
                b'\r' => put(out, b"\\r")?,
                b'\n' => put(out, b"\\n")?,
                8 => put(out, b"\\b")?,
                0 => put(out, b"\\0")?,
                _ => put(out, &[c])?,
            }
        }
        put(out, b"\"")
    };
    let result = quote();
    if result.is_err() {
        out.truncate(base);
    }
    result
}

/// Whether a CSV field is put in double quotes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsvQuote {
    /// The caller puts the quotes around it.
    Never,
    /// Only if the field has a comma, a quote or a line break.
    IfNeeded,
    Always,
}

/// What `csv_enc()` does with line breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsvLines {
    Keep,
    /// CR is dropped and LF becomes a space.
    Join,
    /// As `Join`, and trailing spaces are removed.
    JoinAndTrim,
}

/// `csv_enc_append()`: appends `text` up to its first zero as a CSV field,
/// doubling its quotes, truncated to fit in `size`.
pub fn csv_encode(out: &mut Vec<u8>, text: &[u8], quote: CsvQuote, lines: CsvLines, size: usize) {
    let text = text.split(|&c| c == 0).next().unwrap_or_default();
    let quote = match quote {
        CsvQuote::Always => true,
        CsvQuote::Never => false,
        CsvQuote::IfNeeded => text.iter().any(|c| b"\n\r,\"".contains(c)),
    };
    let base = out.len();
    if quote {
        out.push(b'"');
    }
    // Room is kept for the closing quote and the zero.
    let end = size.saturating_sub(2);
    for &c in text {
        if out.len() >= end {
            break;
        }
        match c {
            b'\n' if lines != CsvLines::Keep => out.push(b' '),
            b'\r' if lines != CsvLines::Keep => {}
            b'"' => {
                if out.len() + 1 >= end {
                    break;
                }
                out.extend_from_slice(b"\"\"");
            }
            _ => out.push(c),
        }
    }
    if lines == CsvLines::JoinAndTrim {
        while out.len() > base && out.last() == Some(&b' ') {
            out.pop();
        }
    }
    if quote {
        out.push(b'"');
    }
}

/// `url_decode()` of `text` up to its first zero: `%xx` sequences, and `+` as
/// a space after a `?` or everywhere if `in_form`. The error is what was
/// decoded before a bad sequence or `%00`.
pub fn url_decode(text: &[u8], in_form: bool) -> Result<Vec<u8>, Vec<u8>> {
    let mut in_form = in_form;
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.iter().copied().take_while(|&c| c != 0);
    while let Some(c) = bytes.next() {
        match c {
            b'+' => out.push(if in_form { b' ' } else { b'+' }),
            b'%' => {
                let high = bytes.next().and_then(hex_value);
                let low = bytes.next().and_then(hex_value);
                match high.zip(low).map(|(h, l)| (h << 4) | l) {
                    Some(value) if value != 0 => out.push(value),
                    _ => return Err(out),
                }
            }
            _ => {
                in_form |= c == b'?';
                out.push(c);
            }
        }
    }
    Ok(out)
}

fn is_print(c: u8) -> bool {
    (0x20..0x7f).contains(&c)
}

/// Appends each byte as it is or as what `replace` gives for it, or nothing at
/// all if the result would not stay shorter than `size`.
fn encode_all_or_nothing(
    out: &mut Vec<u8>,
    data: &[u8],
    size: usize,
    replace: impl Fn(u8) -> Option<String>,
) {
    let base = out.len();
    for &c in data {
        let free = size.saturating_sub(out.len());
        match replace(c) {
            Some(text) if text.len() < free => out.extend_from_slice(text.as_bytes()),
            None if free > 0 => out.push(c),
            _ => {
                out.truncate(base);
                return;
            }
        }
    }
}

/// `chunk_htmlencode()`: unprintable bytes and `&"'<>` as `&#n;`. If it does
/// not fit in `size`, nothing is added.
pub fn html_encode(out: &mut Vec<u8>, data: &[u8], size: usize) {
    encode_all_or_nothing(out, data, size, |c| {
        (!is_print(c) || b"&\"'<>".contains(&c)).then(|| format!("&#{c};"))
    });
}

/// `chunk_asciiencode()`: unprintable bytes, `<`, `>` and `quote` as `<XX>`.
pub fn ascii_encode(out: &mut Vec<u8>, data: &[u8], quote: u8, size: usize) {
    encode_all_or_nothing(out, data, size, |c| {
        (!is_print(c) || c == b'<' || c == b'>' || c == quote).then(|| format!("<{c:02X}>"))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_limits() {
        let run = |data: &[u8], size, truncate| {
            let mut out = Vec::new();
            encode_bytes(&mut out, data, b'%', &QUERY_MAP, size, truncate).map(|()| out)
        };
        assert_eq!(run(b"a b~", 100, false).unwrap(), b"a%20b~");
        assert_eq!(run(b"abcdef", 4, false).unwrap(), b"abc");
        assert_eq!(run(b"a ", 5, false), Err(NoRoom));
        assert_eq!(run(b"a ", 5, true).unwrap(), b"a");
        assert_eq!(run(b"a ", 6, false).unwrap(), b"a%20");
        assert_eq!(run(b"", 0, false), Err(NoRoom));
        for c in 0..=255u8 {
            let unreserved = c.is_ascii_alphanumeric() || b"-._~".contains(&c);
            assert_eq!(QUERY_MAP.contains(c), !unreserved, "{c}");
        }
    }

    #[test]
    fn escaping() {
        let mut out = Vec::new();
        escape_bytes(&mut out, b"a\"b\0c", b'\\', &RFC5424_MAP, 100);
        assert_eq!(out, b"a\\\"b");
        out.clear();
        quote_string(&mut out, b"a\"\n\0", 100).unwrap();
        assert_eq!(out, b"\"a\\\"\\n\\0\"");
        let size = out.len() + 3;
        assert_eq!(quote_string(&mut out, b"x", size), Err(NoRoom));
        assert_eq!(out.len(), 9);
    }

    #[test]
    fn csv() {
        let run = |t: &[u8], q, l| {
            let mut out = Vec::new();
            csv_encode(&mut out, t, q, l, 100);
            out
        };
        use CsvLines::{Join, JoinAndTrim, Keep};
        assert_eq!(run(b"a", CsvQuote::IfNeeded, Keep), b"a");
        assert_eq!(run(b"a,\"b", CsvQuote::IfNeeded, Keep), b"\"a,\"\"b\"");
        assert_eq!(run(b"a\r\nb \n", CsvQuote::Never, Join), b"a b  ");
        assert_eq!(run(b"a \n", CsvQuote::Always, JoinAndTrim), b"\"a\"");
    }

    #[test]
    fn urls() {
        assert_eq!(url_decode(b"a+%41?b+c", false).unwrap(), b"a+A?b c");
        assert_eq!(url_decode(b"a+b", true).unwrap(), b"a b");
        assert_eq!(url_decode(b"ab%0", false), Err(b"ab".to_vec()));
        assert_eq!(url_decode(b"a%00b", false), Err(b"a".to_vec()));
    }

    #[test]
    fn html_and_ascii() {
        let mut out = Vec::new();
        html_encode(&mut out, b"a<\x01", 100);
        assert_eq!(out, b"a&#60;&#1;");
        out.clear();
        ascii_encode(&mut out, b"a\"b", b'"', 100);
        assert_eq!(out, b"a<22>b");
        out.clear();
        html_encode(&mut out, b"ab<", 5);
        assert_eq!(out, b"");
    }
}
