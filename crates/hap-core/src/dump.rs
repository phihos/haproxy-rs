//! The hex and text dumps of captured data, traces and debugging commands.
//! `size` is the room of the output buffer; unlike in the encoders no byte is
//! kept for a terminating zero.

use std::fmt::Write;

use crate::encode::push_hex;

fn is_print(c: u8) -> bool {
    (0x20..0x7f).contains(&c)
}

/// The letter of a C escape for the control characters the dumps name.
fn escape_letter(c: u8) -> Option<u8> {
    match c {
        b'\t' => Some(b't'),
        b'\n' => Some(b'n'),
        b'\r' => Some(b'r'),
        0x1b => Some(b'e'),
        b'\\' => Some(b'\\'),
        _ => None,
    }
}

fn push_hex_escape(out: &mut Vec<u8>, c: u8) {
    out.extend_from_slice(b"\\x");
    push_hex(out, c);
}

/// `dump_text()`: escapes space, `=`, `\` and what is not printable. Stops at
/// a zero byte or when `out` is full, and returns the bytes consumed.
pub fn dump_text(out: &mut Vec<u8>, data: &[u8], size: usize) -> usize {
    for (i, &c) in data.iter().enumerate() {
        if c == 0 {
            return i;
        }
        let special = matches!(c, b' ' | b'=');
        let letter = escape_letter(c).or(special.then_some(c));
        let needed = match letter {
            Some(_) => 2,
            None if is_print(c) => 1,
            None => 4,
        };
        if out.len() + needed > size {
            return i;
        }
        match letter {
            Some(letter) => out.extend_from_slice(&[b'\\', letter]),
            None if is_print(c) => out.push(c),
            None => push_hex_escape(out, c),
        }
    }
    data.len()
}

/// `dump_binary()`: two hex digits per byte. Returns the bytes consumed.
pub fn dump_binary(out: &mut Vec<u8>, data: &[u8], size: usize) -> usize {
    for (i, &c) in data.iter().enumerate() {
        if out.len() + 2 > size {
            return i;
        }
        push_hex(out, c);
    }
    data.len()
}

/// `dump_text_line()`: one line of at most 70 characters of `data`, starting
/// at `offset`, prefixed with the offset and `+` if it continues the line that
/// started at `line`. Returns the new offset and updates `line` after a line
/// break.
pub fn dump_text_line(
    out: &mut Vec<u8>,
    data: &[u8],
    line: &mut usize,
    offset: usize,
    size: usize,
) -> usize {
    let end = out.len() + 80;
    if end > size {
        return offset;
    }
    let mark = if offset == *line { ' ' } else { '+' };
    out.extend_from_slice(format!("  {offset:05}{mark} ").as_bytes());
    let mut at = offset;
    while let Some(&c) = data.get(at) {
        let letter = escape_letter(c);
        let needed = match letter {
            Some(_) => 3,
            None if is_print(c) => 2,
            None => 5,
        };
        if out.len() + needed > end {
            break;
        }
        match letter {
            Some(letter) => out.extend_from_slice(&[b'\\', letter]),
            None if is_print(c) => out.push(c),
            None => push_hex_escape(out, c),
        }
        at += 1;
        if c == b'\n' {
            *line = at;
            break;
        }
    }
    out.push(b'\n');
    at
}

/// `dump_hex()`: sixteen bytes per line, aligned on `address`, the address of
/// `data[0]`.
pub fn dump_hex(out: &mut String, prefix: &str, address: usize, data: &[u8]) {
    let start = address & 15;
    let base = address - start;
    for row in (0..start + data.len()).step_by(16) {
        // As `%16p` prints it.
        let at = match base + row {
            0 => "(nil)".to_owned(),
            at => format!("{at:#x}"),
        };
        let _ = write!(out, "{prefix}{at:>16}: ");
        let byte = |j: usize| (row + j).checked_sub(start).and_then(|i| data.get(i));
        for j in 0..16 {
            match byte(j) {
                Some(b) => {
                    let _ = write!(out, "{b:02x} ");
                }
                None => out.push_str("'' "),
            }
            if j == 7 {
                out.push_str("- ");
            }
        }
        out.push_str("  ");
        for j in 0..16 {
            out.push(match byte(j) {
                Some(&b) if is_print(b) => char::from(b),
                Some(_) => '.',
                None => '\'',
            });
        }
        out.push('\n');
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text() {
        let mut out = Vec::new();
        assert_eq!(dump_text(&mut out, b"a =\x1b\x80\0z", 100), 5);
        assert_eq!(out, b"a\\ \\=\\e\\x80");
        out.clear();
        assert_eq!(dump_text(&mut out, b"ab\n", 3), 2);
        assert_eq!(dump_binary(&mut out, b"\x01\x02", 5), 1);
        assert_eq!(out, b"ab01");
    }

    #[test]
    fn lines() {
        let data = b"GET /\r\nx";
        let (mut out, mut line) = (Vec::new(), 0);
        let at = dump_text_line(&mut out, data, &mut line, 0, 200);
        assert_eq!((at, line), (7, 7));
        assert_eq!(out, b"  00000  GET /\\r\\n\n");
        out.clear();
        let long = [b'a'; 100];
        let at = dump_text_line(&mut out, &long, &mut 0, 0, 200);
        assert_eq!((at, out.len()), (70, 80));
    }

    #[test]
    fn hex() {
        let mut out = String::new();
        dump_hex(&mut out, "> ", 0x1003, b"Hi\0");
        assert_eq!(
            out,
            ">           0x1000: '' '' '' 48 69 00 '' '' - '' '' '' '' '' '' '' ''   '''Hi.''''''''''\n"
        );
    }
}
