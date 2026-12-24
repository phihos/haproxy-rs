//! Loose splitting of lines that rules and applications write.
//! C: http.c: http_parse_header, http_parse_stline, http_parse_status_val

use crate::chars::{is_spht, is_token};

/// Splits `list` at the first byte that does not satisfy `pred`.
fn split_while(list: &[u8], pred: impl Fn(u8) -> bool) -> (&[u8], &[u8]) {
    let end = list.iter().position(|&c| !pred(c)).unwrap_or(list.len());
    list.split_at(end)
}

fn skip_spht(list: &[u8]) -> &[u8] {
    split_while(list, is_spht).1
}

/// The digits of `text` as a number, without any check: other bytes count as
/// the digit they would be, and the result wraps. C: intops.h: strl2ui
pub(crate) fn unchecked_number(text: &[u8]) -> u32 {
    text.iter().fold(0u32, |n, &c| {
        n.wrapping_mul(10)
            .wrapping_add(u32::from(c))
            .wrapping_sub(u32::from(b'0'))
    })
}

/// Name and value of a header line without its CRLF. Nothing is refused: the
/// colon may be missing, and whatever follows the name is the value.
pub fn parse_header(line: &[u8]) -> (&[u8], &[u8]) {
    let (name, rest) = split_while(skip_spht(line), is_token);
    let rest = skip_spht(rest);
    (name, skip_spht(rest.strip_prefix(b":").unwrap_or(rest)))
}

/// The three parts of a start line without its CRLF.
pub fn parse_start_line(line: &[u8]) -> [&[u8]; 3] {
    let (first, rest) = split_while(skip_spht(line), is_token);
    let (second, rest) = split_while(skip_spht(rest), |c| !is_spht(c));
    [first, second, skip_spht(rest)]
}

/// The parts of a `Status` header value, `code [reason]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status<'a> {
    pub code: u16,
    pub text: &'a [u8],
    pub reason: &'a [u8],
}

pub fn parse_status(value: &[u8]) -> Status<'_> {
    let (text, rest) = split_while(skip_spht(value), is_token);
    Status {
        // C keeps the number in 16 bits
        code: unchecked_number(text) as u16,
        text,
        reason: skip_spht(rest),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_and_start_lines() {
        assert_eq!(parse_header(b" a : b "), (&b"a"[..], &b"b "[..]));
        assert_eq!(parse_header(b"a b"), (&b"a"[..], &b"b"[..]));
        assert_eq!(parse_header(b"::x"), (&b""[..], &b":x"[..]));
        assert_eq!(
            parse_start_line(b" GET  /a  HTTP/1.1 x"),
            [&b"GET"[..], b"/a", b"HTTP/1.1 x"]
        );
        assert_eq!(
            parse_start_line(b"HTTP/1.1 200"),
            [&b"HTTP"[..], b"/1.1", b"200"]
        );
    }

    #[test]
    fn status_values() {
        let s = parse_status(b" 302 Moved  away");
        assert_eq!(
            (s.code, s.text, s.reason),
            (302, &b"302"[..], &b"Moved  away"[..])
        );
        assert_eq!(parse_status(b"65537").code, 1);
        assert_eq!(parse_status(b"x").code, 72);
        assert_eq!(parse_status(b"").code, 0);
    }
}
