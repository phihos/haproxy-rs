//! Character classes of HTTP.
//! C: http.c: http_char_classes, http-t.h: HTTP_IS_*

/// `tchar` of RFC 9110. Note that `{` and `}` are not part of it, `|` and `~` are.
pub fn is_token(c: u8) -> bool {
    matches!(c, b'!' | b'#'..=b'\'' | b'*' | b'+' | b'-' | b'.' | b'0'..=b'9'
        | b'A'..=b'Z' | b'^'..=b'z' | b'|' | b'~')
}

/// Space or horizontal tab.
pub fn is_spht(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

pub fn is_crlf(c: u8) -> bool {
    c == b'\r' || c == b'\n'
}

/// Space, tab, CR or LF.
pub fn is_lws(c: u8) -> bool {
    is_spht(c) || is_crlf(c)
}

/// Control characters, including tab, CR, LF and DEL, but not obs-text.
pub fn is_ctl(c: u8) -> bool {
    c < 32 || c == 127
}

/// Bytes that may appear in an HTTP version: digits, `.`, `/` and upper case letters.
pub fn is_version_char(c: u8) -> bool {
    matches!(c, b'.' | b'/' | b'0'..=b'9' | b'A'..=b'Z')
}

/// Trims space, tab, CR and LF on both sides.
pub fn trim_lws(mut value: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = value {
        if !is_lws(*first) {
            break;
        }
        value = rest;
    }
    trim_lws_end(value)
}

pub(crate) fn trim_lws_end(mut value: &[u8]) -> &[u8] {
    while let [rest @ .., last] = value {
        if !is_lws(*last) {
            break;
        }
        value = rest;
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_table_matches_c() {
        let tokens: Vec<u8> = (0..=255).filter(|&c| is_token(c)).collect();
        assert_eq!(
            tokens,
            b"!#$%&'*+-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ^_`abcdefghijklmnopqrstuvwxyz|~"
        );
    }
}
