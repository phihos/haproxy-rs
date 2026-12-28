//! Cookies in `Cookie` and `Set-Cookie` values, and the joining of the `cookie`
//! fields that HTTP/2 and HTTP/3 may send apart.
//! C: http.c: http_find_cookie_value_end, http_extract_cookie_value,
//! http_extract_next_cookie_name; http_htx.c: http_cookie_register,
//! http_cookie_merge

use crate::chars::is_spht;
use crate::message::{Block, Field, Full, Message};

/// Adds one `cookie` header with all `values` joined, if there is any. The
/// values are taken as they are.
pub fn merge(values: &[&[u8]], out: &mut Message) -> Result<(), Full> {
    if values.is_empty() {
        return Ok(());
    }
    out.push(Block::Header(Field {
        name: b"cookie".into(),
        value: values.join(&b"; "[..]).into(),
    }))
}

/// Offset of the `;` or `,` ending a cookie value, or the length. Those in
/// quoted strings do not count.
pub fn value_end(text: &[u8]) -> usize {
    let mut quoted = false;
    let mut escaped = false;
    for (i, &c) in text.iter().enumerate() {
        if escaped {
            escaped = false;
        } else if quoted {
            match c {
                b'\\' => escaped = true,
                b'"' => quoted = false,
                _ => {}
            }
        } else if c == b'"' {
            quoted = true;
        } else if c == b',' || c == b';' {
            return i;
        }
    }
    text.len()
}

fn skip_spht(text: &[u8], mut at: usize) -> usize {
    while text.get(at).is_some_and(|&c| is_spht(c)) {
        at += 1;
    }
    at
}

/// One `name=value` or bare `name` of a header.
struct Pair<'a> {
    name: &'a [u8],
    value: Option<&'a [u8]>,
    /// Attributes starting with `$` are not cookies.
    special: bool,
    /// What follows the delimiter.
    rest: &'a [u8],
}

/// Takes the first pair of `text`. With `list`, commas delimit too.
fn pair(text: &[u8], list: bool) -> Pair<'_> {
    let start = skip_spht(text, 0);
    let delimiter = |c: u8| c == b'=' || c == b';' || (list && c == b',');
    let equal = text[start..]
        .iter()
        .position(|&c| delimiter(c))
        .map_or(text.len(), |i| start + i);
    let name_end = text[start..equal]
        .iter()
        .rposition(|&c| !is_spht(c))
        .map_or(start, |i| start + i + 1);
    let (value, next) = if text.get(equal) == Some(&b'=') {
        let begin = skip_spht(text, equal + 1);
        let next = begin + value_end(&text[begin..]);
        let mut end = next;
        while end > begin && is_spht(text[end - 1]) {
            end -= 1;
        }
        (Some(&text[begin..end]), next)
    } else {
        (None, equal)
    };
    Pair {
        name: &text[start..name_end],
        value,
        special: text.get(start) == Some(&b'$'),
        rest: text.get(next + 1..).unwrap_or_default(),
    }
}

/// The value of the next cookie called `name` (any if empty) and what is left to
/// search. `list` is set for `Cookie`, which holds several; in `Set-Cookie` only
/// the first pair is a cookie.
pub fn find_value<'a>(mut text: &'a [u8], name: &[u8], list: bool) -> Option<(&'a [u8], &'a [u8])> {
    while text.len() > name.len() + 1 {
        let pair = pair(text, list);
        text = pair.rest;
        let (Some(value), false) = (pair.value, pair.special) else {
            continue;
        };
        if name.is_empty() || pair.name == name {
            return Some((value, text));
        }
        if !list {
            break;
        }
    }
    None
}

/// The name of the next cookie with a value and what is left to search, which
/// for `Set-Cookie` (`request` unset) is nothing.
pub fn next_name(mut text: &[u8], request: bool) -> Option<(&[u8], &[u8])> {
    while text.len() > 1 {
        // only `;` ends a name here, whatever the direction
        let pair = pair(text, false);
        text = pair.rest;
        if pair.value.is_some() && !pair.special {
            return Some((pair.name, if request { text } else { b"" }));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(text: &[u8], name: &str, list: bool) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = text;
        while let Some((value, more)) = find_value(rest, name.as_bytes(), list) {
            out.push(String::from_utf8_lossy(value).into_owned());
            rest = more;
        }
        out
    }

    #[test]
    fn cookie_values() {
        let text = b"$v=1; a = x ; b=\"y;z\",a=2;c";
        assert_eq!(values(text, "a", true), ["x", "2"]);
        assert_eq!(values(text, "b", true), ["\"y;z\""]);
        assert_eq!(values(text, "", true), ["x", "\"y;z\"", "2"]);
        assert!(values(text, "c", true).is_empty());
        assert!(values(b"a=", "a", true).is_empty());
        assert_eq!(values(b"k=v; a=1", "a", false), Vec::<String>::new());
    }

    #[test]
    fn cookie_names() {
        let (name, rest) = next_name(b"x; a b =1; c=2", true).expect("name");
        assert_eq!((name, rest), (&b"a b"[..], &b" c=2"[..]));
        assert_eq!(next_name(b"a=1; c=2", false), Some((&b"a"[..], &b""[..])));
        assert_eq!(next_name(b"a; b", true), None);
    }
}
