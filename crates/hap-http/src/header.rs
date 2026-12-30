//! Parsing of header values.
//! C: http.c: http_find_hdr_value_end, http_parse_cont_len_header, http_get_hdr_param,
//! http_next_hdr_value, http_parse_qvalue, http_compare_etags; h1.c:
//! h1_parse_xfer_enc_header, h1_parse_connection_header, h1_parse_upgrade_header

use crate::chars::{is_lws, is_token, trim_lws_end};
use std::ops::Range;

/// Offset of the comma ending the first element of a list, or the length. Commas
/// in quoted strings do not count; an unclosed quote is taken literally.
pub fn value_end(list: &[u8]) -> usize {
    let mut at = 0;
    while let Some(found) = memchr::memchr2(b',', b'"', list.get(at..).unwrap_or_default()) {
        let found = at + found;
        if list[found] == b',' {
            return found;
        }
        match quoted_end(list, found + 1) {
            Some(end) => at = end,
            None => {
                return memchr::memchr(b',', &list[found + 1..])
                    .map_or(list.len(), |i| found + 1 + i);
            }
        }
    }
    list.len()
}

/// Past the quote which closes the string that starts at `at`, if it is there.
/// A backslash takes the byte which follows it.
pub(crate) fn quoted_end(text: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let found = at + memchr::memchr2(b'"', b'\\', text.get(at..)?)?;
        if text[found] == b'"' {
            return Some(found + 1);
        }
        at = found + 2;
    }
}

/// Positions of the elements of a list: the element without trailing blanks and
/// the offset of the delimiter that follows it.
fn element(list: &[u8], mut at: usize) -> Option<(Range<usize>, usize)> {
    while at < list.len() && is_lws(list[at]) {
        at += 1;
    }
    if at >= list.len() {
        return None;
    }
    let end = at + value_end(&list[at..]);
    Some((at..at + trim_lws_end(&list[at..end]).len(), end))
}

/// Iterates over the non-empty values of a comma-separated list, trimmed.
pub fn values(mut list: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        while let [c, rest @ ..] = list {
            if !(is_lws(*c) || *c == b',') {
                break;
            }
            list = rest;
        }
        if list.is_empty() {
            return None;
        }
        let end = value_end(list);
        let value = trim_lws_end(&list[..end]);
        list = &list[end..];
        Some(value)
    })
}

/// Removes from a list, in place, the elements for which `drop` returns true and
/// returns the new length. Kept elements are separated by a single comma. Bytes
/// after the new length are left as the moves put them.
/// C: h1_parse_connection_header and friends rewrite the value this way.
pub(crate) fn filter_list(list: &mut [u8], mut drop: impl FnMut(&[u8]) -> bool) -> usize {
    let mut len = 0;
    // where the element before ended: the list is still the input if it is as
    // long as that (C's `p`)
    let mut unchanged = 0;
    let mut at = 0;
    while let Some((word, end)) = element(list, at) {
        // empty elements between commas are elements too
        if !drop(&list[word.clone()]) {
            if len == unchanged {
                len = end;
            } else {
                if len > 0 {
                    list[len] = b',';
                    len += 1;
                }
                let n = word.len().min(list.len() - len);
                list.copy_within(word.start..word.start + n, len);
                len += n;
            }
        }
        unchanged = end;
        at = end + 1;
    }
    len
}

/// Removes every occurrence of `value` (case insensitive) from a list in place.
/// C: http_remove_header_value
pub fn remove_value(list: &mut [u8], value: &[u8]) -> usize {
    filter_list(list, |word| word.eq_ignore_ascii_case(value))
}

/// A refused `Content-Length` value. `at` is where the digits of the last number
/// accepted before the fault start, or 0.
#[derive(Debug, PartialEq, Eq)]
pub struct BadLength {
    pub at: usize,
}

/// A tolerance of `Content-Length` parsing that may be refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LengthCheck {
    LeadingZero,
    /// The same length given again.
    Duplicate,
}

/// Parses a `Content-Length` value, possibly a list of identical numbers.
/// `previous` is the length of an earlier header. `reject` is asked each time
/// one of the tolerated forms is met, and only then, so that the caller can also
/// note it. Returns the length and the range of the digits to keep.
pub fn parse_content_length(
    value: &[u8],
    previous: Option<u64>,
    mut reject: impl FnMut(LengthCheck) -> bool,
) -> Result<(u64, Range<usize>), BadLength> {
    let mut previous = previous;
    let mut at = 0;
    let mut accepted = 0;
    loop {
        // empty header or empty value
        let c = *value.get(at).ok_or(BadLength { at: accepted })?;
        if is_lws(c) {
            at += 1;
            continue;
        }
        let mut start = at;
        let mut n = at;
        let mut length: u64 = 0;
        while let Some(&c) = value.get(n) {
            if !c.is_ascii_digit() {
                if n == start {
                    return Err(BadLength { at: accepted });
                }
                break;
            }
            if length == 0 && n > start {
                if reject(LengthCheck::LeadingZero) {
                    return Err(BadLength { at: accepted });
                }
                start = n;
            }
            length = length
                .checked_mul(10)
                .and_then(|l| l.checked_add(u64::from(c - b'0')))
                .ok_or(BadLength { at: accepted })?;
            n += 1;
        }
        let digits = start..n;
        while let Some(&c) = value.get(n) {
            if !is_lws(c) {
                if c != b',' {
                    return Err(BadLength { at: accepted });
                }
                break;
            }
            n += 1;
        }
        if previous.is_some_and(|p| p != length || reject(LengthCheck::Duplicate)) {
            return Err(BadLength { at: accepted });
        }
        previous = Some(length);
        accepted = digits.start;
        if n == value.len() {
            return Ok((length, digits));
        }
        at = n + 1;
    }
}

/// A `name=value` parameter. The value of a quoted string is returned escaped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Param<'a> {
    pub name: &'a [u8],
    pub value: &'a [u8],
}

/// Relaxations of the parameter grammar.
#[derive(Debug, Clone, Copy, Default)]
pub struct ParamRules {
    /// Accept blanks around `=`.
    pub bad_whitespace: bool,
    /// Accept a parameter without `=`.
    pub no_value: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct BadParam;

/// Takes the next parameter off a `;`-separated list. `Ok(None)` at the end.
pub fn next_param<'a>(
    params: &mut &'a [u8],
    rules: ParamRules,
) -> Result<Option<Param<'a>>, BadParam> {
    let list = *params;
    let skip = |mut p: usize, pred: fn(u8) -> bool| {
        while p < list.len() && pred(list[p]) {
            p += 1;
        }
        p
    };
    let start = skip(0, |c| is_lws(c) || c == b';');
    if start >= list.len() {
        return Ok(None);
    }
    let name_end = skip(start, is_token);
    if name_end == start {
        return Err(BadParam);
    }
    let blanks = |p| {
        if rules.bad_whitespace {
            skip(p, is_lws)
        } else {
            p
        }
    };
    let mut p = blanks(name_end);
    let value;
    if list.get(p) == Some(&b'=') {
        p = blanks(p + 1);
        if list.get(p) == Some(&b'"') {
            p += 1;
            let begin = p;
            while p < list.len() && list[p] != b'"' {
                if list[p] == b'\\' && p + 1 < list.len() {
                    p += 1;
                }
                p += 1;
            }
            if p == list.len() {
                return Err(BadParam);
            }
            value = &list[begin..p];
            p += 1;
        } else {
            let end = skip(p, is_token);
            value = &list[p..end];
            p = end;
        }
    } else {
        if !rules.no_value {
            return Err(BadParam);
        }
        value = &list[p..p];
    }
    p = skip(p, is_lws);
    if p < list.len() && list[p] != b';' {
        return Err(BadParam);
    }
    *params = &list[p..];
    Ok(Some(Param {
        name: &list[start..name_end],
        value,
    }))
}

/// A quality value times 1000, at most 1000, and the bytes read. Unparsable
/// values count as 1.
pub fn parse_qvalue(value: &[u8]) -> (u32, usize) {
    let digit = |i: usize| {
        value
            .get(i)
            .filter(|c| c.is_ascii_digit())
            .map(|c| u32::from(c - b'0'))
    };
    let Some(first) = digit(0) else {
        return (1000, 0);
    };
    let mut q = first * 1000;
    let mut used = 1;
    if value.get(1) == Some(&b'.') {
        used = 2;
        for scale in [100, 10, 1] {
            let Some(d) = digit(used) else { break };
            q += d * scale;
            used += 1;
        }
    }
    (q.min(1000), used)
}

/// Whether an accepted language range covers the language `tag`: the same, or
/// `tag` is a prefix of the range before a `-`.
/// C: http.h: http_language_range_match
pub fn language_range_matches(range: &[u8], tag: &[u8]) -> bool {
    range
        .strip_prefix(tag)
        .is_some_and(|rest| rest.is_empty() || rest[0] == b'-')
}

/// Strips the weakness prefix of a well-formed entity tag.
fn etag_body(etag: &[u8]) -> Option<&[u8]> {
    if etag.len() < 2 || etag.last() != Some(&b'"') {
        return None;
    }
    if etag[0] == b'"' {
        Some(etag)
    } else {
        etag.starts_with(b"W/\"").then(|| &etag[2..])
    }
}

/// Weak comparison of two entity tags.
pub fn etags_match(a: &[u8], b: &[u8]) -> bool {
    matches!((etag_body(a), etag_body(b)), (Some(a), Some(b)) if a == b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_values() {
        let v: Vec<_> = values(b" a, \"b,c\" ,, d \"e,f").collect();
        assert_eq!(v, [&b"a"[..], b"\"b,c\"", b"d \"e", b"f"]);
        assert_eq!(value_end(b"\"a\\\",b\",c"), 7);
        assert_eq!(values(b" , ,").count(), 0);
    }

    /// The searches which skip give what a walk byte by byte does, over every
    /// short text of the bytes which matter.
    #[test]
    fn value_ends_as_a_walk_finds_them() {
        fn walk(text: &[u8], delimiters: &[u8], literal_quote: bool) -> usize {
            let (mut quoted, mut escaped) = (None, false);
            for (i, &c) in text.iter().enumerate() {
                if escaped {
                    escaped = false;
                } else if quoted.is_some() {
                    escaped = c == b'\\';
                    if c == b'"' {
                        quoted = None;
                    }
                } else if c == b'"' {
                    quoted = Some(i);
                } else if delimiters.contains(&c) {
                    return i;
                }
            }
            match quoted.filter(|_| literal_quote) {
                Some(q) => text[q + 1..]
                    .iter()
                    .position(|&c| c == b',')
                    .map_or(text.len(), |i| q + 1 + i),
                None => text.len(),
            }
        }
        let mut texts = vec![Vec::new()];
        for _ in 0..6 {
            texts = texts
                .iter()
                .flat_map(|t| b"a,;\"\\".iter().map(|&c| [&t[..], &[c]].concat()))
                .collect();
            for text in &texts {
                assert_eq!(value_end(text), walk(text, b",", true), "{text:?}");
                let cookie = crate::cookie::value_end(text);
                assert_eq!(cookie, walk(text, b",;", false), "{text:?}");
            }
        }
    }

    #[test]
    fn removing_values_rewrites_the_list() {
        for (input, expected) in [
            (&b"close"[..], &b""[..]),
            (b"a, close", b"a"),
            (b"close, a", b"a"),
            (b"a , b , close , c", b"a , b ,c"),
            (b"a,CLOSE,b", b"a,b"),
            (b" a ", b" a "),
            // nothing is kept as it was once the list is shorter than the input
            (b"close, te, upgrade, te", b"te,upgrade,te"),
        ] {
            let mut list = input.to_vec();
            let len = remove_value(&mut list, b"close");
            assert_eq!(&list[..len], expected, "{input:?}");
        }
    }

    #[test]
    fn content_length() {
        let parse = |value: &str, previous, strict| {
            parse_content_length(value.as_bytes(), previous, |_| strict)
        };
        assert_eq!(parse("10", None, true), Ok((10, 0..2)));
        assert_eq!(parse("007", None, false), Ok((7, 2..3)));
        assert_eq!(parse("0", None, true), Ok((0, 0..1)));
        assert_eq!(parse("00", None, false), Ok((0, 1..2)));
        assert_eq!(parse("5, 5", None, false), Ok((5, 3..4)));
        assert_eq!(parse("5", Some(5), false), Ok((5, 0..1)));
        for (value, previous, strict) in [
            ("", None, false),
            ("a", None, false),
            ("-1", None, false),
            ("+1", None, false),
            ("1 2", None, false),
            ("1,", None, false),
            ("5,6", None, false),
            ("6", Some(5), false),
            ("5,5", None, true),
            ("05", None, true),
            ("18446744073709551616", None, false),
        ] {
            assert!(parse(value, previous, strict).is_err(), "{value:?}");
        }
        assert!(parse("18446744073709551615", None, false).is_ok());
    }

    #[test]
    fn content_length_asks_only_about_what_it_meets() {
        let asked = |value: &str| {
            let mut seen = Vec::new();
            let _ = parse_content_length(value.as_bytes(), None, |check| {
                seen.push(check);
                false
            });
            seen
        };
        assert!(asked("5").is_empty());
        assert!(asked("5,6").is_empty());
        assert_eq!(asked("5,5"), [LengthCheck::Duplicate]);
        assert_eq!(asked("007"), [LengthCheck::LeadingZero; 2]);
    }

    #[test]
    fn parameters() {
        let mut list: &[u8] = b"; a=1; b=\"x\\\"y\" ;c=";
        let rules = ParamRules::default();
        let mut got = Vec::new();
        while let Ok(Some(p)) = next_param(&mut list, rules) {
            got.push((p.name, p.value));
        }
        assert_eq!(
            got,
            [(&b"a"[..], &b"1"[..]), (b"b", b"x\\\"y"), (b"c", b"")]
        );
        for bad in [&b"a"[..], b"=1", b"a =1", b"a=1 x", b"a=\"x"] {
            assert_eq!(next_param(&mut &bad[..], rules), Err(BadParam), "{bad:?}");
        }
        let lax = ParamRules {
            bad_whitespace: true,
            no_value: true,
        };
        assert!(next_param(&mut &b"a = 1"[..], lax).is_ok());
        assert!(next_param(&mut &b"a; b"[..], lax).is_ok());
    }

    #[test]
    fn language_ranges() {
        assert!(language_range_matches(b"en-GB", b"en"));
        assert!(language_range_matches(b"en", b"en"));
        assert!(!language_range_matches(b"en", b"en-GB"));
        assert!(!language_range_matches(b"eng", b"en"));
        assert!(!language_range_matches(b"EN", b"en"));
    }

    #[test]
    fn qvalues_and_etags() {
        assert_eq!(parse_qvalue(b"0.5,"), (500, 3));
        assert_eq!(parse_qvalue(b"0.1234"), (123, 5));
        assert_eq!(parse_qvalue(b"9"), (1000, 1));
        assert_eq!(parse_qvalue(b"x"), (1000, 0));
        assert_eq!(parse_qvalue(b"0."), (0, 2));
        assert!(etags_match(b"\"a\"", b"W/\"a\""));
        assert!(!etags_match(b"\"a\"", b"\"b\""));
        assert!(!etags_match(b"a", b"a"));
    }
}
