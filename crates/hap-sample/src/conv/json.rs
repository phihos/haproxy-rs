//! `json` and `json_query`.
//! C: sample.c: sample_conv_json, sample_conv_json_query; mjson.c

use crate::args::{Arg, ArgType, Args, Spec};
use crate::context::Context;
use crate::expr::ParseEnv;
use crate::registry::{Conv, new_conv as conv};
use crate::sample::{Sample, SmpType as T, flag};

pub(super) const TABLE: &[Conv] = &[
    conv(
        "json",
        Spec {
            min: 1,
            types: &[ArgType::Str],
        },
        Some(check_json),
        T::Str,
        T::Str,
        json,
    ),
    conv(
        "json_query",
        Spec {
            min: 1,
            types: &[ArgType::Str, ArgType::Str],
        },
        Some(check_query),
        T::Str,
        T::Any,
        query,
    ),
];

const ASCII: i64 = 0;
const UTF8: i64 = 1;
const UTF8S: i64 = 2;
const UTF8P: i64 = 3;
const UTF8PS: i64 = 4;

fn check_json(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    let kind = match super::c_str(args.str_at(0).unwrap_or_default()) {
        b"" | b"ascii" => ASCII,
        b"utf8" => UTF8,
        b"utf8s" => UTF8S,
        b"utf8p" => UTF8P,
        b"utf8ps" => UTF8PS,
        _ => {
            return Err("Unexpected input code type. Allowed value are 'ascii', 'utf8', 'utf8s', 'utf8p' and 'utf8ps'".into());
        }
    };
    *args = vec![Arg::Sint(kind)];
    Ok(())
}

const OVERLONG: u8 = 0x10;
const INVRANGE: u8 = 0x20;
const BADSEQ: u8 = 0x40;

/// `utf8_next()`: the code point at the start of `text`, what is wrong with it,
/// and the bytes to skip.
fn utf8_next(text: &[u8]) -> (u32, u8, usize) {
    let Some(&first) = text.first() else {
        return (0, 0, 0);
    };
    let (length, mut code) = match first {
        0..=0x7f => return (first.into(), 0, 1),
        0xc0..=0xdf => (2, u32::from(first & 0x1f)),
        0xe0..=0xef => (3, u32::from(first & 0x0f)),
        0xf0..=0xf7 => (4, u32::from(first & 0x07)),
        0xf8..=0xfb => (5, u32::from(first & 0x03)),
        0xfc..=0xfd => (6, u32::from(first & 0x01)),
        _ => return (first.into(), BADSEQ, 1),
    };
    if text.len() < length {
        return (first.into(), BADSEQ, 1);
    }
    for (i, &c) in text.iter().enumerate().take(length).skip(1) {
        if c & 0xc0 != 0x80 {
            return (code, BADSEQ, i);
        }
        code = (code << 6) | u32::from(c & 0x3f);
    }
    let mut wrong = 0;
    if (code <= 0x7f && length > 1)
        || ((0x80..=0x7ff).contains(&code) && length > 2)
        || ((0x800..=0xffff).contains(&code) && length > 3)
        || ((0x10000..=0x1f_ffff).contains(&code) && length > 4)
    {
        wrong |= OVERLONG;
    }
    if (0xd800..=0xdfff).contains(&code) || (0xfffe..=0xffff).contains(&code) {
        wrong |= INVRANGE;
    }
    (code, wrong, length)
}

fn json(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let kind = args.sint_at(0).unwrap_or(ASCII);
    let size = ctx.bufsize();
    let input = smp.data.bytes();
    let mut out = Vec::new();
    let mut at = 0;
    while at < input.len() {
        let c = if kind == ASCII {
            at += 1;
            u32::from(input[at - 1])
        } else {
            let (code, wrong, length) = utf8_next(&input[at..]);
            at += length;
            let bad = match kind {
                UTF8 | UTF8S => wrong != 0,
                _ => wrong & (INVRANGE | BADSEQ) != 0,
            };
            if bad || code > 0xffff {
                if kind == UTF8 || kind == UTF8P {
                    return false;
                }
                continue;
            }
            code
        };
        let mut buffer = [0; 1];
        let escaped;
        let piece: &[u8] = match u8::try_from(c) {
            Ok(b'"') => b"\\\"",
            Ok(b'\\') => b"\\\\",
            Ok(b'/') => b"\\/",
            Ok(8) => b"\\b",
            Ok(12) => b"\\f",
            Ok(b'\r') => b"\\r",
            Ok(b'\n') => b"\\n",
            Ok(b'\t') => b"\\t",
            Ok(b @ 0x20..=0x7e) => {
                buffer[0] = b;
                &buffer
            }
            _ => {
                escaped = format!("\\u{c:04x}");
                escaped.as_bytes()
            }
        };
        if out.len() + piece.len() > size {
            return false;
        }
        out.extend_from_slice(piece);
    }
    smp.flags &= !flag::CONST;
    smp.set_str(out);
    true
}

fn check_query(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    if args.str_at(0).unwrap_or_default().is_empty() {
        return Err("json_path must not be empty".into());
    }
    let kind = args.str_at(1).unwrap_or_default();
    if !kind.is_empty() {
        if super::c_str(kind) != b"int" {
            return Err("output_type only supports \"int\" as argument".into());
        }
        args[1] = Arg::Sint(0);
    }
    Ok(())
}

const KEY: u8 = 1;
const STRING: u8 = 11;
const NUMBER: u8 = 12;
const TRUE: u8 = 13;
const FALSE: u8 = 14;
const NULL: u8 = 15;
const MAX_DEPTH: usize = 20;

/// `mystrtod()`: the value of the number at the start of `text` and its length.
fn number(text: &[u8]) -> (f64, usize) {
    let at = |i: usize| text.get(i).copied().unwrap_or(0);
    let digits = |from: usize| {
        from + text[from..]
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .count()
    };
    let mut p = 0;
    let mut sign = 1.0;
    if at(p) == b'-' {
        sign = -1.0;
        p += 1;
    } else if at(p) == b'+' {
        p += 1;
    }
    let mut value = 0.0;
    let mut used = 0;
    if at(p).is_ascii_digit() {
        let end = digits(p);
        for &c in &text[p..end] {
            value = value * 10.0 + f64::from(c - b'0');
        }
        p = end;
        used = p;
    } else if at(p) != b'.' {
        return (value, used);
    }
    value *= sign;
    if at(p) == b'.' {
        p += 1;
        let end = digits(p);
        let mut fraction = 0.0;
        let mut base = 0.1;
        for &c in &text[p..end] {
            fraction += base * f64::from(c - b'0');
            base /= 10.0;
        }
        value += fraction * sign;
        p = end;
        used = p;
    }
    if at(p) == b'e' || at(p) == b'E' {
        p += 1;
        let negative = at(p) == b'-';
        if negative {
            p += 1;
        }
        if at(p) == b'+' {
            p += 1;
        }
        let end = digits(p);
        let exponent = text[p..end].iter().fold(0i32, |e, &c| {
            if e < 100_000 {
                e * 10 + i32::from(c - b'0')
            } else {
                e
            }
        });
        value *= 10f64.powi(if negative { -exponent } else { exponent });
        used = end;
    } else if p > 0 && !at(p - 1).is_ascii_digit() {
        // A number that ends with its dot is no number at all.
        used = 0;
    }
    (value, used)
}

/// Offset of the closing quote of a string that starts `text`.
fn string_end(text: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < text.len() {
        match text[i] {
            b'\\'
                if text.get(i + 1).is_some_and(|c| {
                    b"\x08\x0c\n\r\t\\\"/".contains(c) || b"bfnrt".contains(c)
                }) =>
            {
                i += 1;
            }
            0 => return None,
            b'"' => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

/// The state of a path lookup (`mjson_get_cb`).
struct Lookup<'a> {
    path: &'a [u8],
    at: usize,
    depth: i32,
    wanted_depth: i32,
    index: i64,
    wanted_index: i64,
    container: Option<usize>,
    found: Option<(u8, usize, usize)>,
}

impl Lookup<'_> {
    fn path_at(&self, i: usize) -> u8 {
        self.path.get(i).copied().unwrap_or(0)
    }

    /// Moves past `[<digits>]` if the path has one here.
    fn skip_index(&mut self) -> bool {
        let mut i = self.at + 1;
        if !self.path_at(i).is_ascii_digit() {
            return false;
        }
        while self.path_at(i).is_ascii_digit() {
            i += 1;
        }
        if self.path_at(i) != b']' {
            return false;
        }
        self.at = i + 1;
        true
    }

    fn enter_index(&mut self) {
        if self.index == self.wanted_index && self.skip_index() {
            self.wanted_depth += 1;
        }
    }

    /// Looks at the token `text[off..off + len]`; true ends the search.
    fn token(&mut self, token: u8, text: &[u8], off: usize, len: usize) -> bool {
        if self.found.is_some() {
            return true;
        }
        let here = self.depth == self.wanted_depth;
        match token {
            b'{' => {
                if self.path_at(self.at) == 0 && here {
                    self.container = Some(off);
                }
                self.depth += 1;
            }
            b'[' => {
                if here && self.path_at(self.at) == b'[' {
                    self.index = 0;
                    self.wanted_index = number(&self.path[self.at + 1..]).0 as i64;
                    self.enter_index();
                }
                if self.path_at(self.at) == 0 && self.depth == self.wanted_depth {
                    self.container = Some(off);
                }
                self.depth += 1;
            }
            b',' => {
                if here && self.wanted_depth > 0 {
                    return true;
                }
                if self.depth == self.wanted_depth + 1 && self.path_at(self.at) == b'[' {
                    self.index += 1;
                    self.enter_index();
                }
            }
            KEY if self.depth == self.wanted_depth + 1
                && self.path_at(self.at) == b'.'
                && len >= 2
                && self.key_matches(&text[off + 1..off + len - 1]) => {}
            KEY if here => return true,
            b'}' | b']' => {
                self.depth -= 1;
                if self.path_at(self.at) == 0
                    && self.depth == self.wanted_depth
                    && let Some(start) = self.container
                {
                    self.found = Some((token - 2, start, off - start + 1));
                    return true;
                }
                if self.depth < self.wanted_depth {
                    return true;
                }
            }
            STRING..=NULL if here => {
                if self.path_at(self.at) == 0 {
                    self.found = Some((token, off, len));
                }
                return true;
            }
            _ => {}
        }
        false
    }

    /// Whether the next component of the path is `key`, and consumes it.
    fn key_matches(&mut self, key: &[u8]) -> bool {
        let mut i = self.at + 1;
        let mut matched = 0;
        let mut equal = true;
        while !matches!(self.path_at(i), 0 | b'.' | b'[') {
            if self.path_at(i) == b'\\' && self.path_at(i + 1) != 0 {
                i += 1;
            }
            equal &= key.get(matched) == Some(&self.path_at(i));
            matched += 1;
            i += 1;
        }
        if !equal || matched != key.len() {
            return false;
        }
        self.wanted_depth += 1;
        self.at = i;
        true
    }
}

/// Finds what `path` designates in `text` (`mjson_find`): its token type and
/// position.
pub fn find(text: &[u8], path: &[u8]) -> Option<(u8, usize, usize)> {
    #[derive(PartialEq)]
    enum Expect {
        Value,
        Key,
        Colon,
        Comma,
    }
    if path.first() != Some(&b'$') {
        return None;
    }
    let mut lookup = Lookup {
        path,
        at: 1,
        depth: 0,
        wanted_depth: 0,
        index: 0,
        wanted_index: -1,
        container: None,
        found: None,
    };
    let mut nesting: Vec<u8> = Vec::new();
    let mut expect = Expect::Value;
    let mut i = 0;
    while i < text.len() {
        let start = i;
        let c = text[i];
        if matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
            continue;
        }
        let mut token = c;
        // Ends the innermost container; true if it was the outermost.
        let mut close = false;
        match expect {
            Expect::Value => {
                if c == b'{' || c == b'[' {
                    if nesting.len() >= MAX_DEPTH {
                        return None;
                    }
                    nesting.push(c);
                    if c == b'{' {
                        expect = Expect::Key;
                    }
                } else {
                    let rest = &text[i..];
                    if c == b']' && !nesting.is_empty() {
                        if nesting.pop() != Some(b'[') {
                            return None;
                        }
                        close = nesting.is_empty();
                    } else if rest.starts_with(b"true") {
                        i += 3;
                        token = TRUE;
                    } else if rest.starts_with(b"null") {
                        i += 3;
                        token = NULL;
                    } else if rest.starts_with(b"false") {
                        i += 4;
                        token = FALSE;
                    } else if c == b'-' || c.is_ascii_digit() {
                        i = (i + number(rest).1).wrapping_sub(1);
                        token = NUMBER;
                    } else if c == b'"' {
                        i += string_end(&rest[1..])? + 1;
                        token = STRING;
                    } else {
                        return None;
                    }
                    if nesting.is_empty() && !close {
                        close = true;
                    }
                    expect = Expect::Comma;
                }
            }
            Expect::Key => {
                if c == b'"' {
                    i += string_end(&text[i + 1..])? + 1;
                    token = KEY;
                    expect = Expect::Colon;
                } else if c == b'}' {
                    if nesting.pop() != Some(b'{') {
                        return None;
                    }
                    close = nesting.is_empty();
                    expect = Expect::Comma;
                } else {
                    return None;
                }
            }
            Expect::Colon => {
                if c != b':' {
                    return None;
                }
                expect = Expect::Value;
            }
            Expect::Comma => {
                let open = *nesting.last()?;
                if c == b',' {
                    expect = if open == b'{' {
                        Expect::Key
                    } else {
                        Expect::Value
                    };
                } else if c == b']' || c == b'}' {
                    if c != open + 2 {
                        return None;
                    }
                    nesting.pop();
                    close = nesting.is_empty();
                } else {
                    return None;
                }
            }
        }
        // a number that is only a sign has no length
        let len = i.wrapping_add(1).wrapping_sub(start);
        let stop = lookup.token(token, text, start, len);
        if stop || close {
            return lookup.found;
        }
        i = i.wrapping_add(1);
    }
    None
}

/// `mjson_unescape()`: the text of a string, or `None` for an escape it does
/// not do.
fn unescape(text: &[u8], size: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < text.len() && out.len() < size {
        let c = text[i];
        if c == b'\\' && i + 5 < text.len() && text[i + 1] == b'u' {
            if &text[i + 2..i + 4] != b"00" {
                return None;
            }
            let nibble = |c: u8| match c {
                b'0'..=b'9' => c - b'0',
                b'A'..=b'F' => c - b'7',
                _ => c.wrapping_sub(b'W'),
            };
            out.push((nibble(text[i + 4]) << 4) | nibble(text[i + 5]));
            i += 6;
        } else if c == b'\\' && i + 1 < text.len() {
            out.push(match text[i + 1] {
                b'b' => 8,
                b'f' => 12,
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                c @ (b'\\' | b'"' | b'/') => c,
                _ => return None,
            });
            i += 2;
        } else {
            out.push(c);
            i += 1;
        }
    }
    (out.len() < size).then_some(out)
}

/// The string `path` designates in `text`, if it is one (`mjson_get_string`).
pub fn string_at(text: &[u8], path: &[u8], size: usize) -> Option<Vec<u8>> {
    let (kind, offset, len) = find(text, path)?;
    if kind != STRING {
        return None;
    }
    let value = &text[offset..offset + len];
    unescape(&value[1..value.len().max(2) - 1], size)
}

/// The object `path` designates in `text`.
pub(super) fn find_object<'a>(text: &'a [u8], path: &[u8]) -> Option<&'a [u8]> {
    let (kind, offset, len) = find(text, path)?;
    (kind == b'{').then(|| &text[offset..offset + len])
}

/// C's `%g`.
fn format_g(v: f64) -> String {
    if !v.is_finite() {
        let text = if v.is_nan() { "nan" } else { "inf" };
        let sign = if v.is_sign_negative() { "-" } else { "" };
        return format!("{sign}{text}");
    }
    let trim = |s: &str| {
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').to_string()
        } else {
            s.to_string()
        }
    };
    let scientific = format!("{v:.5e}");
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    if !(-4..6).contains(&exponent) {
        let sign = if exponent < 0 { '-' } else { '+' };
        format!("{}e{sign}{:02}", trim(mantissa), exponent.abs())
    } else {
        trim(&format!("{v:.*}", (5 - exponent) as usize))
    }
}

const INT_MAX: f64 = ((1u64 << 53) - 1) as f64;

pub(super) fn query(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let input = smp.data.bytes();
    let path = args.str_at(0).unwrap_or_default();
    let path = path.split(|&c| c == 0).next().unwrap_or_default();
    let Some((token, off, len)) = find(input, path) else {
        return false;
    };
    let value = &input[off..(off + len).min(input.len())];
    match token {
        NUMBER => {
            let n = number(value).0;
            if args.sint_at(1).is_some() {
                if !(-INT_MAX..=INT_MAX).contains(&n) {
                    return false;
                }
                smp.set_sint(n as i64);
            } else {
                smp.set_str(format_g(n));
            }
        }
        TRUE => smp.set_bool(true),
        FALSE => smp.set_bool(false),
        STRING => {
            if value.len() > ctx.bufsize() {
                return false;
            }
            let inner = &value[1..value.len().max(2) - 1];
            match unescape(inner, ctx.bufsize()) {
                Some(text) if !text.contains(&0) => smp.set_str(text),
                _ => return false,
            }
        }
        b'[' => {
            let value = value.to_vec();
            smp.set_str(value);
        }
        _ => return false,
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(text: &str, path: &str) -> Option<String> {
        find(text.as_bytes(), path.as_bytes()).map(|(_, off, len)| text[off..off + len].to_string())
    }

    #[test]
    fn paths() {
        let doc = r#"{"a":{"b":[1,{"c.d":"x"},[]]},"e":null}"#;
        assert_eq!(get(doc, "$.a.b[0]"), Some("1".into()));
        assert_eq!(get(doc, "$.a.b[1].c\\.d"), Some("\"x\"".into()));
        assert_eq!(get(doc, "$.a.b[2]"), Some("[]".into()));
        assert_eq!(get(doc, "$.e"), Some("null".into()));
        assert_eq!(get(doc, "$.a.x"), None);
        assert_eq!(get(doc, "a"), None);
        assert_eq!(get("[1", "$[1]"), None);
        // C finds an empty number
        assert_eq!(get("-", "$"), Some(String::new()));
        assert_eq!(get("7", "$"), Some("7".into()));
        assert_eq!(get("12.", "$"), Some(String::new()));
        assert_eq!(get("[12.]", "$"), None);
    }

    #[test]
    fn general_format() {
        assert_eq!(format_g(1234567.0), "1.23457e+06");
        assert_eq!(format_g(0.0001), "0.0001");
        assert_eq!(format_g(0.00001), "1e-05");
        assert_eq!(format_g(100.0), "100");
        assert_eq!(format_g(-2.5), "-2.5");
    }
}
