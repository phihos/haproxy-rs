//! Checks and conversions of words from the configuration.

use crate::number::hex_value;

/// `invalid_char()`: the offset of the first byte that may not be in the name
/// of a section or server (letters, digits, `_`, `.`, `:` and `-`). An empty
/// name is invalid at 0.
pub fn invalid_name_char(name: &[u8]) -> Option<usize> {
    if name.is_empty() {
        return Some(0);
    }
    name.iter()
        .position(|&c| !c.is_ascii_alphanumeric() && !b"_.:-".contains(&c))
}

/// `invalid_prefix_char()` and `invalid_domainchar()`: as
/// [`invalid_name_char`] without the `:`.
pub fn invalid_prefix_char(name: &[u8]) -> Option<usize> {
    if name.is_empty() {
        return Some(0);
    }
    name.iter()
        .position(|&c| !c.is_ascii_alphanumeric() && !b"_.-".contains(&c))
}

/// `parse_binary()`: the bytes written as pairs of hexadecimal digits. The
/// error is C's message.
pub fn parse_binary(text: &[u8]) -> Result<Vec<u8>, Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return Err(b"an even number of hex digit is expected".to_vec());
    }
    let digit = |c: u8| {
        hex_value(c).ok_or_else(|| {
            let mut message = b"an hex digit is expected (found '".to_vec();
            message.push(c);
            message.extend_from_slice(b"')");
            message
        })
    };
    text.chunks_exact(2)
        .map(|pair| Ok((digit(pair[0])? << 4) | digit(pair[1])?))
        .collect()
}

/// Whether `part` is somewhere in `text`.
pub fn contains(text: &[u8], part: &[u8]) -> bool {
    part.is_empty() || text.windows(part.len()).any(|w| w == part)
}

/// What [`msg!`](crate::msg) puts in the place of a `{}`.
pub trait Part {
    fn put(&self, out: &mut Vec<u8>);
}

/// A word of the configuration goes in as C's `%s` puts it: its bytes, as far
/// as a NUL.
impl Part for [u8] {
    fn put(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.split(|&c| c == 0).next().unwrap_or_default());
    }
}

impl Part for Vec<u8> {
    fn put(&self, out: &mut Vec<u8>) {
        self.as_slice().put(out);
    }
}

/// Bytes as they are; `[c]` is what C's `%c` puts, a 0 included, which ends the
/// message for whoever puts it into another one.
impl<const N: usize> Part for [u8; N] {
    fn put(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
}

impl Part for str {
    fn put(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.as_bytes());
    }
}

impl Part for String {
    fn put(&self, out: &mut Vec<u8>) {
        self.as_str().put(out);
    }
}

impl<T: Part + ?Sized> Part for &T {
    fn put(&self, out: &mut Vec<u8>) {
        (**self).put(out);
    }
}

impl<T: Part + ?Sized> Part for &mut T {
    fn put(&self, out: &mut Vec<u8>) {
        (**self).put(out);
    }
}

impl<T: Part + ToOwned + ?Sized> Part for std::borrow::Cow<'_, T> {
    fn put(&self, out: &mut Vec<u8>) {
        (**self).put(out);
    }
}

macro_rules! number_parts {
    ($($t:ty)*) => {$(
        impl Part for $t {
            fn put(&self, out: &mut Vec<u8>) {
                out.extend_from_slice(self.to_string().as_bytes());
            }
        }
    )*};
}
number_parts!(u8 u16 u32 u64 usize i8 i16 i32 i64 isize);

/// The number of `{}` in `template`, for [`msg!`](crate::msg).
pub const fn places(template: &str) -> usize {
    let bytes = template.as_bytes();
    let (mut at, mut found) = (0, 0);
    while at + 1 < bytes.len() {
        match (bytes[at], bytes[at + 1]) {
            (b'{', b'}') => {
                found += 1;
                at += 2;
            }
            (b'{', b'{') | (b'}', b'}') => at += 2,
            _ => at += 1,
        }
    }
    found
}

/// Fills the `{}` of `template` with `parts`; `{{` and `}}` are one brace.
pub fn splice(template: &str, parts: &[&dyn Part]) -> Vec<u8> {
    let bytes = template.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() + 32);
    let mut parts = parts.iter();
    let mut at = 0;
    while at < bytes.len() {
        match (bytes[at], bytes.get(at + 1)) {
            (b'{', Some(b'}')) => {
                if let Some(part) = parts.next() {
                    part.put(&mut out);
                }
                at += 2;
            }
            (c @ b'{', Some(b'{')) | (c @ b'}', Some(b'}')) => {
                out.push(c);
                at += 2;
            }
            (c, _) => {
                out.push(c);
                at += 1;
            }
        }
    }
    out
}

/// `format!` for messages, which are bytes: a `{}` takes a [`text::Part`](Part).
#[macro_export]
macro_rules! msg {
    ($template:literal $(, $part:expr)* $(,)?) => {{
        const { assert!($crate::text::places($template) == $crate::msg!(@count $($part,)*)) };
        $crate::text::splice($template, &[$(&$part as &dyn $crate::text::Part),*])
    }};
    (@count) => { 0 };
    (@count $first:expr, $($rest:expr,)*) => { 1 + $crate::msg!(@count $($rest,)*) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_keep_bytes() {
        let word: &[u8] = b"a\xe9\xff\0z";
        assert_eq!(crate::msg!("'{}' {{{}}}", word, 7u32), b"'a\xe9\xff' {7}");
        assert_eq!(crate::msg!("{}{}", [0xe9u8], 7u8), b"\xe97");
        let inner = crate::msg!("'{}' here", [0u8]);
        assert_eq!(inner, b"'\0' here");
        assert_eq!(crate::msg!("({})", inner), b"(')");
    }

    #[test]
    fn names() {
        assert_eq!(invalid_name_char(b"a-b_c.d:1"), None);
        assert_eq!(invalid_name_char(b""), Some(0));
        assert_eq!(invalid_name_char(b"ab/"), Some(2));
        assert_eq!(invalid_prefix_char(b"a.b/"), Some(3));
        assert_eq!(invalid_prefix_char(b"a:b"), Some(1));
    }

    #[test]
    fn binary() {
        assert_eq!(parse_binary(b"00fF"), Ok(vec![0, 255]));
        assert_eq!(
            parse_binary(b"0"),
            Err(b"an even number of hex digit is expected".to_vec())
        );
        assert_eq!(
            parse_binary(b"0g"),
            Err(b"an hex digit is expected (found 'g')".to_vec())
        );
    }
}
