//! Number parsing with the quirks of the C library functions the
//! configuration language is defined by.

/// `value` in decimal at the end of `room`, with zeros in front up to `width`
/// digits. Without `core::fmt`, for what every log line and address writes.
pub fn decimal(room: &mut [u8; 20], value: u64, width: usize) -> &str {
    std::str::from_utf8(digits(room, value, width)).expect("digits")
}

/// [`decimal`] for who only wants the bytes.
pub fn digits(room: &mut [u8; 20], value: u64, width: usize) -> &[u8] {
    let mut rest = value;
    let mut at = room.len();
    while at > 0 {
        at -= 1;
        room[at] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 && room.len() - at >= width {
            break;
        }
    }
    &room[at..]
}

/// `isspace()` of the C locale.
pub fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// `strtoul()` with base 0: the value and the bytes used, `None` if there are
/// no digits or too many.
pub fn strtoul(text: &[u8]) -> Option<(u64, usize)> {
    let at = |i: usize| text.get(i).copied().unwrap_or(0);
    let mut i = 0;
    while is_space(at(i)) {
        i += 1;
    }
    let negative = at(i) == b'-';
    if matches!(at(i), b'+' | b'-') {
        i += 1;
    }
    let mut base = 10;
    if at(i) == b'0' {
        base = 8;
        if at(i + 1).eq_ignore_ascii_case(&b'x') && at(i + 2).is_ascii_hexdigit() {
            base = 16;
            i += 2;
        }
    }
    let start = i;
    let mut value: u64 = 0;
    while let Some(digit) = char::from(at(i)).to_digit(base) {
        value = value
            .checked_mul(u64::from(base))?
            .checked_add(u64::from(digit))?;
        i += 1;
    }
    let value = if negative {
        value.wrapping_neg()
    } else {
        value
    };
    (i != start).then_some((value, i))
}

/// `strtol()`: the value and how many bytes it consumed, 0 when there were no
/// digits. Overflow saturates. `base` 0 recognizes `0x` and leading-zero octal.
pub fn strtol(text: &[u8], base: u32) -> (i64, usize) {
    let at = |i: usize| text.get(i).copied().unwrap_or(0);
    let mut i = 0;
    while is_space(at(i)) {
        i += 1;
    }
    let negative = at(i) == b'-';
    if matches!(at(i), b'+' | b'-') {
        i += 1;
    }
    let mut base = base;
    if (base == 0 || base == 16)
        && at(i) == b'0'
        && at(i + 1).eq_ignore_ascii_case(&b'x')
        && at(i + 2).is_ascii_hexdigit()
    {
        base = 16;
        i += 2;
    } else if base == 0 {
        base = if at(i) == b'0' { 8 } else { 10 };
    }
    let start = i;
    let mut value: i64 = 0;
    let mut overflow = false;
    while let Some(digit) = char::from(at(i)).to_digit(base) {
        match value
            .checked_mul(i64::from(base))
            .and_then(|v| v.checked_sub(i64::from(digit)))
        {
            Some(v) => value = v,
            None => overflow = true,
        }
        i += 1;
    }
    if i == start {
        return (0, 0);
    }
    // Accumulated as a negative number so that i64::MIN fits.
    let value = if negative {
        if overflow { i64::MIN } else { value }
    } else if overflow {
        i64::MAX
    } else {
        value.checked_neg().unwrap_or(i64::MAX)
    };
    (value, i)
}

/// `atol()`.
pub fn atol(text: &[u8]) -> i64 {
    strtol(text, 10).0
}

/// Value of a hexadecimal digit.
pub fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Reads digits from the start of `text`, wrapping at 32 bits, as
/// `read_uint()`, `str2uic()` and `strl2uic()` do. Returns the value and the
/// number of bytes read.
pub fn read_uint(text: &[u8]) -> (u32, usize) {
    let used = text.iter().take_while(|c| c.is_ascii_digit()).count();
    let value = text[..used].iter().fold(0u32, |v, c| {
        v.wrapping_mul(10).wrapping_add(u32::from(c - b'0'))
    });
    (value, used)
}

/// `str2ui()` and `strl2ui()`: no check at all, every byte counts as a digit.
pub fn str2ui_unchecked(text: &[u8]) -> u32 {
    text.iter().take_while(|&&c| c != 0).fold(0u32, |v, &c| {
        v.wrapping_mul(10)
            .wrapping_sub(u32::from(b'0'))
            .wrapping_add(u32::from(c))
    })
}

/// `strl2ic()`: an optional minus and the digits that follow, wrapping.
pub fn strl2ic(text: &[u8]) -> i32 {
    match text.split_first() {
        Some((b'-', rest)) => 0i32.wrapping_sub_unsigned(read_uint(rest).0),
        _ => read_uint(text).0 as i32,
    }
}

/// `read_uint64()`: all the leading digits, saturating at the maximum.
pub fn read_u64(text: &[u8]) -> (u64, usize) {
    let used = text.iter().take_while(|c| c.is_ascii_digit()).count();
    let value = text[..used].iter().try_fold(0u64, |v, c| {
        v.checked_mul(10)?.checked_add(u64::from(c - b'0'))
    });
    (value.unwrap_or(u64::MAX), used)
}

/// `read_int64()`: an optional sign and digits, saturating.
pub fn read_i64(text: &[u8]) -> (i64, usize) {
    let sign = usize::from(matches!(text.first(), Some(b'+' | b'-')));
    let (value, used) = read_u64(&text[sign..]);
    let value = if text.first() == Some(&b'-') {
        0i64.checked_sub_unsigned(value).unwrap_or(i64::MIN)
    } else {
        i64::try_from(value).unwrap_or(i64::MAX)
    };
    (value, sign + used)
}

/// The whole of `text` as decimal digits, at most `max`.
fn strict_digits(text: &[u8], max: u64) -> Option<u64> {
    if text.is_empty() {
        return None;
    }
    text.iter().try_fold(0u64, |v, &c| {
        if !c.is_ascii_digit() {
            return None;
        }
        v.checked_mul(10)?
            .checked_add(u64::from(c - b'0'))
            .filter(|&v| v <= max)
    })
}

/// The whole of `text` as an optional minus and decimal digits within the
/// range of `i64` limited to `min..=max`.
fn strict_signed(text: &[u8], min: i64, max: i64) -> Option<i64> {
    match text.split_first() {
        Some((b'-', rest)) => {
            strict_digits(rest, min.unsigned_abs()).and_then(|v| 0i64.checked_sub_unsigned(v))
        }
        _ => strict_digits(text, max.unsigned_abs()).and_then(|v| i64::try_from(v).ok()),
    }
}

// The `str2*rc()` and `strl2*rc()` family: the whole text must be a number
// that fits.

/// `str2uirc()`.
pub fn parse_u32(text: &[u8]) -> Option<u32> {
    strict_digits(text, u64::from(u32::MAX)).map(|v| v as u32)
}

/// `str2ulrc()` and `str2ullrc()`.
pub fn parse_u64(text: &[u8]) -> Option<u64> {
    strict_digits(text, u64::MAX)
}

/// `str2irc()` and `strl2irc()`.
pub fn parse_i32(text: &[u8]) -> Option<i32> {
    strict_signed(text, i64::from(i32::MIN), i64::from(i32::MAX)).map(|v| v as i32)
}

/// `str2lrc()`, `str2llrc()` and `strl2llrc()`.
pub fn parse_i64(text: &[u8]) -> Option<i64> {
    strict_signed(text, i64::MIN, i64::MAX)
}

/// `strl2llrc_dotted()`: `major[.minor]`, each below 65536, as
/// `major << 16 | minor`. Negative parts are let through as C does.
pub fn parse_dotted_version(text: &[u8]) -> Option<i64> {
    let (major, minor) = match text.iter().position(|&c| c == b'.') {
        Some(dot) => (&text[..dot], Some(&text[dot + 1..])),
        None => (text, None),
    };
    let major = parse_i64(major).filter(|&v| v < 65536)?;
    let minor = match minor {
        Some(minor) if !minor.is_empty() => parse_i64(minor).filter(|&v| v < 65536)?,
        // C: strl2llrc: an empty minor part is an error.
        Some(_) => return None,
        None => 0,
    };
    Some((major << 16) | (minor & 0xffff))
}

/// Appends `value` as a variable length integer (`encode_varint()`).
pub fn encode_varint(out: &mut Vec<u8>, value: u64) {
    if value < 240 {
        out.push(value as u8);
        return;
    }
    out.push(value as u8 | 240);
    let mut value = (value - 240) >> 4;
    while value >= 128 {
        out.push(value as u8 | 128);
        value = (value - 128) >> 7;
    }
    out.push(value as u8);
}

/// `decode_varint()`: the value and the bytes used, `None` if `data` ends
/// within the integer.
pub fn decode_varint(data: &[u8]) -> Option<(u64, usize)> {
    let first = *data.first()?;
    let mut value = u64::from(first);
    if first < 240 {
        return Some((value, 1));
    }
    let mut shift: u32 = 4;
    for (i, &byte) in data.iter().enumerate().skip(1) {
        value = value.wrapping_add(u64::from(byte).wrapping_shl(shift));
        shift += 7;
        if byte < 128 {
            return Some((value, i + 1));
        }
    }
    None
}

/// A dot-separated list of unsigned integers such as `1.2.3`, as protocol
/// buffer field numbers are written. `None` if anything else is found.
pub fn parse_dotted_uints(text: &[u8]) -> Option<Vec<u32>> {
    let mut out = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let digits = rest.iter().take_while(|c| c.is_ascii_digit()).count();
        let value = rest[..digits].iter().fold(0u32, |v, c| {
            v.wrapping_mul(10).wrapping_add(u32::from(c - b'0'))
        });
        rest = &rest[digits..];
        match rest {
            [] => {}
            [b'.', tail @ ..] if !tail.is_empty() => rest = tail,
            _ => return None,
        }
        out.push(value);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn decimal_is_that_of_format() {
        for value in [0, 7, 10, 999, 1000, 4_294_967_295, u64::MAX] {
            for width in [0, 1, 3] {
                let mut room = [0; 20];
                let expected = format!("{value:0width$}");
                assert_eq!(super::decimal(&mut room, value, width), expected);
            }
        }
    }

    use super::*;

    #[test]
    fn strtol_like_c() {
        assert_eq!(strtol(b"0x1fz", 0), (31, 4));
        assert_eq!(strtol(b"0x", 0), (0, 1));
        assert_eq!(strtol(b"08", 0), (0, 1));
        assert_eq!(strtol(b" -12a", 10), (-12, 4));
        assert_eq!(strtol(b"abc", 10), (0, 0));
        assert_eq!(strtol(b"99999999999999999999", 10).0, i64::MAX);
        assert_eq!(strtol(b"-9223372036854775808", 10).0, i64::MIN);
    }

    #[test]
    fn partial_reads() {
        assert_eq!(read_uint(b"4294967297x"), (1, 10));
        assert_eq!(read_u64(b"99999999999999999999999x"), (u64::MAX, 23));
        assert_eq!(read_i64(b"-9223372036854775809"), (i64::MIN, 20));
        assert_eq!(read_i64(b"+12a"), (12, 3));
        assert_eq!(strl2ic(b"-12x"), -12);
        assert_eq!(str2ui_unchecked(b"1:"), 20);
    }

    #[test]
    fn whole_reads() {
        assert_eq!(parse_i32(b"-2147483648"), Some(i32::MIN));
        assert_eq!(parse_i32(b"2147483648"), None);
        assert_eq!(parse_i32(b"+1"), None);
        assert_eq!(parse_i32(b"-"), None);
        assert_eq!(parse_u32(b""), None);
        assert_eq!(parse_u64(b"18446744073709551615"), Some(u64::MAX));
        assert_eq!(parse_dotted_version(b"1.3"), Some(0x10003));
        assert_eq!(parse_dotted_version(b"65535.65535"), Some(0xffff_ffff));
        assert_eq!(parse_dotted_version(b"1."), None);
    }

    #[test]
    fn varints() {
        for v in [0, 239, 240, 2287, 2288, 264_431, u64::MAX] {
            let mut out = Vec::new();
            encode_varint(&mut out, v);
            assert_eq!(decode_varint(&out), Some((v, out.len())));
            assert_eq!(decode_varint(&out[..out.len() - 1]), None);
        }
    }

    #[test]
    fn dotted_uints() {
        assert_eq!(parse_dotted_uints(b"1.2.30"), Some(vec![1, 2, 30]));
        assert_eq!(parse_dotted_uints(b""), Some(vec![]));
        assert_eq!(parse_dotted_uints(b"1."), None);
        assert_eq!(parse_dotted_uints(b"1.a"), None);
        assert_eq!(parse_dotted_uints(b".1"), Some(vec![0, 1]));
    }
}
