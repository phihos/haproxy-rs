//! Number parsing with the quirks of the C library functions the
//! configuration language is defined by.

/// `isspace()` of the C locale.
pub fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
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
    fn dotted_uints() {
        assert_eq!(parse_dotted_uints(b"1.2.30"), Some(vec![1, 2, 30]));
        assert_eq!(parse_dotted_uints(b""), Some(vec![]));
        assert_eq!(parse_dotted_uints(b"1."), None);
        assert_eq!(parse_dotted_uints(b"1.a"), None);
        assert_eq!(parse_dotted_uints(b".1"), Some(vec![0, 1]));
    }
}
