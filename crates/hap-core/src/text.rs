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

#[cfg(test)]
mod tests {
    use super::*;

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
