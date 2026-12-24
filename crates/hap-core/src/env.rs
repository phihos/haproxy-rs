//! `$VAR` and `${VAR}` in words that C expands on its own, outside the
//! configuration lexer.

/// `env_expand()`: replaces variables by their values, unset ones by nothing.
pub fn env_expand(input: &[u8], var: impl Fn(&[u8]) -> Option<Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = input;
    while let Some(dollar) = rest.iter().position(|&c| c == b'$') {
        out.extend_from_slice(&rest[..dollar]);
        let brace = rest.get(dollar + 1) == Some(&b'{');
        let start = dollar + 1 + usize::from(brace);
        let len = rest[start..]
            .iter()
            .take_while(|&&c| c.is_ascii_alphanumeric() || c == b'_')
            .count();
        let end = start + len;
        if let Some(value) = var(&rest[start..end]) {
            out.extend_from_slice(&value);
        }
        rest = &rest[end + usize::from(brace && rest.get(end) == Some(&b'}'))..];
    }
    out.extend_from_slice(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands() {
        let var = |name: &[u8]| (name == b"A").then(|| b"x".to_vec());
        let e = |s: &[u8]| env_expand(s, var);
        assert_eq!(e(b"a$A-${A}b"), b"ax-xb");
        assert_eq!(e(b"$B${B}."), b".");
        assert_eq!(e(b"${A"), b"x");
        assert_eq!(e(b"$A}"), b"x}");
        assert_eq!(e(b"$"), b"");
    }
}
