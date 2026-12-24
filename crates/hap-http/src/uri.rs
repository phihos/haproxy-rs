//! Request targets: scheme, authority, path and ports.
//! C: http.c: http_parse_scheme, http_parse_authority, http_parse_path,
//! http_get_host_port, http_is_default_port; http.h: http_authority_has_forbidden_char

/// The form of a request target, decided by its first byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Empty,
    Asterisk,
    AbsolutePath,
    /// `scheme://authority/path` or a bare authority.
    AbsoluteOrAuthority,
}

impl Form {
    pub fn of(uri: &[u8]) -> Form {
        match uri.first() {
            None => Form::Empty,
            Some(b'*') => Form::Asterisk,
            Some(b'/') => Form::AbsolutePath,
            Some(_) => Form::AbsoluteOrAuthority,
        }
    }
}

/// The parts of a request target in absolute or authority form. All are slices of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target<'a> {
    /// Including `://`.
    pub scheme: Option<&'a [u8]>,
    /// Without user information.
    pub authority: &'a [u8],
    /// Offset of the authority in the target.
    pub authority_at: usize,
    /// Everything after the authority.
    pub rest: &'a [u8],
}

fn scheme_len(uri: &[u8]) -> Option<usize> {
    if !uri.first()?.is_ascii_alphabetic() {
        return None;
    }
    let end = uri
        .iter()
        .position(|&c| !(c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.')))?;
    uri[end..].starts_with(b"://").then_some(end + 3)
}

/// Splits a target of the absolute or authority form.
pub fn split(uri: &[u8]) -> Target<'_> {
    let start = scheme_len(uri).unwrap_or(0);
    let end = uri[start..]
        .iter()
        .position(|&c| matches!(c, b'/' | b'?' | b'#'))
        .map_or(uri.len(), |i| start + i);
    let host = uri[start..end]
        .iter()
        .rposition(|&c| c == b'@')
        .map_or(start, |i| start + i + 1);
    Target {
        scheme: (start > 0).then(|| &uri[..start]),
        authority: &uri[host..end],
        authority_at: host,
        rest: &uri[end..],
    }
}

/// The path of a request target, from its first `/` (or `?`, `#`) to the end.
pub fn path(uri: &[u8]) -> Option<&[u8]> {
    match Form::of(uri) {
        Form::Empty | Form::Asterisk => None,
        Form::AbsolutePath => Some(uri),
        Form::AbsoluteOrAuthority => {
            let target = split(uri);
            target.scheme?;
            (!target.rest.is_empty()).then_some(target.rest)
        }
    }
}

/// Splits `host[:port]` on the port: `None` if there is none, an empty slice for
/// a trailing colon.
pub fn split_host_port(host: &[u8]) -> (&[u8], Option<&[u8]>) {
    let digits = host.iter().rev().take_while(|c| c.is_ascii_digit()).count();
    // A string of digits only has no port.
    match host.len().checked_sub(digits + 1) {
        Some(colon) if host[colon] == b':' => (&host[..colon], Some(&host[colon + 1..])),
        _ => (host, None),
    }
}

/// Whether `port` is the default one for the scheme (with `://`). Without a scheme
/// both 80 and 443 are.
pub fn is_default_port(scheme: Option<&[u8]>, port: &[u8]) -> bool {
    if port.is_empty() {
        return true;
    }
    match scheme {
        None => port == b"443" || port == b"80",
        Some(s) => {
            (port == b"443" && s.eq_ignore_ascii_case(b"https://"))
                || (port == b"80" && s.eq_ignore_ascii_case(b"http://"))
        }
    }
}

/// `ALPHA *(ALPHA / DIGIT / "+" / "-" / ".")`, without the `://`.
pub fn is_valid_scheme(scheme: &[u8]) -> bool {
    match scheme.split_first() {
        Some((first, rest)) => {
            first.is_ascii_alphabetic()
                && rest
                    .iter()
                    .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
        }
        None => false,
    }
}

/// Characters that are refused in an authority or a Host value. Brackets are only
/// accepted around an IP literal.
pub fn authority_has_forbidden_char(authority: &[u8]) -> bool {
    let mut brackets = false;
    for (i, &c) in authority.iter().enumerate() {
        let suspicious = !(0x21..=0x7e).contains(&c)
            || matches!(
                c,
                b',' | b'#' | b'/' | b'%' | b'?' | b'@' | b'[' | b'\\' | b']'
            );
        if !suspicious {
            continue;
        }
        let opening = c == b'[' && i == 0;
        let closing = c == b']' && matches!(authority.get(i + 1), None | Some(b':'));
        if !(opening || closing) {
            return true;
        }
        brackets = !brackets;
    }
    brackets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_absolute_and_authority_forms() {
        let t = split(b"http://u:p@host:81/a?b");
        assert_eq!(t.scheme, Some(&b"http://"[..]));
        assert_eq!((t.authority, t.rest), (&b"host:81"[..], &b"/a?b"[..]));
        assert_eq!(t.authority_at, 11);
        let t = split(b"host:443");
        assert_eq!((t.scheme, t.authority), (None, &b"host:443"[..]));
        assert_eq!(split(b"1http://x").scheme, None);
        assert_eq!(path(b"http://h"), None);
        assert_eq!(path(b"http://h?q"), Some(&b"?q"[..]));
        assert_eq!(path(b"h:1"), None);
        assert_eq!(path(b"/x"), Some(&b"/x"[..]));
        assert_eq!(path(b"*"), None);
    }

    #[test]
    fn ports() {
        assert_eq!(split_host_port(b"a:80"), (&b"a"[..], Some(&b"80"[..])));
        assert_eq!(split_host_port(b"a:"), (&b"a"[..], Some(&b""[..])));
        assert_eq!(split_host_port(b"80"), (&b"80"[..], None));
        assert_eq!(split_host_port(b""), (&b""[..], None));
        assert_eq!(split_host_port(b"[::1]"), (&b"[::1]"[..], None));
        assert!(is_default_port(Some(b"HTTP://"), b"80"));
        assert!(!is_default_port(Some(b"http://"), b"443"));
        assert!(is_default_port(None, b"443"));
        assert!(is_default_port(Some(b"ftp://"), b""));
    }

    #[test]
    fn authority_characters() {
        for good in [&b"a.b:1"[..], b"[::1]", b"[::1]:8", b""] {
            assert!(!authority_has_forbidden_char(good), "{good:?}");
        }
        for bad in [&b"a b"[..], b"a,b", b"a%20", b"[::1", b"a]", b"a[", b"u@h"] {
            assert!(authority_has_forbidden_char(bad), "{bad:?}");
        }
        assert!(is_valid_scheme(b"a+b-c.1"));
        assert!(!is_valid_scheme(b"1a"));
        assert!(!is_valid_scheme(b""));
    }
}
