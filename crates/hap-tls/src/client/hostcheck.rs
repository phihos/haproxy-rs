//! Whether a server's certificate is for the name asked for: HAProxy's own
//! rules, not those of `X509_check_host()`.
//! C: ssl_sock.c: ssl_sock_srv_hostcheck(), and the names
//! ssl_sock_srv_verifycbk() takes from the certificate.

use crate::x509::der::{self, Der, DerError, context};
use crate::x509::{Attribute, Certificate};

const COMMON_NAME: &[u8] = &[0x55, 4, 3];
const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 17];
/// `dNSName` among the choices of a `GeneralName`.
const DNS_NAME: u8 = 0x82;

/// `ssl_sock_srv_hostcheck()`: `pattern` of a certificate against
/// `hostname`, without regard to case. One `*` may stand in the leftmost
/// label of a pattern (RFC 6125, 6.4.3).
pub fn matches(pattern: &[u8], hostname: &[u8]) -> bool {
    if pattern.eq_ignore_ascii_case(hostname) {
        return true;
    }
    let Some(label) = pattern.iter().position(|&c| c == b'.') else {
        return false;
    };
    let mut wildcards = pattern[..label]
        .iter()
        .enumerate()
        .filter(|(_, c)| **c == b'*');
    let (Some((wildcard, _)), None) = (wildcards.next(), wildcards.next()) else {
        return false;
    };
    let Some(first) = hostname.iter().position(|&c| c == b'.') else {
        return false;
    };
    if !pattern[label..].eq_ignore_ascii_case(&hostname[first..]) {
        return false;
    }
    // The label has to be long enough for what is around the wildcard.
    if first + 1 < label {
        return false;
    }
    let suffix = &pattern[wildcard + 1..label];
    let start = first - suffix.len();
    hostname[..wildcard].eq_ignore_ascii_case(&pattern[..wildcard])
        && hostname[start..first].eq_ignore_ascii_case(suffix)
}

/// `ASN1_STRING_to_UTF8()` of a string, and nothing where it has a NUL, which
/// would end it early.
fn text(tag: u8, value: &[u8]) -> Option<Vec<u8>> {
    // The types it converts.
    if !matches!(tag, 0x0c | 0x12..=0x14 | 0x16..=0x18 | 0x1a | 0x1c | 0x1e) {
        return None;
    }
    let text = Attribute {
        oid: Vec::new(),
        tag,
        value: value.to_vec(),
        set: 0,
    }
    .utf8()?;
    (std::str::from_utf8(&text).is_ok() && !text.contains(&0)).then_some(text)
}

/// The values of the `subjectAltName` extensions.
fn alternative_names(certificate: &[u8]) -> Result<Vec<&[u8]>, DerError> {
    let mut tbs = Der::new(certificate)
        .enter(der::SEQUENCE)?
        .enter(der::SEQUENCE)?;
    tbs.optional(context(0))?;
    // Serial, signature algorithm, issuer, validity, subject, key.
    for _ in 0..6 {
        tbs.any()?;
    }
    for tag in [0x81, 0x82] {
        tbs.optional(tag)?;
    }
    let Some(wrapper) = tbs.optional(context(3))? else {
        return Ok(Vec::new());
    };
    let mut list = Der::new(wrapper.content).enter(der::SEQUENCE)?;
    let mut found = Vec::new();
    while !list.is_empty() {
        let mut extension = list.enter(der::SEQUENCE)?;
        let oid = extension.expect(der::OID)?.content;
        extension.optional(der::BOOLEAN)?;
        let value = extension.expect(der::OCTET_STRING)?.content;
        if oid == SUBJECT_ALT_NAME {
            found.push(value);
        }
    }
    Ok(found)
}

/// Whether the one extension names `hostname`. An unreadable one names
/// nothing.
fn named(extension: &[u8], hostname: &[u8]) -> Result<bool, DerError> {
    let mut whole = Der::new(extension);
    let mut names = whole.enter(der::SEQUENCE)?;
    whole.end()?;
    let mut found = false;
    while !names.is_empty() {
        let name = names.any()?;
        // All of them have to be readable.
        crate::server::names::parse(name)?;
        if name.tag == DNS_NAME {
            found |= text(0x16, name.content).is_some_and(|n| matches(&n, hostname));
        }
    }
    Ok(found)
}

/// Whether `certificate` is for `hostname`: by the DNS names among its
/// alternative names, and by its common names only when it has no
/// `subjectAltName` at all.
pub fn is_for(certificate: &Certificate, hostname: &[u8]) -> bool {
    let Ok(extensions) = alternative_names(&certificate.der) else {
        return false;
    };
    match extensions.as_slice() {
        [] => certificate
            .subject
            .attributes
            .iter()
            .filter(|a| a.oid == COMMON_NAME)
            .any(|a| text(a.tag, &a.value).is_some_and(|n| matches(&n, hostname))),
        [extension] => named(extension, hostname).unwrap_or(false),
        // OpenSSL gives none of two, and no common name either.
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::matches;

    #[test]
    fn wildcards() {
        for (pattern, hostname, expected) in [
            ("a.example.com", "A.EXAMPLE.COM", true),
            ("*.example.com", "a.example.com", true),
            ("*.example.com", "a.b.example.com", false),
            ("*.example.com", "example.com", false),
            ("*.example.com", ".example.com", true),
            ("a*.example.com", "a.example.com", true),
            ("a*.example.com", "ab.example.com", true),
            ("a*.example.com", "ba.example.com", false),
            ("*a.example.com", "ba.example.com", true),
            ("a*b.example.com", "ab.example.com", true),
            ("a*b.example.com", "axxb.example.com", true),
            ("ab*ba.example.com", "aba.example.com", false),
            ("ab*ba.example.com", "abba.example.com", true),
            ("ab*ba.example.com", "ab.example.com", false),
            ("**.example.com", "a.example.com", false),
            ("a.*.com", "a.example.com", false),
            ("*", "example", false),
            ("*", "*", true),
            ("example.*", "example.com", false),
            ("*.com", "example.com", true),
            ("*.0.0.1", "127.0.0.1", true),
            ("*.example.com", "a.example.com.", false),
            ("xn--*.example.com", "xn--a.example.com", true),
            ("", "", true),
            ("a.b", "a.c", false),
        ] {
            assert_eq!(
                matches(pattern.as_bytes(), hostname.as_bytes()),
                expected,
                "{pattern} {hostname}"
            );
        }
    }
}
