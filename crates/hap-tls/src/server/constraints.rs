//! Name constraints: what a CA permits the certificates below it to be
//! called.
//! C (OpenSSL 3.5): v3_ncons.c; http_lib.c: OSSL_parse_url()

use super::info::Info;
use super::name;
use super::names::{self, GeneralName};
use crate::x509::der::{self, Der, DerError, context};

pub const PERMITTED_VIOLATION: u32 = 47;
pub const EXCLUDED_VIOLATION: u32 = 48;
pub const SUBTREE_MINMAX: u32 = 49;
pub const UNSUPPORTED_CONSTRAINT_TYPE: u32 = 51;
pub const UNSUPPORTED_NAME_SYNTAX: u32 = 53;
const UNSPECIFIED: u32 = 1;

/// `NAME_CHECK_MAX`
const MOST: usize = 1 << 20;
/// `id-on-SmtpUTF8Mailbox`
const SMTP_UTF8: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 8, 9];
const EMAIL_ADDRESS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 1];
const COMMON_NAME: &[u8] = &[0x55, 4, 3];
const IA5_STRING: u8 = 0x16;
const UTF8_STRING: u8 = 0x0c;

#[derive(Clone, Debug)]
struct Subtree {
    base: GeneralName,
    /// A minimum other than 0, or a maximum.
    bounded: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Constraints {
    permitted: Vec<Subtree>,
    excluded: Vec<Subtree>,
}

fn subtrees(content: &[u8]) -> Result<Vec<Subtree>, DerError> {
    let mut list = Der::new(content);
    let mut out = Vec::new();
    while !list.is_empty() {
        let mut fields = list.enter(der::SEQUENCE)?;
        let base = names::parse(fields.any()?)?;
        let minimum = fields.optional(0x80)?;
        let maximum = fields.optional(0x81)?;
        fields.end()?;
        let bounded = maximum.is_some() || minimum.is_some_and(|v| v.content != [0]);
        out.push(Subtree { base, bounded });
    }
    Ok(out)
}

impl Constraints {
    /// The content of `NameConstraints`.
    pub fn parse(content: &[u8]) -> Result<Constraints, DerError> {
        let mut fields = Der::new(content);
        let mut out = Constraints::default();
        if let Some(permitted) = fields.optional(context(0))? {
            out.permitted = subtrees(permitted.content)?;
        }
        if let Some(excluded) = fields.optional(context(1))? {
            out.excluded = subtrees(excluded.content)?;
        }
        fields.end()?;
        Ok(out)
    }

    /// `nc_match()`
    fn matches(&self, name: &GeneralName) -> Result<(), u32> {
        let kind = if name.kind == names::OTHER_NAME && name.type_id == SMTP_UTF8 {
            names::EMAIL
        } else {
            name.kind
        };
        let same = |s: &&Subtree| {
            s.base.kind == kind && (kind != names::OTHER_NAME || s.base.type_id == name.type_id)
        };
        let check = |s: &Subtree| {
            if s.bounded {
                Err(SUBTREE_MINMAX)
            } else {
                Ok(())
            }
        };
        let (mut any, mut found) = (false, false);
        for subtree in self.permitted.iter().filter(same) {
            check(subtree)?;
            any = true;
            if found {
                continue;
            }
            match single(name, &subtree.base) {
                Ok(()) => found = true,
                Err(PERMITTED_VIOLATION) => {}
                Err(other) => return Err(other),
            }
        }
        if any && !found {
            return Err(PERMITTED_VIOLATION);
        }
        for subtree in self.excluded.iter().filter(same) {
            check(subtree)?;
            match single(name, &subtree.base) {
                Ok(()) => return Err(EXCLUDED_VIOLATION),
                Err(PERMITTED_VIOLATION) => {}
                Err(other) => return Err(other),
            }
        }
        Ok(())
    }

    /// `NAME_CONSTRAINTS_check()`
    pub fn check(&self, certificate: &Info) -> Result<(), u32> {
        let subject = &certificate.certificate.subject.attributes;
        let names = subject.len() + certificate.alt_names.len();
        let constraints = self.permitted.len() + self.excluded.len();
        if names > 0 && constraints > MOST / names {
            return Err(UNSPECIFIED);
        }
        if !subject.is_empty() {
            let general = |kind, value| GeneralName {
                kind,
                value,
                type_id: Vec::new(),
            };
            self.matches(&general(names::DIRECTORY, certificate.subject.clone()))?;
            for attribute in subject.iter().filter(|a| a.oid == EMAIL_ADDRESS) {
                if attribute.tag != IA5_STRING {
                    return Err(UNSUPPORTED_NAME_SYNTAX);
                }
                self.matches(&general(names::EMAIL, attribute.value.clone()))?;
            }
        }
        certificate
            .alt_names
            .iter()
            .try_for_each(|n| self.matches(n))
    }

    /// `NAME_CONSTRAINTS_check_CN()`: the common names which look like host
    /// names.
    pub fn check_common_names(&self, certificate: &Info) -> Result<(), u32> {
        let subject = &certificate.certificate.subject.attributes;
        for attribute in subject.iter().filter(|a| a.oid == COMMON_NAME) {
            let mut text = name::utf8(attribute.tag, &attribute.value).ok_or(UNSPECIFIED)?;
            while text.last() == Some(&0) {
                text.pop();
            }
            if text.contains(&0) {
                return Err(UNSUPPORTED_NAME_SYNTAX);
            }
            if looks_like_host(&text) {
                self.matches(&GeneralName {
                    kind: names::DNS,
                    value: text,
                    type_id: Vec::new(),
                })?;
            }
        }
        Ok(())
    }
}

/// `cn2dnsid()`: two labels or more of letters, digits, `_` and inner `-`.
fn looks_like_host(text: &[u8]) -> bool {
    let mut dotted = false;
    for (at, &c) in text.iter().enumerate() {
        if c.is_ascii_alphanumeric() || c == b'_' {
            continue;
        }
        let inner = at > 0 && at + 1 < text.len();
        if inner && c == b'-' {
            continue;
        }
        if inner
            && c == b'.'
            && text[at + 1] != b'.'
            && text[at - 1] != b'-'
            && text[at + 1] != b'-'
        {
            dotted = true;
            continue;
        }
        return false;
    }
    dotted
}

fn permitted(good: bool) -> Result<(), u32> {
    if good {
        Ok(())
    } else {
        Err(PERMITTED_VIOLATION)
    }
}

/// The end of `name` as long as `end`, if it is longer.
fn tail<'a>(name: &'a [u8], end: &[u8]) -> Option<&'a [u8]> {
    (name.len() > end.len()).then(|| &name[name.len() - end.len()..])
}

/// `nc_match_single()`
fn single(name: &GeneralName, base: &GeneralName) -> Result<(), u32> {
    let (value, base_value) = (name.value.as_slice(), base.value.as_slice());
    match name.kind {
        names::DIRECTORY => permitted(value.starts_with(base_value)),
        names::DNS => dns(value, base_value),
        names::EMAIL => email(value, base_value),
        names::URI => uri(value, base_value),
        names::ADDRESS => address(value, base_value),
        names::OTHER_NAME if name.type_id == SMTP_UTF8 => eai(value, base_value),
        _ => Err(UNSUPPORTED_CONSTRAINT_TYPE),
    }
}

fn dns(name: &[u8], base: &[u8]) -> Result<(), u32> {
    if base.is_empty() {
        return Ok(());
    }
    if name.len() < base.len() {
        return Err(PERMITTED_VIOLATION);
    }
    let at = name.len() - base.len();
    // Labels may only be added whole.
    if at > 0 && base[0] != b'.' && name[at - 1] != b'.' {
        return Err(PERMITTED_VIOLATION);
    }
    permitted(name[at..].eq_ignore_ascii_case(base))
}

fn email(name: &[u8], base: &[u8]) -> Result<(), u32> {
    let at = |text: &[u8]| text.iter().rposition(|&c| c == b'@');
    let Some(name_at) = at(name) else {
        return Err(UNSUPPORTED_NAME_SYNTAX);
    };
    let base_at = at(base);
    if base_at.is_none() && base.first() == Some(&b'.') {
        return permitted(tail(name, base).is_some_and(|t| t.eq_ignore_ascii_case(base)));
    }
    let mut host = base;
    if let Some(base_at) = base_at {
        if base_at != 0 {
            if base_at != name_at {
                return Err(PERMITTED_VIOLATION);
            }
            let (local, own) = (&base[..base_at], &name[..name_at]);
            if local.contains(&0) || own.contains(&0) {
                return Err(UNSUPPORTED_NAME_SYNTAX);
            }
            permitted(local == own)?;
        }
        host = &base[base_at + 1..];
    }
    permitted(name[name_at + 1..].eq_ignore_ascii_case(host))
}

/// The delta of Punycode's variable-length integers for the next character.
fn adapt(delta: u32, points: u32, first: bool) -> u32 {
    let mut delta = if first { delta / 700 } else { delta / 2 };
    delta += delta / points;
    let mut k = 0;
    while delta > 35 * 26 / 2 {
        delta /= 35;
        k += 36;
    }
    k + 36 * delta / (delta + 38)
}

/// `ossl_punycode_decode()` of at most `most` characters.
fn punycode(input: &[u8], most: usize) -> Option<Vec<u32>> {
    let basic = input.iter().rposition(|&c| c == b'-').unwrap_or(0);
    if basic > most || !input[..basic].is_ascii() {
        return None;
    }
    let mut out: Vec<u32> = input[..basic].iter().map(|&c| c.into()).collect();
    let mut rest = input[basic + usize::from(basic > 0)..].iter().peekable();
    let (mut n, mut i, mut bias) = (0x80_u32, 0_u32, 72_u32);
    while rest.peek().is_some() {
        let (old, mut weight, mut k) = (i, 1_u32, 36_u32);
        loop {
            let digit = match *rest.next()? {
                c @ b'A'..=b'Z' => c - b'A',
                c @ b'a'..=b'z' => c - b'a',
                c @ b'0'..=b'9' => c - b'0' + 26,
                _ => return None,
            };
            let digit = u32::from(digit);
            i = i.checked_add(digit.checked_mul(weight)?)?;
            let threshold = k.saturating_sub(bias).clamp(1, 26);
            if digit < threshold {
                break;
            }
            weight = weight.checked_mul(36 - threshold)?;
            k = k.checked_add(36)?;
        }
        let points = u32::try_from(out.len()).ok()? + 1;
        bias = adapt(i - old, points, old == 0);
        n = n.checked_add(i / points)?;
        i %= points;
        if out.len() >= most {
            return None;
        }
        out.insert(i as usize, n);
        i += 1;
    }
    Some(out)
}

/// `ossl_a2ulabel()` into a buffer of `size` bytes with its NUL: the labels
/// that begin with `xn--` are decoded, the others stay.
fn u_labels(name: &[u8], size: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for (number, label) in name.split(|&c| c == b'.').enumerate() {
        if number > 0 {
            out.push(b'.');
        }
        match label.strip_prefix(b"xn--") {
            None => out.extend_from_slice(label),
            Some(encoded) => {
                for code in punycode(encoded, 512)? {
                    let mut bytes = [0; 4];
                    match char::from_u32(code) {
                        Some(c) => out.extend_from_slice(c.encode_utf8(&mut bytes).as_bytes()),
                        // A surrogate is written out like any other.
                        None if code <= 0xffff => {
                            out.push(0xe0 | (code >> 12) as u8);
                            out.push(0x80 | ((code >> 6) & 0x3f) as u8);
                            out.push(0x80 | (code & 0x3f) as u8);
                        }
                        None => return None,
                    }
                }
            }
        }
        if out.len() >= size {
            return None;
        }
    }
    Some(out)
}

/// An internationalized address. The domain of the constraint is converted
/// from its A-labels.
fn eai(value: &[u8], base: &[u8]) -> Result<(), u32> {
    if base.contains(&0) {
        return Err(UNSUPPORTED_NAME_SYNTAX);
    }
    let mut value = Der::new(value);
    let Ok(text) = value.expect(UTF8_STRING) else {
        return Err(UNSUPPORTED_NAME_SYNTAX);
    };
    let text = text.content;
    let Some(at) = text.iter().rposition(|&c| c == b'@') else {
        return Err(UNSUPPORTED_NAME_SYNTAX);
    };
    if base.first() == Some(&b'.') {
        // What OpenSSL looks for at the end of such an address.
        let mut domain = b".".to_vec();
        domain.extend(u_labels(base, 255).ok_or(UNSPECIFIED)?);
        return permitted(tail(text, &domain).is_some_and(|t| t.eq_ignore_ascii_case(&domain)));
    }
    let domain = u_labels(base, 256).ok_or(UNSPECIFIED)?;
    permitted(text[at + 1..].eq_ignore_ascii_case(&domain))
}

/// The host of a URI with a scheme.
fn host(uri: &[u8]) -> Option<&[u8]> {
    // A C string.
    let uri = uri.split(|&c| c == 0).next()?;
    let scheme = uri
        .iter()
        .position(|&c| !(c.is_ascii_alphanumeric() || b"+-.".contains(&c)))?;
    if !uri.first()?.is_ascii_alphabetic() {
        return None;
    }
    let rest = uri[scheme..].strip_prefix(b"://")?;
    let end = rest
        .iter()
        .position(|&c| b"/?#".contains(&c))
        .unwrap_or(rest.len());
    let from = rest[..end]
        .iter()
        .position(|&c| c == b'@')
        .map_or(0, |at| at + 1);
    let rest = &rest[from..];
    let length = if rest.first() == Some(&b'[') {
        rest[..end - from].iter().position(|&c| c == b']')? + 1
    } else {
        rest.iter()
            .position(|&c| b":/?#".contains(&c))
            .unwrap_or(rest.len())
    };
    let (host, mut after) = rest.split_at(length);
    if let Some(port) = after.strip_prefix(b":") {
        let digits = port.iter().take_while(|c| c.is_ascii_digit()).count();
        let number = std::str::from_utf8(&port[..digits]).ok()?;
        number.parse::<u16>().ok()?;
        after = &port[digits..];
    }
    after
        .first()
        .is_none_or(|c| b"/?#".contains(c))
        .then_some(host)
}

fn uri(name: &[u8], base: &[u8]) -> Result<(), u32> {
    let Some(host) = host(name) else {
        return Err(UNSUPPORTED_NAME_SYNTAX);
    };
    if base.first() == Some(&b'.') {
        return permitted(tail(host, base).is_some_and(|t| t.eq_ignore_ascii_case(base)));
    }
    permitted(host.eq_ignore_ascii_case(base))
}

fn address(name: &[u8], base: &[u8]) -> Result<(), u32> {
    if !matches!(name.len(), 4 | 16) || !matches!(base.len(), 8 | 32) {
        return Err(UNSUPPORTED_NAME_SYNTAX);
    }
    if name.len() * 2 != base.len() {
        return Err(PERMITTED_VIOLATION);
    }
    let (network, mask) = base.split_at(name.len());
    permitted(
        name.iter()
            .zip(network)
            .zip(mask)
            .all(|((a, b), m)| a & m == b & m),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_forms_of_names() {
        assert_eq!(dns(b"a.Example.com", b"example.com"), Ok(()));
        assert_eq!(dns(b"example.com", b"example.com"), Ok(()));
        assert_eq!(dns(b"badexample.com", b"example.com"), Err(47));
        assert_eq!(dns(b"example.com", b".example.com"), Err(47));
        assert_eq!(email(b"a@b.example", b"b.example"), Ok(()));
        assert_eq!(email(b"a@b.example", b".example"), Ok(()));
        assert_eq!(email(b"A@b.example", b"a@b.example"), Err(47));
        assert_eq!(email(b"nobody", b"b.example"), Err(53));
        assert_eq!(uri(b"https://u@host.example:8/x", b"host.example"), Ok(()));
        assert_eq!(uri(b"https://host.example:x/", b"host.example"), Err(53));
        assert_eq!(uri(b"host.example", b"host.example"), Err(53));
        assert_eq!(
            address(&[10, 1, 2, 3], &[10, 0, 0, 0, 255, 0, 0, 0]),
            Ok(())
        );
        assert!(looks_like_host(b"a-b.example"));
        assert!(!looks_like_host(b"John Doe"));
        assert!(!looks_like_host(b"localhost"));
    }
}

#[cfg(test)]
mod label_tests {
    use super::*;

    #[test]
    fn a_labels_are_decoded() {
        let decoded = |name: &str| u_labels(name.as_bytes(), 256);
        assert_eq!(
            decoded("xn--bcher-kva.example"),
            Some("bücher.example".into())
        );
        assert_eq!(decoded(".XN--a.b"), Some(".XN--a.b".into()));
        assert_eq!(decoded("xn--!!"), None);
    }
}
