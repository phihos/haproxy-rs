//! The parts of a certificate which OpenSSL decodes only when a fetch asks,
//! written as it writes them: the names of algorithms, the alternative names
//! and the policies. A certificate is a stranger's bytes, so nothing is shown
//! of an extension OpenSSL would not decode.
//! C: ssl_sample.c: smp_fetch_ssl_x_san(), smp_fetch_ssl_c_policies()
//! C (OpenSSL): v3_san.c: GENERAL_NAME_print(), v3_cpols.c, v3_lib.c

use super::der::{self, Der, Value, context};
use super::format::dn_spaced;
use super::objects::{CIPHERS, OBJECTS};
use super::{Certificate, parse_name};

/// The short and long name of the object with this content, `OBJ_obj2nid()`.
pub(crate) fn object(content: &[u8]) -> Option<(&'static str, &'static str)> {
    let at = OBJECTS.binary_search_by(|o| o.0.cmp(content)).ok()?;
    Some((OBJECTS[at].1, OBJECTS[at].2))
}

/// The name of a suite of any version, offered or not (`SSL_CIPHER_find()`).
pub fn cipher_name(id: u16) -> Option<&'static str> {
    let at = CIPHERS.binary_search_by_key(&id, |c| c.0).ok()?;
    Some(CIPHERS[at].1)
}

/// The fields of the signed part of a certificate, from the one after the
/// serial number.
fn body(certificate: &Certificate) -> Option<Der<'_>> {
    let mut whole = Der::new(&certificate.der).enter(der::SEQUENCE).ok()?;
    let mut tbs = whole.enter(der::SEQUENCE).ok()?;
    tbs.optional(context(0)).ok()?;
    tbs.expect(der::INTEGER).ok()?;
    Some(tbs)
}

/// The short name of an `AlgorithmIdentifier`, `OBJ_nid2sn()`.
fn algorithm_name(identifier: &mut Der) -> Option<&'static str> {
    let oid = identifier.expect(der::OID).ok()?.content;
    Some(object(oid).map_or("UNDEF", |(short, _)| short))
}

/// `ssl_c_sig_alg`: of the algorithm named in the signed part.
pub fn signature_algorithm_name(certificate: &Certificate) -> Option<&'static str> {
    algorithm_name(&mut body(certificate)?.enter(der::SEQUENCE).ok()?)
}

/// `ssl_c_key_alg`: of the algorithm of the public key.
pub fn key_algorithm_name(certificate: &Certificate) -> Option<&'static str> {
    let mut tbs = body(certificate)?;
    // Signature, issuer, validity and subject.
    for _ in 0..4 {
        tbs.expect(der::SEQUENCE).ok()?;
    }
    let mut key = tbs.enter(der::SEQUENCE).ok()?;
    algorithm_name(&mut key.enter(der::SEQUENCE).ok()?)
}

/// The value of the extension `oid`, if there is exactly one.
fn extension<'a>(certificate: &'a Certificate, oid: &[u8]) -> Option<&'a [u8]> {
    let mut tbs = body(certificate)?;
    while !tbs.is_empty() {
        let field = tbs.any().ok()?;
        if field.tag != context(3) {
            continue;
        }
        let mut list = Der::new(field.content).enter(der::SEQUENCE).ok()?;
        let mut found = None;
        while !list.is_empty() {
            let mut entry = list.enter(der::SEQUENCE).ok()?;
            let name = entry.expect(der::OID).ok()?.content;
            entry.optional(der::BOOLEAN).ok()?;
            let value = entry.expect(der::OCTET_STRING).ok()?.content;
            if name == oid && found.replace(value).is_some() {
                return None;
            }
        }
        return found;
    }
    None
}

const IA5_STRING: u8 = 0x16;

/// `ASN1_STRING_print()`: what is not plain ASCII becomes a dot.
fn print_string(out: &mut Vec<u8>, text: &[u8]) {
    out.extend(text.iter().map(|&b| match b {
        b'\n' | b'\r' | b' '..=b'~' => b,
        _ => b'.',
    }));
}

/// An OID as `i2a_ASN1_OBJECT()` writes it: the long name, else the numbers.
pub(crate) fn print_object(out: &mut Vec<u8>, content: &[u8]) {
    match object(content) {
        Some((_, long)) => out.extend_from_slice(long.as_bytes()),
        None => out.extend_from_slice(der::oid_text(content).as_bytes()),
    }
}

/// Whether the content of an OBJECT IDENTIFIER is one (`ossl_c2i_ASN1_OBJECT`).
fn valid_oid(content: &[u8]) -> bool {
    content.last().is_some_and(|&b| b & 0x80 == 0)
        && !content
            .iter()
            .enumerate()
            .any(|(i, &b)| b == 0x80 && (i == 0 || content[i - 1] & 0x80 == 0))
}

fn oid<'a>(from: &mut Der<'a>) -> Option<&'a [u8]> {
    let content = from.expect(der::OID).ok()?.content;
    valid_oid(content).then_some(content)
}

/// Whether a value of any type decodes (`d2i_ASN1_TYPE()`).
fn decodes(value: Value) -> Option<()> {
    if value.tag & 0x20 == 0 {
        der::primitive(value).ok()?;
    }
    Some(())
}

/// `otherName`, of which a few kinds are shown.
fn print_other_name(out: &mut Vec<u8>, content: &[u8]) -> Option<()> {
    let mut fields = Der::new(content);
    let kind = oid(&mut fields)?;
    let wrapper = fields.expect(context(0)).ok()?;
    fields.end().ok()?;
    let mut inner = Der::new(wrapper.content);
    let value = inner.field().ok()?;
    inner.end_explicit().ok()?;
    decodes(value)?;
    let name = object(kind).map(|(short, _)| short);
    let (label, tag) = match name {
        Some("id-on-SmtpUTF8Mailbox") => (Some("SmtpUTF8Mailbox"), der::UTF8_STRING),
        Some("id-on-xmppAddr") => (Some("XmppAddr"), der::UTF8_STRING),
        Some("id-on-dnsSRV") => (Some("SRVName"), IA5_STRING),
        Some("msUPN") => (Some("UPN"), der::UTF8_STRING),
        Some("id-on-NAIRealm") => (Some("NAIRealm"), der::UTF8_STRING),
        _ => (None, der::UTF8_STRING),
    };
    out.extend_from_slice(b"othername:");
    match label.filter(|_| value.tag == tag) {
        Some(label) => {
            out.extend_from_slice(label.as_bytes());
            out.push(b':');
            // `%.*s` stops at a NUL.
            let text = value.content.split(|&b| b == 0).next().unwrap_or_default();
            out.extend_from_slice(text);
        }
        None => out.extend_from_slice(b"<unsupported>"),
    }
    Some(())
}

/// One `GeneralName`; `None` if it does not decode.
pub(crate) fn print_general_name(out: &mut Vec<u8>, name: Value) -> Option<()> {
    let constructed = name.tag & 0x20 != 0;
    if name.tag & 0xc0 != 0x80 {
        return None;
    }
    match name.tag & 0x1f {
        0 if constructed => return print_other_name(out, name.content),
        kind @ (1 | 2 | 6) => {
            let label: &[u8] = match kind {
                1 => b"email:",
                2 => b"DNS:",
                _ => b"URI:",
            };
            out.extend_from_slice(label);
            print_string(out, &der::string(name, 5).ok()?);
        }
        3 if constructed => out.extend_from_slice(b"X400Name:<unsupported>"),
        4 if constructed => {
            let mut inner = Der::new(name.content);
            let encoded = inner.expect(der::SEQUENCE).ok()?;
            inner.end_explicit().ok()?;
            let directory = parse_name(encoded.whole)?;
            out.extend_from_slice(b"DirName:");
            dn_spaced(out, &directory);
        }
        5 if constructed => {
            let mut fields = Der::new(name.content);
            fields.optional(context(0)).ok()?;
            fields.expect(context(1)).ok()?;
            fields.end().ok()?;
            out.extend_from_slice(b"EdiPartyName:<unsupported>");
        }
        7 => {
            let address = der::string(name, 5).ok()?;
            out.extend_from_slice(b"IP Address:");
            let text = match address[..] {
                [a, b, c, d] => format!("{a}.{b}.{c}.{d}"),
                _ if address.len() == 16 => address
                    .chunks_exact(2)
                    .map(|p| format!("{:X}", u16::from_be_bytes([p[0], p[1]])))
                    .collect::<Vec<_>>()
                    .join(":"),
                _ => format!("<invalid length={}>", address.len()),
            };
            out.extend_from_slice(text.as_bytes());
        }
        8 if !constructed && valid_oid(name.content) => {
            out.extend_from_slice(b"Registered ID:");
            print_object(out, name.content);
        }
        _ => return None,
    }
    Some(())
}

/// `ssl_c_san`: `DNS:a, IP Address:1.2.3.4`, at most `limit` bytes of it.
pub fn subject_alt_names(certificate: &Certificate, limit: usize) -> Option<Vec<u8>> {
    let value = extension(certificate, &[0x55, 0x1d, 0x11])?;
    let mut names = Der::new(value).enter(der::SEQUENCE).ok()?;
    let mut out = Vec::new();
    let mut first = true;
    while !names.is_empty() {
        if !first {
            out.extend_from_slice(b", ");
        }
        first = false;
        print_general_name(&mut out, names.any().ok()?)?;
    }
    out.truncate(limit);
    (!out.is_empty()).then_some(out)
}

/// `DisplayText`: IA5, visible, BMP or UTF-8.
fn display_text(value: Value) -> Option<()> {
    let tag = value.tag & !0x20;
    let fits = match tag {
        0x0c | 0x16 | 0x1a => true,
        0x1e => value.content.len().is_multiple_of(2),
        _ => false,
    };
    fits.then_some(())
}

/// The qualifiers of one policy, which must decode for any to be shown.
fn qualifiers(mut list: Der) -> Option<()> {
    while !list.is_empty() {
        let mut qualifier = list.enter(der::SEQUENCE).ok()?;
        let kind = oid(&mut qualifier)?;
        let value = qualifier.field().ok()?;
        qualifier.end().ok()?;
        decodes(value)?;
        match object(kind).map(|(short, _)| short) {
            Some("id-qt-cps") => {
                (value.tag & !0x20 == IA5_STRING).then_some(())?;
                der::string(value, 5).ok()?;
            }
            Some("id-qt-unotice") => {
                (value.tag == der::SEQUENCE).then_some(())?;
                let mut notice = Der::new(value.content);
                if notice.peek() == Some(der::SEQUENCE) {
                    let mut reference = notice.enter(der::SEQUENCE).ok()?;
                    display_text(reference.field().ok()?)?;
                    let mut numbers = reference.enter(der::SEQUENCE).ok()?;
                    while !numbers.is_empty() {
                        numbers.expect(der::INTEGER).ok()?;
                    }
                    reference.end().ok()?;
                }
                if !notice.is_empty() {
                    display_text(notice.field().ok()?)?;
                }
                notice.end().ok()?;
            }
            _ => {}
        }
    }
    Some(())
}

/// `ssl_c_policies`: the policy numbers, or with `wanted` that one if it is
/// among them.
pub fn policies(certificate: &Certificate, wanted: &[u8], limit: usize) -> Option<Vec<u8>> {
    let value = extension(certificate, &[0x55, 0x1d, 0x20])?;
    let mut list = Der::new(value).enter(der::SEQUENCE).ok()?;
    let mut found = Vec::new();
    while !list.is_empty() {
        let mut policy = list.enter(der::SEQUENCE).ok()?;
        let id = oid(&mut policy)?;
        if !policy.is_empty() {
            qualifiers(policy.enter(der::SEQUENCE).ok()?)?;
        }
        policy.end().ok()?;
        found.push(id);
    }
    let mut out = String::new();
    for text in found.into_iter().map(der::oid_text) {
        // `char oid_str[128]`
        if text.is_empty() || text.len() >= 128 {
            continue;
        }
        if !wanted.is_empty() {
            if text.as_bytes() == wanted {
                out = text;
                break;
            }
            continue;
        }
        if !out.is_empty() {
            out.push_str(", ");
        }
        out.push_str(&text);
    }
    let mut out = out.into_bytes();
    out.truncate(limit);
    (!out.is_empty()).then_some(out)
}
