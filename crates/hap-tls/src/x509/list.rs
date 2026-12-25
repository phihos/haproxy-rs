//! A revocation list as `show ssl crl-file` writes it, and what tells two
//! lists of an issuer apart.
//! C: ssl_ckch.c: show_crl_detail()
//! C (OpenSSL): a_int.c: i2a_ASN1_INTEGER()

use super::der::{self, Der, DerError, context};
use super::objects::OBJECTS;
use super::{Name, Time, date_text, dn_oneline, time};

/// `crlNumber`
const CRL_NUMBER: &[u8] = &[0x55, 0x1d, 0x14];
/// The most OpenSSL's `ssl_sock_get_dn_oneline()` may write here.
const DN_LIMIT: usize = 16384;

struct Revoked {
    serial: Vec<u8>,
    date: Time,
}

/// The parts of a list which are shown.
struct List {
    version: u8,
    signature: Vec<u8>,
    issuer: Name,
    last_update: Time,
    next_update: Option<Time>,
    revoked: Vec<Revoked>,
    number: Option<Vec<u8>>,
}

fn parse(list: &[u8]) -> Result<List, DerError> {
    let mut list = Der::new(list).enter(der::SEQUENCE)?;
    let mut tbs = list.enter(der::SEQUENCE)?;
    let version = tbs
        .optional(der::INTEGER)?
        .and_then(|v| v.content.last().copied())
        .unwrap_or(0);
    let mut algorithm = tbs.enter(der::SEQUENCE)?;
    let signature = algorithm.expect(der::OID)?.content.to_vec();
    let issuer = Name::parse(tbs.expect(der::SEQUENCE)?)?;
    let last_update = time(&mut tbs)?;
    let next_update = if matches!(tbs.peek(), Some(der::UTC_TIME | der::GENERALIZED_TIME)) {
        Some(time(&mut tbs)?)
    } else {
        None
    };
    let mut revoked = Vec::new();
    if let Some(entries) = tbs.optional(der::SEQUENCE)? {
        let mut entries = Der::new(entries.content);
        while !entries.is_empty() {
            let mut entry = entries.enter(der::SEQUENCE)?;
            let serial = entry.expect(der::INTEGER)?.content.to_vec();
            let date = time(&mut entry)?;
            revoked.push(Revoked { serial, date });
        }
    }
    let mut number = None;
    if let Some(wrapper) = tbs.optional(context(0))? {
        let mut extensions = Der::new(wrapper.content).enter(der::SEQUENCE)?;
        while !extensions.is_empty() {
            let mut extension = extensions.enter(der::SEQUENCE)?;
            let oid = extension.expect(der::OID)?.content;
            extension.optional(der::BOOLEAN)?;
            let value = extension.expect(der::OCTET_STRING)?.content;
            if oid == CRL_NUMBER {
                let found = Der::new(value).expect(der::INTEGER)?;
                number = Some(found.content.to_vec());
            }
        }
    }
    Ok(List {
        version,
        signature,
        issuer,
        last_update,
        next_update,
        revoked,
        number,
    })
}

/// An `INTEGER` in hexadecimal, `i2a_ASN1_INTEGER()`.
fn integer(out: &mut Vec<u8>, content: &[u8]) {
    let negative = content.first().is_some_and(|&b| b & 0x80 != 0);
    let mut magnitude = content.to_vec();
    if negative {
        out.push(b'-');
        for b in magnitude.iter_mut() {
            *b = !*b;
        }
        for b in magnitude.iter_mut().rev() {
            let (sum, carry) = b.overflowing_add(1);
            *b = sum;
            if !carry {
                break;
            }
        }
    }
    let zeros = magnitude.iter().take_while(|&&b| b == 0).count();
    let digits = &magnitude[zeros..];
    if digits.is_empty() {
        out.extend_from_slice(b"00");
    }
    for (at, byte) in digits.iter().enumerate() {
        if at != 0 && at % 35 == 0 {
            out.extend_from_slice(b"\\\n");
        }
        out.extend_from_slice(format!("{byte:02X}").as_bytes());
    }
}

/// The issuer of a list and its number: all of a list that goes into what a
/// session belongs to (`ssl_ctx_hash_store()`).
pub fn crl_identity(list: &[u8]) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    let list = parse(list).ok()?;
    Some((list.issuer.der, list.number))
}

/// The lines of one list. They stop where C gives up.
pub fn crl_text(out: &mut Vec<u8>, list: &[u8]) {
    let Ok(list) = parse(list) else {
        return;
    };
    let name = OBJECTS
        .binary_search_by(|o| o.0.cmp(&list.signature[..]))
        .ok()
        .map_or("(null)", |at| OBJECTS[at].2);
    out.extend_from_slice(format!("Version {}\n", u32::from(list.version) + 1).as_bytes());
    out.extend_from_slice(format!("Signature Algorithm: {name}\n").as_bytes());
    out.extend_from_slice(b"Issuer: ");
    let Some(issuer) = dn_oneline(&list.issuer, DN_LIMIT) else {
        return;
    };
    out.extend(issuer);
    out.extend_from_slice(b"\nLast Update: ");
    let Some(last) = date_text(&list.last_update) else {
        return;
    };
    out.extend_from_slice(last.as_bytes());
    out.extend_from_slice(b"\nNext Update: ");
    let Some(next) = list.next_update.as_ref().and_then(date_text) else {
        return;
    };
    out.extend_from_slice(next.as_bytes());
    out.push(b'\n');
    if list.revoked.is_empty() {
        out.extend_from_slice(b"No Revoked Certificates.\n");
    } else {
        out.extend_from_slice(b"Revoked Certificates:\n");
    }
    for entry in &list.revoked {
        let mut text = b"    Serial Number: ".to_vec();
        integer(&mut text, &entry.serial);
        text.extend_from_slice(b"\n        Revocation Date: ");
        let Some(date) = date_text(&entry.date) else {
            return;
        };
        text.extend_from_slice(date.as_bytes());
        text.push(b'\n');
        out.extend(text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_are_hexadecimal_in_lines_of_35_bytes() {
        let text = |content: &[u8]| {
            let mut out = Vec::new();
            integer(&mut out, content);
            String::from_utf8(out).expect("text")
        };
        assert_eq!(text(&[0x10, 0x07]), "1007");
        assert_eq!(text(&[0]), "00");
        assert_eq!(text(&[0, 0x80]), "80");
        assert_eq!(text(&[0xff]), "-01");
        assert_eq!(text(&[1; 36]), format!("{}\\\n01", "01".repeat(35)));
    }
}
