//! Names as OpenSSL compares them: without regard to case, surplus spaces or
//! the string type they are written in.
//! C (OpenSSL 3.5): x_name.c: x509_name_canon(), asn1_string_canon()

use crate::x509::{Attribute, Name};

const T61_STRING: u8 = 0x14;
/// The string types whose text is compared: UTF-8, BMP, universal,
/// printable, T.61, IA5 and visible strings.
const TEXT: [u8; 7] = [0x0c, 0x1e, 0x1c, 0x13, T61_STRING, 0x16, 0x1a];

/// `OPENSSL` white space.
fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t'..=b'\r')
}

/// The characters of a string value as UTF-8, `ASN1_STRING_to_UTF8()`.
pub fn utf8(tag: u8, value: &[u8]) -> Option<Vec<u8>> {
    Attribute {
        oid: Vec::new(),
        tag,
        value: value.to_vec(),
        set: 0,
    }
    .utf8()
}

/// Trimmed, spaces collapsed, ASCII in lower case.
fn folded(text: &[u8]) -> Vec<u8> {
    let text = text.trim_ascii_start();
    let mut out: Vec<u8> = Vec::with_capacity(text.len());
    for &c in text {
        if !is_space(c) {
            out.push(c.to_ascii_lowercase());
        } else if out.last() != Some(&b' ') {
            out.push(b' ');
        }
    }
    while out.last() == Some(&b' ') {
        out.pop();
    }
    out
}

/// One value of DER, with its tag.
fn value(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let length = content.len();
    if length < 128 {
        out.push(length as u8);
    } else {
        let bytes = length.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

/// One attribute in its canonical form.
pub fn attribute(oid: &[u8], tag: u8, content: &[u8]) -> Vec<u8> {
    let text = TEXT
        .contains(&tag)
        .then(|| utf8(tag, content))
        .flatten()
        .map(|t| value(0x0c, &folded(&t)));
    let content = text.unwrap_or_else(|| value(tag, content));
    value(0x30, &[value(0x06, oid), content].concat())
}

/// One relative name from its attributes, which are a set.
pub fn relative(mut attributes: Vec<Vec<u8>>) -> Vec<u8> {
    attributes.sort();
    value(0x31, &attributes.concat())
}

/// The canonical encoding: one set after the other, so that a name below
/// another one starts with it.
pub fn canonical(name: &Name) -> Vec<u8> {
    name.attributes
        .chunk_by(|a, b| a.set == b.set)
        .flat_map(|set| {
            relative(
                set.iter()
                    .map(|a| attribute(&a.oid, a.tag, &a.value))
                    .collect(),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_compare_by_their_text() {
        let oid = [0x55, 4, 3];
        let printable = attribute(&oid, 0x13, b"  Some  Name ");
        assert_eq!(printable, attribute(&oid, 0x0c, b"some name"));
        assert_eq!(
            printable,
            attribute(&oid, 0x1e, b"\0S\0O\0M\0E\0 \0n\0a\0m\0e")
        );
        assert_ne!(printable, attribute(&oid, 0x0c, b"somename"));
    }
}
