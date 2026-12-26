//! A certificate, its extensions and a signature in words, as far as a
//! response has them.
//! C (OpenSSL): t_x509.c: X509_print_ex(), X509_signature_print(), v3_prn.c,
//! the printers of the extensions and of the public keys, PEM_write_bio_X509()

use super::print::hex_string;
use super::response::Extension;
use crate::x509::der::{self, Der, Value};
use crate::x509::{self, Name, Time};

/// The content of an OBJECT IDENTIFIER as `i2a_ASN1_OBJECT()` writes it.
pub(super) fn object_name(out: &mut Vec<u8>, content: &[u8]) {
    x509::print_object(out, content);
}

fn spaces(out: &mut Vec<u8>, count: usize) {
    out.resize(out.len() + count, b' ');
}

fn line(out: &mut Vec<u8>, indent: usize, text: &str) {
    spaces(out, indent);
    out.extend_from_slice(text.as_bytes());
    out.push(b'\n');
}

/// `ASN1_STRING_print()`
fn string(out: &mut Vec<u8>, text: &[u8]) {
    out.extend(text.iter().map(|&b| match b {
        b'\n' | b'\r' | b' '..=b'~' => b,
        _ => b'.',
    }));
}

/// What a C string shows of `bytes`.
fn until_nul(bytes: &[u8]) -> &[u8] {
    bytes.split(|&b| b == 0).next().unwrap_or_default()
}

/// Bytes in hexadecimal with colons, `OPENSSL_buf2hexstr()`.
fn colons(bytes: &[u8]) -> String {
    let each: Vec<String> = bytes.iter().map(|b| format!("{b:02X}")).collect();
    each.join(":")
}

/// `X509_signature_dump()`
fn dump(out: &mut Vec<u8>, bytes: &[u8], indent: usize) {
    for (at, byte) in bytes.iter().enumerate() {
        if at % 18 == 0 {
            if at > 0 {
                out.push(b'\n');
            }
            spaces(out, indent);
        }
        let colon = if at + 1 == bytes.len() { "" } else { ":" };
        out.extend_from_slice(format!("{byte:02x}{colon}").as_bytes());
    }
    out.push(b'\n');
}

/// The parameters of RSA-PSS, `rsa_pss_param_print()`.
fn pss_parameters(out: &mut Vec<u8>, parameters: &[u8], indent: usize) -> Option<()> {
    let mut fields = Der::new(parameters).enter(der::SEQUENCE).ok()?;
    let mut field = |n| {
        let wrapper = fields.optional(der::context(n)).ok()?;
        Some(wrapper.map(|w| Der::new(w.content)))
    };
    let (hash, mask, salt, trailer) = (field(0)?, field(1)?, field(2)?, field(3)?);
    fn algorithm<'a>(from: &mut Der<'a>) -> Option<(&'a [u8], Der<'a>)> {
        let mut inner = from.enter(der::SEQUENCE).ok()?;
        let oid = inner.expect(der::OID).ok()?.content;
        Some((oid, inner))
    }
    spaces(out, indent);
    out.extend_from_slice(b"Hash Algorithm: ");
    match hash {
        Some(mut hash) => object_name(out, algorithm(&mut hash)?.0),
        None => out.extend_from_slice(b"sha1 (default)"),
    }
    out.push(b'\n');
    spaces(out, indent);
    out.extend_from_slice(b"Mask Algorithm: ");
    match mask {
        Some(mut mask) => {
            let (oid, mut inner) = algorithm(&mut mask)?;
            object_name(out, oid);
            out.extend_from_slice(b" with ");
            match algorithm(&mut inner) {
                Some((oid, _)) => object_name(out, oid),
                None => out.extend_from_slice(b"INVALID"),
            }
        }
        None => out.extend_from_slice(b"mgf1 with sha1 (default)"),
    }
    out.push(b'\n');
    let number = |out: &mut Vec<u8>, from: Option<Der>, default: &str| {
        match from {
            Some(mut from) => {
                let content = from.expect(der::INTEGER).ok()?.content;
                x509::integer_text(out, content);
            }
            None => out.extend_from_slice(default.as_bytes()),
        }
        out.push(b'\n');
        Some(())
    };
    spaces(out, indent + 1);
    out.extend_from_slice(b"Salt Length: 0x");
    number(out, salt, "14 (default)")?;
    spaces(out, indent);
    out.extend_from_slice(b"Trailer Field: 0x");
    number(out, trailer, "01 (default)")
}

const PSS: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a";

/// The algorithms of DSA, whose signatures are shown as their two numbers.
fn is_dsa(oid: &[u8]) -> bool {
    let name = der::oid_text(oid);
    name == "1.2.840.10040.4.3"
        || name.starts_with("2.16.840.1.101.3.4.3.") && {
            let last = name.rsplit('.').next().and_then(|n| n.parse::<u32>().ok());
            last.is_some_and(|n| n <= 8)
        }
}

/// The two numbers of a signature of DSA (`dsa_sig_print()`).
fn dsa_signature(out: &mut Vec<u8>, signature: &[u8], indent: usize) -> Option<()> {
    let mut numbers = Der::new(signature).enter(der::SEQUENCE).ok()?;
    let r = numbers.expect(der::INTEGER).ok()?.content;
    let s = numbers.expect(der::INTEGER).ok()?.content;
    bignum(out, indent, "r:   ", r);
    bignum(out, indent, "s:   ", s);
    Some(())
}

/// `X509_signature_print()`; `algorithm` is the content of the
/// `AlgorithmIdentifier`.
pub(super) fn signature(
    out: &mut Vec<u8>,
    algorithm: &[u8],
    signature: Option<&[u8]>,
) -> Option<()> {
    let mut fields = Der::new(algorithm);
    let oid = fields.expect(der::OID).ok()?.content;
    out.extend_from_slice(b"    Signature Algorithm: ");
    object_name(out, oid);
    if signature.is_some() {
        out.extend_from_slice(b"\n    Signature Value:");
    }
    // What prints the parameters of RSA-PSS indents before the line ends.
    if oid == PSS {
        spaces(out, 8);
    }
    out.push(b'\n');
    if oid == PSS {
        let parameters = fields.any().ok().map_or(&[][..], |v| v.whole);
        if pss_parameters(out, parameters, 8).is_none() {
            line(out, 8, "(INVALID PSS PARAMETERS)");
        }
    }
    if let Some(signature) = signature
        && !(is_dsa(oid) && dsa_signature(out, signature, 8).is_some())
    {
        dump(out, signature, 8);
    }
    Some(())
}

/// The content of a `BIT STRING` without the count of unused bits.
fn bits(value: Value<'_>) -> Option<&[u8]> {
    value.content.get(1..)
}

/// Bytes in lines of fifteen (`ossl_bio_print_labeled_buf()`).
fn buffer(out: &mut Vec<u8>, indent: usize, bytes: &[u8]) {
    for (at, byte) in bytes.iter().enumerate() {
        if at % 15 == 0 {
            if at > 0 {
                out.push(b'\n');
            }
            spaces(out, indent + 4);
        }
        let colon = if at + 1 == bytes.len() { "" } else { ":" };
        out.extend_from_slice(format!("{byte:02x}{colon}").as_bytes());
    }
    out.push(b'\n');
}

/// A number of a key (`ossl_bio_print_labeled_bignum()`).
fn bignum(out: &mut Vec<u8>, indent: usize, label: &str, content: &[u8]) {
    let magnitude = der::magnitude(content);
    spaces(out, indent);
    out.extend_from_slice(label.as_bytes());
    if magnitude.iter().all(|&b| b == 0) {
        out.extend_from_slice(b" 0\n");
    } else if magnitude.len() <= 8 {
        let value = magnitude.iter().fold(0u64, |n, &b| n << 8 | u64::from(b));
        out.extend_from_slice(format!(" {value} (0x{value:x})\n").as_bytes());
    } else {
        out.push(b'\n');
        let mut shown = Vec::new();
        if magnitude[0] >= 0x80 {
            shown.push(0);
        }
        shown.extend_from_slice(magnitude);
        buffer(out, indent, &shown);
    }
}

fn size(out: &mut Vec<u8>, indent: usize, content: &[u8]) {
    let text = format!("Public-Key: ({} bit)", der::bits(content));
    line(out, indent, &text);
}

/// `EVP_PKEY_print_public()` of a `SubjectPublicKeyInfo`.
fn public_key(out: &mut Vec<u8>, info: &[u8], indent: usize) -> Option<()> {
    let mut fields = Der::new(info);
    let mut algorithm = fields.enter(der::SEQUENCE).ok()?;
    let oid = algorithm.expect(der::OID).ok()?.content;
    let parameters = algorithm.any().ok();
    let key = bits(fields.expect(der::BIT_STRING).ok()?)?;
    let name = der::oid_text(oid);
    match name.as_str() {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
            let mut numbers = Der::new(key).enter(der::SEQUENCE).ok()?;
            let modulus = numbers.expect(der::INTEGER).ok()?.content;
            let exponent = numbers.expect(der::INTEGER).ok()?.content;
            size(out, indent, modulus);
            line(out, indent, "Modulus:");
            let mut shown = Vec::new();
            let magnitude = der::magnitude(modulus);
            if magnitude.first().is_some_and(|&b| b >= 0x80) {
                shown.push(0);
            }
            shown.extend_from_slice(magnitude);
            buffer(out, indent, &shown);
            bignum(out, indent, "Exponent:", exponent);
            if name.ends_with(".10") {
                line(out, indent, "No PSS parameter restrictions");
            }
        }
        "1.2.840.10045.2.1" => {
            let curve = parameters.filter(|p| p.tag == der::OID)?.content;
            let (bits, nist) = match der::oid_text(curve).as_str() {
                "1.3.132.0.33" => (224, Some("P-224")),
                "1.2.840.10045.3.1.7" => (256, Some("P-256")),
                "1.3.132.0.34" => (384, Some("P-384")),
                "1.3.132.0.35" => (521, Some("P-521")),
                "1.3.132.0.10" => (256, None),
                _ => return None,
            };
            line(out, indent, &format!("Public-Key: ({bits} bit)"));
            line(out, indent, "pub:");
            buffer(out, indent, key);
            let (short, _) = x509::object_names(curve)?;
            line(out, indent, &format!("ASN1 OID: {short}"));
            if let Some(nist) = nist {
                line(out, indent, &format!("NIST CURVE: {nist}"));
            }
        }
        "1.3.101.110" | "1.3.101.111" | "1.3.101.112" | "1.3.101.113" => {
            let (short, _) = x509::object_names(oid)?;
            line(out, indent, &format!("{short} Public-Key:"));
            line(out, indent, "pub:");
            buffer(out, indent, key);
        }
        "1.2.840.10040.4.1" => {
            let number = Der::new(key).expect(der::INTEGER).ok()?.content;
            let mut domain = Der::new(parameters?.content);
            let mut of = || Some(domain.expect(der::INTEGER).ok()?.content);
            let (p, q, g) = (of()?, of()?, of()?);
            size(out, indent, p);
            bignum(out, indent, "pub: ", number);
            bignum(out, indent, "P:   ", p);
            bignum(out, indent, "Q:   ", q);
            bignum(out, indent, "G:   ", g);
        }
        _ => return None,
    }
    Some(())
}

/// The name of a certificate as `X509_NAME_print()` writes it, from the line
/// of `X509_NAME_oneline()`.
fn old_name(out: &mut Vec<u8>, name: &Name) {
    let mut oneline = Vec::new();
    x509::oneline(&mut oneline, name);
    // A slash starts the next part where one or two capitals and `=` follow.
    let starts = |at: usize| {
        let upper = |n: usize| oneline.get(n).is_some_and(u8::is_ascii_uppercase);
        let equals = |n: usize| oneline.get(n) == Some(&b'=');
        oneline[at] == b'/' && upper(at + 1) && (equals(at + 2) || upper(at + 2) && equals(at + 3))
    };
    let mut from = 1;
    for at in 1..oneline.len() {
        if starts(at) {
            out.extend_from_slice(&oneline[from..at]);
            out.extend_from_slice(b", ");
            from = at + 1;
        }
    }
    out.extend_from_slice(oneline.get(from..).unwrap_or_default());
}

/// A `GeneralName` as `GENERAL_NAME_print()` writes it.
fn general_name(out: &mut Vec<u8>, name: Value) -> Option<()> {
    x509::print_general_name(out, name)
}

/// A `GeneralName` as the lists of `i2v_GENERAL_NAME()` show it.
fn listed_name(out: &mut Vec<u8>, name: Value) -> Option<()> {
    let label: &[u8] = match name.tag & 0x1f {
        1 => b"email:",
        2 => b"DNS:",
        6 => b"URI:",
        4 => {
            let mut inner = Der::new(name.content);
            let encoded = inner.expect(der::SEQUENCE).ok()?;
            let directory = x509::parse_name(encoded.whole)?;
            out.extend_from_slice(b"DirName:");
            x509::oneline(out, &directory);
            return Some(());
        }
        0 => {
            let mut text = Vec::new();
            general_name(&mut text, name)?;
            // The list puts a space there, which the print does not have.
            let kind = text.strip_prefix(b"othername:")?;
            out.extend_from_slice(b"othername: ");
            out.extend_from_slice(kind);
            return Some(());
        }
        _ => return general_name(out, name),
    };
    out.extend_from_slice(label);
    out.extend_from_slice(until_nul(&der::string(name, 5).ok()?));
    Some(())
}

/// The values of a `SEQUENCE` with nothing after it.
fn members(value: &[u8]) -> Option<Vec<Value<'_>>> {
    let mut whole = Der::new(value);
    let mut list = whole.enter(der::SEQUENCE).ok()?;
    let mut out = Vec::new();
    while !list.is_empty() {
        out.push(list.any().ok()?);
    }
    Some(out)
}

/// The names of `[n] IMPLICIT GeneralNames`, one to a line, the last not
/// ended.
fn name_lines(out: &mut Vec<u8>, names: &[u8], indent: usize) -> Option<()> {
    let mut list = Der::new(names);
    let mut first = true;
    while !list.is_empty() {
        if !std::mem::take(&mut first) {
            out.push(b'\n');
        }
        spaces(out, indent + 2);
        general_name(out, list.any().ok()?)?;
    }
    Some(())
}

/// The names of the bits of a `BIT STRING` which are set, joined by commas.
fn flags(out: &mut Vec<u8>, value: &[u8], names: &[&str]) -> Option<()> {
    let value = Der::new(value).expect(der::BIT_STRING).ok()?;
    let bytes = bits(value)?;
    let set: Vec<&str> = names
        .iter()
        .enumerate()
        .filter(|&(at, _)| {
            bytes
                .get(at / 8)
                .is_some_and(|b| b & (0x80 >> (at % 8)) != 0)
        })
        .map(|(_, &name)| name)
        .collect();
    // A list of no entries counts as one which could not be made.
    if set.is_empty() {
        return None;
    }
    out.extend_from_slice(set.join(", ").as_bytes());
    Some(())
}

/// `CRLDistributionPoints`
fn distribution_points(out: &mut Vec<u8>, value: &[u8], indent: usize) -> Option<()> {
    const REASONS: [&str; 9] = [
        "Unused",
        "Key Compromise",
        "CA Compromise",
        "Affiliation Changed",
        "Superseded",
        "Cessation Of Operation",
        "Certificate Hold",
        "Privilege Withdrawn",
        "AA Compromise",
    ];
    for (at, point) in members(value)?.into_iter().enumerate() {
        if at > 0 {
            out.push(b'\n');
        }
        let mut fields = Der::new(point.content);
        if let Some(name) = fields.optional(der::context(0)).ok()? {
            let chosen = Der::new(name.content).any().ok()?;
            if chosen.tag & 0x1f == 0 {
                line(out, indent, "Full Name:");
                name_lines(out, chosen.content, indent)?;
                out.push(b'\n');
            } else {
                // The attributes of one relative name.
                let mut set = chosen.whole.to_vec();
                set[0] = der::SET;
                let length = u8::try_from(set.len()).ok().filter(|&n| n < 128)?;
                let mut name = vec![der::SEQUENCE, length];
                name.extend(set);
                line(out, indent, "Relative Name:");
                spaces(out, indent + 2);
                x509::dn_spaced(out, &x509::parse_name(&name)?);
                out.push(b'\n');
            }
        }
        if let Some(reasons) = fields.optional(0x81).ok()? {
            line(out, indent, "Reasons:");
            spaces(out, indent + 2);
            let bytes = bits(reasons)?;
            let set: Vec<&str> = REASONS
                .iter()
                .enumerate()
                .filter(|&(at, _)| {
                    bytes
                        .get(at / 8)
                        .is_some_and(|b| b & (0x80 >> (at % 8)) != 0)
                })
                .map(|(_, &name)| name)
                .collect();
            let set = if set.is_empty() {
                "<EMPTY>".to_string()
            } else {
                set.join(", ")
            };
            out.extend_from_slice(set.as_bytes());
            out.push(b'\n');
        }
        if let Some(issuer) = fields.optional(der::context(2)).ok()? {
            line(out, indent, "CRL Issuer:");
            name_lines(out, issuer.content, indent)?;
        }
    }
    Some(())
}

/// `CertificatePolicies`
fn policies(out: &mut Vec<u8>, value: &[u8], indent: usize) -> Option<()> {
    for (at, policy) in members(value)?.into_iter().enumerate() {
        if at > 0 {
            out.push(b'\n');
        }
        let mut fields = Der::new(policy.content);
        spaces(out, indent);
        out.extend_from_slice(b"Policy: ");
        object_name(out, fields.expect(der::OID).ok()?.content);
        let Some(list) = fields.optional(der::SEQUENCE).ok()? else {
            continue;
        };
        out.push(b'\n');
        let mut list = Der::new(list.content);
        let mut first = true;
        while !list.is_empty() {
            if !std::mem::take(&mut first) {
                out.push(b'\n');
            }
            let mut qualifier = list.enter(der::SEQUENCE).ok()?;
            let kind = qualifier.expect(der::OID).ok()?.content;
            let body = qualifier.any().ok()?;
            match der::oid_text(kind).as_str() {
                "1.3.6.1.5.5.7.2.1" => {
                    spaces(out, indent + 2);
                    out.extend_from_slice(b"CPS: ");
                    out.extend_from_slice(until_nul(body.content));
                }
                "1.3.6.1.5.5.7.2.2" => {
                    line(out, indent + 2, "User Notice:");
                    notice(out, body, indent + 4)?;
                }
                _ => {
                    spaces(out, indent + 4);
                    out.extend_from_slice(b"Unknown Qualifier: ");
                    object_name(out, kind);
                }
            }
        }
    }
    Some(())
}

/// `i2s_ASN1_INTEGER()`: in decimal unless it has more than 128 bits.
fn integer_in_words(content: &[u8]) -> String {
    if content.len() <= 16 {
        let negative = content.first().is_some_and(|&b| b >= 0x80);
        let start = if negative { -1i128 } else { 0 };
        let number = content.iter().fold(start, |n, &b| n << 8 | i128::from(b));
        return number.to_string();
    }
    let mut text = Vec::new();
    x509::integer_text(&mut text, content);
    let text = String::from_utf8_lossy(&text).into_owned();
    match text.strip_prefix('-') {
        Some(rest) => format!("-0x{rest}"),
        None => format!("0x{text}"),
    }
}

/// The text of a `UserNotice`.
fn notice(out: &mut Vec<u8>, body: Value, indent: usize) -> Option<()> {
    let mut fields = Der::new(body.content);
    let reference = fields.optional(der::SEQUENCE).ok()?;
    if let Some(reference) = reference {
        let mut parts = Der::new(reference.content);
        let organization = parts.any().ok()?;
        spaces(out, indent);
        out.extend_from_slice(b"Organization: ");
        out.extend_from_slice(until_nul(organization.content));
        out.push(b'\n');
        let mut numbers = parts.enter(der::SEQUENCE).ok()?;
        let mut list = Vec::new();
        while !numbers.is_empty() {
            list.push(integer_in_words(numbers.expect(der::INTEGER).ok()?.content));
        }
        spaces(out, indent);
        let plural = if list.len() > 1 { "s" } else { "" };
        out.extend_from_slice(format!("Number{plural}: {}", list.join(", ")).as_bytes());
    }
    if !fields.is_empty() {
        if reference.is_some() {
            out.push(b'\n');
        }
        let text = fields.any().ok()?;
        spaces(out, indent);
        out.extend_from_slice(b"Explicit Text: ");
        out.extend_from_slice(until_nul(text.content));
    }
    Some(())
}

/// `NameConstraints`
fn name_constraints(out: &mut Vec<u8>, value: &[u8], indent: usize) -> Option<()> {
    let mut whole = Der::new(value);
    let mut fields = whole.enter(der::SEQUENCE).ok()?;
    let mut said = false;
    for (number, title) in [(0, "Permitted:"), (1, "Excluded:")] {
        let Some(trees) = fields.optional(der::context(number)).ok()? else {
            continue;
        };
        // Lines are ended between, not after.
        if std::mem::replace(&mut said, true) {
            out.push(b'\n');
        }
        line(out, indent, title);
        let mut trees = Der::new(trees.content);
        let mut first = true;
        while !trees.is_empty() {
            if !std::mem::take(&mut first) {
                out.push(b'\n');
            }
            let mut tree = trees.enter(der::SEQUENCE).ok()?;
            let base = tree.any().ok()?;
            spaces(out, indent + 2);
            if base.tag & 0x1f == 7 {
                let bytes = base.content;
                let (address, mask) = bytes.split_at(bytes.len() / 2);
                let text = |part: &[u8]| match *part {
                    [a, b, c, d] => format!("{a}.{b}.{c}.{d}"),
                    _ => part
                        .chunks_exact(2)
                        .map(|p| format!("{:X}", u16::from_be_bytes([p[0], p[1]])))
                        .collect::<Vec<_>>()
                        .join(":"),
                };
                let shown = if bytes.len() == 8 || bytes.len() == 32 {
                    format!("IP:{}/{}", text(address), text(mask))
                } else {
                    "IP Address:<invalid>".to_string()
                };
                out.extend_from_slice(shown.as_bytes());
            } else {
                general_name(out, base)?;
            }
        }
    }
    Some(())
}

/// `X509V3_EXT_print()` of the extension `oid`, with nothing at its end;
/// `None` for one which OpenSSL has no printer for or cannot decode.
fn value(out: &mut Vec<u8>, oid: &[u8], value: &[u8], indent: usize) -> Option<()> {
    match der::oid_text(oid).as_str() {
        // subjectKeyIdentifier
        "2.5.29.14" => {
            let key = Der::new(value).expect(der::OCTET_STRING).ok()?.content;
            spaces(out, indent);
            out.extend_from_slice(colons(key).as_bytes());
        }
        "2.5.29.15" => {
            spaces(out, indent);
            let names = [
                "Digital Signature",
                "Non Repudiation",
                "Key Encipherment",
                "Data Encipherment",
                "Key Agreement",
                "Certificate Sign",
                "CRL Sign",
                "Encipher Only",
                "Decipher Only",
            ];
            flags(out, value, &names)?;
        }
        // nsCertType
        "2.16.840.1.113730.1.1" => {
            spaces(out, indent);
            let names = [
                "SSL Client",
                "SSL Server",
                "S/MIME",
                "Object Signing",
                "Unused",
                "SSL CA",
                "S/MIME CA",
                "Object Signing CA",
            ];
            flags(out, value, &names)?;
        }
        // The other strings of Netscape.
        "2.16.840.1.113730.1.2"
        | "2.16.840.1.113730.1.3"
        | "2.16.840.1.113730.1.4"
        | "2.16.840.1.113730.1.7"
        | "2.16.840.1.113730.1.8"
        | "2.16.840.1.113730.1.12"
        | "2.16.840.1.113730.1.13" => {
            let text = Der::new(value).expect(0x16).ok()?.content;
            spaces(out, indent);
            out.extend_from_slice(until_nul(text));
        }
        // subjectAltName and issuerAltName
        "2.5.29.17" | "2.5.29.18" => {
            let names = members(value)?;
            spaces(out, indent);
            if names.is_empty() {
                out.extend_from_slice(b"<EMPTY>\n");
            }
            for (at, name) in names.into_iter().enumerate() {
                if at > 0 {
                    out.extend_from_slice(b", ");
                }
                listed_name(out, name)?;
            }
        }
        // basicConstraints
        "2.5.29.19" => {
            let mut fields = Der::new(value).enter(der::SEQUENCE).ok()?;
            let ca = fields.optional(der::BOOLEAN).ok()?;
            let ca = ca.is_some_and(|v| v.content != [0]);
            spaces(out, indent);
            let ca = if ca { "TRUE" } else { "FALSE" };
            out.extend_from_slice(format!("CA:{ca}").as_bytes());
            if let Some(length) = fields.optional(der::INTEGER).ok()? {
                out.extend_from_slice(b", pathlen:");
                decimal(out, length.content);
            }
        }
        "2.5.29.30" => name_constraints(out, value, indent)?,
        "2.5.29.31" | "2.5.29.46" => distribution_points(out, value, indent)?,
        "2.5.29.32" => policies(out, value, indent)?,
        // authorityKeyIdentifier
        "2.5.29.35" => {
            let mut fields = Der::new(value).enter(der::SEQUENCE).ok()?;
            let key = fields.optional(0x80).ok()?;
            let issuer = fields.optional(der::context(1)).ok()?;
            let serial = fields.optional(0x82).ok()?;
            let mut lines: Vec<Vec<u8>> = Vec::new();
            if let Some(key) = key {
                let label = if issuer.is_some() || serial.is_some() {
                    "keyid:"
                } else {
                    ""
                };
                lines.push(format!("{label}{}", colons(key.content)).into_bytes());
            }
            if let Some(issuer) = issuer {
                let mut names = Der::new(issuer.content);
                while !names.is_empty() {
                    let mut text = Vec::new();
                    listed_name(&mut text, names.any().ok()?)?;
                    lines.push(text);
                }
            }
            if let Some(serial) = serial {
                lines.push(format!("serial:{}", colons(serial.content)).into_bytes());
            }
            list(out, &lines, indent);
        }
        // extendedKeyUsage
        "2.5.29.37" => {
            let uses = members(value)?;
            if uses.is_empty() {
                return None;
            }
            spaces(out, indent);
            for (at, used) in uses.into_iter().enumerate() {
                if at > 0 {
                    out.extend_from_slice(b", ");
                }
                object_name(out, used.content);
            }
        }
        // authorityInfoAccess and subjectInfoAccess
        "1.3.6.1.5.5.7.1.1" | "1.3.6.1.5.5.7.1.11" => {
            let mut lines = Vec::new();
            for description in members(value)? {
                let mut fields = Der::new(description.content);
                let method = fields.expect(der::OID).ok()?.content;
                let mut text = Vec::new();
                object_name(&mut text, method);
                text.extend_from_slice(b" - ");
                listed_name(&mut text, fields.any().ok()?)?;
                lines.push(text);
            }
            list(out, &lines, indent);
        }
        // holdInstructionCode
        "2.5.29.23" => {
            let used = Der::new(value).expect(der::OID).ok()?.content;
            spaces(out, indent);
            object_name(out, used);
        }
        // cRLReason
        "2.5.29.21" => {
            let code = Der::new(value).expect(0x0a).ok()?.content;
            spaces(out, indent);
            let name = match super::response::number(code) {
                0 => "Unspecified".to_string(),
                1 => "Key Compromise".to_string(),
                2 => "CA Compromise".to_string(),
                3 => "Affiliation Changed".to_string(),
                4 => "Superseded".to_string(),
                5 => "Cessation Of Operation".to_string(),
                6 => "Certificate Hold".to_string(),
                8 => "Remove From CRL".to_string(),
                9 => "Privilege Withdrawn".to_string(),
                10 => "AA Compromise".to_string(),
                _ => integer_in_words(code),
            };
            out.extend_from_slice(name.as_bytes());
        }
        // cRLNumber, deltaCRL and inhibitAnyPolicy
        "2.5.29.20" | "2.5.29.27" | "2.5.29.54" => {
            let number = Der::new(value).expect(der::INTEGER).ok()?.content;
            spaces(out, indent);
            out.extend_from_slice(integer_in_words(number).as_bytes());
        }
        // invalidityDate and id-pkix-OCSP-archiveCutoff
        "2.5.29.24" | "1.3.6.1.5.5.7.48.1.6" => {
            let text = Der::new(value).expect(der::GENERALIZED_TIME).ok()?.content;
            let time = Time {
                tag: der::GENERALIZED_TIME,
                text: text.to_vec(),
            };
            spaces(out, indent);
            out.extend_from_slice(x509::date_text(&time)?.as_bytes());
        }
        // policyConstraints
        "2.5.29.36" => {
            let mut fields = Der::new(value).enter(der::SEQUENCE).ok()?;
            let mut parts = Vec::new();
            for (tag, label) in [
                (0x80, "Require Explicit Policy"),
                (0x81, "Inhibit Policy Mapping"),
            ] {
                if let Some(number) = fields.optional(tag).ok()? {
                    parts.push(format!("{label}:{}", integer_in_words(number.content)));
                }
            }
            commas(out, &parts, indent)?;
        }
        // The TLS features of RFC 7633.
        "1.3.6.1.5.5.7.1.24" => {
            let mut parts = Vec::new();
            for feature in members(value)? {
                parts.push(match super::response::number(feature.content) {
                    5 => "status_request".to_string(),
                    17 => "status_request_v2".to_string(),
                    _ => integer_in_words(feature.content),
                });
            }
            commas(out, &parts, indent)?;
        }
        // id-pkix-OCSP-noCheck says nothing.
        "1.3.6.1.5.5.7.48.1.5" => {}
        // id-pkix-OCSP-Nonce
        "1.3.6.1.5.5.7.48.1.2" => {
            // OpenSSL takes the bytes as they are.
            spaces(out, indent);
            hex_string(out, value);
        }
        _ => return None,
    }
    Some(())
}

/// `X509V3_EXT_val_prn()` of a list on one line.
fn commas(out: &mut Vec<u8>, parts: &[String], indent: usize) -> Option<()> {
    if parts.is_empty() {
        return None;
    }
    spaces(out, indent);
    out.extend_from_slice(parts.join(", ").as_bytes());
    Some(())
}

/// A small `INTEGER` in decimal.
fn decimal(out: &mut Vec<u8>, content: &[u8]) {
    let number = super::response::number(content);
    out.extend_from_slice(number.to_string().as_bytes());
}

/// `X509V3_EXT_val_prn()` of a list over several lines.
fn list(out: &mut Vec<u8>, lines: &[Vec<u8>], indent: usize) {
    if lines.is_empty() {
        spaces(out, indent);
        out.extend_from_slice(b"<EMPTY>\n");
    }
    for (at, text) in lines.iter().enumerate() {
        if at > 0 {
            out.push(b'\n');
        }
        spaces(out, indent);
        out.extend_from_slice(text);
    }
}

/// `X509V3_extensions_print()`
pub(super) fn extensions(
    out: &mut Vec<u8>,
    title: &str,
    extensions: Option<&[Extension]>,
    indent: usize,
) {
    let Some(extensions) = extensions.filter(|e| !e.is_empty()) else {
        return;
    };
    line(out, indent, &format!("{title}:"));
    let indent = indent + 4;
    for extension in extensions {
        spaces(out, indent);
        object_name(out, &extension.oid);
        let critical = if extension.critical.is_some_and(|c| c > 0) {
            "critical"
        } else {
            ""
        };
        out.extend_from_slice(format!(": {critical}\n").as_bytes());
        let mut said = Vec::new();
        if value(&mut said, &extension.oid, &extension.value, indent + 4).is_some() {
            out.extend(said);
        } else {
            spaces(out, indent + 4);
            string(out, &extension.value);
        }
        out.push(b'\n');
    }
}

fn extension_list(wrapper: &[u8]) -> Option<Vec<Extension>> {
    let mut outer = Der::new(wrapper);
    let mut list = outer.enter(der::SEQUENCE).ok()?;
    let mut out = Vec::new();
    while !list.is_empty() {
        let mut fields = list.enter(der::SEQUENCE).ok()?;
        let oid = fields.expect(der::OID).ok()?.content.to_vec();
        let critical = fields.optional(der::BOOLEAN).ok()?;
        out.push(Extension {
            oid,
            critical: critical.and_then(|c| c.content.first().copied()),
            value: fields.expect(der::OCTET_STRING).ok()?.content.to_vec(),
        });
    }
    Some(out)
}

/// The serial number and what comes before it on its line.
fn serial(out: &mut Vec<u8>, content: &[u8]) {
    out.extend_from_slice(b"        Serial Number:");
    let negative = content.first().is_some_and(|&b| b >= 0x80);
    let mut magnitude = content.to_vec();
    if negative {
        let mut carry = true;
        for byte in magnitude.iter_mut().rev() {
            (*byte, carry) = (!*byte).overflowing_add(u8::from(carry));
        }
    }
    let magnitude = der::magnitude(&magnitude);
    let short = (magnitude.len() <= 8)
        .then(|| magnitude.iter().fold(0u64, |n, &b| n << 8 | u64::from(b)))
        .filter(|&n| n <= i64::MAX as u64 && !(negative && n == 1));
    let sign = if negative { "-" } else { "" };
    match short {
        Some(n) => {
            let text = format!(" {sign}{n} ({sign}0x{n:x})\n");
            out.extend_from_slice(text.as_bytes());
        }
        None => {
            out.push(b'\n');
            spaces(out, 12);
            if negative {
                out.extend_from_slice(b" (Negative)");
            }
            for (at, byte) in magnitude.iter().enumerate() {
                let after = if at + 1 == magnitude.len() { "\n" } else { ":" };
                out.extend_from_slice(format!("{byte:02x}{after}").as_bytes());
            }
        }
    }
}

/// `X509_print()`, as far as it goes: it stops where C does.
fn text(out: &mut Vec<u8>, der: &[u8]) -> Option<()> {
    let whole = Der::new(der).expect(der::SEQUENCE).ok()?;
    let mut certificate = Der::new(whole.content);
    let mut tbs = certificate.enter(der::SEQUENCE).ok()?;
    out.extend_from_slice(b"Certificate:\n    Data:\n");
    let version = match tbs.optional(der::context(0)).ok()? {
        Some(wrapper) => {
            let content = Der::new(wrapper.content).expect(der::INTEGER).ok()?.content;
            super::response::number(content)
        }
        None => 0,
    };
    let version = if (0..=2).contains(&version) {
        format!("{} (0x{version:x})", version + 1)
    } else {
        format!("Unknown ({version})")
    };
    line(out, 8, &format!("Version: {version}"));
    serial(out, tbs.expect(der::INTEGER).ok()?.content);
    out.extend_from_slice(b"    ");
    signature(out, tbs.expect(der::SEQUENCE).ok()?.content, None)?;
    let parsed = x509::Certificate::parse(der).ok()?;
    tbs.expect(der::SEQUENCE).ok()?;
    out.extend_from_slice(b"        Issuer: ");
    old_name(out, &parsed.issuer);
    out.extend_from_slice(b"\n        Validity\n            Not Before: ");
    tbs.expect(der::SEQUENCE).ok()?;
    let date = |out: &mut Vec<u8>, time: &Time| {
        let Some(text) = x509::date_text(time) else {
            out.extend_from_slice(b"Bad time value");
            return None;
        };
        out.extend_from_slice(text.as_bytes());
        Some(())
    };
    date(out, &parsed.not_before)?;
    out.extend_from_slice(b"\n            Not After : ");
    date(out, &parsed.not_after)?;
    out.extend_from_slice(b"\n        Subject: ");
    tbs.expect(der::SEQUENCE).ok()?;
    old_name(out, &parsed.subject);
    out.extend_from_slice(
        b"\n        Subject Public Key Info:\n            Public Key Algorithm: ",
    );
    let info = tbs.expect(der::SEQUENCE).ok()?.content;
    let mut identifier = Der::new(info).enter(der::SEQUENCE).ok()?;
    object_name(out, identifier.expect(der::OID).ok()?.content);
    out.push(b'\n');
    let mut key = Vec::new();
    if public_key(&mut key, info, 16).is_some() {
        out.extend(key);
    } else {
        line(out, 12, "Unable to load Public Key");
    }
    for (tag, title) in [(0x81, "Issuer"), (0x82, "Subject")] {
        if let Some(id) = tbs.optional(tag).ok()? {
            out.extend_from_slice(format!("        {title} Unique ID: ").as_bytes());
            dump(out, bits(id)?, 12);
        }
    }
    if let Some(wrapper) = tbs.optional(der::context(3)).ok()? {
        let list = extension_list(wrapper.content)?;
        extensions(out, "X509v3 extensions", Some(&list), 8);
    }
    let algorithm = certificate.expect(der::SEQUENCE).ok()?.content;
    let value = bits(certificate.expect(der::BIT_STRING).ok()?)?;
    signature(out, algorithm, Some(value))
}

/// `X509_print()`
pub(super) fn print(out: &mut Vec<u8>, der: &[u8]) {
    let _ = text(out, der);
}

/// `PEM_write_bio_X509()`
pub(super) fn pem(out: &mut Vec<u8>, der: &[u8]) {
    out.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
    for chunk in hap_core::base64::encode(der).chunks(64) {
        out.extend_from_slice(chunk);
        out.push(b'\n');
    }
    out.extend_from_slice(b"-----END CERTIFICATE-----\n");
}
