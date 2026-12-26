//! A response in words.
//! C: ssl_ocsp.c: ssl_ocsp_response_print(), ocsp_certid_print()
//! C (OpenSSL): ocsp_prn.c: OCSP_RESPONSE_print()

use super::certificate;
use super::response::{self, BASIC, CertIdRead, Responder, Response, Status, number};
use crate::x509::{self, der};

/// `OCSP_response_status_str()`
pub fn status_name(status: i64) -> &'static str {
    match status {
        0 => "successful",
        1 => "malformedrequest",
        2 => "internalerror",
        3 => "trylater",
        5 => "sigrequired",
        6 => "unauthorized",
        _ => "(UNKNOWN)",
    }
}

/// `OCSP_crl_reason_str()`
fn reason_name(reason: i64) -> &'static str {
    match reason {
        0 => "unspecified",
        1 => "keyCompromise",
        2 => "cACompromise",
        3 => "affiliationChanged",
        4 => "superseded",
        5 => "cessationOfOperation",
        6 => "certificateHold",
        8 => "removeFromCRL",
        _ => "(UNKNOWN)",
    }
}

/// A time as `ASN1_GENERALIZEDTIME_print()` writes it.
fn time(out: &mut Vec<u8>, text: &[u8]) -> Option<()> {
    let time = x509::Time {
        tag: der::GENERALIZED_TIME,
        text: text.to_vec(),
    };
    out.extend_from_slice(x509::date_text(&time)?.as_bytes());
    Some(())
}

/// `i2a_ASN1_STRING()`: hexadecimal in lines of 35 bytes.
pub(super) fn hex_string(out: &mut Vec<u8>, bytes: &[u8]) {
    if bytes.is_empty() {
        out.push(b'0');
    }
    for (at, byte) in bytes.iter().enumerate() {
        if at != 0 && at % 35 == 0 {
            out.extend_from_slice(b"\\\n");
        }
        out.extend_from_slice(format!("{byte:02X}").as_bytes());
    }
}

/// The lines of `ocsp_certid_print()` after the first, without the last line
/// feed: the hashes and the serial number.
fn certid_fields(out: &mut Vec<u8>, id: &CertIdRead, indent: usize) {
    let pad = " ".repeat(indent);
    out.extend_from_slice(format!("{pad}Issuer Name Hash: ").as_bytes());
    hex_string(out, &id.name_hash);
    out.extend_from_slice(format!("\n{pad}Issuer Key Hash: ").as_bytes());
    hex_string(out, &id.key_hash);
    out.extend_from_slice(format!("\n{pad}Serial Number: ").as_bytes());
    x509::integer_text(out, &id.serial);
}

/// What `show ssl ocsp-response` says of an identifier, given as DER:
/// HAProxy's own `ocsp_certid_print()`.
pub fn certid_text(id: &[u8]) -> Option<Vec<u8>> {
    let id = response::cert_id(id)?;
    let mut out = b" Certificate ID:\n".to_vec();
    certid_fields(&mut out, &id, 3);
    Some(out)
}

/// `OCSP_RESPONSE_print()`; `None` where it fails.
fn whole(bytes: &[u8]) -> Option<Vec<u8>> {
    let response = Response::parse(bytes).ok()?;
    let status = response.status();
    let mut out = format!(
        "OCSP Response Data:\n    OCSP Response Status: {} (0x{status:x})\n",
        status_name(status)
    )
    .into_bytes();
    let Some(kind) = response.kind() else {
        return Some(out);
    };
    out.extend_from_slice(b"    Response Type: ");
    certificate::object_name(&mut out, kind);
    if kind != BASIC {
        out.extend_from_slice(b" (unknown response type)\n");
        return Some(out);
    }
    let basic = response.basic().ok()?;
    let version = basic.version.as_deref().map_or(0, number);
    out.extend_from_slice(
        format!(
            "\n    Version: {} (0x{version:x})\n    Responder Id: ",
            (version as u64).wrapping_add(1)
        )
        .as_bytes(),
    );
    match &basic.responder {
        Responder::Name(name) => {
            x509::dn_spaced(&mut out, &x509::parse_name(name)?);
        }
        Responder::Key(key) => hex_string(&mut out, key),
    }
    out.extend_from_slice(b"\n    Produced At: ");
    time(&mut out, &basic.produced_at)?;
    out.extend_from_slice(b"\n    Responses:\n");
    for single in &basic.singles {
        out.extend_from_slice(b"    Certificate ID:\n      Hash Algorithm: ");
        certificate::object_name(&mut out, &single.id.algorithm);
        out.push(b'\n');
        certid_fields(&mut out, &single.id, 6);
        out.push(b'\n');
        let status = match single.status {
            Status::Good => "good",
            Status::Revoked => "revoked",
            Status::Unknown => "unknown",
        };
        out.extend_from_slice(format!("    Cert Status: {status}").as_bytes());
        if let Some(revoked) = &single.revoked {
            out.extend_from_slice(b"\n    Revocation Time: ");
            time(&mut out, &revoked.time)?;
            if let Some(reason) = &revoked.reason {
                let reason = number(reason);
                let name = reason_name(reason);
                out.extend_from_slice(
                    format!("\n    Revocation Reason: {name} (0x{reason:x})").as_bytes(),
                );
            }
        }
        out.extend_from_slice(b"\n    This Update: ");
        time(&mut out, &single.this_update)?;
        if let Some(next) = &single.next_update {
            out.extend_from_slice(b"\n    Next Update: ");
            time(&mut out, next)?;
        }
        out.push(b'\n');
        let title = "Response Single Extensions";
        certificate::extensions(&mut out, title, single.extensions.as_deref(), 8);
        out.push(b'\n');
    }
    let title = "Response Extensions";
    certificate::extensions(&mut out, title, basic.extensions.as_deref(), 4);
    let signature = basic.signature.get(1..).unwrap_or_default();
    certificate::signature(&mut out, &basic.algorithm, Some(signature))?;
    for der in &basic.certificates {
        certificate::print(&mut out, der);
        certificate::pem(&mut out, der);
    }
    Some(out)
}

/// What the command line shows of a response, through buffers of `size`
/// bytes: `None` for nothing at all.
pub fn response_text(bytes: &[u8], size: usize) -> Option<Vec<u8>> {
    let mut text = whole(bytes)?;
    text.truncate(size.saturating_sub(1));
    // Empty lines, which would end the answer, get a space.
    let mut out = Vec::with_capacity(text.len());
    let mut rest = &text[..];
    while let Some(at) = rest.windows(2).position(|w| w == b"\n\n") {
        out.extend_from_slice(&rest[..=at]);
        out.push(b' ');
        rest = &rest[at + 1..];
    }
    out.extend_from_slice(rest);
    (out.len() <= size).then_some(out)
}
