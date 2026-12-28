//! The details of a certificate as `show ssl cert` and `show ssl ca-file`
//! write them.
//! C: ssl_ckch.c: cli_io_handler_show_cert_detail(), show_cert_detail()

use hap_tls::store::Parts;
use hap_tls::x509::{
    AltName, Certificate, date_text, dn_oneline, fingerprint, key_algorithm, serial,
};

use super::state::State;

/// The most a DN is written into.
const DN_LIMIT: usize = 16384;

fn hex(out: &mut Vec<u8>, bytes: &[u8]) {
    for byte in bytes {
        out.extend_from_slice(format!("{byte:02X}").as_bytes());
    }
}

fn line(out: &mut Vec<u8>, label: &str, value: &[u8]) {
    out.extend_from_slice(label.as_bytes());
    out.extend_from_slice(value);
    out.push(b'\n');
}

/// What follows the file names; it stops at what cannot be shown, as C does.
pub(super) fn details(
    out: &mut Vec<u8>,
    certificate: &Certificate,
    chain: &[Certificate],
    chain_file: Option<&[u8]>,
) -> Option<()> {
    if let Some(path) = chain_file {
        line(out, "Chain Filename: ", path);
    }
    out.extend_from_slice(b"Serial: ");
    hex(out, &serial(certificate));
    out.push(b'\n');
    line(
        out,
        "notBefore: ",
        date_text(&certificate.not_before)?.as_bytes(),
    );
    line(
        out,
        "notAfter: ",
        date_text(&certificate.not_after)?.as_bytes(),
    );
    out.extend_from_slice(b"Subject Alternative Name: ");
    for (at, name) in certificate.alt_names.iter().enumerate() {
        if at > 0 {
            out.extend_from_slice(b", ");
        }
        if let AltName::Dns(name) = name {
            out.extend_from_slice(b"DNS:");
            // An IA5String is read byte by byte, and ends at a NUL.
            let name = name.split(|&c| c == 0).next().unwrap_or_default();
            for &byte in name {
                let mut utf8 = [0; 2];
                out.extend_from_slice(char::from(byte).encode_utf8(&mut utf8).as_bytes());
            }
        }
    }
    out.push(b'\n');
    out.extend_from_slice(b"Algorithm: ");
    line(out, "", key_algorithm(certificate)?.as_bytes());
    out.extend_from_slice(b"SHA1 FingerPrint: ");
    hex(out, &fingerprint(certificate));
    out.push(b'\n');
    for (label, name) in [
        ("Subject: ", &certificate.subject),
        ("Issuer: ", &certificate.issuer),
    ] {
        out.extend_from_slice(label.as_bytes());
        line(out, "", &dn_oneline(name, DN_LIMIT)?);
    }
    for ca in chain {
        for (label, name) in [
            ("Chain Subject: ", &ca.subject),
            ("Chain Issuer: ", &ca.issuer),
        ] {
            out.extend_from_slice(label.as_bytes());
            line(out, "", &dn_oneline(name, DN_LIMIT)?);
        }
    }
    Some(())
}

/// `show ssl cert <file>`, of what is loaded or of the transaction.
pub(super) fn certificate(state: &State, path: &[u8], parts: &Parts, uncommitted: bool) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Filename: ");
    if uncommitted {
        out.push(b'*');
    }
    out.extend_from_slice(path);
    out.push(b'\n');
    let loaded = state.certificates.get(path);
    if let Some(certificate) = loaded {
        let described = &certificate.described;
        let [key, ocsp, issuer, sctl] = &described.files;
        // Certificates that came without a description have no file names.
        let crt = described.certificate.as_deref();
        let crt = crt.or_else(|| certificate.configured.then_some(path));
        let files: [(&str, Option<&[u8]>); 5] = [
            ("Crt filename: ", crt),
            ("Key filename: ", key.as_deref()),
            ("OCSP filename: ", ocsp.as_deref()),
            ("OCSP Issuer filename: ", issuer.as_deref()),
            ("SCTL filename: ", sctl.as_deref()),
        ];
        for (label, file) in files {
            if let Some(file) = file {
                line(&mut out, label, file);
            }
        }
    }
    let update = loaded.is_some_and(|c| c.described.ocsp_update.is_some());
    let jwt = loaded.is_some_and(|c| c.jwt);
    let switch = |on| if on { &b"on"[..] } else { b"off" };
    line(&mut out, "Option: ocsp-update ", switch(update));
    line(&mut out, "Option: jwt ", switch(jwt));
    let status = if parts.certificate.is_none() {
        "Empty"
    } else if uncommitted {
        "Uncommitted"
    } else if jwt {
        "Used for JWT verification"
    } else if state.certificate_used(path) {
        "Used"
    } else {
        "Unused"
    };
    line(&mut out, "Status: ", status.as_bytes());
    if let Some(certificate) = &parts.certificate {
        let chain_file = parts.chain_file.as_deref();
        // What cannot be named ends the description; the answer goes on.
        details(&mut out, certificate, &parts.chain, chain_file);
    }
    out.extend_from_slice(b"OCSP Response Key: ");
    let table = &state.store.ocsp;
    if let Some((id, ..)) = parts.ocsp.key().and_then(|key| table.get(&key)) {
        // `dump_binary()` of this one is in small letters.
        for byte in id {
            out.extend_from_slice(format!("{byte:02x}").as_bytes());
        }
    }
    out.push(b'\n');
    out
}
