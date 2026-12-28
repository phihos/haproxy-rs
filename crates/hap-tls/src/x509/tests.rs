//! Replays what the C functions of `ssl_utils.c` answered for certificates
//! with unusual names, dates and serials (`testdata/c_results.txt`, made by
//! `testdata/record.py`).

use std::fmt::Write;

use super::*;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .filter_map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok())
        .collect()
}

fn or_dash(value: Option<Vec<u8>>) -> String {
    value.map_or_else(|| "-".to_string(), |v| hex(&v))
}

/// The line the harness prints for a certificate.
fn dump(der: &[u8]) -> String {
    let Ok(certificate) = Certificate::parse(der) else {
        return "bad".to_string();
    };
    let subject = &certificate.subject;
    let mut out = format!("one {}", or_dash(dn_oneline(subject, 20000)));
    let keys = ["CN", "O", "serialNumber", "2.5.4.200", "cn", "emailAddress"];
    for (k, key) in keys.iter().enumerate() {
        for (p, position) in [1, 2, -1, -2, 0, 3].into_iter().enumerate() {
            if let Some(value) = dn_entry(subject, key.as_bytes(), position) {
                let _ = write!(out, " e{k}.{p}={}", hex(value));
            }
        }
    }
    let _ = write!(out, " rfc {}", or_dash(dn_rfc2253(subject)));
    let _ = write!(out, " serial {}", hex(&serial(&certificate)));
    let before = &certificate.not_before;
    let _ = write!(out, " nb {}", or_dash(date(before).map(<[u8]>::to_vec)));
    let _ = write!(out, " text {}", date_text(before).as_deref().unwrap_or("-"));
    let _ = write!(out, " unix {}", unix_time(before).unwrap_or(-1));
    let algorithm = key_algorithm(&certificate).map(String::into_bytes);
    let _ = write!(out, " algo {}", or_dash(algorithm));
    out
}

#[test]
fn c_results() {
    for case in include_str!("testdata/c_results.txt").lines() {
        let (der, expected) = case.split_once(' ').unwrap_or_default();
        assert_eq!(dump(&unhex(der)), expected, "{der}");
    }
}

#[test]
fn numbers() {
    assert_eq!(curve_group(b"P-256"), Some(23));
    assert_eq!(curve_group(b"prime256v1"), Some(23));
    assert_eq!(curve_name(29), Some("x25519"));
    assert_eq!(curve_group(b"SecP256r1MLKEM512"), None);
    assert_eq!(signature_scheme_name(0x0804), Some("rsa_pss_rsae_sha256"));
    assert_eq!(verify_error_code(b"X509_V_ERR_CERT_REVOKED"), Some(23));
    assert_eq!(verify_error_name(10), Some("X509_V_ERR_CERT_HAS_EXPIRED"));
    assert_eq!(
        without_grease(b"\x1a\x1a\x00\x1d\xfa\xfa\x00\x17x", 10),
        b"\x00\x1d\x00\x17x"
    );
    assert_eq!(without_grease(b"\x00\x1d\x00\x17", 3), b"\x00\x1d\x00");
}

/// What the reference showed of client certificates with odd names, by
/// `ssl_c_s_dn`, `ssl_c_s_dn(,0,rfc2253)`, `ssl_c_san`, `ssl_c_policies`,
/// `ssl_c_sig_alg` and `ssl_c_key_alg`, each in hexadecimal and `-` for none.
#[test]
fn shown_as_c_shows_it() {
    let hex = |bytes: Option<Vec<u8>>| {
        bytes.map_or("-".to_string(), |b| {
            b.iter().map(|b| format!("{b:02X}")).collect()
        })
    };
    let records = include_str!("testdata/shown.txt");
    assert!(records.lines().count() > 10);
    for record in records.lines() {
        let mut fields = record.split(' ');
        let der = fields.next().expect("certificate");
        let der: Vec<u8> = (0..der.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&der[i..i + 2], 16).expect("hex"))
            .collect();
        let certificate = Certificate::parse(&der).expect("parses");
        let shown = [
            hex(dn_oneline(&certificate.subject, 16384)),
            hex(dn_rfc2253(&certificate.subject)),
            hex(subject_alt_names(&certificate, 16383)),
            hex(policies(&certificate, b"", 16384)),
            hex(signature_algorithm_name(&certificate).map(|n| n.into())),
            hex(key_algorithm_name(&certificate).map(|n| n.into())),
        ];
        let wanted: Vec<&str> = fields.collect();
        assert_eq!(shown.as_slice(), wanted.as_slice(), "{record}");
    }
}

#[test]
fn an_outer_sequence_of_indefinite_length_is_written_with_its_length() {
    let fields = [0x30, 0x00, 0x30, 0x00, 0x03, 0x01, 0x00];
    let indefinite = [&[0x30, 0x80][..], &fields, &[0, 0, 0xaa]].concat();
    let definite = [&[0x30, 0x07][..], &fields, &[0xaa]].concat();
    assert_eq!(&*der::definite(&indefinite), &definite[..]);
    for left in [
        &indefinite[..indefinite.len() - 3],
        &[&[0x30, 0x80][..], &fields, &[0x05, 0x00, 0, 0]].concat(),
        &definite,
    ] {
        assert_eq!(&*der::definite(left), left);
    }
}

/// OpenSSL reads an indefinite length, so it complains of what is in it.
#[test]
fn an_inner_sequence_of_indefinite_length_is_looked_into() {
    // A BOOLEAN where the serial number is.
    let broken = [0x30, 0x07, 0x30, 0x80, 0x01, 0x01, 0xff, 0, 0];
    let parsed = Certificate::parse(&broken).map(drop);
    assert_eq!(parsed, Err(der::DerError::WrongTag));
}
