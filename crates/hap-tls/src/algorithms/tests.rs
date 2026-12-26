use std::fmt::Write as _;

use super::*;

/// Lists and what the reference's OpenSSL made of them, recorded with the
/// script of the compare-tls-lists skill.
const RECORDED: &str = include_str!("testdata/openssl.txt");

fn numbers(values: impl IntoIterator<Item = u16>) -> String {
    values.into_iter().fold(String::new(), |mut text, n| {
        let _ = write!(text, " {n:04x}");
        text
    })
}

fn answer(kind: &str, list: &[u8]) -> Option<String> {
    match kind {
        "c" => ciphers(list).map(|v| numbers(v.iter().map(|c| c.id))),
        "s" => ciphersuites(list).map(numbers),
        "g" => groups(list).map(|g| {
            let tuples: String = g.tuples.iter().map(|n| format!(" {n}")).collect();
            format!(" g{} t{tuples} k{}", numbers(g.ids), numbers(g.key_shares))
        }),
        _ => sigalgs(list).map(numbers),
    }
}

#[test]
fn as_openssl() {
    for line in RECORDED.lines() {
        let mut words = line.splitn(3, ' ');
        let (kind, hex, expected) = (
            words.next().unwrap_or_default(),
            words.next().unwrap_or_default(),
            words.next().unwrap_or_default(),
        );
        let list: Vec<u8> = (0..hex.len() / 2)
            .filter_map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok())
            .collect();
        let got = answer(kind, &list).map_or("err".to_string(), |s| format!("ok{s}"));
        assert_eq!(got, expected, "{kind} {:?}", String::from_utf8_lossy(&list));
    }
}

#[test]
fn defaults() {
    let all = ciphers(b"DEFAULT").expect("the default list");
    assert_eq!(all[0].name, "ECDHE-ECDSA-AES256-GCM-SHA384");
    let default = groups(b"DEFAULT").expect("the default groups");
    assert_eq!(default.tuples, [1, 2, 3, 2]);
    assert_eq!(default.key_shares, [0x11ec, 0x001d]);
    assert_eq!(groups(b"*DEFAULT"), None);
    assert_eq!(groups(b"?nothing"), Some(Groups::default()));
}

#[test]
fn what_rustls_has() {
    let selected = ciphers(b"ECDHE+AESGCM:AES128-SHA").expect("a list");
    assert_eq!(
        support::of(selected.iter().map(|c| c.id), &support::TLS12_SUITES),
        [0xc02c, 0xc030, 0xc02b, 0xc02f]
    );
    let nothing = ciphers(b"AES128-SHA").expect("a list");
    assert!(support::of(nothing.iter().map(|c| c.id), &support::TLS12_SUITES).is_empty());
}

#[test]
fn parameter_files() {
    // p = 23, g = 5
    let block =
        |name: &str, body: &str| format!("-----BEGIN {name}-----\n{body}\n-----END {name}-----\n");
    let good = block("DH PARAMETERS", "MAYCARcCAQU=");
    assert!(dh_parameters(good.as_bytes()).is_some());
    let after = format!("x\n{}{good}", block("DH PARAMETERS", "AAAA"));
    assert_eq!(
        dh_parameters(after.as_bytes()),
        Some(DhParameters {
            p: vec![23],
            g: vec![5],
            length: 0,
        })
    );
    assert!(dh_parameters(block("X9.42 DH PARAMETERS", "MAYCARcCAQU=").as_bytes()).is_none());
    // no generator
    assert!(dh_parameters(block("DH PARAMETERS", "MAMCARc=").as_bytes()).is_none());
    assert!(dh_parameters(b"").is_none());
}

#[test]
fn selections_that_leave_nothing() {
    let all = support::Selection {
        ciphers: Some(b"AES128-SHA"),
        curves: Some(b"brainpoolP512r1:?bogus"),
        sigalgs: Some(b"ed25519"),
        tls12: true,
        tls13: true,
        ..support::Selection::default()
    };
    let found: Vec<_> = all.unusable().collect();
    assert_eq!(
        found,
        [
            "ciphers with no suite that rustls has",
            "curves with no group that rustls has"
        ]
    );
    let only13 = support::Selection {
        tls12: false,
        curves: None,
        ..all
    };
    assert_eq!(only13.unusable().count(), 0);
}

#[test]
fn security_levels_hold_signatures_and_key_shares() {
    use super::support::{key_share_allowed, signature_allowed};
    let taken = |level| {
        [0x0201, 0x0403, 0x0804, 0x0807, 0x0805, 0x0601]
            .into_iter()
            .filter(|&s| signature_allowed(s, level))
            .collect::<Vec<_>>()
    };
    assert_eq!(taken(0).len(), 6);
    assert_eq!(taken(1), [0x0403, 0x0804, 0x0807, 0x0805, 0x0601]);
    assert_eq!(taken(4), [0x0805, 0x0601]);
    assert_eq!(taken(5), [0x0601]);
    let allowed = |list: &[u8], level| key_share_allowed(&groups(list).expect("list"), level);
    assert!(allowed(b"DEFAULT", 4));
    assert!(!allowed(b"DEFAULT", 5));
    assert!(allowed(b"secp521r1", 5));
    assert!(!allowed(b"*X25519:secp521r1", 5));
}
