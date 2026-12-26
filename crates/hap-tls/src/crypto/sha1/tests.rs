//! That the chain accepts and refuses as the reference does is the matter of
//! the recorded cases in `server/tests.rs`; here, what reaches the functions.

use super::*;
use crate::pem::Reader;
use crate::server::info::Info;
use crate::x509::Certificate;

const CASES: &str = include_str!("../../server/testdata/certificates/cases.txt");

/// The leaf of the case and the intermediate which signed it.
fn case(name: &str) -> (Info, Info) {
    let title = format!("\ncase {name} level=0 ");
    let (_, rest) = CASES.split_once(&title).expect(name);
    let (_, sent) = rest.split_once("sent\n").expect(name);
    let mut blocks = Reader::new(sent.as_bytes());
    let mut next = || {
        let block = blocks.next_block().expect(name);
        Info::new(Certificate::parse(&block.data).expect(name)).expect(name)
    };
    (next(), next())
}

fn signed(subject: &Info, issuer: &Info, signature: &[u8]) -> bool {
    sha1_signed(
        &subject.signature.algorithm,
        &issuer.key_algorithm,
        &issuer.certificate.public_key.key,
        &subject.signature.body,
        signature,
    )
}

#[test]
fn a_signature_is_good_only_for_its_key_and_message() {
    for name in ["rsa sha1 leaf", "p256 sha1 leaf", "p384 sha1 leaf"] {
        let (leaf, issuer) = case(name);
        let good = &leaf.signature.bytes;
        assert!(signed(&leaf, &issuer, good), "{name}");
        // The key of another, and the same with a digest which is not SHA-1.
        assert!(!signed(&leaf, &leaf, good), "{name}");
        assert!(!signed(&issuer, &issuer, good), "{name}");
        for at in 0..good.len() {
            let mut changed = good.clone();
            changed[at] ^= 1;
            assert!(!signed(&leaf, &issuer, &changed), "{name} at {at}");
            assert!(!signed(&leaf, &issuer, &good[..at]), "{name} to {at}");
        }
        assert!(!signed(&leaf, &issuer, &[good.as_slice(), &[0]].concat()));
    }
}

#[test]
fn any_key_is_taken_or_refused_without_panic() {
    for name in ["rsa sha1 leaf", "p256 sha1 leaf", "p384 sha1 leaf"] {
        let (leaf, issuer) = case(name);
        let key = &issuer.certificate.public_key.key;
        let check = |key: &[u8]| {
            sha1_signed(
                &leaf.signature.algorithm,
                &issuer.key_algorithm,
                key,
                &leaf.signature.body,
                &leaf.signature.bytes,
            )
        };
        for at in 0..key.len() {
            assert!(!check(&key[..at]), "{name} to {at}");
            let mut changed = key.to_vec();
            changed[at] ^= 0x80;
            check(&changed);
        }
    }
}

#[test]
fn the_parameters_of_an_algorithm() {
    let identifier = |parameters: &[u8]| [b"\x06\x09", RSA[0], parameters].concat();
    for good in [&b""[..], b"\x05\x00", b"\x30\x00"] {
        assert_eq!(algorithm_of(&identifier(good)).expect("taken"), RSA[0]);
    }
    for bad in [
        &b"\x05\x01\x00"[..],
        b"\x05\x00\x05\x00",
        b"\x04\x00",
        b"\x05",
    ] {
        assert!(algorithm_of(&identifier(bad)).is_err(), "{bad:x?}");
    }
    for at in 0..identifier(b"").len() {
        assert!(algorithm_of(&identifier(b"")[..at]).is_err());
    }
}

/// The smallest modulus graviola takes has 2048 bits, so the padding of a
/// signature is always long enough; a number not below it is refused.
#[test]
fn the_public_operation() {
    // 3^3 mod 35, and numbers at and above the modulus.
    assert_eq!(public_operation(&[35], &[3], &[3]), Some(vec![27]));
    assert_eq!(public_operation(&[35], &[3], &[35]), None);
    assert_eq!(public_operation(&[35], &[3], &[36]), None);
    assert_eq!(public_operation(&[34], &[3], &[3]), None);
}
