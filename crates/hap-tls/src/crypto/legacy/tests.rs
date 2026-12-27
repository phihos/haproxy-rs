use rustls::SignatureScheme;

use super::*;
use crate::crypto::{ALGORITHMS, signing_key};
use crate::store::key::{PassPhrases, read};
use crate::x509::Certificate;

struct None_;

impl PassPhrases for None_ {
    fn next(&mut self, _: usize) -> Option<Vec<u8>> {
        None
    }
}

fn certificate(pem: &[u8]) -> Certificate {
    let block = crate::pem::Reader::new(pem).next_block().expect("block");
    Certificate::parse(&block.data).expect("certificate")
}

#[test]
fn signs_and_verifies_with_sha1_and_sha224() {
    for (key, certificate_pem, schemes) in [
        (
            &include_bytes!("../../store/testdata/rsa.key")[..],
            &include_bytes!("../../store/testdata/rsa.crt")[..],
            [RSA_SHA1, RSA_SHA224],
        ),
        (
            include_bytes!("../../store/testdata/p384.key"),
            include_bytes!("../../store/testdata/p384.crt"),
            [ECDSA_SHA1, ECDSA_SHA224],
        ),
        (
            include_bytes!("../../store/testdata/leaf.key"),
            include_bytes!("../../store/testdata/leaf.crt"),
            [ECDSA_SHA1, ECDSA_SHA224],
        ),
    ] {
        let key = read(key, &mut None_).expect("key");
        let public = certificate(certificate_pem).public_key;
        let signing = signing_key(&key, &public, false).expect("signing key");
        let newer = signing_key(&key, &public, true).expect("signing key");
        for scheme in schemes {
            let scheme = SignatureScheme::from(scheme);
            assert!(newer.choose_scheme(&[scheme]).is_none());
            let signer = signing.choose_scheme(&[scheme]).expect("scheme");
            let signature = signer.sign(b"message").expect("signature");
            let (_, algorithms) = ALGORITHMS
                .mapping
                .iter()
                .find(|(s, _)| *s == scheme)
                .expect("mapping");
            let verified = |message: &[u8]| {
                algorithms
                    .iter()
                    .any(|a| a.verify_signature(&public.key, message, &signature).is_ok())
            };
            assert!(verified(b"message"), "{scheme:?}");
            assert!(!verified(b"other"), "{scheme:?}");
        }
    }
}
