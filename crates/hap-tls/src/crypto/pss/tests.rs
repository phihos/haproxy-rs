use super::*;
use crate::crypto::testing::{case, hex};

fn made(hash: Hash, mask: Hash, salt: usize) -> Params {
    Params { hash, mask, salt }
}

#[test]
fn signatures_of_openssl() {
    use Hash::*;
    let case = case(include_str!("../testdata/pss.txt"));
    let (message, public) = (case("message"), case("public"));
    for (name, params) in [
        ("sha256-sha256-32", made(Sha256, Sha256, 32)),
        ("sha384-sha384-48", made(Sha384, Sha384, 48)),
        ("sha512-sha512-64", made(Sha512, Sha512, 64)),
        ("sha256-sha256-0", made(Sha256, Sha256, 0)),
        ("sha256-sha256-222", made(Sha256, Sha256, 222)),
        ("sha1-sha1-20", made(Sha1, Sha1, 20)),
        ("sha224-sha224-28", made(Sha224, Sha224, 28)),
        ("sha256-sha1-32", made(Sha256, Sha1, 32)),
    ] {
        let signature = case(name);
        assert!(verify(&public, &message, &signature, params), "{name}");
        assert!(!verify(&public, b"other", &signature, params), "{name}");
        let salt = Params {
            salt: params.salt + 1,
            ..params
        };
        assert!(!verify(&public, &message, &signature, salt), "{name}");
        let mut damaged = signature.clone();
        damaged[100] ^= 1;
        assert!(!verify(&public, &message, &damaged, params), "{name}");
        assert!(
            !verify(&public, &message, &signature[1..], params),
            "{name}"
        );
    }
}

#[test]
fn what_is_signed_here_verifies_and_a_restriction_holds() {
    let case = case(include_str!("../testdata/pss.txt"));
    let (message, public) = (case("message"), case("public"));
    let key = PrivateKeyDer::Pkcs8(case("pkcs8").into());
    let any = signing_key(&key, None).expect("the key");
    for ((scheme, _), verify) in SCHEMES.into_iter().zip(&VERIFY) {
        let signer = any
            .choose_scheme(&[SignatureScheme::from(scheme)])
            .expect("the scheme");
        let signature = signer.sign(&message).expect("signed");
        assert!(
            verify[0]
                .verify_signature(&public, &message, &signature)
                .is_ok()
        );
    }
    assert!(
        any.choose_scheme(&[SignatureScheme::RSA_PSS_SHA256])
            .is_none()
    );
    // sha384, mgf1 with sha384, a salt of 48 bytes at least.
    let parameters = hex("a00f300d06096086480165030402020500\
                          a11c301a06092a864886f70d010108300d06096086480165030402020500\
                          a203020130");
    let only = signing_key(&key, Some(&parameters)).expect("the key");
    let all = [0x0809, 0x080a, 0x080b].map(SignatureScheme::from);
    let chosen = only.choose_scheme(&all).expect("one of them");
    assert_eq!(u16::from(chosen.scheme()), 0x080a);
    // Parameters left out are SHA-1, which no scheme has.
    let none = signing_key(&key, Some(&[])).expect("the key");
    assert!(none.choose_scheme(&all).is_none());
}
