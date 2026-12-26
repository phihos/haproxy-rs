use super::*;
use crate::crypto::testing::{case, hex};

#[test]
fn signatures_of_openssl_and_ours_verify() {
    let case = case(include_str!("../testdata/p521.txt"));
    let (message, public) = (case("message"), case("public"));
    for (algorithm, name) in [
        (VERIFY_SHA256, "sha256"),
        (VERIFY_SHA384, "sha384"),
        (VERIFY_SHA512, "sha512"),
    ] {
        let signature = case(name);
        assert!(
            algorithm
                .verify_signature(&public, &message, &signature)
                .is_ok()
        );
        assert!(
            algorithm
                .verify_signature(&public, b"other", &signature)
                .is_err()
        );
        let mut damaged = signature.clone();
        *damaged.last_mut().expect("a signature") ^= 1;
        assert!(
            algorithm
                .verify_signature(&public, &message, &damaged)
                .is_err()
        );
    }
    let key = private_key(&case("scalar")).expect("the key");
    let signed = sign_digest(&key, &Sha256::digest(&message)).expect("signed");
    let signed = signed.to_der();
    assert!(verify_digest(
        &public,
        &Sha256::digest(&message),
        signed.as_bytes()
    ));
}

#[test]
fn agreement_as_openssl() {
    let case = case(include_str!("../testdata/p521.txt"));
    let ours = ::p521::SecretKey::from_slice(&case("scalar")).expect("the key");
    let peer = ::p521::PublicKey::from_sec1_bytes(&case("peer")).expect("the point");
    let shared = ::p521::ecdh::diffie_hellman(ours.to_nonzero_scalar(), peer.as_affine());
    assert_eq!(shared.raw_secret_bytes().as_slice(), case("shared"));

    // Both sides of the group as rustls uses it.
    let first = GROUP.start().expect("a key");
    let second = GROUP.start().expect("a key");
    let (one, two) = (first.pub_key().to_vec(), second.pub_key().to_vec());
    assert_eq!(one.len(), 133);
    let a = first.complete(&two).expect("agreed");
    let b = second.complete(&one).expect("agreed");
    assert_eq!(a.secret_bytes(), b.secret_bytes());
    assert_eq!(a.secret_bytes().len(), SIZE);
}

#[test]
fn points_that_are_none() {
    let public = hex("04").into_iter().chain([1; 132]).collect::<Vec<_>>();
    for bad in [&[][..], &[0], &[4; 3], &public, &[2; 67]] {
        let exchange = GROUP.start().expect("a key");
        assert!(exchange.complete(bad).is_err(), "{bad:?}");
    }
}
