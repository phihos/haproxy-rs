//! The general arithmetic against that of the curve crates.

use p256::ecdsa::signature::hazmat::PrehashSigner;

use super::*;
use crate::jose::{DecryptKey, EcCurve};

fn scalar(at: u8) -> [u8; 48] {
    let mut out = [0x5a; 48];
    out[0] = 0;
    out[47] = at;
    out
}

macro_rules! against {
    ($curve:ident, $name:expr, $size:expr) => {{
        let params = Named::by_name($name).unwrap().params();
        for at in 1..20u8 {
            let own = &scalar(at)[48 - $size..];
            let key = $curve::ecdsa::SigningKey::from_slice(own).unwrap();
            let public = key.verifying_key().to_sec1_point(false);
            let public = public.as_bytes();
            let point = params.decode(public).unwrap();
            let digest = [at; 32];
            let signature: $curve::ecdsa::Signature = key.sign_prehash(&digest).unwrap();
            let mut signature = signature.to_bytes().to_vec();
            let (r, s) = signature.split_at($size);
            assert!(params.verify(&point, &digest, r, s));
            assert!(!params.verify(&point, &[at + 1; 32], r, s));
            signature[5] ^= 1;
            let (r, s) = signature.split_at($size);
            assert!(!params.verify(&point, &digest, r, s));

            let compressed = key.verifying_key().to_sec1_point(true);
            assert_eq!(params.decode(compressed.as_bytes()), Some(point));
        }
    }};
}

#[test]
fn crates_agree() {
    against!(p256, b"P-256", 32);
    against!(p384, b"P-384", 48);
    against!(k256, b"secp256k1", 32);
}

/// The base point of every curve of the table is on it.
#[test]
fn table() {
    for named in table::CURVES {
        let params = named.params();
        assert!(params.on_curve(&params.gx, &params.gy), "{}", named.oid);
        let compressed = [
            &[2 + u8::from(bool::from(params.gy.is_odd()))][..],
            &params.bytes(&params.gx).unwrap(),
        ]
        .concat();
        let decoded = params.decode(&compressed);
        assert_eq!(decoded, Some((params.gx, params.gy)), "{}", named.oid);
    }
}

/// The brainpool crates take the points of the table: one times the base point
/// is the base point.
#[test]
fn brainpool() {
    for name in [&b"brainpoolP256r1"[..], b"brainpoolP384r1"] {
        let curve = EcCurve::by_name(name).unwrap();
        assert!(!matches!(curve, EcCurve::Other(_)));
        let params = curve.params().unwrap();
        let x = params.bytes(&params.gx).unwrap();
        let base = params.encode(&params.gx, &params.gy).unwrap();
        let key = DecryptKey::from_ec(curve, Some(&[1])).unwrap();
        assert_eq!(key.ecdh(curve, &base), Some(x));
    }
}

/// A private number is taken modulo the order, whatever its size.
#[test]
fn reduced() {
    for name in [
        &b"P-256"[..],
        b"P-384",
        b"P-521",
        b"secp256k1",
        b"brainpoolP256r1",
        b"brainpoolP384r1",
    ] {
        let curve = EcCurve::by_name(name).unwrap();
        let params = curve.params().unwrap();
        let x = params.bytes(&params.gx).unwrap();
        let base = params.encode(&params.gx, &params.gy).unwrap();
        // The order plus one, after some zeros.
        let above = params.n.wrapping_add(&U704::ONE).to_be_bytes();
        let above = [&[0; 40][..], &above].concat();
        let key = DecryptKey::from_ec(curve, Some(&above)).unwrap();
        assert_eq!(key.ecdh(curve, &base), Some(x));
    }
}

/// A private key on a curve which only public values are computed with is
/// known as such, and decrypts nothing.
#[test]
fn private_key_without_a_crate() {
    let curve = EcCurve::by_name(b"P-224").unwrap();
    assert!(!curve.private_supported());
    let params = curve.params().unwrap();
    let base = params.encode(&params.gx, &params.gy).unwrap();
    let key = DecryptKey::from_ec(curve, Some(&[1])).unwrap();
    assert!(!key.supported());
    assert_eq!(key.ecdh(curve, &base), None);
}
