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
            let other = &scalar(at + 40)[48 - $size..];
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

            let peer = $curve::ecdsa::SigningKey::from_slice(other).unwrap();
            let peer_public = peer.verifying_key().to_sec1_point(false);
            let peer_public = peer_public.as_bytes();
            let shared = params.agree(own, peer_public).unwrap();
            assert_eq!(shared, params.agree(other, public).unwrap());
            let scalar = $curve::NonZeroScalar::try_from(own).unwrap();
            let theirs = $curve::PublicKey::from_sec1_bytes(peer_public).unwrap();
            let expected = $curve::ecdh::diffie_hellman(scalar, theirs.as_affine());
            assert_eq!(shared, expected.raw_secret_bytes().to_vec());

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

/// The base point of every curve of the table is on it and has the order given.
#[test]
fn table() {
    for named in table::CURVES {
        let params = named.params();
        assert!(params.on_curve(&params.gx, &params.gy), "{}", named.oid);
        let point = params.encode(&params.gx, &params.gy).unwrap();
        // (n - 1) G is the negative of G.
        let below = params.n.wrapping_sub(&U704::ONE).to_be_bytes();
        let negated = params.agree(&below, &point).unwrap();
        assert_eq!(negated, params.bytes(&params.gx).unwrap(), "{}", named.oid);
        assert!(params.agree(&params.n.to_be_bytes(), &point).is_none());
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
