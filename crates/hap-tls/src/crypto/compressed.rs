//! EC public keys written as compressed or hybrid points, which OpenSSL takes
//! in certificates and the verification algorithms here do not: they are given
//! the point written out. Only public values are computed with.
//! C (OpenSSL 3.5): crypto/ec/ecp_oct.c: ossl_ec_GFp_simple_oct2point()

use bp256::BrainpoolP256r1;
use bp384::BrainpoolP384r1;
use k256::Secp256k1;
use k256::elliptic_curve::sec1::{FromSec1Point, ModulusSize, ToSec1Point};
use k256::elliptic_curve::{AffinePoint, CurveArithmetic, FieldBytesSize, PublicKey};
use p256::NistP256;
use p384::NistP384;
use p521::NistP521;
use rustls::pki_types::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm};

/// The point `key` of the curve written with both coordinates.
fn written_out<C>(key: &[u8]) -> Option<Vec<u8>>
where
    C: CurveArithmetic,
    FieldBytesSize<C>: ModulusSize,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
{
    let point = match key.split_first()? {
        // The hybrid form has both coordinates, and says which `y` it is.
        (&form @ (6 | 7), rest) if rest.last()? & 1 == form & 1 => {
            let written = [&[4][..], rest].concat();
            PublicKey::<C>::from_sec1_bytes(&written).ok()?
        }
        (2 | 3, _) => PublicKey::<C>::from_sec1_bytes(key).ok()?,
        _ => return None,
    };
    Some(point.to_sec1_point(false).as_bytes().to_vec())
}

/// A point of one curve, written out.
type WrittenOut = fn(&[u8]) -> Option<Vec<u8>>;

/// The content of `AlgorithmIdentifier`s of EC keys ends in the curve's OID.
const CURVES: [(&[u8], WrittenOut); 6] = [
    (b"\x2a\x86\x48\xce\x3d\x03\x01\x07", written_out::<NistP256>),
    (b"\x2b\x81\x04\x00\x22", written_out::<NistP384>),
    (b"\x2b\x81\x04\x00\x23", written_out::<NistP521>),
    (b"\x2b\x81\x04\x00\x0a", written_out::<Secp256k1>),
    (
        b"\x2b\x24\x03\x03\x02\x08\x01\x01\x07",
        written_out::<BrainpoolP256r1>,
    ),
    (
        b"\x2b\x24\x03\x03\x02\x08\x01\x01\x0b",
        written_out::<BrainpoolP384r1>,
    ),
];

#[derive(Debug)]
struct AnyPoint {
    base: &'static dyn SignatureVerificationAlgorithm,
    write_out: fn(&[u8]) -> Option<Vec<u8>>,
}

impl SignatureVerificationAlgorithm for AnyPoint {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.base.public_key_alg_id()
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.base.signature_alg_id()
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let written = match public_key.first() {
            Some(4) | None => None,
            _ => (self.write_out)(public_key),
        };
        let key = written.as_deref().unwrap_or(public_key);
        self.base.verify_signature(key, message, signature)
    }
}

/// `algorithm`, which takes every way of writing its point if it is of ECDSA.
/// Each call leaks: for the list of algorithms, which is made once.
pub(super) fn any_point(
    algorithm: &'static dyn SignatureVerificationAlgorithm,
) -> &'static dyn SignatureVerificationAlgorithm {
    let id = algorithm.public_key_alg_id();
    let found = CURVES
        .iter()
        .find(|(curve, _)| id.as_ref().ends_with(curve));
    match found {
        Some(&(_, write_out)) => Box::leak(Box::new(AnyPoint {
            base: algorithm,
            write_out,
        })),
        None => algorithm,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_compressed_point_is_written_out() {
        // The generator of P-256.
        let x = [
            0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
            0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45,
            0xd8, 0x98, 0xc2, 0x96,
        ];
        let compressed = [&[3][..], &x].concat();
        let full = written_out::<NistP256>(&compressed).expect("a point");
        assert_eq!((full.len(), full[0], &full[1..33]), (65, 4, &x[..]));
        let mut hybrid = full.clone();
        hybrid[0] = 6 | (full[64] & 1);
        assert_eq!(written_out::<NistP256>(&hybrid), Some(full));
        assert_eq!(written_out::<NistP256>(&[2; 5]), None);
    }
}
