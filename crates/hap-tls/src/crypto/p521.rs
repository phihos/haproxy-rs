//! P-521 from RustCrypto: the group `secp521r1`, signatures and their
//! verification.
//! C (OpenSSL 3.5): ecdh_kmgmt.c, ecdsa_sig.c

use p521::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p521::ecdsa::{Signature, SigningKey as EcdsaKey, VerifyingKey};
use p521::elliptic_curve::Generate as _;
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id,
};
use rustls::{Error, NamedGroup, PeerMisbehaved};
use sha2::{Digest, Sha256, Sha384, Sha512};

/// The bytes of a scalar and of a coordinate.
const SIZE: usize = 66;

pub(super) static GROUP: &dyn SupportedKxGroup = &Secp521r1;

#[derive(Debug)]
struct Secp521r1;

struct Exchange {
    secret: p521::ecdh::EphemeralSecret,
    public: Vec<u8>,
}

impl SupportedKxGroup for Secp521r1 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let secret = p521::ecdh::EphemeralSecret::try_generate()
            .map_err(|_| Error::FailedToGetRandomBytes)?;
        let public = secret.public_key().to_sec1_bytes().into_vec();
        Ok(Box::new(Exchange { secret, public }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp521r1
    }
}

impl ActiveKeyExchange for Exchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        // Only the uncompressed form is taken.
        let invalid = || Error::from(PeerMisbehaved::InvalidKeyShare);
        if peer_pub_key.first() != Some(&4) {
            return Err(invalid());
        }
        let peer = p521::PublicKey::from_sec1_bytes(peer_pub_key).map_err(|_| invalid())?;
        let shared = self.secret.diffie_hellman(&peer);
        Ok(SharedSecret::from(shared.raw_secret_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp521r1
    }
}

/// The key with this private number.
pub(super) fn private_key(scalar: &[u8]) -> Option<EcdsaKey> {
    let start = scalar.iter().position(|&b| b != 0)?;
    let scalar = &scalar[start..];
    let mut fixed = zeroize::Zeroizing::new([0; SIZE]);
    fixed[SIZE.checked_sub(scalar.len())?..].copy_from_slice(scalar);
    EcdsaKey::from_slice(fixed.as_slice()).ok()
}

/// Signs a digest of another hash than the curve's own.
pub(super) fn sign_digest(
    key: &EcdsaKey,
    digest: &[u8],
) -> Result<Signature, p521::ecdsa::signature::Error> {
    key.sign_prehash(digest)
}

/// The digest of `message`, shorter than the curve's order and so taken as the
/// number it is.
fn digest<D: Digest>(message: &[u8]) -> Vec<u8> {
    D::digest(message).to_vec()
}

/// Whether the point `key` signed `message`; an uncompressed point and `r` and
/// `s` in DER, as on the other curves.
fn verify(key: &[u8], digest: &[u8], signature: &[u8]) -> bool {
    key.first() == Some(&4)
        && VerifyingKey::from_sec1_bytes(key)
            .ok()
            .zip(Signature::from_der(signature).ok())
            .is_some_and(|(key, signature)| key.verify_prehash(digest, &signature).is_ok())
}

#[derive(Debug)]
struct Verify {
    signature: AlgorithmIdentifier,
    digest: fn(&[u8]) -> Vec<u8>,
}

impl SignatureVerificationAlgorithm for Verify {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P521
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        verify(public_key, &(self.digest)(message), signature)
            .then_some(())
            .ok_or(InvalidSignature)
    }
}

pub(super) static VERIFY_SHA256: &dyn SignatureVerificationAlgorithm = &Verify {
    signature: alg_id::ECDSA_SHA256,
    digest: digest::<Sha256>,
};
pub(super) static VERIFY_SHA384: &dyn SignatureVerificationAlgorithm = &Verify {
    signature: alg_id::ECDSA_SHA384,
    digest: digest::<Sha384>,
};
static VERIFY_SHA512: &dyn SignatureVerificationAlgorithm = &Verify {
    signature: alg_id::ECDSA_SHA512,
    digest: digest::<Sha512>,
};

pub(super) static ALL: [&dyn SignatureVerificationAlgorithm; 3] =
    [VERIFY_SHA512, VERIFY_SHA384, VERIFY_SHA256];

/// Of the handshake scheme: in TLS 1.3 only the first counts.
pub(super) static SCHEME_SHA512: [&dyn SignatureVerificationAlgorithm; 1] = [VERIFY_SHA512];

/// For the signature checks of certificates which name SHA-1.
pub(super) fn verify_digest(key: &[u8], digest: &[u8], signature: &[u8]) -> bool {
    verify(key, digest, signature)
}

#[cfg(test)]
mod tests;
