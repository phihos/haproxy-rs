//! ML-DSA (FIPS 204): private keys as PKCS#8 writes them, signatures of
//! TLS 1.3 and of certificates. All of it is the `ml-dsa` crate's work.
//! C (OpenSSL 3.5): ml_dsa_codecs.c: ossl_ml_dsa_d2i_PKCS8(), t1_lib.c

use std::fmt;
use std::sync::Arc;

use ::ml_dsa::{
    EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa44, MlDsa65, MlDsa87,
    MlDsaParams, Seed, Signature, VerifyingKey,
};
use rustls::pki_types::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm};
use rustls::sign::{Signer, SigningKey};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};
use shake::{ExtendableOutput, Update, XofReader};
use zeroize::Zeroizing;

use crate::x509::der::{self, Der, DerError};

/// The content of the `privateKey` OCTET STRING: a seed, the expanded key or
/// both, which then have to belong together.
pub(crate) struct Secret {
    expanded: Expanded,
    public: Vec<u8>,
}

enum Expanded {
    L44(Box<ExpandedSigningKey<MlDsa44>>),
    L65(Box<ExpandedSigningKey<MlDsa65>>),
    L87(Box<ExpandedSigningKey<MlDsa87>>),
}

/// `[0]`, the seed alone.
const SEED: u8 = 0x80;

/// The key of the parameter set `set` (44, 65 or 87) in `inner`.
pub(crate) fn private_key(set: u8, inner: &[u8]) -> Option<Secret> {
    let (seed, expanded) = choice(inner).ok()?;
    let (public, expanded) = match set {
        44 => {
            let (key, public) = of_set::<MlDsa44>(seed, expanded, 4, 4, 2)?;
            (public, Expanded::L44(key))
        }
        65 => {
            let (key, public) = of_set::<MlDsa65>(seed, expanded, 6, 5, 4)?;
            (public, Expanded::L65(key))
        }
        87 => {
            let (key, public) = of_set::<MlDsa87>(seed, expanded, 8, 7, 2)?;
            (public, Expanded::L87(key))
        }
        _ => return None,
    };
    Some(Secret { expanded, public })
}

/// The seed and the expanded key, as far as they are written.
#[allow(clippy::type_complexity)]
fn choice(inner: &[u8]) -> Result<(Option<&[u8]>, Option<&[u8]>), DerError> {
    let mut outer = Der::new(inner);
    let value = outer.any()?;
    outer.end()?;
    let [tag, ..] = value.whole else {
        return Err(DerError::WrongTag);
    };
    match *tag {
        SEED => Ok((Some(value.content), None)),
        der::OCTET_STRING => Ok((None, Some(value.content))),
        der::SEQUENCE => {
            let mut both = Der::new(value.content);
            let seed = both.expect(der::OCTET_STRING)?.content;
            let expanded = both.expect(der::OCTET_STRING)?.content;
            both.end()?;
            Ok((Some(seed), Some(expanded)))
        }
        _ => Err(DerError::WrongTag),
    }
}

/// The key and its public half, on the `k` by `l` of a set whose secret
/// numbers are at most `eta` off zero.
fn of_set<P: MlDsaParams>(
    seed: Option<&[u8]>,
    expanded: Option<&[u8]>,
    k: usize,
    l: usize,
    eta: u8,
) -> Option<(Box<ExpandedSigningKey<P>>, Vec<u8>)> {
    let from_seed = match seed {
        Some(seed) => {
            let seed = Zeroizing::new(Seed::try_from(seed).ok()?);
            Some(Box::new(ExpandedSigningKey::<P>::from_seed(&seed)))
        }
        None => None,
    };
    let key = match (from_seed, expanded) {
        (Some(key), None) => key,
        (from_seed, Some(written)) => {
            let bytes = Zeroizing::new(ExpandedSigningKeyBytes::<P>::try_from(written).ok()?);
            if !in_range(written, k + l, eta) {
                return None;
            }
            // Deprecated for it takes what nothing has checked: the range is
            // checked above, the hash of the public key below.
            #[allow(deprecated)]
            let key = Box::new(ExpandedSigningKey::<P>::from_expanded(&bytes));
            #[allow(deprecated)]
            let other = from_seed.is_some_and(|k| k.to_expanded()[..] != *written);
            if other {
                return None;
            }
            key
        }
        (None, None) => return None,
    };
    let public = key.verifying_key().encode().to_vec();
    // `tr`, the hash of the public key, stands after `rho` and `K`.
    if let Some(written) = expanded {
        let mut hash = shake::Shake256::default();
        hash.update(&public);
        let mut tr = [0; 64];
        hash.finalize_xof().read(&mut tr);
        if written.get(64..128) != Some(&tr[..]) {
            return None;
        }
    }
    Some((key, public))
}

/// Whether the `count` polynomials of `s1` and `s2`, which begin after `rho`,
/// `K` and `tr`, hold numbers from 0 to `2 eta`. All of them are looked at.
fn in_range(expanded: &[u8], count: usize, eta: u8) -> bool {
    let width = if eta == 2 { 3 } else { 4 };
    let Some(numbers) = expanded.get(128..128 + count * 32 * width) else {
        return false;
    };
    let mut good = true;
    let (mut held, mut bits) = (0_u32, 0);
    for &byte in numbers {
        held |= u32::from(byte) << bits;
        bits += 8;
        while bits >= width {
            good &= (held & ((1 << width) - 1)) <= u32::from(eta) * 2;
            held >>= width;
            bits -= width;
        }
    }
    good
}

impl Secret {
    /// The public key as a certificate has it.
    pub(crate) fn public(&self) -> &[u8] {
        &self.public
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlDsa")
    }
}

/// A signing key: TLS 1.3 alone has a scheme for it, so that before it none
/// is ever chosen.
#[derive(Debug)]
struct Key {
    secret: Arc<Secret>,
    scheme: SignatureScheme,
    tls13: bool,
}

pub(crate) fn signing_key(set: u8, secret: Secret, tls13: bool) -> Arc<dyn SigningKey> {
    Arc::new(Key {
        secret: Arc::new(secret),
        scheme: scheme(set),
        tls13,
    })
}

/// The scheme of TLS 1.3 of a parameter set.
pub(crate) fn scheme(set: u8) -> SignatureScheme {
    SignatureScheme::from(match set {
        44 => 0x0904,
        65 => 0x0905,
        _ => 0x0906,
    })
}

impl SigningKey for Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        (self.tls13 && offered.contains(&self.scheme)).then(|| {
            Box::new(Signing {
                secret: self.secret.clone(),
                scheme: self.scheme,
            }) as Box<dyn Signer>
        })
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        // rustls has no number of its own; no suite of TLS 1.2 takes it.
        SignatureAlgorithm::Unknown(9)
    }
}

#[derive(Debug)]
struct Signing {
    secret: Arc<Secret>,
    scheme: SignatureScheme,
}

impl Signer for Signing {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let failed = || Error::General("signing failed".to_string());
        let rng = &mut getrandom::SysRng;
        // With the empty context string, as TLS 1.3 has it.
        macro_rules! signed {
            ($key:expr) => {
                $key.sign_randomized(message, b"", rng)
                    .map_err(|_| failed())?
                    .encode()
                    .to_vec()
            };
        }
        Ok(match &self.secret.expanded {
            Expanded::L44(key) => signed!(key),
            Expanded::L65(key) => signed!(key),
            Expanded::L87(key) => signed!(key),
        })
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

#[derive(Debug)]
struct Verify {
    set: u8,
    identifier: &'static [u8],
}

/// Verification with the three parameter sets; the identifiers are the OID of
/// each, for the key and for the signature alike.
pub(crate) static VERIFY: [&dyn SignatureVerificationAlgorithm; 3] = [
    &Verify {
        set: 44,
        identifier: b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11",
    },
    &Verify {
        set: 65,
        identifier: b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12",
    },
    &Verify {
        set: 87,
        identifier: b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13",
    },
];

fn verified<P: MlDsaParams>(key: &[u8], message: &[u8], signature: &[u8]) -> Option<bool> {
    let key = EncodedVerifyingKey::<P>::try_from(key).ok()?;
    let signature = Signature::<P>::try_from(signature).ok()?;
    Some(VerifyingKey::<P>::decode(&key).verify_with_context(message, b"", &signature))
}

impl SignatureVerificationAlgorithm for Verify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let good = match self.set {
            44 => verified::<MlDsa44>(public_key, message, signature),
            65 => verified::<MlDsa65>(public_key, message, signature),
            _ => verified::<MlDsa87>(public_key, message, signature),
        };
        good.unwrap_or(false)
            .then_some(())
            .ok_or(InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(self.identifier)
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(self.identifier)
    }
}
