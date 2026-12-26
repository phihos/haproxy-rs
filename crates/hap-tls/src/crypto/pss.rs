//! RSASSA-PSS as OpenSSL does it beyond what rustls-graviola has: keys of
//! their own kind (`rsassaPss`), which may restrict what they sign with, and
//! signatures with any salt, which certificates have.
//! C (OpenSSL 3.5): rsa_ameth.c: rsa_pss_get_param(), rsa_pss_verify_param(),
//! rsa_pss.c: RSA_verify_PKCS1_PSS_mgf1()

use std::sync::Arc;

use graviola::signing::rsa::SigningKey as Rsa;
use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm, alg_id,
};
use rustls::sign::{Signer, SigningKey};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};

use super::rsapublic;
use crate::x509::der::{self, Der, DerError, context, magnitude};

/// `id-RSASSA-PSS`
const PSS: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a";
/// `id-mgf1`
const MGF1: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x08";

/// The hashes, by the content of their OID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Hash {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn of(oid: &[u8]) -> Option<Hash> {
        Some(match oid {
            b"\x2b\x0e\x03\x02\x1a" => Hash::Sha1,
            b"\x60\x86\x48\x01\x65\x03\x04\x02\x04" => Hash::Sha224,
            b"\x60\x86\x48\x01\x65\x03\x04\x02\x01" => Hash::Sha256,
            b"\x60\x86\x48\x01\x65\x03\x04\x02\x02" => Hash::Sha384,
            b"\x60\x86\x48\x01\x65\x03\x04\x02\x03" => Hash::Sha512,
            _ => return None,
        })
    }

    pub(super) fn size(self) -> usize {
        match self {
            Hash::Sha1 => 20,
            Hash::Sha224 => 28,
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }

    pub(super) fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        fn of<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut hash = D::new();
            for part in parts {
                hash.update(part);
            }
            hash.finalize().to_vec()
        }
        match self {
            Hash::Sha1 => of::<::sha1::Sha1>(parts),
            Hash::Sha224 => of::<Sha224>(parts),
            Hash::Sha256 => of::<Sha256>(parts),
            Hash::Sha384 => of::<Sha384>(parts),
            Hash::Sha512 => of::<Sha512>(parts),
        }
    }
}

/// `RSASSA-PSS-params`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Params {
    pub hash: Hash,
    pub mask: Hash,
    pub salt: usize,
}

/// The hash of an `AlgorithmIdentifier`.
fn hash_of(identifier: &mut Der) -> Result<Hash, DerError> {
    let mut fields = identifier.enter(der::SEQUENCE)?;
    let hash = Hash::of(fields.expect(der::OID)?.content).ok_or(DerError::WrongTag)?;
    if !fields.is_empty() {
        fields.any()?;
    }
    Ok(hash)
}

/// The parameters in the content of their SEQUENCE; what is left out is SHA-1
/// and a salt of 20 bytes.
fn params(content: &[u8]) -> Result<Params, DerError> {
    let mut fields = Der::new(content);
    let mut found = Params {
        hash: Hash::Sha1,
        mask: Hash::Sha1,
        salt: 20,
    };
    if let Some(value) = fields.optional(context(0))? {
        found.hash = hash_of(&mut Der::new(value.content))?;
    }
    if let Some(value) = fields.optional(context(1))? {
        let mut function = Der::new(value.content).enter(der::SEQUENCE)?;
        if function.expect(der::OID)?.content != MGF1 {
            return Err(DerError::WrongTag);
        }
        found.mask = hash_of(&mut function)?;
    }
    if let Some(value) = fields.optional(context(2))? {
        let number = Der::new(value.content).expect(der::INTEGER)?.content;
        let number = magnitude(number);
        if number.len() > 2 {
            return Err(DerError::WrongTag);
        }
        found.salt = number.iter().fold(0, |n, &b| n << 8 | usize::from(b));
    }
    if let Some(value) = fields.optional(context(3))? {
        // Only the trailer of one byte 0xbc is defined.
        if Der::new(value.content).expect(der::INTEGER)?.content != [1] {
            return Err(DerError::WrongTag);
        }
    }
    fields.end()?;
    Ok(found)
}

/// What the parameters of a key, the content of their SEQUENCE, allow: `None`
/// for any, `Err` for none that can be told.
pub(super) fn restriction(parameters: Option<&[u8]>) -> Result<Option<Params>, DerError> {
    parameters.map(params).transpose()
}

/// Whether a signature with `used` is one the key may make.
fn allows(restriction: Option<Params>, used: Params) -> bool {
    restriction
        .is_none_or(|key| key.hash == used.hash && key.mask == used.mask && used.salt >= key.salt)
}

/// `EMSA-PSS-VERIFY` (RFC 8017, 9.1.2) of `message` against the public
/// operation of the signature.
fn verify(key: &[u8], message: &[u8], signature: &[u8], params: Params) -> bool {
    let Some((block, bits)) = rsapublic::open(key, signature) else {
        return false;
    };
    // The encoded message is one bit shorter than the modulus.
    let used = bits - 1;
    let length = used.div_ceil(8);
    let Some(skip) = block.len().checked_sub(length) else {
        return false;
    };
    let (before, encoded) = block.split_at(skip);
    let size = params.hash.size();
    let top = 0xff_u8 >> (8 * length - used);
    let Some(masked_length) = length.checked_sub(size + 1) else {
        return false;
    };
    if before.iter().any(|&b| b != 0)
        || masked_length < params.salt + 1
        || encoded[length - 1] != 0xbc
        || encoded[0] & !top != 0
    {
        return false;
    }
    let (masked, rest) = encoded.split_at(masked_length);
    let hashed = &rest[..size];
    let mut data = masked.to_vec();
    for (counter, chunk) in data.chunks_mut(params.mask.size()).enumerate() {
        let counter = u32::try_from(counter).unwrap_or(u32::MAX).to_be_bytes();
        let mask = params.mask.digest(&[hashed, &counter]);
        chunk.iter_mut().zip(mask).for_each(|(b, m)| *b ^= m);
    }
    data[0] &= top;
    let (zeros, salted) = data.split_at(masked_length - params.salt - 1);
    let Some((&1, salt)) = salted.split_first() else {
        return false;
    };
    if zeros.iter().any(|&b| b != 0) {
        return false;
    }
    let digest = params.hash.digest(&[message]);
    params.hash.digest(&[&[0; 8], &digest, salt]) == hashed
}

/// [`verify`] as a handshake has it: the salt is as long as the digest.
pub(super) fn verify_salted(key: &[u8], message: &[u8], signature: &[u8], hash: Hash) -> bool {
    let params = Params {
        hash,
        mask: hash,
        salt: hash.size(),
    };
    verify(key, message, signature, params)
}

/// The content of an `AlgorithmIdentifier`, as its OID and the content of the
/// parameters when they are a SEQUENCE.
fn identifier(content: &[u8]) -> Result<(&[u8], Option<&[u8]>), DerError> {
    let mut fields = Der::new(content);
    let oid = fields.expect(der::OID)?.content;
    if fields.is_empty() {
        return Ok((oid, None));
    }
    let parameters = fields.expect(der::SEQUENCE)?.content;
    fields.end()?;
    Ok((oid, Some(parameters)))
}

/// Whether `key`, of the kind `key_algorithm` names, signed `message` with
/// RSASSA-PSS as `signature_algorithm` says; both are the content of an
/// `AlgorithmIdentifier`.
pub(super) fn signed(
    signature_algorithm: &[u8],
    key_algorithm: &[u8],
    key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    let Ok((PSS, Some(parameters))) = identifier(signature_algorithm) else {
        return false;
    };
    let Ok(used) = params(parameters) else {
        return false;
    };
    let fits = key_algorithm == alg_id::RSA_ENCRYPTION.as_ref()
        || matches!(identifier(key_algorithm), Ok((PSS, of_key))
            if restriction(of_key).is_ok_and(|r| allows(r, used)));
    fits && verify(key, message, signature, used)
}

/// The three schemes for keys of this kind, `rsa_pss_pss_*`.
pub(super) const SCHEMES: [(u16, Hash); 3] = [
    (0x0809, Hash::Sha256),
    (0x080a, Hash::Sha384),
    (0x080b, Hash::Sha512),
];

/// What a handshake signature of one of those schemes is verified with: the
/// salt is as long as the digest.
#[derive(Debug)]
struct Handshake(Hash);

impl SignatureVerificationAlgorithm for Handshake {
    // Neither is looked at for a handshake, which goes by the scheme.
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(PSS)
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(PSS)
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let params = Params {
            hash: self.0,
            mask: self.0,
            salt: self.0.size(),
        };
        verify(public_key, message, signature, params)
            .then_some(())
            .ok_or(InvalidSignature)
    }
}

pub(super) static VERIFY: [[&dyn SignatureVerificationAlgorithm; 1]; 3] = [
    [&Handshake(Hash::Sha256)],
    [&Handshake(Hash::Sha384)],
    [&Handshake(Hash::Sha512)],
];

/// The schemes a key with these parameters signs a handshake with.
pub(super) fn schemes(restriction: Option<Params>) -> impl Iterator<Item = u16> {
    SCHEMES.into_iter().filter_map(move |(id, hash)| {
        let used = Params {
            hash,
            mask: hash,
            salt: hash.size(),
        };
        allows(restriction, used).then_some(id)
    })
}

#[derive(Debug)]
struct Key {
    key: Arc<Signing>,
    schemes: Vec<u16>,
}

struct Signing(Rsa);

impl std::fmt::Debug for Signing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RsaPss")
    }
}

#[derive(Debug)]
struct Chosen {
    key: Arc<Signing>,
    scheme: u16,
}

/// The signing key of an `rsassaPss` key, restricted as `parameters`, those of
/// its certificate, say.
pub(super) fn signing_key(
    key: &PrivateKeyDer<'_>,
    parameters: Option<&[u8]>,
) -> Option<Arc<dyn SigningKey>> {
    let PrivateKeyDer::Pkcs8(der) = key else {
        return None;
    };
    // The RSAPrivateKey inside, which graviola takes.
    let mut fields = Der::new(der.secret_pkcs8_der()).enter(der::SEQUENCE).ok()?;
    fields.expect(der::INTEGER).ok()?;
    fields.expect(der::SEQUENCE).ok()?;
    let inner = fields.expect(der::OCTET_STRING).ok()?.content;
    let schemes = schemes(restriction(parameters).ok()?).collect();
    Some(Arc::new(Key {
        key: Arc::new(Signing(Rsa::from_pkcs1_der(inner).ok()?)),
        schemes,
    }))
}

impl SigningKey for Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let scheme = offered
            .iter()
            .map(|&s| u16::from(s))
            .find(|s| self.schemes.contains(s))?;
        Some(Box::new(Chosen {
            key: self.key.clone(),
            scheme,
        }))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::RSA
    }
}

impl Signer for Chosen {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let key = &self.key.0;
        let mut signature = vec![0; key.modulus_len_bytes()];
        match self.scheme {
            0x0809 => key.sign_pss_sha256(&mut signature, message),
            0x080a => key.sign_pss_sha384(&mut signature, message),
            _ => key.sign_pss_sha512(&mut signature, message),
        }
        .map_err(|_| Error::General("signing failed".to_string()))?;
        Ok(signature)
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::from(self.scheme)
    }
}

#[cfg(test)]
mod tests;
