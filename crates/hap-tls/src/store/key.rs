//! Private keys: finding one in a PEM file the way `PEM_read_bio_PrivateKey()`
//! does, decrypting it, and telling whether it belongs to a certificate.
//!
//! No key material goes into a message, an error or `Debug` output.
//! C (OpenSSL): pem_pkey.c: pem_read_bio_key()

use std::borrow::Cow;
use std::fmt;

use rustls_pki_types::{PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};

use super::decrypt;
use crate::crypto::mldsa;
use crate::jose::Named;
use crate::pem::{Block, PemError, Reader, cipher_info};
use crate::x509::der::{self, Der, DerError, context};
use crate::x509::{Algorithm, Curve, PublicKey, algorithm_identifier, rsa_public};

/// Why a file gave no key; [`KeyError::openssl`] is what C prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// Nothing that could be read as a key.
    Unsupported,
    /// A key block whose content is not a key.
    Malformed,
    /// A key block that lacks fields.
    MissingField,
    /// Encrypted, and there is no pass phrase to try.
    NoPassword,
    /// The pass phrase is wrong: of a key with an RFC 1421 header.
    BadDecrypt,
    /// The pass phrase is wrong: of an `ENCRYPTED PRIVATE KEY`.
    Cipher,
    /// An `ENCRYPTED PRIVATE KEY` whose encryption cannot be followed: what
    /// is said of it.
    Scheme(&'static str),
    /// An `ENCRYPTED PRIVATE KEY` which decrypts to no key.
    Decode,
    /// A block with a header that is not an encryption.
    NotProcType,
    /// An encryption header that cannot be followed: what is said of it.
    Header(&'static str),
    /// An elliptic curve key whose public point is not on the curve.
    Point,
    /// A PKCS#8 key on a curve nothing is known of.
    UnknownGroup,
    /// A PKCS#8 key whose RSA half cannot be read.
    RsaKey,
    /// A PKCS#8 key whose Edwards curve half cannot be read.
    EdKey,
    /// An encrypted key whose outer structure never ends.
    MissingEoc,
    Version,
    UnknownAlgorithm,
    /// An encrypted key whose outer structure has more in it.
    LengthMismatch,
}

impl KeyError {
    /// Whether it is about bytes that are no key, not about opening them.
    fn of_the_structure(self) -> bool {
        matches!(
            self,
            Self::Malformed
                | Self::MissingField
                | Self::RsaKey
                | Self::EdKey
                | Self::Point
                | Self::UnknownGroup
                | Self::MissingEoc
                | Self::Version
                | Self::UnknownAlgorithm
        )
    }

    /// `ERR_error_string()`.
    pub fn openssl(self) -> &'static str {
        match self {
            Self::Unsupported => "error:1E08010C:DECODER routines::unsupported",
            Self::Malformed => "error:0688010A:asn1 encoding routines::nested asn1 error",
            Self::MissingField => "error:06800079:asn1 encoding routines::field missing",
            Self::NoPassword => "error:04800068:PEM routines::bad password read",
            Self::BadDecrypt => "error:04800065:PEM routines::bad decrypt",
            Self::Cipher => "error:11800074:PKCS12 routines::pkcs12 cipherfinal error",
            Self::Scheme(said) => said,
            Self::Decode => "error:11800065:PKCS12 routines::decode error",
            Self::NotProcType => "error:0480006B:PEM routines::not proc type",
            Self::Header(said) => said,
            Self::Point => "error:0800008E:elliptic curve routines::decode error",
            Self::UnknownGroup => "error:08000081:elliptic curve routines::unknown group",
            Self::RsaKey => "error:03000091:digital envelope routines::private key decode error",
            Self::EdKey => "error:08000066:elliptic curve routines::invalid encoding",
            Self::MissingEoc => "error:06800089:asn1 encoding routines::missing eoc",
            Self::Version => "error:06800064:asn1 encoding routines::aux error",
            Self::UnknownAlgorithm => {
                "error:03000076:digital envelope routines::unsupported private key algorithm"
            }
            Self::LengthMismatch => {
                "error:06800094:asn1 encoding routines::sequence length mismatch"
            }
        }
    }
}

/// The container a key came in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Pkcs8,
    Pkcs1,
    Sec1,
    Dsa,
}

/// A private key.
#[derive(Clone)]
pub struct PrivateKey {
    der: Vec<u8>,
    format: Format,
    pub algorithm: Algorithm,
    /// The bits of the modulus or the curve.
    pub bits: u32,
    /// The public half as a certificate would have it, when it can be had:
    /// the key bytes, and for RSA the modulus and exponent.
    public: Option<Vec<u8>>,
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// Wipes the bytes; the compiler has no reason to drop the store.
impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.der.fill(0);
        std::hint::black_box(&self.der);
    }
}

impl PrivateKey {
    /// The key for the TLS implementation.
    pub fn der(&self) -> Option<PrivateKeyDer<'static>> {
        let der = self.der.clone();
        Some(match self.format {
            Format::Pkcs8 => PrivatePkcs8KeyDer::from(der).into(),
            Format::Pkcs1 => PrivatePkcs1KeyDer::from(der).into(),
            Format::Sec1 => PrivateSec1KeyDer::from(der).into(),
            Format::Dsa => return None,
        })
    }

    /// The private number of an elliptic curve key.
    pub(crate) fn scalar(&self) -> Option<&[u8]> {
        let inner = match self.format {
            Format::Sec1 => &self.der[..],
            Format::Pkcs8 => {
                let mut fields = sequence(&self.der).ok()?;
                integer(&mut fields).ok()?;
                fields.expect(der::SEQUENCE).ok()?;
                fields.expect(der::OCTET_STRING).ok()?.content
            }
            _ => return None,
        };
        Some(sec1(inner).ok()?.0)
    }

    /// The key of ML-DSA's parameter set `set`.
    pub(crate) fn mldsa(&self, set: u8) -> Option<mldsa::Secret> {
        mldsa::private_key(set, pkcs8_key(&self.der)?)
    }

    /// Whether the TLS library here can sign with it. OpenSSL takes more: a
    /// configuration with such a key is valid, but it cannot be served.
    pub fn can_sign(&self) -> bool {
        match self.algorithm {
            Algorithm::Rsa | Algorithm::RsaPss => (2048..=8192).contains(&self.bits),
            Algorithm::Ec(curve) => !matches!(curve, Curve::P224 | Curve::Other),
            Algorithm::Ed25519 | Algorithm::MlDsa(_) => true,
            _ => false,
        }
    }

    /// `X509_check_private_key()`. What cannot be derived is taken on trust.
    pub fn matches(&self, public: &PublicKey) -> bool {
        if self.algorithm != public.algorithm {
            return false;
        }
        let Some(own) = &self.public else {
            return true;
        };
        match self.algorithm {
            Algorithm::Rsa | Algorithm::RsaPss => {
                rsa_public(own).is_some() && rsa_public(own) == rsa_public(&public.key)
            }
            // A certificate may hold its point compressed or hybrid. One of a
            // single byte is the point at infinity, nobody's key.
            Algorithm::Ec(curve) if curve != Curve::Other => {
                own.len() > 1 && public_point(curve, &public.key).is_ok_and(|p| p == *own)
            }
            // On a curve that has been forgotten only the x coordinate tells.
            Algorithm::Ec(_) if own.len() != public.key.len() => {
                let short = own.len().min(public.key.len());
                short > 1 && own.get(1..short) == public.key.get(1..short)
            }
            _ => *own == public.key,
        }
    }
}

/// Where pass phrases come from.
pub trait PassPhrases {
    /// The pass phrases to try, one after the other, until one opens the key.
    /// `None` when there are no more.
    fn next(&mut self, attempt: usize) -> Option<Vec<u8>>;
}

/// What `PEM_get_EVP_CIPHER_INFO()` queues.
fn header_error(why: &str) -> KeyError {
    KeyError::Header(match why {
        "not proc type" => return KeyError::NotProcType,
        "not encrypted" => "error:0480006A:PEM routines::not encrypted",
        "short header" => "error:04800070:PEM routines::short header",
        "not dek info" => "error:04800069:PEM routines::not dek info",
        "unsupported encryption" => "error:04800072:PEM routines::unsupported encryption",
        "missing dek iv" => "error:04800081:PEM routines::missing dek iv",
        "unexpected dek iv" => "error:04800082:PEM routines::unexpected dek iv",
        "bad iv chars" => "error:04800067:PEM routines::bad iv chars",
        _ => return KeyError::Unsupported,
    })
}

/// The first private key of `content`, as OpenSSL looks for it: its decoders
/// go through all blocks, and when they fail the old code reads the first block
/// that is called a key.
pub fn read(content: &[u8], phrases: &mut dyn PassPhrases) -> Result<PrivateKey, KeyError> {
    let mut reader = Reader::new(content);
    let mut failure = KeyError::Unsupported;
    // A block that could not be read is the first thing OpenSSL heard of, and
    // what keys after it are complained of goes unsaid.
    let mut damaged = false;
    while !reader.at_end() {
        let block = match reader.next_block() {
            Ok(block) => block,
            Err(PemError::NoStartLine) => break,
            Err(_) => {
                damaged = true;
                continue;
            }
        };
        // The decoders look at a header of this length only, of any block, and
        // one they cannot make sense of ends them.
        let header = block.header.len() > 10;
        if header && let Err(why) = cipher_info(&block.header) {
            let why = match why {
                // It says nothing, and the next block is looked at.
                "PEM lib" => continue,
                why => header_error(why),
            };
            return named_key(content, phrases).ok_or(why);
        }
        match key_of(block, header, phrases) {
            Ok(Some(key)) => return Ok(key),
            Ok(None) => {}
            Err(Failure::Final(e)) => return Err(e),
            Err(Failure::Skip(e)) => {
                // OpenSSL tries the first key block once more on its own,
                // and reports what that says.
                if failure == KeyError::Unsupported && !damaged {
                    failure = e;
                }
            }
        }
    }
    Err(failure)
}

/// The key of the first block that is called one, `pem_read_bio_key_legacy()`.
fn named_key(content: &[u8], phrases: &mut dyn PassPhrases) -> Option<PrivateKey> {
    let mut reader = Reader::new(content);
    // This one stops at the first block that cannot be read.
    while let Ok(block) = reader.next_block() {
        if block.name.ends_with(b"PRIVATE KEY") {
            cipher_info(&block.header).ok()?;
            let header = !block.header.is_empty();
            return key_of(block, header, phrases).ok().flatten();
        }
    }
    None
}

enum Failure {
    /// Another block may still be a key.
    Skip(KeyError),
    Final(KeyError),
}

impl From<DerError> for Failure {
    fn from(_: DerError) -> Self {
        Self::Skip(KeyError::Malformed)
    }
}

/// `header` says that the header of the block is looked at.
fn key_of(
    block: Block,
    header: bool,
    phrases: &mut dyn PassPhrases,
) -> Result<Option<PrivateKey>, Failure> {
    let format = match block.name.as_slice() {
        b"PRIVATE KEY" => Some(Format::Pkcs8),
        b"ENCRYPTED PRIVATE KEY" => None,
        b"RSA PRIVATE KEY" => Some(Format::Pkcs1),
        b"EC PRIVATE KEY" => Some(Format::Sec1),
        b"DSA PRIVATE KEY" => Some(Format::Dsa),
        // Any other block may still hold a key, whatever it calls itself.
        _ => {
            return Ok([Format::Pkcs8, Format::Pkcs1, Format::Sec1]
                .into_iter()
                .find_map(|f| parse(&block.data, f).ok()));
        }
    };
    if header && block.header.starts_with(b"Proc-Type:") {
        let format = format.ok_or(Failure::Skip(KeyError::Malformed))?;
        let data = decrypt::traditional(&block.header, &block.data, phrases, |plain| {
            parse(plain, format)
                .map(drop)
                .map_err(|e| Failure::from_parse(e).error())
        })
        .map_err(Failure::opening)?;
        return parse(&data, format).map(Some).map_err(Failure::from_parse);
    }
    let Some(format) = format else {
        let plain = decrypt::pkcs8(&block.data, phrases, decrypted)?;
        return parse(&plain, Format::Pkcs8)
            .map(Some)
            .map_err(Failure::from_parse);
    };
    // The decoders take an encrypted key under the name of a plain one too.
    if format == Format::Pkcs8 && decrypt::encrypted_info(&block.data).is_ok() {
        let plain = decrypt::pkcs8(&block.data, phrases, decrypted)?;
        return parse(&plain, Format::Pkcs8)
            .map(Some)
            .map_err(Failure::from_parse);
    }
    parse(&block.data, format)
        .map(Some)
        .map_err(Failure::from_parse)
}

/// Whether what an `EncryptedPrivateKeyInfo` held is a key. What is wrong
/// with the key inside a `PrivateKeyInfo` is said; of anything else only that
/// it does not decode.
fn decrypted(plain: &[u8]) -> Result<(), KeyError> {
    parse(plain, Format::Pkcs8).map(drop).map_err(|e| match e {
        DerError::RsaKey => KeyError::RsaKey,
        DerError::EdKey => KeyError::EdKey,
        DerError::Point => KeyError::Point,
        DerError::Group => KeyError::UnknownGroup,
        DerError::MissingEoc => KeyError::MissingEoc,
        DerError::Version => KeyError::Version,
        DerError::UnknownAlgorithm => KeyError::UnknownAlgorithm,
        _ => KeyError::Decode,
    })
}

impl Failure {
    /// Why an encrypted block gave no key. A pass phrase that opens none ends
    /// the reading; where one did and what came out is no key, the next block
    /// is looked at.
    fn opening(e: KeyError) -> Self {
        if e == KeyError::Decode || e.of_the_structure() {
            Self::Skip(e)
        } else {
            Self::Final(e)
        }
    }

    fn error(self) -> KeyError {
        match self {
            Self::Skip(e) | Self::Final(e) => e,
        }
    }

    fn from_parse(e: DerError) -> Self {
        // A SEQUENCE that ends early lacks a field.
        Self::Skip(match e {
            DerError::FieldMissing => KeyError::MissingField,
            DerError::Point => KeyError::Point,
            DerError::Group => KeyError::UnknownGroup,
            DerError::RsaKey => KeyError::RsaKey,
            DerError::EdKey => KeyError::EdKey,
            DerError::MissingEoc => KeyError::MissingEoc,
            DerError::Version => KeyError::Version,
            DerError::UnknownAlgorithm => KeyError::UnknownAlgorithm,
            _ => KeyError::Malformed,
        })
    }
}

impl From<decrypt::Error> for Failure {
    fn from(e: decrypt::Error) -> Self {
        match e {
            decrypt::Error::Encoding(e) => Self::Skip(match e {
                DerError::FieldMissing => KeyError::MissingField,
                DerError::MissingEoc => KeyError::MissingEoc,
                DerError::LengthMismatch => KeyError::LengthMismatch,
                _ => KeyError::Malformed,
            }),
            decrypt::Error::Key(e) => Self::opening(e),
        }
    }
}

/// An INTEGER's content; a missing one is a missing field.
fn integer<'a>(from: &mut Der<'a>) -> Result<&'a [u8], DerError> {
    Ok(from.expect(der::INTEGER)?.content)
}

fn sequence(content: &[u8]) -> Result<Der<'_>, DerError> {
    Der::new(content)
        .enter(der::SEQUENCE)
        .map_err(|_| DerError::WrongTag)
}

fn rsa(content: &[u8]) -> Result<(u32, Vec<u8>), DerError> {
    let mut fields = sequence(content)?;
    integer(&mut fields)?;
    let bits = der::bits(integer(&mut fields)?);
    for _ in 0..7 {
        integer(&mut fields)?;
    }
    fields.optional(der::SEQUENCE)?;
    fields.end()?;
    // The public key is the SEQUENCE of the second and third INTEGER.
    let mut fields = sequence(content)?;
    integer(&mut fields)?;
    let n = fields.expect(der::INTEGER)?.whole;
    let e = fields.expect(der::INTEGER)?.whole;
    Ok((bits, der_sequence(&[n, e])))
}

fn der_sequence(values: &[&[u8]]) -> Vec<u8> {
    der_value(der::SEQUENCE, values)
}

/// One value of the content `values` make up.
fn der_value(tag: u8, values: &[&[u8]]) -> Vec<u8> {
    let length: usize = values.iter().map(|v| v.len()).sum();
    let mut out = vec![tag];
    if length < 0x80 {
        out.push(length as u8);
    } else {
        let digits = length.to_be_bytes();
        let used = &digits[length.leading_zeros() as usize / 8..];
        out.push(0x80 | used.len() as u8);
        out.extend_from_slice(used);
    }
    for value in values {
        out.extend_from_slice(value);
    }
    out
}

/// The curve `ECPKPARAMETERS` name: an object identifier, or a group written
/// out. A NULL, anything else and nothing at all are no group.
fn curve_of(parameters: Option<der::Value>) -> Result<Curve, DerError> {
    let value = parameters.ok_or(DerError::Point)?;
    der::any_type(value)?;
    match value.tag {
        der::OID if Curve::known(parameters) => Ok(Curve::from_parameters(parameters)),
        der::OID => Err(DerError::Group),
        der::SEQUENCE if written_out(value.content).is_ok() => Ok(Curve::Other),
        _ => Err(DerError::Point),
    }
}

/// `ECPARAMETERS`: version, field, curve, base point, order and cofactor.
fn written_out(content: &[u8]) -> Result<(), DerError> {
    let mut fields = Der::new(content);
    integer(&mut fields)?;
    let mut field = fields.enter(der::SEQUENCE)?;
    field.expect(der::OID)?;
    field.any()?;
    field.end()?;
    let mut curve = fields.enter(der::SEQUENCE)?;
    curve.expect(der::OCTET_STRING)?;
    curve.expect(der::OCTET_STRING)?;
    curve.optional(der::BIT_STRING)?;
    curve.end()?;
    fields.expect(der::OCTET_STRING)?;
    integer(&mut fields)?;
    fields.optional(der::INTEGER)?;
    fields.end()
}

/// Whether a PKCS#8 key says it is of an algorithm nothing is known of.
pub(super) fn unknown_algorithm(data: &[u8]) -> bool {
    let algorithm = || {
        let mut fields = sequence(data).ok()?;
        integer(&mut fields).ok()?;
        Algorithm::parse(fields.enter(der::SEQUENCE).ok()?).ok()
    };
    matches!(algorithm(), Some((Algorithm::Unknown, _)))
}

/// The `[0]` of an `ECPrivateKey`.
fn explicit_curve(content: &[u8]) -> Result<Curve, DerError> {
    let mut inner = der::explicit(content)?;
    let parameters = inner.any()?;
    inner.end_explicit()?;
    curve_of(Some(parameters))
}

/// `ECPrivateKey`: the scalar, the curve and the public point.
type Sec1<'a> = (&'a [u8], Option<Curve>, Option<&'a [u8]>);

fn sec1(content: &[u8]) -> Result<Sec1<'_>, DerError> {
    let mut fields = sequence(content)?;
    integer(&mut fields)?;
    let scalar = fields.expect(der::OCTET_STRING)?.content;
    let curve = match fields.optional(context(0))? {
        // In a SEC1 key every fault of the curve is the same one.
        Some(v) => Some(explicit_curve(v.content).map_err(|_| DerError::Point)?),
        None => None,
    };
    let point = match fields.last(context(1))? {
        Some(v) => der::explicit(v.content)?
            .expect(der::BIT_STRING)?
            .content
            .get(1..),
        None => None,
    };
    fields.end()?;
    Ok((scalar, curve, point))
}

const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const DSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01];

/// `ECPrivateKey` as OpenSSL writes it inside PKCS#8: without the curve, the
/// scalar as long as `size` at least.
fn bare_sec1(content: &[u8], size: usize) -> Result<Vec<u8>, DerError> {
    let mut fields = sequence(content)?;
    let version = fields.expect(der::INTEGER)?.whole;
    let scalar = fields.expect(der::OCTET_STRING)?.content;
    fields.optional(context(0))?;
    let point = fields.last(context(1))?.map_or(&[][..], |v| v.whole);
    let padding = vec![0; size.saturating_sub(scalar.len())];
    let scalar = der_value(der::OCTET_STRING, &[&padding, scalar]);
    Ok(der_sequence(&[version, &scalar, point]))
}

/// The `AlgorithmIdentifier` and the key of a PKCS#8 structure for a key.
fn pkcs8_parts(key: &PrivateKey) -> Result<(Vec<u8>, Vec<u8>), DerError> {
    let content = &key.der[..];
    let size = (key.bits as usize).div_ceil(8);
    let oid = |oid: &[u8]| der_value(der::OID, &[oid]);
    Ok(match key.format {
        Format::Pkcs1 => {
            let algorithm = der_sequence(&[&oid(RSA_ENCRYPTION), &[0x05, 0x00]]);
            (algorithm, content.to_vec())
        }
        Format::Sec1 => {
            let mut fields = sequence(content)?;
            integer(&mut fields)?;
            fields.expect(der::OCTET_STRING)?;
            let curve = fields.optional(context(0))?;
            let curve = curve.ok_or(DerError::FieldMissing)?.content;
            let algorithm = der_sequence(&[&oid(EC_PUBLIC_KEY), curve]);
            (algorithm, bare_sec1(content, size)?)
        }
        Format::Dsa => {
            let mut fields = sequence(content)?;
            integer(&mut fields)?;
            let p = fields.expect(der::INTEGER)?.whole;
            let q = fields.expect(der::INTEGER)?.whole;
            let g = fields.expect(der::INTEGER)?.whole;
            integer(&mut fields)?;
            let x = fields.expect(der::INTEGER)?.whole;
            let parameters = der_sequence(&[p, q, g]);
            (der_sequence(&[&oid(DSA), &parameters]), x.to_vec())
        }
        Format::Pkcs8 => {
            let mut fields = sequence(content)?;
            integer(&mut fields)?;
            let algorithm = fields.expect(der::SEQUENCE)?.whole;
            let inner = fields.expect(der::OCTET_STRING)?.content;
            let inner = match key.algorithm {
                Algorithm::Ec(_) => bare_sec1(inner, size)?,
                Algorithm::MlDsa(set) => mldsa::written(set, inner).ok_or(DerError::WrongTag)?,
                _ => inner.to_vec(),
            };
            (algorithm.to_vec(), inner)
        }
    })
}

impl PrivateKey {
    /// The key as `PEM_write_bio_PrivateKey()` writes it: PKCS#8, not
    /// encrypted. Only `dump ssl cert` is to ask for this.
    pub fn pem(&self) -> Option<Vec<u8>> {
        let (algorithm, key) = pkcs8_parts(self).ok()?;
        let key = der_value(der::OCTET_STRING, &[&key]);
        let der = der_sequence(&[&[der::INTEGER, 1, 0], &algorithm, &key]);
        Some(super::pem(b"PRIVATE KEY", &der))
    }
}

/// Whether an uncompressed public point is on its curve; true when there is
/// no code to tell.
pub(super) fn on_curve(curve: Curve, point: &[u8]) -> bool {
    use graviola::signing::ecdsa::{P256, P384, VerifyingKey};
    if point.first() != Some(&4) || !graviola::util::is_cpu_supported() {
        return true;
    }
    match curve {
        Curve::P256 => VerifyingKey::<P256>::from_x962_uncompressed(point).is_ok(),
        Curve::P384 => VerifyingKey::<P384>::from_x962_uncompressed(point).is_ok(),
        Curve::P521 => p521::PublicKey::from_sec1_bytes(point).is_ok(),
        Curve::Secp256k1 => k256::PublicKey::from_sec1_bytes(point).is_ok(),
        Curve::BrainpoolP256 => {
            ecdsa::VerifyingKey::<bp256::BrainpoolP256r1>::from_sec1_bytes(point).is_ok()
        }
        Curve::BrainpoolP384 => {
            ecdsa::VerifyingKey::<bp384::BrainpoolP384r1>::from_sec1_bytes(point).is_ok()
        }
        _ => true,
    }
}

/// The public point written in a private key, uncompressed, as
/// `EC_POINT_oct2point()` takes it: compressed and hybrid ones too, and a
/// single zero for the point at infinity, which no certificate has.
fn public_point(curve: Curve, written: &[u8]) -> Result<Vec<u8>, DerError> {
    let oid = match curve {
        Curve::P224 => "1.3.132.0.33",
        Curve::P256 => "1.2.840.10045.3.1.7",
        Curve::P384 => "1.3.132.0.34",
        Curve::P521 => "1.3.132.0.35",
        Curve::Secp256k1 => "1.3.132.0.10",
        Curve::BrainpoolP256 => "1.3.36.3.3.2.8.1.1.7",
        Curve::BrainpoolP384 => "1.3.36.3.3.2.8.1.1.11",
        // Which curve it is has been forgotten: taken as it stands.
        Curve::Other => return Ok(written.to_vec()),
    };
    if written == [0] {
        return Ok(written.to_vec());
    }
    let curve = Named::by_oid(oid).ok_or(DerError::Point)?.params();
    let (x, y) = curve.decode(written).ok_or(DerError::Point)?;
    curve.encode(&x, &y).ok_or(DerError::Point)
}

/// The `privateKey` of a PKCS #8 structure.
fn pkcs8_key(data: &[u8]) -> Option<&[u8]> {
    let mut fields = sequence(data).ok()?;
    integer(&mut fields).ok()?;
    fields.expect(der::SEQUENCE).ok()?;
    Some(fields.expect(der::OCTET_STRING).ok()?.content)
}

/// The public point of a scalar, on the curves there is code for.
fn point(curve: Curve, scalar: &[u8]) -> Option<Vec<u8>> {
    use graviola::key_agreement::{p256, p384};
    if !graviola::util::is_cpu_supported() {
        return None;
    }
    match curve {
        Curve::P256 => p256::StaticPrivateKey::from_bytes(scalar)
            .ok()
            .map(|k| k.public_key_uncompressed().to_vec()),
        Curve::P384 => p384::StaticPrivateKey::from_bytes(scalar)
            .ok()
            .map(|k| k.public_key_uncompressed().to_vec()),
        Curve::P521 => {
            let secret = p521::SecretKey::from_slice(scalar).ok()?;
            Some(secret.public_key().to_sec1_bytes().into_vec())
        }
        Curve::Secp256k1 => {
            let secret = k256::SecretKey::from_slice(scalar).ok()?;
            let point =
                k256::elliptic_curve::sec1::ToSec1Point::to_sec1_point(&secret.public_key(), false);
            Some(point.as_bytes().to_vec())
        }
        Curve::BrainpoolP256 => {
            let secret = bp256::r1::SecretKey::from_slice(scalar).ok()?;
            let point =
                k256::elliptic_curve::sec1::ToSec1Point::to_sec1_point(&secret.public_key(), false);
            Some(point.as_bytes().to_vec())
        }
        Curve::BrainpoolP384 => {
            let secret = bp384::r1::SecretKey::from_slice(scalar).ok()?;
            let point =
                k256::elliptic_curve::sec1::ToSec1Point::to_sec1_point(&secret.public_key(), false);
            Some(point.as_bytes().to_vec())
        }
        _ => None,
    }
}

fn ed25519_public(seed: &[u8]) -> Option<Vec<u8>> {
    if !graviola::util::is_cpu_supported() {
        return None;
    }
    let key = graviola::signing::eddsa::Ed25519SigningKey::from_bytes(seed).ok()?;
    Some(key.public_key().as_bytes().to_vec())
}

/// The private key of an Edwards curve: an OCTET STRING of the curve's
/// length. What follows it is not looked at.
fn edwards(inner: &[u8], length: usize) -> Result<&[u8], DerError> {
    Der::new(inner)
        .expect(der::OCTET_STRING)
        .ok()
        .map(|seed| seed.content)
        .filter(|seed| seed.len() == length)
        .ok_or(DerError::EdKey)
}

/// A key may be written as a SEQUENCE of indefinite length, which is given
/// its length here. One that holds numbers and runs out before its end marker
/// is complained of for that before any field it misses.
fn definite(data: &[u8]) -> Result<Cow<'_, [u8]>, DerError> {
    let [0x30, 0x80, content @ ..] = data else {
        return Ok(Cow::Borrowed(data));
    };
    let mut rest = Der::new(content);
    let mut read = 0;
    while !rest.is_empty() {
        match rest.any() {
            Ok(value) if value.whole == [0, 0] => {
                let inside = content.get(..read).unwrap_or_default();
                return Ok(Cow::Owned(der_value(0x30, &[inside])));
            }
            Ok(value) => read += value.whole.len(),
            Err(_) => return Ok(Cow::Borrowed(data)),
        }
    }
    if content.first().is_some_and(|&tag| tag != der::INTEGER) {
        return Ok(Cow::Borrowed(data));
    }
    Err(DerError::MissingEoc)
}

fn parse(data: &[u8], format: Format) -> Result<PrivateKey, DerError> {
    let data = &*definite(data)?;
    let (algorithm, bits, public) = match format {
        Format::Pkcs1 => {
            let (bits, public) = rsa(data)?;
            (Algorithm::Rsa, bits, Some(public))
        }
        Format::Sec1 => {
            // Whatever is wrong with the curve, OpenSSL says the same.
            let (scalar, curve, public) = sec1(data).map_err(|e| match e {
                DerError::Point => DerError::WrongTag,
                other => other,
            })?;
            // OpenSSL needs the curve.
            let curve = curve.ok_or(DerError::WrongTag)?;
            let public = public.map(|p| public_point(curve, p)).transpose()?;
            let public = public.or_else(|| point(curve, scalar));
            (Algorithm::Ec(curve), curve.bits(), public)
        }
        Format::Dsa => {
            let mut fields = sequence(data)?;
            integer(&mut fields)?;
            let bits = der::bits(integer(&mut fields)?);
            integer(&mut fields)?;
            integer(&mut fields)?;
            let y = fields.expect(der::INTEGER)?.whole;
            integer(&mut fields)?;
            fields.end()?;
            (Algorithm::Dsa, bits, Some(y.to_vec()))
        }
        Format::Pkcs8 => {
            let mut fields = sequence(data)?;
            let version = integer(&mut fields)?;
            algorithm_identifier(&mut fields.clone())?;
            let (algorithm, parameters) = Algorithm::parse(fields.enter(der::SEQUENCE)?)?;
            if matches!(algorithm, Algorithm::Ec(_)) {
                curve_of(parameters)?;
            }
            let inner = fields.expect(der::OCTET_STRING)?.content;
            // The attributes, and in the second version the public key.
            fields.optional(context(0))?;
            let public = fields.last(0x81)?;
            fields.end()?;
            if !(matches!(version, [0] | [1])) || version == [0] && public.is_some() {
                return Err(DerError::Version);
            }
            match algorithm {
                Algorithm::Rsa | Algorithm::RsaPss => {
                    let (bits, public) = rsa(inner).map_err(|_| DerError::RsaKey)?;
                    (algorithm, bits, Some(public))
                }
                Algorithm::Ec(curve) => {
                    // Whatever is wrong inside, OpenSSL says the same.
                    let (scalar, _, public) = sec1(inner).map_err(|_| DerError::Point)?;
                    let public = public.map(|p| public_point(curve, p)).transpose()?;
                    let public = public.or_else(|| point(curve, scalar));
                    (algorithm, curve.bits(), public)
                }
                Algorithm::Ed25519 => {
                    let seed = edwards(inner, 32)?;
                    (algorithm, 256, ed25519_public(seed))
                }
                Algorithm::Ed448 => {
                    edwards(inner, 57)?;
                    (algorithm, 456, None)
                }
                Algorithm::MlDsa(set) => {
                    // The identifier has no parameters.
                    if parameters.is_some() {
                        return Err(DerError::WrongTag);
                    }
                    let secret = mldsa::private_key(set, inner).ok_or(DerError::WrongTag)?;
                    let public = secret.public().to_vec();
                    let bits = u32::try_from(public.len() * 8).unwrap_or(0);
                    (algorithm, bits, Some(public))
                }
                // DSA's public half would take arithmetic on big numbers.
                Algorithm::Dsa | Algorithm::Other => (algorithm, 0, None),
                Algorithm::Unknown => return Err(DerError::UnknownAlgorithm),
            }
        }
    };
    Ok(PrivateKey {
        der: data.to_vec(),
        format,
        algorithm,
        bits,
        public,
    })
}
