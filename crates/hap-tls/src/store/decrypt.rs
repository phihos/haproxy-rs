//! The two ways a PEM key is encrypted: an RFC 1421 header over the old
//! formats, and `ENCRYPTED PRIVATE KEY` (PKCS#8).
//! C (OpenSSL): pem_lib.c: PEM_get_EVP_CIPHER_INFO(), PEM_do_header();
//! p5_crpt2.c, p5_scrypt.c, p12_crpt.c

use md5::digest::common::BlockSizeUser;
use md5::{Digest, Md5};
use sha1::Sha1;
use zeroize::Zeroizing;

use super::cipher::{Cipher, Mode};
use super::key::{KeyError, PassPhrases};
use crate::pem::cipher_info;
use crate::x509::algorithm_identifier;
use crate::x509::der::{self, Der, DerError};

/// `EVP_BytesToKey()` with MD5 and one round.
fn derive(phrase: &[u8], salt: &[u8], length: usize) -> Zeroizing<Vec<u8>> {
    let mut key = Zeroizing::new(Vec::with_capacity(length + 16));
    let mut last: Vec<u8> = Vec::new();
    while key.len() < length {
        let mut hash = Md5::new();
        hash.update(&last);
        hash.update(phrase);
        hash.update(salt);
        last = hash.finalize().to_vec();
        key.extend_from_slice(&last);
    }
    key.truncate(length);
    key
}

/// Whether only the legacy provider has the cipher of a name, which then is
/// one that no decoder supports.
fn is_legacy(name: &[u8]) -> bool {
    let name = name.to_ascii_lowercase();
    let triple = name.starts_with(b"des-ede") || name == b"des3" || name == b"des3-wrap";
    let prefixes: [&[u8]; 8] = [
        b"des",
        b"rc2",
        b"rc4",
        b"bf",
        b"blowfish",
        b"cast",
        b"seed",
        b"idea",
    ];
    !triple && prefixes.iter().any(|p| name.starts_with(p))
}

/// Decrypts the data of a block with a `Proc-Type` header.
pub(super) fn traditional(
    header: &[u8],
    data: &[u8],
    phrases: &mut dyn PassPhrases,
    good: impl Fn(&[u8]) -> Result<(), KeyError>,
) -> Result<Vec<u8>, KeyError> {
    let Ok(Some((name, iv))) = cipher_info(header) else {
        return Err(KeyError::Unsupported);
    };
    // A cipher of OpenSSL that there is no code for opens nothing.
    let cipher = Cipher::named(name);
    // The salt is the start of the IV, of which there may be none.
    let mut salt = [0; 8];
    for (to, from) in salt.iter_mut().zip(&iv) {
        *to = *from;
    }
    let mut failure = KeyError::NoPassword;
    for attempt in 0.. {
        let Some(phrase) = phrases.next(attempt) else {
            break;
        };
        let plain = cipher.and_then(|c| {
            let key = derive(&phrase, &salt, c.key_len());
            c.decrypt(&key, Some(&iv), data)
        });
        match plain {
            Some(plain) => match good(&plain) {
                Ok(()) => return Ok(plain),
                // Padding, or the lack of it, let through what is no key.
                Err(why) => failure = why,
            },
            None if is_legacy(name) => failure = KeyError::Unsupported,
            None => failure = KeyError::BadDecrypt,
        }
    }
    Err(failure)
}

pub(super) enum Error {
    /// Not an `EncryptedPrivateKeyInfo`, and why.
    Encoding(DerError),
    Key(KeyError),
}

const PBES2: &str = "1.2.840.113549.1.5.13";
const PBKDF2: &str = "1.2.840.113549.1.5.12";
const SCRYPT: &str = "1.3.6.1.4.1.11591.4.11";
/// Of PKCS#12 the two with triple DES; the RC2 and RC4 ones are legacy.
const PKCS12_3DES: &str = "1.2.840.113549.1.12.1.3";
const PKCS12_2DES: &str = "1.2.840.113549.1.12.1.4";

const PKCS12_LEGACY: [&str; 4] = [
    "1.2.840.113549.1.12.1.1",
    "1.2.840.113549.1.12.1.2",
    "1.2.840.113549.1.12.1.5",
    "1.2.840.113549.1.12.1.6",
];

const PBES1: [&str; 6] = [
    "1.2.840.113549.1.5.1",
    "1.2.840.113549.1.5.3",
    "1.2.840.113549.1.5.4",
    "1.2.840.113549.1.5.6",
    "1.2.840.113549.1.5.10",
    "1.2.840.113549.1.5.11",
];

/// The hash of an HMAC, by the identifiers of the PRFs.
#[derive(Clone, Copy)]
enum Prf {
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha512_224,
    Sha512_256,
    Sha3_224,
    Sha3_256,
    Sha3_384,
    Sha3_512,
    Sm3,
}

impl Prf {
    fn of(oid: &str) -> Option<Self> {
        Some(match oid {
            "1.2.840.113549.2.6" | "1.3.6.1.5.5.8.1.1" => Self::Md5,
            "1.2.840.113549.2.7" | "1.3.6.1.5.5.8.1.2" => Self::Sha1,
            "1.2.840.113549.2.8" => Self::Sha224,
            "1.2.840.113549.2.9" => Self::Sha256,
            "1.2.840.113549.2.10" => Self::Sha384,
            "1.2.840.113549.2.11" => Self::Sha512,
            "1.2.840.113549.2.12" => Self::Sha512_224,
            "1.2.840.113549.2.13" => Self::Sha512_256,
            "2.16.840.1.101.3.4.2.13" => Self::Sha3_224,
            "2.16.840.1.101.3.4.2.14" => Self::Sha3_256,
            "2.16.840.1.101.3.4.2.15" => Self::Sha3_384,
            "2.16.840.1.101.3.4.2.16" => Self::Sha3_512,
            "1.2.156.10197.1.401.3.1" => Self::Sm3,
            _ => return None,
        })
    }

    fn pbkdf2(self, phrase: &[u8], salt: &[u8], rounds: u32, out: &mut [u8]) {
        use pbkdf2::pbkdf2_hmac as run;
        match self {
            Self::Md5 => run::<Md5>(phrase, salt, rounds, out),
            Self::Sha1 => run::<Sha1>(phrase, salt, rounds, out),
            Self::Sha224 => run::<sha2::Sha224>(phrase, salt, rounds, out),
            Self::Sha256 => run::<sha2::Sha256>(phrase, salt, rounds, out),
            Self::Sha384 => run::<sha2::Sha384>(phrase, salt, rounds, out),
            Self::Sha512 => run::<sha2::Sha512>(phrase, salt, rounds, out),
            Self::Sha512_224 => run::<sha2::Sha512_224>(phrase, salt, rounds, out),
            Self::Sha512_256 => run::<sha2::Sha512_256>(phrase, salt, rounds, out),
            Self::Sha3_224 => simple::<sha3::Sha3_224>(phrase, salt, rounds, out),
            Self::Sha3_256 => simple::<sha3::Sha3_256>(phrase, salt, rounds, out),
            Self::Sha3_384 => simple::<sha3::Sha3_384>(phrase, salt, rounds, out),
            Self::Sha3_512 => simple::<sha3::Sha3_512>(phrase, salt, rounds, out),
            Self::Sm3 => run::<sm3::Sm3>(phrase, salt, rounds, out),
        }
    }
}

/// PBKDF2 with a hash that has no HMAC of its own making.
fn simple<D>(phrase: &[u8], salt: &[u8], rounds: u32, out: &mut [u8])
where
    D: Digest + BlockSizeUser + Clone,
{
    // HMAC takes a key of any length.
    let _ = pbkdf2::pbkdf2::<hmac::SimpleHmac<D>>(phrase, salt, rounds, out);
}

/// How the key of the cipher comes from the pass phrase.
enum Kdf<'a> {
    Pbkdf2 {
        prf: Prf,
        salt: &'a [u8],
        rounds: u32,
    },
    Scrypt {
        salt: &'a [u8],
        params: scrypt::Params,
    },
    Pkcs12 {
        salt: &'a [u8],
        rounds: u32,
    },
}

struct Scheme<'a> {
    kdf: Kdf<'a>,
    cipher: Cipher,
    /// PKCS#12 derives it too.
    iv: Option<&'a [u8]>,
}

impl Scheme<'_> {
    fn decrypt(&self, phrase: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        let mut key = Zeroizing::new(vec![0; self.cipher.key_len()]);
        match &self.kdf {
            Kdf::Pbkdf2 { prf, salt, rounds } => prf.pbkdf2(phrase, salt, *rounds, &mut key),
            Kdf::Scrypt { salt, params } => scrypt::scrypt(phrase, salt, params, &mut key).ok()?,
            Kdf::Pkcs12 { salt, rounds } => {
                let phrase = bmp(phrase)?;
                pkcs12(&phrase, salt, 1, *rounds, &mut key);
                let mut iv = [0; 8];
                pkcs12(&phrase, salt, 2, *rounds, &mut iv);
                return self.cipher.decrypt(&key, Some(&iv), data);
            }
        }
        self.cipher.decrypt(&key, self.iv, data)
    }
}

/// `OPENSSL_utf82uni()`: UTF-16 with a NUL at the end; what is not UTF-8 is
/// taken byte by byte.
fn bmp(phrase: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(2 * phrase.len() + 2));
    match std::str::from_utf8(phrase) {
        Ok(text) => out.extend(text.encode_utf16().flat_map(u16::to_be_bytes)),
        Err(_) => out.extend(phrase.iter().flat_map(|&b| [0, b])),
    }
    out.extend_from_slice(&[0, 0]);
    Some(out)
}

/// The key derivation of RFC 7292, appendix B, with SHA-1.
fn pkcs12(phrase: &[u8], salt: &[u8], purpose: u8, rounds: u32, out: &mut [u8]) {
    const BLOCK: usize = 64;
    // Salt and pass phrase, each repeated to a whole number of blocks.
    let repeated = |from: &[u8]| {
        let length = BLOCK * from.len().div_ceil(BLOCK);
        from.iter()
            .copied()
            .cycle()
            .take(length)
            .collect::<Vec<_>>()
    };
    let mut input = Zeroizing::new(repeated(salt));
    input.extend_from_slice(&Zeroizing::new(repeated(phrase)));
    for chunk in out.chunks_mut(20) {
        let mut hash = Sha1::new();
        hash.update([purpose; BLOCK]);
        hash.update(&input);
        let mut digest = hash.finalize();
        for _ in 1..rounds {
            digest = Sha1::digest(digest);
        }
        chunk.copy_from_slice(&digest[..chunk.len()]);
        // Each block of the input takes the digest, repeated, and one.
        let addend: Vec<u8> = digest.iter().copied().cycle().take(BLOCK).collect();
        for block in input.chunks_mut(BLOCK) {
            let mut carry = 1;
            for (to, add) in block.iter_mut().zip(&addend).rev() {
                carry += u16::from(*to) + u16::from(*add);
                *to = carry as u8;
                carry >>= 8;
            }
        }
    }
}

/// The content of an INTEGER as `ASN1_INTEGER_get_uint64()` takes it.
fn unsigned(content: &[u8]) -> Option<u64> {
    if content.first().is_none_or(|&b| b >= 0x80) {
        return None;
    }
    let content = der::magnitude(content);
    (content.len() <= 8).then(|| content.iter().fold(0, |all, &b| all << 8 | u64::from(b)))
}

/// An iteration count: `ASN1_INTEGER_get()` cut to an `int`, which has to be
/// positive.
fn rounds(content: &[u8]) -> Option<u32> {
    u32::try_from(cut(content)?).ok().filter(|&v| v > 0)
}

/// `None` where `ASN1_INTEGER_get()` cannot tell, which is -1 there.
fn cut(content: &[u8]) -> Option<i32> {
    let negative = content.first().is_some_and(|&b| b >= 0x80);
    let fill: u8 = if negative { 0xff } else { 0 };
    let mut wide = [fill; 8];
    let start = 8usize.checked_sub(content.len())?;
    wide[start..].copy_from_slice(content);
    Some(i64::from_be_bytes(wide) as i32)
}

/// `scrypt` within the 32 MiB OpenSSL gives it.
fn scrypt_params(n: u64, r: u64, p: u64) -> Option<scrypt::Params> {
    if r == 0 || p == 0 || n < 2 || !n.is_power_of_two() || p > ((1 << 30) - 1) / r {
        return None;
    }
    if r <= 3 && n >= 1 << (16 * r) {
        return None;
    }
    let blocks = 128u64.checked_mul(p.checked_mul(r)?)?;
    let table = (32 * 4u64).checked_mul(r)?.checked_mul(n.checked_add(2)?)?;
    if blocks > i32::MAX as u64 || blocks.checked_add(table)? > 32 << 20 {
        return None;
    }
    let (r, p) = (u32::try_from(r).ok()?, u32::try_from(p).ok()?);
    scrypt::Params::new(n.trailing_zeros() as u8, r, p).ok()
}

/// The value of a whole SEQUENCE.
fn fields(value: &[u8]) -> Result<Der<'_>, DerError> {
    Der::new(value).enter(der::SEQUENCE)
}

/// An `AlgorithmIdentifier`: the identifier and the parameters, if any.
fn algorithm<'a>(from: &mut Der<'a>) -> Result<(String, Option<der::Value<'a>>), DerError> {
    let mut inner = from.enter(der::SEQUENCE)?;
    let oid = der::oid_text(inner.expect(der::OID)?.content);
    let parameters = if inner.is_empty() {
        None
    } else {
        Some(inner.field()?)
    };
    inner.end()?;
    Ok((oid, parameters))
}

// What OpenSSL says of a scheme it cannot follow (`p5_crpt2.c`, `evp_pbe.c`).
macro_rules! evp {
    ($code:literal, $reason:literal) => {
        concat!("error:", $code, ":digital envelope routines::", $reason)
    };
}
const UNKNOWN_PBE: &str = evp!("03000079", "unknown pbe algorithm");
const DECODE: &str = evp!("03000072", "decode error");
const NO_KDF: &str = evp!("0300007C", "unsupported key derivation function");
const NO_CIPHER: &str = evp!("0300006B", "unsupported cipher");
const CIPHER_PARAMETER: &str = evp!("0300007A", "cipher parameter error");
const KEY_LENGTH: &str = evp!("0300007B", "unsupported keylength");
const NO_PRF: &str = evp!("0300007D", "unsupported prf");
const SALT_TYPE: &str = evp!("0300007E", "unsupported salt type");
const NEGATIVE: &str = "error:0780007D:common libcrypto routines::param unsigned integer negative \
                        value unsupported";
const PKCS12_DECODE: &str = "error:11800065:PKCS12 routines::decode error";
const KEY_GENERATION: &str = "error:1180006B:PKCS12 routines::key gen error";
const UNSUPPORTED: &str = evp!("0308010C", "unsupported");
const SCRYPT_ILLEGAL: &str = evp!("030000AB", "illegal scrypt parameters");
/// What is left: the decryption fails.
const FINAL: &str = "error:11800074:PKCS12 routines::pkcs12 cipherfinal error";

/// `PBKDF2PARAM` for a cipher with keys of `length` bytes.
fn pbkdf2_params(value: &[u8], length: usize) -> Result<Kdf<'_>, &'static str> {
    let decode = |_: DerError| DECODE;
    let mut fields = fields(value).map_err(decode)?;
    let salt = fields.any().map_err(decode)?;
    let count = fields.expect(der::INTEGER).map_err(decode)?.content;
    let given = fields.optional(der::INTEGER).map_err(decode)?;
    let prf = if fields.is_empty() {
        None
    } else {
        Some(algorithm(&mut fields).map_err(decode)?.0)
    };
    fields.end().map_err(decode)?;
    if given.is_some_and(|g| unsigned(g.content) != Some(length as u64)) {
        return Err(KEY_LENGTH);
    }
    let prf = match prf {
        None => Prf::Sha1,
        Some(named) => Prf::of(&named).ok_or(NO_PRF)?,
    };
    if salt.whole.first() != Some(&der::OCTET_STRING) {
        return Err(SALT_TYPE);
    }
    if count.first().is_some_and(|&b| b >= 0x80) {
        return Err(NEGATIVE);
    }
    Ok(Kdf::Pbkdf2 {
        prf,
        salt: salt.content,
        rounds: rounds(count).ok_or(FINAL)?,
    })
}

/// `SCRYPT_PARAMS`.
fn scrypt_kdf(value: &[u8], length: usize) -> Result<Kdf<'_>, &'static str> {
    let decode = |_: DerError| DECODE;
    let mut fields = fields(value).map_err(decode)?;
    let salt = fields.expect(der::OCTET_STRING).map_err(decode)?.content;
    let mut number = || fields.expect(der::INTEGER).map(|v| v.content);
    let numbers = (
        number().map_err(decode)?,
        number().map_err(decode)?,
        number().map_err(decode)?,
    );
    let given = fields.optional(der::INTEGER).map_err(decode)?;
    fields.end().map_err(decode)?;
    if given.is_some_and(|g| unsigned(g.content) != Some(length as u64)) {
        return Err(KEY_LENGTH);
    }
    let (n, r, p) = numbers;
    let params = unsigned(n)
        .zip(unsigned(r))
        .zip(unsigned(p))
        .and_then(|((n, r), p)| scrypt_params(n, r, p))
        .ok_or(SCRYPT_ILLEGAL)?;
    Ok(Kdf::Scrypt { salt, params })
}

/// `PBEPARAM`: the salt and the content of the iteration count.
fn pbe_param(value: &[u8]) -> Result<(&[u8], &[u8]), DerError> {
    let mut fields = fields(value)?;
    let salt = fields.expect(der::OCTET_STRING)?.content;
    let count = fields.expect(der::INTEGER)?.content;
    fields.end()?;
    Ok((salt, count))
}

/// The two PKCS#12 schemes with triple DES.
fn pkcs12_scheme(value: &[u8], keys: usize) -> Result<Scheme<'_>, &'static str> {
    let (salt, count) = pbe_param(value).map_err(|_| PKCS12_DECODE)?;
    // `ASN1_INTEGER_get()` cut to an `int`: none are a decryption that
    // fails, a negative number no key.
    let rounds = match rounds(count) {
        Some(rounds) => rounds,
        None if cut(count) == Some(0) => return Err(FINAL),
        None => return Err(KEY_GENERATION),
    };
    Ok(Scheme {
        kdf: Kdf::Pkcs12 { salt, rounds },
        cipher: Cipher::triple_des(keys),
        iv: None,
    })
}

/// What an `AlgorithmIdentifier` asks for, or what is said of one which
/// OpenSSL cannot follow with any pass phrase.
fn scheme<'a>(identifier: &'a [u8]) -> Result<Scheme<'a>, &'static str> {
    let (oid, parameters) = algorithm(&mut Der::new(identifier)).map_err(|_| FINAL)?;
    if oid == PKCS12_3DES || oid == PKCS12_2DES {
        let keys = if oid == PKCS12_2DES { 2 } else { 3 };
        return pkcs12_scheme(parameters.ok_or(PKCS12_DECODE)?.whole, keys);
    }
    // The other four of PKCS#12 are of the legacy provider, and so are
    // those of PKCS#5 version 1, whose parameters are read first.
    if PKCS12_LEGACY.contains(&oid.as_str()) {
        parameters
            .and_then(|p| pbe_param(p.whole).ok())
            .ok_or(PKCS12_DECODE)?;
        return Err(UNSUPPORTED);
    }
    if PBES1.contains(&oid.as_str()) {
        parameters
            .and_then(|p| pbe_param(p.whole).ok())
            .ok_or(DECODE)?;
        return Err(UNSUPPORTED);
    }
    if oid != PBES2 {
        return Err(UNKNOWN_PBE);
    }
    let decode = |_: DerError| DECODE;
    let mut both = fields(parameters.ok_or(DECODE)?.whole).map_err(decode)?;
    let (kdf, kdf_parameters) = algorithm(&mut both).map_err(decode)?;
    let (encryption, encryption_parameters) = algorithm(&mut both).map_err(decode)?;
    both.end().map_err(decode)?;
    if kdf != PBKDF2 && kdf != SCRYPT {
        return Err(NO_KDF);
    }
    let cipher = Cipher::named(encryption.as_bytes()).ok_or(NO_CIPHER)?;
    let iv = match encryption_parameters {
        _ if cipher.mode == Mode::Wrap => None,
        // Of no bytes for a mode without IV, or not there at all.
        None if cipher.iv_len() == 0 => None,
        Some(v) if v.whole.first() == Some(&der::OCTET_STRING) => {
            if v.content.len() != cipher.iv_len() {
                return Err(CIPHER_PARAMETER);
            }
            Some(v.content)
        }
        _ => return Err(CIPHER_PARAMETER),
    };
    let kdf_parameters = kdf_parameters.ok_or(DECODE)?.whole;
    let kdf = if kdf == PBKDF2 {
        pbkdf2_params(kdf_parameters, cipher.key_len())?
    } else {
        scrypt_kdf(kdf_parameters, cipher.key_len())?
    };
    Ok(Scheme { kdf, cipher, iv })
}

/// Decrypts an `EncryptedPrivateKeyInfo`.
/// The scheme and the data of an `EncryptedPrivateKeyInfo`. The outer length
/// may be indefinite, and nothing says what may follow the structure.
pub(super) fn encrypted_info(data: &[u8]) -> Result<(&[u8], &[u8]), DerError> {
    if data.first() != Some(&der::SEQUENCE) {
        return Err(DerError::WrongTag);
    }
    let (content, indefinite) = der::outer(data)?;
    let mut info = Der::new(content);
    der::more(&info, indefinite)?;
    // Nothing at all, or an end marker right away, leaves every field out.
    if info.is_empty() || indefinite && content.starts_with(&[0, 0]) {
        return Err(DerError::FieldMissing);
    }
    // What is wrong inside the algorithm is an error of the nested kind.
    algorithm_identifier(&mut info.clone()).map_err(|_| DerError::WrongTag)?;
    let identifier = info.expect(der::SEQUENCE)?.whole;
    der::more(&info, indefinite)?;
    let encrypted = info.expect(der::OCTET_STRING)?.content;
    if indefinite {
        der::more(&info, indefinite)?;
        if info.any()?.whole != [0, 0] {
            return Err(DerError::MissingEoc);
        }
    } else {
        info.end()?;
    }
    Ok((identifier, encrypted))
}

pub(super) fn pkcs8(
    data: &[u8],
    phrases: &mut dyn PassPhrases,
    good: impl Fn(&[u8]) -> Result<(), KeyError>,
) -> Result<Vec<u8>, Error> {
    let (identifier, encrypted) = encrypted_info(data).map_err(Error::Encoding)?;
    // A scheme that is not known is a key that no pass phrase opens.
    let scheme = scheme(identifier);
    let mut failure = KeyError::NoPassword;
    for attempt in 0.. {
        let Some(phrase) = phrases.next(attempt) else {
            break;
        };
        match &scheme {
            Ok(scheme) => match scheme.decrypt(&phrase, encrypted) {
                Some(plain) => match good(&plain) {
                    Ok(()) => return Ok(plain),
                    Err(why) => failure = why,
                },
                None => failure = KeyError::Cipher,
            },
            Err(FINAL) => failure = KeyError::Cipher,
            Err(said) => failure = KeyError::Scheme(said),
        }
    }
    Err(Error::Key(failure))
}

#[cfg(test)]
mod tests {
    use super::super::key::{self, PassPhrases};
    use crate::pem::Reader;

    struct Secret(&'static str);

    #[test]
    fn a_scheme_which_cannot_be_followed_is_named() {
        // SEQUENCE { OID 1.2.3, SEQUENCE {} }
        let unknown = [0x30, 0x06, 0x06, 0x02, 0x2a, 0x03, 0x30, 0x00];
        let said = super::scheme(&unknown).err();
        assert_eq!(said, Some(super::UNKNOWN_PBE));
        // PBES2 with scrypt, AES-128-CBC and an N of 3.
        let n3 = [
            0x30, 0x41, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d, 0x30,
            0x34, 0x30, 0x1a, 0x06, 0x09, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x04, 0x0b,
            0x30, 0x0d, 0x04, 0x02, 0x73, 0x73, 0x02, 0x01, 0x03, 0x02, 0x01, 0x08, 0x02, 0x01,
            0x01, 0x30, 0x16, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02,
            0x04, 0x09, 0x69, 0x69, 0x69, 0x69, 0x69, 0x69, 0x69, 0x69, 0x69,
        ];
        assert!(super::scheme(&n3).is_err());
    }

    impl PassPhrases for Secret {
        fn next(&mut self, attempt: usize) -> Option<Vec<u8>> {
            (attempt == 0).then(|| self.0.into())
        }
    }

    /// The blocks of a file, each as a PEM of its own.
    fn blocks(file: &[u8]) -> Vec<Vec<u8>> {
        let mut reader = Reader::new(file);
        let mut out = Vec::new();
        while let Ok(block) = reader.next_block() {
            let header = if block.header.is_empty() {
                Vec::new()
            } else {
                [&block.header[..], b"\n"].concat()
            };
            let body = crate::store::pem(&block.name, &block.data);
            let split = body.iter().position(|&b| b == b'\n').map_or(0, |i| i + 1);
            out.push([&body[..split], &header, &body[split..]].concat());
        }
        out
    }

    /// `testdata/ciphers.pem` has one key, encrypted by `openssl` in every
    /// way there is code for, and at the end in clear.
    #[test]
    fn every_cipher_and_derivation_opens_the_key() {
        for file in [
            &include_bytes!("testdata/ciphers.pem")[..],
            include_bytes!("testdata/wrapped.pem"),
        ] {
            let blocks = blocks(file);
            let (plain, locked) = blocks.split_last().expect("blocks");
            let plain = key::read(plain, &mut Secret("")).expect("the key").pem();
            assert!(!locked.is_empty());
            for (number, block) in locked.iter().enumerate() {
                // One of them is under a pass phrase which is not ASCII.
                let text = String::from_utf8_lossy(block);
                let read = key::read(block, &mut Secret("secret"))
                    .or_else(|_| key::read(block, &mut Secret("s\u{e9}cret")));
                assert_eq!(read.map(|k| k.pem()), Ok(plain.clone()), "{number}: {text}");
                assert!(key::read(block, &mut Secret("other")).is_err());
            }
        }
    }
}
