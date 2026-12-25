//! Converters for digests, HMAC, AES and JSON web tokens, and those that name
//! TLS codes. Declared only, with the argument checks: `served.rs` has them.
//! C: ssl_sample.c, ssl_utils.c, ssl_ocsp.c, sample.c (jwt), jwe.c, jwt.c

use crate::args::{Arg, ArgType as A, Args, NONE, Spec};
use crate::context::Context;
use crate::expr::{JwtKey, ParseEnv};
use crate::registry::{Conv, later_conv as conv, new_conv, spec};
use crate::sample::{Data, Sample, SmpType as T, flag};
use hap_core::base64;
use hap_tls::x509;

use super::json::string_at;
use super::string::variable_arg;
use super::{c_str, shown};

/// What `EVP_get_digestbyname()` of the reference's OpenSSL knows, in any
/// case.
#[rustfmt::skip]
const DIGESTS: &[&str] = &[
    "1.0.10118.3.0.55", "1.2.156.10197.1.401", "1.2.840.113549.2.4", "1.2.840.113549.2.5",
    "1.3.14.3.2.26", "1.3.36.3.2.1", "1.3.6.1.4.1.1722.12.2.1.16", "1.3.6.1.4.1.1722.12.2.2.8",
    "2.16.840.1.101.3.4.2.1", "2.16.840.1.101.3.4.2.10", "2.16.840.1.101.3.4.2.11",
    "2.16.840.1.101.3.4.2.12", "2.16.840.1.101.3.4.2.2", "2.16.840.1.101.3.4.2.3",
    "2.16.840.1.101.3.4.2.4", "2.16.840.1.101.3.4.2.5", "2.16.840.1.101.3.4.2.6",
    "2.16.840.1.101.3.4.2.7", "2.16.840.1.101.3.4.2.8", "2.16.840.1.101.3.4.2.9", "2.5.8.3.101",
    "blake2b-512", "blake2b512", "blake2s-256", "blake2s256",
    "id-rsassa-pkcs1-v1_5-with-sha3-224", "id-rsassa-pkcs1-v1_5-with-sha3-256",
    "id-rsassa-pkcs1-v1_5-with-sha3-384", "id-rsassa-pkcs1-v1_5-with-sha3-512", "md4",
    "md4withrsaencryption", "md5", "md5-sha1", "md5withrsaencryption", "mdc2", "mdc2withrsa",
    "ripemd", "ripemd-160", "ripemd160", "ripemd160withrsa", "rmd160", "rsa-md4", "rsa-md5",
    "rsa-mdc2", "rsa-ripemd160", "rsa-sha1", "rsa-sha1-2", "rsa-sha224", "rsa-sha256",
    "rsa-sha3-224", "rsa-sha3-256", "rsa-sha3-384", "rsa-sha3-512", "rsa-sha384", "rsa-sha512",
    "rsa-sha512/224", "rsa-sha512/256", "rsa-sm3", "sha-1", "sha-224", "sha-256", "sha-384",
    "sha-512", "sha-512/224", "sha-512/256", "sha1", "sha1withrsaencryption", "sha2-224",
    "sha2-256", "sha2-384", "sha2-512", "sha2-512/224", "sha2-512/256", "sha224",
    "sha224withrsaencryption", "sha256", "sha256withrsaencryption", "sha3-224", "sha3-256",
    "sha3-384", "sha3-512", "sha384", "sha384withrsaencryption", "sha512", "sha512-224",
    "sha512-224withrsaencryption", "sha512-256", "sha512-256withrsaencryption",
    "sha512withrsaencryption", "shake-128", "shake-256", "shake128", "shake256", "sm3",
    "sm3withrsaencryption", "ssl3-md5", "ssl3-sha1", "whirlpool",
];

/// The error of `vars_check_arg`, which C often leaves unset.
fn variable(args: &mut [Arg], at: usize, env: &mut ParseEnv) -> Result<(), String> {
    variable_arg(args, at, env).map_err(|e| e.unwrap_or_else(|| "(null)".to_string()))
}

/// Makes argument `at` a variable or decodes it from base64; an empty one stays
/// (`sample_check_arg_base64`).
fn base64_arg(args: &mut [Arg], at: usize, env: &mut ParseEnv) -> Result<(), String> {
    const BAD: &str =
        "argument needs to be base64 encoded, and can either be a string or a variable";
    let Some(Arg::Str(text)) = args.get(at) else {
        return Err("unexpected argument type".to_string());
    };
    if text.is_empty() {
        return Ok(());
    }
    let text = text.clone();
    if variable_arg(args, at, env).is_ok() {
        return Ok(());
    }
    let decoded = base64::decode(&text).map_err(|_| BAD.to_string())?;
    args[at] = Arg::Str(decoded);
    Ok(())
}

fn check_sha2(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), String> {
    match args.first() {
        Some(&Arg::Sint(bits)) if !matches!(bits, 224 | 256 | 384 | 512) => {
            Err(format!("Unsupported number of bits: '{bits}'"))
        }
        _ => Ok(()),
    }
}

/// Checks one argument of a list.
type ArgCheck = fn(&mut [Arg], usize, &mut ParseEnv) -> Result<(), String>;

/// `check_aes`: the key size, then the nonce, the key, the tag of GCM and the
/// optional additional data. `tag` is how a GCM tag is taken.
fn check_aes(args: &mut [Arg], env: &mut ParseEnv, tag: Option<ArgCheck>) -> Result<(), String> {
    if !matches!(args.sint_at(0), Some(128 | 192 | 256)) {
        return Err("key size must be 128, 192 or 256 (bits).".to_string());
    }
    base64_arg(args, 1, env).map_err(|e| format!("failed to parse nonce : {e}"))?;
    base64_arg(args, 2, env).map_err(|e| format!("failed to parse key : {e}"))?;
    let mut data = 3;
    if let Some(tag) = tag {
        tag(args, 3, env).map_err(|e| format!("failed to parse aead_tag : {e}"))?;
        data = 4;
    }
    if args.len() > data {
        base64_arg(args, data, env).map_err(|e| format!("failed to parse aad : {e}"))?;
    }
    Ok(())
}

fn check_cbc(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), String> {
    check_aes(args, env, None)
}

/// The tag is stored in a variable.
fn check_gcm_enc(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), String> {
    check_aes(args, env, Some(variable))
}

/// The tag is given.
fn check_gcm_dec(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), String> {
    check_aes(args, env, Some(base64_arg))
}

fn check_digest(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), String> {
    let name = c_str(args.str_at(0).unwrap_or_default());
    if DIGESTS
        .iter()
        .any(|d| d.as_bytes().eq_ignore_ascii_case(name))
    {
        Ok(())
    } else {
        Err("algorithm must be a valid OpenSSL message digest name.".to_string())
    }
}

fn check_hmac(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), String> {
    check_digest(args, env)?;
    base64_arg(args, 1, env).map_err(|e| format!("failed to parse key : {e}"))
}

fn check_secure_memcmp(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), String> {
    let name = args.str_at(0).unwrap_or_default();
    if name.is_empty() {
        return Err("missing variable name".to_string());
    }
    let name = shown(c_str(name)).into_owned();
    variable_arg(args, 0, env).map_err(|_| format!("failed to register variable name '{name}'"))
}

fn check_curve_name(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), String> {
    let format = c_str(args.str_at(0).unwrap_or_default());
    if [&b"iana"[..], b"ansi", b"nist"]
        .iter()
        .any(|f| format.eq_ignore_ascii_case(f))
    {
        Ok(())
    } else {
        Err("expected 'iana', 'ansi' or 'nist'".to_string())
    }
}

fn check_secret(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), String> {
    base64_arg(args, 0, env).map_err(|e| format!("failed to parse secret: {e}"))
}

/// `sample_conv_jwt_decrypt_cert_check`
fn check_certificate(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), String> {
    // a variable is looked up when it runs
    if variable_arg(args, 0, env).is_ok() {
        return Ok(());
    }
    let name = c_str(args.str_at(0).unwrap_or_default()).to_vec();
    let key = env.certificates.as_ref().map(|c| c.key(&name));
    match key.unwrap_or(JwtKey::Unknown) {
        JwtKey::Private => Ok(()),
        JwtKey::Unknown => Err(format!("unknown certificate {}", shown(&name))),
        JwtKey::Unavailable => Err(format!(
            "unusable certificate {} (missing private key or \"jwt\" option not set to \"on\")",
            shown(&name)
        )),
    }
}

/// A literal JSON web key has a known type and the fields of it. C has OpenSSL
/// build the key too, which also refuses numbers that are no key.
fn check_jwk(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), String> {
    if variable_arg(args, 0, env).is_ok() {
        return Ok(());
    }
    let jwk = args.str_at(0).unwrap_or_default();
    let field = |name: &str| string_at(jwk, name.as_bytes(), env.bufsize);
    // `base64url_to_BIGNUM`
    let number = |name: &str| field(name).is_some_and(|v| base64::decode_url(&v).is_ok());
    let Some(kind) = field("$.kty") else {
        return Err("Missing key type (expected 'oct', 'RSA' or 'EC')".to_string());
    };
    let problem = match c_str(&kind) {
        b"oct" => field("$.k").is_none().then_some("Missing 'k' field in JWK"),
        b"RSA" => (!["$.n", "$.e", "$.d", "$.p", "$.q", "$.dp", "$.dq", "$.qi"]
            .iter()
            .all(|n| number(n)))
        .then_some("Failed to parse RSA JWK"),
        b"EC" => {
            let private = field("$.d").is_none() || number("$.d");
            let curve = field("$.crv").is_some_and(|c| is_curve(c_str(&c)));
            (!(number("$.x") && number("$.y") && private && curve))
                .then_some("Failed to parse EC JWK")
        }
        _ => Some("Unmanaged key type (expected 'oct', 'RSA' or 'EC'"),
    };
    problem.map_or(Ok(()), |p| Err(p.to_string()))
}

const CURVES: &str = "\
    sect163k1 K-163 sect163r1 sect163r2 B-163 sect193r1 sect193r2 sect233k1 K-233 \
    sect233r1 B-233 sect239k1 sect283k1 K-283 sect283r1 B-283 sect409k1 K-409 \
    sect409r1 B-409 sect571k1 K-571 sect571r1 B-571 secp160k1 secp160r1 secp160r2 \
    secp192k1 prime192v1 secp192r1 P-192 secp224k1 secp224r1 P-224 secp256k1 \
    prime256v1 secp256r1 P-256 secp384r1 P-384 secp521r1 P-521 brainpoolP256r1 \
    brainpoolP384r1 brainpoolP512r1 x25519 x448 brainpoolP256r1tls13 \
    brainpoolP384r1tls13 brainpoolP512r1tls13 GC256A GC256B GC256C GC256D GC512A \
    GC512B GC512C curveSM2 ffdhe2048 ffdhe3072 ffdhe4096 ffdhe6144 ffdhe8192 \
    MLKEM512 MLKEM768 MLKEM1024 MLKEM512 MLKEM768 MLKEM1024 SecP256r1MLKEM512 \
    MLKEM512X25519 SecP256r1MLKEM768 X25519MLKEM768 SecP384r1MLKEM1024 \
    curveSM2MLKEM768 X25519Kyber768Draft00 SecP256r1Kyber768Draft00 ecdh_x25519 \
    ecdh_x448";

/// Whether `curves2nid()` knows the name.
fn is_curve(name: &[u8]) -> bool {
    CURVES.split(' ').any(|c| c.as_bytes() == name)
}

/// The integer form of a claim is asked with `int`.
fn check_jwt_query(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), String> {
    match args.str_at(1) {
        Some(kind) if !kind.is_empty() => {
            if c_str(kind) != b"int" {
                return Err("output_type only supports \"int\" as argument".to_string());
            }
            args[1] = Arg::Sint(0);
        }
        _ => {}
    }
    Ok(())
}

/// What a `jwt_verify` converter takes its second argument for.
#[derive(PartialEq)]
enum Key {
    Either,
    Secret,
    Certificate,
}

/// `sample_conv_jwt_verify_check`. The file a certificate argument names is
/// loaded, but whatever that gives, the converter is accepted.
fn check_jwt_verify(
    args: &mut [Arg],
    env: &mut ParseEnv,
    expect: Key,
    name: &str,
) -> Result<(), String> {
    for at in 0..2 {
        // what names no variable stays text
        let _ = variable_arg(args, at, env);
    }
    if expect == Key::Either && !env.deprecated_allowed {
        env.warn(format!(
            "parsing [{}:{}]: 'jwt_verify' converter is deprecated, use 'jwt_verify_secret' or 'jwt_verify_cert' instead.\n",
            env.file, env.line
        ));
    }
    // `jwt_parse_alg`
    let algorithm = match args.first() {
        Some(Arg::Str(alg)) => match c_str(alg) {
            b"none" => Some(b'n'),
            text @ (b"HS256" | b"HS384" | b"HS512" | b"RS256" | b"RS384" | b"RS512" | b"ES256"
            | b"ES384" | b"ES512" | b"PS256" | b"PS384" | b"PS512") => Some(text[0]),
            text => return Err(format!("unknown JWT algorithm: {}", shown(text))),
        },
        _ => None,
    };
    let literal_key = matches!(args.get(1), Some(Arg::Str(_)));
    let literal_algorithm = !matches!(args.first(), Some(Arg::Var(_)));
    match algorithm {
        _ if !literal_key => Ok(()),
        Some(b'n') => Ok(()),
        Some(b'H') if expect == Key::Certificate => {
            Err(format!("Can't use HMAC-based tokens with {name} converter"))
        }
        Some(b'H') => Ok(()),
        _ if expect == Key::Secret && literal_algorithm => Err(format!(
            "Can't use non-HMAC-based tokens with {name} converter"
        )),
        _ => {
            if expect != Key::Secret
                && let (Some(Arg::Str(key)), Some(certificates)) =
                    (args.get(1), env.certificates.as_mut())
            {
                certificates.load(c_str(key));
            }
            Ok(())
        }
    }
}

fn check_verify(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), String> {
    check_jwt_verify(args, env, Key::Either, "jwt_verify")
}

fn check_verify_secret(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), String> {
    check_jwt_verify(args, env, Key::Secret, "jwt_verify_secret")
}

fn check_verify_cert(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), String> {
    check_jwt_verify(args, env, Key::Certificate, "jwt_verify_cert")
}

const SINT_0: Spec = spec(0, &[A::Sint]);
const SINT_STR_STR_STR_3: Spec = spec(3, &[A::Sint, A::Str, A::Str, A::Str]);
const SINT_STR_STR_STR_STR_4: Spec = spec(4, &[A::Sint, A::Str, A::Str, A::Str, A::Str]);
const STR_1: Spec = spec(1, &[A::Str]);
const STR_STR_0: Spec = spec(0, &[A::Str, A::Str]);
const STR_STR_2: Spec = spec(2, &[A::Str, A::Str]);

#[rustfmt::skip]
pub(super) const TABLE: &[Conv] = &[
    new_conv("x509_v_err_str", NONE, None, T::Sint, T::Str, x509_v_err_str),
    new_conv("curve2name", STR_1, Some(check_curve_name), T::Any, T::Str, curve2name),
];

/// `X509_V_*` of the number, else the number.
fn x509_v_err_str(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let Data::Sint(code) = smp.data else {
        return false;
    };
    // An `int` in C.
    match x509::verify_error_name(code as i32) {
        Some(name) => {
            smp.set_str(name);
            smp.flags |= flag::CONST;
        }
        None => {
            smp.set_str((code as u64).to_string().into_bytes());
            smp.flags &= !flag::CONST;
        }
    }
    true
}

fn curve2name(args: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    let found = match &smp.data {
        Data::Sint(number) => x509::curve_spellings(Some(*number), b""),
        Data::Str(name) => x509::curve_spellings(None, name),
        _ => return false,
    };
    let format = c_str(args.str_at(0).unwrap_or_default());
    let at = [&b"iana"[..], b"ansi", b"nist"]
        .iter()
        .position(|f| format.eq_ignore_ascii_case(f));
    match found.and_then(|names| at.and_then(|at| names[at])) {
        Some(name) => {
            smp.set_str(name);
            smp.flags |= flag::CONST;
            true
        }
        None => smp.data.convert(T::Str),
    }
}

pub(super) const LATER: &[Conv] = &[
    // src/jwe.c
    conv(
        "jwt_decrypt_cert",
        STR_1,
        Some(check_certificate),
        T::Bin,
        T::Bin,
    ),
    conv("jwt_decrypt_jwk", STR_1, Some(check_jwk), T::Bin, T::Bin),
    conv(
        "jwt_decrypt_secret",
        STR_1,
        Some(check_secret),
        T::Bin,
        T::Bin,
    ),
    // src/sample.c
    conv(
        "jwt_header_query",
        STR_STR_0,
        Some(check_jwt_query),
        T::Bin,
        T::Any,
    ),
    conv(
        "jwt_payload_query",
        STR_STR_0,
        Some(check_jwt_query),
        T::Bin,
        T::Any,
    ),
    conv("jwt_verify", STR_STR_2, Some(check_verify), T::Bin, T::Sint),
    conv(
        "jwt_verify_cert",
        STR_STR_2,
        Some(check_verify_cert),
        T::Bin,
        T::Sint,
    ),
    conv(
        "jwt_verify_secret",
        STR_STR_2,
        Some(check_verify_secret),
        T::Bin,
        T::Sint,
    ),
    // src/ssl_ocsp.c
    new_conv(
        "ocsp_check_err_str",
        NONE,
        None,
        T::Sint,
        T::Str,
        check_err_str,
    ),
    // src/ssl_sample.c
    conv(
        "aes_cbc_dec",
        SINT_STR_STR_STR_3,
        Some(check_cbc),
        T::Bin,
        T::Bin,
    ),
    conv(
        "aes_cbc_enc",
        SINT_STR_STR_STR_3,
        Some(check_cbc),
        T::Bin,
        T::Bin,
    ),
    conv(
        "aes_gcm_dec",
        SINT_STR_STR_STR_STR_4,
        Some(check_gcm_dec),
        T::Bin,
        T::Bin,
    ),
    conv(
        "aes_gcm_enc",
        SINT_STR_STR_STR_STR_4,
        Some(check_gcm_enc),
        T::Bin,
        T::Bin,
    ),
    conv("digest", STR_1, Some(check_digest), T::Bin, T::Bin),
    conv("hmac", STR_STR_2, Some(check_hmac), T::Bin, T::Bin),
    conv(
        "secure_memcmp",
        STR_1,
        Some(check_secure_memcmp),
        T::Bin,
        T::Bool,
    ),
    conv("sha2", SINT_0, Some(check_sha2), T::Bin, T::Bin),
];

/// The results of `do-ocsp-request`, `ssl_ocsp_check_err_to_str()`.
const CHECK_ERRORS: [&str; 12] = [
    "",
    "OCSP verification failed",
    "OCSP unknown cert",
    "OCSP response(s) invalid",
    "OCSP response signature verification failure",
    "OCSP response not yet valid (contains a date in the future)",
    "OCSP response has expired",
    "no OCSP response available for certificate or responder unreachable",
    "unable to get issuer certificate",
    "CID mismatch",
    "Memory allocation failed",
    "Timeout",
];

fn check_err_str(_: &[Arg], smp: &mut Sample, _: &mut dyn Context) -> bool {
    // C takes it as an `enum`, of 32 bits.
    let code = smp.data.sint() as u32 as usize;
    smp.set_str(CHECK_ERRORS.get(code).copied().unwrap_or_default());
    smp.flags |= flag::CONST;
    true
}
