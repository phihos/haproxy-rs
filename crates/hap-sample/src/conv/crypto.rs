//! Converters for digests, HMAC, AES and JSON web tokens, and those that name
//! TLS codes. Declared only, with the argument checks: `served.rs` has them.
//! C: ssl_sample.c, ssl_utils.c, ssl_ocsp.c, sample.c (jwt), jwe.c, jwt.c

use crate::args::{Arg, ArgType as A, Args, NONE, Spec};
use crate::context::Context;
use crate::expr::{JwtKey, ParseEnv};
use crate::registry::{Conv, new_conv, spec};
use crate::sample::{Data, Sample, SmpType as T, flag};
use crate::vars;
use hap_core::base64;
use hap_core::msg;
use hap_tls::jose::EcCurve;
use hap_tls::x509;

use super::c_str;

mod aes;
mod digest;
mod jwe;
mod jws;

use super::json::string_at;
use super::string::variable_arg;

/// The error of `vars_check_arg`, which C often leaves unset.
fn variable(args: &mut [Arg], at: usize, env: &mut ParseEnv) -> Result<(), Vec<u8>> {
    variable_arg(args, at, env).map_err(|e| e.unwrap_or_else(|| "(null)".into()))
}

/// Makes argument `at` a variable or decodes it from base64; an empty one stays
/// (`sample_check_arg_base64`).
fn base64_arg(args: &mut [Arg], at: usize, env: &mut ParseEnv) -> Result<(), Vec<u8>> {
    const BAD: &str =
        "argument needs to be base64 encoded, and can either be a string or a variable";
    let Some(Arg::Str(text)) = args.get(at) else {
        return Err("unexpected argument type".into());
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

fn check_sha2(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    match args.first() {
        Some(&Arg::Sint(bits)) if !matches!(bits, 224 | 256 | 384 | 512) => {
            Err(msg!("Unsupported number of bits: '{}'", bits))
        }
        _ => Ok(()),
    }
}

/// Checks one argument of a list.
type ArgCheck = fn(&mut [Arg], usize, &mut ParseEnv) -> Result<(), Vec<u8>>;

/// `check_aes`: the key size, then the nonce, the key, the tag of GCM and the
/// optional additional data. `tag` is how a GCM tag is taken.
fn check_aes(args: &mut [Arg], env: &mut ParseEnv, tag: Option<ArgCheck>) -> Result<(), Vec<u8>> {
    if !matches!(args.sint_at(0), Some(128 | 192 | 256)) {
        return Err("key size must be 128, 192 or 256 (bits).".into());
    }
    base64_arg(args, 1, env).map_err(|e| msg!("failed to parse nonce : {}", e))?;
    base64_arg(args, 2, env).map_err(|e| msg!("failed to parse key : {}", e))?;
    let mut data = 3;
    if let Some(tag) = tag {
        tag(args, 3, env).map_err(|e| msg!("failed to parse aead_tag : {}", e))?;
        data = 4;
    }
    if args.len() > data {
        base64_arg(args, data, env).map_err(|e| msg!("failed to parse aad : {}", e))?;
    }
    Ok(())
}

fn check_cbc(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), Vec<u8>> {
    check_aes(args, env, None)
}

/// The tag is stored in a variable.
fn check_gcm_enc(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), Vec<u8>> {
    check_aes(args, env, Some(variable))
}

/// The tag is given.
fn check_gcm_dec(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), Vec<u8>> {
    check_aes(args, env, Some(base64_arg))
}

fn check_digest(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    match digest::Algorithm::named(c_str(args.str_at(0).unwrap_or_default())) {
        Some(_) => Ok(()),
        None => Err("algorithm must be a valid OpenSSL message digest name.".into()),
    }
}

/// An argument which is bytes decoded while parsing, or a variable holding
/// them in base64 (`sample_conv_var2smp_str` and `base64dec`).
fn secret(args: &[Arg], at: usize, opt: u32, ctx: &mut dyn Context) -> Option<Vec<u8>> {
    match args.get(at)? {
        Arg::Str(bytes) => Some(bytes.clone()),
        Arg::Var(desc) => {
            let mut held = Sample::new(opt);
            if !vars::fetch(ctx, desc, &mut held, None) || !held.data.convert(T::Str) {
                return None;
            }
            base64::decode(held.data.bytes()).ok()
        }
        _ => None,
    }
}

fn check_hmac(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), Vec<u8>> {
    check_digest(args, env)?;
    base64_arg(args, 1, env).map_err(|e| msg!("failed to parse key : {}", e))
}

fn check_secure_memcmp(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), Vec<u8>> {
    let name = args.str_at(0).unwrap_or_default();
    if name.is_empty() {
        return Err("missing variable name".into());
    }
    let name = name.to_vec();
    variable_arg(args, 0, env).map_err(|_| msg!("failed to register variable name '{}'", name))
}

fn check_curve_name(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    let format = c_str(args.str_at(0).unwrap_or_default());
    if [&b"iana"[..], b"ansi", b"nist"]
        .iter()
        .any(|f| format.eq_ignore_ascii_case(f))
    {
        Ok(())
    } else {
        Err("expected 'iana', 'ansi' or 'nist'".into())
    }
}

fn check_secret(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), Vec<u8>> {
    base64_arg(args, 0, env).map_err(|e| msg!("failed to parse secret: {}", e))
}

/// `sample_conv_jwt_decrypt_cert_check`
fn check_certificate(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), Vec<u8>> {
    // a variable is looked up when it runs
    if variable_arg(args, 0, env).is_ok() {
        return Ok(());
    }
    let name = c_str(args.str_at(0).unwrap_or_default()).to_vec();
    let key = env.certificates.as_ref().map(|c| c.key(&name));
    match key.unwrap_or(JwtKey::Unknown) {
        JwtKey::Private => Ok(()),
        JwtKey::Unknown => Err(msg!("unknown certificate {}", name)),
        JwtKey::Unavailable => Err(msg!(
            "unusable certificate {} (missing private key or \"jwt\" option not set to \"on\")",
            name
        )),
    }
}

/// A literal JSON web key has a known type and the fields of it. C has OpenSSL
/// build the key too, which also refuses numbers that are no key.
fn check_jwk(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), Vec<u8>> {
    if variable_arg(args, 0, env).is_ok() {
        return Ok(());
    }
    let jwk = args.str_at(0).unwrap_or_default();
    let field = |name: &str| string_at(jwk, name.as_bytes(), env.bufsize);
    // `base64url_to_BIGNUM`
    let number = |name: &str| field(name).is_some_and(|v| base64::decode_url(&v).is_ok());
    let Some(kind) = field("$.kty") else {
        return Err("Missing key type (expected 'oct', 'RSA' or 'EC')".into());
    };
    let problem = match c_str(&kind) {
        b"oct" => field("$.k").is_none().then_some("Missing 'k' field in JWK"),
        b"RSA" => (!["$.n", "$.e", "$.d", "$.p", "$.q", "$.dp", "$.dq", "$.qi"]
            .iter()
            .all(|n| number(n)))
        .then_some("Failed to parse RSA JWK"),
        b"EC" => {
            let private = field("$.d").is_none() || number("$.d");
            let fields = number("$.x") && number("$.y") && private;
            let curve = field("$.crv").map(|c| c_str(&c).to_vec());
            let built = match &curve {
                Some(name) if EcCurve::by_name(name).is_some() => {
                    jwe::elliptic(jwk, env.bufsize).is_some()
                }
                // The key of another curve cannot be tried here, and
                // `secp256r1` is no name to build one with.
                Some(name) if name != b"secp256r1" && is_curve(name) => {
                    env.unanswered
                        .push("jwt_decrypt_jwk with this elliptic curve");
                    true
                }
                _ => false,
            };
            (!(fields && built)).then_some("Failed to parse EC JWK")
        }
        _ => Some("Unmanaged key type (expected 'oct', 'RSA' or 'EC'"),
    };
    problem.map_or(Ok(()), |p| Err(p.to_string().into()))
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
fn check_jwt_query(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), Vec<u8>> {
    match args.str_at(1) {
        Some(kind) if !kind.is_empty() => {
            if c_str(kind) != b"int" {
                return Err("output_type only supports \"int\" as argument".into());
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
) -> Result<(), Vec<u8>> {
    for at in 0..2 {
        // what names no variable stays text
        let _ = variable_arg(args, at, env);
    }
    if expect == Key::Either && !env.deprecated_allowed {
        env.warn(msg!("parsing [{}:{}]: 'jwt_verify' converter is deprecated, use 'jwt_verify_secret' or 'jwt_verify_cert' instead.\n", env.file, env.line));
    }
    // `jwt_parse_alg`
    let algorithm = match args.first() {
        Some(Arg::Str(alg)) => match c_str(alg) {
            b"none" => Some(b'n'),
            text @ (b"HS256" | b"HS384" | b"HS512" | b"RS256" | b"RS384" | b"RS512" | b"ES256"
            | b"ES384" | b"ES512" | b"PS256" | b"PS384" | b"PS512") => Some(text[0]),
            text => return Err(msg!("unknown JWT algorithm: {}", text)),
        },
        _ => None,
    };
    let literal_key = matches!(args.get(1), Some(Arg::Str(_)));
    let literal_algorithm = !matches!(args.first(), Some(Arg::Var(_)));
    match algorithm {
        _ if !literal_key => Ok(()),
        Some(b'n') => Ok(()),
        Some(b'H') if expect == Key::Certificate => {
            Err(msg!("Can't use HMAC-based tokens with {} converter", name))
        }
        Some(b'H') => Ok(()),
        _ if expect == Key::Secret && literal_algorithm => Err(msg!(
            "Can't use non-HMAC-based tokens with {} converter",
            name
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

fn check_verify(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), Vec<u8>> {
    check_jwt_verify(args, env, Key::Either, "jwt_verify")
}

fn check_verify_secret(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), Vec<u8>> {
    check_jwt_verify(args, env, Key::Secret, "jwt_verify_secret")
}

fn check_verify_cert(args: &mut Vec<Arg>, env: &mut ParseEnv) -> Result<(), Vec<u8>> {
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
    new_conv(
        "aes_cbc_dec",
        SINT_STR_STR_STR_3,
        Some(check_cbc),
        T::Bin,
        T::Bin,
        aes::cbc_dec,
    ),
    new_conv(
        "aes_cbc_enc",
        SINT_STR_STR_STR_3,
        Some(check_cbc),
        T::Bin,
        T::Bin,
        aes::cbc_enc,
    ),
    new_conv(
        "aes_gcm_dec",
        SINT_STR_STR_STR_STR_4,
        Some(check_gcm_dec),
        T::Bin,
        T::Bin,
        aes::gcm_dec,
    ),
    new_conv(
        "aes_gcm_enc",
        SINT_STR_STR_STR_STR_4,
        Some(check_gcm_enc),
        T::Bin,
        T::Bin,
        aes::gcm_enc,
    ),
    new_conv(
        "jwt_decrypt_cert",
        STR_1,
        Some(check_certificate),
        T::Bin,
        T::Bin,
        jwe::decrypt_certificate,
    ),
    new_conv(
        "jwt_decrypt_jwk",
        STR_1,
        Some(check_jwk),
        T::Bin,
        T::Bin,
        jwe::decrypt_jwk,
    ),
    new_conv(
        "jwt_decrypt_secret",
        STR_1,
        Some(check_secret),
        T::Bin,
        T::Bin,
        jwe::decrypt_secret,
    ),
    new_conv(
        "jwt_header_query",
        STR_STR_0,
        Some(check_jwt_query),
        T::Bin,
        T::Any,
        jws::header_query,
    ),
    new_conv(
        "jwt_payload_query",
        STR_STR_0,
        Some(check_jwt_query),
        T::Bin,
        T::Any,
        jws::payload_query,
    ),
    new_conv(
        "jwt_verify",
        STR_STR_2,
        Some(check_verify),
        T::Bin,
        T::Sint,
        jws::verify_either,
    ),
    new_conv(
        "jwt_verify_cert",
        STR_STR_2,
        Some(check_verify_cert),
        T::Bin,
        T::Sint,
        jws::verify_certificate,
    ),
    new_conv(
        "jwt_verify_secret",
        STR_STR_2,
        Some(check_verify_secret),
        T::Bin,
        T::Sint,
        jws::verify_secret,
    ),
    new_conv("curve2name", STR_1, Some(check_curve_name), T::Any, T::Str, curve2name),
    new_conv("digest", STR_1, Some(check_digest), T::Bin, T::Bin, digest::digest),
    new_conv("hmac", STR_STR_2, Some(check_hmac), T::Bin, T::Bin, digest::hmac),
    new_conv(
        "secure_memcmp",
        STR_1,
        Some(check_secure_memcmp),
        T::Bin,
        T::Bool,
        digest::secure_memcmp,
    ),
    new_conv("sha2", SINT_0, Some(check_sha2), T::Bin, T::Bin, digest::sha2),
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
