//! Signed tokens: `jwt_header_query`, `jwt_payload_query` and `jwt_verify*`.
//! C: jwt.c, and the converters of sample.c

use hap_core::base64;
use hap_tls::jose::{Hash, KeyError, Scheme};

use crate::args::Arg;
use crate::context::Context;
use crate::sample::{Sample, SmpType as T};
use crate::vars;

use super::super::c_str;
use super::digest::Algorithm;

/// The first `count` parts of a token between dots, and whether more follow.
/// `None` if there are fewer (`jwt_tokenize`).
pub(super) fn parts(token: &[u8], count: usize) -> Option<(Vec<&[u8]>, bool)> {
    let mut split = token.split(|&c| c == b'.');
    let found: Vec<&[u8]> = split.by_ref().take(count).collect();
    (found.len() == count).then(|| (found, split.next().is_some()))
}

/// What a verification says, which the converter gives as a number
/// (`jwt_vrfy_status`).
#[derive(Clone, Copy)]
enum Verdict {
    Ok = 1,
    Wrong = 0,
    UnknownAlgorithm = -1,
    UnmanagedAlgorithm = -2,
    InvalidToken = -3,
    UnknownCertificate = -5,
    UnavailableCertificate = -7,
}

#[derive(Clone, Copy)]
enum Signature {
    None,
    Hmac(Algorithm),
    /// By a key pair, and the size of each half of an `ES*` signature.
    Key(Hash, Scheme, usize),
}

/// `jwt_parse_alg`
fn signature(name: &[u8]) -> Option<Signature> {
    use Signature as S;
    Some(match name {
        b"none" => S::None,
        b"HS256" => S::Hmac(Algorithm::Sha256),
        b"HS384" => S::Hmac(Algorithm::Sha384),
        b"HS512" => S::Hmac(Algorithm::Sha512),
        b"RS256" => S::Key(Hash::Sha256, Scheme::Pkcs1, 0),
        b"RS384" => S::Key(Hash::Sha384, Scheme::Pkcs1, 0),
        b"RS512" => S::Key(Hash::Sha512, Scheme::Pkcs1, 0),
        b"ES256" => S::Key(Hash::Sha256, Scheme::Ecdsa, 32),
        b"ES384" => S::Key(Hash::Sha384, Scheme::Ecdsa, 48),
        b"ES512" => S::Key(Hash::Sha512, Scheme::Ecdsa, 66),
        b"PS256" => S::Key(Hash::Sha256, Scheme::Pss, 0),
        b"PS384" => S::Key(Hash::Sha384, Scheme::Pss, 0),
        b"PS512" => S::Key(Hash::Sha512, Scheme::Pss, 0),
        _ => return None,
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// `jwt_verify`: the algorithm says what the key argument is.
    Either,
    Secret,
    Certificate,
}

/// `jwt_verify`
fn judge(token: &[u8], name: &[u8], key: &[u8], mode: Mode, ctx: &dyn Context) -> Verdict {
    use Verdict as V;
    let Some(algorithm) = signature(name) else {
        return V::UnknownAlgorithm;
    };
    let jwt = ctx.jwt();
    if matches!(algorithm, Signature::None) && !jwt.is_some_and(|j| j.allow_none_alg) {
        return V::UnmanagedAlgorithm;
    }
    let Some((found, false)) = parts(token, 3) else {
        return V::InvalidToken;
    };
    let [header, claims, encoded] = [found[0], found[1], found[2]];
    if let Signature::None = algorithm {
        return if encoded.is_empty() { V::Ok } else { V::Wrong };
    }
    if encoded.is_empty() {
        return V::InvalidToken;
    }
    let Ok(decoded) = base64::decode_url(encoded) else {
        return V::InvalidToken;
    };
    if decoded.len() > ctx.bufsize() {
        return V::InvalidToken;
    }
    let signed = &token[..header.len() + 1 + claims.len()];
    match algorithm {
        Signature::None => V::Wrong,
        Signature::Hmac(_) if mode == Mode::Certificate => V::UnmanagedAlgorithm,
        Signature::Hmac(digest) => {
            use subtle::ConstantTimeEq;
            match digest.hmac(key, signed) {
                Some(expected) if bool::from(expected.ct_eq(&decoded)) => V::Ok,
                _ => V::Wrong,
            }
        }
        Signature::Key(..) if mode == Mode::Secret => V::UnmanagedAlgorithm,
        Signature::Key(hash, scheme, half) => {
            let public = jwt.map_or(Err(KeyError::Unknown), |j| j.public_key(c_str(key)));
            let public = match public {
                Ok(public) => public,
                Err(KeyError::Unknown) => return V::UnknownCertificate,
                Err(KeyError::Unavailable) => return V::UnavailableCertificate,
            };
            if scheme == Scheme::Ecdsa && decoded.len() != 2 * half {
                return V::InvalidToken;
            }
            if public.verify(hash, scheme, signed, &decoded) {
                V::Ok
            } else {
                V::Wrong
            }
        }
    }
}

/// An argument as text: a variable is cast to a string.
pub(super) fn text(args: &[Arg], at: usize, opt: u32, ctx: &mut dyn Context) -> Option<Vec<u8>> {
    match args.get(at)? {
        Arg::Str(text) => Some(text.clone()),
        Arg::Var(desc) => {
            let mut held = Sample::new(opt);
            (vars::fetch(ctx, desc, &mut held, None) && held.data.convert(T::Str))
                .then(|| held.data.take_bytes())
        }
        _ => None,
    }
}

/// The secret or the certificate, of which a binary variable is taken as it is.
fn key_argument(args: &[Arg], opt: u32, ctx: &mut dyn Context) -> Option<Vec<u8>> {
    let Some(Arg::Var(desc)) = args.get(1) else {
        return text(args, 1, opt, ctx);
    };
    let mut held = Sample::new(opt);
    if !vars::fetch(ctx, desc, &mut held, None) {
        return None;
    }
    if held.data.kind() != T::Bin && !held.data.convert(T::Str) {
        return None;
    }
    Some(held.data.take_bytes())
}

fn verify(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context, mode: Mode) -> bool {
    let limit = ctx.bufsize();
    let Some(name) = text(args, 0, smp.opt, ctx) else {
        return false;
    };
    let name = c_str(&name).to_vec();
    if name.is_empty() || name.len() >= limit {
        return false;
    }
    let Some(key) = key_argument(args, smp.opt, ctx) else {
        return false;
    };
    if key.is_empty() || key.len() >= limit {
        return false;
    }
    let verdict = judge(smp.data.bytes(), &name, &key, mode, ctx);
    smp.set_sint(verdict as i64);
    true
}

pub(super) fn verify_either(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    verify(args, smp, ctx, Mode::Either)
}

pub(super) fn verify_secret(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    verify(args, smp, ctx, Mode::Secret)
}

pub(super) fn verify_certificate(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    verify(args, smp, ctx, Mode::Certificate)
}

/// `sample_conv_jwt_member_query`: the decoded part `member` of the token, or
/// what `json_query` finds in it.
fn member(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context, member: usize) -> bool {
    let Some((found, _)) = parts(smp.data.bytes(), member + 1) else {
        return false;
    };
    let Ok(decoded) = base64::decode_url(found[member]) else {
        return false;
    };
    // A JSON string could hold what no C string can.
    if decoded.contains(&0) {
        return false;
    }
    let literal = matches!(args.first(), Some(Arg::Str(_)));
    smp.set_str(decoded);
    !literal || super::super::json::query(args, smp, ctx)
}

pub(super) fn header_query(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    member(args, smp, ctx, 0)
}

pub(super) fn payload_query(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    member(args, smp, ctx, 1)
}
