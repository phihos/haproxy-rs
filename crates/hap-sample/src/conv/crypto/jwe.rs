//! Encrypted tokens: `jwt_decrypt_secret`, `jwt_decrypt_cert` and
//! `jwt_decrypt_jwk`. Whatever fails, there is no result and no word of why.
//! C: jwe.c

use hap_core::base64;
use hap_tls::jose::{DecryptKey, EcCurve, Jwt, RsaNumbers, RsaPadding};
use subtle::ConstantTimeEq;

use crate::args::Arg;
use crate::context::Context;
use crate::sample::{Data, Sample};

use super::super::c_str;
use super::super::json::{find_object, string_at};
use super::aes::Key;
use super::digest::Algorithm as Digest;
use super::jws::{parts, text};

/// The algorithms for the key, in the order of the table of the settings
/// (`jwe_algs_dflt`). Those for passwords are not managed.
#[derive(Clone, Copy, PartialEq)]
enum Alg {
    Rsa(RsaPadding),
    /// Key wrapping with a secret of this many bits.
    Wrap(usize),
    Direct,
    Agreement,
    /// A key agreement and then key wrapping.
    AgreementWrap(usize),
    Gcm(usize),
}

const ALGORITHMS: [(&str, Alg); 14] = [
    ("RSA1_5", Alg::Rsa(RsaPadding::Pkcs1)),
    ("RSA-OAEP", Alg::Rsa(RsaPadding::OaepSha1)),
    ("RSA-OAEP-256", Alg::Rsa(RsaPadding::OaepSha256)),
    ("A128KW", Alg::Wrap(128)),
    ("A192KW", Alg::Wrap(192)),
    ("A256KW", Alg::Wrap(256)),
    ("dir", Alg::Direct),
    ("ECDH-ES", Alg::Agreement),
    ("ECDH-ES+A128KW", Alg::AgreementWrap(128)),
    ("ECDH-ES+A192KW", Alg::AgreementWrap(192)),
    ("ECDH-ES+A256KW", Alg::AgreementWrap(256)),
    ("A128GCMKW", Alg::Gcm(128)),
    ("A192GCMKW", Alg::Gcm(192)),
    ("A256GCMKW", Alg::Gcm(256)),
];

/// How the content is encrypted: the name, whether by GCM, and the bytes of
/// the AES key.
const ENCODINGS: [(&str, bool, usize); 6] = [
    ("A128CBC-HS256", false, 16),
    ("A192CBC-HS384", false, 24),
    ("A256CBC-HS512", false, 32),
    ("A128GCM", true, 16),
    ("A192GCM", true, 24),
    ("A256GCM", true, 32),
];

/// The public key of the other side of a key agreement.
struct Peer {
    curve: EcCurve,
    point: Vec<u8>,
    apu: Vec<u8>,
    apv: Vec<u8>,
}

struct Header {
    alg: Alg,
    alg_name: &'static str,
    enc: (&'static str, bool, usize),
    /// The tag and the IV of a key wrapped with GCM.
    wrapping: (Vec<u8>, Vec<u8>),
    peer: Option<Peer>,
}

/// The curve, the point and the private number of a JSON web key of type `EC`
/// (`build_EC_PKEY_from_buf`).
pub(super) fn elliptic(jwk: &[u8], size: usize) -> Option<(EcCurve, Vec<u8>, Option<Vec<u8>>)> {
    let field = |name: &str| string_at(jwk, name.as_bytes(), size);
    let number = |name: &str| base64::decode_url(&field(name)?).ok();
    let x = number("$.x")?;
    let y = number("$.y")?;
    let d = match field("$.d") {
        Some(d) => Some(base64::decode_url(&d).ok()?),
        None => None,
    };
    let curve = EcCurve::by_name(c_str(&field("$.crv")?))?;
    let point = curve.point(&x, &y)?;
    Some((curve, point, d))
}

/// `parse_jose`
fn header(jose: &[u8], jwt: &Jwt, size: usize) -> Option<Header> {
    let field = |name: &str| string_at(jose, name.as_bytes(), size);
    let enabled = |list: &[bool], at: usize| list.get(at).copied().unwrap_or(false);
    let name = field("$.alg")?;
    let at = ALGORITHMS.iter().position(|a| a.0.as_bytes() == name)?;
    if !enabled(&jwt.algorithms, at) {
        return None;
    }
    let (alg_name, alg) = ALGORITHMS[at];
    let name = field("$.enc")?;
    let at = ENCODINGS.iter().position(|e| e.0.as_bytes() == name)?;
    if !enabled(&jwt.encodings, at) {
        return None;
    }
    // A field that is there must be base64url.
    let optional = |name: &str| match field(name) {
        Some(value) => base64::decode_url(&value).ok(),
        None => Some(Vec::new()),
    };
    let mandatory = |name: &str| base64::decode_url(&field(name)?).ok();
    let wrapping = if matches!(alg, Alg::Gcm(_)) {
        let tag = mandatory("$.tag").filter(|t| t.len() == 16)?;
        (tag, mandatory("$.iv")?)
    } else {
        (Vec::new(), Vec::new())
    };
    let peer = if matches!(alg, Alg::Agreement | Alg::AgreementWrap(_)) {
        let (curve, point, _) = elliptic(find_object(jose, b"$.epk")?, size)?;
        Some(Peer {
            curve,
            point,
            apu: optional("$.apu")?,
            apv: optional("$.apv")?,
        })
    } else {
        None
    };
    Some(Header {
        alg,
        alg_name,
        enc: ENCODINGS[at],
        wrapping,
        peer,
    })
}

/// A token of five parts and its header.
struct Token<'a> {
    header: Header,
    parts: [&'a [u8]; 5],
}

fn token<'a>(input: &'a [u8], ctx: &dyn Context) -> Option<Token<'a>> {
    let size = ctx.bufsize();
    if input.len() > size {
        return None;
    }
    let (found, false) = parts(input, 5)? else {
        return None;
    };
    let parts: [&[u8]; 5] = found.try_into().ok()?;
    let jose = base64::decode_url(parts[0]).ok()?;
    let header = header(&jose, ctx.jwt()?, size)?;
    Some(Token { header, parts })
}

impl Token<'_> {
    /// The encrypted key; `None` if it is not base64url.
    fn key(&self) -> Option<Vec<u8>> {
        base64::decode_url(self.parts[1]).ok()
    }

    /// The encrypted key of an algorithm which must have one.
    fn required_key(&self) -> Option<Vec<u8>> {
        (!self.parts[1].is_empty()).then(|| self.key())?
    }

    /// Unwraps the key with a secret (`decrypt_cek_aeskw` and
    /// `decrypt_cek_aesgcmkw`).
    fn unwrap(&self, wrapped: &[u8], secret: &[u8]) -> Option<Vec<u8>> {
        match self.header.alg {
            Alg::Wrap(bits) => Key::new(bits, secret)?.unwrap(wrapped),
            Alg::Gcm(bits) => {
                let (tag, iv) = &self.header.wrapping;
                Key::new(bits, secret)?.gcm_open(iv, &[], wrapped, tag)
            }
            _ => None,
        }
    }

    /// The key of the content from a private RSA key
    /// (`do_decrypt_cek_rsa`).
    fn rsa(&self, padding: RsaPadding, key: &DecryptKey) -> Option<Vec<u8>> {
        let wrapped = self.required_key()?;
        match key.rsa_decrypt(padding, &wrapped) {
            Some(cek) => Some(cek),
            // RFC 7516 section 11.5: go on with a random key, so that the
            // time does not tell a wrong padding from a wrong tag.
            None if padding == RsaPadding::Pkcs1 && key.is_rsa() => {
                let mut cek = vec![0; 64];
                getrandom::fill(&mut cek).ok()?;
                Some(cek)
            }
            None => None,
        }
    }

    /// The key of the content from a private EC key (`do_decrypt_cek_ec`).
    fn agree(&self, key: &DecryptKey) -> Option<Vec<u8>> {
        let peer = self.header.peer.as_ref()?;
        let (name, bits, wrapped) = match self.header.alg {
            Alg::Agreement => {
                if !self.parts[1].is_empty() {
                    return None;
                }
                let (name, gcm, size) = self.header.enc;
                (name, size * 8 * if gcm { 1 } else { 2 }, None)
            }
            Alg::AgreementWrap(bits) => (self.header.alg_name, bits, Some(self.required_key()?)),
            _ => return None,
        };
        let secret = key.ecdh(peer.curve, &peer.point)?;
        // The Concat KDF of NIST SP 800-56A with SHA-256.
        let mut info = Vec::new();
        for part in [name.as_bytes(), &peer.apu, &peer.apv] {
            info.extend_from_slice(&(part.len() as u32).to_be_bytes());
            info.extend_from_slice(part);
        }
        info.extend_from_slice(&(bits as u32).to_be_bytes());
        let mut derived = Vec::new();
        for counter in 1..=bits.div_ceil(256) as u32 {
            let block = Digest::Sha256.hash(&[&counter.to_be_bytes(), &secret, &info])?;
            derived.extend(block);
        }
        derived.truncate(bits / 8);
        match wrapped {
            Some(wrapped) => Key::new(bits, &derived)?.unwrap(&wrapped),
            None => Some(derived),
        }
    }

    /// `decrypt_ciphertext`
    fn content(&self, cek: &[u8], limit: usize) -> Option<Vec<u8>> {
        let [aad, _, iv, encrypted, tag] = self.parts;
        let encrypted = base64::decode_url(encrypted).ok()?;
        let iv = base64::decode_url(iv).ok()?;
        let tag = base64::decode_url(tag).ok()?;
        let (_, gcm, size) = self.header.enc;
        if gcm {
            return Key::new(size * 8, cek)?.gcm_open(&iv, aad, &encrypted, &tag);
        }
        // RFC 7518 section 5.2.2: the first half authenticates, the second
        // encrypts.
        let digest = match size {
            16 => Digest::Sha256,
            24 => Digest::Sha384,
            _ => Digest::Sha512,
        };
        let bits = (aad.len() as u64 * 8).to_be_bytes();
        let signed = [aad, &iv, &encrypted, &bits].concat();
        if signed.len() > limit {
            return None;
        }
        let computed = digest.hmac(cek.get(..size)?, &signed)?;
        let half = &computed[..computed.len() / 2];
        if tag.len() != half.len() || !bool::from(tag.ct_eq(half)) {
            return None;
        }
        Key::new(size * 8, cek.get(size..)?)?.cbc_decrypt(&iv, &encrypted)
    }
}

/// Gives the content as the result.
fn finish(smp: &mut Sample, content: Option<Vec<u8>>) -> bool {
    match content {
        Some(content) => {
            smp.data = Data::Bin(content);
            true
        }
        None => false,
    }
}

pub(super) fn decrypt_secret(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let run = |smp: &Sample, ctx: &mut dyn Context| {
        let limit = ctx.bufsize();
        let token = token(smp.data.bytes(), ctx)?;
        if !matches!(token.header.alg, Alg::Wrap(_) | Alg::Gcm(_) | Alg::Direct) {
            return None;
        }
        // A literal secret was decoded with the configuration.
        let mut secret = text(args, 0, smp.opt, ctx)?;
        if matches!(args.first(), Some(Arg::Var(_))) {
            secret = base64::decode(&secret).ok()?;
        }
        let cek = if token.parts[1].is_empty() {
            (token.header.alg == Alg::Direct).then_some(secret)?
        } else {
            token.unwrap(&token.key()?, &secret)?
        };
        token.content(&cek, limit)
    };
    let content = run(smp, ctx);
    finish(smp, content)
}

pub(super) fn decrypt_certificate(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let run = |smp: &Sample, ctx: &mut dyn Context| {
        let limit = ctx.bufsize();
        let token = token(smp.data.bytes(), ctx)?;
        if !matches!(
            token.header.alg,
            Alg::Rsa(_) | Alg::Agreement | Alg::AgreementWrap(_)
        ) {
            return None;
        }
        let name = text(args, 0, smp.opt, ctx)?;
        let key = ctx.jwt()?.private_key(c_str(&name)).ok()?;
        let cek = match token.header.alg {
            Alg::Rsa(padding) => token.rsa(padding, &key)?,
            _ => token.agree(&key)?,
        };
        token.content(&cek, limit)
    };
    let content = run(smp, ctx);
    finish(smp, content)
}

/// What a JSON web key holds (`process_jwk`).
enum Jwk {
    Secret(Vec<u8>),
    Rsa(DecryptKey),
    Elliptic(DecryptKey),
}

fn jwk(text: &[u8], size: usize) -> Option<Jwk> {
    let field = |name: &str| string_at(text, name.as_bytes(), size);
    let number = |name: &str| base64::decode_url(&field(name)?).ok();
    match c_str(&field("$.kty")?) {
        b"oct" => Some(Jwk::Secret(number("$.k")?)),
        b"RSA" => {
            let [n, e, d, p, q] = [
                number("$.n")?,
                number("$.e")?,
                number("$.d")?,
                number("$.p")?,
                number("$.q")?,
            ];
            // These three follow from the others, but must be there.
            for name in ["$.dp", "$.dq", "$.qi"] {
                number(name)?;
            }
            let numbers = RsaNumbers {
                n: &n,
                e: &e,
                d: &d,
                p: &p,
                q: &q,
            };
            Some(Jwk::Rsa(DecryptKey::from_rsa(&numbers)?))
        }
        b"EC" => {
            let (curve, _, d) = elliptic(text, size)?;
            Some(Jwk::Elliptic(DecryptKey::from_ec(curve, d.as_deref())?))
        }
        _ => None,
    }
}

pub(super) fn decrypt_jwk(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let run = |smp: &Sample, ctx: &mut dyn Context| {
        let limit = ctx.bufsize();
        let key = text(args, 0, smp.opt, ctx)?;
        if key.len() > limit {
            return None;
        }
        let token = token(smp.data.bytes(), ctx)?;
        let cek = match (token.header.alg, jwk(&key, limit)?) {
            (Alg::Direct, Jwk::Secret(secret)) => token.parts[1].is_empty().then_some(secret)?,
            (Alg::Wrap(_) | Alg::Gcm(_), Jwk::Secret(secret)) => {
                token.unwrap(&token.required_key()?, &secret)?
            }
            (Alg::Rsa(padding), Jwk::Rsa(key)) => token.rsa(padding, &key)?,
            (Alg::Agreement | Alg::AgreementWrap(_), Jwk::Elliptic(key)) => token.agree(&key)?,
            _ => return None,
        };
        token.content(&cek, limit)
    };
    let content = run(smp, ctx);
    finish(smp, content)
}
