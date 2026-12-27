//! What ACME computes with a private key: the public JSON web key of an
//! account, the signatures of its messages and the request for a certificate.
//! C: jws.c, acme.c: acme_x509_req()

use hmac::{Hmac, KeyInit, Mac};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::elliptic_curve::sec1::ToSec1Point;
use rsa::Pkcs1v15Sign;
use rsa::traits::PublicKeyParts;
use sha2::{Digest, Sha256, Sha384, Sha512};

use super::EcCurve;
use super::private::{DecryptKey, Kind};
use crate::store::{key::PrivateKey, tlv};
use crate::x509::Algorithm;

/// A private key which signs.
#[derive(Debug)]
pub struct SigningKey {
    key: DecryptKey,
    /// OpenSSL has another type for RSA keys restricted to PSS, for which C
    /// makes no public key.
    pss: bool,
}

/// The public half.
enum Public {
    Rsa(Vec<u8>, Vec<u8>),
    /// The curve's name and OID, and the coordinates with all their bytes.
    Ec(&'static str, &'static [u8], Vec<u8>, Vec<u8>),
}

/// A number without the zeros in front, as `BN_bn2bin()` writes it.
fn magnitude(number: &[u8]) -> &[u8] {
    let zeros = number.iter().take_while(|&&c| c == 0).count();
    &number[zeros..]
}

macro_rules! point {
    ($secret:ty, $scalar:expr) => {{
        let secret = <$secret>::from_slice($scalar).ok()?;
        // `to_sec1_bytes()` compresses the points of some curves.
        let public = secret.public_key();
        let point = public.as_affine().to_sec1_point(false);
        let point = point.as_bytes();
        let (x, y) = point.get(1..)?.split_at(point.len() / 2);
        (x.to_vec(), y.to_vec())
    }};
}

macro_rules! ecdsa {
    ($curve:ident, $scalar:expr, $data:expr) => {{
        let key = $curve::ecdsa::SigningKey::from_slice($scalar).ok()?;
        let signature: $curve::ecdsa::Signature = key.try_sign($data).ok()?;
        signature.to_bytes().to_vec()
    }};
}

/// ECDSA over SHA-256 as DER, whatever the curve. A digest shorter than the
/// order stands for the same number with zeros in front.
macro_rules! ecdsa_sha256 {
    ($key:ty, $size:expr, $scalar:expr, $data:expr) => {{
        let key = <$key>::from_slice($scalar).ok()?;
        let mut digest = [0_u8; 66];
        let size: usize = $size.max(32);
        digest[size - 32..size].copy_from_slice(&Sha256::digest($data));
        let signature = key.sign_prehash(&digest[..size]).ok()?;
        let signature: ecdsa::Signature<_> = signature;
        signature.to_der().as_bytes().to_vec()
    }};
}

impl SigningKey {
    pub fn new(key: &PrivateKey) -> SigningKey {
        SigningKey {
            key: DecryptKey::from_private(key),
            pss: key.algorithm == Algorithm::RsaPss,
        }
    }

    fn public(&self) -> Option<Public> {
        match &self.key.0 {
            Kind::Rsa(key) if !self.pss => Some(Public::Rsa(
                magnitude(&key.n().to_be_bytes()).to_vec(),
                magnitude(&key.e().to_be_bytes()).to_vec(),
            )),
            Kind::Ec { curve, scalar } => {
                let scalar = scalar.as_slice();
                let (name, oid, (x, y)): (_, &[u8], _) = match curve {
                    EcCurve::P256 => (
                        "P-256",
                        &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
                        point!(p256::SecretKey, scalar),
                    ),
                    EcCurve::P384 => (
                        "P-384",
                        &[0x2b, 0x81, 0x04, 0x00, 0x22],
                        point!(p384::SecretKey, scalar),
                    ),
                    EcCurve::P521 => (
                        "P-521",
                        &[0x2b, 0x81, 0x04, 0x00, 0x23],
                        point!(p521::SecretKey, scalar),
                    ),
                    EcCurve::Secp256k1 => (
                        "secp256k1",
                        &[0x2b, 0x81, 0x04, 0x00, 0x0a],
                        point!(k256::SecretKey, scalar),
                    ),
                    EcCurve::BrainpoolP256 => (
                        "brainpoolP256r1",
                        &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07],
                        point!(bp256::r1::SecretKey, scalar),
                    ),
                    EcCurve::BrainpoolP384 => (
                        "brainpoolP384r1",
                        &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0b],
                        point!(bp384::r1::SecretKey, scalar),
                    ),
                    EcCurve::Other(_) => return None,
                };
                Some(Public::Ec(name, oid, x, y))
            }
            _ => None,
        }
    }

    /// The `SubjectPublicKeyInfo` of the key.
    pub(crate) fn public_key_info(&self) -> Option<Vec<u8>> {
        Some(match self.public()? {
            Public::Rsa(n, e) => {
                let integer = |number: &[u8]| {
                    let zero: &[u8] = match number.first() {
                        Some(&c) if c >= 0x80 => &[0],
                        _ => &[],
                    };
                    tlv(0x02, &[zero, number])
                };
                let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
                let algorithm = tlv(0x30, &[&tlv(0x06, &[&oid]), &tlv(0x05, &[])]);
                let numbers = tlv(0x30, &[&integer(&n), &integer(&e)]);
                tlv(0x30, &[&algorithm, &tlv(0x03, &[&[0], &numbers])])
            }
            Public::Ec(_, curve, x, y) => {
                let oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
                let algorithm = tlv(0x30, &[&tlv(0x06, &[&oid]), &tlv(0x06, &[curve])]);
                tlv(0x30, &[&algorithm, &tlv(0x03, &[&[0, 4], &x, &y])])
            }
        })
    }

    /// The public key as a JSON web key, `EVP_PKEY_to_pub_jwk()`; empty for a
    /// kind it makes none of.
    pub fn jwk(&self) -> String {
        let text = hap_core::base64::encode_url;
        let text = |number: &[u8]| String::from_utf8_lossy(&text(number)).into_owned();
        match self.public() {
            Some(Public::Rsa(n, e)) => format!(
                "{{\"e\":\"{}\",\"kty\":\"RSA\",\"n\":\"{}\"}}",
                text(&e),
                text(&n)
            ),
            // C writes the coordinates without their leading zeros.
            Some(Public::Ec(name, _, x, y)) => format!(
                "{{\"crv\":\"{name}\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
                text(magnitude(&x)),
                text(magnitude(&y))
            ),
            None => String::new(),
        }
    }

    /// `jws_thumbprint()`.
    pub fn thumbprint(&self) -> String {
        let digest = Sha256::digest(self.jwk().as_bytes());
        String::from_utf8_lossy(&hap_core::base64::encode_url(&digest)).into_owned()
    }

    /// What the `TXT` record of an ACME `dns-01` challenge holds for `token`,
    /// where this is the account's key and `thumbprint` its thumbprint.
    pub fn txt_record(token: &[u8], thumbprint: &str) -> Vec<u8> {
        let digest = Sha256::digest([token, b".", thumbprint.as_bytes()].concat());
        hap_core::base64::encode_url(&digest)
    }

    /// The `alg` of its signatures, `EVP_PKEY_to_jws_alg()`: `None` for a key
    /// of a curve no algorithm is named for.
    pub fn algorithm(&self) -> Option<&'static str> {
        match &self.key.0 {
            Kind::Ec { curve, .. } => match curve {
                EcCurve::P256 => Some("ES256"),
                EcCurve::P384 => Some("ES384"),
                EcCurve::P521 => Some("ES512"),
                _ => None,
            },
            Kind::Curve => None,
            _ => Some("RS256"),
        }
    }

    /// The signature of a JSON web signature; empty where none can be made.
    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        self.jws(data).unwrap_or_default()
    }

    fn jws(&self, data: &[u8]) -> Option<Vec<u8>> {
        match &self.key.0 {
            Kind::Rsa(key) if !self.pss => {
                let scheme = Pkcs1v15Sign::new::<Sha256>();
                let mut rng = getrandom::SysRng;
                key.sign_with_rng(&mut rng, scheme, &Sha256::digest(data))
                    .ok()
            }
            Kind::Ec { curve, scalar } => {
                let scalar = scalar.as_slice();
                Some(match curve {
                    EcCurve::P256 => ecdsa!(p256, scalar, data),
                    EcCurve::P384 => ecdsa!(p384, scalar, data),
                    EcCurve::P521 => ecdsa!(p521, scalar, data),
                    _ => return None,
                })
            }
            _ => None,
        }
    }

    /// `X509_REQ_sign()` with SHA-256: the signature and its algorithm.
    pub(crate) fn sign_sha256(&self, data: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        match &self.key.0 {
            Kind::Rsa(_) => {
                let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
                let algorithm = tlv(0x30, &[&tlv(0x06, &[&oid]), &tlv(0x05, &[])]);
                Some((self.jws(data)?, algorithm))
            }
            Kind::Ec { curve, scalar } => {
                let scalar = scalar.as_slice();
                let oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
                let algorithm = tlv(0x30, &[&tlv(0x06, &[&oid])]);
                let signature = match curve {
                    EcCurve::P256 => ecdsa_sha256!(p256::ecdsa::SigningKey, 32, scalar, data),
                    EcCurve::P384 => ecdsa_sha256!(p384::ecdsa::SigningKey, 48, scalar, data),
                    // 65 bytes and not 66: of a longer digest than the 521
                    // bits of the order the first bits are taken.
                    EcCurve::P521 => ecdsa_sha256!(p521::ecdsa::SigningKey, 65, scalar, data),
                    EcCurve::Secp256k1 => {
                        ecdsa_sha256!(k256::ecdsa::SigningKey, 32, scalar, data)
                    }
                    EcCurve::BrainpoolP256 => ecdsa_sha256!(
                        ecdsa::SigningKey::<bp256::BrainpoolP256r1>,
                        32,
                        scalar,
                        data
                    ),
                    EcCurve::BrainpoolP384 => ecdsa_sha256!(
                        ecdsa::SigningKey::<bp384::BrainpoolP384r1>,
                        48,
                        scalar,
                        data
                    ),
                    EcCurve::Other(_) => return None,
                };
                Some((signature, algorithm))
            }
            _ => None,
        }
    }
}

/// The HMAC of an external account binding, with SHA of `bits`.
pub fn hmac(bits: u32, key: &[u8], data: &[u8]) -> Vec<u8> {
    fn of<M: Mac + KeyInit>(key: &[u8], data: &[u8]) -> Vec<u8> {
        let Ok(mut mac) = <M as KeyInit>::new_from_slice(key) else {
            return Vec::new();
        };
        mac.update(data);
        mac.finalize().into_bytes().to_vec()
    }
    match bits {
        384 => of::<Hmac<Sha384>>(key, data),
        512 => of::<Hmac<Sha512>>(key, data),
        _ => of::<Hmac<Sha256>>(key, data),
    }
}

/// An address as `a2i_IPADDRESS()` reads it: 4 or 16 bytes.
fn address(text: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(text).ok()?;
    if text.contains(':') {
        let address: std::net::Ipv6Addr = text.parse().ok()?;
        return Some(address.octets().to_vec());
    }
    // `sscanf("%d.%d.%d.%d")`, which takes blanks and signs before a number.
    let mut parts = text.split('.').map(|part| {
        let part = part.trim_start_matches(|c: char| c.is_ascii_whitespace());
        part.parse::<u8>().ok()
    });
    let address: Vec<u8> = parts.by_ref().take(4).collect::<Option<_>>()?;
    (address.len() == 4 && parts.next().is_none()).then_some(address)
}

/// The blanks `X509V3_parse_list()` takes off a name.
fn trim(text: &[u8]) -> &[u8] {
    let blank = |c: &u8| c.is_ascii_whitespace() || *c == 0x0b;
    let from = text.iter().position(|c| !blank(c)).unwrap_or(text.len());
    let to = text
        .iter()
        .rposition(|c| !blank(c))
        .map_or(from, |at| at + 1);
    &text[from..to]
}

/// A request for a certificate with these names, DER, signed with `key`. The
/// first of them is the common name. `None` for names OpenSSL takes none of.
pub fn certificate_request(key: &SigningKey, domains: &[&[u8]], ips: &[&[u8]]) -> Option<Vec<u8>> {
    let common = domains.first().or(ips.first())?;
    // Every byte is a character of its own, and there are at most 64.
    if common.is_empty() || common.len() > 64 {
        return None;
    }
    let text: String = common.iter().map(|&c| char::from(c)).collect();
    let attribute = tlv(
        0x30,
        &[
            &tlv(0x06, &[&[0x55, 0x04, 0x03]]),
            &tlv(0x0c, &[text.as_bytes()]),
        ],
    );
    let subject = tlv(0x30, &[&tlv(0x31, &[&attribute])]);

    let mut names = Vec::new();
    for domain in domains {
        let value = trim(domain);
        if value.is_empty() {
            return None;
        }
        names.extend(tlv(0x82, &[value]));
    }
    for ip in ips {
        names.extend(tlv(0x87, &[&address(trim(ip))?]));
    }
    let extension = tlv(
        0x30,
        &[
            &tlv(0x06, &[&[0x55, 0x1d, 0x11]]),
            &tlv(0x04, &[&tlv(0x30, &[&names])]),
        ],
    );
    let extensions = tlv(
        0x30,
        &[
            // `extensionRequest`
            &tlv(
                0x06,
                &[&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e]],
            ),
            &tlv(0x31, &[&tlv(0x30, &[&extension])]),
        ],
    );
    let public = key.public_key_info()?;
    let info = tlv(
        0x30,
        &[
            &tlv(0x02, &[&[0]]),
            &subject,
            &public,
            &tlv(0xa0, &[&extensions]),
        ],
    );
    let (signature, algorithm) = key.sign_sha256(&info)?;
    Some(tlv(
        0x30,
        &[&info, &algorithm, &tlv(0x03, &[&[0], &signature])],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{KeyKind, generate_private_key, key};

    struct NoPhrase;

    impl key::PassPhrases for NoPhrase {
        fn next(&mut self, _: usize) -> Option<Vec<u8>> {
            None
        }
    }

    fn made(kind: KeyKind) -> SigningKey {
        let pem = generate_private_key(kind).expect("a key");
        SigningKey::new(&key::read(&pem, &mut NoPhrase).expect("read"))
    }

    #[test]
    fn a_signature_has_the_size_of_its_key() {
        for (kind, alg, size) in [
            (KeyKind::Ec(23), "ES256", 64),
            (KeyKind::Ec(24), "ES384", 96),
            (KeyKind::Rsa(2048), "RS256", 256),
        ] {
            let key = made(kind);
            assert_eq!(key.algorithm(), Some(alg));
            assert_eq!(key.sign(b"text").len(), size);
            assert!(key.jwk().starts_with(if size == 256 {
                "{\"e\":\"AQAB\",\"kty\":\"RSA\",\"n\":\""
            } else {
                "{\"crv\":\"P-"
            }));
        }
    }

    #[test]
    fn names_openssl_refuses_give_no_request() {
        let key = made(KeyKind::Ec(23));
        let of = |domains: &[&[u8]], ips: &[&[u8]]| certificate_request(&key, domains, ips);
        assert!(of(&[b"a.example.com", b" b "], &[b"::1", b"10.0.0.1"]).is_some());
        assert!(of(&[b"a", b""], &[]).is_none());
        assert!(of(&[&[b'a'; 65]], &[]).is_none());
        assert!(of(&[b"a"], &[b"10.0.0"]).is_none());
        assert!(of(&[], &[b"10.0.0.1 "]).is_some());
    }

    #[test]
    fn hmac_has_the_size_of_its_hash() {
        assert_eq!(hmac(256, b"k", b"d").len(), 32);
        assert_eq!(hmac(512, b"k", b"d").len(), 64);
    }

    #[test]
    fn a_p521_key_signs_the_sha256_of_a_request() {
        use p256::ecdsa::signature::hazmat::PrehashVerifier;
        let pem = generate_private_key(KeyKind::Ec(25)).expect("key");
        let private = key::read(&pem, &mut NoPhrase).expect("read");
        let (signature, _) = SigningKey::new(&private)
            .sign_sha256(b"data")
            .expect("sign");
        let scalar = private.scalar().expect("scalar");
        let secret = p521::SecretKey::from_slice(scalar).expect("secret");
        let point = secret.public_key().to_sec1_bytes();
        let public = p521::ecdsa::VerifyingKey::from_sec1_bytes(&point).expect("public");
        let signature = p521::ecdsa::Signature::from_der(&signature).expect("DER");
        let digest = Sha256::digest(b"data");
        public.verify_prehash(&digest, &signature).expect("verify");
    }
}
