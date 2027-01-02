//! Whether a response is signed by the one who may speak for the issuer of a
//! certificate.
//! C: ssl_ocsp.c: ssl_ocsp_check_response(); crypto/ocsp/ocsp_vfy.c:
//! OCSP_basic_verify() with `OCSP_TRUSTOTHER`

use std::sync::Arc;

use sha1::{Digest, Sha1};
use sha2::{Sha224, Sha256, Sha384, Sha512};

use super::response::{Basic, CertIdRead, Responder, Response};
use super::{Refused, code, extensions};
use crate::crypto::{provider, signed};
use crate::server::chain::{Purpose, Trust, verified_chain};
use crate::server::info::Info;
use crate::server::name;
use crate::x509::der::{self, Der};
use crate::x509::{Certificate, parse_name};

/// `id-ce-extKeyUsage`
const EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 37];
/// `id-kp-OCSPSigning`
const OCSP_SIGNING: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 9];
/// The RSA signatures of PKCS #1, without their last byte.
const PKCS1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1];
/// `ecdsa-with-*`
const ECDSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4];

/// What `OCSP_response_status_str()` says.
fn status_str(status: i64) -> &'static str {
    match status {
        0 => "successful",
        1 => "malformedrequest",
        2 => "internalerror",
        3 => "trylater",
        5 => "sigrequired",
        6 => "unauthorized",
        _ => "(UNKNOWN)",
    }
}

/// `ssl_ocsp_check_response()`: the signature of the response `bytes`, by
/// `issuer`, a certificate of `chain`, or a responder that the issuer of the
/// certificates of the response delegated to. `now` is in seconds since 1970.
pub fn verify_response(
    bytes: &[u8],
    chain: &[Certificate],
    issuer: Option<&Certificate>,
    now: i64,
) -> Result<(), Refused> {
    let refused = |message: &str, code| Refused::new(message, code);
    let response = Response::parse(bytes)
        .map_err(|_| refused("d2i_OCSP_RESPONSE() failed", code::RESPONSE_INVALID))?;
    let status = response.status();
    if status != 0 {
        let message = format!(
            "OCSP response not successful ({status}: {})",
            status_str(status)
        );
        return Err(Refused::new(message, code::CERT_UNKNOWN));
    }
    let undecoded = || refused("OCSP_response_get1_basic() failed", code::RESPONSE_INVALID);
    let basic = response.basic().map_err(|_| undecoded())?;
    let sent: Vec<Info> = basic
        .certificates
        .iter()
        .zip(&basic.signed)
        .map(|(der, signed)| {
            let mut info = crate::server::chain::info(der)?;
            info.signature.body.clone_from(signed);
            Some(info)
        })
        .collect::<Option<_>>()
        .ok_or_else(undecoded)?;
    verified(&basic, sent, chain, issuer, now)
        .then_some(())
        .ok_or_else(|| refused("OCSP_basic_verify() failed", code::SIGNATURE_FAILURE))
}

/// `OCSP_basic_verify()`
fn verified(
    basic: &Basic,
    sent: Vec<Info>,
    chain: &[Certificate],
    issuer: Option<&Certificate>,
    now: i64,
) -> bool {
    let known = |certificates: &[Certificate]| -> Vec<Info> {
        certificates
            .iter()
            .filter_map(|c| Info::new(c.clone()).ok())
            .collect()
    };
    let chain = known(chain);
    // A certificate of the chain is trusted as it is.
    if let Some(signer) = find_signer(&chain, &basic.responder) {
        return signature_good(basic, signer);
    }
    let Some(signer) = find_signer(&sent, &basic.responder) else {
        return false;
    };
    if !signature_good(basic, signer) {
        return false;
    }
    let mut store = chain;
    store.extend(issuer.and_then(|c| Info::new(c.clone()).ok()));
    let mut untrusted: Vec<Info> = sent.iter().filter_map(info_again).collect();
    untrusted.extend(store.iter().filter_map(info_again));
    let trust = Trust {
        certificates: store.into_iter().map(Arc::new).collect(),
        revocation_lists: None,
        algorithms: provider().signature_verification_algorithms.all,
        level: 0,
        purpose: Purpose::Responder,
    };
    let Some(path) = verified_chain(&trust, signer, &untrusted, now) else {
        return false;
    };
    delegated(basic, &path)
}

/// A copy: [`Info`] is not to be cloned.
fn info_again(info: &Info) -> Option<Info> {
    let mut copy = Info::new(info.certificate.clone()).ok()?;
    copy.signature.body.clone_from(&info.signature.body);
    Some(copy)
}

/// `ocsp_find_signer_sk()`
fn find_signer<'a>(certificates: &'a [Info], responder: &Responder) -> Option<&'a Info> {
    match responder {
        Responder::Name(der) => {
            let wanted = name::canonical(&parse_name(der)?);
            certificates.iter().find(|c| c.subject == wanted)
        }
        Responder::Key(hash) => certificates
            .iter()
            .find(|c| hash[..] == Sha1::digest(&c.certificate.public_key.key)[..]),
    }
}

/// `ASN1_item_verify()` of `tbsResponseData`.
fn signature_good(basic: &Basic, signer: &Info) -> bool {
    let Some((&unused, signature)) = basic.signature.split_first() else {
        return false;
    };
    if unused & 7 != 0 {
        return false;
    }
    let Some(algorithm) = plain_algorithm(&basic.algorithm) else {
        return false;
    };
    let message = basic.signed_data();
    let key_algorithm = &signer.key_algorithm;
    let key = &signer.certificate.public_key.key;
    let listed = provider()
        .signature_verification_algorithms
        .all
        .iter()
        .filter(|a| {
            a.signature_alg_id().as_ref() == algorithm
                && a.public_key_alg_id().as_ref() == key_algorithm
        })
        .any(|a| a.verify_signature(key, &message, signature).is_ok());
    listed || signed(&algorithm, key_algorithm, key, &message, signature)
}

/// The parameters as they are usually written: OpenSSL does not look at
/// those of PKCS #1 and ECDSA.
fn plain_algorithm(content: &[u8]) -> Option<Vec<u8>> {
    let oid = Der::new(content).expect(der::OID).ok()?;
    let pkcs1 = oid.content.starts_with(PKCS1) && oid.content.last() != Some(&10);
    let mut out = oid.whole.to_vec();
    if pkcs1 {
        out.extend([5, 0]);
    } else if !oid.content.starts_with(ECDSA) {
        return Some(content.to_vec());
    }
    Some(out)
}

/// `ocsp_check_issuer()`, `path` being the chain of the signer.
fn delegated(basic: &Basic, path: &[&Info]) -> bool {
    let ids: Vec<&CertIdRead> = basic.singles.iter().map(|s| &s.id).collect();
    let Some(&first) = ids.first() else {
        return false;
    };
    // `ocsp_check_ids()`: with two hash algorithms each is compared on its
    // own.
    let other = ids.iter().find(|id| {
        (&id.algorithm, &id.name_hash, &id.key_hash)
            != (&first.algorithm, &first.name_hash, &first.key_hash)
    });
    let one = match other {
        None => true,
        Some(id) if id.algorithm != first.algorithm => false,
        Some(_) => return explicitly_trusted(path),
    };
    let ids = if one { &ids[..1] } else { &ids[..] };
    // `ocsp_match_issuerid()`
    let matches = |certificate: &Info| -> Option<bool> {
        for id in ids {
            if !issued_id(certificate, id)? {
                return Some(false);
            }
        }
        Some(true)
    };
    let Some(&signer) = path.first() else {
        return false;
    };
    if let Some(&above) = path.get(1) {
        match matches(above) {
            None => return false,
            Some(true) => return may_sign(&signer.certificate) || explicitly_trusted(path),
            Some(false) => {}
        }
    }
    match matches(signer) {
        None => false,
        Some(true) => true,
        Some(false) => explicitly_trusted(path),
    }
}

/// Whether `id` names `issuer` as the issuer; `None` for a hash that is not
/// known.
fn issued_id(issuer: &Info, id: &CertIdRead) -> Option<bool> {
    let certificate = &issuer.certificate;
    let digest = |data: &[u8]| -> Option<Vec<u8>> {
        Some(match &id.algorithm[..] {
            [0x2b, 14, 3, 2, 26] => Sha1::digest(data).to_vec(),
            [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 4] => Sha224::digest(data).to_vec(),
            [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1] => Sha256::digest(data).to_vec(),
            [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 2] => Sha384::digest(data).to_vec(),
            [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 3] => Sha512::digest(data).to_vec(),
            _ => return None,
        })
    };
    let name = digest(&certificate.subject.der)?;
    let key = digest(&certificate.public_key.key)?;
    Some(name == id.name_hash && key == id.key_hash)
}

/// `ocsp_check_delegated()`
fn may_sign(certificate: &Certificate) -> bool {
    let Ok(extensions) = extensions(certificate) else {
        return false;
    };
    extensions
        .iter()
        .filter(|(oid, _)| oid == EXTENDED_KEY_USAGE)
        .any(|(_, value)| {
            let Ok(mut uses) = Der::new(value).enter(der::SEQUENCE) else {
                return false;
            };
            while let Ok(use_) = uses.expect(der::OID) {
                if use_.content == OCSP_SIGNING {
                    return true;
                }
            }
            false
        })
}

/// Whether the root of the chain says it may sign responses
/// (`X509_check_trust()` with `NID_OCSP_sign`), which only a
/// `TRUSTED CERTIFICATE` does.
fn explicitly_trusted(path: &[&Info]) -> bool {
    let settings = path
        .last()
        .and_then(|root| root.certificate.trust_settings.as_ref());
    settings.is_some_and(|settings| {
        let listed = |uses: &[Vec<u8>]| uses.iter().any(|u| u == OCSP_SIGNING);
        !listed(&settings.rejected) && settings.trusted.as_deref().is_some_and(listed)
    })
}

#[cfg(test)]
mod tests;
