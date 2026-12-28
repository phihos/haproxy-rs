//! OpenSSL's security levels, which refuse weak keys when a certificate is
//! put into a TLS context. Signatures are not looked at there.
//! C (OpenSSL): t1_lib.c: ssl_security_cert()

use super::certificate::CertificateData;
use super::key::on_curve;
use super::text;
use crate::x509::{Algorithm, Certificate, Curve};

/// The security bits each level asks for.
pub(crate) const LEVELS: [u32; 6] = [0, 80, 112, 128, 192, 256];

/// `ossl_ifc_ffc_compute_security_bits()`, for RSA and DSA.
pub(crate) fn factoring_strength(bits: u32) -> u32 {
    match bits {
        2048 => 112,
        3072 => 128,
        4096 => 152,
        6144 => 176,
        7680 => 192,
        8192 => 200,
        15360 => 256,
        0..8 => 0,
        _ => {
            let x = f64::from(bits.min(687_737)) * std::f64::consts::LN_2;
            let work = 1.923 * (x * x.ln().powi(2)).cbrt() - 4.690;
            let strength = (work / std::f64::consts::LN_2).max(0.0) as u32;
            (strength + 4) & !7
        }
    }
}

fn key_strength(certificate: &Certificate) -> Option<u32> {
    let bits = certificate.public_key.bits;
    Some(match certificate.public_key.algorithm {
        Algorithm::Rsa | Algorithm::RsaPss | Algorithm::Dsa => factoring_strength(bits),
        Algorithm::Ec(_) if bits == 0 => return None,
        Algorithm::Ec(_) => bits / 2,
        Algorithm::Ed25519 => 128,
        Algorithm::Ed448 => 224,
        Algorithm::MlDsa(44) => 128,
        Algorithm::MlDsa(65) => 192,
        Algorithm::MlDsa(_) => 256,
        Algorithm::Other | Algorithm::Unknown => return None,
    })
}

/// Whether OpenSSL makes a point of these bytes.
fn is_point(curve: Curve, point: &[u8]) -> bool {
    let size = curve.bits().div_ceil(8) as usize;
    // Of a curve whose size is not known only the first byte is looked at.
    let long = |length| size == 0 || point.len() == length;
    match point.first() {
        Some(4) => on_curve(curve, point),
        Some(2 | 3) => long(1 + size),
        Some(6 | 7) => long(1 + 2 * size),
        _ => false,
    }
}

/// Whether a level refuses the key of a certificate.
pub(crate) fn weak(certificate: &Certificate, level: u8) -> bool {
    let wanted = LEVELS[usize::from(level.min(5))];
    key_strength(certificate).is_some_and(|s| s < wanted)
}

/// What `SSL_CTX_use_certificate()` and `SSL_CTX_set1_chain()` refuse:
/// `ssl_sock_load_cert_chain()`.
pub fn check(data: &CertificateData, path: &[u8], level: u8) -> Result<(), Vec<u8>> {
    let failed = |what: &str, why: &str| {
        text(&[
            b"unable to load ",
            what.as_bytes(),
            b" into SSL Context '",
            path,
            b"': ",
            why.as_bytes(),
            b".\n",
        ])
    };
    if weak(&data.certificate, level) {
        return Err(failed("SSL certificate", "ee key too small"));
    }
    // A level above 0 asks every key how strong it is, which one that is not
    // on its curve cannot say.
    for certificate in &data.chain {
        let key = &certificate.public_key;
        if level > 0
            && let Algorithm::Ec(curve) = key.algorithm
            && (key.unknown_curve || !is_point(curve, &key.key))
        {
            return Err(failed("chain certificate", "decode error"));
        }
        if weak(certificate, level) {
            return Err(failed("chain certificate", "ca key too small"));
        }
    }
    Ok(())
}
