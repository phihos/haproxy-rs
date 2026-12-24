//! What a server has to show before a byte is sent to it. `verify required`
//! is OpenSSL's verification of the chain for a server and then HAProxy's
//! comparison of names; `verify none` asks only for certificates that can be
//! read and a signature by the key of the first.
//! C: ssl_sock.c: ssl_sock_srv_verifycbk(); OpenSSL 3.5: statem_clnt.c:
//! tls_process_server_certificate(), tls_post_process_server_certificate(),
//! ssl3_check_cert_and_algorithm(), t1_lib.c: tls12_check_peer_sigalg()

use std::fmt;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, DigitallySignedStruct, Error, OtherError, PeerMisbehaved, SignatureScheme,
};

use super::hostcheck;
use crate::server::chain;
use crate::server::verify::alert;
use crate::x509::{Algorithm, Certificate, Curve};

/// The bit of `keyUsage` which lets a key sign.
const DIGITAL_SIGNATURE: u16 = 1;

/// The certificate is for another name than asked for.
#[derive(Clone, Copy, Debug)]
pub(super) struct Mismatch {
    /// The name was sent as SNI (`CO_ER_SSL_MISMATCH_SNI`).
    pub sni: bool,
}

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the server's certificate is for another name")
    }
}

impl std::error::Error for Mismatch {}

fn unreadable() -> Error {
    Error::InvalidCertificate(CertificateError::BadEncoding)
}

fn parse(der: &CertificateDer<'_>) -> Result<Certificate, Error> {
    Certificate::parse(der).map_err(|_| unreadable())
}

#[derive(Debug)]
pub(super) struct Verifier {
    /// With `verify required`.
    pub trust: Option<Arc<chain::Trust>>,
    /// What the certificate has to be for, and whether it was sent as SNI.
    pub name: Option<(Vec<u8>, bool)>,
    /// The signature algorithms offered.
    pub schemes: Vec<SignatureScheme>,
    /// The curves offered, which a TLS 1.2 certificate's key has to be on.
    pub groups: Vec<u16>,
    pub supported: WebPkiSupportedAlgorithms,
}

/// The number of a curve as a group.
fn group(curve: Curve) -> Option<u16> {
    Some(match curve {
        Curve::P256 => 23,
        Curve::P384 => 24,
        Curve::P521 => 25,
        Curve::Secp256k1 => 22,
        Curve::P224 => 21,
        Curve::Other => return None,
    })
}

impl Verifier {
    /// The signature of the handshake by the server's key.
    fn signature(
        &self,
        message: &[u8],
        certificate: &Certificate,
        signed: &DigitallySignedStruct,
        tls13: bool,
    ) -> Result<HandshakeSignatureValid, Error> {
        if !self.schemes.contains(&signed.scheme) {
            return Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
        }
        let algorithms = self
            .supported
            .mapping
            .iter()
            .find(|(scheme, _)| *scheme == signed.scheme)
            .map_or(&[][..], |(_, algorithms)| algorithms);
        // In TLS 1.3 a scheme names its curve.
        let count = if tls13 { 1 } else { algorithms.len() };
        let good = algorithms.iter().take(count).any(|a| {
            a.verify_signature(&certificate.public_key.key, message, signed.signature())
                .is_ok()
        });
        if good {
            Ok(HandshakeSignatureValid::assertion())
        } else {
            Err(Error::InvalidCertificate(CertificateError::BadSignature))
        }
    }
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let Some(trust) = &self.trust else {
            // C has to decode all that is sent even so.
            for der in std::iter::once(end_entity).chain(intermediates) {
                parse(der)?;
            }
            return Ok(ServerCertVerified::assertion());
        };
        let leaf = chain::info(end_entity).ok_or_else(unreadable)?;
        let sent = intermediates
            .iter()
            .take(chain::MAX_SENT)
            .map(|der| chain::info(der).ok_or_else(unreadable))
            .collect::<Result<Vec<_>, _>>()?;
        let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        let mut refused = chain::UNSPECIFIED;
        // No error is let pass.
        let good = chain::verify(trust, &leaf, &sent, now, &mut |_, code| {
            refused = code;
            false
        });
        if !good {
            return Err(Error::InvalidCertificate(alert(refused)));
        }
        if let Some((name, sni)) = &self.name
            && !hostcheck::is_for(&leaf.certificate, name)
        {
            let mismatch = Mismatch { sni: *sni };
            return Err(Error::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(mismatch)),
            )));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let certificate = parse(certificate)?;
        let key = certificate.public_key.algorithm;
        // What a suite with ECDSA asks of its certificate, EdDSA included.
        if matches!(
            key,
            Algorithm::Ec(_) | Algorithm::Ed25519 | Algorithm::Ed448
        ) && certificate
            .key_usage
            .is_some_and(|usage| usage & DIGITAL_SIGNATURE == 0)
        {
            return Err(Error::InvalidCertificate(CertificateError::InvalidPurpose));
        }
        if let Algorithm::Ec(curve) = key
            && group(curve).is_none_or(|g| !self.groups.contains(&g))
        {
            return Err(PeerMisbehaved::SignedKxWithWrongAlgorithm.into());
        }
        self.signature(message, &certificate, signed, false)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // No PKCS #1 v1.5 and no SHA-1 there.
        let [_, kind] = u16::from(signed.scheme).to_be_bytes();
        if kind == 1 || u16::from(signed.scheme) >> 8 == 2 {
            return Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
        }
        self.signature(message, &parse(certificate)?, signed, true)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}
