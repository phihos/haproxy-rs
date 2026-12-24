//! The client certificate verifier given to rustls: [`chain`] decides, and
//! what it found is kept for the logs and for the fetches.
//! C: ssl_sock.c: ssl_sock_bind_verifycbk()

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, PeerMisbehaved,
    SignatureScheme,
};

use super::chain;
use crate::x509::Certificate;

/// What verifying a client's certificate came to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// The first error of the certificate itself (`ssl_c_err`).
    pub certificate_error: u32,
    /// The first of a CA of its chain, and its depth.
    pub ca_error: u32,
    pub ca_depth: usize,
    /// The last error reported, `SSL_get_verify_result()`.
    pub result: u32,
    /// The error that ended the handshake was a CA's.
    pub refused_ca: Option<bool>,
    /// The client sent a certificate.
    pub presented: bool,
}

/// The [`Outcome`] of one connection.
#[derive(Debug, Default)]
pub struct Verification(Mutex<Outcome>);

impl Verification {
    fn lock(&self) -> MutexGuard<'_, Outcome> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn outcome(&self) -> Outcome {
        *self.lock()
    }

    /// Some error was found, ignored or not.
    pub fn failed(&self) -> bool {
        self.lock().result != 0
    }
}

/// The alert OpenSSL sends for a verification error (`ssl_x509err2alert()`),
/// as rustls names it.
fn alert(code: u32) -> CertificateError {
    match code {
        // `bad_certificate`, which rustls has for this.
        chain::CERT_NOT_YET_VALID | chain::CRL_NOT_YET_VALID => CertificateError::BadEncoding,
        chain::CERT_HAS_EXPIRED | chain::CRL_HAS_EXPIRED => CertificateError::Expired,
        chain::CERT_REVOKED => CertificateError::Revoked,
        chain::UNABLE_TO_GET_CRL => CertificateError::UnknownRevocationStatus,
        chain::CERT_SIGNATURE_FAILURE | chain::CRL_SIGNATURE_FAILURE => {
            CertificateError::BadSignature
        }
        chain::INVALID_PURPOSE => CertificateError::InvalidPurpose,
        chain::UNHANDLED_CRITICAL_EXTENSION => CertificateError::UnhandledCriticalExtension,
        chain::EE_KEY_TOO_SMALL | chain::CA_KEY_TOO_SMALL | chain::CA_MD_TOO_WEAK => {
            CertificateError::BadEncoding
        }
        _ => CertificateError::UnknownIssuer,
    }
}

#[derive(Debug)]
pub(super) struct Verifier {
    pub trust: Arc<chain::Trust>,
    /// `verify required`
    pub mandatory: bool,
    pub ignore_ca: u128,
    pub ignore_crt: u128,
    pub names: Arc<[DistinguishedName]>,
    pub schemes: Vec<SignatureScheme>,
    pub supported: WebPkiSupportedAlgorithms,
    pub verification: Arc<Verification>,
}

impl Verifier {
    fn parse(der: &CertificateDer) -> Result<Certificate, Error> {
        Certificate::parse(der)
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))
    }

    /// The signature of the handshake by the client's key. Both versions take
    /// any curve with the hash in TLS 1.2 and the one of the scheme in 1.3.
    fn signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer,
        signed: &DigitallySignedStruct,
        tls13: bool,
    ) -> Result<HandshakeSignatureValid, Error> {
        let certificate = Self::parse(certificate)?;
        if !self.schemes.contains(&signed.scheme) {
            return Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
        }
        let algorithms = self
            .supported
            .mapping
            .iter()
            .find(|(scheme, _)| *scheme == signed.scheme)
            .map_or(&[][..], |(_, algorithms)| algorithms);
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

impl ClientCertVerifier for Verifier {
    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.names
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let leaf = Self::parse(end_entity)?;
        let sent: Vec<Certificate> = intermediates
            .iter()
            .filter_map(|der| Certificate::parse(der).ok())
            .collect();
        let mut outcome = self.verification.lock();
        outcome.presented = true;
        let mut refused = 0;
        let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        let good = chain::verify(&self.trust, &leaf, &sent, now, &mut |depth, code| {
            outcome.result = code;
            let ignored = if depth > 0 {
                if outcome.ca_error == 0 {
                    outcome.ca_error = code;
                    outcome.ca_depth = depth;
                }
                self.ignore_ca
            } else {
                if outcome.certificate_error == 0 {
                    outcome.certificate_error = code;
                }
                self.ignore_crt
            };
            let go_on = code < 128 && ignored & (1 << code) != 0;
            if !go_on {
                outcome.refused_ca = Some(depth > 0);
                refused = code;
            }
            go_on
        });
        if good {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(Error::InvalidCertificate(alert(refused)))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.signature(message, certificate, signed, false)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.signature(message, certificate, signed, true)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}
