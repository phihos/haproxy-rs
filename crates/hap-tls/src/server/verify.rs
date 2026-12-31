//! The client certificate verifier given to rustls: [`chain`] decides, and
//! what it found is kept for the logs and for the fetches.
//! C: ssl_sock.c: ssl_sock_bind_verifycbk()

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, OtherError, PeerMisbehaved,
    SignatureScheme,
};

use super::chain;
use crate::crypto::{curve_group, scheme_fits};
use crate::x509::{Algorithm, Certificate};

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

/// What the handshake of one connection found: the [`Outcome`] and the
/// certificates it was reached with.
#[derive(Debug, Default)]
pub struct Verification(Mutex<Found>);

#[derive(Clone, Debug, Default)]
pub struct Found {
    pub outcome: Outcome,
    /// The certificate the client sent, refused or not.
    pub leaf: Option<Arc<Certificate>>,
    /// The end of the chain built from it.
    pub root: Option<Arc<Certificate>>,
    /// The group of the session which was taken up, which TLS 1.2 keeps.
    pub session_group: Option<u16>,
    /// The server name of the session which was last opened, which TLS 1.2
    /// keeps, and what tells that session from others.
    pub session_name: Option<Arc<[u8]>>,
    session: Option<[u8; 32]>,
}

impl Verification {
    fn lock(&self) -> MutexGuard<'_, Found> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn outcome(&self) -> Outcome {
        self.lock().outcome
    }

    pub fn found(&self) -> Found {
        self.lock().clone()
    }

    /// Some error was found, ignored or not.
    pub fn failed(&self) -> bool {
        self.lock().outcome.result != 0
    }

    pub(super) fn set_session_group(&self, group: u16) {
        self.lock().session_group = Some(group);
    }

    pub(super) fn set_session_name(&self, session: [u8; 32], name: Option<Arc<[u8]>>) {
        let mut found = self.lock();
        found.session = Some(session);
        found.session_name = name;
    }

    /// The name kept with `session`, if that is the one which was opened.
    pub(super) fn session_name(&self, session: &[u8; 32]) -> Option<Option<Arc<[u8]>>> {
        let found = self.lock();
        (found.session.as_ref() == Some(session)).then(|| found.session_name.clone())
    }
}

/// The alert OpenSSL sends for a verification error (`ssl_x509err2alert()`),
/// as rustls names it.
pub(crate) fn alert(code: u32) -> CertificateError {
    use chain::*;
    match code {
        CA_KEY_TOO_SMALL
        | EC_KEY_EXPLICIT_PARAMS
        | CA_MD_TOO_WEAK
        | CERT_NOT_YET_VALID
        | CERT_REJECTED
        | CRL_NOT_YET_VALID
        | EE_KEY_TOO_SMALL
        | ERROR_IN_CERT_NOT_AFTER_FIELD
        | ERROR_IN_CERT_NOT_BEFORE_FIELD
        | ERROR_IN_CRL_LAST_UPDATE_FIELD
        | ERROR_IN_CRL_NEXT_UPDATE_FIELD
        | UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY => CertificateError::BadEncoding,
        CERT_CHAIN_TOO_LONG
        | DEPTH_ZERO_SELF_SIGNED_CERT
        | INVALID_CA
        | PATH_LENGTH_EXCEEDED
        | SELF_SIGNED_CERT_IN_CHAIN
        | UNABLE_TO_GET_CRL
        | UNABLE_TO_GET_ISSUER_CERT
        | UNABLE_TO_GET_ISSUER_CERT_LOCALLY
        | UNABLE_TO_VERIFY_LEAF_SIGNATURE => CertificateError::UnknownIssuer,
        CERT_HAS_EXPIRED | CRL_HAS_EXPIRED => CertificateError::Expired,
        CERT_REVOKED => CertificateError::Revoked,
        CERT_SIGNATURE_FAILURE | CRL_SIGNATURE_FAILURE => CertificateError::BadSignature,
        INVALID_PURPOSE => CertificateError::InvalidPurpose,
        // `certificate_unknown`, which is what all others get.
        _ => CertificateError::Other(OtherError(Arc::new(Refused(code)))),
    }
}

/// The number of an error without an alert of its own.
#[derive(Debug)]
struct Refused(u32);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "certificate verification error {}", self.0)
    }
}

impl std::error::Error for Refused {}

#[derive(Debug)]
pub(super) struct Verifier {
    pub trust: Arc<chain::Trust>,
    /// `verify required`
    pub mandatory: bool,
    pub ignore_ca: u128,
    pub ignore_crt: u128,
    pub names: Arc<[DistinguishedName]>,
    pub schemes: Vec<SignatureScheme>,
    /// The curves a TLS 1.2 certificate's key may be on.
    pub curves: Vec<u16>,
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
        if !scheme_fits(signed.scheme, &certificate.public_key) {
            return Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
        }
        let algorithms = self
            .supported
            .mapping
            .iter()
            .find(|(scheme, _)| *scheme == signed.scheme)
            .map_or(&[][..], |(_, algorithms)| algorithms);
        // C: tls12_check_peer_sigalg()
        if !tls13
            && let Algorithm::Ec(curve) = certificate.public_key.algorithm
            && curve_group(curve).is_none_or(|g| !self.curves.contains(&g))
        {
            return Err(PeerMisbehaved::SignedKxWithWrongAlgorithm.into());
        }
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
        let unreadable = || Error::InvalidCertificate(CertificateError::BadEncoding);
        let leaf = chain::info(end_entity).ok_or_else(unreadable)?;
        // C cannot decode the message with one which is unreadable.
        let sent = intermediates
            .iter()
            .take(chain::MAX_SENT)
            .map(|der| chain::info(der).ok_or_else(unreadable))
            .collect::<Result<Vec<_>, _>>()?;
        let mut found = self.verification.lock();
        found.leaf = Some(Arc::new(leaf.certificate.clone()));
        let outcome = &mut found.outcome;
        outcome.presented = true;
        let mut refused = 0;
        let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        let report = &mut |depth: usize, code: u32| {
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
            // C keeps the bit it looks up in an `int`, so of each 64 codes
            // only the first half can be ignored, `all` or not.
            let go_on = code < 128 && code % 64 < 32 && ignored & (1 << code) != 0;
            if !go_on {
                outcome.refused_ca = Some(depth > 0);
                refused = code;
            }
            go_on
        };
        let (good, root) = chain::verify_chain(&self.trust, &leaf, &sent, now, report);
        found.root = Some(Arc::new(root.certificate.clone()));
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
