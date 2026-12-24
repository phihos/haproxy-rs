//! The handshake of an accepted connection, and why one failed in the words
//! and codes of C.
//! C: ssl_sock.c: ssl_sock_handshake(), ssl_sock_handle_hs_error()

use hap_net::{ErrorCode, HandshakeError, Transport};
use hap_tls::server::{Outcome, Refusal};
use hap_tls::x509::{self, Certificate};
use rustls::{AlertDescription, Error, HandshakeKind, PeerIncompatible, ProtocolVersion};

use crate::runtime::Shared;
use crate::session::Session;

/// What is known of a connection's TLS, for the logs and the PROXY header.
#[derive(Debug, Default)]
pub struct TlsInfo {
    /// `TLSv1.3`
    pub version: &'static str,
    /// OpenSSL's name.
    pub cipher: &'static str,
    /// Of the server's certificate, `RSA2048`.
    pub key_algorithm: Option<String>,
    /// And the signature on it, `RSA-SHA256`.
    pub signature_algorithm: Option<&'static str>,
    /// The client has presented a certificate in this session.
    pub client_certificate: bool,
    /// And on this very connection.
    pub certificate_on_connection: bool,
    /// Its common name.
    pub client_name: Option<Vec<u8>>,
    pub verification: Outcome,
}

/// Why a handshake ended the connection.
#[derive(Debug)]
pub struct Failure {
    pub code: ErrorCode,
    /// The error string of OpenSSL, for those that have one.
    pub detail: Option<String>,
}

impl From<ErrorCode> for Failure {
    fn from(code: ErrorCode) -> Self {
        Failure { code, detail: None }
    }
}

fn version_name(version: Option<ProtocolVersion>) -> &'static str {
    match version {
        Some(ProtocolVersion::TLSv1_3) => "TLSv1.3",
        _ => "TLSv1.2",
    }
}

fn cipher_name(suite: Option<u16>) -> &'static str {
    match suite {
        Some(0x1301) => "TLS_AES_128_GCM_SHA256",
        Some(0x1302) => "TLS_AES_256_GCM_SHA384",
        Some(0x1303) => "TLS_CHACHA20_POLY1305_SHA256",
        Some(0xc02b) => "ECDHE-ECDSA-AES128-GCM-SHA256",
        Some(0xc02c) => "ECDHE-ECDSA-AES256-GCM-SHA384",
        Some(0xc02f) => "ECDHE-RSA-AES128-GCM-SHA256",
        Some(0xc030) => "ECDHE-RSA-AES256-GCM-SHA384",
        Some(0xcca8) => "ECDHE-RSA-CHACHA20-POLY1305",
        Some(0xcca9) => "ECDHE-ECDSA-CHACHA20-POLY1305",
        _ => "(NONE)",
    }
}

/// `OBJ_nid2sn()` of a signature algorithm.
fn signature_name(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "1.2.840.113549.1.1.5" => "RSA-SHA1",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS",
        "1.2.840.113549.1.1.11" => "RSA-SHA256",
        "1.2.840.113549.1.1.12" => "RSA-SHA384",
        "1.2.840.113549.1.1.13" => "RSA-SHA512",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.3.101.112" => "ED25519",
        _ => return None,
    })
}

/// The reason of an alert the peer sent, as `ERR_error_string()` has it.
fn alert_reason(alert: AlertDescription) -> Option<&'static str> {
    Some(match u8::from(alert) {
        10 => "ssl/tls alert unexpected message",
        20 => "ssl/tls alert bad record mac",
        40 => "ssl/tls alert handshake failure",
        42 => "ssl/tls alert bad certificate",
        43 => "ssl/tls alert unsupported certificate",
        44 => "ssl/tls alert certificate revoked",
        45 => "ssl/tls alert certificate expired",
        46 => "ssl/tls alert certificate unknown",
        47 => "ssl/tls alert illegal parameter",
        48 => "tlsv1 alert unknown ca",
        49 => "tlsv1 alert access denied",
        50 => "tlsv1 alert decode error",
        51 => "tlsv1 alert decrypt error",
        70 => "tlsv1 alert protocol version",
        71 => "tlsv1 alert insufficient security",
        80 => "tlsv1 alert internal error",
        86 => "tlsv1 alert inappropriate fallback",
        90 => "tlsv1 alert user cancelled",
        100 => "tlsv1 alert no renegotiation",
        116 => "tlsv13 alert certificate required",
        _ => return None,
    })
}

fn openssl(code: u32, reason: &str) -> String {
    format!("error:{code:08X}:SSL routines::{reason}")
}

/// What OpenSSL would say of the error, where it can be told.
fn detail(error: &Error, first: &[u8]) -> Option<String> {
    let said = |code, reason| Some(openssl(code, reason));
    // A record must start with its type and a version of major 3; OpenSSL
    // looks for HTTP in what does not.
    let not_tls = first.len() >= 3 && first[1] != 3;
    if not_tls {
        return if [&b"GET "[..], b"POST ", b"HEAD ", b"PUT "]
            .iter()
            .any(|m| first.starts_with(*m))
        {
            said(0x0A00_009C, "http request")
        } else if first.starts_with(b"CONNE") {
            said(0x0A00_009B, "https proxy request")
        } else {
            said(0x0A00_010B, "wrong version number")
        };
    }
    match error {
        Error::AlertReceived(alert) => said(
            0x0A00_0000 + 1000 + u32::from(u8::from(*alert)),
            alert_reason(*alert)?,
        ),
        Error::NoCertificatesPresented => {
            said(0x0A00_00C7, "peer did not return a certificate")
        }
        Error::PeerIncompatible(why) => match why {
            PeerIncompatible::Tls12NotOfferedOrEnabled
            | PeerIncompatible::Tls13RequiredForQuic
            | PeerIncompatible::SupportedVersionsExtensionRequired => {
                said(0x0A00_0102, "unsupported protocol")
            }
            PeerIncompatible::NoCipherSuitesInCommon
            | PeerIncompatible::NoKxGroupsInCommon
            | PeerIncompatible::NoSignatureSchemesInCommon
            | PeerIncompatible::NamedGroupsExtensionRequired => {
                said(0x0A00_00C1, "no shared cipher")
            }
            _ => None,
        },
        _ => None,
    }
}

/// What a failure depends on besides the error.
#[derive(Default)]
struct Offer {
    outcome: Option<Outcome>,
    refusal: Option<Refusal>,
    /// The client offers a suite of TLS 1.3.
    tls13: bool,
    /// The line has `sigalgs` of its own.
    sigalgs: bool,
}

/// The code and text of a failed handshake.
fn failure(error: HandshakeError, offer: Offer, transport: &Transport) -> Failure {
    let no_signature = || Failure {
        code: ErrorCode::SslHandshake,
        detail: Some(if offer.sigalgs {
            openssl(0x0A00_0178, "no shared signature algorithms")
        } else {
            openssl(0x0A00_0076, "no suitable signature algorithm")
        }),
    };
    match error {
        HandshakeError::Closed { hello: false } => ErrorCode::SslEmpty.into(),
        HandshakeError::Closed { hello: true } => ErrorCode::SslHandshake.into(),
        HandshakeError::Io { error, hello } => {
            // C looks at `SO_ERROR` before it reads, so a reset which comes
            // with the first bytes is only a failed handshake.
            let pending = transport.take_error();
            match error.raw_os_error().or(pending.and_then(|e| e.raw_os_error())) {
                Some(errno) if hello => ErrorCode::from_errno(errno).into(),
                _ => ErrorCode::SslHandshake.into(),
            }
        }
        HandshakeError::Refused if offer.refusal == Some(Refusal::Signature) => {
            if offer.tls13 {
                no_signature()
            } else {
                // Before TLS 1.3 the signature is part of choosing the suite.
                Failure {
                    code: ErrorCode::SslHandshake,
                    detail: Some(openssl(0x0A00_00C1, "no shared cipher")),
                }
            }
        }
        HandshakeError::Refused => Failure {
            code: ErrorCode::SslHandshake,
            detail: Some(openssl(0x0A00_00EA, "callback failed")),
        },
        HandshakeError::OldVersion => Failure {
            code: ErrorCode::SslHandshake,
            detail: Some(openssl(0x0A00_0102, "unsupported protocol")),
        },
        HandshakeError::Tls { error, first } => {
            match offer.outcome.and_then(|o| o.refused_ca) {
                Some(true) => ErrorCode::SslCaFail.into(),
                Some(false) => ErrorCode::SslCertFail.into(),
                None => match error {
                    Error::PeerIncompatible(PeerIncompatible::NoSignatureSchemesInCommon) => {
                        no_signature()
                    }
                    Error::PeerIncompatible(PeerIncompatible::NoKxGroupsInCommon)
                        if offer.tls13 =>
                    {
                        Failure {
                            code: ErrorCode::SslHandshake,
                            detail: Some(openssl(0x0A00_0065, "no suitable key share")),
                        }
                    }
                    _ => Failure {
                        code: ErrorCode::SslHandshake,
                        detail: detail(&error, &first),
                    },
                },
            }
        }
    }
}

fn info(transport: &Transport, certificate: &Certificate, outcome: Outcome) -> TlsInfo {
    let Some(connection) = transport.tls() else {
        return TlsInfo::default();
    };
    let peer = connection
        .peer_certificates()
        .and_then(<[_]>::first)
        .and_then(|der| Certificate::parse(der).ok());
    TlsInfo {
        version: version_name(connection.protocol_version()),
        cipher: cipher_name(
            connection
                .negotiated_cipher_suite()
                .map(|s| u16::from(s.suite())),
        ),
        key_algorithm: x509::key_algorithm(certificate),
        signature_algorithm: signature_name(&certificate.signature),
        client_certificate: peer.is_some(),
        certificate_on_connection: outcome.presented,
        client_name: peer.and_then(|c| {
            let name = c.subject.attributes.iter().find(|a| a.is_common_name())?;
            name.utf8()
        }),
        verification: outcome,
    }
}

/// The handshake of a connection of the `bind` line `bind` of the frontend of
/// `session`, counted as C counts it.
pub async fn accept(
    shared: &Shared,
    session: &mut Session,
    bind: usize,
    transport: &mut Transport,
) -> Result<(), Failure> {
    let Some(server) = shared.tls.line(session.frontend, bind) else {
        return Err(ErrorCode::SslNoTarget.into());
    };
    let mut chosen = None;
    let mut offer = Offer {
        sigalgs: shared.proxies[session.frontend].binds[bind]
            .tls
            .sigalgs
            .is_some(),
        ..Offer::default()
    };
    let line_tls13 = shared.proxies[session.frontend].binds[bind].tls_versions(None).1;
    let result = transport
        .accept_tls(|hello| {
            offer.tls13 = line_tls13
                && hello
                    .cipher_suites()
                    .iter()
                    .any(|&s| (0x1301..=0x1305).contains(&u16::from(s)));
            match server.choose(hello, hello.server_name().map(str::as_bytes)) {
                Ok(found) => {
                    let config = found.config.clone();
                    chosen = Some(found);
                    Ok(config)
                }
                Err(refusal) => {
                    offer.refusal = Some(refusal);
                    Err(refusal.alert())
                }
            }
        })
        .await;
    offer.outcome = chosen.as_ref().map(|c| c.verification.outcome());
    let front = &shared.states[session.frontend].front;
    let listener = &shared.listeners[session.socket].counters;
    if let Err(error) = result {
        for counters in [front, listener] {
            counters.lock().ssl_failed_handshakes += 1;
        }
        return Err(failure(error, offer, transport));
    }
    let resumed = transport
        .tls()
        .is_some_and(|c| c.handshake_kind() == Some(HandshakeKind::Resumed));
    for counters in [front, listener] {
        let mut counters = counters.lock();
        if resumed {
            counters.ssl_reused_sessions += 1;
        } else {
            counters.ssl_sessions += 1;
        }
    }
    if !resumed {
        let now = shared.clock.now();
        let mut totals = shared.totals.lock();
        totals.ssl_key_rate.count(now);
    }
    if let Some(chosen) = chosen {
        let certificate = shared.proxies[session.frontend].binds[bind]
            .tls
            .instances
            .get(chosen.instance)
            .and_then(|i| i.entry.certificate.as_ref());
        if let Some(data) = certificate {
            let outcome = chosen.verification.outcome();
            session.tls = Some(Box::new(info(transport, &data.certificate, outcome)));
        }
    }
    Ok(())
}
