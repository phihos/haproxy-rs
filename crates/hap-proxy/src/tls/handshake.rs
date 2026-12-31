//! The handshake of an accepted connection, and why one failed in the words
//! and codes of C.
//! C: ssl_sock.c: ssl_sock_handshake(), ssl_sock_handle_hs_error()

use std::sync::Arc;

use hap_config::proxy::Mode;
use hap_config::proxy::options::Flags;
use hap_net::{Choice, Ended, ErrorCode, HandshakeError, Transcript, Transport};
use hap_tls::client::Reason;
use hap_tls::connection::{ConnectionData, Early};
use hap_tls::finished;
use hap_tls::hello;
use hap_tls::server::Kind;
use hap_tls::server::keyshare;
use hap_tls::server::{Chosen, Lookup, Outcome, Refusal};
use hap_tls::x509::Certificate;
use rustls::{
    AlertDescription, Error, HandshakeKind, PeerIncompatible, PeerMisbehaved, ProtocolVersion,
};
use std::rc::Rc;

use crate::runtime::Shared;
use crate::session::Session;
use crate::trace::ssl::{self as trace, Detail, event, level};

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
        22 => "tlsv1 alert record overflow",
        109 => "tlsv13 alert missing extension",
        112 => "tlsv1 unrecognized name",
        115 => "tlsv1 alert unknown psk identity",
        120 => "tlsv1 alert no application protocol",
        _ => return None,
    })
}

fn openssl(code: u32, reason: &str) -> String {
    format!("error:{code:08X}:SSL routines::{reason}")
}

/// The number `ERR_peek_error()` gives for a failed handshake with a server,
/// and its `ERR_error_string()`.
pub fn error_of(reason: Reason) -> (u32, String) {
    let code = 0x0A00_0000 + reason.number();
    let text = match reason {
        Reason::VerifyFailed => "certificate verify failed",
        Reason::WrongVersionNumber => "wrong version number",
        Reason::DataLengthTooLong => "data length too long",
        Reason::UnsupportedProtocol => "unsupported protocol",
        Reason::NoCiphers => "no ciphers available",
        Reason::NoGroups => "no suitable groups",
        Reason::NoSignatures => "no suitable signature algorithm",
        Reason::NoKeyShare => "no suitable key share",
        Reason::Said(_, text) => text,
        Reason::Alert(_) => match reason.alert().and_then(alert_reason) {
            Some(text) => text,
            None => return (code, openssl(code, &format!("reason({})", reason.number()))),
        },
    };
    (code, openssl(code, text))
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
            .any(|m| first.starts_with(m))
        {
            said(0x0A00_009C, "http request")
        } else if first.starts_with(b"CONNE") {
            said(0x0A00_009B, "https proxy request")
        } else {
            said(0x0A00_010B, "wrong version number")
        };
    }
    if let [kind, 3, _, _, _, rest @ ..] = first
        && (*kind != 22 || rest.first().is_some_and(|&message| message != 1))
    {
        return said(0x0A00_00F4, "unexpected message");
    }
    match error {
        Error::AlertReceived(alert) => said(
            0x0A00_0000 + 1000 + u32::from(u8::from(*alert)),
            alert_reason(*alert)?,
        ),
        Error::PeerMisbehaved(PeerMisbehaved::TooMuchEarlyDataReceived) => {
            said(0x0A00_00A4, "too much early data")
        }
        Error::NoCertificatesPresented => said(0x0A00_00C7, "peer did not return a certificate"),
        // Ours for a client certificate on a curve which is not in both lists.
        Error::PeerMisbehaved(PeerMisbehaved::SignedKxWithWrongAlgorithm) => {
            said(0x0A00_017A, "wrong curve")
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

/// The error OpenSSL names for what was wrong with the client's part of the
/// key exchange.
fn exchange_detail(
    error: &HandshakeError,
    chosen: Option<&Chosen>,
    transcript: &Transcript,
) -> Option<String> {
    let HandshakeError::Tls { error, .. } = error else {
        return None;
    };
    let empty = match error {
        Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare) => false,
        Error::InvalidMessage(_) => true,
        // The first record a key of TLS 1.2 opens, which is not the client's.
        Error::DecryptError if hello::exchanged(&transcript.received).is_some() => {
            let suite = hello::server_hello(&transcript.sent).and_then(|s| s.suite);
            return Some(if matches!(suite, Some(0xcca8..=0xccaa)) {
                openssl(0x0A00_0119, "decryption failed or bad record mac")
            } else {
                "error:1C800066:Provider routines::cipher operation failed".into()
            });
        }
        _ => return None,
    };
    let offered = chosen.map_or(&[][..], |c| &c.config.crypto_provider().kx_groups);
    let reason = keyshare::reason(&transcript.received, &transcript.sent, offered)?;
    // A message which cannot be read for another reason has no share at fault.
    let short = ["length mismatch", "too small", "bad key share"];
    let at_fault = !empty || short.iter().any(|s| reason.ends_with(s));
    at_fault.then(|| reason.to_string())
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
            match error
                .raw_os_error()
                .or(pending.and_then(|e| e.raw_os_error()))
            {
                Some(errno) if hello => ErrorCode::from_errno(errno).into(),
                _ => ErrorCode::SslHandshake.into(),
            }
        }
        HandshakeError::Refused if offer.refusal == Some(Refusal::Version) => Failure {
            code: ErrorCode::SslHandshake,
            detail: Some(openssl(0x0A00_0102, "unsupported protocol")),
        },
        HandshakeError::Refused if offer.refusal == Some(Refusal::SharedSignatures) => Failure {
            code: ErrorCode::SslHandshake,
            detail: Some(openssl(0x0A00_0178, "no shared signature algorithms")),
        },
        HandshakeError::Refused if offer.refusal == Some(Refusal::Signature) => {
            if offer.tls13 {
                // Something is shared, or the refusal would be the one above,
                // but nothing of it signs with this key.
                Failure {
                    code: ErrorCode::SslHandshake,
                    detail: Some(openssl(0x0A00_0076, "no suitable signature algorithm")),
                }
            } else {
                // Before TLS 1.3 the signature is part of choosing the suite.
                Failure {
                    code: ErrorCode::SslHandshake,
                    detail: Some(openssl(0x0A00_00C1, "no shared cipher")),
                }
            }
        }
        HandshakeError::Refused
            if matches!(
                offer.refusal,
                Some(Refusal::Request | Refusal::CertificateSignature)
            ) =>
        {
            Failure {
                code: ErrorCode::SslHandshake,
                detail: Some(openssl(0x0A00_0076, "no suitable signature algorithm")),
            }
        }
        HandshakeError::Refused if offer.refusal == Some(Refusal::Group) => Failure {
            code: ErrorCode::SslHandshake,
            detail: Some(if offer.tls13 {
                openssl(0x0A00_0065, "no suitable key share")
            } else {
                openssl(0x0A00_00C1, "no shared cipher")
            }),
        },
        HandshakeError::Refused if offer.refusal == Some(Refusal::NoCipher) => Failure {
            code: ErrorCode::SslHandshake,
            detail: Some(openssl(0x0A00_00C1, "no shared cipher")),
        },
        HandshakeError::Refused if offer.refusal == Some(Refusal::SessionContext) => Failure {
            code: ErrorCode::SslHandshake,
            detail: Some(openssl(0x0A00_0115, "session id context uninitialized")),
        },
        HandshakeError::Refused if matches!(offer.refusal, Some(Refusal::KeySize { .. })) => {
            let ca = offer.refusal == Some(Refusal::KeySize { ca: true });
            Failure {
                code: ErrorCode::SslHandshake,
                detail: Some(if ca {
                    openssl(0x0A00_018D, "ca key too small")
                } else {
                    openssl(0x0A00_018F, "ee key too small")
                }),
            }
        }
        HandshakeError::Refused => Failure {
            code: ErrorCode::SslHandshake,
            detail: Some(openssl(0x0A00_00EA, "callback failed")),
        },
        // A certificate generated with parameters OpenSSL refuses: the error
        // is found when the first flight is done.
        HandshakeError::Abandoned => Failure {
            code: ErrorCode::SslHandshake,
            detail: Some(openssl(0x0A00_018A, "dh key too small")),
        },
        HandshakeError::OldVersion => Failure {
            code: ErrorCode::SslHandshake,
            detail: Some(openssl(0x0A00_0102, "unsupported protocol")),
        },
        HandshakeError::Tls { error, first } => match offer.outcome.and_then(|o| o.refused_ca) {
            Some(true) => ErrorCode::SslCaFail.into(),
            Some(false) => ErrorCode::SslCertFail.into(),
            None => match error {
                Error::PeerIncompatible(PeerIncompatible::NoSignatureSchemesInCommon) => {
                    no_signature()
                }
                Error::PeerIncompatible(PeerIncompatible::NoKxGroupsInCommon) if offer.tls13 => {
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
        },
    }
}

/// The error OpenSSL would have queued, which `ssl_fc_err` shows.
fn queued(outcome: Option<Outcome>, failure: &Failure) -> Option<String> {
    if outcome.is_some_and(|o| o.refused_ca.is_some()) {
        return Some(openssl(0x0A00_0086, "certificate verify failed"));
    }
    failure.detail.clone()
}

/// The version of a handshake which failed: that of the line and the client.
/// Before a ClientHello it is the line's highest.
fn offered_version(received: Option<&[u8]>, line_tls13: bool) -> &'static str {
    let tls13 = received.is_none_or(|hello| {
        hello::capture(hello, 64 * 1024)
            .is_some_and(|c| c.supported_versions.chunks_exact(2).any(|v| v == [3, 4]))
    });
    if tls13 && line_tls13 {
        "TLSv1.3"
    } else {
        "TLSv1.2"
    }
}

/// What the fetches and the logs are told of the connection: of `chosen`,
/// with `transport` once the handshake has completed.
pub(crate) fn data(
    shared: &Shared,
    transcript: &Transcript,
    chosen: Option<&Chosen>,
    connection: Option<&rustls::CommonState>,
    line_tls13: bool,
) -> ConnectionData {
    let received = hello::client_hello(&transcript.received);
    let received = received.as_deref();
    let sent = hello::server_hello(&transcript.sent);
    let found = chosen.map(|c| c.verification.found()).unwrap_or_default();
    let ssl = &shared.global.ssl;
    let mut data = ConnectionData {
        established: connection.is_some(),
        server_name: received.and_then(hello::server_name),
        client_random: received.and_then(hello::client_random),
        server_random: sent.as_ref().map(|s| s.random),
        capture: received
            .filter(|_| ssl.capture_buffer_size > 0)
            .and_then(|h| hello::capture(h, ssl.capture_buffer_size as usize))
            .map(Box::new),
        own: chosen.map(|c| c.certificate.clone()),
        // A generated certificate has no file.
        certificate_name: chosen.map(|c| c.name.clone()).filter(|n| !n.is_empty()),
        master_secret: chosen.and_then(|c| c.keys.master()),
        secrets: chosen
            .filter(|_| ssl.keylog)
            .map(|c| c.keys.secrets())
            .unwrap_or_default(),
        root: found.root,
        peer: found.leaf,
        verification: found.outcome,
        ..ConnectionData::default()
    };
    let Some(connection) = connection else {
        data.version = offered_version(received, line_tls13);
        // Chosen while the ClientHello was read, so there once it is answered.
        data.alpn = chosen
            .filter(|_| sent.is_some())
            .and_then(|c| c.config.alpn_protocols.first().cloned());
        if data.version == "TLSv1.3" {
            data.suite = sent.and_then(|s| s.suite);
        }
        return data;
    };
    let tls13 = connection.protocol_version() == Some(ProtocolVersion::TLSv1_3);
    data.version = if tls13 { "TLSv1.3" } else { "TLSv1.2" };
    data.suite = connection
        .negotiated_cipher_suite()
        .map(|s| u16::from(s.suite()));
    // `SSL_get_negotiated_group()` knows none for DHE before TLS 1.3, where
    // rustls has the number the parameters went under.
    let finite_field = !tls13
        && data
            .suite
            .is_some_and(|s| hap_tls::algorithms::support::DHE_SUITES.contains(&s));
    data.group = connection
        .negotiated_key_exchange_group()
        .map(|g| u16::from(g.name()))
        .or(found.session_group)
        .filter(|_| !finite_field);
    data.alpn = connection.alpn_protocol().map(<[u8]>::to_vec);
    data.resumed = connection.handshake_kind() == Some(HandshakeKind::Resumed);
    let asked = chosen.filter(|_| hap_sample::expr::unique_id_asked());
    data.unique_id = asked.zip(data.suite).and_then(|(chosen, suite)| {
        let handshake = finished::Handshake {
            from_client: &transcript.received,
            from_server: &transcript.sent,
            suite,
            resumed: data.resumed,
        };
        chosen.keys.unique_id(&handshake, true)
    });
    // OpenSSL gives a session of TLS 1.3 an identifier of its own, which
    // goes nowhere.
    data.session_id = if tls13 {
        hap_tls::connection::random_id()
    } else {
        // A session which gets a ticket has none, where rustls sends one.
        let resumed = connection.handshake_kind() == Some(HandshakeKind::Resumed);
        sent.filter(|s| resumed || !s.ticket)
            .map(|s| s.session_id)
            .unwrap_or_default()
    };
    // The session keeps the client's certificate, not its chain, and nothing
    // was built from them on this connection.
    let sent = connection.peer_certificates().unwrap_or_default();
    // Before TLS 1.3 the name is the session's (`SSL_get_servername()`).
    if data.resumed && !tls13 {
        data.server_name = found.session_name.map(|name| name.to_vec());
    }
    if data.resumed {
        data.peer = sent
            .first()
            .and_then(|der| Certificate::parse(der).ok())
            .map(Arc::new);
        data.root = None;
    } else {
        data.peer_chain = sent.iter().skip(1).map(|der| der.to_vec()).collect();
    }
    data
}

/// The handshakes of the frontend and the listener, and the keys made
/// (`ssl_sock_update_counters()`): `resumed` is `None` for one which failed.
pub(crate) fn count(shared: &Shared, frontend: usize, socket: usize, resumed: Option<bool>) {
    let front = &shared.states[frontend].front;
    let listener = &shared.listeners[socket].counters;
    for counters in [front, listener] {
        let mut counters = counters.lock();
        match resumed {
            None => counters.ssl_failed_handshakes += 1,
            Some(true) => counters.ssl_reused_sessions += 1,
            Some(false) => counters.ssl_sessions += 1,
        }
    }
    if resumed == Some(false) {
        let now = shared.clock.now();
        shared.totals.lock().ssl_key_rate.count(now);
    }
}

/// `ssl_sock_ocsp_stapling_cbk()`: whether a client which asked was stapled,
/// counted on the frontend and the listener.
pub(crate) fn count_staple(shared: &Shared, frontend: usize, socket: usize, stapled: Option<bool>) {
    let Some(stapled) = stapled else {
        return;
    };
    let front = &shared.states[frontend].front;
    for counters in [front, &shared.listeners[socket].counters] {
        let mut counters = counters.lock();
        if stapled {
            counters.ssl_ocsp_staple += 1;
        } else {
            counters.ssl_failed_ocsp_staple += 1;
        }
    }
}

/// C has no room under `maxsslconn` for the connection `transport`, in
/// `ssl_sock_init`.
pub(crate) fn too_many(shared: &Shared, frontend: &[u8], transport: &Transport) {
    if !shared.logs.trace.on(trace::SOURCE) {
        return;
    }
    let conn = trace::Conn {
        back: false,
        frontend,
        id: std::ptr::from_ref(transport).addr(),
        flags: 0,
        error: None,
        detail: Detail::None,
    };
    let at = (event::NEW, "src/ssl_sock.c:6443");
    trace::step(shared, conn, at, Some("ssl_sock_init"), "entering");
    let events = event::NEW | event::ERR | event::END;
    let at = (events, "src/ssl_sock.c:6486");
    trace::step(shared, conn, at, None, "Too many SSL connections");
    // Of which C is told no connection.
    let at = (level::DEVELOPER, events, "src/ssl_sock.c:6587");
    trace::bare(shared, at, Some("ssl_sock_init"), "leaving in error");
}

/// The handshake of a connection of the `bind` line `bind` of the frontend of
/// `session`, counted as C counts it.
pub async fn accept(
    shared: &Arc<Shared>,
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
    let line_tls13 = shared.proxies[session.frontend].binds[bind]
        .tls_versions(None)
        .1;
    let mut transcript = Transcript::default();
    let traced = shared.logs.trace.on(trace::SOURCE);
    let id = std::ptr::from_ref(transport).addr();
    // A line with `allow-0rtt` has C look for early data first.
    let looks_for_early = shared.proxies[session.frontend].binds[bind].tls.early_data;
    let flag = if looks_for_early {
        trace::EARLY_HANDSHAKE
    } else {
        0
    };
    let during = trace::Conn {
        back: false,
        frontend: &shared.proxies[session.frontend].name,
        id,
        flags: trace::HANDSHAKING | flag,
        error: None,
        detail: Detail::None,
    };
    if traced {
        let function = Some("ssl_sock_init");
        for (at, flags, message) in [
            ("src/ssl_sock.c:6443", 0, "entering"),
            ("src/ssl_sock.c:6576", 0x0880_0000 | flag, "leaving"),
        ] {
            let conn = trace::Conn { flags, ..during };
            trace::step(shared, conn, (event::NEW, at), function, message);
        }
        trace::turn(shared, during, false);
        let at = (event::HANDSHAKE, "src/ssl_sock.c:6678");
        trace::step(shared, during, at, Some("ssl_sock_handshake"), "entering");
    }
    // With `proto` on the line C does not wait for ALPN to serve early data.
    let fixed = shared.proxies[session.frontend].binds[bind].mux.is_some();
    // Which a frontend of either mode has unless told otherwise.
    let off = shared.proxies[session.frontend].options.off;
    let abort = !off.contains(Flags::ABORTONCLOSE);
    let result = transport
        .accept_tls(&mut transcript, fixed, abort, |hello, received| {
            offer.tls13 = line_tls13
                && hello
                    .cipher_suites()
                    .iter()
                    .any(|&s| (0x1301..=0x1305).contains(&u16::from(s)));
            let name = hello.server_name().map(str::as_bytes);
            let sent = traced.then(|| sent_name(received)).flatten();
            let told = sent.as_deref().or(name);
            if traced {
                extension(shared, during, told);
                let tls = &shared.proxies[session.frontend].binds[bind].tls;
                // C gives up before it looks further.
                if told.is_some() || !tls.strict_sni || tls.generate_certificates {
                    super::hello_trace::lists(shared, during, received);
                }
            }
            match server.choose_received(hello, name, received) {
                Ok(found) => {
                    if traced {
                        picked(shared, during, told, found.lookup, &found.name);
                        stapling(shared, during, &found);
                    }
                    let choice = Choice {
                        config: found.config.clone(),
                        abandon: found.fails,
                    };
                    chosen = Some(found);
                    Ok(choice)
                }
                Err(refusal) => {
                    if traced && matches!(refusal, Refusal::Name) {
                        refused(shared, during, told);
                    } else if traced && let Some((lookup, file)) = server.searched(hello, told) {
                        // What refuses the rest comes after the callback.
                        picked(shared, during, told, lookup, &file);
                    }
                    offer.refusal = Some(refusal);
                    Err(refusal.alert())
                }
            }
        })
        .await;
    offer.outcome = chosen.as_ref().map(|c| c.verification.outcome());
    let (frontend, socket) = (session.frontend, session.socket);
    let stapled = chosen.as_ref().and_then(|c| c.ocsp_staple);
    if let Err(error) = result {
        count(shared, frontend, socket, None);
        // The certificate is chosen before the answer is made.
        if hello::server_hello(&transcript.sent).is_some() {
            count_staple(shared, frontend, socket, stapled);
        }
        let outcome = offer.outcome;
        let exchange = exchange_detail(&error, chosen.as_ref(), &transcript);
        let mut failure = failure(error, offer, transport);
        failure.detail = failure.detail.or(exchange);
        let mut data = data(shared, &transcript, chosen.as_ref(), None, line_tls13);
        // OpenSSL takes the suite of TLS 1.3 before it has read the name.
        let no_suite = failure
            .detail
            .as_deref()
            .is_some_and(|d| d.ends_with(":no shared cipher"));
        if no_suite && data.version == "TLSv1.3" {
            data.server_name = None;
        }
        data.error_text = queued(outcome, &failure);
        data.error = data
            .error_text
            .as_deref()
            .and_then(|text| u32::from_str_radix(text.get(6..14)?, 16).ok())
            .unwrap_or(0);
        if traced {
            if let Some((ca, number)) = outcome.and_then(|o| Some((o.refused_ca?, o.result))) {
                unverified(shared, during, failure.code, ca, number);
            }
            // OpenSSL refuses a version once a certificate is chosen and
            // before it has read the extensions.
            let text = data.error_text.as_deref().unwrap_or_default();
            let version = text.contains("0A000102");
            let fallback = server.default_certificate().filter(|_| version);
            let subject = subject(data.own.as_ref().or(fallback));
            let mut of = session_of(&data, subject.as_deref());
            // Nor is there a name after the callback has refused.
            if version || text.contains("0A0000EA") {
                of.server_name = None;
            }
            let during = trace::Conn {
                detail: Detail::Session(&of),
                ..during
            };
            broke_off(shared, during, failure.code, data.error_text.as_deref());
            trace::turn(shared, during, true);
        }
        session.tls = Some(Rc::new(data));
        return Err(failure);
    }
    let resumed = transport
        .tls()
        .is_some_and(|c| c.handshake_kind() == Some(HandshakeKind::Resumed));
    // A handshake which early data overtakes is counted when it ends.
    let counted = shared.clone();
    let done = Box::new(move |ended: Ended<'_>| {
        let completed = matches!(ended.outcome, hap_net::Outcome::Completed);
        count(&counted, frontend, socket, completed.then_some(resumed));
        if !resumed {
            count_staple(&counted, frontend, socket, stapled);
        }
    });
    if transport.on_handshake_completion(done).is_err() {
        count(shared, frontend, socket, Some(resumed));
    }
    let mut data = data(
        shared,
        &transcript,
        chosen.as_ref(),
        transport.tls().map(|c| &**c),
        line_tls13,
    );
    data.early = transport.early_data().map(|early| Early {
        complete: early.complete.clone(),
        stays: shared.proxies[frontend].mode != Mode::Tcp,
    });
    session.tls = Some(Rc::new(data));
    session.early = transport.early_data().cloned();
    if traced {
        if let Some(outcome) = chosen.as_ref().map(|c| c.verification.outcome()) {
            ignored(shared, during, outcome);
        }
        let data = session.tls.clone().unwrap_or_default();
        let subject = subject(data.own.as_ref());
        let of = session_of(&data, subject.as_deref());
        let mut during = trace::Conn {
            detail: Detail::Session(&of),
            ..during
        };
        let function = Some("ssl_sock_handshake");
        if looks_for_early {
            if session.early.is_some() {
                let at = (event::HANDSHAKE, "src/ssl_sock.c:6744");
                trace::step(shared, during, at, function, "Early data read");
                during.flags |= trace::EARLY_DATA;
            }
            during.flags &= !trace::EARLY_HANDSHAKE;
            let at = (event::HANDSHAKE, "src/ssl_sock.c:6752");
            trace::step(shared, during, at, None, "Read early data finish");
        }
        // Without early data, which comes with the client's last words here,
        // the answer has gone out and C waits for them.
        if session.early.is_none() {
            let at = (event::HANDSHAKE, "src/ssl_sock.c:6888");
            let waited = trace::Session { alpn: b"", ..of };
            let before = trace::Conn {
                detail: Detail::Session(&waited),
                ..during
            };
            let message = "Want read (post SSL_do_handshake)";
            trace::step(shared, before, at, function, message);
            trace::turn(shared, during, true);
            trace::turn(shared, during, false);
            let at = (event::HANDSHAKE, "src/ssl_sock.c:6678");
            let entered = trace::Conn {
                detail: Detail::None,
                ..during
            };
            trace::step(shared, entered, at, function, "entering");
        }
        let at = (event::HANDSHAKE, "src/ssl_sock.c:6972");
        trace::step(shared, during, at, None, "Successful SSL_do_handshake");
        let at = (event::HANDSHAKE, "src/ssl_sock.c:7007");
        trace::step(shared, during, at, Some("ssl_sock_handshake"), "leaving");
    }
    if crate::trace::armed(trace::SOURCE) {
        let name = shared.proxies[frontend].name.clone();
        let early = if session.early.is_some() {
            trace::EARLY_DATA
        } else {
            0
        };
        let flags = trace::READY | early;
        transport.watch_tls(trace::watch(shared.clone(), false, name, id, flags, traced));
    }
    Ok(())
}

/// The subject of the certificate served, as `X509_NAME_oneline()` has it.
pub(crate) fn subject(certificate: Option<&Arc<Certificate>>) -> Option<Vec<u8>> {
    let own = certificate?;
    let mut subject = Vec::new();
    hap_tls::x509::oneline(&mut subject, &own.subject);
    Some(subject)
}

pub(crate) fn session_of<'a>(
    data: &'a ConnectionData,
    subject: Option<&'a [u8]>,
) -> trace::Session<'a> {
    trace::Session {
        server_name: data.server_name.as_deref(),
        alpn: data.alpn.as_deref().unwrap_or_default(),
        version: data.version,
        cipher: data.cipher_name(),
        subject,
    }
}

/// What the callback which chooses the certificate says of a ClientHello of
/// QUIC, which it has no connection for.
pub(crate) fn quic_hello(
    shared: &Shared,
    (frontend, bind): (usize, usize),
    server: &hap_tls::server::Server,
    (hello, received): (&rustls::server::ClientHello, &[u8]),
    chosen: Result<&Chosen, Refusal>,
) {
    if !shared.logs.trace.on(trace::SOURCE) {
        return;
    }
    let conn = trace::Conn {
        back: false,
        frontend: &shared.proxies[frontend].name,
        id: 0,
        flags: 0,
        error: None,
        detail: Detail::None,
    };
    let sent = sent_name(received);
    let name = sent.as_deref().or(hello.server_name().map(str::as_bytes));
    extension(shared, conn, name);
    let tls = &shared.proxies[frontend].binds[bind].tls;
    if name.is_some() || !tls.strict_sni || tls.generate_certificates {
        super::hello_trace::lists(shared, conn, received);
    }
    match chosen {
        Ok(found) => {
            picked(shared, conn, name, found.lookup, &found.name);
            stapling(shared, conn, found);
        }
        Err(Refusal::Name) => refused(shared, conn, name),
        Err(_) => {
            if let Some((lookup, file)) = server.searched(hello, name) {
                picked(shared, conn, name, lookup, &file);
            }
        }
    }
}

/// The name of the server as the ClientHello has it: rustls knows no address
/// for one, drops a trailing dot and lowercases it.
fn sent_name(received: &[u8]) -> Option<Vec<u8>> {
    hello::client_hello(received).and_then(|hello| hello::server_name(&hello))
}

/// What the callback which chooses the certificate says first.
fn extension(shared: &Shared, conn: trace::Conn<'_>, name: Option<&[u8]>) {
    let function = Some("ssl_sock_switchctx_cbk");
    let entering = (event::SWITCHCTX, "src/ssl_clienthello.c:171");
    trace::step(shared, conn, entering, function, "entering");
    if let Some(name) = name {
        let conn = trace::Conn {
            detail: Detail::Name(name),
            ..conn
        };
        let at = (event::SWITCHCTX, "src/ssl_clienthello.c:263");
        trace::step(shared, conn, at, None, "Server_name extension parsed");
    } else {
        let at = (event::SWITCHCTX | event::ERR, "src/ssl_clienthello.c:265");
        trace::step(shared, conn, at, None, "No server_name extension");
    }
}

/// A turn of `ssl_sock_choose_sni_ctx()`, which has `found` a certificate or
/// none.
fn searched(shared: &Shared, conn: trace::Conn<'_>, name: &[u8], found: Option<(Lookup, &[u8])>) {
    let name = name.to_ascii_lowercase();
    let with = |file| trace::Conn {
        detail: Detail::Search(&name, file),
        ..conn
    };
    let events = event::CHOOSE_SNI;
    let function = Some("ssl_sock_choose_sni_ctx");
    let entering = (events, "src/ssl_clienthello.c:47");
    trace::step(shared, with(None), entering, function, "entering");
    // C says which it falls back to before it has seen that there is none.
    let nothing = ("src/ssl_clienthello.c:124", "RSA node picked (fallback)");
    let (at, message) = match found.map(|(f, _)| (f.kind, f.client)) {
        None => nothing,
        Some((Kind::Ecdsa, client)) if client.ecdsa => {
            ("src/ssl_clienthello.c:112", "ECDSA node picked")
        }
        Some((Kind::Rsa, client)) if client.rsa => ("src/ssl_clienthello.c:115", "RSA node picked"),
        Some((Kind::Other, _)) => ("src/ssl_clienthello.c:118", "Anonymous node picked"),
        Some((Kind::Ecdsa, _)) => ("src/ssl_clienthello.c:121", "ECDSA node picked (< TLSv1.2)"),
        Some((Kind::Rsa, _)) => nothing,
    };
    trace::step(
        shared,
        with(found.map(|(_, file)| file)),
        (events, at),
        None,
        message,
    );
    if found.is_some() {
        let leaving = (events, "src/ssl_clienthello.c:128");
        trace::step(shared, conn, leaving, function, "leaving");
    } else {
        let at = (events, "src/ssl_clienthello.c:132");
        trace::step(shared, conn, at, None, "No SNI context found");
    }
}

/// The callback has found a certificate.
fn picked(
    shared: &Shared,
    conn: trace::Conn<'_>,
    name: Option<&[u8]>,
    lookup: Lookup,
    file: &[u8],
) {
    let mut name = name.unwrap_or_default();
    if lookup.unmatched {
        searched(shared, conn, name, None);
        name = b"";
        let at = (event::SWITCHCTX, "src/ssl_clienthello.c:524");
        trace::step(shared, conn, at, None, "Looking for matching default cert");
    }
    searched(shared, conn, name, Some((lookup, file)));
    let leaving = (event::SWITCHCTX, "src/ssl_clienthello.c:566");
    let function = Some("ssl_sock_switchctx_cbk");
    trace::step(shared, conn, leaving, function, "leaving");
}

/// No certificate for the name, which `strict-sni` allows to be the end.
fn refused(shared: &Shared, conn: trace::Conn<'_>, name: Option<&[u8]>) {
    let events = event::SWITCHCTX | event::ERR;
    // C sets the connection's error only as it gives up.
    if let Some(name) = name {
        searched(shared, conn, name, None);
    } else {
        let message = "No server_name provided and 'strict-sni' enabled";
        let at = (
            trace::level::ERROR,
            events,
            "src/ssl_clienthello.c:275",
            None,
        );
        trace::line(shared, at, conn, message);
    }
    let conn = trace::Conn {
        error: Some((ErrorCode::SslHandshake, None)),
        ..conn
    };
    let at = (events, "src/ssl_clienthello.c:549");
    trace::step(shared, conn, at, None, "No suitable SSL context found");
}

/// `ssl_sock_bind_verifycbk()` refusing the certificate.
fn unverified(shared: &Shared, conn: trace::Conn<'_>, code: ErrorCode, ca: bool, number: u32) {
    let (at, message) = if ca {
        ("src/ssl_sock.c:1995", "Verify callback error (ca)")
    } else {
        ("src/ssl_sock.c:2013", "Verify callback error (crt)")
    };
    let conn = trace::Conn {
        error: Some((code, Some((number, "(null)")))),
        ..conn
    };
    let events = event::VERIFY | event::ERR;
    trace::step(shared, conn, (events, at), None, message);
}

/// And letting an error pass.
fn ignored(shared: &Shared, conn: trace::Conn<'_>, outcome: Outcome) {
    let events = event::VERIFY;
    if outcome.ca_error != 0 {
        let at = (events, "src/ssl_sock.c:1988");
        trace::step(shared, conn, at, None, "Ignored ca-related error");
    }
    if outcome.certificate_error != 0 {
        let at = (events, "src/ssl_sock.c:2006");
        trace::step(shared, conn, at, None, "Ignored crt-related error");
    }
}

/// What the callback which staples says, run for a client which asks.
fn stapling(shared: &Shared, conn: trace::Conn<'_>, chosen: &Chosen) {
    let Some(stapled) = chosen.ocsp_staple else {
        return;
    };
    let function = Some("ssl_sock_ocsp_stapling_cbk");
    let at = (event::STAPLING, "src/ssl_ocsp.c:148");
    trace::step(shared, conn, at, function, "entering");
    if stapled {
        let at = (event::STAPLING, "src/ssl_ocsp.c:237");
        trace::step(shared, conn, at, function, "leaving");
        return;
    }
    let (at, message) = if chosen.ocsp_expired {
        ("src/ssl_ocsp.c:215", "Expired OCSP response")
    } else {
        ("src/ssl_ocsp.c:210", "Missing OCSP response")
    };
    for (at, message) in [
        (at, message),
        ("src/ssl_ocsp.c:249", "Stapling callback error"),
    ] {
        let at = (level::ERROR, event::STAPLING, at, None);
        trace::line(shared, at, conn, message);
    }
}

/// The handshake has failed.
fn broke_off(shared: &Shared, conn: trace::Conn<'_>, code: ErrorCode, error: Option<&str>) {
    let number = error
        .and_then(|text| u32::from_str_radix(text.get(6..14)?, 16).ok())
        .unwrap_or(0);
    let text = error.unwrap_or("error:00000000:lib(0)::reason(0)");
    let events = event::HANDSHAKE | event::ERR;
    let conn = trace::Conn {
        error: Some((code, Some((number, text)))),
        ..conn
    };
    // What OpenSSL says nothing of is the connection's end.
    let ended = number == 0;
    let conn = trace::Conn {
        flags: if ended { trace::BROKEN } else { conn.flags },
        ..conn
    };
    let (at, message) = if ended {
        ("src/ssl_sock.c:6938", "Syscall error")
    } else {
        ("src/ssl_sock.c:6967", "Other error")
    };
    trace::step(shared, conn, (events, at), None, message);
    let conn = trace::Conn {
        flags: conn.flags | trace::ERRED,
        ..conn
    };
    let at = (events, "src/ssl_sock.c:7019");
    trace::step(shared, conn, at, None, "handshake error");
}
