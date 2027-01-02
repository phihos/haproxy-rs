//! Verification against recorded answers of the reference, and the building
//! of a line.

use std::sync::Arc;

use super::chain::{self, Purpose, Trust};
use super::crl::Crl;
use super::info::Info;
use super::*;
use crate::pem::Reader;
use crate::x509::Certificate;

/// The answers of the reference for the cases of `certificates.py` of the
/// compare-tls-handshakes skill: what it accepts, and else its alert.
const CASES: &[u8] = include_bytes!("testdata/certificates/cases.txt");

struct Case {
    name: String,
    answer: String,
    sent: Vec<Certificate>,
    trusted: Vec<Certificate>,
    lists: Option<Vec<Vec<u8>>>,
}

fn blocks(data: &[u8]) -> Vec<crate::pem::Block> {
    let mut reader = Reader::new(data);
    std::iter::from_fn(|| reader.next_block().ok()).collect()
}

/// When the cases were made, and the cases.
fn cases() -> (i64, Vec<Case>) {
    let text = std::str::from_utf8(CASES).expect("text");
    let (now, text) = text.split_once('\n').expect("now");
    let now = now.strip_prefix("now ").and_then(|n| n.parse().ok());
    let cases = text
        .strip_prefix("case ")
        .expect("case")
        .split("\ncase ")
        .map(|case| {
            let (title, rest) = case.split_once('\n').expect("title");
            let (name, answer) = title.rsplit_once(' ').expect("answer");
            let (sent, rest) = rest
                .strip_prefix("sent\n")
                .and_then(|r| r.split_once("trusted\n"))
                .expect("sections");
            let (trusted, lists) = match rest.split_once("lists\n") {
                Some((trusted, lists)) => (trusted, Some(lists)),
                None => (rest, None),
            };
            let certificates = |part: &str| {
                blocks(part.as_bytes())
                    .iter()
                    .map(|b| {
                        let parse = if b.name == b"TRUSTED CERTIFICATE" {
                            Certificate::parse_with_trust
                        } else {
                            Certificate::parse
                        };
                        parse(&b.data).expect(name)
                    })
                    .collect()
            };
            Case {
                name: name.to_string(),
                answer: answer.to_string(),
                sent: certificates(sent),
                trusted: certificates(trusted),
                lists: lists.map(|l| blocks(l.as_bytes()).into_iter().map(|b| b.data).collect()),
            }
        })
        .collect();
    (now.expect("time"), cases)
}

/// The level a case was made at is the end of its name, else it is the
/// default.
fn level(name: &str) -> u8 {
    name.rsplit_once("level=")
        .map_or(2, |(_, level)| level.parse().expect("level"))
}

fn trust(case: &Case, purpose: Purpose) -> Trust {
    let info = |c: &Certificate| Info::new(c.clone()).expect("certificate");
    Trust {
        certificates: case.trusted.iter().map(|c| Arc::new(info(c))).collect(),
        revocation_lists: case.lists.as_ref().map(|lists| {
            lists
                .iter()
                .map(|der| Arc::new(Crl::parse(der).expect("list")))
                .collect()
        }),
        algorithms: rustls_graviola::default_provider()
            .signature_verification_algorithms
            .all,
        level: level(&case.name),
        purpose,
    }
}

/// The first error, none being ignored; `None` when the leaf is accepted.
fn refusal(case: &Case, now: i64, purpose: Purpose) -> Option<u32> {
    let info = |c: &Certificate| Info::new(c.clone()).expect("certificate");
    let sent: Vec<Info> = case.sent.iter().map(info).collect();
    let mut first = None;
    let trust = trust(case, purpose);
    let good = chain::verify(&trust, &sent[0], &sent[1..], now, &mut |_, code| {
        first = Some(code);
        false
    });
    assert_eq!(good, first.is_none(), "{}", case.name);
    first
}

#[test]
fn certificates_are_accepted_and_refused_as_by_the_reference() {
    use rustls::AlertDescription;

    let (now, cases) = cases();
    assert!(cases.len() > 100);
    let mut wrong = Vec::new();
    for case in &cases {
        let ours = refusal(case, now, Purpose::Client).map_or_else(
            || "ACCEPTED".to_string(),
            |code| {
                let alert = AlertDescription::from(verify::alert(code));
                let said = match alert {
                    AlertDescription::BadCertificate => "sslv3_alert_bad_certificate",
                    AlertDescription::UnsupportedCertificate => {
                        "sslv3_alert_unsupported_certificate"
                    }
                    AlertDescription::CertificateRevoked => "sslv3_alert_certificate_revoked",
                    AlertDescription::CertificateExpired => "sslv3_alert_certificate_expired",
                    AlertDescription::CertificateUnknown => "sslv3_alert_certificate_unknown",
                    AlertDescription::UnknownCA => "tlsv1_alert_unknown_ca",
                    AlertDescription::DecryptError => "tlsv1_alert_decrypt_error",
                    _ => "another alert",
                };
                said.to_string()
            },
        );
        if ours != case.answer {
            wrong.push(format!("{}: {} not {}", case.name, ours, case.answer));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// What is read of the errors beyond the alert, and a server's purpose.
#[test]
fn errors_have_the_numbers_of_openssl() {
    let (now, cases) = cases();
    let case = |name: &str| cases.iter().find(|c| c.name == name).expect(name);
    let all = |name: &str| {
        let case = case(name);
        let info = |c: &Certificate| Info::new(c.clone()).expect("certificate");
        let sent: Vec<Info> = case.sent.iter().map(info).collect();
        let mut found = Vec::new();
        let trust = trust(case, Purpose::Client);
        assert!(chain::verify(
            &trust,
            &sent[0],
            &sent[1..],
            now,
            &mut |d, c| {
                found.push((d, c));
                true
            }
        ));
        found
    };
    assert_eq!(all("plain"), []);
    assert_eq!(all("intermediate missing"), [(0, 20), (0, 21)]);
    assert_eq!(all("self-signed"), [(0, 18)]);
    assert_eq!(all("expired CA"), [(1, 10)]);
    assert_eq!(all("issuer may not sign"), [(1, 79), (1, 26), (1, 32)]);
    assert_eq!(all("issuer with key usage only"), [(1, 79)]);
    assert_eq!(all("revoked"), [(0, 23)]);
    assert_eq!(all("good, list for CAs only"), [(0, 44), (0, 3)]);
    assert_eq!(all("name constraints broken"), [(0, 47)]);
    assert_eq!(all("anchor rejects clientAuth")[0], (1, 28));
    // With the digest ignored the signature is still looked at.
    assert_eq!(all("p256 sha1 leaf level=2"), [(0, 68)]);
    assert_eq!(all("p256 sha1 leaf forged level=0"), [(0, 7)]);
    assert_eq!(all("p256 sha1 list of the root level=2"), []);

    let server = |name: &str| refusal(case(name), now, Purpose::Server);
    assert_eq!(server("leaf eku server"), None);
    assert_eq!(server("plain"), None);
    assert_eq!(server("nsCertType client"), Some(26));
    assert_eq!(server("nsCertType server only"), None);
    assert_eq!(server("anchor trusted for clients"), Some(28));
}

#[test]
fn any_bytes_parse_without_panic() {
    let (now, cases) = cases();
    let named = |name: &str| cases.iter().find(|c| c.name == name).expect(name);
    for name in [
        "name constraints met",
        "list of the point",
        "nc directory met",
    ] {
        let case = named(name);
        let trust = trust(case, Purpose::Client);
        for certificate in case.sent.iter().chain(&case.trusted) {
            for at in 0..certificate.der.len() {
                let mut bytes = certificate.der.to_vec();
                bytes[at] ^= 0x41;
                if let Some(changed) = chain::info(&bytes) {
                    chain::verify(&trust, &changed, &[], now, &mut |_, _| true);
                }
            }
        }
        for list in case.lists.iter().flatten() {
            for length in 0..list.len() {
                let _ = Crl::parse(&list[..length]);
            }
            for at in 0..list.len() {
                let mut bytes = list.clone();
                bytes[at] ^= 0x41;
                let _ = Crl::parse(&bytes);
            }
        }
    }
}

#[test]
fn a_line_is_built_and_refuses_what_rustls_cannot_do() {
    let data = |key: &[u8]| {
        let mut store = crate::store::Store::default();
        let env = tests_env::Files(key.to_vec());
        store
            .server_certificate(&env, b"server.pem", &mut Vec::new())
            .expect("certificate")
    };
    let pem = [
        &include_bytes!("testdata/server.crt")[..],
        include_bytes!("testdata/server.key"),
    ]
    .concat();
    let data = data(&pem);
    let names = SniNames::default();
    let spec = |ciphers: Option<&'static [u8]>, tls13: bool| {
        let context = ContextSpec {
            tls12: true,
            tls13,
            ciphers,
            ..ContextSpec::default()
        };
        LineSpec {
            instances: vec![InstanceSpec {
                name: b"test.pem",
                filters: &[],
                data: &data,
                context,
            }],
            names: &names,
            line: context,
            strict_sni: false,
            ignore_ca: 0,
            ignore_crt: 0,
            max_record: 1,
            early_data: None,
            generator: None,
            security_level: 2,
            dh_parameters: None,
            default_dh_param: 0,
            skip_self_issued_ca: false,
            kernel: false,
            sessions: Arc::new(Sessions::new(10, 0)),
            ticket_keys: Arc::new(TicketKeys::random().expect("keys")),
        }
    };
    assert!(Server::new(spec(None, true)).is_ok());
    assert_eq!(
        Server::new(spec(Some(b"AES128-SHA"), false)).err(),
        Some(BuildError::Selection)
    );
    // The level leaves this one no suite, and the line still starts.
    assert!(Server::new(spec(Some(b"ECDHE-ECDSA-AES128-CCM8"), false)).is_ok());

    // What `CertCache.set` may leave: a key with the certificate of another.
    let offered = [
        rustls::SignatureScheme::RSA_PSS_SHA256,
        rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
    ];
    let signs = |data: &crate::store::CertificateData| {
        let context = ContextSpec {
            tls12: true,
            tls13: true,
            ..ContextSpec::default()
        };
        let made = certified(data, &context, false, Signs::Tls13, 1).expect("made");
        made.key.choose_scheme(&offered).is_some()
    };
    assert!(signs(&data));
    let mut unfit = (*data).clone();
    unfit.certificate.public_key.algorithm = crate::x509::Algorithm::RsaPss;
    assert!(!signs(&unfit));
}

/// A store's environment with one file for every name ending in `.pem`.
mod tests_env {
    use std::io::{self, Read};

    pub struct Files(pub Vec<u8>);

    impl crate::store::Environment for Files {
        fn open(&self, path: &[u8]) -> io::Result<Box<dyn Read + '_>> {
            if path.ends_with(b".pem") {
                Ok(Box::new(self.0.as_slice()))
            } else {
                Err(io::ErrorKind::NotFound.into())
            }
        }

        fn is_dir(&self, path: &[u8]) -> io::Result<bool> {
            self.open(path).map(|_| false)
        }

        fn read_dir(&self, _: &[u8]) -> io::Result<Vec<Vec<u8>>> {
            Ok(Vec::new())
        }

        fn error_text(&self, error: &io::Error) -> String {
            error.to_string()
        }

        fn passphrase(&self, _: &[Vec<u8>], _: &[u8]) -> (u8, Vec<u8>) {
            (1, Vec::new())
        }

        fn system_ca_dir(&self) -> Vec<u8> {
            Vec::new()
        }
    }
}

/// Which session is taken up by which line, whatever names the two
/// handshakes send.
mod resumption {
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::client::{
        ClientSessionStore, Resumption, Tls12ClientSessionValue, Tls13ClientSessionValue,
    };
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::server::Acceptor;
    use rustls::{ClientConfig, ClientConnection, HandshakeKind, NamedGroup, SignatureScheme};

    use super::*;

    /// Offers the last session to any name, which the store of rustls does
    /// not.
    #[derive(Debug, Default)]
    struct Last {
        tls12: Mutex<Option<Tls12ClientSessionValue>>,
        tls13: Mutex<Option<Tls13ClientSessionValue>>,
    }

    impl ClientSessionStore for Last {
        fn set_kx_hint(&self, _: ServerName<'static>, _: NamedGroup) {}
        fn kx_hint(&self, _: &ServerName<'_>) -> Option<NamedGroup> {
            None
        }
        fn set_tls12_session(&self, _: ServerName<'static>, value: Tls12ClientSessionValue) {
            *self.tls12.lock().expect("lock") = Some(value);
        }
        fn tls12_session(&self, _: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
            self.tls12.lock().expect("lock").clone()
        }
        fn remove_tls12_session(&self, _: &ServerName<'static>) {}
        fn insert_tls13_ticket(&self, _: ServerName<'static>, value: Tls13ClientSessionValue) {
            *self.tls13.lock().expect("lock") = Some(value);
        }
        fn take_tls13_ticket(&self, _: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
            self.tls13.lock().expect("lock").take()
        }
    }

    #[derive(Debug)]
    struct Anyone;

    impl ServerCertVerifier for Anyone {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            rustls_graviola::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    /// One handshake: the kind of it and the name the session keeps.
    fn handshake(
        server: &Server,
        client: &Arc<ClientConfig>,
        name: &str,
    ) -> (HandshakeKind, Option<Vec<u8>>) {
        // An address is not sent as a name.
        let name = ServerName::try_from(name.to_string()).expect("name");
        let mut client = ClientConnection::new(client.clone(), name).expect("client");
        let mut acceptor = Acceptor::default();
        let mut received = Vec::new();
        client.write_tls(&mut received).expect("hello");
        acceptor.read_tls(&mut received.as_slice()).expect("read");
        let accepted = acceptor.accept().expect("accept").expect("a whole hello");
        let hello = accepted.client_hello();
        let sent = hello.server_name().map(str::as_bytes);
        let chosen = server
            .choose_received(&hello, sent, &received)
            .expect("chosen");
        let mut server = accepted
            .into_connection(chosen.config.clone())
            .expect("server");
        for _ in 0..6 {
            let mut data = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut data).expect("write");
            }
            let mut rest = data.as_slice();
            while !rest.is_empty() {
                client.read_tls(&mut rest).expect("read");
                client.process_new_packets().expect("client");
            }
            data.clear();
            while client.wants_write() {
                client.write_tls(&mut data).expect("write");
            }
            let mut rest = data.as_slice();
            while !rest.is_empty() {
                server.read_tls(&mut rest).expect("read");
                server.process_new_packets().expect("server");
            }
        }
        client.writer().write_all(b"x").expect("data");
        let _ = client.reader().read(&mut [0; 8]);
        let kind = server.handshake_kind().expect("kind");
        let kept = chosen.verification.found().session_name;
        (kind, kept.map(|n| n.to_vec()))
    }

    #[test]
    fn a_session_is_taken_up_under_any_name_in_its_own_context_alone() {
        let data = {
            let pem = [
                &include_bytes!("testdata/server.crt")[..],
                include_bytes!("testdata/server.key"),
            ]
            .concat();
            let mut store = crate::store::Store::default();
            store
                .server_certificate(&tests_env::Files(pem), b"server.pem", &mut Vec::new())
                .expect("certificate")
        };
        let mut names = SniNames::default();
        names.add(&0, &data.certificate, &[], true, b"server.pem");
        let sessions = Arc::new(Sessions::new(100, 0));
        let keys = Arc::new(TicketKeys::random().expect("keys"));
        let other_keys = Arc::new(TicketKeys::random().expect("keys"));
        let line = |filters: &[Vec<u8>], ignore: u128, tickets: bool, keys: &Arc<TicketKeys>| {
            let context = ContextSpec {
                tls12: true,
                tls13: true,
                tickets,
                ..ContextSpec::default()
            };
            Server::new(LineSpec {
                instances: vec![InstanceSpec {
                    name: b"test.pem",
                    filters,
                    data: &data,
                    context,
                }],
                names: &names,
                line: context,
                strict_sni: false,
                ignore_ca: ignore,
                ignore_crt: 0,
                max_record: 0,
                early_data: None,
                generator: None,
                security_level: 2,
                dh_parameters: None,
                default_dh_param: 0,
                skip_self_issued_ca: false,
                kernel: false,
                sessions: sessions.clone(),
                ticket_keys: keys.clone(),
            })
            .expect("line")
        };
        let filter = [b"a.test".to_vec()];
        for tickets in [true, false] {
            let first = line(&[], 0, tickets, &keys);
            let twin = line(&[], 0, tickets, &keys);
            let filtered = line(&filter, 0, tickets, &keys);
            let ignoring = line(&[], 1, tickets, &keys);
            let strangers = line(&[], 0, tickets, &other_keys);
            for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
                let tls12 = version.version == rustls::ProtocolVersion::TLSv1_2;
                // Where the session goes, and whether it is taken up there.
                // A ticket opens with its own key alone, the cache is shared.
                for (second, taken) in [
                    (&first, true),
                    (&twin, true),
                    (&filtered, false),
                    (&ignoring, false),
                    (&strangers, !tickets),
                ] {
                    for one in ["a.test", "b.test", "192.0.2.1"] {
                        for two in ["a.test", "b.test", "192.0.2.1"] {
                            let mut client = ClientConfig::builder_with_provider(Arc::new(
                                rustls_graviola::default_provider(),
                            ))
                            .with_protocol_versions(&[version])
                            .expect("versions")
                            .dangerous()
                            .with_custom_certificate_verifier(Arc::new(Anyone))
                            .with_no_client_auth();
                            client.resumption = Resumption::store(Arc::new(Last::default()));
                            let client = Arc::new(client);
                            let case = format!("{tickets} {tls12} {taken} {one} {two}");
                            let (kind, _) = handshake(&first, &client, one);
                            assert_eq!(kind, HandshakeKind::Full, "{case}");
                            let kept = |name: &str| {
                                (!name.starts_with("192")).then(|| name.as_bytes().to_vec())
                            };
                            for _ in 0..2 {
                                let (kind, name) = handshake(second, &client, two);
                                let resumed = kind == HandshakeKind::Resumed;
                                assert_eq!(resumed, taken, "{case}");
                                // A ticket made on resuming keeps the first name.
                                if resumed && tls12 {
                                    assert_eq!(name, kept(one), "{case}");
                                } else {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
