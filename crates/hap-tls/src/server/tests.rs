//! The certificates are of `pki.sh` of the compare-tls-handshakes skill, made
//! on 2026-12-24; the errors are those the reference reports for them.

use std::sync::Arc;

use super::chain::{self, Crl, Trust};
use super::*;
use crate::pem::Reader;
use crate::x509::Certificate;

/// 2026-12-25
const NOW: i64 = 1_798_156_800;

fn blocks(data: &[u8]) -> Vec<Vec<u8>> {
    let mut reader = Reader::new(data);
    std::iter::from_fn(|| reader.next_block().ok().map(|b| b.data)).collect()
}

macro_rules! certificate {
    ($name:literal) => {
        Certificate::parse(&blocks(include_bytes!(concat!("testdata/", $name, ".crt")))[0])
            .expect($name)
    };
}

fn trust(level: u8, revoked: bool) -> Trust {
    Trust {
        certificates: vec![certificate!("root")],
        revocation_lists: revoked.then(|| {
            blocks(include_bytes!("testdata/revoked.crl"))
                .iter()
                .map(|der| Crl::parse(der).expect("crl"))
                .collect()
        }),
        algorithms: rustls_graviola::default_provider()
            .signature_verification_algorithms
            .all,
        level,
    }
}

/// The errors with their depths, all of them ignored.
fn errors(trust: &Trust, leaf: &Certificate, sent: &[Certificate]) -> Vec<(usize, u32)> {
    let mut found = Vec::new();
    assert!(chain::verify(trust, leaf, sent, NOW, &mut |depth, code| {
        found.push((depth, code));
        true
    }));
    found
}

#[test]
fn the_errors_of_a_chain() {
    let level2 = trust(2, false);
    let inter = certificate!("inter");
    assert_eq!(errors(&level2, &certificate!("client"), &[]), []);
    assert_eq!(
        errors(
            &level2,
            &certificate!("clienti"),
            std::slice::from_ref(&inter)
        ),
        []
    );
    assert_eq!(
        errors(&level2, &certificate!("clienti"), &[]),
        [(0, 20), (0, 21)]
    );
    assert_eq!(
        errors(&level2, &certificate!("clientother"), &[]),
        [(0, 20), (0, 21)]
    );
    assert_eq!(errors(&level2, &certificate!("self"), &[]), [(0, 18)]);
    assert_eq!(errors(&level2, &certificate!("clientexp"), &[]), [(0, 10)]);
    assert_eq!(
        errors(&level2, &certificate!("clientfuture"), &[]),
        [(0, 9)]
    );
    assert_eq!(
        errors(&level2, &certificate!("clientserver"), &[]),
        [(0, 26)]
    );
    assert_eq!(
        errors(&level2, &certificate!("clientsmall"), &[]),
        [(0, 66)]
    );
    assert_eq!(
        errors(&trust(1, false), &certificate!("clientsmall"), &[]),
        []
    );
    // A forged signature.
    let mut forged = certificate!("client");
    let mut der = forged.der.to_vec();
    let last = der.len() - 1;
    der[last] ^= 1;
    forged = Certificate::parse(&der).expect("certificate");
    assert_eq!(errors(&level2, &forged, &[]), [(0, 7)]);
    // The first error which is not ignored ends it.
    let mut seen = 0;
    assert!(!chain::verify(
        &level2,
        &certificate!("clientother"),
        &[],
        NOW,
        &mut |_, code| {
            seen += 1;
            code == 20
        }
    ));
    assert_eq!(seen, 2);
}

#[test]
fn revocation_lists() {
    let listed = trust(2, true);
    let inter = [certificate!("inter")];
    assert_eq!(errors(&listed, &certificate!("client"), &[]), []);
    assert_eq!(errors(&listed, &certificate!("clientrev"), &[]), [(0, 23)]);
    assert_eq!(errors(&listed, &certificate!("clienti"), &inter), []);
    // No list of the unknown issuer.
    assert!(errors(&listed, &certificate!("clientother"), &[]).contains(&(0, 3)));
}

#[test]
fn any_bytes_parse_without_panic() {
    let der = blocks(include_bytes!("testdata/revoked.crl")).remove(0);
    let certificate = certificate!("client");
    let trust = trust(2, true);
    for length in 0..der.len() {
        let _ = Crl::parse(&der[..length]);
    }
    for at in 0..certificate.der.len() {
        let mut bytes = certificate.der.to_vec();
        bytes[at] ^= 0x41;
        if let Ok(changed) = Certificate::parse(&bytes) {
            chain::verify(&trust, &changed, &[], NOW, &mut |_, _| true);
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
                data: &data,
                context,
            }],
            names: &names,
            line: context,
            strict_sni: false,
            ignore_ca: 0,
            ignore_crt: 0,
            max_record: 1,
            security_level: 2,
            skip_self_issued_ca: false,
            sessions: Arc::new(Sessions::new(10, 0)),
            ticket_keys: Arc::new(TicketKeys::random().expect("keys")),
        }
    };
    assert!(Server::new(spec(None, true)).is_ok());
    assert_eq!(
        Server::new(spec(Some(b"AES128-SHA"), false)).err(),
        Some(BuildError::Selection)
    );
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
