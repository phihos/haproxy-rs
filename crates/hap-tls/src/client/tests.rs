use std::io::{self, Read, Write};
use std::sync::Arc;

use rustls::pki_types::PrivateKeyDer;
use rustls::server::ServerConfig;
use rustls::{ClientConnection, HandshakeKind, ServerConnection};

use super::{Client, ServerSpec, hostcheck, name_mismatch};
use crate::pem::Reader;
use crate::server::chain::{self, Purpose, Trust};
use crate::store::{CaFile, CaKind};
use crate::x509::Certificate;

/// The answers of the reference for servers with the cases of
/// `certificates.py --server` of the compare-tls-handshakes skill.
const CASES: &[u8] = include_bytes!("testdata/certificates/cases.txt");

fn blocks(data: &str) -> Vec<crate::pem::Block> {
    let mut reader = Reader::new(data.as_bytes());
    std::iter::from_fn(|| reader.next_block().ok()).collect()
}

fn certificates(part: &str) -> Vec<Certificate> {
    blocks(part)
        .iter()
        .map(|b| {
            let parse = if b.name == b"TRUSTED CERTIFICATE" {
                Certificate::parse_with_trust
            } else {
                Certificate::parse
            };
            parse(&b.data).expect("certificate")
        })
        .collect()
}

#[test]
fn servers_are_accepted_and_refused_as_by_the_reference() {
    let text = std::str::from_utf8(CASES).expect("text");
    let (now, text) = text.split_once('\n').expect("now");
    let now: i64 = now
        .strip_prefix("now ")
        .and_then(|n| n.parse().ok())
        .expect("time");
    let mut wrong = Vec::new();
    let mut count = 0;
    for case in text.strip_prefix("case ").expect("case").split("\ncase ") {
        let (title, rest) = case.split_once('\n').expect("title");
        let (title, answer) = title.rsplit_once(' ').expect("answer");
        let (name, rest) = rest.split_once('\n').expect("name");
        let name = name.strip_prefix("name ").expect("name");
        let (sent, rest) = rest
            .strip_prefix("sent\n")
            .and_then(|r| r.split_once("trusted\n"))
            .expect("sections");
        let (trusted, lists) = match rest.split_once("lists\n") {
            Some((trusted, lists)) => (trusted, Some(lists)),
            None => (rest, None),
        };
        let info = |der: &Certificate| chain::info(&der.der);
        let trust = Trust {
            certificates: certificates(trusted)
                .into_iter()
                .map(|c| crate::server::info(c).expect("anchor"))
                .collect(),
            revocation_lists: lists.map(|l| {
                blocks(l)
                    .iter()
                    .map(|b| crate::server::list(&b.data).expect("list"))
                    .collect()
            }),
            algorithms: rustls_graviola::default_provider()
                .signature_verification_algorithms
                .all,
            level: title
                .rsplit_once("level=")
                .map_or(2, |(_, level)| level.parse().expect("level")),
            purpose: Purpose::Server,
        };
        let sent = certificates(sent);
        let chain: Option<Vec<_>> = sent.iter().map(info).collect();
        let accepted = chain.is_some_and(|chain| {
            chain::verify(&trust, &chain[0], &chain[1..], now, &mut |_, _| false)
        }) && (name.is_empty() || hostcheck::is_for(&sent[0], name.as_bytes()));
        let ours = if accepted { "ACCEPTED" } else { "refused" };
        if ours != answer {
            wrong.push(format!("{title} {name}: {ours} not {answer}"));
        }
        count += 1;
    }
    assert!(count > 200);
    assert!(wrong.is_empty(), "{wrong:#?}");
}

const CA: &str = include_str!("testdata/ca.crt");
const SERVER: &str = include_str!("testdata/server.crt");
const KEY: &str = include_str!("testdata/server.key");

fn server() -> Arc<ServerConfig> {
    let chain = vec![blocks(SERVER).remove(0).data.into()];
    let key = PrivateKeyDer::try_from(blocks(KEY).remove(0).data).expect("key");
    let config = ServerConfig::builder_with_provider(Arc::new(rustls_graviola::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("certificate");
    Arc::new(config)
}

fn ca() -> CaFile {
    CaFile {
        kind: CaKind::Certificates,
        certificates: certificates(CA),
        revocation_lists: Vec::new(),
    }
}

fn client(ca: &CaFile, verify_host: Option<&[u8]>, verify: bool, tls13: bool) -> Client {
    Client::new(ServerSpec {
        tls12: !tls13,
        tls13,
        verify,
        verify_host,
        ca_file: Some(ca),
        security_level: 2,
        reuse: true,
        tickets: true,
        ..ServerSpec::default()
    })
    .expect("client")
}

/// Both ends of a connection in memory, and one message from the server so
/// that the client has seen its tickets.
fn handshake(
    server: &Arc<ServerConfig>,
    client: &Client,
    sni: Option<&[u8]>,
) -> Result<HandshakeKind, rustls::Error> {
    let connect = client.connect(sni);
    let mut near = ClientConnection::new(connect.config.clone(), connect.name.clone())?;
    let mut far = ServerConnection::new(server.clone())?;
    let pipe = |from: &mut dyn FnMut(&mut dyn Write) -> io::Result<usize>| {
        let mut bytes = Vec::new();
        while from(&mut bytes).expect("write") > 0 {}
        bytes
    };
    far.writer().write_all(b"x").expect("data");
    for _ in 0..4 {
        let bytes = pipe(&mut |out| near.write_tls(out));
        let mut rest = bytes.as_slice();
        while !rest.is_empty() {
            far.read_tls(&mut rest).expect("read");
            far.process_new_packets().expect("server");
        }
        let bytes = pipe(&mut |out| far.write_tls(out));
        let mut rest = bytes.as_slice();
        while !rest.is_empty() {
            near.read_tls(&mut rest).expect("read");
            if let Err(error) = near.process_new_packets() {
                connect.failed();
                return Err(error);
            }
        }
    }
    let mut byte = [0];
    near.reader().read_exact(&mut byte).expect("data");
    Ok(near.handshake_kind().expect("kind"))
}

#[test]
fn a_session_is_taken_up_only_for_the_name_it_was_made_with() {
    let ca = ca();
    for tls13 in [false, true] {
        let config = server();
        let client = client(&ca, None, true, tls13);
        let kind = |sni: &[u8]| handshake(&config, &client, Some(sni)).expect("handshake");
        assert_eq!(kind(b"a.example"), HandshakeKind::Full);
        assert_eq!(kind(b"a.example"), HandshakeKind::Resumed);
        assert_eq!(kind(b"b.w.example"), HandshakeKind::Full);
        // Only the last one is kept.
        assert_eq!(kind(b"a.example"), HandshakeKind::Full);
    }
}

#[test]
fn names_are_verified_before_anything_is_sent() {
    let ca = ca();
    let mismatch =
        |result: Result<HandshakeKind, rustls::Error>| result.err().and_then(|e| name_mismatch(&e));
    for tls13 in [false, true] {
        let config = server();
        let handshake = |client: &Client, sni: Option<&[u8]>| handshake(&config, client, sni);
        let plain = client(&ca, None, true, tls13);
        assert!(handshake(&plain, None).is_ok());
        assert!(handshake(&plain, Some(b"x.w.example")).is_ok());
        assert_eq!(mismatch(handshake(&plain, Some(b"b.example"))), Some(true));
        let named = client(&ca, Some(b"b.example"), true, tls13);
        assert_eq!(mismatch(handshake(&named, None)), Some(false));
        // What is sent counts, `verifyhost` only without it.
        assert!(handshake(&named, Some(b"a.example")).is_ok());
        assert_eq!(mismatch(handshake(&named, Some(b""))), Some(false));
        let unverified = client(&ca, Some(b"b.example"), false, tls13);
        assert!(handshake(&unverified, Some(b"c.example")).is_ok());
    }
}
