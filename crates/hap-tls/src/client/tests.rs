use std::io::{self, Read, Write};
use std::sync::Arc;

use rustls::pki_types::PrivateKeyDer;
use rustls::server::ServerConfig;
use rustls::{ClientConnection, HandshakeKind, ServerConnection};

use super::{Client, Handshake, Reason, ServerSpec, hostcheck, name_mismatch};
use crate::connection::ConnectionData;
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
                .map(|c| Arc::new(crate::server::info(c).expect("anchor")))
                .collect(),
            revocation_lists: lists.map(|l| {
                blocks(l)
                    .iter()
                    .map(|b| Arc::new(crate::server::list(&b.data).expect("list")))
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
        objects: Vec::new(),
        kind: CaKind::Certificates,
        certificates: certificates(CA),
        revocation_lists: Vec::new(),
        made: Default::default(),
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
        check: false,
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
    handshake_on(0, server, client, sni)
}

fn handshake_on(
    thread: usize,
    server: &Arc<ServerConfig>,
    client: &Client,
    sni: Option<&[u8]>,
) -> Result<HandshakeKind, rustls::Error> {
    let connect = client.connect(thread, sni);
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
fn a_thread_without_a_session_takes_that_of_the_first_one() {
    let ca = ca();
    for tls13 in [false, true] {
        let config = server();
        let client = client(&ca, None, true, tls13);
        let name = Some(b"a.example".as_slice());
        let kind = |thread| handshake_on(thread, &config, &client, name).expect("handshake");
        assert_eq!(kind(0), HandshakeKind::Full);
        assert_eq!(kind(1), HandshakeKind::Resumed);
        // rustls takes a session up again only with the verifier it was made
        // with, which the threads share.
        assert_eq!(kind(2), HandshakeKind::Resumed);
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

/// A handshake in memory, and what the fetches are told of it.
fn seen(server: &Arc<ServerConfig>, client: &Client) -> (ConnectionData, Option<Reason>) {
    let connect = client.connect(0, Some(b"a.example"));
    let near = ClientConnection::new(connect.config.clone(), connect.name.clone()).expect("client");
    let mut near = rustls::Connection::from(near);
    let mut far = ServerConnection::new(server.clone()).expect("server");
    far.writer().write_all(b"x").expect("data");
    let (mut sent, mut received) = (Vec::new(), Vec::new());
    let mut failed = None;
    for _ in 0..4 {
        let mut bytes = Vec::new();
        while near.write_tls(&mut bytes).expect("write") > 0 {}
        sent.extend_from_slice(&bytes);
        let mut rest = bytes.as_slice();
        while !rest.is_empty() {
            far.read_tls(&mut rest).expect("read");
            let _ = far.process_new_packets();
        }
        let mut bytes = Vec::new();
        while far.write_tls(&mut bytes).expect("write") > 0 {}
        received.extend_from_slice(&bytes);
        let mut rest = bytes.as_slice();
        while failed.is_none() && !rest.is_empty() {
            near.read_tls(&mut rest).expect("read");
            failed = near.process_new_packets().err();
        }
    }
    let reason = failed.as_ref().and_then(|e| Reason::of(e, &received, 2));
    let data = connect.data(Handshake {
        sent: &sent,
        received: &received,
        connection: failed.is_none().then_some(&*near),
        keys: None,
        keylog: false,
    });
    (data, reason)
}

#[test]
fn a_resumed_session_keeps_what_rustls_does_not() {
    let ca = ca();
    let config = server();
    let client = client(&ca, None, true, false);
    let (first, _) = seen(&config, &client);
    let (second, _) = seen(&config, &client);
    assert!(first.established && !first.resumed && second.resumed);
    assert_eq!(first.server_name.as_deref(), Some(&b"a.example"[..]));
    assert!(!first.session_id.is_empty() && first.group.is_some() && first.peer.is_some());
    assert_eq!(second.session_id, first.session_id);
    assert_eq!(second.group, first.group);
    // The chain is that of a handshake which sent one.
    assert!(!first.peer_chain.is_empty() && second.peer_chain.is_empty());
    assert!(second.peer.is_some());
}

#[test]
fn a_refused_certificate_leaves_what_was_agreed_before() {
    let ca = ca();
    let config = server();
    for tls13 in [false, true] {
        let client = client(&ca, Some(b"b.example"), true, tls13);
        // Without SNI the name is that of `verifyhost`.
        let connect = client.connect(0, None);
        assert!(connect.data(Handshake::default()).suite.is_none());
        let client = Client::new(ServerSpec {
            tls12: !tls13,
            tls13,
            verify: true,
            security_level: 2,
            ..ServerSpec::default()
        })
        .expect("client");
        let (data, reason) = seen(&config, &client);
        assert_eq!(reason, Some(Reason::VerifyFailed));
        assert!(!data.established && data.peer.is_none() && data.session_id.is_empty());
        assert_eq!(data.version, if tls13 { "TLSv1.3" } else { "TLSv1.2" });
        // TLS 1.3 has the suite with the ServerHello, 1.2 with the keys.
        assert_eq!(data.suite.is_some(), tls13);
        assert!(data.client_random.is_some() && data.server_random.is_some());
    }
}

#[test]
fn a_quic_client_offers_the_suite_of_initial_packets_without_taking_it() {
    let client = |ciphersuites: &'static [u8]| {
        Client::new(ServerSpec {
            tls13: true,
            quic: true,
            ciphersuites: Some(ciphersuites),
            ..ServerSpec::default()
        })
        .expect("client")
    };
    let aes128 = Some(rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
    let other = client(b"TLS_AES_256_GCM_SHA384").connect(0, None);
    assert_eq!(other.unwanted, aes128);
    let offered: Vec<_> = other
        .config
        .crypto_provider()
        .cipher_suites
        .iter()
        .collect();
    assert_eq!(offered.last().map(|s| s.suite()), aes128);
    assert_eq!(offered.len(), 2);
    let selected = client(b"TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256").connect(0, None);
    assert_eq!(selected.unwanted, None);
}

/// The groups a ClientHello has a key share for.
fn key_shares(curves: &[u8]) -> Vec<u16> {
    let client = Client::new(ServerSpec {
        tls13: true,
        groups: Some(curves),
        ..ServerSpec::default()
    })
    .expect("client");
    let connect = client.connect(0, None);
    let mut connection = ClientConnection::new(connect.config, connect.name).expect("connection");
    let mut hello = Vec::new();
    while connection.wants_write() {
        connection.write_tls(&mut hello).expect("write");
    }
    let two = |at: usize| usize::from(u16::from_be_bytes([hello[at], hello[at + 1]]));
    // Record and handshake headers, version, random, session ID, suites and
    // compression methods.
    let mut at = 5 + 4 + 2 + 32;
    at += 1 + usize::from(hello[at]);
    at += 2 + two(at);
    at += 1 + usize::from(hello[at]) + 2;
    // key_share
    while two(at) != 51 {
        at += 4 + two(at + 2);
    }
    let end = at + 6 + two(at + 4);
    let mut at = at + 6;
    let mut groups = Vec::new();
    while at < end {
        groups.push(two(at) as u16);
        at += 4 + two(at + 2);
    }
    groups
}

#[test]
fn a_key_share_is_sent_for_each_marked_group_or_the_first() {
    let (mlkem, x25519, p256, p384) = (4588, 29, 23, 24);
    assert_eq!(key_shares(b"X25519:P-256"), [x25519]);
    assert_eq!(key_shares(b"P-256:X25519"), [p256]);
    assert_eq!(key_shares(b"*X25519:*P-256"), [x25519, p256]);
    assert_eq!(key_shares(b"X25519:*P-384"), [p384]);
    assert_eq!(key_shares(b"DEFAULT"), [mlkem, x25519]);
    assert_eq!(key_shares(b"default"), [mlkem, x25519]);
    assert_eq!(key_shares(b"?X25519:?P-256 / ?P-384"), [x25519]);
}

/// With the system's authorities, what each server kept of them was 500 kB.
#[test]
fn servers_share_what_a_ca_file_holds() {
    let ca = ca();
    let trusted = |client: Client| client.trust.expect("verify required").certificates.clone();
    let first = trusted(client(&ca, None, true, true));
    let second = trusted(client(&ca, Some(b"a.test"), true, true));
    assert!(!first.is_empty() && Arc::ptr_eq(&first, &second));
}

/// rustls would keep room for 256 sessions in each server's configuration,
/// which no connection is made with as it is.
#[test]
fn no_session_cache_beside_the_one_of_each_thread() {
    let kept = client(&ca(), None, true, true).base.resumption.clone();
    let kept = format!("{kept:?}");
    assert!(kept.contains("NoClientSessionStorage"), "{kept}");
}
