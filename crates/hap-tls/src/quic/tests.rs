use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::cipher::{AeadKey, Iv};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::quic::{Algorithm, ClientConnection, Connection, ServerConnection, Space};
use rustls::{ClientConfig, DigitallySignedStruct, KeyLog, ServerConfig, SignatureScheme};

use super::protection::Protection;
use super::*;

const DCID: &[u8] = &[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The vectors of appendix A of RFC 9001 and RFC 9369.
fn vector(name: &str) -> Vec<u8> {
    include_str!("testdata/rfc.txt")
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(" = "))
        .map(hex)
        .unwrap()
}

/// Protects `header` and `payload` as one packet whose number ends the header.
fn protect(keys: &DirectionalKeys, header: &[u8], pn: u64, payload: &[u8]) -> Vec<u8> {
    let number_length = usize::from(header[0] & 3) + 1;
    let offset = header.len() - number_length;
    let mut packet = [header, payload].concat();
    let (head, body) = packet.split_at_mut(header.len());
    let tag = keys.packet.encrypt_in_place(pn, head, body).unwrap();
    packet.extend_from_slice(tag.as_ref());
    let sample = packet[offset + 4..offset + 20].to_vec();
    let (first, rest) = packet.split_first_mut().unwrap();
    keys.header
        .encrypt_in_place(&sample, first, &mut rest[offset - 1..][..number_length])
        .unwrap();
    packet
}

/// Removes both protections; the packet number is at `offset`.
fn unprotect(keys: &DirectionalKeys, packet: &[u8], offset: usize, pn: u64) -> Vec<u8> {
    let mut packet = packet.to_vec();
    let sample = packet[offset + 4..offset + 20].to_vec();
    let (first, rest) = packet.split_first_mut().unwrap();
    keys.header
        .decrypt_in_place(&sample, first, &mut rest[offset - 1..][..4])
        .unwrap();
    let length = offset + usize::from(packet[0] & 3) + 1;
    let (header, body) = packet.split_at_mut(length);
    let text = keys.packet.decrypt_in_place(pn, header, body).unwrap();
    [header, text].concat()
}

#[test]
fn initial_packets_of_the_rfcs() {
    for (name, version) in [("v1", Version::V1), ("v2", Version::V2)] {
        let client = initial_keys(version, DCID, Side::Client);
        let server = initial_keys(version, DCID, Side::Server);
        let mut payload = vector(&format!("{name}.client.payload"));
        payload.resize(1162, 0);
        let header = vector(&format!("{name}.client.header"));
        let packet = vector(&format!("{name}.client.packet"));
        assert_eq!(protect(&client.local, &header, 2, &payload), packet);
        assert_eq!(
            unprotect(&server.remote, &packet, header.len() - 4, 2),
            [header, payload].concat()
        );

        let payload = vector(&format!("{name}.server.payload"));
        let header = vector(&format!("{name}.server.header"));
        let packet = vector(&format!("{name}.server.packet"));
        assert_eq!(protect(&server.local, &header, 1, &payload), packet);
        assert_eq!(
            unprotect(&client.remote, &packet, header.len() - 2, 1),
            [header, payload].concat()
        );
    }
}

#[test]
fn retry_packets_of_the_rfcs() {
    for (name, version) in [("v1", Version::V1), ("v2", Version::V2)] {
        let mut packet = vector(&format!("{name}.retry"));
        let (retry, tag) = packet.split_at(packet.len() - 16);
        assert_eq!(retry_tag(version, DCID, retry).unwrap()[..], *tag);
        assert!(retry_tag_is_valid(version, DCID, &packet));
        assert!(!retry_tag_is_valid(version, &DCID[1..], &packet));
        assert!(!retry_tag_is_valid(version, DCID, &packet[..15]));
        *packet.last_mut().unwrap() ^= 1;
        assert!(!retry_tag_is_valid(version, DCID, &packet));
    }
    assert_eq!(retry_tag(Version::V1, &[0; 256], b""), None);
}

fn array<const N: usize>(text: &str) -> [u8; N] {
    hex(text).try_into().unwrap()
}

#[test]
fn chacha20_short_packets_of_the_rfcs() {
    for (name, key, iv, header_key) in [
        (
            "v1",
            "c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8",
            "e0459b3474bdd0e44a41c144",
            "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4",
        ),
        (
            "v2",
            "3bfcddd72bcf02541d7fa0dd1f5f9eeea817e09a6963a0e6c7df0f9a1bab90f2",
            "a6b5bc6ab7dafce30ffff5dd",
            "d659760d2ba434a226fd37b35c69e2da8211d10c4f12538787d65645d5d1b8e2",
        ),
    ] {
        let algorithm = Protection::ChaCha20Poly1305;
        let keys = DirectionalKeys {
            packet: algorithm.packet_key(AeadKey::from(array(key)), Iv::new(array(iv))),
            header: algorithm.header_protection_key(AeadKey::from(array(header_key))),
        };
        let packet = vector(&format!("{name}.short.packet"));
        let header = hex("4200bff4");
        assert_eq!(protect(&keys, &header, 654_360_564, &[1]), packet);
        assert_eq!(
            unprotect(&keys, &packet, 1, 654_360_564),
            [header, vec![1]].concat()
        );
    }
}

/// A sample may name the last block of the counter.
#[test]
fn chacha20_header_protection_has_every_counter() {
    let key = Protection::ChaCha20Poly1305.header_protection_key(AeadKey::from([7; 32]));
    let mut sample = [0xff; 16];
    let (mut first, mut number) = (0x43, [1, 2, 3, 4]);
    key.encrypt_in_place(&sample, &mut first, &mut number)
        .unwrap();
    assert_ne!(number, [1, 2, 3, 4]);
    key.decrypt_in_place(&sample, &mut first, &mut number)
        .unwrap();
    assert_eq!((first, number), (0x43, [1, 2, 3, 4]));
    // Nothing changes on a sample or number of the wrong length.
    assert!(
        key.encrypt_in_place(&sample[1..], &mut first, &mut number)
            .is_err()
    );
    let mut long = [0; 5];
    assert!(
        key.encrypt_in_place(&sample, &mut first, &mut long)
            .is_err()
    );
    assert_eq!((first, number, long), (0x43, [1, 2, 3, 4], [0; 5]));
    // A number shorter than the mask is protected as far as it goes.
    sample[15] = 0;
    let mut short = [9];
    let mut first = 0x40;
    key.encrypt_in_place(&sample, &mut first, &mut short)
        .unwrap();
    key.decrypt_in_place(&sample, &mut first, &mut short)
        .unwrap();
    assert_eq!((first, short), (0x40, [9]));
}

#[test]
fn a_packet_number_is_sealed_once() {
    let keys = initial_keys(Version::V1, DCID, Side::Server).local;
    let seal = |pn| {
        keys.packet
            .encrypt_in_place(pn, b"header", &mut [0; 4])
            .is_ok()
    };
    assert!(seal(0));
    assert!(!seal(0));
    assert!(seal(7));
    assert!(!seal(7));
    assert!(!seal(3));
    assert!(seal(8));
    assert!(!seal(1 << 62));
    assert!(seal((1 << 62) - 1));
    assert!(!seal((1 << 62) - 1));
}

#[test]
fn damaged_packets_do_not_open() {
    let client = initial_keys(Version::V1, DCID, Side::Client).local;
    let server = initial_keys(Version::V1, DCID, Side::Server).remote;
    let mut sealed = b"payload".to_vec();
    let tag = client
        .packet
        .encrypt_in_place(3, b"header", &mut sealed)
        .unwrap();
    sealed.extend_from_slice(tag.as_ref());
    let open = |pn, header: &[u8], packet: &[u8]| {
        server
            .packet
            .decrypt_in_place(pn, header, &mut packet.to_vec())
            .map(<[u8]>::to_vec)
    };
    assert_eq!(open(3, b"header", &sealed).unwrap(), b"payload");
    assert!(open(4, b"header", &sealed).is_err());
    assert!(open(3, b"headeR", &sealed).is_err());
    for length in 0..sealed.len() {
        assert!(open(3, b"header", &sealed[..length]).is_err());
    }
    for at in 0..sealed.len() {
        let mut damaged = sealed.clone();
        damaged[at] ^= 0x80;
        assert!(open(3, b"header", &damaged).is_err());
    }
}

#[test]
fn versions_of_the_wire() {
    assert!(matches!(version(1), Some(Version::V1)));
    assert!(matches!(version(0x6b33_43cf), Some(Version::V2)));
    assert!(matches!(version(0xff00_001d), Some(Version::V1Draft)));
    assert!(version(0).is_none() && version(0xff00_001c).is_none());
}

/// RFC 5869 case 1, which C's unit test `quic_hkdf` has too.
#[test]
fn hkdf() {
    let salt: Vec<u8> = (0..13).collect();
    let info: Vec<u8> = (0xf0..0xfa).collect();
    let mut out = [0; 42];
    assert!(hkdf_sha256(&[0x0b; 22], &salt, &info, &mut out));
    assert_eq!(
        out[..],
        hex(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
             34007208d5b887185865"
        )
    );
    assert!(!hkdf_sha256(b"s", &salt, &info, &mut [0; 8161]));
}

#[derive(Debug)]
struct Trusting;

impl ServerCertVerifier for Trusting {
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
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls_graviola::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug, Default)]
struct Secrecy(Mutex<HashMap<String, usize>>);

impl KeyLog for Secrecy {
    fn log(&self, label: &str, _: &[u8], _: &[u8]) {
        *self.0.lock().unwrap().entry(label.into()).or_default() += 1;
    }
}

fn configs(suite: rustls::CipherSuite) -> (Arc<ClientConfig>, Arc<ServerConfig>, Arc<Secrecy>) {
    let base = rustls_graviola::default_provider();
    // AES-128 is needed for the Initial keys; it comes last.
    let mut selected: Vec<_> = base
        .cipher_suites
        .iter()
        .filter(|s| s.suite() == suite)
        .copied()
        .collect();
    if suite != CipherSuite::TLS13_AES_128_GCM_SHA256 {
        selected.extend(
            base.cipher_suites
                .iter()
                .filter(|s| s.suite() == CipherSuite::TLS13_AES_128_GCM_SHA256),
        );
    }
    let mut provider = base.clone();
    provider.cipher_suites = suites(&selected);
    let provider = Arc::new(provider);

    let certificate =
        CertificateDer::from_pem_slice(include_bytes!("../server/testdata/server.crt")).unwrap();
    let key =
        PrivateKeyDer::from_pem_slice(include_bytes!("../server/testdata/server.key")).unwrap();
    let mut server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap();
    server.max_early_data_size = u32::MAX;
    let secrecy = Arc::new(Secrecy::default());
    server.key_log = secrecy.clone();
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Trusting))
        .with_no_client_auth();
    client.enable_early_data = true;
    (Arc::new(client), Arc::new(server), secrecy)
}

/// One end of a handshake over byte buffers.
struct End {
    tls: Connection,
    /// The packet number space its CRYPTO data goes to.
    space: Space,
    handshake: Option<Keys>,
    one_rtt: Option<OneRtt>,
}

impl End {
    fn new(tls: Connection) -> Self {
        Self {
            tls,
            space: Space::Initial,
            handshake: None,
            one_rtt: None,
        }
    }

    /// Hands what this end has to say to `peer`.
    fn flight(&mut self, peer: &mut End) {
        loop {
            let mut data = Vec::new();
            let change = self.tls.write_hs(&mut data);
            if !data.is_empty() {
                peer.tls.read_hs_in_space(&data, self.space).unwrap();
            }
            match change {
                Some(KeyChange::Handshake { keys }) => {
                    self.handshake = Some(keys);
                    self.space = Space::Handshake;
                }
                Some(KeyChange::OneRtt { keys, next }) => {
                    self.one_rtt = Some(OneRtt::new(keys, next));
                    self.space = Space::ApplicationData;
                }
                None if data.is_empty() => break,
                None => {}
            }
        }
    }
}

/// A client and a server after their handshake, and the 0-RTT keys each had
/// after the first flight.
fn handshake(
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    version: Version,
) -> (End, End, [Option<DirectionalKeys>; 2]) {
    let name = ServerName::try_from("localhost").unwrap();
    let mut client = End::new(Connection::Client(
        ClientConnection::new(client, version, name, b"client parameters".to_vec()).unwrap(),
    ));
    let mut server = End::new(Connection::Server(
        ServerConnection::new(server, version, b"server parameters".to_vec()).unwrap(),
    ));
    client.flight(&mut server);
    let early = [client.tls.zero_rtt_keys(), server.tls.zero_rtt_keys()];
    for _ in 0..4 {
        server.flight(&mut client);
        client.flight(&mut server);
    }
    assert!(!client.tls.is_handshaking() && !server.tls.is_handshaking());
    assert_eq!(
        client.tls.quic_transport_parameters(),
        Some(&b"server parameters"[..])
    );
    (client, server, early)
}

/// Sends a 1-RTT packet from `from` and opens it at `to`.
fn send(
    from: &mut OneRtt,
    to: &mut OneRtt,
    pn: u64,
    largest: Option<u64>,
) -> Result<(), OpenError> {
    let (phase, mut packet) = seal(from, pn);
    let text = to.open(phase, pn, largest, b"short", &mut packet)?;
    assert_eq!(text, b"data");
    Ok(())
}

fn seal(from: &mut OneRtt, pn: u64) -> (bool, Vec<u8>) {
    let mut packet = b"data".to_vec();
    let tag = from.seal(pn, b"short", &mut packet).unwrap();
    packet.extend_from_slice(tag.as_ref());
    (from.phase(), packet)
}

#[test]
fn handshakes_give_keys_for_every_suite_and_version() {
    for suite in [
        CipherSuite::TLS13_AES_128_GCM_SHA256,
        CipherSuite::TLS13_AES_256_GCM_SHA384,
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    ] {
        for version in [Version::V1, Version::V2, Version::V1Draft] {
            let (client_config, server_config, secrecy) = configs(suite);
            let (mut client, mut server, early) =
                handshake(client_config.clone(), server_config.clone(), version);
            assert!(early.iter().all(Option::is_none));
            assert_eq!(server.tls.negotiated_cipher_suite().unwrap().suite(), suite);
            // Handshake keys of the two ends match, header protection too.
            let ours = client.handshake.take().unwrap();
            let theirs = server.handshake.take().unwrap();
            let header = hex("e1000000010000001601");
            let packet = protect(&ours.local, &header, 1, b"crypto frame");
            assert_eq!(
                unprotect(&theirs.remote, &packet, header.len() - 2, 1)[header.len()..],
                *b"crypto frame"
            );
            let client = client.one_rtt.as_mut().unwrap();
            let server = server.one_rtt.as_mut().unwrap();
            send(client, server, 0, None).unwrap();
            send(server, client, 0, None).unwrap();
            let mut packet_number = [3];
            let mut first = 0x40;
            client
                .header_local()
                .encrypt_in_place(&[5; 16], &mut first, &mut packet_number)
                .unwrap();
            server
                .header_remote()
                .decrypt_in_place(&[5; 16], &mut first, &mut packet_number)
                .unwrap();
            assert_eq!((first, packet_number), (0x40, [3]));
            let logged = secrecy.0.lock().unwrap();
            for label in [
                "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
                "SERVER_HANDSHAKE_TRAFFIC_SECRET",
                "CLIENT_TRAFFIC_SECRET_0",
                "SERVER_TRAFFIC_SECRET_0",
                "EXPORTER_SECRET",
            ] {
                assert_eq!(logged.get(label), Some(&1), "{label}");
            }
        }
    }
}

#[test]
fn a_resumed_handshake_gives_0rtt_keys() {
    let (client, server, secrecy) = configs(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    handshake(client.clone(), server.clone(), Version::V1);
    let (_, _, [ours, theirs]) = handshake(client, server, Version::V1);
    let (ours, theirs) = (ours.unwrap(), theirs.unwrap());
    let header = hex("d1000000010000001601");
    let packet = protect(&ours, &header, 0, b"early request");
    assert_eq!(
        unprotect(&theirs, &packet, header.len() - 2, 0)[header.len()..],
        *b"early request"
    );
    assert!(
        secrecy
            .0
            .lock()
            .unwrap()
            .contains_key("CLIENT_EARLY_TRAFFIC_SECRET")
    );
}

#[test]
fn without_aes_128_there_is_no_connection() {
    let base = rustls_graviola::default_provider();
    let mut provider = base.clone();
    provider.cipher_suites = suites(&base.cipher_suites[1..]);
    // The TLS 1.2 suites are gone too.
    assert_eq!(provider.cipher_suites.len(), 2);
    let client = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Trusting))
        .with_no_client_auth();
    let name = ServerName::try_from("localhost").unwrap();
    assert!(ClientConnection::new(Arc::new(client), Version::V1, name, Vec::new()).is_err());
}

fn pair() -> (OneRtt, OneRtt) {
    let (client, server, _) = configs(CipherSuite::TLS13_AES_256_GCM_SHA384);
    let (client, server, _) = handshake(client, server, Version::V2);
    (client.one_rtt.unwrap(), server.one_rtt.unwrap())
}

const LIMIT: u64 = 1 << 23;
const UPDATE_AT: u64 = LIMIT - (LIMIT >> 3);

#[test]
fn a_key_update_of_ours_is_followed_and_answered() {
    let (mut client, mut server) = pair();
    send(&mut server, &mut client, 0, None).unwrap();
    let (late_phase, mut late) = seal(&mut client, 0);

    // Not yet due, not confirmed, nothing acknowledged: no update.
    server.set_sealed(UPDATE_AT - 1);
    server.check_limit(true, Some(0)).unwrap();
    server.set_sealed(UPDATE_AT);
    server.check_limit(false, Some(0)).unwrap();
    server.check_limit(true, None).unwrap();
    assert!(!server.phase());
    server.check_limit(true, Some(0)).unwrap();
    assert!(server.phase());

    // A packet of the old phase which comes late still opens.
    server
        .open(late_phase, 0, None, b"short", &mut late)
        .unwrap();
    // No second update before the peer has answered.
    send(&mut server, &mut client, 1, Some(0)).unwrap();
    assert!(client.phase());
    server.set_sealed(UPDATE_AT);
    server.check_limit(true, Some(9)).unwrap();
    assert!(server.phase());
    send(&mut client, &mut server, 1, Some(0)).unwrap();
    // Nor before a packet of this phase (from number 1 on) is acknowledged.
    server.set_sealed(UPDATE_AT);
    server.check_limit(true, Some(0)).unwrap();
    assert!(server.phase());
    server.check_limit(true, Some(1)).unwrap();
    assert!(!server.phase());
    send(&mut server, &mut client, 2, Some(1)).unwrap();
    send(&mut client, &mut server, 2, Some(1)).unwrap();
}

#[test]
fn a_key_update_of_the_peer_is_followed() {
    let (mut client, mut server) = pair();
    send(&mut client, &mut server, 0, None).unwrap();
    let (phase_of_1, mut one) = seal(&mut client, 1);
    for (round, pn) in [(1u64, 10), (2, 20), (3, 30)] {
        // Each end needs a packet of the current phase acknowledged.
        client.set_sealed(UPDATE_AT);
        client.check_limit(true, Some(pn)).unwrap();
        assert_eq!(client.phase(), round % 2 == 1);
        send(&mut client, &mut server, pn, Some(pn - 10)).unwrap();
        assert_eq!(server.phase(), client.phase());
        send(&mut server, &mut client, pn, Some(pn - 10)).unwrap();
        if round == 1 {
            // Reordered, from before the update: the previous keys.
            server
                .open(phase_of_1, 1, Some(10), b"short", &mut one)
                .unwrap();
        }
    }
}

/// ChaCha20-Poly1305 has no confidentiality limit, so only a peer updates it.
#[test]
fn an_update_of_a_chacha20_peer_is_followed() {
    let (client, server, _) = configs(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    let (client, server, _) = handshake(client, server, Version::V1);
    let (mut client, mut server) = (client.one_rtt.unwrap(), server.one_rtt.unwrap());
    send(&mut client, &mut server, 0, None).unwrap();
    client.set_sealed(u64::MAX - 1);
    client.check_limit(true, Some(0)).unwrap();
    assert!(!client.phase() && client.may_seal(false));
    client.set_sealed(0);
    for pn in 1..4 {
        client.force_update();
        send(&mut client, &mut server, pn, Some(pn - 1)).unwrap();
        send(&mut server, &mut client, pn, Some(pn - 1)).unwrap();
        assert_eq!(server.phase(), pn % 2 == 1);
    }
}

#[test]
fn packets_that_fail_move_no_keys() {
    let (mut client, mut server) = pair();
    send(&mut client, &mut server, 0, None).unwrap();
    // A flipped phase bit from an attacker: tried once, nothing moves.
    let (phase, packet) = seal(&mut client, 1);
    assert_eq!(
        server.open(!phase, 1, Some(0), b"short", &mut packet.clone()),
        Err(OpenError::Unauthenticated)
    );
    assert!(!server.phase());
    assert_eq!(
        server.open(phase, 1, Some(0), b"short", &mut packet.clone()),
        Ok(&b"data"[..])
    );
    assert_eq!(server.integrity_limit(), 1 << 52);
}

#[test]
fn the_limit_keeps_one_packet_for_the_close() {
    let (mut client, _) = pair();
    client.set_sealed(LIMIT - 2);
    assert!(client.may_seal(false) && client.may_seal(true));
    client.check_limit(false, None).unwrap();
    client.set_sealed(LIMIT - 1);
    assert!(!client.may_seal(false) && client.may_seal(true));
    assert_eq!(client.check_limit(true, Some(0)), Err(LimitReached));
    client.set_sealed(LIMIT);
    assert!(!client.may_seal(true));
}

fn printed(data: &[u8]) -> String {
    if data.is_empty() {
        return "-".into();
    }
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn read(field: &str) -> Vec<u8> {
    if field == "-" { Vec::new() } else { hex(field) }
}

/// The answer to one case of `testdata/record.py`.
fn answer(case: &str) -> String {
    let versions = [Version::V1Draft, Version::V1, Version::V2];
    let number = |text: &str| text.parse::<u64>().unwrap();
    match case.split(' ').collect::<Vec<_>>()[..] {
        ["p", version, suite, server, dcid, pn, aad, payload, sample] => {
            let version = versions[number(version) as usize];
            let (suite, algorithm) = [
                (&SUITES[0], &Protection::Aes128Gcm),
                (&SUITES[1], &Protection::Aes256Gcm),
                (&SUITES[2], &Protection::ChaCha20Poly1305),
            ][number(suite) as usize];
            let side = if server == "1" {
                Side::Server
            } else {
                Side::Client
            };
            let dcid = read(dcid);
            let ours = Keys::initial(version, suite, algorithm, &dcid, side).local;
            let other = if server == "1" {
                Side::Client
            } else {
                Side::Server
            };
            let peer = Keys::initial(version, suite, algorithm, &dcid, other).remote;
            let (pn, aad, plain) = (number(pn), read(aad), read(payload));
            let mut sealed = plain.clone();
            let tag = ours.packet.encrypt_in_place(pn, &aad, &mut sealed).unwrap();
            sealed.extend_from_slice(tag.as_ref());
            let text = printed(&sealed);
            let opened = peer.packet.decrypt_in_place(pn, &aad, &mut sealed).unwrap();
            assert_eq!(opened, plain);
            let (mut first, mut bytes) = (0x43, [1, 2, 3, 4]);
            ours.header
                .encrypt_in_place(&read(sample), &mut first, &mut bytes)
                .unwrap();
            format!("{text} {}{}", printed(&[first]), printed(&bytes))
        }
        ["r", version, odcid, packet] => {
            let version = versions[number(version) as usize];
            printed(&retry_tag(version, &read(odcid), &read(packet)).unwrap())
        }
        ["h", secret, salt, label, length] => {
            let mut out = vec![0; number(length) as usize];
            assert!(hkdf_sha256(
                &read(secret),
                &read(salt),
                &read(label),
                &mut out
            ));
            printed(&out)
        }
        _ => panic!("unknown case {case}"),
    }
}

/// What the functions of `quic_tls.c` gave for random input.
#[test]
fn c_functions() {
    let other = std::env::var_os("QUIC_C_CASES").map(|path| std::fs::read_to_string(path).unwrap());
    let cases = other
        .as_deref()
        .unwrap_or(include_str!("testdata/c_results.txt"));
    for line in cases.lines() {
        let (case, expected) = line.split_once(" => ").unwrap();
        assert_eq!(answer(case), expected, "{case}");
    }
}
