//! The Finished messages of a handshake, which rustls does not give out: of
//! TLS 1.3 they are decrypted from the transcript with the handshake traffic
//! secrets, of TLS 1.2 they are computed again from the messages before the
//! `ChangeCipherSpec` and the master secret.
//! C: `SSL_get_finished()`, `SSL_get_peer_finished()`

use crate::crypto::ccm;
use graviola::aead::{AesGcm, ChaCha20Poly1305};
use graviola::hashing::hmac::Hmac;
use graviola::hashing::{Hash, HashContext, Sha256, Sha384};

const CHANGE_CIPHER_SPEC: u8 = 20;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;

const NEW_SESSION_TICKET: u8 = 4;
const FINISHED: u8 = 20;

/// What a handshake left behind.
pub struct Handshake<'a> {
    /// The records of the client and of the server, as far as the handshake
    /// went.
    pub from_client: &'a [u8],
    pub from_server: &'a [u8],
    /// The suite by its number.
    pub suite: u16,
    pub resumed: bool,
}

/// The content of each record with its header.
fn records(mut stream: &[u8]) -> impl Iterator<Item = (&[u8; 5], &[u8])> {
    std::iter::from_fn(move || {
        let (header, rest) = stream.split_first_chunk::<5>()?;
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let (content, rest) = rest.split_at_checked(length)?;
        stream = rest;
        Some((header, content))
    })
}

/// Handshake messages, whole ones, with their headers.
fn messages(mut bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let length = bytes.get(1..4)?.iter();
        let length = length.fold(0, |n, &b| n << 8 | usize::from(b));
        let (message, rest) = bytes.split_at_checked(4 + length)?;
        bytes = rest;
        Some(message)
    })
}

/// The handshake messages which were sent in the clear.
fn in_the_clear(stream: &[u8]) -> Vec<u8> {
    records(stream)
        .take_while(|(header, _)| header[0] != CHANGE_CIPHER_SPEC)
        .filter(|(header, _)| header[0] == HANDSHAKE)
        .flat_map(|(_, content)| content.iter().copied())
        .collect()
}

fn hmac<H: Hash>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut hmac = Hmac::<H>::new(key);
    for part in parts {
        hmac.update(part);
    }
    hmac.finish().as_ref().to_vec()
}

/// The `verify_data` of TLS 1.2 over `messages`:
/// `PRF(master, label, Hash(messages))[..12]`.
fn verify_data<H: Hash>(master: &[u8], label: &[u8], messages: &[&[u8]]) -> Vec<u8> {
    let mut hash = H::new();
    for message in messages {
        hash.update(message);
    }
    let digest = hash.finish();
    let seed = [label, digest.as_ref()].concat();
    let first = hmac::<H>(master, &[&seed]);
    let mut output = hmac::<H>(master, &[&first, &seed]);
    output.truncate(12);
    output
}

fn tls12<H: Hash>(handshake: &Handshake, master: &[u8], of_server: bool) -> Option<Vec<u8>> {
    let client = in_the_clear(handshake.from_client);
    let server = in_the_clear(handshake.from_server);
    let mut client = messages(&client);
    let hello = client.next()?;
    let client: Vec<u8> = client.flatten().copied().collect();
    let (mut flight, mut ticket) = (Vec::new(), Vec::new());
    for message in messages(&server) {
        if message.first() == Some(&NEW_SESSION_TICKET) {
            ticket.extend_from_slice(message);
        } else {
            flight.extend_from_slice(message);
        }
    }
    let finished = |data: &[u8]| [&[FINISHED, 0, 0, 12], data].concat();
    let data = if handshake.resumed {
        let first: [&[u8]; 3] = [hello, &flight, &ticket];
        let server = verify_data::<H>(master, b"server finished", &first);
        if of_server {
            server
        } else {
            let all: [&[u8]; 4] = [hello, &flight, &ticket, &finished(&server)];
            verify_data::<H>(master, b"client finished", &all)
        }
    } else {
        let first: [&[u8]; 3] = [hello, &flight, &client];
        let own = verify_data::<H>(master, b"client finished", &first);
        if of_server {
            let all: [&[u8]; 5] = [hello, &flight, &client, &finished(&own), &ticket];
            verify_data::<H>(master, b"server finished", &all)
        } else {
            own
        }
    };
    Some(data)
}

/// `HKDF-Expand-Label()` without a context, for no more than one block.
fn expand<H: Hash>(secret: &[u8], label: &[u8], length: usize) -> Vec<u8> {
    let full = [b"tls13 ", label].concat();
    let info = [
        &(length as u16).to_be_bytes()[..],
        &[full.len() as u8],
        &full,
        &[0],
        &[1],
    ]
    .concat();
    let mut out = hmac::<H>(secret, &[&info]);
    out.truncate(length);
    out
}

enum Key {
    Ccm(Vec<u8>),
    Aes(Box<AesGcm>),
    ChaCha(ChaCha20Poly1305),
}

/// The Finished among the records which `secret` opens. Those of another
/// key, such as early data, are passed over.
fn tls13<H: Hash>(stream: &[u8], secret: &[u8], suite: u16) -> Option<Vec<u8>> {
    let size = if matches!(suite, 0x1301 | 0x1304 | 0x1305) {
        16
    } else {
        32
    };
    let key = expand::<H>(secret, b"key", size);
    let tag_size = if suite == 0x1305 { 8 } else { 16 };
    let key = if matches!(suite, 0x1304 | 0x1305) {
        Key::Ccm(key)
    } else if suite == 0x1303 {
        Key::ChaCha(ChaCha20Poly1305::new(key.try_into().ok()?))
    } else {
        Key::Aes(Box::new(AesGcm::new(&key)))
    };
    let iv: [u8; 12] = expand::<H>(secret, b"iv", 12).try_into().ok()?;
    let mut sequence = 0_u64;
    let mut plain = Vec::new();
    for (header, content) in records(stream) {
        let Some(split) = content.len().checked_sub(tag_size) else {
            continue;
        };
        let (body, tag) = content.split_at(split);
        if header[0] != APPLICATION_DATA {
            continue;
        }
        let mut nonce = iv;
        for (byte, number) in nonce.iter_mut().skip(4).zip(sequence.to_be_bytes()) {
            *byte ^= number;
        }
        let mut body = body.to_vec();
        let opened = match &key {
            Key::Aes(key) => <[u8; 16]>::try_from(tag)
                .is_ok_and(|tag| key.decrypt(&nonce, header, &mut body, &tag).is_ok()),
            Key::ChaCha(key) => <[u8; 16]>::try_from(tag)
                .is_ok_and(|tag| key.decrypt(&nonce, header, &mut body, &tag).is_ok()),
            Key::Ccm(key) => ccm::open_tls13(key, nonce, header, &mut body, tag),
        };
        if !opened {
            continue;
        }
        sequence += 1;
        // Zeros pad it after the type.
        let end = body.iter().rposition(|&b| b != 0).unwrap_or_default();
        if body.get(end) != Some(&HANDSHAKE) {
            continue;
        }
        plain.extend_from_slice(&body[..end]);
        let found = messages(&plain).find(|m| m.first() == Some(&FINISHED));
        if let Some(found) = found {
            return found.get(4..).map(<[u8]>::to_vec);
        }
    }
    None
}

/// The secrets the Finished messages are had with.
pub enum Secret<'a> {
    Tls12 {
        master: &'a [u8],
    },
    /// Those of the handshake traffic.
    Tls13 {
        client: &'a [u8],
        server: &'a [u8],
    },
}

/// The `verify_data` of the server's Finished, or else of the client's.
pub fn finished(handshake: &Handshake, secret: &Secret, of_server: bool) -> Option<Vec<u8>> {
    match *secret {
        Secret::Tls12 { master } => {
            if matches!(handshake.suite, 0x009d | 0x009f | 0xc02c | 0xc030) {
                tls12::<Sha384>(handshake, master, of_server)
            } else {
                tls12::<Sha256>(handshake, master, of_server)
            }
        }
        Secret::Tls13 { client, server } => {
            let (stream, secret) = if of_server {
                (handshake.from_server, server)
            } else {
                (handshake.from_client, client)
            };
            if handshake.suite == 0x1302 {
                tls13::<Sha384>(stream, secret, handshake.suite)
            } else {
                tls13::<Sha256>(stream, secret, handshake.suite)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(hex: &str) -> Vec<u8> {
        (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    /// Handshakes of `openssl s_client` with `openssl s_server`, their
    /// secrets from the key log and the Finished messages `-msg` showed.
    #[test]
    fn the_finished_messages_are_those_of_openssl() {
        let text = include_str!("testdata/finished.txt");
        let mut cases = 0;
        for case in text.split("case ").filter(|c| !c.is_empty()) {
            let mut lines = case.lines().map(|l| l.split(' ').collect::<Vec<_>>());
            let mut next = || lines.next().expect("line");
            let title = next();
            let secrets = next();
            let (client, server) = (bytes(next()[1]), bytes(next()[1]));
            let expected = next();
            let handshake = Handshake {
                from_client: &client,
                from_server: &server,
                suite: u16::from_str_radix(title[0], 16).expect("suite"),
                resumed: title[1] == "1",
            };
            let keys: Vec<Vec<u8>> = secrets[1..].iter().map(|s| bytes(s)).collect();
            let secret = if secrets[0] == "master" {
                Secret::Tls12 { master: &keys[0] }
            } else {
                Secret::Tls13 {
                    client: &keys[0],
                    server: &keys[1],
                }
            };
            for (of_server, expected) in [(false, expected[1]), (true, expected[2])] {
                let found = finished(&handshake, &secret, of_server);
                assert_eq!(found, Some(bytes(expected)), "{case:.6} {of_server}");
            }
            cases += 1;
        }
        assert_eq!(cases, 10);
    }
}
